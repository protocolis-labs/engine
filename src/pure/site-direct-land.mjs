// ENTRYHINTS1112 part 6 (DESIGN.md sections 4.3, 4.5, 10.7; ROWS-19-32-NONAUTHOR.md rows 28, 29, 30; Advisor F3):
// Pure direct-landing decision rules, landing outcome classification (reusing Part 4's language-independent soft-404
// baseline per Advisor F3), return-after-signIn target preservation, and signed-in navigation filtering (`authRequired: true`).
// Zero I/O, zero clocks.
import {
  SITE_MAP_V1,
  entryAddress,
  entryOwnKind,
  entryStanding,
  landingStanding,
  entryWords,
  kindOfWords,
  kindsOfWords,
  entrySignal,
  rankSiteMap,
  siteMapLeadsItsKind,
  localeCopyOf,
  sessionLocaleOf,
  chooseLocaleCopy,
  siteMapLocaleCopies,
  strictKindPath,
  affirmedKindsOfWords,
  entryAffirmedKinds,
  entryNaming,
  destinationFits,
  fulfillmentConflict,
} from './site-map.mjs';
import { ENTRY_HINTS_DEFAULTS } from './entry-hints.mjs';
import { siteOfAddress } from './task-scope.mjs';
import { fingerprintHtml, matchSoft404OrBounce } from './site-probe.mjs';

export const DIRECT_LAND_MODES = Object.freeze(['auto', 'offer', 'off']);
export const DIRECT_LAND_DEFAULT = ENTRY_HINTS_DEFAULTS.landing;
// Single unified Tier 1 gate from Part 1 (SITE_MAP_V1.gate: { confirmations: 2, rate: 0.8, misses: 2 }).
export const DIRECT_LAND_GATE = SITE_MAP_V1.gate;

// Only same-site single-purpose subdomains naming a clear non-destructive entry kind qualify as standalone corroboration.
const AUTHORITATIVE_SUBDOMAIN_SOURCES = new Set(['page', 'site', 'app', 'probe']);

// A home address (a reviewer, 12 Dec 10:48Z): an optional locale prefix (/<lang>/ or /<lang>-<region>/) plus '', home/,
// homepage.html or index.*. (Qatar's home is /en-us/homepage.html: an agent that asked for it never got a landing.)
const HOME_PATH = /^\/(?:(?:[a-z]{2}(?:-[a-z]{2})?\/)?(?:index\.(?:html?|php|aspx?)|home\/?|homepage\.html)?)?$/iu;
const SIGNIN_PATH = /\/(?:login|signin|sign-in|log-in|auth|oauth|sso|session\/new|accounts?\/login|u\/login|ap\/signin|ident(?:ity)?\/login)\b/iu;
// ENTRYHINTS landing faults (a reviewer, 12 Dec 14:35Z, (a)): a sign-in or sign-up page never lands for a goal that is not a
// sign-in or sign-up, in ANY tier (36c: airbnb.com/login landed for a stay goal on visits 2 and 3). By its address: a
// sign-in path, a path that is exactly a sign-up/sign-in name, or a login/signin/auth subdomain.
export function signInPage(url) {
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (SIGNIN_PATH.test(parsed.pathname)) return true;
  if (['sign in', 'sign up'].includes(strictKindPath(url))) return true;
  return /^(?:login|signin|sign-in|auth|sso|accounts?)\./iu.test(parsed.hostname);
}
const SIGNIN_TITLE = /\b(?:sign\s*in|log\s*in|login|signin|iniciar\s+sesi[oó]n|connexion|anmelden|accedi|entrar)\b/iu;

const canonicalNoSlash = url => {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname.replace(/\/+$/u, '') || '/'}`;
  } catch { return String(url ?? ''); }
};

/** True when `url` targets the site's root/home page (e.g. `/`, `/en`, `/en-us/`, `/home`, `/index.html`), never a deep path. */
export function isSiteHomeUrl(url, site = siteOfAddress(url)) {
  if (typeof url !== 'string' || !site) return false;
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (!['http:', 'https:'].includes(parsed.protocol)) return false;
  if (siteOfAddress(parsed.href) !== site) return false;
  const host = parsed.hostname.toLowerCase();
  // A dedicated subdomain like order.example.com is already a deep/specialized host, not the main home page.
  if (host !== site && host !== `www.${site}` && host !== `m.${site}`) return false;
  if (parsed.search !== '') return false;
  return HOME_PATH.test(parsed.pathname);
}

/**
 * Choose whether `navigate` to `url` with `task` should directly land on a work entry (Rows 28 & 29).
 * - Uses Part 1's exact gate (`SITE_MAP_V1.gate`: 2 confirmations at a rate of 0.8, 2 misses) for Tier 1 (`learned_entry`).
 *   The own-proven rule does not change.
 * - The `confirmed` tier sits between them: a corroborated landing the agent acted on twice, for the goal kind it was
 *   landed for (ROW36C). It lands as `confirmed_entry`, and for no other kind.
 * - Supports Tier 2 (`corroborated_entry`) on cold start subject to Row 29 amendments:
 *   never cross-site unless the site's own page/nav/JSON-LD links it, 0 misses; and to ROW36C's F8, all four:
 *   (1) the entry carries a kind OF ITS OWN (a source's, its subdomain label's, or a path that is exactly the kind's
 *       name, a locale at most before it), and that kind is one of the goal's kinds. A kind inferred from a link's text
 *       orders the list; it never qualifies a landing (36c: secure.espn.com landed for "sign in to my account").
 *   (2) it is STRICTLY ahead of every other entry of that kind on the ranking: equal on what says what a page is means
 *       no landing (36c: twelve equal order pages at dominos and at chipotle). A tie is OFFERED, not landed.
 *   (3) it is corroborated: two independent sources, a strong shared prior, or an authoritative subdomain; NEVER a
 *       third-party page (ruling 234: the site's own link keeps it in the offers); never authRequired.
 *   (4) a `sign up` entry never lands for a `sign in` goal, nor the reverse (F7: through rule 1).
 * - Never redirects when `mode !== 'auto'`, `directLand === false`, task has no words, or `url` is already deep.
 */
export function chooseDirectLanding(record, {
  url,
  task = '',
  mode = DIRECT_LAND_DEFAULT,
  directLand = true,
  gate = DIRECT_LAND_GATE,
  sharedPrior = null,
} = {}) {
  if (mode !== 'auto' || directLand === false || !record || typeof url !== 'string') return null;
  const taskText = typeof task === 'string' ? task.trim() : '';
  if (!taskText) return null;
  const site = record.site || siteOfAddress(url);
  if (!site || !isSiteHomeUrl(url, site)) return null;

  // QATAR R2 (a reviewer's CANNOT on 803eb35ea): EVERY landing, whatever its tier, goes through the same locale choice:
  // the copy in the session's locale, else the canonical copy the site stated, else nowhere (OFFERED). A learned or
  // confirmed standing earned on one language's copy does not send a session of another language there.
  const sessionLocale = sessionLocaleFor(url, record);
  const homeOf = canonicalNoSlash(url);
  // The address actually opened (an entry's recorded `final`) must agree too (a reviewer's rework CANNOT: the English
  // key was chosen, then its final to /ar/ was opened). Its locale, when it has one: the session's language when known,
  // else the chosen copy's own; a locale that appears only in the final is a guess, and the task is offered.
  const language = locale => (typeof locale === 'string' ? locale.split('-')[0] : null);
  const targetAgrees = (landUrl, expected) => {
    const target = localeCopyOf(landUrl)?.locale ?? null;
    if (target === null) return true;
    if (sessionLocale !== null) return language(target) === language(sessionLocale);
    return expected !== null && language(target) === language(expected);
  };
  const throughLocale = (entryKey, targetUrl) => {
    const { copies, canonical } = siteMapLocaleCopies(record, entryKey);
    if (copies.length > 1) {
      const pick = chooseLocaleCopy(copies, sessionLocale, canonical);
      const pickEntry = pick === null ? null : record.entries?.[pick.url];
      if (!pickEntry || pickEntry.authRequired === true || (pickEntry.misses ?? 0) > 0 || entryStanding(pickEntry, gate).standing === 'demoted') return null;
      const landUrl = pickEntry.final ?? pick.url;
      if (siteOfAddress(landUrl) !== site || canonicalNoSlash(landUrl) === homeOf || !targetAgrees(landUrl, pick.locale)) return null;
      // (a) on the copy actually chosen (a reviewer's CANNOT on af856283e: the guards ran on the ranked entry, then this
      // swapped in another copy whose recorded final was /en-us/login).
      if (!goalSignIn && (signInPage(landUrl) || signInPage(pick.url))) return null;
      return { landKey: pick.url, landUrl, expectLocale: sessionLocale ?? localeCopyOf(landUrl)?.locale ?? pick.locale ?? null };
    }
    const own = localeCopyOf(entryKey)?.locale ?? null;
    if (sessionLocale !== null && own !== null && own.split('-')[0] !== sessionLocale.split('-')[0]) return null;
    if (!targetAgrees(targetUrl, own)) return null;
    return { landKey: entryKey, landUrl: targetUrl, expectLocale: sessionLocale ?? localeCopyOf(targetUrl)?.locale ?? own ?? null };
  };

  const taskKinds = kindsOfWords(taskText);
  const goalSignIn = taskKinds.includes('sign in') || taskKinds.includes('sign up');
  // Affirmative fit (the owner's ask via the Advisor, 13 Dec; 36c at 8455edf18): a jump is for the kinds the task AFFIRMS as
  // its action (affirmedKindsOfWords: a related word such as deals or catering, or "view existing orders", affirms no new
  // order). The broad kinds still order the offers. When nothing is affirmed, nothing is jumped to: the task is OFFERED.
  const affirmed = affirmedKindsOfWords(taskText);
  // The destination test is for a page OTHER than the entry (a recorded final, another locale copy): the entry itself has
  // already been read by its own naming (its words as well as its path).
  // A query is part of the address (/router.php?route=pickup -> ?route=delivery is another page; a reviewer's CANNOT on
  // 3ee734f15).
  const queryOf = address => { try { return new URL(address).search; } catch { return ''; } };
  const opensElsewhere = (landUrl, key) => canonicalNoSlash(landUrl) !== canonicalNoSlash(key) || queryOf(landUrl) !== queryOf(key);
  // THE fit check (the consolidated rework of 30b28251c: the Advisor's hold and a reviewer's CANNOT), on EVERY tier:
  //   - the kind is one the task affirms (no kind, or a task that affirms none: OFFER);
  //   - the page's own naming affirms it, and names no fulfillment mode in conflict with the task's (pickup / delivery /
  //     catering: the common order kind never overrules an explicit conflict);
  //   - a destination other than the entry (a recorded final; the locale copy actually chosen and that copy's own entry)
  //     names nothing else and no conflicting mode, and a chosen copy with a kind of its own has the same kind.
  // Names are read from words, path and subdomain label, never from the registrable site name (store.test is no 'buy').
  const pageFits = (kind, entry, key) => typeof kind === 'string' && affirmed.includes(kind)
    && entryAffirmedKinds(entry, key).includes(kind) && !fulfillmentConflict(taskText, entryNaming(entry, key));
  const destinationOk = (kind, landUrl, key) => !opensElsewhere(landUrl, key)
    || (destinationFits(landUrl, kind) && !fulfillmentConflict(taskText, entryNaming({}, landUrl)));
  const chosenOk = (kind, land, key, targetUrl) => {
    if (land.landKey !== key) {
      const copy = record.entries?.[land.landKey];
      if (!copy) return false;
      const own = entryOwnKind(copy, land.landKey);
      if (own !== null && own !== kind) return false;
      if (!pageFits(kind, copy, land.landKey)) return false;
      return destinationOk(kind, land.landUrl, land.landKey);
    }
    return destinationOk(kind, land.landUrl, key) && destinationOk(kind, targetUrl, key);
  };
  // A task that affirms no kind is never jumped, on any tier.
  if (affirmed.length === 0) return null;
  // F7's rule 4, whole (seam review 812fd1fc0): a goal that names BOTH "sign in" and "sign up" ("sign in without sign
  // up") is ambiguous between two different pages. Membership alone let a sign-up page land for it. Neither kind lands
  // for such a goal; both are offered, and the agent chooses.
  const goalNamesBoth = taskKinds.includes('sign in') && taskKinds.includes('sign up');
  const refusedByF7 = kind => goalNamesBoth && (kind === 'sign in' || kind === 'sign up');
  const homeCanon = canonicalNoSlash(url);

  // Rank candidates using Part 1's ranking rules (already filters demoted entries).
  // The landing view (`landing: true`): a derived offer credit orders the offers only and plays no part here.
  const ranked = rankSiteMap(record, { task: taskText, limit: 12, here: url, landing: true });

  // Tier 1 (Row 28): own-proven entry passing Part 1's exact gate (confirmations >= 3, rate >= 0.8, not demoted).
  for (const item of ranked) {
    if (!item.url) continue;
    const rawEntry = record.entries?.[item.url]
      ?? Object.values(record.entries ?? {}).find(e => e?.final === item.url);
    if (!rawEntry) continue;
    const standing = entryStanding(rawEntry, gate);
    if (!standing.landable) continue;
    const targetUrl = rawEntry.final ?? item.url;
    if (canonicalNoSlash(targetUrl) === homeCanon) continue;
    if (!goalSignIn && (signInPage(targetUrl) || signInPage(item.url))) continue;   // (a)
    const learnedKey = record.entries?.[item.url] ? item.url : Object.entries(record.entries ?? {}).find(([, e]) => e === rawEntry)?.[0] ?? item.url;
    // Its OWN kind only (a stated kind, or one its address names): a kind the ranking INFERRED from a label is no
    // affirmation (a reviewer's CANNOT on 3ee734f15; the F8 listed move's intent).
    const entryKind = entryOwnKind(rawEntry, learnedKey);
    // The fit check holds for learned standing too (a reviewer: a learned Deals, an untyped learned Welcome).
    if (!pageFits(entryKind, rawEntry, learnedKey) || !destinationOk(entryKind, targetUrl, learnedKey)) continue;
    const learnedLand = throughLocale(learnedKey, targetUrl);
    if (learnedLand === null) return null;
    if (!chosenOk(entryKind, learnedLand, learnedKey, targetUrl)) return null;
    return {
      tier: 1,
      landed: 'learned_entry',
      targetUrl: learnedLand.landUrl,
      entryKey: learnedLand.landKey,
      ...(learnedLand.expectLocale ? { expectLocale: learnedLand.expectLocale } : {}),
      homeUrl: url,
      kind: entryKind,
      proven: standing.confirmations,
    };
  }

  // The `confirmed` tier (ROW36C; Leader approved 21:48Z): a corroborated landing the engine made and the agent ACTED on,
  // twice, for this goal's kind. It sits between the engine's own learned entries (Tier 1, unchanged above) and a bare
  // corroboration (Tier 2 below): its standing is its own evidence, so it lands like a learned one and for no other kind.
  for (const item of ranked) {
    if (!item.url) continue;
    const rawEntry = record.entries?.[item.url] ?? Object.values(record.entries ?? {}).find(e => e?.final === item.url);
    if (!rawEntry) continue;
    const landing = landingStanding(rawEntry, gate);
    if (!landing.confirmed || entryStanding(rawEntry, gate).standing === 'demoted') continue;
    if (!affirmed.includes(landing.landKind) || refusedByF7(landing.landKind)) continue;   // it earned its standing for that kind, and for no other
    // ...and rule 3 still holds for it, on the entry as it stands NOW (seam review 016a4a696): standing earned yesterday
    // does not land today on a page since marked authRequired, nor across sites through a since-updated final.
    if (rawEntry.authRequired === true) continue;
    const targetUrl = rawEntry.final ?? item.url;
    if (siteOfAddress(targetUrl) !== site || canonicalNoSlash(targetUrl) === homeCanon) continue;
    if (!goalSignIn && (signInPage(targetUrl) || signInPage(item.url))) continue;   // (a)
    const confirmedKey = record.entries?.[item.url] ? item.url : Object.entries(record.entries ?? {}).find(([, e]) => e === rawEntry)?.[0] ?? item.url;
    if (!pageFits(landing.landKind, rawEntry, confirmedKey) || !destinationOk(landing.landKind, targetUrl, confirmedKey)) continue;
    const confirmedLand = throughLocale(confirmedKey, targetUrl);
    if (confirmedLand === null) return null;
    if (!chosenOk(landing.landKind, confirmedLand, confirmedKey, targetUrl)) return null;
    return { tier: 'confirmed', landed: 'confirmed_entry', targetUrl: confirmedLand.landUrl, entryKey: confirmedLand.landKey,
      ...(confirmedLand.expectLocale ? { expectLocale: confirmedLand.expectLocale } : {}),
      homeUrl: url, kind: landing.landKind };
  }

  // Tier 2 (Row 29): corroborated cold-start landing requires an unambiguous entry kind from the task.
  for (const item of ranked) {
    if (!item.url) continue;
    const rawEntry = record.entries?.[item.url]
      ?? Object.values(record.entries ?? {}).find(e => e?.final === item.url);
    if (!rawEntry) continue;
    if ((rawEntry.misses ?? 0) > 0) continue;
    // Rule 3: a page behind the person's sign-in is never landed on for them (it was written in the rules and not in the gate).
    if (rawEntry.authRequired === true) continue;
    const standing = entryStanding(rawEntry, gate);
    if (standing.standing === 'demoted') continue;
    const entryKey = record.entries?.[item.url] ? item.url : Object.entries(record.entries ?? {}).find(([, e]) => e === rawEntry)?.[0] ?? item.url;

    // F8 rule 1: a kind of the entry's OWN, and one of the goal's kinds. (It was `rawEntry.kind ?? item.kind`: the
    // second is inferred by the ranking from a nav link's text, and it landed secure.espn.com on "Account".)
    const entryKind = entryOwnKind(rawEntry, entryKey);
    if (!entryKind || refusedByF7(entryKind)) continue;
    // The fit check: a 'Deals' link, a catering subdomain, a 'Community Offers' page or a Delivery page for a pickup task can
    // carry the order kind and still not be the place for this action: they stay in the offers.
    if (!pageFits(entryKind, rawEntry, entryKey)) continue;

    const targetUrl = rawEntry.final ?? item.url;
    if (canonicalNoSlash(targetUrl) === homeCanon) continue;
    if (!goalSignIn && (signInPage(targetUrl) || signInPage(entryKey))) continue;   // (a)
    if (!destinationOk(entryKind, targetUrl, entryKey)) continue;   // a recorded final that names another thing
    const targetSite = siteOfAddress(targetUrl);
    const isThirdParty = targetSite !== site;
    const sources = Array.isArray(rawEntry.from) ? rawEntry.from : [];

    // Ruling 234 and F8's rule 3: a landing NEVER leaves the asked site. (Row 29 had let a third-party page land when the
    // site's own page or nav linked it; seam review 812fd1fc0: that exception outlived the ruling. The site's own link
    // keeps the page in the OFFERS, where the agent chooses; it sends nobody anywhere.)
    if (isThirdParty) continue;

    // Tier 2 corroboration counts independent non-learned discovery sources (never letting 1 own run's `learned` + `page`
    // bypass Tier 1's 2-confirmation gate!).
    const independentSources = new Set(sources.filter(s => s !== 'learned'));
    const multiSource = independentSources.size >= 2;
    const prior = sharedPrior?.[targetUrl] ?? rawEntry.sharedPrior ?? null;
    const strongShared = !isThirdParty && prior !== null
      && Number(prior.installations) >= 3 && Number(prior.rate) >= 0.85;
    let authSubdomain = false;
    if (!isThirdParty && sources.some(s => AUTHORITATIVE_SUBDOMAIN_SOURCES.has(s))) {
      try {
        const host = new URL(targetUrl).hostname.toLowerCase();
        if (host !== site && host !== `www.${site}`) {
          const prefix = host.slice(0, -(site.length + 1)).replace(/\./gu, ' ');
          authSubdomain = kindOfWords(prefix) === entryKind;
        }
      } catch { /* ignore */ }
    }

    // F3 (ROW36C): ONE source corroborates when the page says what it is beyond doubt: a path that is exactly THE
    // ENTRY'S KIND's word (/order for an order page, not /login for an account page), or the site's own menu link naming
    // that kind. (Third-party and authRequired entries are already out, by rule 3 above: this is reached for the asked
    // site's own pages only, so the test of it is not repeated here.)
    // ...and only when that one source is the SITE's own (its page, its files, its app, its index). An address the engine's
    // own probe guessed and found answering (GitHub's /sign-in in 36c at 8455edf18, words 'sign', while the site links
    // /login) is the engine's guess, not the site saying what the page is: it needs a second source like any other.
    const siteOwn = sources.some(source => ['page', 'site', 'app', 'index'].includes(source));
    const signalAlone = siteOwn && (strictKindPath(entryKey, { words: true }) === entryKind
      || entrySignal({ url: entryKey, words: rawEntry.words, region: rawEntry.region }, [entryKind]) === 3);
    if (!multiSource && !strongShared && !authSubdomain && !signalAlone) continue;
    // F8 rule 2: strictly ahead of every other entry of its kind. The first qualifying entry is the best there is; if even
    // it only ties, no entry of this goal is the one, and the task is OFFERED the list instead.
    const lead = siteMapLeadsItsKind(record, { task: taskText, url: entryKey, here: url, landing: true });
    if (!lead.leads) return null;
    // QATAR R2: the page's copies in other languages were one candidate for the tie; the landing goes to the copy in the
    // session's locale (sessionLocaleFor: the asked home address's own, or for the root its recorded redirect), else the canonical copy the site stated, else
    // nowhere (OFFERED). A locale is never guessed, and a lone copy in another language than a known session locale
    // is never landed on.
    const corroboratedLand = throughLocale(entryKey, targetUrl);
    if (corroboratedLand === null) return null;
    if (!chosenOk(entryKind, corroboratedLand, entryKey, targetUrl)) return null;   // the copy actually opened, as above
    const { landKey, landUrl, expectLocale } = corroboratedLand;
    return {
      tier: 2,
      landed: 'corroborated_entry',
      targetUrl: landUrl,
      entryKey: landKey,
      ...(expectLocale ? { expectLocale } : {}),
      homeUrl: url,
      kind: entryKind,
    };
  }

  return null;
}

// QATAR R2, the root rung (a reviewer, 12 Dec 10:49Z): the session's locale is (a) the asked home address's own (/en-us/);
// (b) ONLY when the asked address is the site's root: the locale of the root entry's RECORDED final, the redirect the site
// actually made on an earlier visit, and only when that final is itself a home address (/en-us/homepage.html); (c) else
// none, and a page with copies in other languages is OFFERED. Never a locale inferred from a LINK: a lone language-switcher
// link to /fr/ is an entry too, and it would land a French copy.
export function sessionLocaleFor(url, record) {
  const own = sessionLocaleOf(url);
  if (own !== null) return own;
  let parsed;
  try { parsed = new URL(url); } catch { return null; }
  if (parsed.pathname !== '/' || parsed.search !== '') return null;
  const key = entryAddress(url)?.url ?? null;
  const final = key === null ? null : record?.entries?.[key]?.final;
  if (typeof final !== 'string' || !isSiteHomeUrl(final, siteOfAddress(url))) return null;
  return sessionLocaleOf(final);
}

/**
 * Classify a deep/hinted/direct-landed navigation outcome (Rows 5, 28, 29, 30; Advisor F3).
 * Distinguishes:
 *   - 'signin_bounce': bounced to a sign-in page -> NOT a miss (Row 28 amendment), save target for Row 30 return-after-signIn.
 *   - 'http_404' | 'http_410' | 'http_5xx' | 'soft_404' | 'bounced_home': dead/failed entry -> dock miss & fallback/offer entries.
 *   - 'ok': landed cleanly on target page.
 */
export function classifyLandingOutcome({
  requestedUrl,
  landedUrl,
  status = 200,
  html = '',
  title = '',
  heading = '',
  bodyText = '',
  hasPasswordForm = false,
  baseline = null,
  homeUrl = null,
  expectLocale = null,
} = {}) {
  const actualUrl = landedUrl || requestedUrl || '';
  const reqAddr = entryAddress(requestedUrl ?? '');
  const reqKind = reqAddr ? kindOfWords(new URL(reqAddr.url).pathname.replace(/[-_/]+/gu, ' ')) : null;

  // 1. Sign-in bounce check FIRST (Row 28 amendment: a sign-in wall is NOT counted as a miss).
  let landedPath = '';
  try { landedPath = new URL(actualUrl).pathname; } catch { /* ignore */ }
  const askedForSignIn = reqKind === 'sign in' || SIGNIN_PATH.test(requestedUrl ?? '');
  const looksLikeSignIn = hasPasswordForm === true
    || SIGNIN_PATH.test(landedPath)
    || (SIGNIN_TITLE.test(title) && canonicalNoSlash(actualUrl) !== canonicalNoSlash(requestedUrl ?? ''))
    // a reviewer's CANNOT on 2e32afc90: a redirect to the site's sign-UP page (/signup, "Create your account") is the
    // same wall, by its address as the planner reads one (signInPage), and its return after sign-in stands (Row 30). The
    // SAME site only (a reviewer's CANNOT on f6b14a1dd): another site's /signup or login.* host says nothing about this
    // site's page, and no wall is opened on this site's key for it.
    || (signInPage(actualUrl) && canonicalNoSlash(actualUrl) !== canonicalNoSlash(requestedUrl ?? '')
      && siteOfAddress(actualUrl) !== null && siteOfAddress(actualUrl) === siteOfAddress(requestedUrl ?? ''));
  if (!askedForSignIn && looksLikeSignIn && status >= 200 && status < 400) {
    return { outcome: 'signin_bounce', isMiss: false, reason: 'bounced_signin', preserveTarget: reqAddr?.url ?? null };
  }

  // 2. Hard status errors & language-independent soft-404 / home-bounce check via Part 4's baseline (Advisor F3).
  const effectiveBaseline = baseline ?? (homeUrl ? { home: { url: canonicalNoSlash(homeUrl) }, misses: [] } : null);
  let reqPath = '';
  try { reqPath = new URL(requestedUrl ?? actualUrl).pathname; } catch { /* ignore */ }
  const fp = html
    ? fingerprintHtml(html, { status, url: actualUrl, contentType: 'text/html', requestedPath: reqPath })
    : fingerprintHtml(`<html><title>${title}</title><body><h1>${heading}</h1><p>${bodyText}</p></body></html>`, {
      status, url: actualUrl, contentType: 'text/html', requestedPath: reqPath,
    });

  const check = matchSoft404OrBounce(fp, effectiveBaseline, requestedUrl ?? actualUrl);
  if (check.hit && check.reason !== 'challenge') {
    return { outcome: 'missed', isMiss: true, reason: check.reason, preserveTarget: null };
  }

  // QATAR R2 (a reviewer's CANNOT on 1555691ce): the page a direct landing ARRIVED at is checked too. A site that sends
  // the planned copy to another language's copy (/en-us/booking -> /ar/booking for an English session) is no landing:
  // `locale_redirect`, and the navigate falls back to the asked home page and offers (no miss: the address is not dead).
  const arrivedLocale = typeof landedUrl === 'string' ? localeCopyOf(landedUrl)?.locale ?? null : null;
  if (typeof expectLocale === 'string' && arrivedLocale !== null && arrivedLocale.split('-')[0] !== expectLocale.split('-')[0]) {
    return { outcome: 'locale_redirect', isMiss: false, reason: 'locale_redirect', preserveTarget: null };
  }
  return { outcome: 'ok', isMiss: false, reason: null, preserveTarget: null };
}

/**
 * Pure sanitization of signed-in page navigation links (Row 30 amendment & §10.7).
 * Bounded to one page's navigation links (default max 40), held strictly under Part 1's address rule,
 * tagged `authRequired: true` so they stay local and NEVER enter the shared corpus.
 */
export function filterSignedInNavLinks(links = [], { site, limit = 40 } = {}) {
  const out = [];
  const seen = new Set();
  for (const link of Array.isArray(links) ? links : []) {
    if (out.length >= limit) break;
    const rawUrl = typeof link?.href === 'string' ? link.href : link?.url;
    if (typeof rawUrl !== 'string') continue;
    const region = link?.region;
    if (region && !['nav', 'header', 'aside', 'footer', 'main'].includes(region)) continue;
    const checked = entryAddress(rawUrl);
    if (!checked || checked.site !== site || seen.has(checked.url)) continue;
    seen.add(checked.url);
    const words = entryWords(link?.phrase ?? link?.words ?? '');
    const kind = kindOfWords(words) ?? kindOfWords(new URL(checked.url).pathname.replace(/[-_/]+/gu, ' '));
    out.push({
      url: checked.url,
      words,
      from: 'page',
      ...(kind ? { kind } : {}),
      region: ['nav', 'header', 'aside'].includes(region) ? 'nav' : 'page',
      authRequired: true,
    });
  }
  return out;
}

/** Determine whether a `signIn` reply represents a confirmed successful sign-in (never failed, refused, or pending). */
export function signInSucceeded(answered) {
  if (!answered || typeof answered !== 'object' || answered.ok !== true) return false;
  if (['person_needed', 'code_needed', 'failed', 'refused', 'cancelled'].includes(answered.state)) return false;
  if (answered.authenticated === false || answered.signedIn === false) return false;
  return true;
}
