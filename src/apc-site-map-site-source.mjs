// ENTRYHINTS1112 part 2 (DESIGN.md section 5.2, as GLM3-REVIEW.md 1.1-1.2 and the Advisor's ruling 211 change it): the
// `site` source. A site's own published files as entry hints, one read bounded by requests, bytes and time:
//   robots.txt                 its Sitemap lines, and its Allow/Disallow paths read as ENTRY PATHS (never as a filter:
//                              a site disallows /cart, /checkout, /account for search indexers, not for a person's agent)
//   the home page              header, nav and footer links; schema.org Order/Reserve/BuyAction; the search pattern
//                              (OpenSearch, SearchAction, a GET search form); the PWA manifest's shortcuts; hreflang
//   sitemaps                   robots' list, <link rel=sitemap>, else /sitemap.xml, /sitemap_index.xml, /sitemap-index.xml;
//                              indexes (children naming the task's kind first), gzip STREAMED to a cap (what was read is kept)
//   llms.txt, llms-full.txt    their links
//   /.well-known/              apple-app-site-association (universal-link paths), change-password (the account page)
// Third-party ordering, booking and sign-in sites are kept when the site's OWN page links them under words that name an
// entry kind (or an Order/Reserve/BuyAction names them), never a social network or a tracker.
//
// It plugs into createSiteMapSources (src/apc-site-map.mjs) and is never on a reply path. It makes NO request of its own:
// every file goes through `session.fetch`, which the owner lends. Per the Advisor's F1 that is the browser's own network
// stack (never a Node request); per the Verifier's CANNOT on bc7d776c0 (11 Dec) it is credential-free and non-caching, and
// a redirect is checked hop by hop (the runtime's siteFileFetch): these files are public by design, and every item this
// source reports is provenance 'public'. Independent files are
// fetched in parallel; each request reserves its byte share before it is sent, so the budget holds; a file that fails, is
// refused or is too large loses only what it would have given.
//
//   session.fetch(url, { signal, maxBytes }) -> { ok, status, url (the final address), hops?, headers?, contentType?, body: Buffer (at most maxBytes) }
//   session.origin  the page's origin (the files are read from it when it is on the site; else https://<site>)
//   session.task    the task's words (which child sitemaps to read first)
import { createGunzip, constants as zlibConstants } from 'node:zlib';
import { entryAddress, kindOfWords, kindsOfWords, searchPattern } from './pure/site-map.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { actionTargets, appLinkPaths, canonicalOf, hreflangLinks, manifestEntries, manifestHref, orderSitemaps, pageLinks, parseLlmsTxt,
  parseRobots, parseSitemap, pathWordsOf, regionLinks, robotsPaths, searchFromForms, searchFromJsonLd, searchFromOpenSearch,
  socialHost } from './pure/site-files.mjs';

export const SITE_FILES_SOURCE = Object.freeze({
  name: 'site-files', from: 'site',
  // One read of a site: 16 requests, 4 MiB fetched, 8 s; one file at most 1 MiB fetched and 4 MiB unpacked.
  budgetMs: 8_000, requests: 16, bytes: 4 * 1024 * 1024, fileBytes: 1024 * 1024, unpackedBytes: 4 * 1024 * 1024,
  // What one read may list: every address that names a kind, then the site's shallow pages, at most this many.
  listed: 200, sitemapDepth: 2, parsedUrls: 50_000,
});

// A small file's share (robots.txt, llms.txt, app links, a manifest): the first files go out together, and each reserves
// only what such a file needs, so the parallel wave fits the budget with room for the home page and the sitemaps.
const SMALL = 256 * 1024;
// What a bot defence's challenge or block page says (Cloudflare, PerimeterX, Imperva, Akamai, DataDome); measured on row 34.
const CHALLENGE_PAGE = /just a moment|cf-chl|challenge-platform|px-captcha|_incapsula_|pardon our interruption|captcha-delivery|are you a robot|verify you are human/iu;
const siteOf = address => { try { return siteOfAddress(new URL(address).href); } catch { return null; } };
const depthOf = address => { try { return new URL(address).pathname.split('/').filter(Boolean).length; } catch { return 99; } };

/** gzip unpacked as a stream, stopping at `cap` and keeping what was unpacked (a truncated file still gives its head). */
export function unpackCapped(body, cap) {
  return new Promise(resolve => {
    const chunks = []; let size = 0, done = false;
    const gunzip = createGunzip({ finishFlush: zlibConstants.Z_SYNC_FLUSH });
    const finish = capped => { if (done) return; done = true; gunzip.removeAllListeners(); gunzip.destroy(); resolve({ data: Buffer.concat(chunks), capped }); };
    gunzip.on('data', chunk => {
      const room = cap - size;
      chunks.push(chunk.length > room ? chunk.subarray(0, room) : chunk); size += Math.min(chunk.length, room);
      if (size >= cap) finish(true);
    });
    gunzip.on('end', () => finish(false));
    gunzip.on('error', () => finish(true));
    gunzip.end(body);
  });
}

export function createSiteFilesSource(options = {}) {
  const limits = { ...SITE_FILES_SOURCE, ...options };
  async function collect({ site, session, budget }) {
    const fetcher = session?.fetch;
    if (typeof fetcher !== 'function' || typeof site !== 'string' || site === '') return { entries: [], complete: false };
    let origin = typeof session.origin === 'string' && siteOf(session.origin) === site ? new URL(session.origin).origin : `https://${site}`;
    const taskKinds = kindsOfWords(session.task ?? '');
    let requests = Math.max(0, budget?.requests ?? limits.requests), bytes = Math.max(0, budget?.bytes ?? limits.bytes);
    const signal = budget?.signal;
    let capped = false, stopped = false, answered = 0;
    // One same-site file through the session. Its byte share is reserved before it is sent (parallel requests cannot
    // overshoot the budget) and what it did not use is given back. null on any failure.
    async function get(url, cap = limits.fileBytes) {
      if (requests <= 0 || bytes <= 0 || signal?.aborted || siteOf(url) !== site) return null;
      const share = Math.min(cap, limits.fileBytes, bytes);
      requests -= 1; bytes -= share;
      let reply = null;
      try { reply = await fetcher(url, { signal, maxBytes: share }); } catch { /* lost */ }
      const body = Buffer.isBuffer(reply?.body) ? reply.body.subarray(0, share) : Buffer.from(String(reply?.body ?? '')).subarray(0, share);
      bytes += share - body.length;
      // Row 34 / row 24: a 429 or 503, or a challenge page, stops this read of the site at once: nothing more is asked.
      if (reply?.status === 429 || reply?.status === 503 || reply?.headers?.['cf-mitigated'] === 'challenge' || CHALLENGE_PAGE.test(body.subarray(0, 64 * 1024).toString('latin1'))) { requests = 0; stopped = true; return null; }
      if (reply && Number(reply.status) > 0) answered += 1;
      if (!reply?.ok || signal?.aborted) return null;
      // A file that filled its share was cut there: what it holds up to the cut is read, and the read says it was capped.
      if (share > 0 && body.length >= share) capped = true;
      let data = body;
      if (body[0] === 0x1f && body[1] === 0x8b) {
        const unpacked = await unpackCapped(body, limits.unpackedBytes);
        data = unpacked.data; capped ||= unpacked.capped;
      }
      return { url: typeof reply.url === 'string' && siteOf(reply.url) === site ? reply.url : url, redirected: typeof reply.url === 'string' && reply.url !== url, text: data.toString('utf8') };
    }
    // Where the site actually answers (https://site redirecting to https://www.site): later fixed paths follow it.
    const adopt = reply => { if (reply) { try { origin = new URL(reply.url).origin; } catch { /* keep */ } } };

    // The first files, in parallel.
    const [robots, home, llms, llmsFull, appLinks, changePassword] = await Promise.all([
      get(`${origin}/robots.txt`, SMALL), get(`${origin}/`), get(`${origin}/llms.txt`, SMALL), get(`${origin}/llms-full.txt`, SMALL * 2),
      get(`${origin}/.well-known/apple-app-site-association`, SMALL), get(`${origin}/.well-known/change-password`, 64 * 1024)]);
    adopt(home ?? robots);
    const listedMaps = robots ? parseRobots(robots.text, robots.url).sitemaps : [];
    const links = home ? pageLinks(home.text, home.url) : { opensearch: null, sitemap: null };
    const manifest = home ? manifestHref(home.text, home.url) : null;

    const candidates = [];
    const add = (rows, evidence, { thirdParty = false } = {}) => { for (const row of rows) candidates.push({ ...row, evidence, thirdParty }); };
    if (robots) add(robotsPaths(robots.text, robots.url), 'robots-path');
    if (home) {
      add(regionLinks(home.text, home.url), 'home-links', { thirdParty: true });
      add(actionTargets(home.text, home.url).map(row => ({ url: row.url, words: row.kind, kind: row.kind })), 'home-action', { thirdParty: true });
      add(hreflangLinks(home.text, home.url), 'hreflang');
    }
    for (const file of [llms, llmsFull]) if (file) add(parseLlmsTxt(file.text, file.url), 'llms.txt');
    if (appLinks) add(appLinkPaths(appLinks.text, appLinks.url), 'app-links');
    // /.well-known/change-password leads to the site's own page for it (W3C): the account page. Where it ended: the final
    // address when the transport reports one; else the page's canonical address; else the .well-known address itself
    // (it leads there), but only when the page talks about a password (a site answering 200 for everything gives none).
    if (changePassword) {
      const canonical = canonicalOf(changePassword.text, changePassword.url);
      const url = changePassword.redirected ? changePassword.url
        : canonical && canonical !== changePassword.url && new URL(canonical).pathname !== '/' ? canonical
          : /password/iu.test(changePassword.text) ? changePassword.url : null;
      if (url) add([{ url, words: 'change password account', kind: 'account' }], 'change-password');
    }

    // Then what the home page points at, in parallel: its OpenSearch description and its manifest.
    const [opensearch, manifestFile] = await Promise.all([links.opensearch ? get(links.opensearch, 64 * 1024) : null, manifest ? get(manifest, SMALL) : null]);
    if (manifestFile) add(manifestEntries(manifestFile.text, manifestFile.url), 'manifest');
    let search = null;
    for (const candidate of [opensearch && searchFromOpenSearch(opensearch.text, opensearch.url), home && searchFromJsonLd(home.text, home.url),
      home && searchFromForms(home.text, home.url)]) {
      const checked = candidate ? searchPattern(candidate) : null;
      if (checked && checked.site === site) { search = candidate; break; }
    }

    // Sitemaps: robots' list and the page's link, else the usual names; each level of an index read in parallel.
    const named = [...listedMaps, ...(links.sitemap ? [links.sitemap] : [])].filter(address => siteOf(address) === site);
    const seen = new Set();
    let parsed = 0;
    async function readLevel(level) {
      const files = await Promise.all(level.filter(address => !seen.has(address)).map(address => { seen.add(address); return get(address); }));
      const next = [];
      for (const file of files) {
        if (!file || parsed >= limits.parsedUrls) continue;
        const { pages, children } = parseSitemap(file.text, file.url);
        for (const page of pages.slice(0, limits.parsedUrls - parsed)) candidates.push({ url: page, words: pathWordsOf(page), evidence: 'sitemap', thirdParty: false });
        parsed += pages.length;
        next.push(...orderSitemaps(children.filter(child => siteOf(child) === site), taskKinds));
      }
      return { next, read: files.some(Boolean) };
    }
    let level = named.length ? [...new Set(named)] : [`${origin}/sitemap.xml`];
    let first = await readLevel(level);
    if (!named.length && !first.read) first = await readLevel([`${origin}/sitemap_index.xml`, `${origin}/sitemap-index.xml`]);
    level = first.next;
    for (let depth = 1; depth <= limits.sitemapDepth && level.length && requests > 0 && bytes > 0 && !signal?.aborted; depth += 1) {
      level = (await readLevel(level.slice(0, Math.max(1, requests)))).next;
    }

    // What is listed: the map's own address rule; on the site, or a third-party entry the site's own page names under an
    // entry kind (never a social network or tracker); every address that names a kind first, then the shallow pages.
    const kept = new Map();
    for (const row of candidates) {
      const entry = entryAddress(row.url);
      if (!entry || kept.has(entry.url)) continue;
      const words = [row.words, pathWordsOf(row.url)].filter(Boolean).join(' ').trim();
      const kind = row.kind ?? kindOfWords(row.words ?? '') ?? kindOfWords(pathWordsOf(row.url));
      const onSite = entry.site === site;
      if (!onSite && !(row.thirdParty && kind && !socialHost(entry.url))) continue;
      kept.set(entry.url, { url: entry.url, words: (row.words || pathWordsOf(row.url) || words).slice(0, 120), from: 'site', provenance: 'public', ...(kind ? { kind } : {}),
        evidence: row.evidence, ...(onSite ? {} : { thirdParty: true }), depth: depthOf(entry.url) });
    }
    const rows = [...kept.values()];
    const listed = [...rows.filter(row => row.kind), ...rows.filter(row => !row.kind && row.depth <= 1)].slice(0, limits.listed)
      .map(({ depth, ...row }) => row);
    // Every item is PUBLIC (the Verifier's CANNOT on bc7d776c0): read with no credential and nothing cached (siteFileFetch),
    // so the fold may share it; what a signed-in visit shows is part 1's, learned from the agent's own visits.
    const entries = [...(search ? [{ search, from: 'site', provenance: 'public', evidence: 'search' }] : []), ...listed];
    // Part 1's contract (1968ab2ce): the site is dated as read only when the read is complete. A read where nothing
    // answered, or that a defence stopped, is not: it is tried again later. A read cut at a cap is complete and capped.
    return { entries, complete: answered > 0 && !stopped && !signal?.aborted, ...(capped ? { capped: true } : {}), ...(stopped ? { partial: true, stopped: true } : {}) };
  }
  return { name: limits.name, from: limits.from, collect, budgetMs: limits.budgetMs, requests: limits.requests, bytes: limits.bytes, fresh: null };
}
