// ENTRYHINTS1112 part 2 (DESIGN.md section 5.2): reading a site's own published files. Pure: text in, facts out; no
// request is made here (src/apc-site-map-site-source.mjs fetches, within its budget, through the session's own browser).
//   robots.txt   its Sitemap lines, and its Allow/Disallow rules for every agent (`User-agent: *`), RFC 9309 matching
//   sitemaps     <urlset> pages and <sitemapindex> children (text; gzip is unpacked by the caller)
//   llms.txt     its markdown links: words and address
//   search       the site's search address pattern: OpenSearch `Url template`, schema.org SearchAction, or a GET form
// Every address is resolved against the file's own address; what the map may keep is decided by src/pure/site-map.mjs.
import { kindsOfWords } from './site-map.mjs';

const resolve = (value, base) => { try { return new URL(String(value).trim(), base).href; } catch { return null; } };
const decodeXml = text => String(text).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gu, '$1').replace(/&lt;/gu, '<').replace(/&gt;/gu, '>')
  .replace(/&quot;/gu, '"').replace(/&apos;/gu, "'").replace(/&#(\d+);/gu, (_, n) => String.fromCodePoint(Number(n)))
  .replace(/&#x([0-9a-f]+);/giu, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/gu, '&').trim();

// ── robots.txt ──────────────────────────────────────────────────────────────────────────────────────────────────────
/** { sitemaps: [absolute], rules: [{ allow, path }] } for `User-agent: *` (RFC 9309 groups). */
export function parseRobots(text, base) {
  const sitemaps = [], groups = [];
  let current = null, lastWasAgent = false;
  for (const raw of String(text ?? '').split(/\r\n|\r|\n/u).slice(0, 5000)) {
    const line = raw.replace(/#.*$/u, '').trim();
    const match = line.match(/^([A-Za-z-]+)\s*:\s*(.*)$/u);
    if (!match) continue;
    const field = match[1].toLowerCase(), value = match[2].trim();
    if (field === 'sitemap') { const url = resolve(value, base); if (url) sitemaps.push(url); continue; }
    if (field === 'user-agent') {
      if (!lastWasAgent || current === null) { current = { agents: [], rules: [] }; groups.push(current); }
      current.agents.push(value.toLowerCase()); lastWasAgent = true; continue;
    }
    lastWasAgent = false;
    if (current && (field === 'allow' || field === 'disallow')) current.rules.push({ allow: field === 'allow', path: value });
  }
  const rules = groups.filter(group => group.agents.includes('*')).flatMap(group => group.rules);
  return { sitemaps: [...new Set(sitemaps)], rules };
}

const ruleRegex = path => new RegExp(`^${path.replace(/[.+?^${}()|[\]\\]/gu, '\\$&').replace(/\*/gu, '.*').replace(/\\\$$/u, '$')}`, 'u');
/** RFC 9309: the longest matching rule decides; Allow wins a tie; an empty Disallow allows everything. */
export function robotsAllows(rules, address) {
  let target;
  try { const url = new URL(address); target = `${url.pathname}${url.search}`; } catch { return false; }
  let best = null;
  for (const rule of rules ?? []) {
    if (rule.path === '') continue;
    if (!ruleRegex(rule.path).test(target)) continue;
    const length = rule.path.replace(/\*/gu, '').length;
    if (!best || length > best.length || (length === best.length && rule.allow && !best.allow)) best = { length, allow: rule.allow };
  }
  return best ? best.allow : true;
}

// ── sitemaps ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** { pages: [absolute], children: [absolute] } from a sitemap's XML, tolerant of a truncated tail. */
export function parseSitemap(text, base) {
  const xml = String(text ?? '');
  const locs = tag => [...xml.matchAll(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'giu'))]
    .map(block => block[1].match(/<loc\b[^>]*>([\s\S]*?)<\/loc>/iu)?.[1]).filter(Boolean).map(value => resolve(decodeXml(value), base)).filter(Boolean);
  return { pages: [...new Set(locs('url'))], children: [...new Set(locs('sitemap'))] };
}

/** Child sitemaps in reading order: those whose own address names a kind the task names come first. */
export function orderSitemaps(children, taskKinds = []) {
  const score = address => {
    let path = '';
    try { path = decodeURIComponent(new URL(address).pathname); } catch { return 0; }
    const named = kindsOfWords(path.replace(/[-_.]/gu, ' '));
    return named.some(kind => taskKinds.includes(kind)) ? 2 : named.length ? 1 : 0;
  };
  return children.map((address, at) => ({ address, at, score: score(address) })).sort((a, b) => b.score - a.score || a.at - b.at).map(row => row.address);
}

// ── llms.txt ────────────────────────────────────────────────────────────────────────────────────────────────────────
/** [{ url, words }] from the markdown links of llms.txt. */
export function parseLlmsTxt(text, base) {
  const out = [];
  for (const match of String(text ?? '').slice(0, 512 * 1024).matchAll(/\[([^\]\n]{1,200})\]\(([^)\s]{1,600})(?:\s+"[^"]*")?\)/gu)) {
    const url = resolve(match[2], base);
    if (url) out.push({ url, words: match[1].trim() });
  }
  return out;
}

// ── the search address pattern ──────────────────────────────────────────────────────────────────────────────────────
const attributes = tag => Object.fromEntries([...tag.matchAll(/([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/gu)]
  .map(match => [match[1].toLowerCase(), decodeXml(match[3] ?? match[4] ?? match[5] ?? '')]));

/** The home page's pointers: the OpenSearch description and a sitemap linked from <head>. */
export function pageLinks(html, base) {
  const out = { opensearch: null, sitemap: null };
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<link\b[^>]*>/giu)) {
    const a = attributes(match[0]), rel = (a.rel ?? '').toLowerCase().split(/\s+/u);
    if (rel.includes('search') && /opensearchdescription/iu.test(a.type ?? '') && a.href && !out.opensearch) out.opensearch = resolve(a.href, base);
    if (rel.includes('sitemap') && a.href && !out.sitemap) out.sitemap = resolve(a.href, base);
  }
  return out;
}

/** OpenSearch: the text/html <Url template>, {searchTerms} as {words}; other {params} must be optional (`?}`), dropped. */
export function searchFromOpenSearch(xml, base) {
  for (const match of String(xml ?? '').matchAll(/<Url\b[^>]*>/giu)) {
    const a = attributes(match[0]);
    if (a.type && !/text\/html/iu.test(a.type)) continue;
    if (!a.template || !a.template.includes('{searchTerms}')) continue;
    const template = a.template.replace(/[&?]?[A-Za-z0-9_.-]+=\{[A-Za-z:]+\?\}/gu, '');
    if (/\{(?!searchTerms\})[^}]*\}/u.test(template)) continue;
    const absolute = resolve(template.replace('{searchTerms}', 'APCWORDSSLOT'), base);
    if (absolute) return absolute.replace('APCWORDSSLOT', '{words}');
  }
  return null;
}

/** schema.org WebSite SearchAction in JSON-LD: the `target` (or its urlTemplate) whose query-input names the slot. */
export function searchFromJsonLd(html, base) {
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/giu)) {
    let data;
    try { data = JSON.parse(match[1]); } catch { continue; }
    const nodes = [];
    const walk = node => { if (Array.isArray(node)) node.forEach(walk); else if (node && typeof node === 'object') { nodes.push(node); walk(node['@graph']); } };
    walk(data);
    for (const node of nodes) {
      for (const action of [node.potentialAction].flat().filter(Boolean)) {
        if (!/SearchAction/u.test(String(action['@type'] ?? ''))) continue;
        const target = typeof action.target === 'string' ? action.target : action.target?.urlTemplate;
        const input = String(action['query-input'] ?? action.queryInput ?? '');
        const slot = input.match(/name=([A-Za-z0-9_]+)/u)?.[1] ?? 'search_term_string';
        if (typeof target !== 'string' || !target.includes(`{${slot}}`)) continue;
        const absolute = resolve(target.replace(`{${slot}}`, 'APCWORDSSLOT'), base);
        if (absolute) return absolute.replace('APCWORDSSLOT', '{words}');
      }
    }
  }
  return null;
}

/** A GET form that is the site's search: role=search, or one text/search box whose name is a search name. */
export function searchFromForms(html, base) {
  const SEARCH_NAME = /^(q|query|search|s|k|kw|keyword|keywords|term|terms|search_query|searchterm|text)$/iu;
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/giu)) {
    const form = attributes(`<form ${match[1]}>`);
    if ((form.method ?? 'get').toLowerCase() !== 'get') continue;
    const inputs = [...match[2].matchAll(/<input\b[^>]*>/giu)].map(tag => attributes(tag[0]));
    const boxes = inputs.filter(input => ['search', 'text', ''].includes((input.type ?? '').toLowerCase()) && input.name);
    const hidden = inputs.filter(input => (input.type ?? '').toLowerCase() === 'hidden' && input.name);
    const role = /\brole\s*=\s*["']?search/iu.test(match[1]) || /\brole\s*=\s*["']?search/iu.test(match[2]);
    const box = boxes.find(input => (input.type ?? '').toLowerCase() === 'search') ?? boxes.find(input => SEARCH_NAME.test(input.name));
    if (!box || boxes.length !== 1 || !(role || (box.type ?? '').toLowerCase() === 'search' || SEARCH_NAME.test(box.name))) continue;
    const action = resolve(form.action || base, base);
    if (!action) continue;
    const url = new URL(action);
    url.search = '';
    for (const field of hidden) url.searchParams.append(field.name, field.value ?? '');
    url.searchParams.append(box.name, 'APCWORDSSLOT');
    return url.href.replace('APCWORDSSLOT', '{words}');
  }
  return null;
}

// ── words for a listed address ──────────────────────────────────────────────────────────────────────────────────────
/** The words an address's own path gives ("/track-shipment/" -> "track shipment"); no query, no long numbers. */
export function pathWordsOf(address) {
  let path = '';
  try { path = decodeURIComponent(new URL(address).pathname); } catch { return ''; }
  return path.split('/').flatMap(segment => segment.replace(/\.[a-z0-9]{2,5}$/iu, '').split(/[-_.+\s]+/u))
    .filter(word => /^[\p{L}][\p{L}\p{N}]{0,30}$/u.test(word)).join(' ').toLowerCase();
}

// ── GLM3-REVIEW 1.1 / Advisor ruling 211: robots.txt read as a list of entry paths, never as a filter ──────────────────
// Literal path prefixes from every Allow and Disallow line (any group), with no wildcard, not an asset, not an internal
// area; kept when the path's own words name an entry kind (a site disallows /cart, /checkout, /account for indexers).
const NOT_ENTRY_PATH = /^\/(?:wp-admin|wp-includes|wp-json|cgi-bin|cdn|static|assets|_next|_nuxt|api|graphql|admin|internal|private|tmp|search\b.*[?=])/iu;
export function robotsPaths(text, base) {
  const out = [];
  for (const raw of String(text ?? '').split(/\r\n|\r|\n/u).slice(0, 5000)) {
    const match = raw.replace(/#.*$/u, '').trim().match(/^(?:allow|disallow)\s*:\s*(\/\S*)$/iu);
    if (!match) continue;
    const path = match[1];
    if (/[*$?=]/u.test(path) || /\.[a-z0-9]{1,5}$/iu.test(path) || NOT_ENTRY_PATH.test(path) || path.length > 120 || path === '/') continue;
    const url = resolve(path, base);
    if (url && kindsOfWords(pathWordsOf(url)).length) out.push({ url, words: pathWordsOf(url) });
  }
  return [...new Map(out.map(row => [row.url, row])).values()];
}

// ── the home page's own links: header, nav and footer ────────────────────────────────────────────────────────────────
const textOf = html => decodeXml(String(html).replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/giu, ' ').replace(/<[^>]+>/gu, ' ')).replace(/\s+/gu, ' ').trim();
/** [{ url, words, region }] from <header>, <nav>, <footer> and role=navigation blocks (anchor text, else aria-label). */
export function regionLinks(html, base) {
  const page = String(html ?? '').slice(0, 2 * 1024 * 1024), out = [];
  const blocks = [...page.matchAll(/<(header|nav|footer)\b[^>]*>([\s\S]*?)<\/\1>/giu)].map(match => [match[1].toLowerCase(), match[2]])
    .concat([...page.matchAll(/<(div|ul|section)\b[^>]*role\s*=\s*["']navigation["'][^>]*>([\s\S]*?)<\/\1>/giu)].map(match => ['nav', match[2]]));
  for (const [region, block] of blocks) {
    for (const anchor of block.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/giu)) {
      const a = attributes(`<a ${anchor[1]}>`);
      if (!a.href || /^(?:#|javascript:|mailto:|tel:)/iu.test(a.href.trim())) continue;
      const url = resolve(a.href, base);
      const words = (textOf(anchor[2]) || a['aria-label'] || a.title || '').slice(0, 120);
      if (url) out.push({ url, words, region });
    }
  }
  return out;
}

/** schema.org OrderAction / ReserveAction / BuyAction in JSON-LD: [{ url, kind }] (often a third-party ordering site). */
export function actionTargets(html, base) {
  const KIND = { OrderAction: 'order', ReserveAction: 'book', BuyAction: 'buy' }, out = [];
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/giu)) {
    let data;
    try { data = JSON.parse(match[1]); } catch { continue; }
    const walk = node => {
      if (Array.isArray(node)) { node.forEach(walk); return; }
      if (!node || typeof node !== 'object') return;
      const type = [node['@type']].flat().map(String).find(t => KIND[t]);
      if (type) {
        for (const target of [node.target].flat().filter(Boolean)) {
          const address = typeof target === 'string' ? target : target.urlTemplate ?? target.url;
          const url = typeof address === 'string' && !/\{[^}]*\}/u.test(address) ? resolve(address, base) : null;
          if (url) out.push({ url, kind: KIND[type] });
        }
      }
      for (const value of Object.values(node)) if (value && typeof value === 'object') walk(value);
    };
    walk(data);
  }
  return out;
}

/** <link rel="manifest">, and the manifest's own entry points: shortcuts (name + url) and start_url. */
export const manifestHref = (html, base) => {
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<link\b[^>]*>/giu)) {
    const a = attributes(match[0]);
    if ((a.rel ?? '').toLowerCase().split(/\s+/u).includes('manifest') && a.href) return resolve(a.href, base);
  }
  return null;
};
export function manifestEntries(text, base) {
  let data;
  try { data = JSON.parse(String(text ?? '')); } catch { return []; }
  const out = [];
  for (const shortcut of Array.isArray(data?.shortcuts) ? data.shortcuts.slice(0, 20) : []) {
    const url = typeof shortcut?.url === 'string' ? resolve(shortcut.url, base) : null;
    if (url) out.push({ url, words: String(shortcut.name ?? shortcut.short_name ?? '').slice(0, 120) });
  }
  if (typeof data?.start_url === 'string') { const url = resolve(data.start_url, base); if (url) out.push({ url, words: String(data.name ?? '').slice(0, 120) }); }
  return out;
}

/** apple-app-site-association: the static path prefixes of its universal links (old `paths` and new `components`). */
export function appLinkPaths(text, base) {
  let data;
  try { data = JSON.parse(String(text ?? '')); } catch { return []; }
  const paths = [];
  for (const detail of [data?.applinks?.details].flat().filter(Boolean).slice(0, 50)) {
    for (const path of Array.isArray(detail.paths) ? detail.paths : []) if (typeof path === 'string' && !path.startsWith('NOT ')) paths.push(path);
    for (const component of Array.isArray(detail.components) ? detail.components : []) if (typeof component?.['/'] === 'string' && component.exclude !== true) paths.push(component['/']);
  }
  const out = new Map();
  for (const path of paths.slice(0, 2000)) {
    const literal = path.split(/[*?]/u)[0].replace(/\/+$/u, '');
    if (!literal.startsWith('/') || literal === '' || literal.length > 120) continue;
    const url = resolve(literal, base);
    if (url && !out.has(url)) out.set(url, { url, words: pathWordsOf(url) });
  }
  return [...out.values()];
}

/** <link rel="alternate" hreflang>: the site in other languages. */
export function hreflangLinks(html, base) {
  const out = [];
  for (const match of String(html ?? '').slice(0, 2 * 1024 * 1024).matchAll(/<link\b[^>]*>/giu)) {
    const a = attributes(match[0]);
    if ((a.rel ?? '').toLowerCase() === 'alternate' && a.hreflang && a.href && a.hreflang !== 'x-default') {
      const url = resolve(a.href, base);
      if (url) out.push({ url, words: `language ${a.hreflang}`.slice(0, 40) });
    }
  }
  return out.slice(0, 40);
}

// Hosts never kept as a third-party entry: social networks, trackers, link shorteners.
const SOCIAL = /(^|\.)(facebook|fb|instagram|twitter|x|tiktok|youtube|youtu|linkedin|pinterest|snapchat|threads|reddit|whatsapp|t|bit|tinyurl|google-analytics|doubleclick|googletagmanager)\.(com|be|me|co|ly|net)$/iu;
export const socialHost = address => { try { return SOCIAL.test(new URL(address).hostname); } catch { return true; } };

/** <link rel="canonical">: the address a page says it lives at (a redirect the transport did not report). */
export const canonicalOf = (html, base) => {
  for (const match of String(html ?? '').slice(0, 512 * 1024).matchAll(/<link\b[^>]*>/giu)) {
    const a = attributes(match[0]);
    if ((a.rel ?? '').toLowerCase().split(/\s+/u).includes('canonical') && a.href) return resolve(a.href, base);
  }
  return null;
};
