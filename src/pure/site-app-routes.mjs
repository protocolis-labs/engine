// ENTRYHINTS1112 part 3 (DESIGN.md section 5.3; GLM3-REVIEW.md section 3):
// Pure extractors for a site's code, framework route tables, published API specs, and live browser traffic (`from: 'app'`).
// Zero I/O, zero clocks: parses embedded JSON/HTML state, JS bundles (AST via @babel/parser + fast regex fallback),
// OpenAPI/Swagger specs (via js-yaml), and observed network/redirect journals into site-map source items.
import { parse as babelParse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import * as htmlparser2 from 'htmlparser2';
import yaml from 'js-yaml';
import { entryAddress, kindOfWords, searchPattern } from './site-map.mjs';
import { siteOfAddress } from './task-scope.mjs';

const traverse = traverseModule.default ?? traverseModule;

const ASSET_EXT = /\.(?:m?js|cjs|jsx|ts|tsx|css|scss|less|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|ogg|pdf|zip|gz|tar|wasm|txt|xml|json)$/iu;
const NOISE_PATH = /^\/(?:_next\/static|_nuxt\/builds|_nuxt\/assets|_(?:app|document|error|not-found)(?:\/|$)|404(?:\/|$)|500(?:\/|$)|static\/(?:js|css|media|img)|assets\/(?:js|css|img|fonts)|node_modules|cdn-cgi|wp-content|wp-includes|sockjs-node|__webpack|favicon|robots\.txt|sitemap)/iu;
const API_PATH = /^\/(?:api|graphql|gql|rpc|trpc|rest|v[0-9]+(?:\.[0-9]+)?)(?:\/|$)/iu;
const SECRET_SEGMENT = /(?:[A-Za-z0-9+/]{24,}={0,2}|[0-9a-f]{20,}|(?:sk|pk|rk|ghp|gho|ghu|ghs|AKIA|AIza)[_-]?[A-Za-z0-9]{10,})/u;
const ANALYTICS_SCRIPT = /(?:googletagmanager|google-analytics|gtag|fbevents|connect\.facebook|doubleclick|googlesyndication|hotjar|segment|mixpanel|amplitude|sentry|datadog|newrelic|clarity|tiktok|snapchat|pinterest|ads\.|pixel|telemetry|tracking|cookiebot|onetrust)/iu;
const PRIORITY_SCRIPT = /(?:_buildManifest|buildManifest|route-?manifest|manifest|router|routes|pages|app[-.][a-z0-9]|main[-.][a-z0-9]|index[-.][a-z0-9]|entry[-.][a-z0-9]|chunk[-.]app|runtime)/iu;
const SEARCH_PARAM = /^(?:q|query|search|s|k|kw|keyword|keywords|term|terms|search_query|searchterm|text|find|lookup)$/iu;
// Site-neutral cross-site filter: exclude social/media/tracker hosts; keep third-party ordering/booking/auth targets
// identified by entry kind in their label, subdomain, path, or redirect origin (zero hardcoded vendor domains).
const SOCIAL_OR_TRACKER_LABEL = /(?:^|\.)(?:facebook|fb|instagram|twitter|x|tiktok|youtube|youtu|linkedin|pinterest|snapchat|reddit|discord|whatsapp|telegram|medium|vimeo|doubleclick|googlesyndication|googletagmanager|google-analytics|hotjar|mixpanel|amplitude|sentry|datadog|newrelic)(?:\.|$)/iu;

const isSocialOrTracker = hostname => SOCIAL_OR_TRACKER_LABEL.test(String(hostname ?? '').toLowerCase());

const sameSite = (url, site) => {
  try { return siteOfAddress(new URL(url).href) === site; } catch { return false; }
};

function resolveSafe(raw, origin) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('data:') || trimmed.startsWith('javascript:') || trimmed.startsWith('mailto:') || trimmed.startsWith('tel:')) return null;
  try { return new URL(trimmed, origin).href; } catch { return null; }
}

/** Turn a URL pathname into clean lowercase words for kind/lexical matching. */
export function appPathWords(address) {
  try {
    const pathname = decodeURIComponent(new URL(address).pathname);
    return pathname.split('/')
      .flatMap(seg => seg.replace(/\.[a-z0-9]{2,5}$/iu, '').split(/[-_.+\s]+/u))
      .filter(word => /^[\p{L}][\p{L}\p{N}]{0,30}$/u.test(word))
      .join(' ')
      .toLowerCase();
  } catch { return ''; }
}

/**
 * Clean a framework route template ("/(marketing)/checkout") into a navigable static entry path.
 * Per non-author row 19 & 20 amendments:
 * - Dynamic routes (/product/[id], /orders/:id, /:slug, /*) are NEVER emitted as literal entries; only static routes are.
 * - API paths (/api/..., /graphql, /v1/...) and secret/key-shaped segments are NEVER emitted as page entries.
 */
export function normalizeRoutePath(rawPath) {
  if (typeof rawPath !== 'string') return null;
  let value = rawPath.trim();
  if (!value.startsWith('/') || value.startsWith('//') || value.length > 240) return null;
  value = value.split(/[?#]/u)[0];
  if (ASSET_EXT.test(value) || NOISE_PATH.test(value) || API_PATH.test(value)) return null;
  const rawSegments = value.split('/').filter(Boolean);
  const kept = [];
  for (const seg of rawSegments) {
    // Strip Next.js App Router route groups "(marketing)" and parallel slots "@modal".
    if (/^\([^/]+\)$/u.test(seg) || seg.startsWith('@')) continue;
    // Dynamic routes are NOT emitted as entries (Row 19 amendment).
    if (/^(?::|\*|\$|\[|\{)/u.test(seg) || seg.includes('${') || seg.includes('*') || seg.includes('[') || seg.includes(']')) return null;
    if (!/^[A-Za-z0-9._~%-]{1,64}$/u.test(seg)) return null;
    if (SECRET_SEGMENT.test(seg)) return null;
    kept.push(seg);
  }
  if (kept.length === 0) return null;
  const cleaned = `/${kept.join('/')}`;
  if (ASSET_EXT.test(cleaned) || NOISE_PATH.test(cleaned) || API_PATH.test(cleaned)) return null;
  if (/^\/(?:_next|_nuxt|__)\b/iu.test(cleaned)) return null;
  return cleaned;
}

function makeItem(url, { site, words = '', kind = null, evidence = 'app', allowThirdParty = false } = {}) {
  const checked = entryAddress(url);
  if (!checked) return null;
  const parsed = new URL(checked.url);
  if (API_PATH.test(parsed.pathname) || ASSET_EXT.test(parsed.pathname) || NOISE_PATH.test(parsed.pathname)) return null;
  if (parsed.pathname.split('/').some(seg => seg && SECRET_SEGMENT.test(seg))) return null;
  const isOwn = checked.site === site;
  const derivedWords = words.trim() || appPathWords(checked.url);
  const hostWords = parsed.hostname.split('.').slice(0, -1).join(' ');
  const derivedKind = kind ?? kindOfWords(derivedWords) ?? kindOfWords(appPathWords(checked.url)) ?? kindOfWords(hostWords);
  if (!isOwn) {
    if (!allowThirdParty || isSocialOrTracker(parsed.hostname)) return null;
    // Third-party entry links must carry an entry kind in their label, subdomain, or path (or an ordering/booking/menu/store slug).
    if (!derivedKind && !/\b(?:order|ordering|online|menu|store|shop|book|booking|reserve|reservations|checkout|cart|tickets|support|help|login|signin|auth|portal)\b/iu.test(`${derivedWords} ${hostWords} ${appPathWords(checked.url)}`)) {
      return null;
    }
  }
  return {
    url: checked.url,
    words: derivedWords,
    from: 'app',
    ...(derivedKind ? { kind: derivedKind } : {}),
    evidence,
  };
}

/** Discover candidate JS bundle/manifest script URLs from HTML, prioritizing router/manifest chunks and skipping analytics. */
export function discoverScriptUrls(html, origin, site, { limit = 8 } = {}) {
  const seen = new Set();
  const candidates = [];
  const parser = new htmlparser2.Parser({
    onopentag(name, attrs) {
      let src = null;
      if (name === 'script' && attrs.src) src = attrs.src;
      else if (name === 'link' && attrs.href && /modulepreload|preload/iu.test(attrs.rel ?? '') && (attrs.as === 'script' || /\.m?js(?:\?|$)/iu.test(attrs.href))) {
        src = attrs.href;
      }
      if (!src) return;
      const abs = resolveSafe(src, origin);
      if (!abs || seen.has(abs) || !sameSite(abs, site) || ANALYTICS_SCRIPT.test(abs)) return;
      seen.add(abs);
      candidates.push({ url: abs, priority: PRIORITY_SCRIPT.test(abs) ? 2 : 1 });
    },
  });
  parser.write(String(html ?? '').slice(0, 2 * 1024 * 1024));
  parser.end();
  return candidates
    .sort((a, b) => b.priority - a.priority)
    .slice(0, limit)
    .map(row => row.url);
}

/** Extract Next.js Pages Router (__NEXT_DATA__, _buildManifest.js) & App Router (RSC self.__next_f) routes and buildId. */
export function extractNextRoutes({ embeddedPayloads = [], html = '', buildManifestJs = '', origin, site } = {}) {
  const found = new Map();
  const extraManifestUrls = [];
  const addPath = (raw, evidence, words = '') => {
    const clean = normalizeRoutePath(raw);
    if (!clean) return;
    const item = makeItem(`${origin}${clean}`, { site, words, evidence });
    if (item && !found.has(item.url)) found.set(item.url, item);
  };

  for (const payload of embeddedPayloads ?? []) {
    if (!payload || typeof payload.json !== 'string') continue;
    let parsed;
    try { parsed = JSON.parse(payload.json); } catch { continue; }
    if (payload.source === '__NEXT_DATA__' || typeof parsed?.buildId === 'string') {
      if (typeof parsed.buildId === 'string' && /^[A-Za-z0-9_-]{3,80}$/u.test(parsed.buildId)) {
        extraManifestUrls.push(`${origin}/_next/static/${parsed.buildId}/_buildManifest.js`);
      }
      if (typeof parsed.page === 'string') addPath(parsed.page, 'next-data');
      // Walk bounded JSON values for embedded route paths or same-site subdomain URLs.
      const stack = [parsed];
      let visited = 0;
      while (stack.length > 0 && visited < 1500) {
        visited += 1;
        const cur = stack.pop();
        if (typeof cur === 'string') {
          if (cur.startsWith('/') && cur.length < 160) {
            const k = kindOfWords(cur.replace(/[-_/]+/gu, ' '));
            if (k) addPath(cur, 'next-data');
          } else if (/^https?:\/\//iu.test(cur)) {
            const item = makeItem(cur, { site, evidence: 'next-data', allowThirdParty: true });
            if (item && (item.kind || new URL(item.url).hostname !== new URL(origin).hostname) && !found.has(item.url)) found.set(item.url, item);
          }
        } else if (Array.isArray(cur)) {
          for (let i = 0; i < Math.min(cur.length, 80); i += 1) stack.push(cur[i]);
        } else if (cur && typeof cur === 'object') {
          for (const v of Object.values(cur).slice(0, 80)) stack.push(v);
        }
      }
    }
  }

  // Next.js _buildManifest.js sortedPages or top-level route keys ("/order": [...]).
  const manifestText = String(buildManifestJs ?? '');
  if (manifestText) {
    const spMatch = manifestText.match(/sortedPages\s*:\s*\[/u);
    if (spMatch) {
      let i = spMatch.index + spMatch[0].length;
      let quote = null;
      let escaped = false;
      const limit = Math.min(manifestText.length, i + 50000);
      let start = i;
      for (; i < limit; i += 1) {
        const ch = manifestText[i];
        if (quote) {
          if (escaped) { escaped = false; continue; }
          if (ch === '\\') { escaped = true; continue; }
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === ']') {
          break;
        }
      }
      const body = manifestText.slice(start, i);
      for (const m of body.matchAll(/["'](\/[^"'\s\\]{1,160})["']/gu)) addPath(m[1], 'next-build-manifest');
    }
    for (const m of manifestText.matchAll(/["'](\/[a-zA-Z0-9/_[\]()-]{1,160})["']\s*:\s*\[/gu)) {
      addPath(m[1], 'next-build-manifest');
    }
  }

  // Next.js App Router RSC flight payloads (self.__next_f.push([1, ...])) and chunk references.
  const htmlText = String(html ?? '').slice(0, 2 * 1024 * 1024);
  if (htmlText.includes('__next_f') || htmlText.includes('/_next/static/chunks/app/')) {
    for (const m of htmlText.matchAll(/\/_next\/static\/chunks\/app\/((?:[a-zA-Z0-9_()[\]-]+\/)+)(?:page|layout)-[a-z0-9]+\.js/gu)) {
      addPath(`/${m[1].replace(/\/$/u, '')}`, 'next-app-chunks');
    }
    for (const m of htmlText.matchAll(/self\.__next_f\.push\(\[\d+,\s*"([\s\S]{1,40000}?)"\]\)/gu)) {
      const unescaped = m[1].replace(/\\"/gu, '"').replace(/\\\\/gu, '\\');
      for (const href of unescaped.matchAll(/"(?:href|path|url|to|action)"\s*:\s*"(\/[a-zA-Z0-9/_-]{1,140})"/gu)) {
        addPath(href[1], 'next-rsc-flight');
      }
      for (const full of unescaped.matchAll(/"(https?:\/\/[^"\s\\]{6,220})"/gu)) {
        const item = makeItem(full[1], { site, evidence: 'next-rsc-flight', allowThirdParty: true });
        if (item && (item.kind || (sameSite(item.url, site) && new URL(item.url).hostname !== new URL(origin).hostname)) && !found.has(item.url)) {
          found.set(item.url, item);
        }
      }
    }
  }

  return { entries: [...found.values()], manifestUrls: [...new Set(extraManifestUrls)] };
}

/** Extract Remix, React Router, Nuxt, SvelteKit, Angular, Gatsby, and Shopify routes from framework globals/HTML/embedded JSON. */
export function extractFrameworkRoutes({ embeddedPayloads = [], frameworkState = null, html = '', origin, site } = {}) {
  const found = new Map();
  const searches = new Set();
  const addPath = (raw, evidence, words = '', kind = null) => {
    const clean = normalizeRoutePath(raw);
    if (!clean) return;
    const item = makeItem(`${origin}${clean}`, { site, words, kind, evidence });
    if (item && !found.has(item.url)) found.set(item.url, item);
  };

  // Walk Remix / React Router route tables (`routes: { "routes/order": { path: "order", parentId: "root" } }`).
  const parseRemixRoutes = (routesObj, evidence) => {
    if (!routesObj || typeof routesObj !== 'object') return;
    const fullPath = (id, depth = 0) => {
      if (depth > 8 || !id || !routesObj[id]) return '';
      const node = routesObj[id];
      const parent = node.parentId ? fullPath(node.parentId, depth + 1) : '';
      const seg = typeof node.path === 'string' ? node.path.replace(/^\/+/u, '') : '';
      return [parent, seg].filter(Boolean).join('/');
    };
    for (const id of Object.keys(routesObj).slice(0, 500)) {
      const joined = fullPath(id);
      if (joined) addPath(`/${joined}`, evidence);
    }
  };

  const state = frameworkState && typeof frameworkState === 'object' ? frameworkState : {};
  if (state.remixManifest?.routes) parseRemixRoutes(state.remixManifest.routes, 'remix-manifest');
  if (state.reactRouterManifest?.routes) parseRemixRoutes(state.reactRouterManifest.routes, 'react-router-manifest');
  if (state.nuxtRoutes && Array.isArray(state.nuxtRoutes)) {
    for (const r of state.nuxtRoutes.slice(0, 500)) {
      if (typeof r === 'string') addPath(r, 'nuxt-manifest');
      else if (r && typeof r.path === 'string') addPath(r.path, 'nuxt-manifest', r.name || r.title || '');
    }
  }
  if (Array.isArray(state.nextSortedPages)) {
    for (const page of state.nextSortedPages) addPath(page, 'next-build-manifest');
  }
  if (Array.isArray(state.routes)) {
    for (const r of state.routes.slice(0, 500)) {
      if (typeof r === 'string') addPath(r, 'framework-routes');
      else if (r && typeof r.path === 'string') addPath(r.path, 'framework-routes', r.name || r.title || '');
    }
  }
  if (state.shopify === true || /window\.Shopify\b|Shopify\.routes\b/iu.test(String(html ?? ''))) {
    for (const [p, w, k] of [
      ['/cart', 'Cart', 'cart'],
      ['/checkout', 'Checkout', 'buy'],
      ['/account/login', 'Sign in', 'sign in'],
      ['/account', 'Account', 'account'],
      ['/collections', 'Collections', 'buy'],
    ]) addPath(p, 'shopify-platform', w, k);
    const tpl = searchPattern(`${origin}/search?q={words}`);
    if (tpl) searches.add(tpl.search);
  }

  // Inline Remix/React Router/Nuxt JSON inside HTML or embeddedPayloads.
  const htmlText = String(html ?? '').slice(0, 2 * 1024 * 1024);
  for (const m of htmlText.matchAll(/window\.(?:__remixManifest|__reactRouterManifest)\s*=\s*(\{[\s\S]{1,120000}?\});/gu)) {
    try {
      const parsed = JSON.parse(m[1]);
      if (parsed?.routes) parseRemixRoutes(parsed.routes, 'remix-manifest');
    } catch { /* fall through to regex */ }
  }
  for (const m of htmlText.matchAll(/window\.__NUXT__\s*=\s*(\{[\s\S]{1,120000}?\});/gu)) {
    try {
      const parsed = JSON.parse(m[1]);
      if (Array.isArray(parsed?.routes)) {
        for (const r of parsed.routes) addPath(typeof r === 'string' ? r : r?.path, 'nuxt-manifest', r?.name || '');
      }
    } catch { /* ignore */ }
  }
  for (const payload of embeddedPayloads ?? []) {
    if (!payload || typeof payload.json !== 'string') continue;
    let parsed;
    try { parsed = JSON.parse(payload.json); } catch { continue; }
    if (parsed?.routes && typeof parsed.routes === 'object' && !Array.isArray(parsed.routes)) {
      parseRemixRoutes(parsed.routes, payload.source || 'embedded-routes');
    } else if (Array.isArray(parsed?.routes) && (payload.source === '__NUXT_DATA__' || /nuxt/iu.test(payload.source ?? ''))) {
      for (const r of parsed.routes) addPath(typeof r === 'string' ? r : r?.path, 'nuxt-manifest', r?.name || '');
    }
  }

  return {
    entries: [...found.values()],
    searches: [...searches].map(search => ({ search, from: 'app', evidence: 'shopify-platform' })),
  };
}

/**
 * Extract routes, entry paths, and hidden subdomains from JS bundle text.
 * Uses @babel/parser AST walk on router/manifest chunks (<= maxAstBytes) plus fast regex extraction for larger bundles.
 */
export function extractJsRoutes(jsText, origin, site, { useAst = true, maxAstBytes = 262_144, maxEntries = 250 } = {}) {
  const code = String(jsText ?? '');
  if (!code) return [];
  const found = new Map();
  const addPath = (raw, words = '', evidence = 'js-bundle') => {
    if (found.size >= maxEntries) return;
    const clean = normalizeRoutePath(raw);
    if (!clean) return;
    const item = makeItem(`${origin}${clean}`, { site, words, evidence });
    if (item && !found.has(item.url)) found.set(item.url, item);
  };
  const addUrl = (raw, words = '', evidence = 'js-bundle') => {
    if (found.size >= maxEntries) return;
    const item = makeItem(raw, { site, words, evidence, allowThirdParty: true });
    if (!item || found.has(item.url)) return;
    // Keep same-site URLs on other subdomains or with a recognized entry kind/shallow path, plus third-party commerce URLs.
    try {
      const u = new URL(item.url);
      const originHost = new URL(origin).hostname;
      const depth = u.pathname.split('/').filter(Boolean).length;
      if (u.hostname !== originHost || item.kind || depth <= 1) found.set(item.url, item);
    } catch { /* skip */ }
  };

  if (useAst && code.length <= maxAstBytes) {
    try {
      const ast = babelParse(code, {
        sourceType: 'unambiguous',
        errorRecovery: true,
        plugins: ['jsx', 'typescript', 'classProperties', 'optionalChaining', 'nullishCoalescingOperator', 'dynamicImport'],
      });
      const ROUTE_KEYS = new Set(['path', 'to', 'href', 'route', 'url', 'pathname', 'redirect', 'action', 'endpoint']);
      const LABEL_KEYS = new Set(['title', 'label', 'name', 'text', 'heading']);
      const strOf = node => (node?.type === 'StringLiteral' ? node.value
        : node?.type === 'TemplateLiteral' && node.expressions.length === 0 ? node.quasis[0]?.value?.cooked ?? null : null);
      const keyOf = node => (node?.type === 'Identifier' ? node.name : node?.type === 'StringLiteral' ? node.value : null);

      traverse(ast, {
        ObjectExpression(nodePath) {
          let routeVal = null;
          let labelVal = '';
          for (const prop of nodePath.node.properties) {
            if (prop.type !== 'ObjectProperty') continue;
            const k = keyOf(prop.key);
            const v = strOf(prop.value);
            if (!k || typeof v !== 'string') continue;
            if (ROUTE_KEYS.has(k) && routeVal === null) routeVal = v;
            else if (LABEL_KEYS.has(k) && !labelVal) labelVal = v;
          }
          if (routeVal) {
            if (routeVal.startsWith('/')) addPath(routeVal, labelVal, 'js-ast');
            else if (/^https?:\/\//iu.test(routeVal)) addUrl(routeVal, labelVal, 'js-ast');
          }
        },
        JSXOpeningElement(nodePath) {
          const elName = nodePath.node.name?.name ?? '';
          if (!/^(?:Route|Link|NavLink|a)$/u.test(elName)) return;
          let target = null;
          let title = '';
          for (const attr of nodePath.node.attributes) {
            if (attr.type !== 'JSXAttribute') continue;
            const k = attr.name?.name;
            const v = strOf(attr.value) ?? (attr.value?.type === 'JSXExpressionContainer' ? strOf(attr.value.expression) : null);
            if (!k || typeof v !== 'string') continue;
            if (['path', 'to', 'href'].includes(k)) target = v;
            else if (['title', 'aria-label'].includes(k)) title = v;
          }
          if (target) {
            if (target.startsWith('/')) addPath(target, title, 'js-ast');
            else if (/^https?:\/\//iu.test(target)) addUrl(target, title, 'js-ast');
          }
        },
        CallExpression(nodePath) {
          const callee = nodePath.node.callee;
          const propName = callee?.type === 'MemberExpression' ? keyOf(callee.property) : null;
          if (['push', 'replace', 'navigate', 'assign'].includes(propName) && nodePath.node.arguments.length >= 1) {
            const first = strOf(nodePath.node.arguments[0]);
            if (first?.startsWith('/')) addPath(first, '', 'js-ast');
            else if (first && /^https?:\/\//iu.test(first)) addUrl(first, '', 'js-ast');
          }
        },
        StringLiteral(nodePath) {
          const v = nodePath.node.value;
          if (/^https?:\/\//iu.test(v) && v.length <= 240) addUrl(v, '', 'js-ast');
        },
      });
    } catch { /* fall through to regex extractor */ }
  }

  // Fast regex pass (handles >256 KiB minified bundles and supplements AST).
  const slice = code.slice(0, 1024 * 1024);
  for (const m of slice.matchAll(/(?:\b(?:path|to|href|route|pathname|redirect|url)\s*[:=]\s*["'])(\/[A-Za-z0-9/_:-]{1,140})["']/gu)) {
    addPath(m[1], '', 'js-regex');
  }
  for (const m of slice.matchAll(/["'](https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/[^"'\s\\<>]{0,180})?)["']/gu)) {
    addUrl(m[1], '', 'js-regex');
  }

  return [...found.values()];
}

/** Extract entry routes, server subdomains, and search templates from an OpenAPI / Swagger JSON or YAML document. */
export function extractOpenApiRoutes(text, origin, site) {
  let doc;
  const raw = String(text ?? '').slice(0, 1024 * 1024);
  try { doc = JSON.parse(raw); } catch {
    try { doc = yaml.load(raw); } catch { return []; }
  }
  if (!doc || typeof doc !== 'object' || !doc.paths || typeof doc.paths !== 'object') return [];
  const results = [];
  const seen = new Set();

  // Base server origin (OpenAPI 3 servers[] or Swagger 2 host/basePath).
  // Per Row 20 amendment: API paths (/api/..., /graphql) are NEVER emitted as page entries;
  // only subdomain hosts derived from servers[] and non-API page routes / search templates are emitted.
  const bases = [];
  if (Array.isArray(doc.servers)) {
    for (const s of doc.servers) {
      if (typeof s?.url === 'string' && !s.url.includes('{')) {
        const abs = resolveSafe(s.url, origin);
        if (abs && sameSite(abs, site)) bases.push(new URL(abs).origin);
      }
    }
  } else if (typeof doc.host === 'string' && doc.host) {
    const abs = resolveSafe(`https://${doc.host}`, origin);
    if (abs && sameSite(abs, site)) bases.push(new URL(abs).origin);
  }
  const primaryBase = bases[0] ?? new URL(origin).origin;
  const originHost = new URL(origin).hostname;
  for (const base of [...new Set(bases)]) {
    // Emit discovered non-root subdomain origins (not API paths).
    if (new URL(base).hostname !== originHost) {
      const item = makeItem(`${base}/`, { site, words: new URL(base).hostname.split('.')[0], evidence: 'openapi-host' });
      if (item && !seen.has(item.url)) { seen.add(item.url); results.push(item); }
    }
  }

  for (const [rawPath, methods] of Object.entries(doc.paths).slice(0, 300)) {
    if (!methods || typeof methods !== 'object') continue;
    const getOp = methods.get;
    if (!getOp || typeof getOp !== 'object') continue;
    // Row 20 amendment: OpenAPI JSON/REST paths are NEVER emitted as page entries;
    // only endpoints explicitly declaring `text/html` responses (or non-API HTML page specs) qualify.
    const resp200 = getOp.responses?.['200'] ?? getOp.responses?.[200];
    const producesHtml = Boolean(resp200?.content && Object.keys(resp200.content).some(ct => /text\/html/iu.test(ct)))
      || (Array.isArray(getOp.produces) && getOp.produces.some(ct => /text\/html/iu.test(ct)));
    const isApiHost = /^api\./iu.test(new URL(primaryBase).hostname);
    if (!producesHtml || isApiHost) continue;
    const summary = typeof getOp.summary === 'string' ? getOp.summary : typeof getOp.operationId === 'string' ? getOp.operationId : '';
    const clean = normalizeRoutePath(rawPath);
    if (!clean) continue;

    // Detect HTML GET page search endpoint with query parameter -> search template.
    const params = [...(Array.isArray(methods.parameters) ? methods.parameters : []), ...(Array.isArray(getOp.parameters) ? getOp.parameters : [])];
    const searchParam = params.find(p => p?.in === 'query' && typeof p.name === 'string' && SEARCH_PARAM.test(p.name));
    if (searchParam && (/search|find|lookup|query/iu.test(clean) || /search|find/iu.test(summary))) {
      const tpl = searchPattern(`${primaryBase}${clean}?${encodeURIComponent(searchParam.name)}={words}`);
      if (tpl && tpl.site === site && !seen.has(tpl.search)) {
        seen.add(tpl.search);
        results.push({ search: tpl.search, from: 'app', evidence: 'openapi-search' });
      }
    }

    const kind = kindOfWords(`${summary} ${clean.replace(/[-_/]+/gu, ' ')}`);
    const depth = clean.split('/').filter(Boolean).length;
    if (kind || depth <= 1) {
      const item = makeItem(`${primaryBase}${clean}`, { site, words: summary || appPathWords(`${primaryBase}${clean}`), kind, evidence: 'openapi' });
      if (item && !seen.has(item.url)) { seen.add(item.url); results.push(item); }
    }
  }
  return results;
}

/**
 * Passive observer over the runtime's network journal & navigation history (`from: 'app'`, zero extra requests).
 * - Auto-learns a site's search URL template from a typed search navigation or search XHR.
 * - Captures redirects (including third-party ordering/booking redirects) and live subdomains/entry endpoints.
 */
export function extractTrafficInsights(journalEntries = [], { site, lastSearchText = '', visitedUrls = [], redirects = [] } = {}) {
  const results = [];
  const seen = new Set();
  const queryNorm = typeof lastSearchText === 'string' ? lastSearchText.trim().toLowerCase() : '';

  const tryLearnSearch = (rawUrl, { isDocument = true } = {}) => {
    // Row 21 amendment: an XHR or API URL is NEVER learned as a page search pattern,
    // and the learned pattern NEVER retains the typed words.
    if (!isDocument || queryNorm.length < 2 || typeof rawUrl !== 'string') return;
    let parsed;
    try { parsed = new URL(rawUrl); } catch { return; }
    if (!sameSite(parsed.href, site) || API_PATH.test(parsed.pathname)) return;
    for (const [k, v] of parsed.searchParams.entries()) {
      if (v.trim().toLowerCase() === queryNorm && (SEARCH_PARAM.test(k) || /search|find|results|catalog|shop|menu/iu.test(parsed.pathname))) {
        const clone = new URL(parsed.href);
        clone.search = '';
        clone.hash = '';
        const template = `${clone.href}?${encodeURIComponent(k)}={words}`;
        if (template.toLowerCase().includes(queryNorm)) return;
        const checked = searchPattern(template);
        if (checked && checked.site === site && !seen.has(checked.search)) {
          seen.add(checked.search);
          results.push({ search: checked.search, from: 'app', evidence: 'traffic-search' });
        }
        return;
      }
    }
    // Path-based search: /search/pepperoni%20pizza
    const segs = parsed.pathname.split('/');
    for (let i = 1; i < segs.length; i += 1) {
      let dec = '';
      try { dec = decodeURIComponent(segs[i]).trim().toLowerCase(); } catch { continue; }
      if (dec === queryNorm && /search|find|lookup|query/iu.test(segs[i - 1] ?? '')) {
        const replaced = [...segs];
        replaced[i] = '{words}';
        const template = `${parsed.origin}${replaced.join('/')}`;
        if (template.toLowerCase().includes(queryNorm)) return;
        const checked = searchPattern(template);
        if (checked && checked.site === site && !seen.has(checked.search)) {
          seen.add(checked.search);
          results.push({ search: checked.search, from: 'app', evidence: 'traffic-search' });
        }
        return;
      }
    }
  };

  for (const url of visitedUrls ?? []) tryLearnSearch(url, { isDocument: true });

  for (const redir of redirects ?? []) {
    if (!redir || typeof redir.from !== 'string' || typeof redir.to !== 'string') continue;
    const fromChecked = entryAddress(redir.from);
    const toChecked = entryAddress(redir.to);
    if (!fromChecked || !toChecked || fromChecked.url === toChecked.url) continue;
    if (fromChecked.site !== site) continue;
    const toOwn = toChecked.site === site;
    const toHost = new URL(toChecked.url).hostname.toLowerCase();
    if (!toOwn && isSocialOrTracker(toHost)) continue;
    const words = appPathWords(fromChecked.url) || appPathWords(toChecked.url);
    const kind = kindOfWords(`${words} ${toHost.split('.')[0]}`);
    const key = `${fromChecked.url}->${toChecked.url}`;
    if (!seen.has(key)) {
      seen.add(key);
      results.push({
        url: fromChecked.url,
        final: toChecked.url,
        words,
        from: 'app',
        ...(kind ? { kind } : {}),
        evidence: 'traffic-redirect',
      });
    }
  }

  for (const entry of Array.isArray(journalEntries) ? journalEntries.slice(0, 400) : []) {
    const rawUrl = entry?.url;
    if (typeof rawUrl !== 'string') continue;
    if (entry.status && (entry.status < 200 || entry.status >= 400)) continue;
    const isDoc = entry.resourceType === 'document' || /text\/html/iu.test(String(entry.contentType ?? ''));
    const isXhr = ['xhr', 'fetch'].includes(entry.resourceType) || /application\/json/iu.test(String(entry.contentType ?? ''));
    if (isDoc && !isXhr) tryLearnSearch(rawUrl, { isDocument: true });
    const checked = entryAddress(rawUrl);
    if (!checked || checked.site !== site) continue;
    const pathname = new URL(checked.url).pathname;
    if (ASSET_EXT.test(pathname) || NOISE_PATH.test(pathname) || API_PATH.test(pathname)) continue;
    if (!isDoc || isXhr) continue;
    const host = new URL(checked.url).hostname;
    const hostPrefix = host.split('.')[0];
    const kind = kindOfWords(appPathWords(checked.url)) ?? kindOfWords(hostPrefix);
    if (!seen.has(checked.url)) {
      seen.add(checked.url);
      results.push({
        url: checked.url,
        words: appPathWords(checked.url) || hostPrefix,
        from: 'app',
        ...(kind ? { kind } : {}),
        evidence: 'traffic-doc',
      });
    }
  }

  return results;
}
