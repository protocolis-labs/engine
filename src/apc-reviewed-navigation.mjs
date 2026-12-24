// Viewer-only navigation knowledge. Never a site-map source, a recipe or an action.
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync,
  unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { isHosted } from './apc-hosted.mjs';
import { knowledgeMemoryRoot } from './apc-knowledge.mjs';
import { resolveApcPaths } from './apc-paths.mjs';
import { loadEngineSettings } from './apc-settings.mjs';
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';

const MAX_HTML = 256 * 1024, MAX_ROUTES = 48, MAX_ORIGINS = 128, MAX_FILE = 1024 * 1024;
export const DRAFT_BODY_LIMIT = MAX_HTML * 2 + 1024; // JSON quotes and backslashes
const revision = () => randomBytes(16).toString('hex');
const validRev = rev => typeof rev === 'string' && /^[a-f0-9]{32}$/u.test(rev);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
class MapError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}
const invalid = () => new MapError(400, 'invalid_navigation', 'Expected public HTTPS navigation paths.');
const unavailable = () => new MapError(503, 'navigation_unavailable', 'Local navigation maps are unavailable.');

function publicOrigin(value) {
  if (typeof value !== 'string' || value.length > 260 || !/^https:\/\/[a-z0-9.-]+(?::[0-9]+)?$/u.test(value)) return false;
  let url;
  try { url = new URL(value); } catch { return false; }
  const labels = url.hostname.split('.');
  return value === url.origin && url.port !== '0' && labels.length >= 2 && /^[a-z]{2,24}$/u.test(labels.at(-1))
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label) && !label.startsWith('xn--'))
    && !/(?:^|\.)(?:localhost|local|internal|lan|home|corp|private|intranet|onion|arpa|nip\.io|sslip\.io|localtest\.me)$/u.test(url.hostname);
}

// Deliberately accept a subset, not general URLs. No escaping, identifiers, extensions,
// query/fragment, scheme-relative references or normalization of an unsafe tail.
const sensitive = /auth|token|secret|password|passwd|passcode|credential|session|cookie|signin|signout|signup|login|logout|account|profile|private|checkout|billing|payment|apikey|accesskey|passkey|challenge|oneuse|onetime|twofactor|invitation|invite|magiclink|verify|verification|reset|recover|callback|redirect|confirm|activate|unsubscribe|register|admin|dashboard|delete|remove|upload|download|webhook|graphql/u;
const reserved = /^(?:api|rpc|sso|pass|pwd|authn|login|logon|logout|sign|connect|continue|validate|validation|approve|approval|join|exchange|authorize|authorization|assertion|redeem|share|shared|state|link|links|return|next|redirect|action|execute|run|saml|oidc|otp|pin|mfa|key|keys|code|access|user|users|me|my|email|mail|id|uid|sid|ticket|nonce|jwt|bearer|hash|signature|cart|pay|order|orders|team|internal)$/u;
function publicPath(route) {
  if (route === '/') return true;
  if (typeof route !== 'string' || route.length > 128 || !/^\/[a-z-]+(?:\/[a-z-]+){0,4}\/?$/u.test(route)) return false;
  const words = route.replace(/\/$/u, '').slice(1).split(/[/-]/u);
  return words.every(word => /^[a-z]{1,16}$/u.test(word) && !reserved.test(word)) && !sensitive.test(words.join(''));
}
const validRoutes = routes => Array.isArray(routes) && routes.length > 0 && routes.length <= MAX_ROUTES
  && routes.every(publicPath) && new Set(routes).size === routes.length;

async function extract(origin, html) {
  if (typeof html !== 'string') throw invalid();
  if (Buffer.byteLength(html) > MAX_HTML) throw new MapError(413, 'body_too_large', 'HTML exceeds 256 KiB.');
  // Bound tree construction too. parse5 has no network, browsing or script execution.
  if (html.split('<').length > 8193 || /<[^<>]{16384}/u.test(html)) throw invalid();
  const { parse } = await import('parse5');
  const pending = [parse(html)], paths = new Set();
  const checkSource = value => {
    let source;
    try { source = new URL(value, origin); } catch { throw invalid(); }
    if (source.origin !== origin || source.username || source.password) throw invalid();
  };
  while (pending.length) {
    const node = pending.pop();
    if (node.nodeName === '#comment') {
      const saved = /^\s*saved from url=\(\d+\)(\S+)/iu.exec(node.data);
      if (saved) checkSource(saved[1]);
    }
    if (node.tagName) {
      if (node.namespaceURI !== 'http://www.w3.org/1999/xhtml' || ['template', 'script', 'style', 'noscript', 'iframe', 'object'].includes(node.tagName)) continue;
      const attr = name => node.attrs.find(a => a.name === name)?.value;
      const href = attr('href');
      if (node.tagName === 'base' && href !== undefined && href !== origin && href !== `${origin}/`) throw invalid();
      if (node.tagName === 'link' && attr('rel')?.toLowerCase().split(/\s+/u).includes('canonical')) {
        checkSource(href);
      }
      if (node.tagName === 'meta' && attr('property')?.toLowerCase() === 'og:url') checkSource(attr('content'));
      if (node.tagName === 'a' && href && attr('download') === undefined) {
        const route = href === origin ? '/' : href.startsWith(`${origin}/`) ? href.slice(origin.length) : href;
        if (paths.size < MAX_ROUTES && publicPath(route)) paths.add(route);
      }
    }
    for (let i = (node.childNodes?.length ?? 0) - 1; i >= 0; i--) pending.push(node.childNodes[i]);
  }
  if (!paths.size) throw invalid();
  return [...paths];
}

function directory(env, create = false) {
  if (isHosted() || env.APC_HOSTED !== undefined || !process.getuid || !constants.O_NOFOLLOW) throw unavailable();
  const settings = loadEngineSettings({ env });
  if (settings.engine.apcCloud?.use === 'cloud') throw unavailable();
  const stateRoot = resolveApcPaths({ env, settings }).engineStateRoot;
  const root = knowledgeMemoryRoot({ stateRoot, env, settings });
  if (!root || !path.isAbsolute(root) || path.resolve(root) !== root || root === path.parse(root).root) throw unavailable();
  const uid = process.getuid();
  let current = path.parse(root).root;
  for (const part of path.relative(current, root).split(path.sep)) {
    current = path.join(current, part);
    let info = lstatSync(current, { throwIfNoEntry:false });
    if (!info) {
      // An absent private state root is an empty inventory. Drafts and GET
      // never initialize it; the first explicit save does, one component at a time.
      if (!create) return null;
      try { mkdirSync(current, {mode:0o700}); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      info = lstatSync(current);
    }
    if (!info.isDirectory() || (info.uid !== uid && info.uid !== 0)
      || ((info.mode & 0o022) && !(info.mode & 0o1000))) throw unavailable();
    if (current === root && (info.uid !== uid || (info.mode & 0o722) !== 0o700)) throw unavailable();
  }
  const dir = path.join(root, 'reviewed-navigation');
  if (create) {
    try { mkdirSync(dir, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  const info = lstatSync(dir, { throwIfNoEntry: false });
  if (!info && !create) return null;
  if (!info?.isDirectory() || info.uid !== uid || (info.mode & 0o777) !== 0o700) throw unavailable();
  return dir;
}

function readMaps(dir) {
  const maps = new Map();
  if (dir === null) return maps;
  const file = path.join(dir, 'maps.json');
  const info = lstatSync(file, { throwIfNoEntry: false });
  if (!info) return maps;
  if (!info.isFile()) throw unavailable();
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600 || stat.size > MAX_FILE) throw unavailable();
    const bytes = Buffer.alloc(stat.size + 1);
    if (readSync(fd, bytes) !== stat.size) throw unavailable();
    const items = JSON.parse(bytes.toString('utf8', 0, stat.size));
    if (!Array.isArray(items) || items.length > MAX_ORIGINS) throw unavailable();
    for (const row of items) {
      if (!exact(row, ['origin', 'routes', 'rev']) || !publicOrigin(row.origin) || maps.has(row.origin)
        || !validRoutes(row.routes) || !validRev(row.rev)) throw unavailable();
      maps.set(row.origin, { routes: row.routes, rev: row.rev });
    }
    return maps;
  } finally { closeSync(fd); }
}

// Only one writer across viewer processes. No backup of deleted navigation.
function update(env, { origin, routes, rev }) {
  const dir = directory(env, true), lock = path.join(dir, '.writing');
  const busy = () => new MapError(409, 'navigation_busy', 'Refresh site profiles before saving.');
  let release;
  try { release = acquireVaultFileLock(lock, busy); }
  catch (error) { if (error.code === 'navigation_busy') throw busy(); throw error; }
  try {
    const maps = readMaps(dir);
    if ((maps.get(origin)?.rev ?? null) !== rev) throw new MapError(409, 'navigation_changed', 'Refresh site profiles before saving.');
    if (routes) maps.set(origin, { routes, rev: revision() });
    else maps.delete(origin);
    const text = JSON.stringify([...maps].map(([origin, record]) => ({ origin, ...record })));
    if (maps.size > MAX_ORIGINS || Buffer.byteLength(text) > MAX_FILE) throw unavailable();
    const tmp = path.join(dir, '.next');
    try { unlinkSync(tmp); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    try {
      writeFileSync(tmp, text, { flag: 'wx', mode: 0o600, flush: true });
      renameSync(tmp, path.join(dir, 'maps.json'));
      if (process.platform === 'win32') return;
      const fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try { fsyncSync(fd); } finally { closeSync(fd); }
    } finally { try { unlinkSync(tmp); } catch { /* renamed or not created */ } }
  } finally { release(); }
}

export function reviewedNavigation(env) {
  try { return readMaps(directory(env)); } catch { return null; }
}

export async function reviewNavigation(env, method, input) {
  try {
    if (!publicOrigin(input?.origin)) throw invalid();
    const { origin } = input;
    if (method === 'POST') {
      if (!exact(input, ['origin', 'html'])) throw invalid();
      const maps = readMaps(directory(env));
      return { ok: true, origin, routes: await extract(origin, input.html), rev: maps.get(origin)?.rev ?? null };
    }
    if (method === 'PUT') {
      if (!exact(input, ['origin', 'routes', 'rev']) || !validRoutes(input.routes) || !(input.rev === null || validRev(input.rev))) throw invalid();
    } else if (method !== 'DELETE' || !exact(input, ['origin', 'rev']) || !validRev(input.rev)) throw invalid();
    update(env, input);
    return { ok: true };
  } catch (error) { throw error instanceof MapError ? error : unavailable(); }
}
