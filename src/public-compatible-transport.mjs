import { readProxySettings } from './apc-settings.mjs';
import { loadProxyConfiguration, proxyBypasses } from './apc-proxy.mjs';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const PYTHON = fileURLToPath(new URL('../node_modules/.apc-public-transport/bin/python', import.meta.url));
const WORKER = fileURLToPath(new URL('./public-compatible-transport.py', import.meta.url));
const SITE_PACKAGES = fileURLToPath(new URL('../node_modules/.apc-public-transport/lib/python3.14/site-packages/', import.meta.url));
const MAX_OUTPUT = 6 * 1024 * 1024;
// Header order and TLS/HTTP2 profile are pinned to curl-impersonate v1.5.2
// (9607b22ccf6c440e560c5f8ad5292b8044bb6dd7), bin/curl_chrome136.
// These are standalone navigation headers, never an XHR/POST Fetch contract.
const DOCUMENT_HEADER_ENTRIES = Object.freeze([
  ['sec-ch-ua', '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"'],
  ['sec-ch-ua-mobile', '?0'], ['sec-ch-ua-platform', '"macOS"'], ['upgrade-insecure-requests', '1'],
  ['user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'],
  ['accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'],
  ['sec-fetch-site', 'none'], ['sec-fetch-mode', 'navigate'], ['sec-fetch-user', '?1'], ['sec-fetch-dest', 'document'],
  ['accept-encoding', 'gzip, deflate, br, zstd'], ['accept-language', 'en-US,en;q=0.9'], ['priority', 'u=0, i'],
]);
const SCRIPT_HEADER_ENTRIES = Object.freeze([
  ['sec-ch-ua', '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"'],
  ['sec-ch-ua-mobile', '?0'], ['sec-ch-ua-platform', '"macOS"'],
  ['user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'],
  ['accept', '*/*'], ['sec-fetch-site', null], ['sec-fetch-mode', 'no-cors'], ['sec-fetch-dest', 'script'],
  ['referer', null], ['accept-encoding', 'gzip, deflate, br, zstd'], ['accept-language', 'en-US,en;q=0.9'], ['priority', 'u=1'],
]);
const ASSET_HEADER_ENTRIES = Object.freeze([
  ['sec-ch-ua', '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"'],
  ['sec-ch-ua-mobile', '?0'], ['sec-ch-ua-platform', '"macOS"'],
  ['user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'],
  ['accept', '*/*'], ['sec-fetch-site', null], ['sec-fetch-mode', 'cors'], ['sec-fetch-dest', 'empty'],
  ['referer', null], ['accept-encoding', 'gzip, deflate, br, zstd'], ['accept-language', 'en-US,en;q=0.9'], ['priority', 'u=1'],
]);
const headersFrom = entries => Object.freeze(Object.fromEntries(entries.filter(([, value]) => value !== null)));
const linesFrom = entries => Object.freeze(entries.filter(([, value]) => value !== null).map(([name, value]) => `${name}: ${value}`));
// Compatibility alias for existing acquisition users. Its insertion order is
// now deliberately declared above, not incidental object construction order.
export const COMPATIBLE_PUBLIC_NAVIGATION_HEADERS = headersFrom(DOCUMENT_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_NAVIGATION_HEADER_LINES = linesFrom(DOCUMENT_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_SCRIPT_HEADERS = headersFrom(SCRIPT_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_SCRIPT_HEADER_LINES = linesFrom(SCRIPT_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_ASSET_HEADERS = headersFrom(ASSET_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_ASSET_HEADER_LINES = linesFrom(ASSET_HEADER_ENTRIES);
export const COMPATIBLE_PUBLIC_NAVIGATION_PROFILE = Object.freeze({
  schema: 'apc-public-navigation-transport.v1', id: 'chrome136-curl-cffi-0.15.0',
  curlCffiCommit: '0e219c43701f955436ef4a20486a7237a417dbc6',
  curlImpersonateCommit: '9607b22ccf6c440e560c5f8ad5292b8044bb6dd7',
  headers: COMPATIBLE_PUBLIC_NAVIGATION_HEADERS,
});
export const COMPATIBLE_PUBLIC_REQUEST_KIND_PROFILES = Object.freeze({
  document: Object.freeze({ ...COMPATIBLE_PUBLIC_NAVIGATION_PROFILE, requestKind: 'document',
    headerLines: COMPATIBLE_PUBLIC_NAVIGATION_HEADER_LINES }),
  // `referer` is intentionally absent from headerLines: a future caller must
  // bind its exact source URL before materializing this request kind.
  script: Object.freeze({ ...COMPATIBLE_PUBLIC_NAVIGATION_PROFILE, requestKind: 'script',
    headers: COMPATIBLE_PUBLIC_SCRIPT_HEADERS, headerLines: COMPATIBLE_PUBLIC_SCRIPT_HEADER_LINES,
    requiredDynamicHeaders: Object.freeze(['sec-fetch-site', 'referer']) }),
  asset: Object.freeze({ ...COMPATIBLE_PUBLIC_NAVIGATION_PROFILE, requestKind: 'asset',
    headers: COMPATIBLE_PUBLIC_ASSET_HEADERS, headerLines: COMPATIBLE_PUBLIC_ASSET_HEADER_LINES,
    requiredDynamicHeaders: Object.freeze(['sec-fetch-site', 'referer']) }),
});
const RUNTIME_FILES = Object.freeze([
  [PYTHON, '87d4df53fd91304be5bac391fb204643c36b7df2023c04a0953bcbc7d4fdf634', true],
  [WORKER, 'f278eecad505d344c4243d1f8b5528b3c1578d799b824c52f11f6f70a00215b7', false],
  [`${SITE_PACKAGES}curl_cffi/_wrapper.abi3.so`, 'dc2e951871d76f4809c333bbccc5b77e813822e1a20b63394b1e4a6d83286439', false],
  [`${SITE_PACKAGES}curl_cffi-0.15.0.dist-info/METADATA`, 'af262f34264e97de8120c236d77e19872456cbbb2bfb4fb139cd10fd37da53d0', false],
  [`${SITE_PACKAGES}certifi/cacert.pem`, '9cc2a774b5198dcff14d9be1e66091f538975d867ce029a96bce15a55dfd730f', false],
]);
const failure = () => Object.assign(new Error('fixed browser-compatible public transport failed'),
  { code: 'public_compatible_transport_failed' });

function digestFile(path, executable) {
  try {
    const resolved = realpathSync(path), stat = statSync(resolved);
    if (!stat.isFile() || executable && (stat.mode & 0o111) === 0) return null;
    return createHash('sha256').update(readFileSync(resolved)).digest('hex');
  } catch { return null; }
}

// This verifies selected local runtime artifacts only. It does not prove a
// complete Python dependency closure, target acceptance, or useful response.
export function compatiblePublicTransportReadiness() {
  for (const [path, expected, executable] of RUNTIME_FILES) {
    if (digestFile(path, executable) !== expected) {
      return Object.freeze({ schema: 'apc-compatible-public-transport-readiness.v1', ready: false,
        reasonCode: 'local_runtime_integrity_unavailable' });
    }
  }
  return Object.freeze({ schema: 'apc-compatible-public-transport-readiness.v1', ready: true,
    profile: COMPATIBLE_PUBLIC_NAVIGATION_PROFILE.id, dependency: 'curl-cffi-0.15.0' });
}

export function compatiblePublicTransportAvailable() { return compatiblePublicTransportReadiness().ready; }

const entriesForKind = kind => kind === 'document' ? DOCUMENT_HEADER_ENTRIES
  : kind === 'script' ? SCRIPT_HEADER_ENTRIES : kind === 'asset' ? ASSET_HEADER_ENTRIES : null;

function exactHttpsUrl(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  return url.protocol === 'https:' && !url.username && !url.password && !url.hash ? url : null;
}

function dynamicSourceContext(target, referrer) {
  const source = exactHttpsUrl(referrer);
  if (!source) return null;
  return {
    referer: source.origin === target.origin ? source.href : `${source.origin}/`,
    fetchSite: source.origin === target.origin ? 'same-origin' : 'cross-site',
  };
}

// This is the only profile materializer. Callers bind its complete profile
// object into their request variant; they cannot provide free-form headers.
export function materializeCompatiblePublicRequest({ url, requestKind = 'document', referrer = null } = {}) {
  const target = exactHttpsUrl(url), entries = entriesForKind(requestKind);
  if (!target || !entries || (requestKind === 'document' ? referrer !== null : referrer === null)) throw failure();
  const context = requestKind === 'document' ? null : dynamicSourceContext(target, referrer);
  if (requestKind !== 'document' && !context) throw failure();
  const headerLines = Object.freeze(entries.map(([name, value]) => {
    const resolved = value ?? (name === 'referer' ? context.referer : name === 'sec-fetch-site' ? context.fetchSite : null);
    if (typeof resolved !== 'string') throw failure();
    return `${name}: ${resolved}`;
  }));
  const headers = Object.freeze(Object.fromEntries(headerLines.map(line => {
    const index = line.indexOf(': '); return [line.slice(0, index), line.slice(index + 2)];
  })));
  const profile = Object.freeze({ ...COMPATIBLE_PUBLIC_REQUEST_KIND_PROFILES[requestKind], headers, headerLines,
    ...(context ? { referrer: context.referer, referrerPolicy: 'strict-origin-when-cross-origin' } : {}) });
  return Object.freeze({ headers, headerLines, profile });
}

function exactCompatibleHeaders(headers, requestKind) {
  const entries = entriesForKind(requestKind);
  if (!entries || !Array.isArray(headers) || headers.length < entries.length
    || headers.some(line => typeof line !== 'string' || /[\r\n]/u.test(line))) return false;
  const fixed = headers.slice(0, entries.length);
  for (let index = 0; index < entries.length; index += 1) {
    const [name, value] = entries[index], line = fixed[index];
    if (!line.startsWith(`${name}: `)) return false;
    const actual = line.slice(name.length + 2);
    if (value !== null && actual !== value) return false;
    if (value === null && name === 'sec-fetch-site' && !['same-origin', 'cross-site'].includes(actual)) return false;
    if (value === null && name === 'referer' && !exactHttpsUrl(actual)) return false;
  }
  const optional = headers.slice(entries.length);
  if (optional.length > 2 || new Set(optional.map(line => line.slice(0, line.indexOf(':')))).size !== optional.length) return false;
  return optional.every(line => /^(?:cookie|if-none-match|if-modified-since): [^\r\n]{1,32768}$/u.test(line));
}

// A local-only preflight for callers/tests. It performs no spawn, DNS, or
// request; a true result is still not a transport or target-success claim.
export function validateCompatiblePublicTransportRequest({ headers, requestKind = 'document' } = {}) {
  if (!exactCompatibleHeaders(headers, requestKind)) throw failure();
  const readiness = compatiblePublicTransportReadiness();
  if (!readiness.ready) throw failure();
  return readiness;
}

export async function requestCompatiblePublicTransport({ url, addresses, headers, requestKind = 'document', connectTimeoutMs, timeoutMs,
  egressProxy = loadProxyConfiguration(readProxySettings()) }) {
  validateCompatiblePublicTransportRequest({ headers, requestKind });
  const target = new URL(url);
  // The byte bridge loads only when a proxy carries this request: without one, the module graph is today's.
  const bridge = egressProxy && !proxyBypasses(egressProxy, target.hostname)
    ? await (await import('./apc-proxy-bridge.mjs')).startProxyByteBridge(egressProxy, { host: addresses[0], hostname: target.hostname,
      port: Number(target.port || 443), timeoutMs: connectTimeoutMs }) : null;
  const input = Buffer.from(JSON.stringify({ url, addresses, headers, requestKind, connectTimeoutMs, timeoutMs,
    ...(bridge ? { bridgePort: bridge.port } : {}) }));
  if (input.length > 256 * 1024) {
    input.fill(0); await bridge?.close(); throw failure();
  }
  try { return await new Promise((resolve, reject) => {
    const child = spawn(PYTHON, ['-I', '-B', WORKER], {
      stdio: ['pipe', 'pipe', 'ignore'], shell: false,
      env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
    });
    const chunks = [];
    let length = 0, failed = false;
    const abort = () => { failed = true; child.kill('SIGKILL'); };
    const timer = setTimeout(abort, timeoutMs + 2000);
    child.once('error', () => { failed = true; });
    child.stdin.on('error', abort);
    child.stdout.on('error', abort);
    child.stdout.on('data', chunk => {
      length += chunk.length;
      if (length > MAX_OUTPUT) { chunk.fill(0); abort(); } else chunks.push(chunk);
    });
    child.once('close', code => {
      clearTimeout(timer); input.fill(0);
      const output = Buffer.concat(chunks);
      for (const chunk of chunks) chunk.fill(0);
      try {
        if (failed || code !== 0) throw failure();
        const result = JSON.parse(output.toString('utf8'));
        if (result.schema !== 'apc-compatible-public-response.v1' || result.profile !== 'chrome136'
          || result.dependency !== 'curl-cffi-0.15.0' || !Number.isInteger(result.status)
          || result.status < 100 || result.status > 599 || typeof result.bodyBase64 !== 'string'
          || !result.headers || typeof result.headers !== 'object' || Array.isArray(result.headers)) throw failure();
        resolve(result);
      } catch { reject(failure()); }
      finally { output.fill(0); }
    });
    // Buffer remains owned until the write callback or terminal process close.
    child.stdin.end(input, () => input.fill(0));
  }); } finally { await bridge?.close(); }
}
