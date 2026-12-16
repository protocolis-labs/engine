import { createHash, randomUUID } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { brotliDecompressSync, gunzipSync, inflateSync, zstdDecompressSync } from 'node:zlib';

import { Parser } from 'htmlparser2';
import { CookieJar } from 'tough-cookie';
import * as undici from 'undici';
const { Agent, request } = undici;
import { readProxySettings } from './apc-settings.mjs';
import { loadProxyConfiguration, connectProxySocket, proxyBypasses } from './apc-proxy.mjs';
import { isPublicIpv4, isPublicIpv6 } from './pure/public-address.mjs';

import { canonicalJson } from './canonical-json.mjs';
import { isApplicationMitigationChallenge } from './application-response-challenge.mjs';
import { compatiblePublicTransportAvailable, requestCompatiblePublicTransport,
  COMPATIBLE_PUBLIC_NAVIGATION_HEADERS, materializeCompatiblePublicRequest } from './public-compatible-transport.mjs';

const USER_AGENT = 'APC-Compiler/0.8 (+bounded public fetch)';
const DEFAULT_PUBLIC_REQUEST_HEADERS = Object.freeze({
  accept: 'text/html, application/xhtml+xml;q=0.9, text/plain;q=0.4, */*;q=0.1',
  'accept-encoding': 'gzip, deflate, br',
  'user-agent': USER_AGENT,
});
const MAX_REDIRECTS = 4;
const MAX_COMPRESSED_BYTES = 4 * 1024 * 1024;
const MAX_DECODED_BYTES = 16 * 1024 * 1024;
const MAX_HEADER_BYTES = 32 * 1024;
const MAX_RESPONSE_TEXT = 2 * 1024 * 1024;
const MAX_PINNED_DISPATCHERS = 32;
const ALLOWED_RESPONSE_HEADERS = new Set([
  'cache-control',
  'content-encoding',
  'content-length',
  'content-type',
  'etag',
  'last-modified',
  'location',
  'referrer-policy',
  'vary',
]);
const REFERRER_POLICIES = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]);
const INTERACTIVE_INPUT_TYPES = new Set([
  'date', 'datetime-local', 'email', 'month', 'number', 'search', 'tel', 'text', 'time', 'url', 'week',
]);
const FORBIDDEN_INPUT_TYPES = new Set(['file', 'password']);
const EFFECT_WORDS = new Set([
  'book', 'buy', 'cancel', 'contact', 'create', 'delete', 'email', 'message', 'order', 'pay', 'purchase',
  'register', 'remove', 'reserve', 'save', 'send', 'submit', 'subscribe', 'unsubscribe', 'update', 'upload',
]);
const QUERY_WORDS = new Set([
  'calculate', 'calculation', 'calculator', 'check', 'compare', 'estimate', 'estimates', 'forecast',
  'lookup', 'quote', 'quotes', 'rate', 'rates', 'search',
]);
const MAX_VALIDATOR_BYTES = 1_024;

export class PublicInteractionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PublicInteractionError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function boundedValidator(value, name) {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string' || value.length === 0
    || Buffer.byteLength(value, 'utf8') > MAX_VALIDATOR_BYTES
    || /[\r\n]/u.test(value)) {
    throw new PublicInteractionError('public_conditional_validator_invalid', `${name} validator is invalid`);
  }
  return value;
}

export function compilePublicConditionalValidation(value = null) {
  if (value === null || value === undefined) return null;
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new PublicInteractionError('public_conditional_validator_invalid', 'conditional validation must be an object');
  }
  const keys = Object.keys(value);
  if (keys.some(key => !['url', 'etag', 'lastModified'].includes(key))) {
    throw new PublicInteractionError('public_conditional_validator_invalid', 'conditional validation contains an unsupported field');
  }
  const target = canonicalPublicUrl(value.url);
  const etag = boundedValidator(value.etag, 'ETag');
  const lastModified = boundedValidator(value.lastModified, 'Last-Modified');
  if (etag && !/^(?:W\/)?"[!#-~\u0080-\u00ff]*"$/u.test(etag)) {
    throw new PublicInteractionError('public_conditional_validator_invalid', 'ETag validator syntax is invalid');
  }
  if (!etag && !lastModified) {
    throw new PublicInteractionError('public_conditional_validator_invalid', 'conditional validation requires ETag or Last-Modified');
  }
  return {
    url: target.href,
    etag,
    lastModified: etag ? null : lastModified,
  };
}

function normalizeWords(value) {
  return String(value ?? '')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/gu, '')
    .split(/[^a-z0-9]+/u)
    .filter(word => word.length > 1);
}

function overlapCount(left, right) {
  const wanted = new Set(normalizeWords(left));
  return new Set(normalizeWords(right).filter(word => wanted.has(word))).size;
}

function hasEffectWords(value) {
  return normalizeWords(value).some(word => EFFECT_WORDS.has(word));
}

export function classifyPublicInteractionSemantics(value) {
  const normalized = [...new Set(normalizeWords(value))].sort();
  return {
    querySignals: normalized.filter(word => QUERY_WORDS.has(word)),
    consequenceSignals: normalized.filter(word => EFFECT_WORDS.has(word)),
  };
}

function hasAuthorityParameter(name) {
  return /(?:^|[_-])(?:auth|csrf|xsrf|nonce|otp|secret|signature|token|key)(?:$|[_-])/iu.test(String(name));
}

function canonicalHttpsContextUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new PublicInteractionError('public_url_invalid', 'public interaction URL is invalid');
  }
  if (url.protocol !== 'https:') {
    throw new PublicInteractionError('public_https_required', 'public interaction permits HTTPS only');
  }
  if (url.username || url.password || url.hash) {
    throw new PublicInteractionError('public_url_authority_invalid', 'userinfo and URL fragments are forbidden');
  }
  return url;
}

function canonicalPublicUrl(input) {
  const url = canonicalHttpsContextUrl(input);
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  if (!hostname || isIP(hostname) !== 0 || !hostname.includes('.')
    || hostname === 'localhost' || hostname.endsWith('.localhost')
    || hostname.endsWith('.local') || hostname.endsWith('.internal')
    || hostname.endsWith('.home') || hostname.endsWith('.lan')) {
    throw new PublicInteractionError('public_hostname_forbidden', 'public interaction requires a public DNS hostname');
  }
  return url;
}

function isPublicAddress(record) {
  if (record.family === 4) return isPublicIpv4(record.address);
  if (record.family === 6) return isPublicIpv6(record.address);
  return false;
}

async function resolvePublicAddresses(target) {
  let records;
  try {
    records = await dnsLookup(target.hostname, { all: true, verbatim: true });
  } catch (error) {
    throw new PublicInteractionError('public_dns_failed', `public DNS resolution failed: ${error.code ?? error.message}`);
  }
  if (records.length === 0 || records.some(record => !isPublicAddress(record))) {
    throw new PublicInteractionError('public_dns_forbidden', 'DNS answers include a non-public address');
  }
  return records;
}

async function pinnedDispatcher(target, connectTimeoutMs, connections = 1, egressProxy = null) {
  const records = await resolvePublicAddresses(target);
  const expectedHostname = target.hostname.toLowerCase();
  const pinnedLookup = (hostname, options, callback) => {
    if (hostname.toLowerCase() !== expectedHostname) {
      callback(Object.assign(new Error('unexpected hostname in pinned connection'), { code: 'UWC_PIN_MISMATCH' }));
      return;
    }
    const family = typeof options === 'number' ? options : Number(options?.family ?? 0);
    const candidates = family === 4 || family === 6 ? records.filter(record => record.family === family) : records;
    if (candidates.length === 0) {
      callback(Object.assign(new Error('no pinned address for requested family'), { code: 'UWC_PIN_FAMILY_MISMATCH' }));
      return;
    }
    if (typeof options === 'object' && options?.all) callback(null, candidates);
    else callback(null, candidates[0].address, candidates[0].family);
  };
  const directOptions = { timeout: connectTimeoutMs, lookup: pinnedLookup };
  // Keep undici's existing TLS connector (including ALPN/session behavior).
  // Only supply its already-established TCP socket after the private hop.
  const tlsConnector = egressProxy && !proxyBypasses(egressProxy, expectedHostname)
    ? undici.buildConnector(directOptions) : null;
  const lifetime = tlsConnector === null ? null : new AbortController();
  const connect = tlsConnector === null ? directOptions : (options, callback) => {
    if (options.hostname.toLowerCase() !== expectedHostname) {
      callback(Object.assign(new Error('unexpected hostname in pinned connection'), { code: 'UWC_PIN_MISMATCH' }));
      return;
    }
    connectProxySocket(egressProxy, { host: records[0].address, hostname: expectedHostname,
      port: Number(target.port || 443), family: records[0].family, timeoutMs: connectTimeoutMs, signal: lifetime.signal })
      .then(socket => { try {
        if (lifetime.signal.aborted) { socket.destroy(); callback(new Error('proxy connection was cancelled')); return; }
        tlsConnector({ ...options, httpSocket: socket }, callback); }
        catch (error) { socket.destroy(); callback(error); } }, callback);
  };
  const dispatcher = new Agent({
    connect,
    maxHeaderSize: MAX_HEADER_BYTES,
    pipelining: 1,
    connections,
  });
  if (lifetime !== null && typeof dispatcher.destroy === 'function') {
    const destroy = dispatcher.destroy.bind(dispatcher);
    dispatcher.destroy = (...args) => { lifetime.abort(); return destroy(...args); };
  }
  return dispatcher;
}

export async function createPinnedPublicDispatcher(input, {
  connectTimeoutMs = 3_000,
  connections = 1,
  egressProxy = loadProxyConfiguration(readProxySettings()),
} = {}) {
  if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs <= 0 || connectTimeoutMs > 10_000) {
    throw new PublicInteractionError('public_connect_budget_invalid', 'public connection timeout is invalid');
  }
  if (!Number.isInteger(connections) || connections < 1 || connections > 2) {
    throw new PublicInteractionError('public_connection_budget_invalid', 'public connection count must be one or two');
  }
  const target = canonicalPublicUrl(input);
  return { target, dispatcher: await pinnedDispatcher(target, connectTimeoutMs, connections, egressProxy) };
}

function sanitizeHeaders(headers) {
  const sanitized = Object.fromEntries(Object.entries(headers)
    .filter(([name]) => ALLOWED_RESPONSE_HEADERS.has(name.toLowerCase()))
    .map(([name, value]) => [name.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value)]));
  // Preserve only the known enum; arbitrary mitigation-header text must not
  // become retained acquisition evidence or caller-visible diagnostics.
  if (isApplicationMitigationChallenge(headers)) sanitized['cf-mitigated'] = 'challenge';
  return sanitized;
}

function setCookieHeaders(headers) {
  const value = headers?.['set-cookie'];
  if (!value) return [];
  return (Array.isArray(value) ? value : [value]).filter(item => typeof item === 'string' && item.length > 0);
}

function effectiveReferrerPolicy(value) {
  const tokens = String(value ?? '').split(',').map(item => item.trim().toLowerCase()).filter(Boolean);
  const recognized = tokens.filter(item => REFERRER_POLICIES.has(item));
  return recognized.at(-1) ?? 'strict-origin-when-cross-origin';
}

function referrerForSameOrigin(entry, policy) {
  if (policy === 'no-referrer') return null;
  if (policy === 'origin' || policy === 'strict-origin') return `${entry.origin}/`;
  const stripped = new URL(entry.href);
  stripped.username = '';
  stripped.password = '';
  stripped.hash = '';
  return stripped.href;
}

function validateSourceFetchContract(value) {
  if (!value || value.schema !== 'apc-source-fetch-contract.v1'
    || value.credentialsMode !== 'same-origin'
    || value.requestMode !== 'cors'
    || value.referrer !== 'client'
    || value.referrerPolicy !== 'inherit'
    || !Array.isArray(value.unsupportedInitKeys)
    || value.unsupportedInitKeys.length !== 0) {
    throw new PublicInteractionError(
      'public_fetch_contract_unsupported',
      'public execution requires the bounded default same-origin Fetch contract',
    );
  }
  return {
    schema: value.schema,
    credentialsMode: value.credentialsMode,
    requestMode: value.requestMode,
    referrer: value.referrer,
    referrerPolicy: value.referrerPolicy,
    unsupportedInitKeys: [],
  };
}

export function compileSameOriginFetchEnvelope({
  entryUrl,
  targetUrl,
  sourceFetchContract,
  responseReferrerPolicy = null,
  anonymousCookieCount = 0,
  anonymousCookieHeaderSha256 = sha256(''),
} = {}) {
  // This is a pure same-origin header contract, not a destination-admission
  // policy. The selected transport validates and pins its own destinations;
  // PublicHttpsClient still applies public-DNS checks at its network boundary.
  const entry = canonicalHttpsContextUrl(entryUrl);
  const target = canonicalHttpsContextUrl(targetUrl);
  if (entry.origin !== target.origin) {
    throw new PublicInteractionError('public_fetch_context_cross_origin', 'public Fetch context requires one exact origin');
  }
  if (!Number.isInteger(anonymousCookieCount) || anonymousCookieCount < 0 || anonymousCookieCount > 128
    || !/^[a-f0-9]{64}$/u.test(anonymousCookieHeaderSha256)) {
    throw new PublicInteractionError('public_fetch_context_invalid', 'anonymous cookie evidence is invalid');
  }
  const source = validateSourceFetchContract(sourceFetchContract);
  const policy = effectiveReferrerPolicy(responseReferrerPolicy);
  const context = {
    schema: 'apc-public-fetch-envelope.v1',
    source,
    entryUrl: entry.href,
    targetUrl: target.href,
    responseReferrerPolicy: policy,
    originHeader: entry.origin,
    refererHeader: referrerForSameOrigin(entry, policy),
    fetchMetadata: {
      site: 'same-origin',
      mode: source.requestMode,
      destination: 'empty',
    },
    anonymousCookieState: {
      present: anonymousCookieCount > 0,
      count: anonymousCookieCount,
      headerSha256: anonymousCookieHeaderSha256,
    },
    userAgentPolicy: 'apc-public-fetch-v1',
    userAgentSha256: sha256(USER_AGENT),
  };
  return { ...context, contextSha256: sha256(canonicalJson(context)) };
}

function boundedDecode(bytes, encoding) {
  const options = { maxOutputLength: MAX_DECODED_BYTES };
  try {
    if (!encoding || encoding === 'identity') return bytes;
    if (encoding === 'gzip') return gunzipSync(bytes, options);
    if (encoding === 'deflate') return inflateSync(bytes, options);
    if (encoding === 'br') return brotliDecompressSync(bytes, options);
    if (encoding === 'zstd') return zstdDecompressSync(bytes, options);
  } catch (error) {
    const code = error?.code === 'ERR_BUFFER_TOO_LARGE' ? 'public_decoded_size_exceeded' : 'public_content_decode_failed';
    throw new PublicInteractionError(code, `public response decoding failed: ${error.message}`);
  }
  throw new PublicInteractionError('public_content_encoding_unsupported', `unsupported content-encoding: ${encoding}`);
}

async function requestOnce(target, {
  connectTimeoutMs,
  headerTimeoutMs,
  bodyTimeoutMs,
  method = 'GET',
  headers: requestHeaders = null,
  conditionalValidation = null,
  body: requestBody = null,
  cookieJar = null,
  dispatcher = null,
  compatibleNavigation = false,
  requestKind = 'document',
  egressProxy = null,
}) {
  const activeDispatcher = compatibleNavigation ? null : dispatcher ?? await pinnedDispatcher(target, connectTimeoutMs, 1, egressProxy);
  const ownsDispatcher = !compatibleNavigation && dispatcher === null;
  const started = performance.now();
  try {
    let response;
    try {
      const headers = requestHeaders ? { ...requestHeaders } : { ...DEFAULT_PUBLIC_REQUEST_HEADERS };
      if (cookieJar && !Object.hasOwn(headers, 'cookie')) {
        const cookie = await cookieJar.getCookieString(target, { sameSiteContext: 'strict' });
        if (cookie) headers.cookie = cookie;
      }
      if (conditionalValidation && target.href === conditionalValidation.url) {
        if (conditionalValidation.etag) headers['if-none-match'] = conditionalValidation.etag;
        else headers['if-modified-since'] = conditionalValidation.lastModified;
      }
      if (compatibleNavigation) {
        if (method !== 'GET' || requestBody !== null) throw new Error('navigation transport is GET-only');
        const addresses = (await resolvePublicAddresses(target)).map(record => record.address);
        const received = await requestCompatiblePublicTransport({ url: target.href, addresses,
          headers: Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
          requestKind, egressProxy,
          connectTimeoutMs, timeoutMs: Math.min(60000, connectTimeoutMs + headerTimeoutMs + bodyTimeoutMs) });
        const bytes = Buffer.from(received.bodyBase64, 'base64');
        if (bytes.length > MAX_COMPRESSED_BYTES) throw new Error('encoded response too large');
        response = { statusCode: received.status, headers: received.headers, body: [bytes] };
      } else response = await request(target, {
        dispatcher: activeDispatcher,
        method,
        maxRedirections: 0,
        headersTimeout: headerTimeoutMs,
        bodyTimeout: bodyTimeoutMs,
        maxResponseSize: MAX_COMPRESSED_BYTES,
        headers,
        body: requestBody,
      });
    } catch (error) {
      if (error instanceof PublicInteractionError) throw error;
      throw new PublicInteractionError('public_transport_failed', `public HTTPS request failed: ${error.code ?? error.message}`);
    }
    const headersAt = performance.now();
    if (cookieJar) {
      for (const cookie of setCookieHeaders(response.headers)) {
        try {
          await cookieJar.setCookie(cookie, target, { ignoreError: true });
        } catch {
          throw new PublicInteractionError('public_cookie_state_failed', 'anonymous response cookie state was invalid');
        }
      }
    }
    const chunks = [];
    let compressedBytes = 0;
    try {
      for await (const chunk of response.body) {
        compressedBytes += chunk.length;
        if (compressedBytes > MAX_COMPRESSED_BYTES) {
          throw new PublicInteractionError('public_compressed_size_exceeded', 'public response exceeded its compressed byte budget');
        }
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof PublicInteractionError) throw error;
      throw new PublicInteractionError('public_body_read_failed', `public response body failed: ${error.code ?? error.message}`);
    }
    const headers = sanitizeHeaders(response.headers);
    const compressed = Buffer.concat(chunks, compressedBytes);
    const decoded = boundedDecode(compressed, headers['content-encoding']?.trim().toLowerCase() ?? 'identity');
    if (decoded.length > MAX_DECODED_BYTES) {
      throw new PublicInteractionError('public_decoded_size_exceeded', 'public response exceeded its decoded byte budget');
    }
    const ended = performance.now();
    return {
      status: response.statusCode,
      headers,
      body: decoded,
      bodySha256: sha256(decoded),
      compressedBytes,
      decodedBytes: decoded.length,
      timingMs: {
        headers: Number((headersAt - started).toFixed(3)),
        body: Number((ended - headersAt).toFixed(3)),
      },
    };
  } finally {
    if (ownsDispatcher) await activeDispatcher.close();
  }
}

export class PublicHttpsClient {
  #egressProxy;
  constructor({
    connectTimeoutMs = 4_000,
    headerTimeoutMs = 8_000,
    bodyTimeoutMs = 12_000,
    cookieJar = null,
    reusePinnedConnections = true,
    acquisitionTransportProfile = 'native',
    egressProxy = loadProxyConfiguration(readProxySettings()),
  } = {}) {
    if (!['native', 'chrome136-curl-cffi-0.15.0'].includes(acquisitionTransportProfile)) {
      throw new PublicInteractionError('public_transport_profile_invalid', 'public acquisition transport profile is not supported');
    }
    Object.defineProperty(this, 'acquisitionTransportProfile', { value: acquisitionTransportProfile, enumerable: true });
    Object.defineProperty(this, 'acquisitionHeaders', { value: acquisitionTransportProfile === 'native'
      ? DEFAULT_PUBLIC_REQUEST_HEADERS : COMPATIBLE_PUBLIC_NAVIGATION_HEADERS, enumerable: true });
    if (typeof reusePinnedConnections !== 'boolean') {
      throw new PublicInteractionError(
        'public_connection_reuse_invalid',
        'public connection reuse must be a boolean',
      );
    }
    this.#egressProxy = egressProxy;
    this.timeouts = { connectTimeoutMs, headerTimeoutMs, bodyTimeoutMs };
    this.cookieJar = cookieJar ?? new CookieJar(undefined, {
      rejectPublicSuffixes: true,
      prefixSecurity: 'strict',
      allowSpecialUseDomain: false,
      allowSecureOnLocal: false,
    });
    this.reusePinnedConnections = reusePinnedConnections;
    this.acquisitionSessionDepth = 0;
    this.pinnedDispatchers = new Map();
    this.connectionReuse = {
      sessionsStarted: 0,
      sessionsEnded: 0,
      requests: 0,
      pooledRequests: 0,
      ephemeralRequests: 0,
      dispatchersCreated: 0,
      dispatcherHits: 0,
      dispatchersClosed: 0,
      dispatcherCloseFailures: 0,
      poolSaturationFallbacks: 0,
    };
    this.fetchContexts = new Map();
  }

  async #closePinnedDispatchers() {
    const dispatchers = [...this.pinnedDispatchers.values()];
    this.pinnedDispatchers.clear();
    await Promise.all(dispatchers.map(async dispatcher => {
      try {
        await dispatcher.close();
      } catch {
        this.connectionReuse.dispatcherCloseFailures += 1;
        await dispatcher.destroy().catch(() => {});
      } finally {
        this.connectionReuse.dispatchersClosed += 1;
      }
    }));
  }

  async #dispatcherFor(target) {
    this.connectionReuse.requests += 1;
    if (!this.reusePinnedConnections || this.acquisitionSessionDepth === 0) {
      this.connectionReuse.ephemeralRequests += 1;
      return null;
    }
    const key = target.origin;
    const current = this.pinnedDispatchers.get(key);
    if (current) {
      this.connectionReuse.pooledRequests += 1;
      this.connectionReuse.dispatcherHits += 1;
      return current;
    }
    if (this.pinnedDispatchers.size >= MAX_PINNED_DISPATCHERS) {
      this.connectionReuse.ephemeralRequests += 1;
      this.connectionReuse.poolSaturationFallbacks += 1;
      return null;
    }
    const created = await pinnedDispatcher(target, this.timeouts.connectTimeoutMs, 1, this.#egressProxy);
    const raced = this.pinnedDispatchers.get(key);
    if (raced) {
      await created.close();
      this.connectionReuse.dispatchersClosed += 1;
      this.connectionReuse.pooledRequests += 1;
      this.connectionReuse.dispatcherHits += 1;
      return raced;
    }
    this.pinnedDispatchers.set(key, created);
    this.connectionReuse.pooledRequests += 1;
    this.connectionReuse.dispatchersCreated += 1;
    return created;
  }

  beginCompilerAcquisitionSession() {
    if (this.acquisitionSessionDepth !== 0) {
      throw new PublicInteractionError(
        'public_acquisition_session_overlap_refused',
        'one public client cannot serve overlapping compiler acquisition sessions',
      );
    }
    this.acquisitionSessionDepth = 1;
    this.connectionReuse.sessionsStarted += 1;
    let ended = false;
    return async () => {
      if (ended) return;
      ended = true;
      this.acquisitionSessionDepth = 0;
      this.connectionReuse.sessionsEnded += 1;
      if (this.acquisitionSessionDepth === 0) await this.#closePinnedDispatchers();
    };
  }

  connectionReuseMetrics() {
    return {
      schema: 'apc-public-connection-reuse-metrics.v1',
      enabled: this.reusePinnedConnections,
      ...(this.acquisitionTransportProfile === 'native' ? {} : {
        enabled: false, transportProfile: this.acquisitionTransportProfile,
      }),
      ...this.connectionReuse,
      activeSessions: this.acquisitionSessionDepth,
      activeDispatchers: this.pinnedDispatchers.size,
      maximumPinnedDispatchers: MAX_PINNED_DISPATCHERS,
      requestOrdering: 'sequential',
      pipelining: false,
      cookieOrderingChanged: false,
      authority: false,
      dispatchAuthority: false,
    };
  }

  async get(input, {
    conditionalValidation = null,
    redirectPolicy = 'follow',
    locatorExposure = 'caller_input',
    requestKind = 'document',
    referrer = null,
  } = {}) {
    let target = canonicalPublicUrl(input);
    if (!['caller_input', 'public_static'].includes(locatorExposure)) {
      throw new PublicInteractionError(
        'public_locator_provenance_refused',
        'public acquisition requires caller or independently public locator provenance',
      );
    }
    if (!['follow', 'same-origin', 'refuse'].includes(redirectPolicy)) {
      throw new PublicInteractionError(
        'public_redirect_policy_invalid',
        'public acquisition redirect policy is invalid',
      );
    }
    const initialOrigin = target.origin;
    const conditional = compilePublicConditionalValidation(conditionalValidation);
    const redirects = [];
    for (let remaining = MAX_REDIRECTS; remaining >= 0; remaining -= 1) {
      const compatibleNavigation = this.acquisitionTransportProfile !== 'native';
      if (compatibleNavigation) {
        this.connectionReuse.requests += 1;
        this.connectionReuse.ephemeralRequests += 1;
      }
      const dispatcher = compatibleNavigation ? null : await this.#dispatcherFor(target);
      const requestProfile = compatibleNavigation
        ? materializeCompatiblePublicRequest({ url: target.href, requestKind, referrer }) : null;
      const response = await requestOnce(target, {
        ...this.timeouts,
        egressProxy: this.#egressProxy,
        cookieJar: this.cookieJar,
        conditionalValidation: conditional,
        dispatcher,
        compatibleNavigation,
        requestKind,
        headers: requestProfile?.headers ?? this.acquisitionHeaders,
      });
      const location = response.status >= 300 && response.status < 400 ? response.headers.location ?? null : null;
      if (!location) {
        return {
          ...response,
          schema: 'uwc-public-acquisition.v1',
          requestId: randomUUID(),
          finalUrl: target.href,
          redirects,
          requestCount: redirects.length + 1,
          credentialAccess: false,
          locatorExposure,
          bodyExposure: 'public_static',
        };
      }
      if (remaining === 0) throw new PublicInteractionError('public_redirect_limit_exceeded', 'public redirect limit exceeded');
      const next = canonicalPublicUrl(new URL(location, target).href);
      if (redirectPolicy === 'refuse'
        || (redirectPolicy === 'same-origin' && next.origin !== initialOrigin)) {
        throw new PublicInteractionError(
          redirectPolicy === 'refuse'
            ? 'public_redirect_refused' : 'public_cross_origin_redirect_refused',
          'public acquisition redirect was refused before following it',
        );
      }
      redirects.push({ from: target.href, to: next.href, status: response.status });
      target = next;
    }
    throw new PublicInteractionError('public_redirect_limit_exceeded', 'public redirect limit exceeded');
  }

  async describeAcquisitionRequestVariant(input, { requestKind = 'document', referrer = null } = {}) {
    const target = canonicalPublicUrl(input);
    const requestProfile = this.acquisitionTransportProfile === 'native' ? null
      : materializeCompatiblePublicRequest({ url: target.href, requestKind, referrer });
    const requestHeaders = requestProfile?.headers ?? this.acquisitionHeaders;
    const cookies = await this.cookieJar.getCookies(target, { sameSiteContext: 'strict' });
    const cookieHeader = await this.cookieJar.getCookieString(target, { sameSiteContext: 'strict' });
    const variant = {
      schema: 'apc-public-acquisition-request-variant.v1',
      method: 'GET',
      headers: {
        accept: requestHeaders.accept,
        acceptEncoding: requestHeaders['accept-encoding'],
        userAgentSha256: sha256(requestHeaders['user-agent']),
        cookieCount: cookies.length,
        cookieHeaderSha256: sha256(cookieHeader),
      },
      credentialAccess: false,
      ...(requestProfile ? { transportProfile: requestProfile.profile } : {}),
    };
    return { ...variant, requestVariantSha256: sha256(canonicalJson(variant)) };
  }

  async describeSameOriginRequestContext({
    entryUrl,
    targetUrl,
    sourceFetchContract,
    responseReferrerPolicy = null,
  } = {}) {
    const target = canonicalPublicUrl(targetUrl);
    const cookies = await this.cookieJar.getCookies(target, { sameSiteContext: 'strict' });
    const cookieHeader = await this.cookieJar.getCookieString(target, { sameSiteContext: 'strict' });
    const described = compileSameOriginFetchEnvelope({
      entryUrl,
      targetUrl,
      sourceFetchContract,
      responseReferrerPolicy,
      anonymousCookieCount: cookies.length,
      anonymousCookieHeaderSha256: sha256(cookieHeader),
    });
    const { contextSha256, ...context } = described;
    this.fetchContexts.set(contextSha256, {
      context,
      cookieHeader,
      targetUrl: described.targetUrl,
      consumed: false,
    });
    return described;
  }

  async postJson(input, body, { fetchContextSha256 = null } = {}) {
    const target = canonicalPublicUrl(input);
    if (!Buffer.isBuffer(body) || body.length === 0 || body.length > 256 * 1024) {
      throw new PublicInteractionError(
        'public_json_request_body_invalid',
        'public JSON request body must be a nonempty Buffer of at most 256 KiB',
      );
    }
    const snapshot = this.fetchContexts.get(fetchContextSha256);
    if (!snapshot || snapshot.consumed || snapshot.targetUrl !== target.href
      || sha256(canonicalJson(snapshot.context)) !== fetchContextSha256) {
      throw new PublicInteractionError(
        'public_fetch_context_invalid',
        'public JSON dispatch requires one current unconsumed Fetch context from this client',
      );
    }
    const currentCookieHeader = await this.cookieJar.getCookieString(target, { sameSiteContext: 'strict' });
    if (currentCookieHeader !== snapshot.cookieHeader
      || sha256(currentCookieHeader) !== snapshot.context.anonymousCookieState.headerSha256) {
      throw new PublicInteractionError('public_fetch_context_stale', 'anonymous cookie state changed after capability compilation');
    }
    snapshot.consumed = true;
    const headers = {
      accept: 'application/json',
      'accept-encoding': 'gzip, deflate, br',
      'content-type': 'application/json',
      origin: snapshot.context.originHeader,
      'sec-fetch-site': snapshot.context.fetchMetadata.site,
      'sec-fetch-mode': snapshot.context.fetchMetadata.mode,
      'sec-fetch-dest': snapshot.context.fetchMetadata.destination,
      'user-agent': USER_AGENT,
    };
    if (snapshot.context.refererHeader) headers.referer = snapshot.context.refererHeader;
    if (snapshot.cookieHeader) headers.cookie = snapshot.cookieHeader;
    const response = await requestOnce(target, {
      ...this.timeouts,
      egressProxy: this.#egressProxy,
      method: 'POST',
      body,
      headers,
      cookieJar: this.cookieJar,
    });
    return {
      schema: 'apc-public-json-response.v1',
      requestId: randomUUID(),
      finalUrl: target.href,
      redirects: [],
      requestCount: 1,
      requestMethod: 'POST',
      credentialAccess: false,
      userCredentialAccess: false,
      anonymousCookieStateUsed: snapshot.context.anonymousCookieState.present,
      fetchContextSha256,
      ...response,
    };
  }
}

// Select once, before acquisition or any warm evidence key is constructed.
// No runtime package installation, mid-flow fingerprint switch, or hidden retry.
export function createDefaultApplicationPublicClient() {
  return new PublicHttpsClient({ acquisitionTransportProfile: compatiblePublicTransportAvailable()
    ? 'chrome136-curl-cffi-0.15.0' : 'native' });
}

function extractForms(html, baseUrl) {
  const forms = [];
  let form = null;
  let label = null;
  let select = null;
  let option = null;
  let textarea = null;
  let button = null;
  let formTextBytes = 0;
  const parser = new Parser({
    onopentag(name, attributes) {
      const tag = name.toLowerCase();
      if (tag === 'form') {
        if (form) return;
        let action;
        try {
          action = new URL(attributes.action || baseUrl, baseUrl).href;
        } catch {
          action = null;
        }
        form = {
          action,
          actionExplicit: Boolean(attributes.action),
          method: String(attributes.method ?? 'get').toUpperCase(),
          attributes,
          controls: [],
          labels: new Map(),
          text: [],
          buttonText: [],
        };
        return;
      }
      if (!form) return;
      if (tag === 'label') {
        label = { for: attributes.for ?? null, text: [] };
      } else if (tag === 'input') {
        form.controls.push({
          tag,
          name: attributes.name ?? null,
          id: attributes.id ?? null,
          type: String(attributes.type ?? 'text').toLowerCase(),
          value: attributes.value ?? '',
          placeholder: attributes.placeholder ?? '',
          ariaLabel: attributes['aria-label'] ?? '',
          disabled: Object.hasOwn(attributes, 'disabled'),
          checked: Object.hasOwn(attributes, 'checked'),
          required: Object.hasOwn(attributes, 'required'),
          min: attributes.min ?? null,
          max: attributes.max ?? null,
          step: attributes.step ?? null,
          minLength: attributes.minlength ?? null,
          maxLength: attributes.maxlength ?? null,
          pattern: attributes.pattern ?? null,
        });
      } else if (tag === 'select') {
        select = {
          tag,
          name: attributes.name ?? null,
          id: attributes.id ?? null,
          type: 'select',
          value: '',
          placeholder: '',
          ariaLabel: attributes['aria-label'] ?? '',
          disabled: Object.hasOwn(attributes, 'disabled'),
          required: Object.hasOwn(attributes, 'required'),
          min: null,
          max: null,
          step: null,
          minLength: null,
          maxLength: null,
          pattern: null,
          options: [],
        };
        form.controls.push(select);
      } else if (tag === 'option' && select) {
        option = {
          value: attributes.value ?? null,
          selected: Object.hasOwn(attributes, 'selected'),
          disabled: Object.hasOwn(attributes, 'disabled'),
          text: [],
        };
      } else if (tag === 'textarea') {
        textarea = {
          tag,
          name: attributes.name ?? null,
          id: attributes.id ?? null,
          type: 'textarea',
          value: '',
          placeholder: attributes.placeholder ?? '',
          ariaLabel: attributes['aria-label'] ?? '',
          disabled: Object.hasOwn(attributes, 'disabled'),
          required: Object.hasOwn(attributes, 'required'),
          min: null,
          max: null,
          step: null,
          minLength: attributes.minlength ?? null,
          maxLength: attributes.maxlength ?? null,
          pattern: null,
          text: [],
        };
        form.controls.push(textarea);
      } else if (tag === 'button') {
        button = { text: [] };
      }
    },
    ontext(value) {
      if (!form) return;
      if (formTextBytes < 8192) {
        form.text.push(value);
        formTextBytes += value.length;
      }
      if (label) label.text.push(value);
      if (option) option.text.push(value);
      if (textarea) textarea.text.push(value);
      if (button) button.text.push(value);
    },
    onclosetag(name) {
      const tag = name.toLowerCase();
      if (!form) return;
      if (tag === 'label' && label) {
        if (label.for) form.labels.set(label.for, label.text.join(' ').trim());
        label = null;
      } else if (tag === 'option' && option && select) {
        select.options.push({
          value: option.value ?? option.text.join(' ').trim(),
          selected: option.selected,
          disabled: option.disabled,
          text: option.text.join(' ').trim(),
        });
        option = null;
      } else if (tag === 'select') {
        select = null;
      } else if (tag === 'textarea' && textarea) {
        textarea.value = textarea.text.join('');
        delete textarea.text;
        textarea = null;
      } else if (tag === 'button' && button) {
        form.buttonText.push(button.text.join(' ').trim());
        button = null;
      } else if (tag === 'form') {
        for (const control of form.controls) control.label = form.labels.get(control.id) ?? '';
        form.text = form.text.join(' ').replace(/\s+/gu, ' ').trim().slice(0, 8192);
        form.buttonText = form.buttonText.filter(Boolean).join(' ').slice(0, 1024);
        delete form.labels;
        forms.push(form);
        form = null;
        formTextBytes = 0;
        label = null;
        select = null;
        option = null;
        textarea = null;
        button = null;
      }
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  parser.write(html);
  parser.end();
  const unique = new Map();
  for (const item of forms) {
    const fingerprint = sha256(JSON.stringify({
      action: item.action,
      method: item.method,
      controls: item.controls.map(control => ({
        name: control.name,
        type: control.type,
        value: control.value,
        required: control.required,
        min: control.min,
        max: control.max,
        step: control.step,
        minLength: control.minLength,
        maxLength: control.maxLength,
        pattern: control.pattern,
        options: control.options?.filter(option => !option.disabled).map(option => option.value) ?? null,
      })),
    }));
    if (!unique.has(fingerprint)) unique.set(fingerprint, { ...item, fingerprint });
  }
  return [...unique.values()];
}

function controlDescriptor(control) {
  return [control.name, control.id, control.type, control.label, control.placeholder, control.ariaLabel]
    .filter(Boolean)
    .join(' ');
}

function formDescriptor(form) {
  let action = '';
  try {
    const parsed = new URL(form.action);
    action = `${parsed.hostname} ${parsed.pathname}`;
  } catch {}
  return [
    form.attributes.id,
    form.attributes.name,
    form.attributes['aria-label'],
    action,
    form.text,
    form.buttonText,
    ...form.controls.map(controlDescriptor),
  ].filter(Boolean).join(' ');
}

function formEffectDescriptor(form) {
  return [
    form.attributes.id,
    form.attributes.name,
    form.attributes['aria-label'],
    form.action,
    form.text,
    form.buttonText,
    ...form.controls.flatMap(control => [
      control.name,
      control.id,
      control.label,
      control.placeholder,
      control.ariaLabel,
    ]),
  ].filter(Boolean).join(' ');
}

function interactiveControls(form) {
  return form.controls.filter(control => control.name && !control.disabled
    && (INTERACTIVE_INPUT_TYPES.has(control.type) || control.type === 'textarea' || control.type === 'select'));
}

function bindArguments(form, typedArguments, intent) {
  const entries = Object.entries(typedArguments);
  if (entries.length === 0) throw new PublicInteractionError('public_arguments_required', 'public interaction requires at least one typed argument');
  const controls = interactiveControls(form);
  const claimed = new Set();
  const bindings = [];
  const positional = entries.filter(([name]) => /^arg\d+$/u.test(name))
    .sort(([left], [right]) => Number(left.slice(3)) - Number(right.slice(3)));
  const named = entries.filter(([name]) => !/^arg\d+$/u.test(name));

  for (const [argument, value] of named) {
    const exact = controls.filter(control => control.name === argument && !claimed.has(control));
    if (exact.length === 1) {
      claimed.add(exact[0]);
      bindings.push({ argument, value, control: exact[0] });
      continue;
    }
    const ranked = controls.filter(control => !claimed.has(control))
      .map(control => ({ control, score: overlapCount(argument, controlDescriptor(control)) }))
      .sort((left, right) => right.score - left.score);
    if (ranked.length === 0 || ranked[0].score === 0 || ranked[0].score === ranked[1]?.score) {
      throw new PublicInteractionError('public_argument_binding_ambiguous', `could not bind typed argument: ${argument}`);
    }
    claimed.add(ranked[0].control);
    bindings.push({ argument, value, control: ranked[0].control });
  }

  const remaining = controls.filter(control => !claimed.has(control));
  if (positional.length > remaining.length) {
    throw new PublicInteractionError('public_argument_binding_ambiguous', 'more positional arguments than interactive controls');
  }
  if (positional.length === 1 && remaining.length > 1) {
    const ranked = remaining.map(control => ({ control, score: overlapCount(intent, controlDescriptor(control)) }))
      .sort((left, right) => right.score - left.score);
    if (ranked[0].score === ranked[1]?.score) {
      throw new PublicInteractionError('public_argument_binding_ambiguous', 'positional argument maps to multiple controls');
    }
    claimed.add(ranked[0].control);
    bindings.push({ argument: positional[0][0], value: positional[0][1], control: ranked[0].control });
  } else {
    for (const [[argument, value], control] of positional.map((entry, index) => [entry, remaining[index]])) {
      claimed.add(control);
      bindings.push({ argument, value, control });
    }
  }
  return bindings;
}

function formCandidate(form, typedArguments, intent) {
  if (form.method !== 'GET' || !form.action) return null;
  if (form.controls.some(control => FORBIDDEN_INPUT_TYPES.has(control.type))) return null;
  if (hasEffectWords(intent) || hasEffectWords(formEffectDescriptor(form))) return null;
  if (form.controls.some(control => control.type === 'hidden' && hasAuthorityParameter(control.name))) return null;
  let action;
  try {
    action = canonicalPublicUrl(form.action);
  } catch {
    return null;
  }
  if ([...action.searchParams.keys()].some(hasAuthorityParameter)) return null;
  let bindings;
  try {
    bindings = bindArguments(form, typedArguments, intent);
  } catch {
    return null;
  }
  const descriptor = formDescriptor(form);
  const exactNames = bindings.filter(binding => binding.argument === binding.control.name).length;
  const score = overlapCount(intent, descriptor) * 4 + exactNames * 10
    + bindings.reduce((sum, binding) => sum + overlapCount(binding.argument, controlDescriptor(binding.control)), 0) * 3;
  return { form, action, bindings, score, descriptor };
}

function chooseForm(forms, typedArguments, intent) {
  const candidates = forms.map(form => formCandidate(form, typedArguments, intent)).filter(Boolean)
    .sort((left, right) => right.score - left.score || left.form.fingerprint.localeCompare(right.form.fingerprint));
  if (candidates.length === 0) {
    const hasPost = forms.some(form => form.method === 'POST');
    throw new PublicInteractionError(
      hasPost ? 'public_post_operation_unsupported' : 'public_get_form_unsupported',
      hasPost
        ? 'the selected public operation requires POST or JavaScript and is outside the public-read boundary'
        : 'no unambiguous native HTTPS GET form could bind the typed arguments',
    );
  }
  if (candidates[1] && candidates[0].score - candidates[1].score < 3) {
    throw new PublicInteractionError('public_form_selection_ambiguous', 'multiple native GET forms match the intent');
  }
  return candidates[0];
}

function defaultControlValues(form) {
  const values = [];
  for (const control of form.controls) {
    if (!control.name || control.disabled) continue;
    if (control.type === 'hidden') values.push([control.name, control.value]);
    else if ((control.type === 'checkbox' || control.type === 'radio') && control.checked) {
      values.push([control.name, control.value || 'on']);
    } else if (control.type === 'select') {
      const selected = control.options.find(option => option.selected && !option.disabled)
        ?? control.options.find(option => !option.disabled);
      if (selected) values.push([control.name, selected.value]);
    }
  }
  return values;
}

function buildRequest(candidate) {
  const target = new URL(candidate.action);
  for (const [name, value] of defaultControlValues(candidate.form)) target.searchParams.set(name, value);
  for (const binding of candidate.bindings) target.searchParams.set(binding.control.name, String(binding.value));
  if (target.href.length > 8192) throw new PublicInteractionError('public_request_url_too_large', 'compiled public GET URL exceeds 8192 characters');
  return target;
}

function summarizeHtml(body, typedArguments) {
  const title = [];
  const headings = [];
  const text = [];
  const attributeValues = [];
  let captureTitle = false;
  let captureHeading = null;
  let suppressed = 0;
  let responseTextBytes = 0;
  let attributeTextBytes = 0;
  const parser = new Parser({
    onopentag(name, attributes) {
      const tag = name.toLowerCase();
      if (tag === 'script' || tag === 'style' || tag === 'noscript') suppressed += 1;
      if (tag === 'title') captureTitle = true;
      if (tag === 'h1' || tag === 'h2') captureHeading = [];
      for (const key of ['value', 'content', 'aria-label', 'title']) {
        if (attributes[key] && attributeTextBytes < MAX_RESPONSE_TEXT) {
          attributeValues.push(attributes[key]);
          attributeTextBytes += attributes[key].length;
        }
      }
    },
    ontext(value) {
      if (suppressed === 0 && responseTextBytes < MAX_RESPONSE_TEXT) {
        text.push(value);
        responseTextBytes += value.length;
      }
      if (captureTitle) title.push(value);
      if (captureHeading) captureHeading.push(value);
    },
    onclosetag(name) {
      const tag = name.toLowerCase();
      if ((tag === 'script' || tag === 'style' || tag === 'noscript') && suppressed > 0) suppressed -= 1;
      if (tag === 'title') captureTitle = false;
      if ((tag === 'h1' || tag === 'h2') && captureHeading) {
        const value = captureHeading.join(' ').replace(/\s+/gu, ' ').trim();
        if (value && headings.length < 8) headings.push(value.slice(0, 240));
        captureHeading = null;
      }
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  parser.write(body.toString('utf8'));
  parser.end();
  const haystack = `${text.join(' ')} ${attributeValues.join(' ')}`.replace(/\s+/gu, ' ').toLowerCase();
  const echoedArguments = Object.entries(typedArguments)
    .filter(([, value]) => String(value).length >= 2 && haystack.includes(String(value).toLowerCase()))
    .map(([name]) => name);
  const normalizedTitle = title.join(' ').replace(/\s+/gu, ' ').trim().slice(0, 300) || null;
  const negativeHaystack = `${normalizedTitle ?? ''} ${headings.join(' ')}`.toLowerCase();
  const negativeIndicators = [
    'an error has occurred',
    'invalid search',
    'no results found',
    'not found',
    'unable to process',
    'something went wrong',
  ].filter(indicator => negativeHaystack.includes(indicator));
  return {
    title: normalizedTitle,
    headings,
    echoedArguments,
    negativeIndicators,
  };
}

function assertHtmlResponse(response, stage) {
  if (response.status < 200 || response.status >= 300) {
    throw new PublicInteractionError(`public_${stage}_status_unsupported`, `${stage} returned HTTP ${response.status}`);
  }
  const contentType = response.headers['content-type']?.toLowerCase() ?? '';
  if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
    throw new PublicInteractionError(`public_${stage}_content_type_invalid`, `${stage} response is not HTML`);
  }
}

export async function runPublicInteraction({ url, intent, arguments: typedArguments = {}, client = null } = {}) {
  const entryUrl = canonicalPublicUrl(url);
  if ([...entryUrl.searchParams.keys()].some(hasAuthorityParameter)) {
    throw new PublicInteractionError('public_capability_url_forbidden', 'public interaction refuses capability-bearing entry URLs');
  }
  if (!intent || typeof intent !== 'string' || Buffer.byteLength(intent, 'utf8') > 2048) {
    throw new PublicInteractionError('public_intent_invalid', 'public interaction intent must be 1-2048 UTF-8 bytes');
  }
  if (hasEffectWords(intent)) {
    throw new PublicInteractionError('public_effect_intent_forbidden', 'public interaction accepts read, search, forecast, estimate, and quote intents only');
  }
  if (!typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)) {
    throw new PublicInteractionError('public_arguments_invalid', 'public interaction arguments must be an object');
  }
  const activeClient = client ?? new PublicHttpsClient();
  const started = performance.now();
  const entry = await activeClient.get(entryUrl.href);
  assertHtmlResponse(entry, 'entry');
  const forms = extractForms(entry.body.toString('utf8'), entry.finalUrl);
  const candidate = chooseForm(forms, typedArguments, intent.trim());
  const requestUrl = buildRequest(candidate);
  const response = await activeClient.get(requestUrl.href);
  assertHtmlResponse(response, 'response');
  const summary = summarizeHtml(response.body, typedArguments);
  const bodyChanged = response.bodySha256 !== entry.bodySha256;
  const pathnameChanged = new URL(response.finalUrl).pathname !== new URL(entry.finalUrl).pathname;
  const requestPathname = requestUrl.pathname;
  const redirectPathChanged = response.redirects.some(redirect => new URL(redirect.to).pathname !== requestPathname);
  const verified = bodyChanged && summary.negativeIndicators.length === 0
    && (summary.echoedArguments.length > 0 || redirectPathChanged);
  const capabilityInput = {
    entrySha256: entry.bodySha256,
    formFingerprint: candidate.form.fingerprint,
    method: 'GET',
    requestUrl: requestUrl.href,
    bindings: candidate.bindings.map(binding => ({ argument: binding.argument, controlName: binding.control.name })),
  };
  return {
    schema: 'uwc-public-interaction.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    maturity: 'research-preview',
    status: verified ? 'verified_response' : 'unsupported',
    reasonCode: verified
      ? null
      : summary.negativeIndicators.length > 0 ? 'public_response_negative' : 'public_response_not_input_dependent',
    durationMs: Number((performance.now() - started).toFixed(3)),
    input: {
      url: entryUrl.href,
      intent: intent.trim(),
      arguments: typedArguments,
    },
    compilation: {
      discoveredForms: forms.length,
      selectedFormFingerprint: candidate.form.fingerprint,
      selectedMethod: 'GET',
      selectedActionOrigin: candidate.action.origin,
      argumentBindings: candidate.bindings.map(binding => ({
        argument: binding.argument,
        controlName: binding.control.name,
        controlType: binding.control.type,
      })),
      capabilitySha256: sha256(JSON.stringify(capabilityInput)),
      targetSpecificAdapter: false,
    },
    dispatch: {
      dispatched: true,
      method: 'GET',
      requestUrl: requestUrl.href,
      requestCount: entry.requestCount + response.requestCount,
      redirects: response.redirects,
      credentialAccess: false,
      authorizationHeader: false,
      cookieHeader: false,
    },
    response: {
      status: response.status,
      finalUrl: response.finalUrl,
      contentType: response.headers['content-type'] ?? null,
      bodySha256: response.bodySha256,
      decodedBytes: response.decodedBytes,
      title: summary.title,
      headings: summary.headings,
    },
    verification: {
      status: verified ? 'verified_input_dependent_response' : 'not_verified',
      entryBodySha256: entry.bodySha256,
      responseBodyChanged: bodyChanged,
      responsePathChanged: pathnameChanged,
      responseRedirectPathChanged: redirectPathChanged,
      echoedArguments: summary.echoedArguments,
      negativeIndicators: summary.negativeIndicators,
    },
    targetCodeExecuted: false,
    credentialAccess: false,
    productionEffectAuthority: false,
    claimBoundary: verified
      ? 'Real credential-free HTTPS input-to-response interaction through compiler-derived native GET semantics. No page code, credentials, browser, POST, or mutation authority.'
      : 'A compiler-derived credential-free GET was issued, but the response was not independently verified as input-dependent. No successful interaction is claimed.',
  };
}

export {
  chooseForm as choosePublicForm,
  extractForms as extractPublicForms,
};
