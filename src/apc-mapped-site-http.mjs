// Mapped sites: the engine's own HTTP for mapped sites. One exchange sends one request and, when the map allows,
// follows redirects, but only to origins the map declared; a redirect anywhere else is returned, never followed. The
// cookie jar lives here and in the runtime's encrypted session record; no cookie is ever handed to a caller.
import { Readable } from 'node:stream';
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib';
import { CookieJar } from 'tough-cookie';
import { request as undiciRequest } from 'undici';

/**
 * A plain HTTP client with fetch's shape: it sends exactly the headers it is given, nothing a browser fetch would add
 * (no sec-fetch-mode, no accept-language "*", no default accept). Only accept-encoding is added when the map sets
 * none, and the body is decoded. The plain transport is deliberately independent of browser fetch behavior.
 */
export function plainFetch({ dispatcher = undefined } = {}) {
  return async (url, init = {}) => {
    const headers = {};
    for (const [name, value] of new Headers(init.headers ?? {})) headers[name] = value;
    headers['accept-encoding'] ??= 'gzip, deflate, br';
    const response = await undiciRequest(url, { method: init.method ?? 'GET', headers, body: init.body ?? undefined,
      signal: init.signal ?? undefined, ...(dispatcher ? { dispatcher } : {}) });
    const raw = response.headers;
    const get = name => { const value = raw[name.toLowerCase()]; return value === undefined ? null : Array.isArray(value) ? value.join(', ') : String(value); };
    const setCookies = raw['set-cookie'] === undefined ? [] : [].concat(raw['set-cookie']).map(String);
    const encoding = (get('content-encoding') ?? '').toLowerCase().trim();
    let stream = response.body;
    if (encoding === 'gzip' || encoding === 'x-gzip') stream = stream.pipe(createGunzip());
    else if (encoding === 'deflate') stream = stream.pipe(createInflate());
    else if (encoding === 'br') stream = stream.pipe(createBrotliDecompress());
    return { status: response.statusCode, headers: { get, getSetCookie: () => setCookies }, body: Readable.toWeb(stream) };
  };
}

export class SiteTransportError extends Error {
  constructor(code, { sent = null, answered = false } = {}) {
    super(`site_transport_${code}`);
    this.name = 'SiteTransportError';
    this.code = code; // 'unavailable' (network, DNS, TLS, timeout) | 'aborted'
    // Whether the request may have reached the server: false only when it provably did not (DNS, refused, TLS).
    this.sent = sent;
    this.answered = answered; // the request itself was answered; what failed is a redirect after it
  }
}

const NOT_SENT_CODES = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN',
  'UND_ERR_CONNECT_TIMEOUT', 'ERR_SSL_WRONG_VERSION_NUMBER']);
function provablyNotSent(error) {
  for (let cause = error, depth = 0; cause && depth < 5; cause = cause.cause, depth += 1) {
    if (NOT_SENT_CODES.has(cause.code) || cause.neverConnected === true) return true;
  }
  return false;
}

export function createJar(serialized = null) {
  const options = { rejectPublicSuffixes: true, looseMode: true, allowSpecialUseDomain: true };
  if (serialized) {
    try { return CookieJar.deserializeSync(serialized); } catch { /* a damaged jar starts empty */ }
  }
  return new CookieJar(undefined, options);
}
export const serializeJar = jar => jar.serializeSync();
function liveCookies(jar, now) {
  return (jar.serializeSync()?.cookies ?? []).filter(cookie => !cookie.expires || cookie.expires === 'Infinity' || Date.parse(cookie.expires) > now);
}
export function jarHas(jar, name, host, now = Date.now()) {
  const wanted = String(host).toLowerCase().replace(/^\[|\]$/gu, '');
  return liveCookies(jar, now).some(cookie => cookie.key === name && (cookie.domain === wanted || (cookie.hostOnly !== true && wanted.endsWith(`.${cookie.domain}`))));
}
export function jarValue(jar, name, host, now = Date.now()) {
  const wanted = String(host).toLowerCase().replace(/^\[|\]$/gu, '');
  return liveCookies(jar, now).find(cookie => cookie.key === name && (cookie.domain === wanted || (cookie.hostOnly !== true && wanted.endsWith(`.${cookie.domain}`))))?.value ?? null;
}
/** Every cookie value long enough to mask reliably (8+), for masking outputs. */
export function cookieValues(jar, now = Date.now()) {
  return liveCookies(jar, now).filter(cookie => typeof cookie.value === 'string' && cookie.value.length >= 8).map(cookie => cookie.value);
}
/** Values a page script could never read (HttpOnly), which therefore never belong in any output. */
export function protectedCookieValues(jar, now = Date.now()) {
  return liveCookies(jar, now).filter(cookie => cookie.httpOnly && typeof cookie.value === 'string' && cookie.value.length >= 8).map(cookie => cookie.value);
}
export const jarCookieCount = (jar, now = Date.now()) => liveCookies(jar, now).length;
/** A serialized jar holding only the named cookies (T5: a remembered device), or null when none of them is there. */
export function keepCookies(serialized, names, now = Date.now()) {
  if (!serialized || !names?.length) return null;
  const store = { ...serialized, cookies: (serialized.cookies ?? []).filter(cookie => names.includes(cookie.key) && (!cookie.expires || cookie.expires === 'Infinity' || Date.parse(cookie.expires) > now)) };
  return store.cookies.length ? store : null;
}

async function readCapped(response, maxBytes) {
  if (!response.body) return { body: Buffer.alloc(0), truncated: false };
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
      try { await reader.cancel(); } catch { /* already closed */ }
      return { body: Buffer.concat(chunks).subarray(0, maxBytes), truncated: true };
    }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
  }
  return { body: Buffer.concat(chunks), truncated: false };
}
async function discard(response) {
  try { await response.body?.cancel(); } catch { /* nothing to read */ }
}

/**
 * Send `request` ({method, url: URL, headers: plain object, body: Buffer|string|null}) and follow up to `follow`
 * redirects inside `origins` (a Set of origins). Resolves to the last response:
 * { status, headers, url, location, body, truncated, hops, requests, bytes, redirectBlocked }.
 * Rejects only with SiteTransportError: no response arrived.
 */
import { wireFetch } from './apc-mapped-site-transport.mjs';
const defaultFetch = wireFetch();
export async function exchange({ fetchImpl = defaultFetch, jar, request, origins, follow = 0, timeoutMs = 30_000,
  maxBytes = 2_000_000, signal = null, beforeSend = async () => {}, now = () => Date.now(), crossOriginHeaders = {} }) {
  let { method, url, body = null } = request;
  const headers = { ...request.headers };
  let requests = 0;
  let bytes = 0;
  const hops = [];
  for (let hop = 0; ; hop += 1) {
    if (!origins.has(url.origin)) throw new Error('exchange called for an origin outside the map'); // a runtime bug, never a site's
    if (signal?.aborted) throw new SiteTransportError('aborted', { sent: false, answered: hops.length > 0 });
    // An ordered list, sent in this order: the request's own headers, then the cookie jar's (the client adds
    // content-length, host and connection last).
    const sendHeaders = Object.entries(headers).filter(([name]) => name !== 'cookie');
    const cookie = jar.getCookieStringSync(url.href, { now: new Date(now()) });
    if (cookie) sendHeaders.push(['cookie', cookie]);
    await beforeSend();
    const timeout = AbortSignal.timeout(timeoutMs);
    let response;
    requests += 1;
    try {
      response = await fetchImpl(url.href, { method, headers: sendHeaders, body: body ?? undefined, redirect: 'manual',
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
    } catch (error) {
      throw new SiteTransportError(signal?.aborted ? 'aborted' : 'unavailable', { sent: !provablyNotSent(error), answered: hops.length > 0 });
    }
    for (const line of response.headers.getSetCookie?.() ?? []) {
      try { jar.setCookieSync(line, url.href, { ignoreError: true, now: new Date(now()) }); } catch { /* a cookie the jar refuses is dropped */ }
    }
    const rawLocation = response.status >= 300 && response.status < 400 ? response.headers.get('location') : null;
    let location = null;
    if (rawLocation) { try { location = new URL(rawLocation, url); } catch { location = null; } }
    hops.push({ status: response.status, origin: url.origin });
    if (location && hop < follow) {
      const crossOrigin = location.origin !== url.origin;
      const keepsBody = response.status === 307 || response.status === 308;
      // Followed only inside the map; a body is carried only by 307/308 and only to the same origin.
      if (origins.has(location.origin) && !(keepsBody && body !== null && crossOrigin)) {
        await discard(response);
        if (!keepsBody && (response.status === 303 || !['GET', 'HEAD'].includes(method))) {
          method = 'GET';
          body = null;
          delete headers['content-type'];
        }
        if (crossOrigin) {
          // Only the map's own fixed headers (and its user agent) cross to another origin, by value, never anything a step
          // rendered, whatever its name; no referer is added on those hops unless the map declares one.
          for (const name of Object.keys(headers)) delete headers[name];
          Object.assign(headers, crossOriginHeaders);
        }
        url = location;
        continue;
      }
      const read = await readCapped(response, maxBytes);
      bytes += read.body.length;
      return { status: response.status, headers: response.headers, url, location, body: read.body, truncated: read.truncated,
        hops, requests, bytes, redirectBlocked: true };
    }
    let read;
    try { read = await readCapped(response, maxBytes); }
    catch { throw new SiteTransportError(signal?.aborted ? 'aborted' : 'unavailable', { sent: true }); }
    bytes += read.body.length;
    return { status: response.status, headers: response.headers, url, location, body: read.body, truncated: read.truncated,
      hops, requests, bytes, redirectBlocked: false };
  }
}
