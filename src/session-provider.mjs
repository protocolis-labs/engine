import { createHash } from 'node:crypto';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

import { Agent, request } from 'undici';

import { PublicHttpsClient, PublicInteractionError } from './public-interaction.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const PUBLIC_CLIENT_MAX_COMPRESSED_BYTES = 4 * 1024 * 1024;
const PUBLIC_CLIENT_MAX_DECODED_BYTES = 16 * 1024 * 1024;
const DEFAULT_PUBLIC_ACQUISITION_BUDGET = Object.freeze({
  headerMs: 2_000,
  bodyMs: 5_000,
  compressedBytes: 8 * 1024 * 1024,
  decodedBytes: 32 * 1024 * 1024,
});
const ALLOWED_RESPONSE_HEADERS = new Set([
  'cache-control',
  'content-encoding',
  'content-length',
  'content-type',
  'etag',
  'last-modified',
  'location',
  'vary',
]);

export class SessionProviderError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SessionProviderError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function canonicalLoopbackUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new SessionProviderError('url_invalid', 'URL is invalid');
  }
  if (!['http:', 'https:'].includes(url.protocol) || !LOOPBACK_HOSTS.has(url.hostname)) {
    throw new SessionProviderError('loopback_only', 'the conformance provider accepts numeric loopback HTTP(S) URLs only');
  }
  if (url.username || url.password || url.hash) {
    throw new SessionProviderError('url_authority_invalid', 'userinfo and URL fragments are forbidden');
  }
  return url;
}

function validateSessionRef(sessionRef) {
  let parsed;
  try {
    parsed = new URL(sessionRef);
  } catch {
    throw new SessionProviderError('session_ref_invalid', 'session reference is invalid');
  }
  if (parsed.protocol !== 'loopback-session:' || !parsed.hostname || parsed.username || parsed.password) {
    throw new SessionProviderError('session_ref_invalid', 'the conformance provider requires loopback-session://OPAQUE');
  }
  return sha256(sessionRef).slice(0, 24);
}

function validatePublicSessionRef(sessionRef) {
  let parsed;
  try {
    parsed = new URL(sessionRef);
  } catch {
    throw new SessionProviderError('session_ref_invalid', 'session reference is invalid');
  }
  if (parsed.protocol !== 'public-session:' || !parsed.hostname
    || parsed.username || parsed.password || parsed.hash) {
    throw new SessionProviderError(
      'session_ref_invalid',
      'public acquisition requires public-session://OPAQUE',
    );
  }
  return sha256(sessionRef).slice(0, 24);
}

function publicAcquisitionBudget(value) {
  const budget = value ?? DEFAULT_PUBLIC_ACQUISITION_BUDGET;
  const keys = ['headerMs', 'bodyMs', 'compressedBytes', 'decodedBytes'];
  if (!budget || typeof budget !== 'object'
    || keys.some(key => !Number.isInteger(budget[key]) || budget[key] <= 0)) {
    throw new SessionProviderError('budget_invalid', 'provider budgets must be positive integers');
  }
  return budget;
}

function boundedDecode(bytes, encoding, decodedLimit) {
  const options = { maxOutputLength: decodedLimit };
  try {
    if (!encoding || encoding === 'identity') return bytes;
    if (encoding === 'gzip') return gunzipSync(bytes, options);
    if (encoding === 'deflate') return inflateSync(bytes, options);
    if (encoding === 'br') return brotliDecompressSync(bytes, options);
  } catch (error) {
    const code = error?.code === 'ERR_BUFFER_TOO_LARGE' ? 'decoded_size_exceeded' : 'content_decode_failed';
    throw new SessionProviderError(code, `response decoding failed: ${error.message}`);
  }
  throw new SessionProviderError('content_encoding_unsupported', `unsupported content-encoding: ${encoding}`);
}

function sanitizeHeaders(headers) {
  return Object.fromEntries(Object.entries(headers)
    .filter(([name]) => ALLOWED_RESPONSE_HEADERS.has(name.toLowerCase()))
    .map(([name, value]) => [name.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value)]));
}

export class LoopbackSessionProvider {
  constructor({ connectTimeoutMs = 2_000, maxHeaderBytes = 32 * 1024 } = {}) {
    this.dispatcher = new Agent({
      connect: { timeout: connectTimeoutMs },
      maxHeaderSize: maxHeaderBytes,
      pipelining: 1,
      connections: 2,
    });
    this.closed = false;
  }

  async acquire({ requestId, sessionRef, url, method = 'GET', budget }) {
    if (this.closed) throw new SessionProviderError('provider_closed', 'session provider is closed');
    if (!['GET', 'HEAD'].includes(method)) {
      throw new SessionProviderError('acquisition_method_forbidden', 'artifact acquisition permits GET or HEAD only');
    }
    const target = canonicalLoopbackUrl(url);
    const sessionScopeId = validateSessionRef(sessionRef);
    const compressedLimit = budget?.compressedBytes ?? 8 * 1024 * 1024;
    const decodedLimit = budget?.decodedBytes ?? 32 * 1024 * 1024;
    const headerMs = budget?.headerMs ?? 2_000;
    const bodyMs = budget?.bodyMs ?? 5_000;
    if (![compressedLimit, decodedLimit, headerMs, bodyMs].every(value => Number.isInteger(value) && value > 0)) {
      throw new SessionProviderError('budget_invalid', 'provider budgets must be positive integers');
    }

    const started = performance.now();
    let response;
    try {
      response = await request(target, {
        dispatcher: this.dispatcher,
        method,
        maxRedirections: 0,
        headersTimeout: headerMs,
        bodyTimeout: bodyMs,
        maxResponseSize: compressedLimit,
        headers: {
          accept: 'text/html, application/javascript, text/javascript, application/json;q=0.5, */*;q=0.1',
          'accept-encoding': 'gzip, deflate, br',
          'user-agent': 'UWC-Conformance/0.2',
        },
      });
    } catch (error) {
      throw new SessionProviderError('transport_failed', `loopback acquisition failed: ${error.code ?? error.message}`);
    }
    const headersAt = performance.now();
    const chunks = [];
    let compressedBytes = 0;
    try {
      for await (const chunk of response.body) {
        compressedBytes += chunk.length;
        if (compressedBytes > compressedLimit) {
          throw new SessionProviderError('compressed_size_exceeded', 'compressed response exceeded its byte budget');
        }
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof SessionProviderError) throw error;
      throw new SessionProviderError('body_read_failed', `response body failed: ${error.code ?? error.message}`);
    }
    const compressed = Buffer.concat(chunks, compressedBytes);
    const sanitizedHeaders = sanitizeHeaders(response.headers);
    const encoding = sanitizedHeaders['content-encoding']?.trim().toLowerCase() ?? 'identity';
    const decoded = method === 'HEAD' ? Buffer.alloc(0) : boundedDecode(compressed, encoding, decodedLimit);
    if (decoded.length > decodedLimit) {
      throw new SessionProviderError('decoded_size_exceeded', 'decoded response exceeded its byte budget');
    }
    const ended = performance.now();
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.statusCode,
      finalUrl: target.href,
      sessionScopeId,
      headers: sanitizedHeaders,
      redirect: response.statusCode >= 300 && response.statusCode < 400
        ? sanitizedHeaders.location ?? null
        : null,
      body: decoded,
      compressedBytes,
      decodedBytes: decoded.length,
      bodySha256: sha256(decoded),
      timingMs: {
        headers: Number((headersAt - started).toFixed(3)),
        body: Number((ended - headersAt).toFixed(3)),
      },
      credentialAccess: false,
    };
  }

  async close() {
    if (!this.closed) {
      this.closed = true;
      await this.dispatcher.close();
    }
  }
}

/**
 * Credential-free public acquisition behind an opaque, per-run session handle.
 * The handle scopes journals and provenance; it does not carry, resolve, or
 * expose user credentials. PublicHttpsClient retains DNS pinning and public-DNS
 * validation rather than treating an arbitrary hostname as a conformance host.
 */
export class PublicSessionProvider {
  constructor({ publicClient = null } = {}) {
    if (publicClient !== null && (typeof publicClient !== 'object'
      || typeof publicClient.get !== 'function')) {
      throw new SessionProviderError(
        'public_provider_invalid',
        'public session provider requires a public HTTPS acquisition client',
      );
    }
    // Match the compiler's default per-acquisition time budget. The public
    // client has stricter fixed byte caps (4 MiB compressed, 16 MiB decoded).
    this.publicClient = publicClient ?? new PublicHttpsClient({
      connectTimeoutMs: DEFAULT_PUBLIC_ACQUISITION_BUDGET.headerMs,
      headerTimeoutMs: DEFAULT_PUBLIC_ACQUISITION_BUDGET.headerMs,
      bodyTimeoutMs: DEFAULT_PUBLIC_ACQUISITION_BUDGET.bodyMs,
    });
    this.providerName = 'credential_free_public_https';
    // A provider owns its anonymously accumulated cookie state.  Do not let
    // that state be reused under a different opaque public-session handle.
    this.boundSessionRef = null;
    this.closed = false;
  }

  beginCompilerAcquisitionSession() {
    if (this.closed) throw new SessionProviderError('provider_closed', 'session provider is closed');
    if (typeof this.publicClient.beginCompilerAcquisitionSession !== 'function') return null;
    return this.publicClient.beginCompilerAcquisitionSession();
  }

  async acquire({
    requestId,
    sessionRef,
    url,
    method = 'GET',
    budget = null,
    evidence = null,
  }) {
    if (this.closed) throw new SessionProviderError('provider_closed', 'session provider is closed');
    if (!['GET', 'HEAD'].includes(method)) {
      throw new SessionProviderError('acquisition_method_forbidden', 'artifact acquisition permits GET or HEAD only');
    }
    if (method !== 'GET') {
      throw new SessionProviderError('acquisition_method_unsupported', 'public artifact acquisition currently supports GET only');
    }
    const requestedBudget = publicAcquisitionBudget(budget);
    const configuredTimeouts = this.publicClient.timeouts;
    if (!configuredTimeouts
      || !Number.isInteger(configuredTimeouts.headerTimeoutMs)
      || !Number.isInteger(configuredTimeouts.bodyTimeoutMs)) {
      throw new SessionProviderError(
        'public_acquisition_budget_unavailable',
        'public acquisition client cannot prove its request-time budget',
      );
    }
    if (configuredTimeouts.headerTimeoutMs > requestedBudget.headerMs
      || configuredTimeouts.bodyTimeoutMs > requestedBudget.bodyMs
      || PUBLIC_CLIENT_MAX_COMPRESSED_BYTES > requestedBudget.compressedBytes
      || PUBLIC_CLIENT_MAX_DECODED_BYTES > requestedBudget.decodedBytes) {
      throw new SessionProviderError(
        'public_acquisition_budget_unsupported',
        'public acquisition client cannot satisfy the requested bounded acquisition budget',
      );
    }
    const sessionScopeId = validatePublicSessionRef(sessionRef);
    if (this.boundSessionRef !== null && this.boundSessionRef !== sessionRef) {
      throw new SessionProviderError(
        'public_session_rebinding_refused',
        'public acquisition provider is already bound to a different opaque public session',
      );
    }
    this.boundSessionRef ??= sessionRef;
    const locatorExposure = evidence?.rootInput === false ? 'public_static' : 'caller_input';
    let response;
    try {
      response = await this.publicClient.get(url, {
        redirectPolicy: 'same-origin',
        locatorExposure,
      });
    } catch (error) {
      if (error instanceof PublicInteractionError) {
        throw new SessionProviderError(error.code, error.message);
      }
      throw error;
    }
    if (!response || response.credentialAccess !== false
      || response.bodyExposure !== 'public_static'
      || !Buffer.isBuffer(response.body)) {
      throw new SessionProviderError(
        'public_acquisition_provenance_invalid',
        'public acquisition did not prove a credential-free public response',
      );
    }
    if (response.compressedBytes > requestedBudget.compressedBytes
      || response.decodedBytes > requestedBudget.decodedBytes) {
      throw new SessionProviderError(
        'acquisition_budget_exceeded',
        'public acquisition response exceeded the requested byte budget',
      );
    }
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.status,
      finalUrl: response.finalUrl,
      sessionScopeId,
      headers: response.headers,
      redirect: null,
      redirects: response.redirects ?? [],
      body: response.body,
      compressedBytes: response.compressedBytes,
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
      timingMs: response.timingMs,
      credentialAccess: false,
      locatorExposure,
    };
  }

  async close() {
    this.closed = true;
  }
}

export function providerForSession(sessionRef, { publicClient = null } = {}) {
  if (typeof sessionRef !== 'string') {
    throw new SessionProviderError('session_ref_invalid', 'session reference is required');
  }
  if (sessionRef.startsWith('loopback-session://')) return new LoopbackSessionProvider();
  if (sessionRef.startsWith('public-session://')) return new PublicSessionProvider({ publicClient });
  if (sessionRef.startsWith('pfc-session://')) {
    throw new SessionProviderError(
      'pfc_session_provider_unavailable',
      'PFC owns this session, but the generic PFC SessionProvider RPC is not installed yet',
    );
  }
  throw new SessionProviderError('session_ref_invalid', 'unsupported opaque session reference scheme');
}
