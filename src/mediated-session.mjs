import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';

import { Agent, request } from 'undici';

import { publicRequestHeadersAreAuthorityFree } from './public-request-authority.mjs';
import { requestTransportHeaders } from './request-transport-headers.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { inspectProofBoundIdempotencyAugmentation } from './idempotency-contract.mjs';
import { inspectCertifiedIdempotencyAugmentation } from './idempotency-certifier.mjs';
import { createPinnedPublicDispatcher } from './public-interaction.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const ALLOWED_RESPONSE_HEADERS = new Set(['content-type', 'location']);
// Aligned with the authenticated acquisition budget: credential-free public
// sessions compile real applications whose shipped artifact sets exceed the
// former 2 MiB cap before a single byte is fetched. Acquisition stays
// GET/HEAD-only, authority-bearing headers stay refused, and write dispatch
// still requires the single-use approval challenge.
const MAX_PINNED_PUBLIC_RESPONSE_BYTES = 32 * 1024 * 1024;
const PINNED_PUBLIC_CONSTRUCTION_CAPABILITIES = new WeakSet();

export class MediatedSessionError extends Error {
  constructor(code, message, { ambiguous = false } = {}) {
    super(message);
    this.name = 'MediatedSessionError';
    this.code = code;
    this.ambiguous = ambiguous;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

export function conformanceAccountBinding(origin) {
  return {
    kind: 'conformance_loopback',
    opaqueId: `loopback:${sha256(origin).slice(0, 32)}`,
  };
}

export function credentialFreeAccountBinding(origin) {
  return {
    kind: 'public_credential_free',
    opaqueId: `public:${origin}`,
  };
}

function boundedPositive(value, fallback, name) {
  const selected = value ?? fallback;
  if (!Number.isInteger(selected) || selected <= 0) throw new MediatedSessionError('session_budget_invalid', `${name} must be positive`);
  return selected;
}

function admittedPublicHeaders(request, headers = request?.headers) {
  if (publicRequestHeadersAreAuthorityFree(headers)) return headers;
  const augmentation = inspectProofBoundIdempotencyAugmentation(request)
    ?? inspectCertifiedIdempotencyAugmentation(request);
  if (!augmentation || !publicRequestHeadersAreAuthorityFree(augmentation.baseHeaders)) return null;
  return augmentation.baseHeaders;
}

function inertPublicTransportRequest(request) {
  // Inspect without invoking callbacks before the private identity inspector
  // or digest reconstruction can read any caller-controlled properties.
  const dataDescriptors = value => {
    if (!value || typeof value !== 'object' || types.isProxy(value)) return null;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return null;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    return Reflect.ownKeys(descriptors).every(key => typeof key === 'string'
      && Object.hasOwn(descriptors[key], 'value') && descriptors[key].enumerable === true)
      ? descriptors : null;
  };
  const fields = dataDescriptors(request);
  if (!fields) return false;
  for (const name of ['operationId', 'method', 'url', 'bodySha256', 'requestDigest']) {
    if (typeof fields[name]?.value !== 'string') return false;
  }
  const body = fields.body?.value;
  if (body !== null && (types.isProxy(body) || !Buffer.isBuffer(body)
    || Object.getPrototypeOf(body) !== Buffer.prototype
    || Object.hasOwn(body, 'length'))) return false;
  const headers = dataDescriptors(fields.headers?.value);
  return headers !== null && Object.values(headers).every(field => typeof field.value === 'string');
}

function publicTransportRequestFact(request, url) {
  // Graph lowering aliases nodeId to operationId without changing its digest.
  // The proof-bound idempotency materializer commits an operationId field.
  // Select that schema only for its exact, unchanged registered request;
  // never accept a second digest spelling based on caller-supplied metadata.
  const augmentation = inspectProofBoundIdempotencyAugmentation(request);
  return {
    ...(augmentation ? { operationId: request.operationId } : { nodeId: request.operationId }),
    method: request.method,
    url: url.href,
    headers: request.headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
  };
}

export class LoopbackMediatedSession {
  constructor(origin, {
    sessionRef = `uwc-job-session://${randomUUID()}`,
    sessionScopeId = null,
    accountBinding = null,
    connectTimeoutMs = 2_000,
    headersTimeoutMs = 3_000,
    bodyTimeoutMs = 5_000,
    connections = 1,
  } = {}) {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new MediatedSessionError('session_origin_invalid', 'session origin is invalid');
    }
    if (!['http:', 'https:'].includes(parsed.protocol) || !LOOPBACK_HOSTS.has(parsed.hostname)
      || parsed.origin !== origin || parsed.username || parsed.password || parsed.hash) {
      throw new MediatedSessionError('session_loopback_only', 'conformance action session requires a numeric loopback origin');
    }
    this.origin = parsed.origin;
    this.entryUrl = parsed.origin;
    this.sessionRef = sessionRef;
    if (sessionScopeId !== null && !/^[a-f0-9]{24}$/u.test(sessionScopeId)) {
      throw new MediatedSessionError('session_scope_invalid', 'conformance session scope override is invalid');
    }
    this.sessionScopeId = sessionScopeId ?? sha256(sessionRef).slice(0, 24);
    this.accountBinding = accountBinding ?? conformanceAccountBinding(parsed.origin);
    this.providerName = 'uwc_loopback_mediated_session';
    if (!Number.isInteger(connections) || connections < 1 || connections > 2) {
      throw new MediatedSessionError('session_budget_invalid', 'connections must be one or two');
    }
    this.maximumConnections = connections;
    this.headersTimeoutMs = headersTimeoutMs;
    this.bodyTimeoutMs = bodyTimeoutMs;
    this.dispatcher = new Agent({
      connect: { timeout: connectTimeoutMs },
      headersTimeout: headersTimeoutMs,
      bodyTimeout: bodyTimeoutMs,
      maxHeaderSize: 32 * 1024,
      connections,
      pipelining: 1,
    });
    this.closed = false;
  }

  validate(input) {
    let url;
    try {
      url = new URL(input, this.origin);
    } catch {
      throw new MediatedSessionError('session_url_invalid', 'session URL is invalid');
    }
    if (url.origin !== this.origin || url.username || url.password || url.hash) {
      throw new MediatedSessionError('session_origin_escape', 'session request attempted to leave its origin');
    }
    return url;
  }

  revalidateApplicationPublicTransport(requestInput, { lineageSha256 } = {}) {
    if (this.closed) {
      throw new MediatedSessionError(
        'session_closed',
        'public transport freshness cannot be issued by a closed session',
      );
    }
    const requestKeys = [
      'body', 'bodyBytes', 'bodySha256', 'headers',
      'method', 'operationId', 'requestDigest', 'url',
    ].sort();
    if (!inertPublicTransportRequest(requestInput)
      || canonicalJson(Object.keys(requestInput).sort()) !== canonicalJson(requestKeys)
      || typeof requestInput.operationId !== 'string'
      || requestInput.operationId.length < 1
      || requestInput.operationId.length > 256
      || !/^[A-Z]+$/u.test(requestInput.method ?? '')
      || !/^[a-f0-9]{64}$/u.test(lineageSha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestInput.bodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestInput.requestDigest ?? '')
      || !Number.isSafeInteger(requestInput.bodyBytes)
      || requestInput.bodyBytes < 0
      || !admittedPublicHeaders(requestInput)) {
      throw new MediatedSessionError(
        'application_public_transport_request_invalid',
        'public transport freshness requires one exact non-authoritative C3 request',
      );
    }
    const url = this.validate(requestInput.url);
    const body = requestInput.body;
    if (!(body === null || Buffer.isBuffer(body))
      || (body === null ? 0 : body.length) !== requestInput.bodyBytes
      || sha256(body ?? Buffer.alloc(0)) !== requestInput.bodySha256) {
      throw new MediatedSessionError(
        'application_public_transport_body_invalid',
        'public transport request body differs from its materialized digest',
      );
    }
    const requestFact = publicTransportRequestFact(requestInput, url);
    if (sha256(canonicalJson(requestFact)) !== requestInput.requestDigest) {
      throw new MediatedSessionError(
        'application_public_transport_digest_invalid',
        'public transport request digest is not the exact materialized graph request',
      );
    }
    return {
      schema: 'apc-application-public-transport-freshness.v1',
      transportClass: 'explicit_no_cookie_no_credential_loopback_conformance',
      providerName: this.providerName,
      lineageSha256,
      sessionScopeId: this.sessionScopeId,
      accountBindingSha256: sha256(canonicalJson(this.accountBinding)),
      method: requestInput.method,
      targetUrlSha256: sha256(url.href),
      publicHeadersSha256: sha256(canonicalJson(requestInput.headers)),
      bodySha256: requestInput.bodySha256,
      bodyBytes: requestInput.bodyBytes,
      requestDigest: requestInput.requestDigest,
      implicitCookieAuthority: false,
      implicitCredentialAuthority: false,
      credentialAccess: false,
      fresh: true,
      authorityValuesPresent: false,
      targetRequests: 0,
      dispatchAuthority: false,
    };
  }

  async dispatch({ method, url: input, headers = {}, body = null, maxResponseBytes = 64 * 1024 } = {}) {
    if (this.closed) throw new MediatedSessionError('session_closed', 'mediated session is closed');
    if (!/^[A-Z]+$/u.test(method ?? '')) throw new MediatedSessionError('session_method_invalid', 'session method is invalid');
    const url = this.validate(input);
    const limit = boundedPositive(maxResponseBytes, 64 * 1024, 'maxResponseBytes');
    let response;
    try {
      response = await request(url, {
        dispatcher: this.dispatcher,
        method,
        headers: requestTransportHeaders(headers, 'loopback'),
        body: body ?? undefined,
        maxRedirections: 0,
        maxResponseSize: limit,
        headersTimeout: this.headersTimeoutMs,
        bodyTimeout: this.bodyTimeoutMs,
      });
    } catch (error) {
      throw new MediatedSessionError(
        'session_transport_failed',
        `mediated request failed: ${error.code ?? 'request_failed'}`,
        { ambiguous: method !== 'GET' && method !== 'HEAD' },
      );
    }
    const chunks = [];
    let bytes = 0;
    try {
      for await (const chunk of response.body) {
        bytes += chunk.length;
        if (bytes > limit) throw new MediatedSessionError('session_response_too_large', 'response exceeded its byte budget');
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof MediatedSessionError) throw error;
      throw new MediatedSessionError(
        'session_body_failed',
        `response body failed: ${error.code ?? 'body_failed'}`,
        { ambiguous: method !== 'GET' && method !== 'HEAD' },
      );
    }
    const responseBody = Buffer.concat(chunks, bytes);
    const sanitizedHeaders = Object.fromEntries(Object.entries(response.headers)
      .filter(([name]) => ALLOWED_RESPONSE_HEADERS.has(name.toLowerCase()))
      .map(([name, value]) => [name.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value)]));
    return {
      status: response.statusCode,
      url: url.href,
      headers: sanitizedHeaders,
      redirect: response.statusCode >= 300 && response.statusCode < 400 ? sanitizedHeaders.location ?? null : null,
      body: responseBody,
      bodySha256: sha256(responseBody),
      decodedBytes: responseBody.length,
    };
  }

  async acquire({ requestId, sessionRef, url, method = 'GET', budget } = {}) {
    if (sessionRef !== this.sessionRef) throw new MediatedSessionError('session_ref_mismatch', 'opaque session reference does not match its owner');
    if (!['GET', 'HEAD'].includes(method)) throw new MediatedSessionError('acquisition_method_forbidden', 'artifact acquisition permits only GET or HEAD');
    const response = await this.dispatch({
      method,
      url,
      maxResponseBytes: budget?.decodedBytes ?? 32 * 1024 * 1024,
    });
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.status,
      finalUrl: response.url,
      sessionScopeId: this.sessionScopeId,
      headers: response.headers,
      redirect: response.redirect,
      body: response.body,
      compressedBytes: response.decodedBytes,
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
      timingMs: { headers: null, body: null },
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
 * A credential-free public HTTPS transport derived for one exact origin. It
 * deliberately has a different receipt class than loopback conformance: DNS
 * pinning is established before dispatch, cookies and caller authority headers
 * are refused, and redirects are returned to the verified-action owner rather
 * than followed.
 */
export class PinnedPublicOmitMediatedSession {
  static async create(origin, {
    sessionRef = `apc-public-omit-session://${randomUUID()}`,
    sessionScopeId = null,
    accountBinding = null,
    connectTimeoutMs = 3_000,
    headersTimeoutMs = 8_000,
    bodyTimeoutMs = 12_000,
    connections = 1,
  } = {}) {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new MediatedSessionError('session_origin_invalid', 'public mediated session origin is invalid');
    }
    if (parsed.protocol !== 'https:' || parsed.origin !== origin || parsed.username
      || parsed.password || parsed.hash) {
      throw new MediatedSessionError(
        'session_public_https_required',
        'credential-free public mediated sessions require one canonical HTTPS origin',
      );
    }
    if (typeof sessionRef !== 'string' || sessionRef.length < 1 || sessionRef.length > 512
      || (sessionScopeId !== null && !/^[a-f0-9]{24}$/u.test(sessionScopeId))
      || !Number.isInteger(connections) || connections < 1 || connections > 2
      || !Number.isInteger(connectTimeoutMs) || connectTimeoutMs <= 0 || connectTimeoutMs > 10_000) {
      throw new MediatedSessionError('session_dispatcher_invalid', 'public mediated session construction is invalid');
    }
    boundedPositive(headersTimeoutMs, 8_000, 'headersTimeoutMs');
    boundedPositive(bodyTimeoutMs, 12_000, 'bodyTimeoutMs');
    let provisioned;
    try {
      provisioned = await createPinnedPublicDispatcher(parsed.origin, { connectTimeoutMs, connections });
    } catch (error) {
      throw new MediatedSessionError(
        'session_public_dispatcher_unavailable',
        `credential-free public dispatcher could not be established: ${error?.code ?? error?.name ?? 'dispatcher_failed'}`,
      );
    }
    if (!provisioned || provisioned.target?.origin !== parsed.origin
      || provisioned.target?.href !== `${parsed.origin}/`
      || !provisioned.dispatcher || typeof provisioned.dispatcher.close !== 'function') {
      await provisioned?.dispatcher?.close?.().catch(() => undefined);
      throw new MediatedSessionError('session_dispatcher_invalid', 'public dispatcher is detached from its exact HTTPS origin');
    }
    const constructionCapability = Object.freeze({});
    PINNED_PUBLIC_CONSTRUCTION_CAPABILITIES.add(constructionCapability);
    try {
      return new PinnedPublicOmitMediatedSession(parsed.origin, {
        sessionRef,
        sessionScopeId,
        accountBinding,
        headersTimeoutMs,
        bodyTimeoutMs,
        connections,
        dispatcher: provisioned.dispatcher,
        constructionCapability,
      });
    } catch (error) {
      await provisioned.dispatcher.close().catch(() => undefined);
      throw error;
    } finally {
      PINNED_PUBLIC_CONSTRUCTION_CAPABILITIES.delete(constructionCapability);
    }
  }

  constructor(origin, {
    sessionRef,
    sessionScopeId = null,
    accountBinding = null,
    headersTimeoutMs = 8_000,
    bodyTimeoutMs = 12_000,
    connections = 1,
    dispatcher,
    constructionCapability = null,
  } = {}) {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new MediatedSessionError('session_origin_invalid', 'public mediated session origin is invalid');
    }
    if (parsed.protocol !== 'https:' || parsed.origin !== origin || parsed.username
      || parsed.password || parsed.hash
      || !PINNED_PUBLIC_CONSTRUCTION_CAPABILITIES.has(constructionCapability)) {
      throw new MediatedSessionError('session_dispatcher_invalid', 'public mediated session must be created by the pinned dispatcher factory');
    }
    if (typeof sessionRef !== 'string' || sessionRef.length < 1 || sessionRef.length > 512
      || !dispatcher || typeof dispatcher.close !== 'function') {
      throw new MediatedSessionError('session_dispatcher_invalid', 'public mediated session construction is invalid');
    }
    if (sessionScopeId !== null && !/^[a-f0-9]{24}$/u.test(sessionScopeId)) {
      throw new MediatedSessionError('session_scope_invalid', 'public mediated session scope override is invalid');
    }
    if (!Number.isInteger(connections) || connections < 1 || connections > 2) {
      throw new MediatedSessionError('session_budget_invalid', 'pinned public session permits one or two connections');
    }
    this.origin = parsed.origin;
    this.entryUrl = parsed.origin;
    this.sessionRef = sessionRef;
    this.sessionScopeId = sessionScopeId ?? sha256(sessionRef).slice(0, 24);
    this.accountBinding = accountBinding ?? credentialFreeAccountBinding(parsed.origin);
    this.providerName = 'apc_pinned_public_omit_mediated_session';
    this.maximumConnections = connections;
    this.headersTimeoutMs = boundedPositive(headersTimeoutMs, 8_000, 'headersTimeoutMs');
    this.bodyTimeoutMs = boundedPositive(bodyTimeoutMs, 12_000, 'bodyTimeoutMs');
    this.dispatcher = dispatcher;
    this.closed = false;
  }

  validate(input) {
    let url;
    try {
      url = new URL(input, this.origin);
    } catch {
      throw new MediatedSessionError('session_url_invalid', 'public mediated session URL is invalid');
    }
    if (url.origin !== this.origin || url.protocol !== 'https:' || url.username || url.password || url.hash) {
      throw new MediatedSessionError('session_origin_escape', 'public mediated session request attempted to leave its origin');
    }
    return url;
  }

  revalidateApplicationPublicTransport(requestInput, { lineageSha256 } = {}) {
    if (this.closed) {
      throw new MediatedSessionError('session_closed', 'public transport freshness cannot be issued by a closed session');
    }
    const requestKeys = [
      'body', 'bodyBytes', 'bodySha256', 'headers',
      'method', 'operationId', 'requestDigest', 'url',
    ].sort();
    if (!inertPublicTransportRequest(requestInput)
      || canonicalJson(Object.keys(requestInput).sort()) !== canonicalJson(requestKeys)
      || typeof requestInput.operationId !== 'string'
      || requestInput.operationId.length < 1
      || requestInput.operationId.length > 256
      || !/^[A-Z]+$/u.test(requestInput.method ?? '')
      || !/^[a-f0-9]{64}$/u.test(lineageSha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestInput.bodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestInput.requestDigest ?? '')
      || !Number.isSafeInteger(requestInput.bodyBytes)
      || requestInput.bodyBytes < 0
      || !admittedPublicHeaders(requestInput)) {
      throw new MediatedSessionError(
        'application_public_transport_request_invalid',
        'public transport freshness requires one exact non-authoritative C3 request',
      );
    }
    const url = this.validate(requestInput.url);
    const body = requestInput.body;
    if (!(body === null || Buffer.isBuffer(body))
      || (body === null ? 0 : body.length) !== requestInput.bodyBytes
      || sha256(body ?? Buffer.alloc(0)) !== requestInput.bodySha256) {
      throw new MediatedSessionError(
        'application_public_transport_body_invalid',
        'public transport request body differs from its materialized digest',
      );
    }
    const requestFact = publicTransportRequestFact(requestInput, url);
    if (sha256(canonicalJson(requestFact)) !== requestInput.requestDigest) {
      throw new MediatedSessionError(
        'application_public_transport_digest_invalid',
        'public transport request digest is not the exact materialized graph request',
      );
    }
    return {
      schema: 'apc-application-public-transport-freshness.v1',
      transportClass: 'explicit_no_cookie_no_credential_pinned_https',
      providerName: this.providerName,
      lineageSha256,
      sessionScopeId: this.sessionScopeId,
      accountBindingSha256: sha256(canonicalJson(this.accountBinding)),
      method: requestInput.method,
      targetUrlSha256: sha256(url.href),
      publicHeadersSha256: sha256(canonicalJson(requestInput.headers)),
      bodySha256: requestInput.bodySha256,
      bodyBytes: requestInput.bodyBytes,
      requestDigest: requestInput.requestDigest,
      implicitCookieAuthority: false,
      implicitCredentialAuthority: false,
      credentialAccess: false,
      fresh: true,
      authorityValuesPresent: false,
      targetRequests: 0,
      dispatchAuthority: false,
    };
  }

  validateDispatchRequest(requestInput = {}) {
    if (!requestInput || typeof requestInput !== 'object' || Array.isArray(requestInput)) {
      throw new MediatedSessionError('session_request_invalid', 'public mediated session request is invalid');
    }
    if (this.closed) throw new MediatedSessionError('session_closed', 'public mediated session is closed');
    const {
      method,
      url: input,
      headers = {},
      body = null,
      maxResponseBytes = 64 * 1024,
    } = requestInput;
    if (!/^[A-Z]+$/u.test(method ?? '')) throw new MediatedSessionError('session_method_invalid', 'session method is invalid');
    if (!admittedPublicHeaders(requestInput, headers)) {
      throw new MediatedSessionError('session_public_headers_invalid', 'public mediated session refuses authority-bearing request headers');
    }
    const url = this.validate(input);
    const limit = boundedPositive(maxResponseBytes, 64 * 1024, 'maxResponseBytes');
    if (limit > MAX_PINNED_PUBLIC_RESPONSE_BYTES) {
      throw new MediatedSessionError('session_budget_invalid', 'public mediated response budget exceeds the fixed maximum');
    }
    return Object.freeze({ method, url, headers, body, maxResponseBytes: limit });
  }

  async dispatch(requestInput = {}) {
    const {
      method, url, headers, body, maxResponseBytes: limit,
    } = this.validateDispatchRequest(requestInput);
    let response;
    try {
      response = await request(url, {
        dispatcher: this.dispatcher,
        method,
        headers: requestTransportHeaders(headers, 'public'),
        body: body ?? undefined,
        maxRedirections: 0,
        maxResponseSize: limit,
        headersTimeout: this.headersTimeoutMs,
        bodyTimeout: this.bodyTimeoutMs,
      });
    } catch (error) {
      throw new MediatedSessionError(
        'session_transport_failed',
        `public mediated request failed: ${error.code ?? 'request_failed'}`,
        { ambiguous: method !== 'GET' && method !== 'HEAD' },
      );
    }
    const chunks = [];
    let bytes = 0;
    try {
      for await (const chunk of response.body) {
        bytes += chunk.length;
        if (bytes > limit) throw new MediatedSessionError('session_response_too_large', 'response exceeded its byte budget');
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof MediatedSessionError) {
        if (method !== 'GET' && method !== 'HEAD') error.ambiguous = true;
        throw error;
      }
      throw new MediatedSessionError(
        'session_body_failed',
        `public mediated response body failed: ${error.code ?? 'body_failed'}`,
        { ambiguous: method !== 'GET' && method !== 'HEAD' },
      );
    }
    const responseBody = Buffer.concat(chunks, bytes);
    const sanitizedHeaders = Object.fromEntries(Object.entries(response.headers)
      .filter(([name]) => ALLOWED_RESPONSE_HEADERS.has(name.toLowerCase()))
      .map(([name, value]) => [name.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value)]));
    return {
      status: response.statusCode,
      url: url.href,
      headers: sanitizedHeaders,
      redirect: response.statusCode >= 300 && response.statusCode < 400 ? sanitizedHeaders.location ?? null : null,
      body: responseBody,
      bodySha256: sha256(responseBody),
      decodedBytes: responseBody.length,
    };
  }

  async acquire({ requestId, sessionRef, url, method = 'GET', budget } = {}) {
    if (sessionRef !== this.sessionRef) throw new MediatedSessionError('session_ref_mismatch', 'opaque session reference does not match its owner');
    if (!['GET', 'HEAD'].includes(method)) throw new MediatedSessionError('acquisition_method_forbidden', 'artifact acquisition permits only GET or HEAD');
    const response = await this.dispatch({
      method,
      url,
      maxResponseBytes: budget?.decodedBytes ?? 64 * 1024,
    });
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.status,
      finalUrl: response.url,
      sessionScopeId: this.sessionScopeId,
      headers: response.headers,
      redirect: response.redirect,
      body: response.body,
      compressedBytes: response.decodedBytes,
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
      timingMs: { headers: null, body: null },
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

export async function createCredentialFreeMediatedSession(origin, {
  allowLoopbackHttp = false,
  sessionRef,
  sessionScopeId = null,
  accountBinding = null,
  connectTimeoutMs,
  headersTimeoutMs,
  bodyTimeoutMs,
  connections,
} = {}) {
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    throw new MediatedSessionError('session_origin_invalid', 'credential-free session origin is invalid');
  }
  const loopback = parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname);
  if (loopback) {
    if (allowLoopbackHttp !== true || parsed.origin !== origin || parsed.username || parsed.password || parsed.hash) {
      throw new MediatedSessionError('session_loopback_only', 'numeric loopback requires explicit conformance enablement');
    }
    return new LoopbackMediatedSession(parsed.origin, {
      ...(sessionRef === undefined ? {} : { sessionRef }),
      sessionScopeId,
      accountBinding,
      ...(connectTimeoutMs === undefined ? {} : { connectTimeoutMs }),
      ...(headersTimeoutMs === undefined ? {} : { headersTimeoutMs }),
      ...(bodyTimeoutMs === undefined ? {} : { bodyTimeoutMs }),
      ...(connections === undefined ? {} : { connections }),
    });
  }
  if (parsed.protocol !== 'https:' || parsed.origin !== origin || parsed.username || parsed.password || parsed.hash) {
    throw new MediatedSessionError('session_public_https_required', 'credential-free sessions require HTTPS outside explicit numeric-loopback conformance');
  }
  return PinnedPublicOmitMediatedSession.create(parsed.origin, {
    ...(sessionRef === undefined ? {} : { sessionRef }),
    sessionScopeId,
    accountBinding,
    ...(connectTimeoutMs === undefined ? {} : { connectTimeoutMs }),
    ...(headersTimeoutMs === undefined ? {} : { headersTimeoutMs }),
    ...(bodyTimeoutMs === undefined ? {} : { bodyTimeoutMs }),
    ...(connections === undefined ? {} : { connections }),
  });
}
