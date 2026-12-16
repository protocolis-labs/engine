import { createHash, createHmac } from 'node:crypto';

import { getLocal } from 'mockttp';

import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
// OPTIONS admits CORS preflights: bodyless, effect-free browser-issued
// requests that precede any cross-origin action with custom headers. The
// actual effect request carries its own transition and authorization.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);

export class BrowserKernelMockttpProxyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelMockttpProxyError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelMockttpProxyError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_proxy_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function canonicalOrigin(value, { testOnlyAllowLoopback }) {
  let parsed;
  try { parsed = new URL(value); } catch {
    fail('browser_kernel_proxy_configuration_invalid', 'allowed origin is invalid');
  }
  if (parsed.username || parsed.password || parsed.pathname !== '/'
    || parsed.search || parsed.hash || !['http:', 'https:'].includes(parsed.protocol)
    || (parsed.protocol !== 'https:'
      && !(testOnlyAllowLoopback && LOOPBACK.has(parsed.hostname)))) {
    fail('browser_kernel_proxy_configuration_invalid', 'allowed origin is unsupported');
  }
  return parsed.origin;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

/**
 * APC-internal HTTP(S) forwarding substrate.
 *
 * This object is an authorization gate, not an egress witness. A successful
 * beforeRequest callback proves only that APC authorized a target immediately
 * before Mockttp attempted upstream forwarding. The independent outer byte
 * observer must separately prove that bytes crossed the boundary.
 */
export class BrowserKernelMockttpProxy {
  #admissionKey;
  #allowedOrigins;
  #authorize;
  #getLocal;
  #server = null;
  #testOnlyAllowLoopback;

  constructor({
    allowedOrigins,
    admissionCommitmentKey,
    authorizeAdmission,
    testOnlyAllowLoopback = false,
    mockttpFactory = getLocal,
  } = {}) {
    if (!Array.isArray(allowedOrigins) || allowedOrigins.length < 1
      || allowedOrigins.length > 32 || new Set(allowedOrigins).size !== allowedOrigins.length
      || !Buffer.isBuffer(admissionCommitmentKey) || admissionCommitmentKey.length !== 32
      || typeof authorizeAdmission !== 'function' || typeof mockttpFactory !== 'function'
      || typeof testOnlyAllowLoopback !== 'boolean') {
      fail('browser_kernel_proxy_configuration_invalid', 'proxy configuration is invalid');
    }
    this.#testOnlyAllowLoopback = testOnlyAllowLoopback;
    this.#allowedOrigins = Object.freeze(allowedOrigins.map(value => canonicalOrigin(value, {
      testOnlyAllowLoopback,
    })));
    if (new Set(this.#allowedOrigins).size !== this.#allowedOrigins.length) {
      fail('browser_kernel_proxy_configuration_invalid', 'allowed origins are not unique');
    }
    this.#admissionKey = Buffer.from(admissionCommitmentKey);
    this.#authorize = authorizeAdmission;
    this.#getLocal = mockttpFactory;
  }

  #commit(label, ...values) {
    return createHmac('sha256', this.#admissionKey)
      .update(`APC-BROWSER-KERNEL-PROXY-${label}-V1\0${values.join('\0')}`)
      .digest('hex');
  }

  async #beforeRequest(request) {
    let parsed;
    try { parsed = new URL(request.url); } catch {
      fail('browser_kernel_proxy_request_refused', 'proxy target is invalid');
    }
    if (!METHODS.has(request.method) || !this.#allowedOrigins.includes(parsed.origin)) {
      fail('browser_kernel_proxy_request_refused', 'proxy target is not authorized');
    }
    const admission = Object.freeze({
      schema: 'apc-browser-kernel-proxy-admission-candidate.v1',
      method: request.method,
      originSha256: digest(parsed.origin),
      targetHmacSha256: this.#commit('TARGET', request.method, parsed.origin, parsed.pathname, parsed.search),
      requestBodyObserved: false,
      candidateOnly: true,
    });
    let decision;
    try { decision = await this.#authorize(admission); } catch {
      fail('browser_kernel_proxy_request_refused', 'APC refused proxy admission');
    }
    exact(decision, ['schema', 'authorized', 'admissionSha256'], 'proxy admission decision');
    if (decision.schema !== 'apc-browser-kernel-proxy-admission-decision.v1'
      || decision.authorized !== true || typeof decision.admissionSha256 !== 'string'
      || !SHA256.test(decision.admissionSha256)
      || decision.admissionSha256 !== digest(canonicalJson(admission))) {
      fail('browser_kernel_proxy_request_refused', 'APC refused proxy admission');
    }
    return undefined;
  }

  async start() {
    if (this.#server) fail('browser_kernel_proxy_lifecycle_invalid', 'proxy is already started');
    const server = this.#getLocal({
      cors: false,
      debug: false,
      recordTraffic: false,
      suggestChanges: false,
      maxBodySize: 0,
      http2: false,
      socks: false,
      passthrough: [],
    });
    try {
      await server.start();
      for (const origin of this.#allowedOrigins) {
        const matcher = new RegExp(`^${escapeRegExp(origin)}(?:/|$)`, 'u');
        await server.forAnyRequest()
          .withUrlMatching(matcher)
          .thenPassThrough({
            ignoreHostHttpsErrors: false,
            beforeRequest: request => this.#beforeRequest(request),
          });
      }
      this.#server = server;
      return Object.freeze({
        schema: 'apc-browser-kernel-proxy-listener.v1',
        proxyUrl: server.url,
        candidateOnly: true,
      });
    } catch (error) {
      try { await server.stop(); } catch {}
      throw error;
    }
  }

  proxyUrl() {
    if (!this.#server) fail('browser_kernel_proxy_lifecycle_invalid', 'proxy is not started');
    return this.#server.url;
  }

  async stop() {
    const server = this.#server;
    this.#server = null;
    if (server) await server.stop();
    this.#admissionKey.fill(0);
  }
}

export function browserKernelMockttpProxyVersion() {
  return 'b4-browser-kernel-mockttp-proxy-v1';
}
