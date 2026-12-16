import { createHash, createHmac, randomBytes } from 'node:crypto';
import { Agent as HttpAgent, createServer, request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { connect as netConnect, isIP } from 'node:net';
import { Readable } from 'node:stream';
import { checkServerIdentity, connect as tlsConnect } from 'node:tls';
import { types } from 'node:util';

import { isBrowserKernelPrivateRuntimePolicyEnforcer, readBrowserKernelPrivateUpstreamTlsSelection } from './browser-kernel-private-runtime-policy.mjs';
import { createBrowserKernelPrivateMeteredDuplex } from './browser-kernel-private-metered-duplex.mjs';
import { decodeBrowserKernelPrivateResponse } from './browser-kernel-private-response-decoder.mjs';
import {
  isBrowserKernelPrivateNativeUpstreamExecutable,
  readBrowserKernelPrivateNativeUpstreamExecutable,
} from './browser-kernel-private-native-upstream-executable.mjs';
import { runBrowserKernelPrivateNativeUpstream } from './browser-kernel-private-native-upstream-process.mjs';
import {
  BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
  projectBrowserKernelNativeRequestProfile,
} from './browser-kernel-native-request-profile.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { readProxySettings } from './apc-settings.mjs';
import { loadProxyConfiguration, proxyBypasses, proxySummary, connectProxySocket, createProxyConnection } from './apc-proxy.mjs';
import {
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const MAX_PINS = 128;
const MAX_CHANNEL_BYTES = 16 * 1024 * 1024;
const URL_HREF = Object.getOwnPropertyDescriptor(URL.prototype, 'href').get;
const HOP_BY_HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);
const TRANSFORMED_REPRESENTATION_HEADERS = new Set([
  'content-encoding', 'content-length', 'content-md5', 'content-digest',
  'repr-digest', 'digest', 'etag', 'accept-ranges',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;
const BYTE_OFFSET = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteOffset').get;
const ARRAY_BUFFER = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const SET_BYTES = Uint8Array.prototype.set;

export class BrowserKernelPinnedUpstreamDialerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPinnedUpstreamDialerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPinnedUpstreamDialerError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_pinned_dialer_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function loopback(value) {
  return value === '::1' || /^127(?:\.[0-9]{1,3}){3}$/u.test(value);
}

function normalizedAuthorityHost(value) {
  if (typeof value !== 'string') return '';
  const lowered = value.toLowerCase();
  const unwrapped = lowered.startsWith('[') && lowered.endsWith(']')
    ? lowered.slice(1, -1) : lowered;
  return HOSTNAME.test(lowered) || isIP(unwrapped) !== 0 ? unwrapped : '';
}

function basicToken(headers) {
  const value = headers['proxy-authorization'];
  if (typeof value !== 'string' || !value.startsWith('Basic ')) return null;
  let decoded;
  try { decoded = Buffer.from(value.slice(6), 'base64').toString('utf8'); } catch { return null; }
  const separator = decoded.indexOf(':');
  return separator < 1 ? null : decoded.slice(0, separator);
}

function authority(value, protocol = 'http:') {
  let url;
  try { url = new URL(`${protocol}//${value}`); } catch { return null; }
  const port = Number(url.port || (protocol === 'https:' ? 443 : 80));
  return url.username || url.password || url.pathname !== '/' || url.search || url.hash
    || !Number.isSafeInteger(port) || port < 1 || port > 65535
    ? null : { hostname: normalizedAuthorityHost(url.hostname), port };
}

function identityContentEncoding(headers) {
  const value = headers['content-encoding'];
  return value === undefined || value === '' || value === 'identity';
}

function serializedHeaderBytes(startLine, headers) {
  let text = `${startLine}\r\n`;
  for (const [name, rawValue] of Object.entries(headers)) {
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    for (const value of values) {
      if (typeof value !== 'string' && typeof value !== 'number') {
        fail('browser_kernel_pinned_dialer_header_invalid', 'forwarded HTTP headers are unsupported');
      }
      text += `${name}: ${value}\r\n`;
    }
  }
  // Node serializes HTTP/1.x start lines and header values as latin1; values
  // outside that representation are rejected by Node before they can emit.
  return Buffer.byteLength(`${text}\r\n`, 'latin1');
}

// URL.search is empty for both an absent query and a trailing '?'. Preserve
// the serialized origin-form instead, excluding fragments even when empty.
// This accepts an already parsed URL; it is representation, not authority.
export function browserKernelOriginFormRequestTarget(target) {
  const href = Reflect.apply(URL_HREF, target, []);
  const authorityStart = href.indexOf('://');
  const pathStart = authorityStart < 0 ? -1 : href.indexOf('/', authorityStart + 3);
  if (pathStart < 0) {
    fail('browser_kernel_pinned_dialer_target_invalid', 'request target must have an origin-form path');
  }
  const fragmentStart = href.indexOf('#', pathStart);
  return href.slice(pathStart, fragmentStart < 0 ? undefined : fragmentStart);
}

function canonicalHeaders(headers, overrides = {}, { preserveContentLength = false } = {}) {
  const output = {};
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(name) || !preserveContentLength && name === 'content-length') continue;
    output[name] = rawValue;
  }
  for (const [name, value] of Object.entries(overrides)) output[name] = value;
  const canonical = {};
  for (const name of Object.keys(output).sort()) canonical[name] = output[name];
  return Object.freeze(canonical);
}

// Shared with the outer carrier commitment owner. This is a pure transport
// representation, not request authority: the outer still authorizes the
// original URL and the dialer still consumes its one-use numeric-address pin.
export function canonicalBrowserKernelSignedRequestHeaders(headers, { host, method }) {
  const contentLength = headers['content-length'];
  const hasKnownLength = typeof contentLength === 'string' && /^[0-9]+$/u.test(contentLength);
  if (!identityContentEncoding(headers) || headers.expect !== undefined
    || contentLength !== undefined && !hasKnownLength) {
    fail('browser_kernel_pinned_dialer_header_invalid', 'signed request representation is unsupported');
  }
  const bodyless = ['GET', 'HEAD'].includes(method)
    && contentLength === undefined && headers['transfer-encoding'] === undefined;
  return canonicalHeaders(headers, {
    host,
    connection: 'close',
    ...(!hasKnownLength && !bodyless ? { 'transfer-encoding': 'chunked' }
      : bodyless ? { 'content-length': '0' } : {}),
  }, { preserveContentLength: hasKnownLength });
}

function chunkedWireBytes(length) {
  return Buffer.byteLength(length.toString(16), 'ascii') + length + 4;
}

function responseMayCarryBody(method, statusCode) {
  return method !== 'HEAD' && statusCode !== 204 && statusCode !== 304
    && (statusCode < 100 || statusCode >= 200);
}

function incomingHeaderBytes(startLine, rawHeaders) {
  let text = `${startLine}\r\n`;
  for (let index = 0; index < rawHeaders.length; index += 2) {
    text += `${rawHeaders[index]}: ${rawHeaders[index + 1]}\r\n`;
  }
  return Buffer.byteLength(`${text}\r\n`, 'latin1');
}

function signedOriginFormTarget(request, pin) {
  if (typeof request.url !== 'string' || !request.url.startsWith('/')
    || request.url.startsWith('//') || request.url.includes('\\')) return null;
  const protocol = pin.upstreamProtocol ?? 'http:';
  const host = authority(request.headers.host, protocol);
  if (host === null || host.hostname !== pin.hostname || host.port !== pin.port) return null;
  try {
    const target = new URL(`${protocol}//${request.headers.host}${request.url}`);
    return target.protocol === protocol && normalizedAuthorityHost(target.hostname) === pin.hostname
      && Number(target.port || (protocol === 'https:' ? 443 : 80)) === pin.port ? target : null;
  } catch {
    return null;
  }
}

function nativeBindingSnapshot(value, budget) {
  exact(value, ['request', 'requiredAlpn'], 'native HTTPS binding');
  if (value.requiredAlpn !== null && !['h2', 'http/1.1'].includes(value.requiredAlpn)) {
    fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS ALPN requirement is invalid');
  }
  const request = snapshotBrowserKernelShallowRecord(value.request, {
    fail, code: 'browser_kernel_pinned_dialer_native_binding_invalid', field: 'native HTTPS request',
  });
  exact(request, ['url', 'method', 'headers', 'body'], 'native HTTPS request');
  const headers = snapshotBrowserKernelPlainData(request.headers, {
    fail, code: 'browser_kernel_pinned_dialer_native_binding_invalid', field: 'native HTTPS request headers',
  });
  if (headers === null || typeof headers !== 'object' || Array.isArray(headers)
    || typeof request.url !== 'string' || typeof request.method !== 'string') {
    fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS request is invalid');
  }
  let body;
  try {
    const source = request.body;
    if (types.isProxy(source) || !Buffer.isBuffer(source) || Object.getPrototypeOf(source) !== Buffer.prototype) {
      fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS request is invalid');
    }
    // These captured typed-array accessors do not consult decorated Buffer
    // own properties such as length, buffer, valueOf, or iterators.
    const length = Reflect.apply(BYTE_LENGTH, source, []);
    const backing = Reflect.apply(ARRAY_BUFFER, source, []);
    const offset = Reflect.apply(BYTE_OFFSET, source, []);
    if (length > budget.maxRequestBytes || types.isSharedArrayBuffer(backing)) {
      fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS request is invalid');
    }
    body = Buffer.alloc(length);
    Reflect.apply(SET_BYTES, body, [new Uint8Array(backing, offset, length)]);
  } catch (error) {
    body?.fill(0);
    if (error instanceof BrowserKernelPinnedUpstreamDialerError) throw error;
    fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS request is invalid');
  }
  try {
    const frozenRequest = Object.freeze({
      url: request.url, method: request.method, headers, body,
    });
    const allowedAlpn = value.requiredAlpn === null ? Object.freeze(['h2', 'http/1.1'])
      : Object.freeze([value.requiredAlpn]);
    const h2 = allowedAlpn.includes('h2')
      ? projectBrowserKernelNativeRequestProfile({ request: frozenRequest, protocol: 'h2' }) : null;
    const h1 = allowedAlpn.includes('http/1.1')
      ? projectBrowserKernelNativeRequestProfile({ request: frozenRequest, protocol: 'http/1.1' }) : null;
    const core = Object.freeze({
      request: frozenRequest,
      requiredAlpn: value.requiredAlpn,
      allowedAlpn,
      h2ProjectionSha256: h2?.projectionSha256 ?? null,
      h1ProjectionSha256: h1?.projectionSha256 ?? null,
      semanticSha256: (h2 ?? h1).semanticSha256,
      bodySha256: (h2 ?? h1).bodySha256,
    });
    return Object.freeze({ ...core, bindingSha256: sha256(canonicalJson({
      requiredAlpn: core.requiredAlpn, allowedAlpn: core.allowedAlpn,
      h2ProjectionSha256: core.h2ProjectionSha256, h1ProjectionSha256: core.h1ProjectionSha256,
      semanticSha256: core.semanticSha256, bodySha256: core.bodySha256,
    })) });
  } catch (error) {
    body.fill(0);
    if (error instanceof BrowserKernelPinnedUpstreamDialerError) throw error;
    fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS projection is unsupported');
  }
}

/**
 * APC-owned, one-use upstream socket pinning boundary.
 *
 * A browser-facing proxy never receives `issuePin`. It receives only the
 * returned loopback proxy URL. The dialer consumes that credential on one
 * HTTP request or CONNECT tunnel and dials the exact admitted IP while
 * preserving the original authority on the forwarded HTTP Host header or
 * inside the opaque TLS tunnel.
 */
export class BrowserKernelPinnedUpstreamDialer {
  #clock;
  #key;
  #pins = new Map();
  #server = null;
  #signedTunnelServer = null;
  #signedTunnels = new WeakMap();
  #pendingSignedTunnelSockets = new Set();
  #sockets = new Set();
  #terminalTasks = new Set();
  #runtimePolicy = null;
  #policySessions = new Set();
  #nativeUpstreamExecutable = null;
  // Evidence is readable only through the exact, opaque permit object issued
  // by this instance.  A proxy URL/token is bearer routing material, not an
  // evidence capability.
  #nativeEvidence = new WeakMap();
  #egressProxy;

  constructor(configuration = {}) {
    const config = snapshotBrowserKernelShallowRecord(configuration, {
      fail, code: 'browser_kernel_pinned_dialer_configuration_invalid', field: 'dialer configuration',
    });
    if (Object.keys(config).some(key => ![
      'commitmentKey', 'clock', 'runtimePolicyEnforcer', 'nativeUpstreamExecutable', 'proxy',
    ].includes(key))) {
      fail('browser_kernel_pinned_dialer_configuration_invalid', 'dialer configuration is invalid');
    }
    const commitmentKey = config.commitmentKey;
    const clock = config.clock ?? Date.now;
    const runtimePolicyEnforcer = config.runtimePolicyEnforcer ?? null;
    const nativeUpstreamExecutable = config.nativeUpstreamExecutable ?? null;
    if (!Buffer.isBuffer(commitmentKey) || commitmentKey.length !== 32
      || typeof clock !== 'function' || types.isProxy(clock)
      || runtimePolicyEnforcer !== null
        && !isBrowserKernelPrivateRuntimePolicyEnforcer(runtimePolicyEnforcer)) {
      fail('browser_kernel_pinned_dialer_configuration_invalid', 'dialer configuration is invalid');
    }
    if (nativeUpstreamExecutable !== null
      && !isBrowserKernelPrivateNativeUpstreamExecutable(nativeUpstreamExecutable)) {
      fail('browser_kernel_pinned_dialer_configuration_invalid', 'native upstream executable owner is unsupported');
    }
    this.#egressProxy = config.proxy;
    if (this.#egressProxy !== undefined) proxySummary(this.#egressProxy);
    this.#key = Buffer.from(commitmentKey);
    this.#clock = Reflect.apply(Function.prototype.bind, clock, [undefined]);
    if (runtimePolicyEnforcer !== null) {
      if (!Object.isFrozen(runtimePolicyEnforcer)) {
        fail('browser_kernel_pinned_dialer_configuration_invalid', 'runtime policy owner is unsupported');
      }
      const owner = snapshotBrowserKernelResourceRecord(runtimePolicyEnforcer, {
        data: ['signal'], methods: ['beginRequest', 'accountBytes', 'finishRequest'],
      }, {
        fail, code: 'browser_kernel_pinned_dialer_configuration_invalid', field: 'runtime policy owner',
      });
      if (!owner.signal || typeof owner.signal.addEventListener !== 'function'
        || typeof owner.signal.removeEventListener !== 'function') {
        fail('browser_kernel_pinned_dialer_configuration_invalid', 'runtime policy owner is unsupported');
      }
      this.#runtimePolicy = Object.freeze({
        beginRequest: owner.beginRequest,
        accountBytes: owner.accountBytes,
        finishRequest: owner.finishRequest,
        signal: owner.signal,
        selectTls: origin => readBrowserKernelPrivateUpstreamTlsSelection(runtimePolicyEnforcer, origin),
      });
    }
    // The executable remains opaque at construction. Its source qualification
    // and current inode/hash are re-read immediately before a native forward.
    this.#nativeUpstreamExecutable = nativeUpstreamExecutable;
  }

  async start() {
    if (this.#server) fail('browser_kernel_pinned_dialer_lifecycle_invalid', 'dialer already started');
    if (this.#egressProxy === undefined) this.#egressProxy = loadProxyConfiguration(readProxySettings());
    const server = createServer((request, response) => this.#forwardHttp(request, response));
    server.maxConnections = MAX_PINS;
    const signedTunnelServer = createServer({ maxHeaderSize: 16 * 1024 },
      (request, response) => this.#forwardSignedTunnelRequest(request, response));
    signedTunnelServer.on('checkContinue', (request, response) =>
      this.#forwardSignedTunnelRequest(request, response));
    signedTunnelServer.on('checkExpectation', (request, response) =>
      this.#forwardSignedTunnelRequest(request, response));
    signedTunnelServer.on('clientError', (error, socket) => socket.destroy());
    if (this.#runtimePolicy !== null) {
      server.on('checkContinue', (request, response) => this.#forwardHttp(request, response));
      server.on('checkExpectation', (request, response) => this.#forwardHttp(request, response));
    }
    server.on('connect', (request, socket, head) => this.#forwardConnect(request, socket, head));
    server.on('upgrade', (request, socket, head) => this.#forwardUpgrade(request, socket, head));
    server.on('connection', socket => {
      // CONNECT and upgrade detach the HTTP parser's socket error handler.
      socket.on('error', () => {});
      this.#sockets.add(socket);
      socket.once('close', () => this.#sockets.delete(socket));
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });
    this.#server = server;
    this.#signedTunnelServer = signedTunnelServer;
    return Object.freeze({
      schema: 'apc-browser-kernel-pinned-dialer-listener.v1',
      addressSha256: createHmac('sha256', this.#key)
        .update(`127.0.0.1:${server.address().port}`).digest('hex'),
      browserAuthority: false,
    });
  }

  #issuePin(input, transport) {
    exact(input, [
      'hostname', 'port', 'resolvedAddress', 'addressFamily',
      'dnsDecisionSha256', 'expiresAtMs', 'browserAuthority',
    ], 'pin input');
    const nowMs = this.#clock();
    const normalizedHostname = normalizedAuthorityHost(input.hostname);
    if (!this.#server || normalizedHostname === ''
      || !Number.isSafeInteger(input.port) || input.port < 1 || input.port > 65535
      || isIP(input.resolvedAddress) !== input.addressFamily
      || ![4, 6].includes(input.addressFamily)
      || typeof input.dnsDecisionSha256 !== 'string' || !SHA256.test(input.dnsDecisionSha256)
      || !Number.isSafeInteger(input.expiresAtMs) || input.expiresAtMs <= nowMs
      || input.expiresAtMs > nowMs + 30_000 || input.browserAuthority !== false
      || this.#pins.size >= MAX_PINS) {
      fail('browser_kernel_pinned_dialer_pin_invalid', 'pin is stale, unsupported, or over budget');
    }
    if (this.#runtimePolicy !== null && !['http', 'https'].includes(transport)) {
      fail('browser_kernel_pinned_dialer_policy_transport_unsupported', 'signed policy transport requires bounded HTTP forwarding');
    }
    const nonce = randomBytes(32).toString('hex');
    const upstreamProtocol = transport === 'https' ? 'https:' : 'http:';
    const authorityHostname = isIP(normalizedHostname) === 6 ? `[${normalizedHostname}]` : normalizedHostname;
    const providerHost = new URL(`${upstreamProtocol}//${authorityHostname}:${input.port}`).host;
    const providerOrigin = new URL(`${upstreamProtocol}//${providerHost}`).origin;
    const tlsSelection = transport === 'https' ? this.#runtimePolicy.selectTls(providerOrigin) : null;
    const token = createHmac('sha256', this.#key)
      .update(`${nonce}\0${normalizedHostname}\0${input.port}\0${input.resolvedAddress}`
        + `\0${input.dnsDecisionSha256}\0${input.expiresAtMs}\0${transport}`
        + (tlsSelection === null ? '' : `\0${tlsSelection.selectionSha256}`))
      .digest('hex');
    this.#pins.set(token, Object.freeze({
      ...input, hostname: normalizedHostname,
      upstreamProtocol, providerHost, providerOrigin, tlsSelection,
    }));
    const address = this.#server.address();
    return Object.freeze({
      schema: 'apc-browser-kernel-upstream-pin-permit.v1',
      proxyUrl: `http://${token}:pin@127.0.0.1:${address.port}`,
      dnsDecisionSha256: input.dnsDecisionSha256,
      expiresAtMs: input.expiresAtMs,
      oneUse: true,
      browserAuthority: false,
    });
  }

  issuePin(input) {
    return this.#issuePin(input, 'opaque');
  }

  issueHttpPin(input, budget) {
    return this.#issueHttpPinForProtocol(input, budget, 'http');
  }

  issueHttpsPin(input, budget, nativeBinding = null) {
    if (this.#runtimePolicy === null) {
      fail('browser_kernel_pinned_dialer_policy_required', 'bounded HTTPS requires a genuine signed policy owner');
    }
    if (this.#nativeUpstreamExecutable !== null && nativeBinding === null) {
      fail('browser_kernel_pinned_dialer_native_binding_invalid', 'native HTTPS requires an exact request binding');
    }
    if (nativeBinding !== null && this.#nativeUpstreamExecutable === null) {
      fail('browser_kernel_pinned_dialer_native_unavailable', 'native HTTPS executable is unavailable');
    }
    return this.#issueHttpPinForProtocol(input, budget, 'https', nativeBinding);
  }

  #issueHttpPinForProtocol(input, budget, transport, nativeBinding = null) {
    exact(budget, ['maxRequestBytes', 'maxResponseBytes'], 'HTTP budget');
    if (!Number.isSafeInteger(budget.maxRequestBytes) || budget.maxRequestBytes < 0
      || budget.maxRequestBytes > MAX_CHANNEL_BYTES
      || !Number.isSafeInteger(budget.maxResponseBytes) || budget.maxResponseBytes < 0
      || budget.maxResponseBytes > MAX_CHANNEL_BYTES) {
      fail('browser_kernel_pinned_dialer_channel_invalid', 'HTTP budget is unsupported');
    }
    const native = nativeBinding === null ? null : nativeBindingSnapshot(nativeBinding, budget);
    let permit;
    try {
      permit = this.#issuePin(input, transport);
    } catch (error) {
      native?.request.body.fill(0);
      throw error;
    }
    const token = new URL(permit.proxyUrl).username;
    const pin = this.#pins.get(token);
    this.#pins.set(token, Object.freeze({
      ...pin,
      httpBudget: Object.freeze({ ...budget }),
      permit,
      ...(native === null ? {} : { native }),
    }));
    return permit;
  }

  readNativeTransportEvidence(pinPermit) {
    exact(pinPermit, [
      'schema', 'proxyUrl', 'dnsDecisionSha256', 'expiresAtMs', 'oneUse', 'browserAuthority',
    ], 'native transport evidence permit');
    if (pinPermit.schema !== 'apc-browser-kernel-upstream-pin-permit.v1'
      || pinPermit.oneUse !== true || pinPermit.browserAuthority !== false
      || typeof pinPermit.proxyUrl !== 'string') return null;
    const evidence = this.#nativeEvidence.get(pinPermit) ?? null;
    return evidence === null ? null : Object.freeze({ ...evidence });
  }

  issueWebSocketPin(input, channel) {
    exact(channel, [
      'maxClientBytes', 'maxServerBytes', 'onTerminal',
    ], 'WebSocket channel');
    if (!Number.isSafeInteger(channel.maxClientBytes) || channel.maxClientBytes < 1
      || channel.maxClientBytes > MAX_CHANNEL_BYTES
      || !Number.isSafeInteger(channel.maxServerBytes) || channel.maxServerBytes < 1
      || channel.maxServerBytes > MAX_CHANNEL_BYTES
      || typeof channel.onTerminal !== 'function') {
      fail('browser_kernel_pinned_dialer_channel_invalid', 'WebSocket channel is unsupported');
    }
    const permit = this.#issuePin(input, 'websocket');
    const token = new URL(permit.proxyUrl).username;
    const pin = this.#pins.get(token);
    this.#pins.set(token, Object.freeze({
      ...pin,
      channel: Object.freeze({ ...channel }),
    }));
    return permit;
  }

  #consume(request, expected) {
    const token = basicToken(request.headers);
    const pin = token === null ? null : this.#pins.get(token);
    if (token !== null) this.#pins.delete(token);
    if (!pin || pin.expiresAtMs <= this.#clock()
      || pin.hostname !== expected.hostname || pin.port !== expected.port) return null;
    return pin;
  }

  #beginPolicySession() {
    if (this.#runtimePolicy === null) return null;
    const dialer = this;
    const policy = this.#runtimePolicy;
    const ticket = Reflect.apply(policy.beginRequest, undefined, []);
    let finished = false;
    let terminate = null;
    let resolveTerminal;
    const terminal = new Promise(resolve => { resolveTerminal = resolve; });
    const onAbort = () => terminate?.();
    const session = Object.freeze({
      accountWire(encodedBytes, decodedBytes) {
        // Signed forwarding uses an explicitly synthesized HTTP/1.1 framing
        // profile: canonical headers, Connection: close, chunked bodies and
        // no trailers. Every emitted header, chunk frame, payload byte and
        // final chunk is charged before its corresponding write. Compression
        // is refused. HTTPS separately meters ciphertext before raw transport
        // forwarding and charges this HTTP representation as decoded bytes.
        Reflect.apply(policy.accountBytes, undefined, [ticket, Object.freeze({
          encodedBytes,
          decodedBytes,
        })]);
      },
      bindTerminate(callback) {
        terminate = callback;
        if (policy.signal.aborted) terminate();
      },
      abort() { terminate?.(); },
      wait() { return terminal; },
      finish() {
        if (finished) return;
        finished = true;
        policy.signal.removeEventListener('abort', onAbort);
        dialer.#policySessions.delete(session);
        try { Reflect.apply(policy.finishRequest, undefined, [ticket]); } catch {}
        resolveTerminal();
      },
    });
    policy.signal.addEventListener('abort', onAbort, { once: true });
    this.#policySessions.add(session);
    return session;
  }

  #forwardSignedTunnelRequest(request, response) {
    const tunnel = this.#signedTunnels.get(request.socket);
    if (!tunnel || tunnel.used || tunnel.pin.expiresAtMs <= this.#clock()
      || this.#runtimePolicy?.signal.aborted) {
      response.destroy();
      return;
    }
    tunnel.used = true;
    this.#pendingSignedTunnelSockets.delete(request.socket);
    clearTimeout(tunnel.handshakeTimer);
    this.#forwardHttp(request, response, tunnel);
  }

  async #forwardNativeHttps(request, response, pin, target) {
    const chunks = [];
    let body = null;
    let responseBody = null;
    let decodedBody = null;
    let raw = null;
    let rawClosed = null;
    let channel = null;
    let session = null;
    let deadline = null;
    let publicationStarted = false;
    let published = false;
    let responseClosed = false;
    let resolveResponseClosed;
    const responseClosedPromise = new Promise(resolve => { resolveResponseClosed = resolve; });
    const lifetime = new AbortController();
    const terminate = () => {
      if (!lifetime.signal.aborted) lifetime.abort();
      request.destroy();
      response.destroy();
      channel?.destroy();
      raw?.destroy();
    };
    const onPolicyAbort = () => terminate();
    const onResponseClose = () => {
      responseClosed = true;
      resolveResponseClosed();
      if (!publicationStarted) terminate();
    };
    request.once('aborted', terminate);
    request.once('error', terminate);
    response.once('close', onResponseClose);
    this.#runtimePolicy.signal.addEventListener('abort', onPolicyAbort, { once: true });
    deadline = setTimeout(terminate, Math.max(1, pin.expiresAtMs - this.#clock()));
    deadline.unref?.();
    try {
      let size = 0;
      for await (const chunk of request) {
        const copy = Buffer.from(chunk);
        size += copy.length;
        if (size > pin.httpBudget.maxRequestBytes) { copy.fill(0); throw new Error('request too large'); }
        chunks.push(copy);
      }
      body = Buffer.concat(chunks, size);
      for (const chunk of chunks) chunk.fill(0);
      const actual = Object.freeze({ url: Reflect.apply(URL_HREF, target, []), method: request.method,
        headers: Object.freeze(Object.fromEntries(Object.entries(request.headers)
          .filter(([name]) => name !== 'proxy-authorization'))), body });
      const actualH2 = pin.native.h2ProjectionSha256 === null ? null
        : projectBrowserKernelNativeRequestProfile({ request: actual, protocol: 'h2' });
      const actualH1 = pin.native.h1ProjectionSha256 === null ? null
        : projectBrowserKernelNativeRequestProfile({ request: actual, protocol: 'http/1.1' });
      if ((actualH2 ?? actualH1).semanticSha256 !== pin.native.semanticSha256
        || (actualH2 ?? actualH1).bodySha256 !== pin.native.bodySha256
        || (actualH2?.projectionSha256 ?? null) !== pin.native.h2ProjectionSha256
        || (actualH1?.projectionSha256 ?? null) !== pin.native.h1ProjectionSha256) throw new Error('native request mismatch');
      session = this.#beginPolicySession();
      if (session === null) throw new Error('policy unavailable');
      session.bindTerminate(terminate);
      const selected = this.#runtimePolicy.selectTls(pin.providerOrigin);
      if ((selected?.selectionSha256 ?? null) !== (pin.tlsSelection?.selectionSha256 ?? null)) throw new Error('tls changed');
      const executable = await readBrowserKernelPrivateNativeUpstreamExecutable(this.#nativeUpstreamExecutable);
      raw = proxyBypasses(this.#egressProxy, pin.hostname, pin.resolvedAddress)
        ? netConnect({ host: pin.resolvedAddress, port: pin.port, family: pin.addressFamily })
        : await connectProxySocket(this.#egressProxy, { host: pin.resolvedAddress, hostname: pin.hostname,
          port: pin.port, family: pin.addressFamily, signal: lifetime.signal,
          timeoutMs: Math.max(1, pin.expiresAtMs - this.#clock()) });
      this.#sockets.add(raw);
      rawClosed = new Promise(resolve => raw.once('close', resolve));
      channel = createBrowserKernelPrivateMeteredDuplex({ socket: raw, signal: lifetime.signal,
        accountEncodedBytes: count => {
          const current = this.#runtimePolicy.selectTls(pin.providerOrigin);
          if ((current?.selectionSha256 ?? null) !== (pin.tlsSelection?.selectionSha256 ?? null)
            || pin.expiresAtMs <= this.#clock()) {
            throw new Error('native TLS selection is no longer current');
          }
          session.accountWire(count, 0);
        } });
      const selectedProjection = pin.native.h2ProjectionSha256 === null
        ? projectBrowserKernelNativeRequestProfile({ request: pin.native.request, protocol: 'http/1.1' })
        : projectBrowserKernelNativeRequestProfile({ request: pin.native.request, protocol: 'h2' });
      const config = Object.freeze({ schema: 'apc-browser-kernel-upstream-request.v2', hostname: pin.hostname,
        authority: pin.providerHost, path: browserKernelOriginFormRequestTarget(target), method: actual.method,
        headers: selectedProjection.helperRequest.headers, bodyBase64: body.toString('base64'),
        caPem: selected?.caCertificatesPem == null ? '' : selected.caCertificatesPem.join('\n'), expiresAtMs: pin.expiresAtMs,
        maxResponseBytes: pin.httpBudget.maxResponseBytes, transportProfile: BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
        allowedAlpn: pin.native.allowedAlpn });
      // TLS byte metering retains the concrete encrypted transport count.
      // The policy's decoded side additionally records the canonical private
      // request representation before its single application dispatch.
      session.accountWire(0, serializedHeaderBytes(
        `${actual.method} ${browserKernelOriginFormRequestTarget(target)} HTTP/1.1`, selectedProjection.helperRequest.headers,
      ) + body.length);
      const completed = await runBrowserKernelPrivateNativeUpstream({ executable: this.#nativeUpstreamExecutable,
        channel, config, signal: lifetime.signal });
      if (!raw.destroyed) raw.destroy();
      await rawClosed;
      if (!completed.result.ok || completed.result.transportProfile !== BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE
        || !pin.native.allowedAlpn.includes(completed.result.alpn)
        || !completed.terminal.childClosed || !Array.isArray(completed.terminal.stdioClosed)
        || !completed.terminal.stdioClosed.every(Boolean) || !completed.terminal.channelClosed
        || pin.expiresAtMs <= this.#clock()) throw new Error('native execution failed');
      const projectionSha256 = completed.result.alpn === 'h2' ? pin.native.h2ProjectionSha256 : pin.native.h1ProjectionSha256;
      if (projectionSha256 === null) throw new Error('native protocol projection was not admitted');
      const evidence = Object.freeze({ schema: 'apc-browser-kernel-native-transport-evidence.v1',
        executableSha256: completed.terminal.executableSha256, executableProfileSha256: completed.terminal.profileSha256,
        transportProfile: completed.result.transportProfile, alpn: completed.result.alpn,
        tlsVersion: completed.result.tlsVersion, semanticSha256: pin.native.semanticSha256,
        projectionSha256, invocationSha256: completed.result.invocationSha256 });
      if (completed.terminal.executableSha256 !== executable.sha256
        || completed.terminal.profileSha256 !== executable.profileSha256) throw new Error('native executable identity changed');
      responseBody = Buffer.from(completed.result.bodyBase64, 'base64');
      if (responseBody.length > pin.httpBudget.maxResponseBytes) { responseBody.fill(0); throw new Error('response too large'); }
      const statusCode = completed.result.httpStatus;
      const carriesBody = responseMayCarryBody(request.method, statusCode);
      const rawHeaders = completed.result.headers;
      const contentEncodings = rawHeaders['content-encoding'];
      if (contentEncodings !== undefined && (!Array.isArray(contentEncodings) || contentEncodings.length !== 1
        || typeof contentEncodings[0] !== 'string')) throw new Error('native response content encoding is ambiguous');
      const encoding = contentEncodings === undefined ? '' : contentEncodings[0].trim().toLowerCase();
      if (!carriesBody && responseBody.length !== 0) { responseBody.fill(0); throw new Error('native response body is invalid'); }
      const decompressed = carriesBody && encoding !== '' && encoding !== 'identity';
      if (decompressed
        && (!['gzip', 'deflate', 'br'].includes(encoding) || statusCode === 206
          || rawHeaders['content-range'] !== undefined)) {
        throw new Error('native response content encoding is unsupported');
      }
      decodedBody = !decompressed
        ? responseBody : await decodeBrowserKernelPrivateResponse({
          input: Readable.from([responseBody]), encoding,
          maxEncodedBytes: pin.httpBudget.maxResponseBytes, maxDecodedBytes: pin.httpBudget.maxResponseBytes,
          accountEncodedBytes() {}, accountDecodedBytes: count => session.accountWire(0, count), signal: lifetime.signal,
        });
      if (decodedBody === responseBody) session.accountWire(0, decodedBody.length);
      if (pin.expiresAtMs <= this.#clock() || lifetime.signal.aborted) {
        throw new Error('native response became stale');
      }
      const sourceHeaders = decompressed
        ? Object.fromEntries(Object.entries(rawHeaders)
          .filter(([name]) => !TRANSFORMED_REPRESENTATION_HEADERS.has(name)))
        : statusCode === 204
          ? Object.fromEntries(Object.entries(rawHeaders).filter(([name]) => name !== 'content-length'))
          : rawHeaders;
      const headers = canonicalHeaders(sourceHeaders,
        decompressed ? { connection: 'close', 'content-length': String(decodedBody.length) }
          : { connection: 'close' }, { preserveContentLength: !decompressed });
      session.accountWire(0, serializedHeaderBytes(`HTTP/1.1 ${statusCode}`, headers));
      this.#nativeEvidence.set(pin.permit, evidence);
      response.sendDate = false;
      response.shouldKeepAlive = false;
      response.useChunkedEncodingByDefault = false;
      publicationStarted = true;
      response.writeHead(statusCode, headers);
      // Node rejects even a zero-length data chunk on 204/304/HEAD.  The
      // verified empty body remains private; finish the downstream framing
      // without passing a chunk while preserving permitted metadata.
      const finishDownstream = callback => carriesBody ? response.end(decodedBody, callback) : response.end(callback);
      await new Promise((resolve, reject) => finishDownstream(error => {
        if (error || !response.writableFinished) reject(error ?? new Error('native downstream closed before finish'));
        else resolve();
      }));
      published = true;
      await responseClosedPromise;
    } catch (error) {
      // The process owner deliberately reports ambiguous cleanup separately.
      // Do not release the policy ticket or permit a later pin/evidence read
      // until its retained terminal observation resolves.
      if (error?.cleanupPending === true && typeof error.waitForTerminal === 'function') {
        try { await error.waitForTerminal(); } catch {}
      }
      this.#nativeEvidence.delete(pin.permit);
      terminate();
    } finally {
      if (deadline !== null) clearTimeout(deadline);
      this.#runtimePolicy.signal.removeEventListener('abort', onPolicyAbort);
      request.off('aborted', terminate);
      request.off('error', terminate);
      for (const chunk of chunks) chunk.fill(0);
      chunks.length = 0;
      body?.fill(0);
      if (decodedBody !== null && decodedBody !== responseBody) decodedBody.fill(0);
      responseBody?.fill(0);
      pin.native?.request.body?.fill(0);
      channel?.destroy();
      raw?.destroy();
      if (rawClosed !== null) await rawClosed;
      if (raw) this.#sockets.delete(raw);
      // If publication failed before the normal close callback, force and
      // observe the downstream terminal state before releasing the ticket.
      if (!responseClosed) {
        response.destroy();
        await responseClosedPromise;
      }
      response.off('close', onResponseClose);
      session?.finish();
    }
  }

  #forwardHttp(request, response, tunnel = null) {
    let target;
    let pin;
    if (tunnel !== null) {
      pin = tunnel.pin;
      target = signedOriginFormTarget(request, pin);
    } else {
      try { target = new URL(request.url); } catch { target = null; }
      const expected = target === null ? null : {
        hostname: normalizedAuthorityHost(target.hostname), port: Number(target.port || 80),
      };
      pin = expected === null ? null : this.#consume(request, expected);
      if (target?.protocol === 'http:' && pin?.upstreamProtocol === 'https:') {
        // The private hop is plaintext only. The consumed pin, never a request
        // header or the bridge URL, chooses provider TLS and its real authority.
        target.protocol = 'https:';
        target.port = String(pin.port);
      }
    }
    if (!target || !pin || pin.channel
      || !['http:', 'https:'].includes(target.protocol)
      || target.protocol === 'https:' && (pin.upstreamProtocol !== 'https:' || this.#runtimePolicy === null)) {
      response.writeHead(tunnel === null ? 407 : 400, { 'content-length': '0' });
      response.end();
      return;
    }
    const signed = this.#runtimePolicy !== null;
    const providerTls = signed && pin.upstreamProtocol === 'https:';
    if (signed && (!identityContentEncoding(request.headers) || request.httpVersion !== '1.1'
      || request.headers.expect !== undefined)) {
      response.destroy();
      return;
    }
    const requestContentLength = request.headers['content-length'];
    const hasKnownRequestLength = typeof requestContentLength === 'string'
      && /^[0-9]+$/u.test(requestContentLength);
    if (signed && requestContentLength !== undefined && !hasKnownRequestLength) {
      response.destroy();
      return;
    }
    if (pin.native) {
      // Native helper/process/relay teardown is part of the dialer's close
      // obligation; do not leave an unobserved async forward after server
      // shutdown has started.
      const task = this.#forwardNativeHttps(request, response, pin, target);
      this.#terminalTasks.add(task);
      task.catch(() => {}).finally(() => this.#terminalTasks.delete(task));
      return;
    }
    const requestBodyless = ['GET', 'HEAD'].includes(request.method)
      && requestContentLength === undefined && request.headers['transfer-encoding'] === undefined;
    const requestChunked = signed && !hasKnownRequestLength && !requestBodyless;
    const headers = signed
      ? canonicalBrowserKernelSignedRequestHeaders(request.headers, { host: pin.providerHost, method: request.method })
      : (() => {
        const output = { ...request.headers };
        delete output['proxy-authorization'];
        output.host = target.host;
        return output;
      })();
    let upstream = null;
    let upstreamResponse = null;
    let rawSocket = null;
    let tlsSocket = null;
    let tlsAgent = null;
    const egressLifetime = new AbortController();
    let decodingAbort = null;
    let responseDecodingPending = false;
    let responsePublishPending = false;
    let responsePublishConfirmed = false;
    let decodedResponseBody = null;
    let session = null;
    let deadline = null;
    let released = false;
    let clientRequestClosed = false;
    let clientResponseClosed = false;
    let upstreamRequestClosed = true;
    let upstreamResponseClosed = true;
    let rawSocketClosed = true;
    let tlsSocketClosed = true;
    let upstreamResponseEnded = false;
    const release = () => {
      if (released || !clientRequestClosed || !clientResponseClosed
        || !upstreamRequestClosed || !upstreamResponseClosed
        || !rawSocketClosed || !tlsSocketClosed
        || responseDecodingPending || responsePublishPending) return;
      released = true;
      if (deadline !== null) clearTimeout(deadline);
      session?.finish();
    };
    const eraseDecodedBody = () => {
      decodedResponseBody?.fill(0);
      decodedResponseBody = null;
    };
    const terminate = () => {
      egressLifetime.abort();
      decodingAbort?.abort();
      eraseDecodedBody();
      request.destroy();
      response.destroy();
      upstreamResponse?.destroy();
      upstream?.destroy();
      tlsSocket?.destroy();
      rawSocket?.destroy();
      tlsAgent?.destroy();
    };
    const accountApplication = (encodedBytes, decodedBytes) => {
      session?.accountWire(providerTls ? 0 : encodedBytes, decodedBytes);
    };
    request.once('close', () => {
      clientRequestClosed = true;
      if (!request.complete || request.aborted) {
        terminate();
      }
      release();
    });
    response.once('close', () => {
      clientResponseClosed = true;
      eraseDecodedBody();
      if (!upstreamResponseEnded || responsePublishPending && !responsePublishConfirmed) {
        terminate();
      }
      responsePublishPending = false;
      release();
    });
    try {
      session = this.#beginPolicySession();
      session?.bindTerminate(terminate);
      if (session !== null) {
        if (tunnel !== null) session.accountWire(tunnel.connectWireBytes, tunnel.connectWireBytes);
        accountApplication(serializedHeaderBytes(
          `${request.method} ${browserKernelOriginFormRequestTarget(target)} HTTP/1.1`, headers,
        ), serializedHeaderBytes(`${request.method} ${browserKernelOriginFormRequestTarget(target)} HTTP/1.1`, headers));
      }
    } catch {
      terminate();
      return;
    }
    try {
      upstreamRequestClosed = false;
      if (providerTls) {
        tlsAgent = new HttpsAgent({ keepAlive: false, maxSockets: 1 });
        tlsAgent.createConnection = (_options, callback) => {
          let completed = false;
          const complete = error => {
            if (completed) return;
            completed = true;
            if (error) {
              tlsSocket?.destroy();
              rawSocket?.destroy();
              callback(error);
            } else callback(null, tlsSocket);
          };
          const establish = async () => { try {
            const selected = this.#runtimePolicy.selectTls(pin.providerOrigin);
            if ((selected?.selectionSha256 ?? null) !== (pin.tlsSelection?.selectionSha256 ?? null)) {
              throw new Error('bounded provider TLS trust changed after pin issuance');
            }
            rawSocket = proxyBypasses(this.#egressProxy, pin.hostname, pin.resolvedAddress)
              ? netConnect({ host: pin.resolvedAddress, port: pin.port, family: pin.addressFamily })
              : await connectProxySocket(this.#egressProxy, { host: pin.resolvedAddress, hostname: pin.hostname,
                port: pin.port, family: pin.addressFamily, signal: egressLifetime.signal,
                timeoutMs: Math.max(1, pin.expiresAtMs - this.#clock()) });
            if (egressLifetime.signal.aborted) { rawSocket.destroy(); throw new Error('upstream connection was cancelled'); }
            rawSocketClosed = false;
            this.#sockets.add(rawSocket);
            rawSocket.once('close', () => {
              this.#sockets.delete(rawSocket);
              rawSocketClosed = true;
              release();
            });
            const metered = createBrowserKernelPrivateMeteredDuplex({
              socket: rawSocket,
              signal: this.#runtimePolicy.signal,
              accountEncodedBytes: count => { session.accountWire(count, 0); },
            });
            tlsSocket = tlsConnect({
              socket: metered,
              ...(selected?.caCertificatesPem ? { ca: selected.caCertificatesPem } : {}),
              ...(isIP(pin.hostname) === 0 ? { servername: pin.hostname } : {}),
              rejectUnauthorized: true,
              checkServerIdentity: (_name, certificate) => checkServerIdentity(pin.hostname, certificate),
              ALPNProtocols: ['http/1.1'],
            });
            tlsSocketClosed = false;
            this.#sockets.add(tlsSocket);
            tlsSocket.once('close', () => {
              this.#sockets.delete(tlsSocket);
              tlsSocketClosed = true;
              complete(new Error('bounded provider TLS closed before publication'));
              release();
            });
            tlsSocket.once('error', complete);
            tlsSocket.once('secureConnect', () => {
              try {
                const current = this.#runtimePolicy.selectTls(pin.providerOrigin);
                if ((current?.selectionSha256 ?? null) !== (pin.tlsSelection?.selectionSha256 ?? null)) {
                  throw new Error('bounded provider TLS trust detached before publication');
                }
              }
              catch (error) { complete(error); return; }
              if (!tlsSocket.authorized || tlsSocket.alpnProtocol && tlsSocket.alpnProtocol !== 'http/1.1'
                || this.#runtimePolicy.signal.aborted || pin.expiresAtMs <= this.#clock()) {
                complete(new Error('bounded provider TLS was not admitted'));
                return;
              }
              complete(null);
            });
          } catch (error) {
            queueMicrotask(() => complete(error));
          } };
          const task = establish();
          this.#terminalTasks.add(task);
          task.finally(() => this.#terminalTasks.delete(task));
          // Publish only after certificate/hostname verification. The HTTP
          // request cannot write application bytes during an unverified TLS handshake.
          return undefined;
        };
      }
      if (!providerTls && !proxyBypasses(this.#egressProxy, pin.hostname, pin.resolvedAddress)) {
        tlsAgent = new HttpAgent({ keepAlive: false });
        tlsAgent.createConnection = createProxyConnection(this.#egressProxy, {
          hostname: pin.hostname, timeoutMs: Math.max(1, pin.expiresAtMs - this.#clock()),
          signal: egressLifetime.signal,
        });
      }
      upstream = (providerTls ? httpsRequest : httpRequest)({
        hostname: pin.resolvedAddress,
        port: pin.port,
        method: request.method,
        path: browserKernelOriginFormRequestTarget(target),
        headers,
        agent: tlsAgent ?? false,
      }, received => {
        upstreamResponse = received;
        upstreamResponseClosed = false;
        received.once('close', () => {
          upstreamResponseClosed = true;
          release();
        });
        received.once('error', terminate);
        const statusCode = received.statusCode ?? 502;
        const carriesBody = responseMayCarryBody(request.method, statusCode);
        const responseContentLength = received.headers['content-length'];
        const hasKnownResponseLength = typeof responseContentLength === 'string'
          && /^[0-9]+$/u.test(responseContentLength);
        if (signed && responseContentLength !== undefined && !hasKnownResponseLength) {
          terminate();
          return;
        }
        if (signed && carriesBody && !identityContentEncoding(received.headers)) {
          // HTTPS already meters the original provider ciphertext. Do not
          // pretend the legacy plaintext reframing counter measures compressed
          // upstream wire: that transport needs its own raw-socket meter first.
          const encoding = typeof received.headers['content-encoding'] === 'string'
            ? received.headers['content-encoding'].trim().toLowerCase() : '';
          if (!providerTls || !['gzip', 'deflate', 'br'].includes(encoding)
            || statusCode === 206 || received.headers['content-range'] !== undefined) {
            terminate();
            return;
          }
          decodingAbort = new AbortController();
          responseDecodingPending = true;
          // The outer already buffers finite responses. Stage only bounded,
          // accounted decoded output, and publish none until the checksum and
          // complete decoder consumption succeed. The policy ticket retains
          // this asynchronous work even after the provider socket closes.
          decodeBrowserKernelPrivateResponse({
            input: received,
            encoding,
            maxEncodedBytes: pin.httpBudget.maxResponseBytes,
            maxDecodedBytes: pin.httpBudget.maxResponseBytes,
            accountEncodedBytes() {}, // Raw TLS meter already charged these bytes.
            accountDecodedBytes: count => { session.accountWire(0, count); },
            signal: decodingAbort.signal,
          }).then(body => {
            if (decodingAbort.signal.aborted || response.destroyed
              || this.#runtimePolicy.signal.aborted || pin.expiresAtMs <= this.#clock()) {
              body.fill(0);
              terminate();
              return;
            }
            decodedResponseBody = body;
            const transformedHeaders = Object.fromEntries(Object.entries(received.headers)
              .filter(([name]) => !TRANSFORMED_REPRESENTATION_HEADERS.has(name)));
            const responseHeaders = canonicalHeaders(transformedHeaders, {
              connection: 'close', 'content-length': String(body.length),
            });
            const statusMessage = received.statusMessage ?? '';
            session.accountWire(0, serializedHeaderBytes(
              `HTTP/1.1 ${statusCode} ${statusMessage}`, responseHeaders,
            ));
            response.sendDate = false;
            response.shouldKeepAlive = false;
            response.useChunkedEncodingByDefault = false;
            responsePublishPending = true;
            response.writeHead(statusCode, statusMessage, responseHeaders);
            upstreamResponseEnded = true;
            response.end(body, error => {
              // Decoder completion is not downstream completion. Retain the
              // request ticket through publication or observed output close.
              if (error || !response.writableFinished || decodingAbort.signal.aborted) terminate();
              else responsePublishConfirmed = true;
              responsePublishPending = false;
              eraseDecodedBody();
              release();
            });
            if (!request.readableEnded) {
              request.destroy();
              upstream.destroy();
              upstream.socket?.destroy();
            }
          }).catch(terminate).finally(() => {
            responseDecodingPending = false;
            release();
          });
          return;
        }
        const responseChunked = signed && carriesBody && !hasKnownResponseLength;
        const responseHeaders = signed
          ? canonicalHeaders(received.headers,
            responseChunked ? { connection: 'close', 'transfer-encoding': 'chunked' }
              : { connection: 'close' }, { preserveContentLength: hasKnownResponseLength })
          : received.headers;
        const statusMessage = received.statusMessage ?? '';
        try {
          if (session !== null) {
            const headerBytes = serializedHeaderBytes(
              `HTTP/1.1 ${statusCode} ${statusMessage}`, responseHeaders,
            );
            accountApplication(headerBytes, headerBytes);
          }
        } catch {
          terminate();
          return;
        }
        if (signed) {
          response.sendDate = false;
          response.shouldKeepAlive = false;
          response.useChunkedEncodingByDefault = false;
        }
        response.writeHead(statusCode, statusMessage, responseHeaders);
        let responseBytes = 0;
        received.on('data', chunk => {
          const data = Buffer.from(chunk);
          if (!carriesBody || pin.httpBudget && responseBytes + data.length > pin.httpBudget.maxResponseBytes) {
            terminate();
            return;
          }
          try {
            accountApplication(responseChunked ? chunkedWireBytes(data.length) : data.length, data.length);
          } catch {
            terminate();
            return;
          }
          responseBytes += data.length;
          if (!response.write(data)) received.pause();
        });
        response.on('drain', () => received.resume());
        received.once('end', () => {
          upstreamResponseEnded = true;
          try {
            if (responseChunked) accountApplication(5, 0);
          } catch {
            terminate();
            return;
          }
          response.end();
          // An upstream that completed before the browser finished uploading
          // cannot authorize further request bytes on this one-use transport.
          if (!request.readableEnded) {
            request.destroy();
            upstream.destroy();
            upstream.socket?.destroy();
          }
        });
      });
    } catch {
      upstreamRequestClosed = true;
      terminate();
      return;
    }
    if (signed) upstream.once('information', () => terminate());
    upstream.once('close', () => {
      upstreamRequestClosed = true;
      if (upstreamResponse === null) upstreamResponseClosed = true;
      release();
    });
    upstream.once('error', () => {
      if (signed) {
        terminate();
        return;
      }
      if (!response.headersSent) response.writeHead(502, { 'content-length': '0' });
      response.end();
    });
    let requestBytes = 0;
    deadline = pin.httpBudget
      ? setTimeout(terminate, Math.max(1, pin.expiresAtMs - this.#clock())) : null;
    deadline?.unref?.();
    request.on('data', chunk => {
      const data = Buffer.from(chunk);
      if (requestBodyless && data.length || pin.httpBudget
        && requestBytes + data.length > pin.httpBudget.maxRequestBytes) {
        terminate();
        return;
      }
      try {
        accountApplication(requestChunked ? chunkedWireBytes(data.length) : data.length, data.length);
      } catch {
        terminate();
        return;
      }
      requestBytes += data.length;
      if (!upstream.write(data)) request.pause();
    });
    upstream.on('drain', () => request.resume());
    request.once('end', () => {
      try {
        if (requestChunked) accountApplication(5, 0);
      } catch {
        terminate();
        return;
      }
      upstream.end();
    });
    request.once('aborted', terminate);
    request.once('error', terminate);
  }

  #trackTerminal(callback, result) {
    let task;
    try { task = Promise.resolve(callback(Object.freeze(result))); } catch { task = Promise.resolve(); }
    this.#terminalTasks.add(task);
    task.finally(() => this.#terminalTasks.delete(task));
  }

  #boundedTunnel({ pin, clientSocket, upstream, clientHead = Buffer.alloc(0), serverHead = Buffer.alloc(0) }) {
    const channel = pin.channel;
    if (!channel) {
      upstream.destroy();
      clientSocket.destroy();
      return;
    }
    let clientBytes = 0;
    let serverBytes = 0;
    let terminal = false;
    const finish = (reasonCode, budgetExceeded = false) => {
      if (terminal) return;
      terminal = true;
      clearTimeout(deadline);
      clientSocket.destroy();
      upstream.destroy();
      this.#trackTerminal(channel.onTerminal, {
        clientBytes,
        serverBytes,
        budgetExceeded,
        reasonCode,
      });
    };
    const forward = (chunk, direction) => {
      const data = Buffer.from(chunk);
      const current = direction === 'client' ? clientBytes : serverBytes;
      const maximum = direction === 'client' ? channel.maxClientBytes : channel.maxServerBytes;
      if (current + data.length > maximum) {
        finish('byte_budget_exceeded', true);
        return;
      }
      if (direction === 'client') {
        clientBytes += data.length;
        if (!upstream.write(data)) clientSocket.pause();
      } else {
        serverBytes += data.length;
        if (!clientSocket.write(data)) upstream.pause();
      }
    };
    const remaining = Math.max(1, pin.expiresAtMs - this.#clock());
    const deadline = setTimeout(() => finish('deadline_reached'), remaining);
    deadline.unref?.();
    upstream.on('drain', () => clientSocket.resume());
    clientSocket.on('drain', () => upstream.resume());
    clientSocket.on('data', chunk => forward(chunk, 'client'));
    upstream.on('data', chunk => forward(chunk, 'server'));
    clientSocket.once('end', () => finish('client_ended'));
    upstream.once('end', () => finish('server_ended'));
    clientSocket.once('close', () => finish('client_closed'));
    upstream.once('close', () => finish('server_closed'));
    clientSocket.once('error', () => finish('client_error'));
    upstream.once('error', () => finish('server_error'));
    if (clientHead.length) forward(clientHead, 'client');
    if (!terminal && serverHead.length) forward(serverHead, 'server');
    if (!terminal) {
      clientSocket.resume();
      upstream.resume();
    }
  }

  #forwardUpgrade(request, clientSocket, head) {
    clientSocket.pause();
    let target;
    try { target = new URL(request.url); } catch { target = null; }
    if (!target || !['ws:', 'http:'].includes(target.protocol)) {
      clientSocket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    const expected = {
      hostname: normalizedAuthorityHost(target.hostname), port: Number(target.port || 80),
    };
    const pin = this.#consume(request, expected);
    if (!pin?.channel) {
      clientSocket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    const headers = { ...request.headers };
    delete headers['proxy-authorization'];
    headers.host = target.host;
    let proxyAgent = null;
    if (!proxyBypasses(this.#egressProxy, pin.hostname, pin.resolvedAddress)) {
      proxyAgent = new HttpAgent({ keepAlive: false });
      const lifetime = new AbortController();
      clientSocket.once('close', () => lifetime.abort());
      proxyAgent.createConnection = createProxyConnection(this.#egressProxy, {
        hostname: pin.hostname, timeoutMs: Math.max(1, pin.expiresAtMs - this.#clock()), signal: lifetime.signal,
      });
      clientSocket.once('close', () => proxyAgent.destroy());
    }
    const upstreamRequest = httpRequest({
      hostname: pin.resolvedAddress,
      port: pin.port,
      method: request.method,
      path: browserKernelOriginFormRequestTarget(target),
      headers,
      agent: proxyAgent ?? false,
    });
    upstreamRequest.once('upgrade', (response, upstream, upstreamHead) => {
      this.#sockets.add(upstream);
      upstream.once('close', () => this.#sockets.delete(upstream));
      const rawHeaders = [];
      for (let index = 0; index < response.rawHeaders.length; index += 2) {
        rawHeaders.push(`${response.rawHeaders[index]}: ${response.rawHeaders[index + 1]}`);
      }
      clientSocket.write(`HTTP/1.1 ${response.statusCode ?? 101} ${response.statusMessage ?? 'Switching Protocols'}\r\n`
        + `${rawHeaders.join('\r\n')}\r\n\r\n`);
      this.#boundedTunnel({ pin, clientSocket, upstream, clientHead: head, serverHead: upstreamHead });
    });
    upstreamRequest.once('response', response => {
      clientSocket.end(`HTTP/1.1 ${response.statusCode ?? 502} ${response.statusMessage ?? 'Rejected'}\r\nContent-Length: 0\r\n\r\n`);
      response.resume();
      this.#trackTerminal(pin.channel.onTerminal, {
        clientBytes: 0,
        serverBytes: 0,
        budgetExceeded: false,
        reasonCode: 'upgrade_rejected',
      });
    });
    upstreamRequest.once('error', () => {
      clientSocket.destroy();
      this.#trackTerminal(pin.channel.onTerminal, {
        clientBytes: 0,
        serverBytes: 0,
        budgetExceeded: false,
        reasonCode: 'upstream_error',
      });
    });
    upstreamRequest.end();
  }

  #forwardConnect(request, clientSocket, head) {
    const expected = authority(request.url);
    const pin = expected === null ? null : this.#consume(request, expected);
    if (!pin) {
      clientSocket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    if (this.#runtimePolicy !== null) {
      if (!pin.httpBudget || !this.#signedTunnelServer || request.httpVersion !== '1.1'
        || head.length > 16 * 1024 || this.#runtimePolicy.signal.aborted
        || this.#pendingSignedTunnelSockets.size >= MAX_PINS) {
        clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
        return;
      }
      // Mockttp's HTTPS proxy agent uses CONNECT even for an HTTP target. In
      // signed mode that CONNECT terminates here: only one subsequent
      // origin-form plaintext HTTP/1.1 request can reach the bounded HTTP
      // forwarder. TLS bytes fail the local parser before any numeric dial.
      const connected = 'HTTP/1.1 200 Connection Established\r\n\r\n';
      const tunnel = {
        pin,
        used: false,
        connectWireBytes: incomingHeaderBytes(
          `CONNECT ${request.url} HTTP/${request.httpVersion}`, request.rawHeaders,
        ) + Buffer.byteLength(connected),
        handshakeTimer: setTimeout(() => clientSocket.destroy(), Math.min(
          5_000, Math.max(1, pin.expiresAtMs - this.#clock()),
        )),
      };
      tunnel.handshakeTimer.unref?.();
      const abortTunnel = () => clientSocket.destroy();
      this.#signedTunnels.set(clientSocket, tunnel);
      this.#pendingSignedTunnelSockets.add(clientSocket);
      clientSocket.once('close', () => {
        clearTimeout(tunnel.handshakeTimer);
        this.#runtimePolicy?.signal.removeEventListener('abort', abortTunnel);
        this.#signedTunnels.delete(clientSocket);
        this.#pendingSignedTunnelSockets.delete(clientSocket);
      });
      this.#runtimePolicy.signal.addEventListener('abort', abortTunnel, { once: true });
      clientSocket.write(connected);
      if (head.length) clientSocket.unshift(head);
      this.#signedTunnelServer.emit('connection', clientSocket);
      return;
    }
    const publish = (upstream, connected = false) => {
      if (clientSocket.destroyed || !this.#server) { upstream.destroy(); return; }
      this.#sockets.add(upstream);
      upstream.once('close', () => this.#sockets.delete(upstream));
      const established = () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (pin.channel) {
          clientSocket.pause();
          upstream.pause();
          this.#boundedTunnel({ pin, clientSocket, upstream, clientHead: head });
        } else {
          if (head.length) upstream.write(head);
          upstream.pipe(clientSocket);
          clientSocket.pipe(upstream);
        }
      };
      upstream.once('error', () => clientSocket.destroy());
      if (connected) established(); else upstream.once('connect', established);
    };
    if (proxyBypasses(this.#egressProxy, pin.hostname, pin.resolvedAddress)) {
      publish(netConnect({ host: pin.resolvedAddress, port: pin.port }));
    } else {
      const lifetime = new AbortController();
      const cancel = () => lifetime.abort();
      clientSocket.once('close', cancel);
      const task = connectProxySocket(this.#egressProxy, { host: pin.resolvedAddress, hostname: pin.hostname,
        port: pin.port, timeoutMs: Math.max(1, pin.expiresAtMs - this.#clock()), signal: lifetime.signal })
        .then(socket => publish(socket, true), () => clientSocket.destroy())
        .finally(() => { clientSocket.off('close', cancel); this.#terminalTasks.delete(task); });
      this.#terminalTasks.add(task);
    }
  }

  async close() {
    const server = this.#server;
    this.#server = null;
    this.#signedTunnelServer = null;
    for (const pin of this.#pins.values()) pin.native?.request.body.fill(0);
    this.#pins.clear();
    this.#pendingSignedTunnelSockets.clear();
    const policyTerminals = [...this.#policySessions].map(session => session.wait());
    for (const session of this.#policySessions) session.abort();
    const socketClosures = [...this.#sockets].map(socket => new Promise(resolve => {
      if (socket.closed) { resolve(); return; }
      socket.once('close', resolve);
      socket.destroy();
    }));
    if (server) await new Promise(resolve => server.close(resolve));
    await Promise.all(socketClosures);
    this.#sockets.clear();
    await Promise.allSettled(policyTerminals);
    await Promise.allSettled([...this.#terminalTasks]);
    this.#key.fill(0);
  }
}

export function browserKernelPinnedUpstreamDialerVersion() {
  return 'p1-browser-kernel-pinned-upstream-dialer-v1';
}
