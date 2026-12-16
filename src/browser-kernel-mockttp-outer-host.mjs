import { createHash, createHmac, randomUUID, X509Certificate } from 'node:crypto';
import { request as nodeHttpRequest } from 'node:http';
import { isIP } from 'node:net';

import { getLocal } from 'mockttp';
import {
  Cookie, canonicalDomain, defaultPath, pathMatch,
} from 'tough-cookie';

import { canonicalJson } from './canonical-json.mjs';
import { isApplicationMitigationChallenge } from './application-response-challenge.mjs';
import {
  BROWSER_KERNEL_ARTIFACT_CORRELATION_HEADER, BROWSER_KERNEL_APPLICATION_READ_CORRELATION_HEADER,
  snapshotBrowserKernelArtifactAcquisitionBinding, snapshotBrowserKernelApplicationReadBinding,
  browserKernelArtifactBindingSha256, browserKernelApplicationReadBindingSha256,
  copyBrowserKernelArtifactResponse, copyBrowserKernelApplicationReadResponse,
} from './browser-kernel-private-artifact-lease.mjs';
import { snapshotBrowserKernelResourceRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelRequest } from './browser-kernel-protocol.mjs';
import {
  readNoAuthReadR3LocalTargetDomain, readNoAuthReadR3LocalTargetResource,
} from './no-auth-read-r3-local-target.mjs';
import {
  BrowserKernelPinnedUpstreamDialer,
  browserKernelOriginFormRequestTarget,
  canonicalBrowserKernelSignedRequestHeaders,
} from './browser-kernel-pinned-upstream-dialer.mjs';
import { isBrowserKernelPrivateNativeUpstreamExecutable } from './browser-kernel-private-native-upstream-executable.mjs';
import { BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE, projectBrowserKernelNativeRequestProfile } from './browser-kernel-native-request-profile.mjs';
import {
  isBrowserKernelPrivateRuntimePolicyEnforcer,
  readBrowserKernelPrivateRuntimePolicy,
  readBrowserKernelPrivateRuntimePolicyEnforcer,
} from './browser-kernel-private-runtime-policy.mjs';
import {
  BrowserKernelOuterReceiptSigner,
  browserKernelOuterCarrierBoundaryPortMethods,
  isBrowserKernelOuterCarrierBoundaryPort,
} from './browser-kernel-outer-network-boundary.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
// OPTIONS admits CORS preflights only: bodyless, effect-free requests the
// browser itself issues before any cross-origin action. Refusing them breaks
// every custom-header cross-origin call at the preflight step. Preflight
// responses pass through unmodified; the actual effect request still carries
// its own transition, authorization, and settlement.
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
// Bounded settle windows for closing an atomic dispatch interval: a short
// grace for click-triggered egress to claim its protected transition, then a
// bounded wait for that transition's receipt to complete.
const ATOMIC_FINISH_SETTLE_MS = 1_500;
const ATOMIC_FINISH_SETTLE_POLL_MS = 25;
const ATOMIC_RECEIPT_SETTLE_MS = 10_000;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);
const MAX_BUFFERED_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_WEBSOCKET_DIRECTION_BYTES = 64 * 1024;
const ATOMIC_FOLLOWUP_WAIT_MS = 2_000;
const WEBSOCKET_TERMINAL_REASONS = new Set([
  'byte_budget_exceeded', 'deadline_reached', 'client_ended', 'server_ended',
  'client_closed', 'server_closed', 'client_error', 'server_error',
  'upgrade_rejected', 'upstream_error',
]);
const CARRIER_ARMS = Object.freeze([
  'candidate_stripped', 'candidate_present', 'fresh_browser_read',
]);
const MOCKTTP_CARRIER_PORTS = new WeakMap();
const MOCKTTP_ARTIFACT_PORTS = new WeakMap();
const MOCKTTP_APPLICATION_READ_PORTS = new WeakMap();
const MOCKTTP_CARRIER_FENCE_TOKENS = new WeakMap();

export class BrowserKernelMockttpOuterHostError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelMockttpOuterHostError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelMockttpOuterHostError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_mockttp_outer_host_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_mockttp_outer_host_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_mockttp_outer_host_invalid', `${field} must be a UUID`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function canonicalOrigin(value, allowLoopbackTest) {
  let url;
  try { url = new URL(value); } catch {
    fail('browser_kernel_mockttp_outer_host_invalid', 'allowed origin is invalid');
  }
  const loopback = allowLoopbackTest && url.protocol === 'http:' && LOOPBACK.has(url.hostname);
  if ((!loopback && url.protocol !== 'https:') || url.origin !== value
    || url.username || url.password || url.hash) {
    fail('browser_kernel_mockttp_outer_host_invalid', 'allowed origin is unsupported');
  }
  return url.origin;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function header(value, name) {
  const selected = value?.[name];
  return Array.isArray(selected) ? selected[0] : selected;
}

function headerValues(value, name) {
  const selected = value?.[name];
  if (Array.isArray(selected)) return selected.filter(item => typeof item === 'string');
  return typeof selected === 'string' ? [selected] : [];
}

function cookiePairs(values, { setCookie = false } = {}) {
  const pairs = [];
  for (const raw of values) {
    const fields = setCookie ? [raw.split(';', 1)[0]] : raw.split(';');
    for (const field of fields) {
      const pair = field.trim();
      const separator = pair.indexOf('=');
      if (separator <= 0 || separator === pair.length - 1) continue;
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1).trim();
      if (!name || !value || /[\u0000-\u001f\u007f]/u.test(name + value)) continue;
      pairs.push(`${name}=${value}`);
    }
  }
  return pairs;
}

function clonedRequestHeaders(value, { allowProxyMarker = false } = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('browser_kernel_mockttp_outer_host_request_refused', 'request headers are invalid');
  }
  const result = {};
  let bytes = 0;
  for (const [rawName, rawValue] of Object.entries(value)) {
    const name = rawName.toLowerCase();
    if (!allowProxyMarker && name === 'proxy-authorization') {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'browser proxy authorization is unsupported',
      );
    }
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    if (!name || values.length < 1 || values.some(item => typeof item !== 'string')) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'request headers are invalid');
    }
    const cloned = values.map(item => `${item}`);
    bytes += cloned.reduce(
      (total, item) => total + Buffer.byteLength(`${name}: ${item}\r\n`), 0,
    );
    if (bytes > 64 * 1024) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'request headers are not bounded');
    }
    result[name] = cloned.length === 1 ? cloned[0] : Object.freeze(cloned);
  }
  return Object.freeze(result);
}

function headersWithout(value, names) {
  const omitted = new Set(names);
  return Object.freeze(Object.fromEntries(
    Object.entries(value).filter(([name]) => !omitted.has(name)),
  ));
}

function strippedCookieHeaders(headers, candidatePairs) {
  const candidates = new Set(candidatePairs);
  const values = headerValues(headers, 'cookie');
  const counts = new Map(candidatePairs.map(pair => [pair, 0]));
  const stripped = [];
  for (const raw of values) {
    const retained = [];
    for (const field of raw.split(';')) {
      const pair = field.trim();
      if (candidates.has(pair)) {
        counts.set(pair, (counts.get(pair) ?? 0) + 1);
      } else if (pair.length > 0) retained.push(pair);
    }
    if (retained.length > 0) stripped.push(retained.join('; '));
  }
  if ([...counts.values()].some(count => count !== 1)) {
    fail(
      'browser_kernel_mockttp_outer_host_request_refused',
      'candidate carrier removal is not exact and unambiguous',
    );
  }
  const next = { ...headers };
  if (stripped.length === 0) delete next.cookie;
  else next.cookie = stripped.length === 1 ? stripped[0] : Object.freeze(stripped);
  return Object.freeze(next);
}

function parsedSetCookieActions(values, target, nowMs) {
  const actions = [];
  for (const raw of values) {
    let cookie;
    try { cookie = Cookie.parse(raw); } catch { cookie = null; }
    if (!cookie || !cookie.key || Buffer.byteLength(raw) > 4096) continue;
    const pair = `${cookie.key}=${cookie.value}`;
    if (/[^\u0021-\u007e]/u.test(pair) || cookie.domain !== null) continue;
    const hostOnly = true;
    const domain = canonicalDomain(target.hostname);
    const path = cookie.path ?? defaultPath(target.pathname);
    const partitioned = cookie.extensions?.some(
      extension => extension.trim().toLowerCase() === 'partitioned',
    ) ?? false;
    const maxAge = typeof cookie.maxAge === 'number' ? cookie.maxAge : null;
    const expiresAtMs = maxAge !== null
      ? maxAge <= 0 ? 0 : Math.min(Number.MAX_SAFE_INTEGER, nowMs + maxAge * 1000)
      : cookie.expires instanceof Date ? cookie.expires.getTime() : Number.MAX_SAFE_INTEGER;
    if (!domain || typeof path !== 'string' || !path.startsWith('/')
      || cookie.secure && target.protocol !== 'https:'
      || partitioned || cookie.sameSite === 'none' && !cookie.secure
      || cookie.key.startsWith('__Secure-') && !cookie.secure
      || cookie.key.startsWith('__Host-')
        && (!cookie.secure || !hostOnly || path !== '/')) continue;
    actions.push(Object.freeze({
      name: cookie.key,
      pair,
      domain,
      path,
      hostOnly,
      secure: cookie.secure === true,
      expiresAtMs,
      live: cookie.value.length > 0 && expiresAtMs > nowMs,
    }));
  }
  return actions;
}

function cookieScopeMatches(tuple, target, nowMs) {
  return (!tuple.secure || target.protocol === 'https:')
    && canonicalDomain(target.hostname) === tuple.domain
    && pathMatch(target.pathname, tuple.path)
    && tuple.expiresAtMs > nowMs;
}

function headerBytes(rawHeaders) {
  if (!Array.isArray(rawHeaders)) return 1;
  return Math.max(1, rawHeaders.reduce(
    (total, item) => total + Buffer.byteLength(`${item?.[0] ?? ''}: ${item?.[1] ?? ''}\r\n`),
    2,
  ));
}

function bodyBytes(body, field) {
  if (!body || !Buffer.isBuffer(body.buffer)
    || body.buffer.length > MAX_BUFFERED_MESSAGE_BYTES) {
    fail('browser_kernel_mockttp_outer_host_request_refused', `${field} is not bounded`);
  }
  return body.buffer.length;
}

function isLoopbackAddress(address, family) {
  return family === 4 ? address.startsWith('127.') : family === 6 && address === '::1';
}

function isPublicIpv4(address) {
  const octets = address.split('.').map(Number);
  if (octets.length !== 4
    || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function isPublicIpv6(address) {
  const normalized = address.toLowerCase().split('%')[0];
  if (normalized.startsWith('::ffff:')) return isPublicIpv4(normalized.slice('::ffff:'.length));
  const firstHextet = Number.parseInt(normalized.split(':', 1)[0], 16);
  return Number.isInteger(firstHextet)
    && firstHextet >= 0x2000 && firstHextet <= 0x3fff
    && !normalized.startsWith('2001:db8:');
}

function resolutionMatchesClass(resolution) {
  if (resolution.resolvedAddressClass === 'loopback_test') {
    return isLoopbackAddress(resolution.resolvedAddress, resolution.addressFamily);
  }
  return resolution.addressFamily === 4
    ? isPublicIpv4(resolution.resolvedAddress)
    : isPublicIpv6(resolution.resolvedAddress);
}

function isRenderableHtmlDocument(response) {
  return response.statusCode === 200 && isInlineHtmlResponse(response);
}

function isInlineHtmlResponse(response) {
  const disposition = header(response.headers, 'content-disposition');
  if (typeof disposition === 'string'
    && disposition.split(';', 1)[0].trim().toLowerCase() === 'attachment') {
    return false;
  }
  const contentType = header(response.headers, 'content-type');
  if (typeof contentType !== 'string') return false;
  return contentType.split(';', 1)[0].trim().toLowerCase() === 'text/html';
}

function topDocumentResponseClass(response) {
  const statusCode = response.statusCode;
  if (REDIRECTS.has(statusCode)) return 'redirect_only';
  if ([204, 205].includes(statusCode)) return 'no_content';
  if (statusCode >= 400 && statusCode <= 499) return 'client_error';
  if (statusCode >= 500 && statusCode <= 599) return 'server_error';
  if (statusCode !== 200) return 'status_unsupported';
  const disposition = header(response.headers, 'content-disposition');
  if (typeof disposition === 'string'
    && disposition.split(';', 1)[0].trim().toLowerCase() === 'attachment') {
    return 'download';
  }
  const contentType = header(response.headers, 'content-type');
  if (typeof contentType !== 'string') return 'content_type_missing';
  return contentType.split(';', 1)[0].trim().toLowerCase() === 'text/html'
    ? 'renderable_html' : 'content_type_unsupported';
}

function effectiveRedirectMethod(method, status) {
  if ([307, 308].includes(status)) return method;
  if (status === 303) return ['GET', 'HEAD'].includes(method) ? method : 'GET';
  return method === 'POST' ? 'GET' : method;
}

/**
 * Target-host producer for APC's outer-network permit/receipt contract.
 *
 * Mockttp performs browser-compatible HTTP(S) proxying, but receives no APC
 * authority of its own. Every request first becomes a fixed transition
 * candidate. Only the APC authority port may return a one-use permit. A
 * response then becomes an outer-host-signed receipt before any evidence can
 * enter APC's witness ledger. Raw request/response data is never returned.
 */
export class BrowserKernelMockttpOuterHost {
  #activeAttempt = null;
  #activeAuthorityPins = new Map();
  #allowedOrigins;
  #allowLoopbackTest;
  // Per-carrier keyed commitments remain transient and are tagged with the
  // exact credential attempt whose protected request (or factor/redirect
  // descendant) established them. Raw carrier names and values never leave
  // the request callback.
  #authenticationCarriers = new Map();
  #preCredentialCarrierPairs = new Set();
  #attachment = null;
  #clock;
  #commitKey;
  #credentialRootAttemptId = null;
  #documentGeneration = 0;
  #dialer;
  #currentTopDocument = null;
  #getLocal;
  #hostIdentity;
  #https;
  #initialNavigationTargetUrlSha256;
  #requireExactInitialNavigation;
  #r3ApplicationTarget = null;
  #r3ApplicationDomain = null;
  #r3ResourceRecords = new Map();
  #r3TargetFailed = false;
  #r3ReadFence = null;
  #initialTargetRequestObserved = false;
  #initialTargetRequestWasFirst = false;
  #initialTargetRequestMethod = null;
  #initialTargetRequestStage = null;
  #nextSequence = 0;
  #lastProjectedProxySequence = -1;
  #lastTopDocumentResponseClass = null;
  #allowedHttpRequestCount = 0;
  #htmlAcceptWithoutDocumentCount = 0;
  #navigationHintWithoutDocumentCount = 0;
  #pending = new Map();
  #pendingDocumentContinuation = null;
  #pendingRedirects = new Map();
  #pendingWebSockets = new Map();
  #pinQueues = new Map();
  #proxyUrl = null;
  #proxyTrustSpkiSha256Base64 = null;
  #receiptKey;
  #resolveDestination;
  #runtimePolicy = null;
  #nativeUpstreamEnabled = false;
  #server = null;
  #signer = null;
  #issuedSettlements = new Set();
  #channelViolationCount = 0;
  #inFlightOrdinaryHttpCallbacks = 0;
  #inFlightTopDocumentCallbacks = 0;
  #inFlightOrdinaryWebSocketCallbacks = 0;
  #closed = false;
  #retainedCarrierTemplate = null;
  #activeCarrierFence = null;
  #carrierChallengePort = null;
  #carrierBoundaryPort = null;
  #carrierProbeMarkers = new Map();
  #pendingCarrierProbes = new Map();
  #issuedCarrierRecords = new Map();
  #carrierPoisoned = false;
  #artifactPort = null;
  #applicationReadPort = null;
  #artifactHandles = new WeakMap();
  #artifactLeases = new Map();
  #artifactRequests = new Map();
  #artifactSeenPermits = new Set();
  #artifactSeenRequests = new Set();
  #artifactDocumentEligible = false;

  constructor({
    allowedOrigins,
    commitmentKey,
    receiptKey,
    hostIdentity,
    initialNavigationTargetUrlSha256 = null,
    requireExactInitialNavigation = false,
    r3ApplicationTarget = null,
    https = null,
    allowLoopbackTest = false,
    resolveDestination = null,
    mockttpFactory = getLocal,
    upstreamDialer = null,
    egressProxy = undefined,
    runtimePolicyEnforcer = null,
    nativeUpstreamExecutable = null,
    clock = Date.now,
  } = {}) {
    if (!Array.isArray(allowedOrigins) || allowedOrigins.length < 1
      || allowedOrigins.length > 32 || new Set(allowedOrigins).size !== allowedOrigins.length
      || !Buffer.isBuffer(commitmentKey) || commitmentKey.length !== 32
      || !Buffer.isBuffer(receiptKey) || receiptKey.length !== 32
      || typeof mockttpFactory !== 'function' || typeof clock !== 'function'
      || typeof allowLoopbackTest !== 'boolean'
      || typeof requireExactInitialNavigation !== 'boolean'
      || initialNavigationTargetUrlSha256 !== null
        && !SHA256.test(initialNavigationTargetUrlSha256)
      || resolveDestination !== null && typeof resolveDestination !== 'function'
      || runtimePolicyEnforcer !== null
        && !isBrowserKernelPrivateRuntimePolicyEnforcer(runtimePolicyEnforcer)
      || runtimePolicyEnforcer !== null && upstreamDialer !== null
      || nativeUpstreamExecutable !== null
        && (!isBrowserKernelPrivateNativeUpstreamExecutable(nativeUpstreamExecutable)
          || runtimePolicyEnforcer === null || upstreamDialer !== null)
      || upstreamDialer !== null
        && (typeof upstreamDialer.start !== 'function'
          || typeof upstreamDialer.issuePin !== 'function'
          || typeof upstreamDialer.issueHttpPin !== 'function'
          || typeof upstreamDialer.issueWebSocketPin !== 'function'
          || typeof upstreamDialer.close !== 'function')) {
      fail('browser_kernel_mockttp_outer_host_configuration_invalid', 'outer host configuration is invalid');
    }
    exact(hostIdentity, [
      'outerAttestationSha256', 'hostProcessSha256', 'profileSha256',
      'networkNamespaceSha256',
    ], 'host identity');
    for (const [field, value] of Object.entries(hostIdentity)) digest(value, field);
    if (https !== null) {
      exact(https, ['key', 'cert'], 'HTTPS CA');
      try {
        const certificate = new X509Certificate(https.cert);
        this.#proxyTrustSpkiSha256Base64 = createHash('sha256').update(
          certificate.publicKey.export({ type: 'spki', format: 'der' }),
        ).digest('base64');
      } catch {
        fail('browser_kernel_mockttp_outer_host_configuration_invalid', 'HTTPS CA is invalid');
      }
    }
    this.#allowLoopbackTest = allowLoopbackTest;
    this.#allowedOrigins = Object.freeze(allowedOrigins.map(origin => (
      canonicalOrigin(origin, allowLoopbackTest)
    )));
    if (new Set(this.#allowedOrigins).size !== this.#allowedOrigins.length) {
      fail('browser_kernel_mockttp_outer_host_configuration_invalid', 'allowed origins are not unique');
    }
    if (runtimePolicyEnforcer !== null) {
      const binding = readBrowserKernelPrivateRuntimePolicyEnforcer(runtimePolicyEnforcer);
      const policy = readBrowserKernelPrivateRuntimePolicy(binding.policy);
      const policyPort = snapshotBrowserKernelResourceRecord(runtimePolicyEnforcer, {
        methods: ['checkTransition'],
      }, {
        fail,
        code: 'browser_kernel_mockttp_outer_host_configuration_invalid',
        field: 'runtime policy owner',
      });
      const hostOriginSha256s = this.#allowedOrigins.map(sha256).sort();
      if (hostOriginSha256s.length !== policy.allowedOriginSha256s.length
        || hostOriginSha256s.some((item, index) => item !== policy.allowedOriginSha256s[index])) {
        fail('browser_kernel_mockttp_outer_host_configuration_invalid', 'host origin scope is not the signed runtime policy scope');
      }
      this.#runtimePolicy = Object.freeze({
        leaseId: binding.leaseId,
        flowId: binding.flowId,
        checkTransition: policyPort.checkTransition,
      });
    }
    const hasPublicOrigin = this.#allowedOrigins.some(
      origin => !LOOPBACK.has(new URL(origin).hostname),
    );
    if (hasPublicOrigin && initialNavigationTargetUrlSha256 === null) {
      fail(
        'browser_kernel_mockttp_outer_host_configuration_invalid',
        'public origins require an initial navigation commitment',
      );
    }
    if (requireExactInitialNavigation && initialNavigationTargetUrlSha256 === null) {
      fail(
        'browser_kernel_mockttp_outer_host_configuration_invalid',
        'exact initial navigation requires an immutable target commitment',
      );
    }
    if (r3ApplicationTarget !== null) {
      const domain = readNoAuthReadR3LocalTargetDomain(r3ApplicationTarget);
      if (!requireExactInitialNavigation || !allowLoopbackTest
        || this.#allowedOrigins.length !== 1 || this.#allowedOrigins[0] !== domain.origin
        || initialNavigationTargetUrlSha256 !== sha256(`${domain.origin}/`)) {
        fail('browser_kernel_mockttp_outer_host_configuration_invalid', 'R3 target is detached from its exact root');
      }
      this.#r3ApplicationTarget = r3ApplicationTarget;
      this.#r3ApplicationDomain = domain;
    }
    if (hasPublicOrigin && resolveDestination === null) {
      fail(
        'browser_kernel_mockttp_outer_host_configuration_invalid',
        'public origins require an outer-host DNS decision port',
      );
    }
    this.#commitKey = Buffer.from(commitmentKey);
    this.#receiptKey = Buffer.from(receiptKey);
    this.#resolveDestination = resolveDestination ?? (async ({ hostname }) => {
      const rawAddress = hostname === 'localhost' ? '127.0.0.1'
        : hostname.startsWith('[') && hostname.endsWith(']')
          ? hostname.slice(1, -1) : hostname;
      return {
        dnsDecisionSha256: this.#commit('DNS', { hostname, addressClass: 'loopback_test' }),
        resolvedAddressClass: 'loopback_test',
        resolvedAddress: rawAddress,
        addressFamily: isIP(rawAddress),
      };
    });
    this.#dialer = upstreamDialer ?? new BrowserKernelPinnedUpstreamDialer({
      commitmentKey: createHmac('sha256', commitmentKey)
        .update('APC-BROWSER-KERNEL-PINNED-DIALER-V1').digest(),
      clock,
      runtimePolicyEnforcer,
      nativeUpstreamExecutable,
      proxy: egressProxy,
    });
    this.#nativeUpstreamEnabled = nativeUpstreamExecutable !== null;
    this.#hostIdentity = Object.freeze({ ...hostIdentity });
    this.#initialNavigationTargetUrlSha256 = initialNavigationTargetUrlSha256;
    this.#requireExactInitialNavigation = requireExactInitialNavigation;
    this.#https = https === null ? null : Object.freeze({ ...https });
    this.#getLocal = mockttpFactory;
    this.#clock = clock;
  }

  #commit(label, value) {
    return createHmac('sha256', this.#commitKey)
      .update(`APC-BROWSER-KERNEL-MOCKTTP-HOST-${label}-V1\0${canonicalJson(value)}`)
      .digest('hex');
  }

  #readR3TargetDomain() {
    if (this.#closed || this.#r3TargetFailed || this.#r3ApplicationTarget === null) {
      fail('browser_kernel_mockttp_outer_host_r3_target_invalid', 'R3 target evidence is unavailable');
    }
    try {
      const domain = readNoAuthReadR3LocalTargetDomain(this.#r3ApplicationTarget);
      if (domain.targetInstanceId !== this.#r3ApplicationDomain.targetInstanceId
        || domain.origin !== this.#r3ApplicationDomain.origin
        || domain.assetManifestSha256 !== this.#r3ApplicationDomain.assetManifestSha256) {
        fail('browser_kernel_mockttp_outer_host_r3_target_invalid', 'R3 target instance changed');
      }
      return domain;
    } catch (error) {
      this.#invalidateR3TargetEvidence();
      throw error;
    }
  }

  #invalidateR3TargetEvidence() {
    // A blocked or incomplete attempt is not a clean immutable read. Keep the
    // original receipts, but never republish earlier correspondence as current.
    // This latch is R3-only and has no reset within the host lifetime.
    if (this.#r3ApplicationTarget !== null) this.#r3TargetFailed = true;
  }

  // The private foundation supplies this as a pre-action commitment, not an
  // authority or a host assertion about native control provenance. The host
  // can nevertheless verify its fixed digest and independently bind it to the
  // retained original receipt and the currently owned immutable resource.
  #validateR3PreActionResourceBinding(binding, resource, settled = null) {
    const witness = binding.preActionResourceBinding;
    exact(witness, [
      'schema', 'sourceSha256', 'leaseId', 'correspondenceSha256', 'contextGraphSha256',
      'candidateId', 'preCaptureSha256', 'runtimeBindingSha256', 'sessionNonceSha256',
      'goalContractDigest', 'targetInstanceId', 'assetManifestSha256', 'targetUrlSha256',
      'representationSha256', 'initialReceiptSha256', 'issuedAtMs', 'expiresAtMs',
      'browserLocalEffects', 'effectClassification', 'candidateOnly', 'grantsAuthority',
      'browserAuthority', 'resourceWitnessSha256',
    ], 'R3 pre-action resource binding');
    for (const field of [
      'sourceSha256', 'correspondenceSha256', 'contextGraphSha256', 'preCaptureSha256',
      'runtimeBindingSha256', 'sessionNonceSha256', 'goalContractDigest', 'assetManifestSha256',
      'targetUrlSha256', 'representationSha256', 'initialReceiptSha256', 'resourceWitnessSha256',
    ]) digest(witness[field], field);
    identity(witness.leaseId, 'R3 resource witness leaseId');
    // The R3 projector derives this hash-only ID from the correspondence;
    // an arbitrary caller string is neither that ID nor a native attestation.
    if (witness.candidateId !== `r3-control-${witness.correspondenceSha256.slice(0, 32)}`) {
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 resource witness candidateId is invalid');
    }
    identity(witness.targetInstanceId, 'R3 resource witness targetInstanceId');
    if (!Number.isSafeInteger(witness.issuedAtMs) || witness.issuedAtMs < 0
      || !Number.isSafeInteger(witness.expiresAtMs) || witness.expiresAtMs <= this.#clock()
      || witness.issuedAtMs > this.#clock()
      || witness.expiresAtMs < binding.expiresAtMs
      || witness.schema !== 'apc-no-auth-read-r3-pre-action-resource-binding.v1'
      || witness.leaseId !== binding.activationRequest.leaseId
      || witness.correspondenceSha256 !== binding.correspondenceSha256
      || witness.preCaptureSha256 !== binding.preCaptureSha256
      || witness.runtimeBindingSha256 !== binding.runtimeBindingSha256
      || witness.sessionNonceSha256 !== binding.sessionNonceSha256
      || witness.goalContractDigest !== binding.goalContractDigest
      || witness.targetUrlSha256 !== sha256(binding.targetUrl)
      || witness.browserLocalEffects !== 'unknown' || witness.effectClassification !== 'unclassified'
      || witness.candidateOnly !== true || witness.grantsAuthority !== false
      || witness.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 pre-action resource binding is detached');
    }
    const { resourceWitnessSha256, ...core } = witness;
    if (resourceWitnessSha256 !== sha256(
      'APC-NO-AUTH-READ-R3-PRE-ACTION-RESOURCE-BINDING-V1\0' + canonicalJson(core),
    )) {
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 pre-action resource binding digest is detached');
    }
    const domain = settled?.domain ?? this.#readR3TargetDomain();
    const original = [...this.#r3ResourceRecords.values()].filter(record => (
      record.sequence === 0 && record.method === 'GET'
        && record.resource.resourceUrlSha256 === this.#initialNavigationTargetUrlSha256
    ));
    if (original.length !== 1
      || original[0].receiptHmacSha256 !== witness.initialReceiptSha256
      || original[0].leaseId !== witness.leaseId
      || original[0].resource.targetInstanceId !== witness.targetInstanceId
      || original[0].resource.assetManifestSha256 !== witness.assetManifestSha256
      || resource.targetInstanceId !== domain.targetInstanceId
      || resource.targetInstanceId !== witness.targetInstanceId
      || resource.assetManifestSha256 !== domain.assetManifestSha256
      || resource.assetManifestSha256 !== witness.assetManifestSha256
      || resource.resourceUrlSha256 !== witness.targetUrlSha256
      || resource.representationSha256 !== witness.representationSha256) {
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 pre-action resource does not match the owned root or target');
    }
    return witness;
  }

  #hasR3ProtectedResourceRecord(fence, attempt) {
    return [...this.#r3ResourceRecords.values()].some(record => (
      record.readDispatchBinding === fence.commitment
        && record.atomicAttemptId === attempt.attemptId
        && record.receiptHmacSha256 !== fence.binding.preActionResourceBinding.initialReceiptSha256
        && record.resource.resourceUrlSha256
          === fence.binding.preActionResourceBinding.targetUrlSha256
        && record.resource.representationSha256
          === fence.binding.preActionResourceBinding.representationSha256
    ));
  }

  armR3ExactResourceFence(value) {
    try {
      if (arguments.length !== 1 || this.#r3ReadFence !== null || !this.#attachment
        || !this.#server || this.#activeAttempt !== null || this.#activeCarrierFence !== null) {
        fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 read fence is detached or already used');
      }
      const settled = this.readR3TargetEvidence();
      if (!settled.resources.some(record => record.sequence === 0 && record.method === 'GET'
        && record.resource.resourceUrlSha256 === this.#initialNavigationTargetUrlSha256)) {
        fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 read fence lacks its accepted initial resource');
      }
      const binding = snapshotBrowserKernelPlainData(value, {
        fail, code: 'browser_kernel_mockttp_outer_host_r3_fence_invalid', field: 'R3 exact resource fence',
      });
      exact(binding, ['schema', 'activationRequest', 'targetUrl', 'correspondenceSha256',
        'preCaptureSha256', 'runtimeBindingSha256', 'sessionNonceSha256', 'goalContractDigest',
        'expiresAtMs', 'candidateOnly', 'grantsAuthority', 'browserAuthority',
        'preActionResourceBinding'], 'R3 exact resource fence');
      const request = validateBrowserKernelRequest(binding.activationRequest);
      for (const field of ['correspondenceSha256', 'preCaptureSha256', 'runtimeBindingSha256',
        'sessionNonceSha256', 'goalContractDigest']) digest(binding[field], field);
      if (binding.schema !== 'apc-no-auth-read-r3-exact-resource-fence.v1'
        || request.operation !== 'control.activate' || request.leaseId !== this.#attachment.leaseId
        || request.payload.activationKind !== 'follow_read' || request.payload.dispatchClass !== 'nonsecret'
        || !Number.isSafeInteger(binding.expiresAtMs) || binding.expiresAtMs <= this.#clock()
        || binding.expiresAtMs > request.deadlineAtMs || binding.candidateOnly !== true
        || binding.grantsAuthority !== false || binding.browserAuthority !== false) {
        fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 read fence is not its live nonsecret activation');
      }
      // The private foundation derives this href from its retained resolve
      // response. The host independently requires its original owned manifest.
      const resource = readNoAuthReadR3LocalTargetResource(this.#r3ApplicationTarget, binding.targetUrl);
      const resourceWitness = this.#validateR3PreActionResourceBinding(binding, resource, settled);
      const token = Object.freeze({ schema: 'apc-no-auth-read-r3-private-fence-handle.v1' });
      const commitment = Object.freeze({
        schema: 'apc-no-auth-read-r3-read-dispatch-binding.v1',
        fenceSha256: sha256('APC-NO-AUTH-READ-R3-EXACT-RESOURCE-FENCE-V1\0'
          + canonicalJson({ binding, domain: settled.domain, resource })),
        activationRequestSha256: sha256(canonicalJson(request)), activationRequestSequence: request.sequence,
        correspondenceSha256: binding.correspondenceSha256, preCaptureSha256: binding.preCaptureSha256,
        runtimeBindingSha256: binding.runtimeBindingSha256, sessionNonceSha256: binding.sessionNonceSha256,
        goalContractDigest: binding.goalContractDigest, leaseId: request.leaseId,
        attemptId: request.payload.attemptId, permitSha256: request.payload.actionPermitSha256,
        targetUrlSha256: resource.resourceUrlSha256, representationSha256: resource.representationSha256,
        assetManifestSha256: resource.assetManifestSha256, expiresAtMs: binding.expiresAtMs,
        resourceWitnessSha256: resourceWitness.resourceWitnessSha256,
        contextGraphSha256: resourceWitness.contextGraphSha256, candidateId: resourceWitness.candidateId,
        targetInstanceId: resourceWitness.targetInstanceId,
        candidateOnly: true, grantsAuthority: false, browserAuthority: false,
      });
      this.#r3ReadFence = { token, binding, commitment, phase: 'armed', requestId: null };
      return token;
    } catch (error) {
      this.#invalidateR3TargetEvidence();
      throw error;
    }
  }

  finishR3ExactResourceFence(token, succeeded) {
    const fence = this.#r3ReadFence;
    if (arguments.length !== 2 || fence === null || token !== fence.token
      || typeof succeeded !== 'boolean' || fence.phase === 'retired') {
      this.#invalidateR3TargetEvidence();
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 read fence retirement is detached');
    }
    const incomplete = fence.phase !== 'completed' || fence.binding.expiresAtMs <= this.#clock();
    if (!succeeded || incomplete) {
      this.#invalidateR3TargetEvidence();
    }
    // Keep the identity and used state until teardown. No rearm after an
    // uncertain send; a late native delivery must not find new authority.
    fence.phase = 'retired';
    if (succeeded) this.#readR3TargetDomain();
    return true;
  }

  #checkR3RequestFence(request, target, isTopDocument, atomicAttempt, initialRequest, transitionKind) {
    if (this.#r3ApplicationTarget === null) return null;
    this.#readR3TargetDomain();
    if (initialRequest) return null;
    const fence = this.#r3ReadFence;
    if (fence === null) {
      if (!isTopDocument) return null;
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 document read has no source activation fence');
    }
    if (isTopDocument) {
      const activation = fence.binding.activationRequest;
      const resource = readNoAuthReadR3LocalTargetResource(this.#r3ApplicationTarget, target.href);
      this.#validateR3PreActionResourceBinding(fence.binding, resource);
      if (fence.phase !== 'active' || fence.binding.expiresAtMs <= this.#clock()
        || atomicAttempt === null || this.#activeAttempt !== atomicAttempt
        || atomicAttempt.attemptId !== activation.payload.attemptId
        || atomicAttempt.permitSha256 !== activation.payload.actionPermitSha256
        || transitionKind !== 'initial_navigation'
        || request.method !== 'GET' || request.url !== fence.binding.targetUrl
        || target.href !== fence.binding.targetUrl
        || fence.requestId !== null && fence.requestId !== request.id) {
        fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 document request differs from its exact activation fence');
      }
      fence.requestId = request.id;
      return fence;
    }
    if (fence.phase === 'armed' || fence.phase === 'active'
      && this.#activeAttempt?.protectedReceiptCompleted !== true
      || transitionKind !== 'subresource' || !['GET', 'HEAD'].includes(request.method)) {
      fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 passive request is outside its protected read interval');
    }
    readNoAuthReadR3LocalTargetResource(this.#r3ApplicationTarget, target.href);
    return null;
  }

  readR3TargetEvidence(...args) {
    if (args.length !== 0 || this.#server === null || this.#pending.size !== 0
      || this.#inFlightOrdinaryHttpCallbacks !== 0 || this.#inFlightOrdinaryWebSocketCallbacks !== 0) {
      fail('browser_kernel_mockttp_outer_host_r3_target_invalid', 'R3 target readout is zero-input, live, and settled only');
    }
    return Object.freeze({
      schema: 'apc-no-auth-read-r3-outer-target-evidence.v1',
      domain: this.#readR3TargetDomain(),
      resources: Object.freeze([...this.#r3ResourceRecords.values()].sort((a, b) => a.sequence - b.sequence)),
      candidateOnly: true, grantsAuthority: false, browserAuthority: false,
    });
  }

  // Read-only source-owned correspondence for a prospective R3 resource. This
  // neither issues a transition nor arms the exact-resource fence. It is only
  // available after the independently accepted initial document establishes
  // the live target instance and its immutable asset manifest.
  readR3TargetResource(...args) {
    try {
      if (args.length !== 1) {
        fail('browser_kernel_mockttp_outer_host_r3_target_invalid', 'R3 resource readout requires one exact URL');
      }
      const settled = this.readR3TargetEvidence();
      const initialResource = settled.resources.find(record => record.sequence === 0
        && record.method === 'GET'
        && record.resource.resourceUrlSha256 === this.#initialNavigationTargetUrlSha256);
      if (initialResource === undefined) {
        fail('browser_kernel_mockttp_outer_host_r3_target_invalid', 'R3 resource readout lacks its accepted initial resource');
      }
      const resource = readNoAuthReadR3LocalTargetResource(this.#r3ApplicationTarget, args[0]);
      return Object.freeze({
        schema: 'apc-no-auth-read-r3-owned-outer-resource.v1',
        domain: settled.domain,
        initialResource,
        resource,
        candidateOnly: true,
        grantsAuthority: false,
        browserAuthority: false,
      });
    } catch (error) {
      // This reader is part of the same immutable-target evidence lifetime as
      // the fence. A malformed, unsettled, or off-manifest lookup cannot leave
      // a previously read target correspondence publishable.
      this.#invalidateR3TargetEvidence();
      throw error;
    }
  }

  #recordR3Resource(response, pending, receipt, record) {
    if (this.#r3ApplicationTarget === null) return;
    const domain = this.#readR3TargetDomain();
    const resource = readNoAuthReadR3LocalTargetResource(this.#r3ApplicationTarget, pending.targetHref);
    if (pending.r3ReadDispatchBinding !== null) {
      const fence = this.#r3ReadFence;
      if (fence === null || fence.phase !== 'active' || fence.requestId !== pending.requestId
        || pending.protectedTransition !== true || pending.r3ReadDispatchBinding !== fence.commitment) {
        fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 protected response is detached from its active fence');
      }
      this.#validateR3PreActionResourceBinding(fence.binding, resource);
    }
    const method = pending.candidate.effectiveMethod;
    const payload = response.body?.buffer;
    const rawHeaderValues = name => response.rawHeaders
      .filter(([key]) => key.toLowerCase() === name).map(([, value]) => value);
    const contentTypes = rawHeaderValues('content-type');
    const contentLengths = rawHeaderValues('content-length');
    if (this.#r3ResourceRecords.size >= 128 || this.#r3ResourceRecords.has(receipt.receiptHmacSha256)
      || resource.targetInstanceId !== domain.targetInstanceId || response.statusCode !== 200
      || !['GET', 'HEAD'].includes(method) || !Buffer.isBuffer(payload)
      || contentTypes.length !== 1 || contentTypes[0] !== resource.contentType
      || response.headers['content-type'] !== resource.contentType
      || contentLengths.length !== 1 || contentLengths[0] !== `${resource.representationBytes}`
      || response.headers['content-length'] !== `${resource.representationBytes}`
      || response.headers['content-encoding'] !== undefined
      || response.headers['transfer-encoding'] !== undefined
      || (method === 'HEAD' ? payload.length !== 0
        : payload.length !== resource.representationBytes || sha256(payload) !== resource.representationSha256)) {
      fail('browser_kernel_mockttp_outer_host_r3_resource_invalid', 'HTTP response does not match the owned resource representation');
    }
    // Only after the existing signed receipt has been accepted. This record
    // cannot authorize that request retroactively, classify browser effects,
    // or replace the original receipt/journal/action join. Retain hashes only.
    this.#r3ResourceRecords.set(receipt.receiptHmacSha256, Object.freeze({
      schema: 'apc-no-auth-read-r3-outer-resource-correspondence.v1',
      resource,
      leaseId: receipt.leaseId, boundaryId: receipt.boundaryId,
      transitionId: record.transitionId, candidateSha256: record.candidateSha256,
      receiptHmacSha256: record.receiptHmacSha256, evidenceSha256: record.evidenceSha256,
      sequence: pending.candidate.sequence, boundarySequence: receipt.boundarySequence,
      egressProxySequence: record.egressProxySequence, documentProxySequence: record.documentProxySequence,
      atomicAttemptId: pending.atomicAttemptId,
      readDispatchBinding: pending.r3ReadDispatchBinding,
      method, statusCode: response.statusCode,
      responseBodySha256: sha256(payload), responseHeadersSha256: sha256(canonicalJson(response.rawHeaders)),
      observedAtMs: receipt.observedAtMs,
      candidateOnly: true, grantsAuthority: false, browserAuthority: false,
    }));
  }

  #checkRuntimePolicyTransition(candidate) {
    if (this.#runtimePolicy === null) return;
    Reflect.apply(this.#runtimePolicy.checkTransition, undefined, [candidate]);
  }

  #carrierRuntimePolicyCandidate(target, resolution, method) {
    const originSha256 = sha256(target.origin);
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-transition-candidate.v1',
      method,
      effectiveMethod: method,
      transitionKind: 'subresource',
      pageRole: 'background',
      frameRole: 'top',
      sourceOriginSha256: originSha256,
      sourceDocumentOriginSha256: null,
      destinationOriginSha256: originSha256,
      resolvedAddressClass: resolution.resolvedAddressClass,
      candidateOnly: true,
    });
  }

  #protectedResourceHmac(target, method = 'GET') {
    return this.#commit('PROTECTED-RESOURCE', {
      method,
      origin: target.origin,
      pathname: target.pathname,
      search: target.search,
    });
  }

  #cookiePairHmac(pair) {
    return this.#commit('AUTHENTICATION-COOKIE-PAIR', { pair });
  }

  #wipeRetainedCarrierTemplate() {
    this.#wipeCarrierTemplate(this.#retainedCarrierTemplate);
    this.#retainedCarrierTemplate = null;
  }

  #wipeCarrierTemplate(template) {
    if (Buffer.isBuffer(template?.sensitiveBytes)) template.sensitiveBytes.fill(0);
  }

  #carrierSensitive(template) {
    if (!Buffer.isBuffer(template?.sensitiveBytes)
      || template.sensitiveBytes.length < 1
      || template.sensitiveBytes.length > 128 * 1024) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_prepare_invalid',
        'carrier template payload is unavailable',
      );
    }
    let parsed;
    try { parsed = JSON.parse(template.sensitiveBytes.toString('utf8')); } catch { parsed = null; }
    exact(parsed, ['targetHref', 'presentHeaders', 'strippedHeaders'], 'carrier template payload');
    if (typeof parsed.targetHref !== 'string') {
      fail('browser_kernel_mockttp_outer_host_carrier_prepare_invalid', 'carrier target is invalid');
    }
    return parsed;
  }

  #settleFreshWait(state, { record = null, error = null } = {}) {
    const waiter = state?.freshWait;
    if (!waiter) return false;
    state.freshWait = null;
    if (waiter.timer !== null) clearTimeout(waiter.timer);
    if (error !== null) waiter.reject(error);
    else waiter.resolve(record);
    return true;
  }

  #freshWaitError(code, message) {
    return new BrowserKernelMockttpOuterHostError(code, message);
  }

  #revokeCarrierAuthority(error) {
    this.#closed = true;
    this.#artifactDocumentEligible = false;
    this.#abandonArtifacts();
    if (this.#artifactPort !== null) MOCKTTP_ARTIFACT_PORTS.delete(this.#artifactPort);
    if (this.#applicationReadPort !== null) MOCKTTP_APPLICATION_READ_PORTS.delete(this.#applicationReadPort);
    this.#settleFreshWait(this.#activeCarrierFence, { error });
    if (this.#activeCarrierFence !== null) {
      MOCKTTP_CARRIER_FENCE_TOKENS.delete(this.#activeCarrierFence.fenceToken);
    }
    if (this.#carrierChallengePort !== null) {
      MOCKTTP_CARRIER_PORTS.delete(this.#carrierChallengePort);
    }
  }

  #carrierTemplateCandidate({
    request, target, resolution, isTopDocument, matchedCarrierEntries,
    forwardedCredentialRootAttemptId, permit,
  }) {
    if (!isTopDocument || request.method !== 'GET'
      || forwardedCredentialRootAttemptId === null
      || matchedCarrierEntries.length < 1
      || headerValues(request.headers, 'authorization').length !== 0) return null;
    const presentHeaders = this.#providerRequestHeaders(request, target);
    const candidatePairs = matchedCarrierEntries.map(([, carrier]) => carrier.pair);
    if (new Set(candidatePairs).size !== candidatePairs.length) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'candidate carrier set is ambiguous',
      );
    }
    const strippedHeaders = strippedCookieHeaders(presentHeaders, candidatePairs);
    const allPairs = cookiePairs(headerValues(presentHeaders, 'cookie'));
    const candidateSet = new Set(candidatePairs);
    const ambientPairs = allPairs.filter(pair => !candidateSet.has(pair));
    // Reload controls are volatile browser transport metadata. They are not
    // carrier material and are excluded from the stable noncandidate join;
    // both counterfactual arms still replay the complete entry vector.
    const noncandidateHeaders = headersWithout(
      presentHeaders, ['cookie', 'cache-control', 'pragma'],
    );
    const carrierDescriptors = matchedCarrierEntries.map(([token, carrier]) => Object.freeze({
      token,
      pairHmacSha256: carrier.pairHmacSha256,
      domain: carrier.domain,
      path: carrier.path,
      hostOnly: carrier.hostOnly,
      secure: carrier.secure,
      expiresAtMs: carrier.expiresAtMs,
      credentialRootAttemptId: carrier.credentialRootAttemptId,
    }));
    const commitments = Object.freeze({
      targetOriginSha256: sha256(target.origin),
      targetUrlHmacSha256: this.#commit('CARRIER-TARGET-URL', { href: target.href }),
      protectedResourceHmacSha256: this.#protectedResourceHmac(target, 'GET'),
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      upstreamStackHmacSha256: this.#commit('CARRIER-UPSTREAM-STACK', {
        outerAttestationSha256: this.#hostIdentity.outerAttestationSha256,
        hostProcessSha256: this.#hostIdentity.hostProcessSha256,
        dnsDecisionSha256: resolution.dnsDecisionSha256,
        resolvedAddress: resolution.resolvedAddress,
        addressFamily: resolution.addressFamily,
        httpsVerificationMode: this.#allowLoopbackTest
          ? 'isolated_loopback_fixture' : 'strict_origin_tls',
        mockttpPinnedDialer: true,
      }),
      noncandidateRequestHeadersHmacSha256:
        this.#commit('CARRIER-NONCANDIDATE-HEADERS', noncandidateHeaders),
      ambientCarrierSetHmacSha256: this.#commit(
        'CARRIER-AMBIENT-SET', ambientPairs.map(pair => this.#cookiePairHmac(pair)),
      ),
      candidateCarrierSetHmacSha256: this.#commit(
        'CARRIER-CANDIDATE-SET', carrierDescriptors.map(carrier => ({
          token: carrier.token,
          pairHmacSha256: carrier.pairHmacSha256,
          domain: carrier.domain,
          path: carrier.path,
          secure: carrier.secure,
          credentialRootAttemptId: carrier.credentialRootAttemptId,
        })),
      ),
      strippedRequestHeadersHmacSha256:
        this.#commit('CARRIER-STRIPPED-HEADERS', strippedHeaders),
      presentRequestHeadersHmacSha256:
        this.#commit('CARRIER-PRESENT-HEADERS', presentHeaders),
    });
    return Object.freeze({
      sensitiveBytes: Buffer.from(canonicalJson({
        targetHref: target.href,
        presentHeaders,
        strippedHeaders,
      }), 'utf8'),
      carriers: Object.freeze(carrierDescriptors),
      resolution: Object.freeze({ ...resolution }),
      credentialRootAttemptId: forwardedCredentialRootAttemptId,
      expiresAtMs: Math.min(
        permit.expiresAtMs,
        ...carrierDescriptors.map(carrier => carrier.expiresAtMs),
      ),
      commitments,
    });
  }

  #nativeRequestBinding(request, target, requiredAlpn = null) {
    if (!this.#nativeUpstreamEnabled || target.protocol !== 'https:') return null;
    const selected = requiredAlpn === null ? ['h2', 'http/1.1'] : [requiredAlpn];
    const input = Object.freeze({ url: target.href, method: request.method,
      headers: this.#providerRequestHeaders(request, target), body: request.body.buffer });
    const expected = Object.freeze(Object.fromEntries(selected.map(protocol => {
      const projection = projectBrowserKernelNativeRequestProfile({ request: input, protocol });
      return [protocol, Object.freeze({ semanticSha256: projection.semanticSha256,
        projectionSha256: projection.projectionSha256 })];
    })));
    return Object.freeze({ binding: Object.freeze({ request: input, requiredAlpn }), expected });
  }

  #nativeTransportEvidence(pin, expected, retained = null) {
    if (expected === null) return null;
    const evidence = this.#dialer.readNativeTransportEvidence(pin);
    const fields = ['executableSha256', 'executableProfileSha256', 'semanticSha256',
      'projectionSha256', 'invocationSha256'];
    if (!evidence || evidence.schema !== 'apc-browser-kernel-native-transport-evidence.v1'
      || evidence.transportProfile !== BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE
      || !['TLS1.2', 'TLS1.3'].includes(evidence.tlsVersion)
      || fields.some(field => !SHA256.test(evidence[field]))
      || !Object.hasOwn(expected, evidence.alpn)
      || evidence.semanticSha256 !== expected[evidence.alpn].semanticSha256
      || evidence.projectionSha256 !== expected[evidence.alpn].projectionSha256
      || retained !== null && ['executableSha256', 'executableProfileSha256',
        'transportProfile', 'alpn', 'tlsVersion'].some(field => evidence[field] !== retained[field])) {
      fail('browser_kernel_mockttp_native_transport_detached', 'native transport did not complete the admitted request and profile');
    }
    return evidence;
  }

  #nativeCarrierProjection(headers, targetHref, protocol) {
    return projectBrowserKernelNativeRequestProfile({ protocol,
      request: { url: targetHref, method: 'GET', headers, body: Buffer.alloc(0) } });
  }

  #completeNativeCarrierTemplate(candidate, evidence) {
    if (candidate === null || evidence === null) return candidate;
    const sensitive = this.#carrierSensitive(candidate);
    const present = this.#nativeCarrierProjection(sensitive.presentHeaders, sensitive.targetHref, evidence.alpn);
    const stripped = this.#nativeCarrierProjection(sensitive.strippedHeaders, sensitive.targetHref, evidence.alpn);
    const noncandidate = this.#nativeCarrierProjection(headersWithout(sensitive.presentHeaders,
      ['cookie', 'cache-control', 'pragma']), sensitive.targetHref, evidence.alpn);
    if (present.semanticSha256 !== evidence.semanticSha256
      || present.projectionSha256 !== evidence.projectionSha256) {
      fail('browser_kernel_mockttp_native_transport_detached', 'carrier entry is not the completed native request');
    }
    const nativeTransport = Object.freeze(Object.fromEntries(['executableSha256',
      'executableProfileSha256', 'transportProfile', 'alpn', 'tlsVersion'].map(field => [field, evidence[field]])));
    const transportBindingHmacSha256 = this.#commit('NATIVE-CARRIER-TRANSPORT-V2', {
      ...nativeTransport, leaseId: this.#runtimePolicy.leaseId, flowId: this.#runtimePolicy.flowId,
      targetOriginSha256: candidate.commitments.targetOriginSha256,
      dnsDecisionSha256: candidate.commitments.dnsDecisionSha256,
      sourceStackHmacSha256: candidate.commitments.upstreamStackHmacSha256,
    });
    return Object.freeze({ ...candidate, nativeTransport,
      commitments: Object.freeze({ ...candidate.commitments, transportBindingHmacSha256,
        upstreamStackHmacSha256: this.#commit('NATIVE-CARRIER-UPSTREAM-STACK-V2', {
          transportBindingHmacSha256, sourceStackHmacSha256: candidate.commitments.upstreamStackHmacSha256 }),
        noncandidateRequestHeadersHmacSha256: this.#commit('NATIVE-CARRIER-NONCANDIDATE-V2', noncandidate),
        strippedRequestHeadersHmacSha256: this.#commit('NATIVE-CARRIER-REQUEST-V2', stripped),
        presentRequestHeadersHmacSha256: this.#commit('NATIVE-CARRIER-REQUEST-V2', present),
      }),
    });
  }

  #forwardedAuthenticationCarriers(headers, target) {
    const nowMs = this.#clock();
    for (const [token, carrier] of this.#authenticationCarriers) {
      if (carrier.expiresAtMs <= nowMs) this.#authenticationCarriers.delete(token);
    }
    const pairs = cookiePairs(headerValues(headers, 'cookie'));
    const counts = new Map();
    for (const pair of pairs) counts.set(pair, (counts.get(pair) ?? 0) + 1);
    const matches = [];
    for (const [pair, count] of counts) {
      const pairHmacSha256 = this.#cookiePairHmac(pair);
      const eligible = [...this.#authenticationCarriers.entries()].filter(([, carrier]) => (
        carrier.pairHmacSha256 === pairHmacSha256
          && cookieScopeMatches(carrier, target, nowMs)
      ));
      // Cookie request headers do not carry Domain/Path/partition identity. If
      // duplicate pairs or multiple eligible scopes alias, v1 cannot know which
      // credential-causal tuple was used and therefore refuses the request.
      if (eligible.length > 1 || count > 1 && eligible.length > 0) {
        fail(
          'browser_kernel_mockttp_outer_host_request_refused',
          'forwarded cookie carrier scope is ambiguous',
        );
      }
      if (eligible.length === 1) matches.push(eligible[0]);
    }
    return matches;
  }

  #observePreCredentialRequest(headers) {
    if (this.#credentialRootAttemptId !== null) return;
    for (const pair of cookiePairs(headerValues(headers, 'cookie'))) {
      this.#preCredentialCarrierPairs.add(this.#cookiePairHmac(pair));
    }
  }

  #responseCarrierRecords(response, pending) {
    const target = new URL(pending.targetHref);
    const actions = parsedSetCookieActions(
      headerValues(response.headers, 'set-cookie'), target, this.#clock(),
    );
    const identityKey = action => canonicalJson({
      name: action.name, domain: action.domain, path: action.path,
    });
    const identityCounts = new Map();
    for (const action of actions) {
      const key = identityKey(action);
      identityCounts.set(key, (identityCounts.get(key) ?? 0) + 1);
    }
    const records = [];
    for (const action of actions) {
      const pairHmacSha256 = this.#cookiePairHmac(action.pair);
      if (identityCounts.get(identityKey(action)) !== 1 || !action.live
        || this.#preCredentialCarrierPairs.has(pairHmacSha256)) continue;
      const token = this.#commit('AUTHENTICATION-CARRIER-TOKEN', {
        pairHmacSha256,
        name: action.name,
        domain: action.domain,
        path: action.path,
        hostOnly: action.hostOnly,
        secure: action.secure,
        expiresAtMs: action.expiresAtMs,
      });
      records.push(Object.freeze({ token, pairHmacSha256, ...action }));
    }
    return Object.freeze({
      actions: Object.freeze(actions),
      records: Object.freeze(records),
      pairHmacs: Object.freeze(actions.map(action => this.#cookiePairHmac(action.pair))),
    });
  }

  #revokeAuthenticationCarrierIdentities(actions) {
    let retainedRevoked = false;
    for (const [token, carrier] of this.#authenticationCarriers) {
      if (actions.some(action => action.name === carrier.name
        && action.domain === carrier.domain && action.path === carrier.path)) {
        this.#authenticationCarriers.delete(token);
        retainedRevoked ||= this.#retainedCarrierTemplate?.carriers.some(
          retained => retained.token === token,
        ) === true;
      }
    }
    if (retainedRevoked) this.#wipeRetainedCarrierTemplate();
  }

  #authorityKey(hostname, port) {
    return `${hostname.toLowerCase()}\0${port}`;
  }

  #enqueuePin(key, resolvedAddress, pin, lane = 'http') {
    const active = this.#activeAuthorityPins.get(key);
    if (active && active.resolvedAddress !== resolvedAddress) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'DNS address changed while authority traffic remained outstanding',
      );
    }
    this.#activeAuthorityPins.set(key, {
      resolvedAddress,
      outstanding: (active?.outstanding ?? 0) + 1,
    });
    const queueKey = `${key}\0${lane}`;
    const queue = this.#pinQueues.get(queueKey) ?? [];
    queue.push(pin);
    this.#pinQueues.set(queueKey, queue);
  }

  #claimPin(key, lane = 'http') {
    if (this.#r3ApplicationTarget !== null) this.#readR3TargetDomain();
    const queueKey = `${key}\0${lane}`;
    const queue = this.#pinQueues.get(queueKey);
    const pin = queue?.shift() ?? null;
    if (queue?.length === 0) this.#pinQueues.delete(queueKey);
    if (!pin) {
      this.#invalidateR3TargetEvidence();
      fail('browser_kernel_mockttp_outer_host_request_refused', 'upstream pin is absent');
    }
    return { proxyUrl: pin.proxyUrl };
  }

  #removeQueuedPin(key, pin, lane = 'http') {
    const queueKey = `${key}\0${lane}`;
    const queue = this.#pinQueues.get(queueKey);
    if (!queue) return false;
    const index = queue.indexOf(pin);
    if (index < 0) return false;
    queue.splice(index, 1);
    if (queue.length === 0) this.#pinQueues.delete(queueKey);
    return true;
  }

  #releaseAuthorityPin(key) {
    const active = this.#activeAuthorityPins.get(key);
    if (!active) return;
    if (active.outstanding <= 1) this.#activeAuthorityPins.delete(key);
    else this.#activeAuthorityPins.set(key, { ...active, outstanding: active.outstanding - 1 });
  }

  // Mockttp emits a terminal response for synthesized error paths and an
  // abort for incomplete client requests. Neither is a receipt: this returns
  // only transport ownership and leaves protected settlement unproved.
  #retireHttpTransport(requestId) {
    const artifact = this.#artifactRequests.get(requestId);
    if (artifact && artifact.phase !== 'ready') {
      this.#abandonArtifact(artifact);
      this.#artifactRequests.delete(requestId);
    }
    const pending = this.#pending.get(requestId);
    if (!pending) return false;
    this.#invalidateR3TargetEvidence();
    this.#pending.delete(requestId);
    this.#removeQueuedPin(pending.authorityKey, pending.authorityPin);
    this.#releaseAuthorityPin(pending.authorityKey);
    this.#wipeCarrierTemplate(pending.carrierTemplateCandidate);
    if (pending.protectedTransition
      && this.#activeAttempt?.attemptId === pending.atomicAttemptId) {
      this.#activeAttempt.protectedReceiptTerminal = true;
      this.#activeAttempt.resolveProtectedReceipt?.();
    }
    return true;
  }

  #runOrdinaryHttpCallback(operation, topDocument = false) {
    this.#inFlightOrdinaryHttpCallbacks += 1;
    if (topDocument) this.#inFlightTopDocumentCallbacks += 1;
    let pending;
    try {
      pending = operation();
    } catch (error) {
      this.#invalidateR3TargetEvidence();
      this.#inFlightOrdinaryHttpCallbacks -= 1;
      if (topDocument) this.#inFlightTopDocumentCallbacks -= 1;
      throw error;
    }
    return Promise.resolve(pending).catch(error => {
      this.#invalidateR3TargetEvidence();
      throw error;
    }).finally(() => {
      this.#inFlightOrdinaryHttpCallbacks -= 1;
      if (topDocument) this.#inFlightTopDocumentCallbacks -= 1;
    });
  }

  #runOrdinaryWebSocketCallback(operation) {
    this.#inFlightOrdinaryWebSocketCallbacks += 1;
    let pending;
    try {
      pending = operation();
    } catch (error) {
      this.#inFlightOrdinaryWebSocketCallbacks -= 1;
      throw error;
    }
    return Promise.resolve(pending).finally(() => {
      this.#inFlightOrdinaryWebSocketCallbacks -= 1;
    });
  }

  async #waitForProtectedTransitionReceipt(attempt) {
    if (attempt.protectedReceiptCompleted === true) return;
    let timer = null;
    try {
      await Promise.race([
        attempt.protectedReceipt,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new BrowserKernelMockttpOuterHostError(
            'browser_kernel_mockttp_outer_host_request_refused',
            'atomic follow-up request outlived its protected receipt',
          )), ATOMIC_FOLLOWUP_WAIT_MS);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
    if (attempt.protectedReceiptCompleted !== true) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'atomic follow-up request has no completed protected receipt',
      );
    }
  }

  #requestCallback(request) {
    const attachment = this.#attachment;
    if (this.#closed || !attachment) {
      fail('browser_kernel_mockttp_outer_host_not_current', 'outer host is not attached');
    }
    if (this.#activeCarrierFence !== null
        && this.#activeCarrierFence.phase !== 'sealed_pending_consume'
      || this.#carrierPoisoned
      || headerValues(request.headers, 'proxy-authorization').length > 0) {
      if (this.#r3ApplicationTarget !== null) {
        // The no-auth R3 lane has no carrier challenge. Refuse synchronously
        // before the generic asynchronous branch can leave a readout window.
        this.#invalidateR3TargetEvidence();
        fail('browser_kernel_mockttp_outer_host_request_refused', 'R3 immutable reads do not permit carrier requests');
      }
      return this.#requestDuringCarrierFence(request);
    }
    const atomicAttempt = this.#activeAttempt;
    let requestHref = null;
    try { requestHref = new URL(request.url).href; } catch {}
    const topDocument = header(request.headers, 'sec-fetch-dest') === 'document'
      || request.method === 'GET' && this.#nextSequence === 0
        && this.#initialNavigationTargetUrlSha256 !== null
        && requestHref !== null
        && sha256(requestHref) === this.#initialNavigationTargetUrlSha256
      || requestHref !== null
        && this.#pendingRedirects.get(`${request.method}\0${requestHref}`)?.topDocument === true;
    if (topDocument) {
      this.#artifactDocumentEligible = false;
      this.#abandonArtifacts();
    }
    if (atomicAttempt?.protectedTransitionClaimed === true) {
      if (atomicAttempt.protectedReceiptCompleted === true) {
        return this.#runOrdinaryHttpCallback(
          () => this.#requestCandidate(request, attachment, null),
          topDocument,
        );
      }
      return this.#runOrdinaryHttpCallback(async () => {
        await this.#waitForProtectedTransitionReceipt(atomicAttempt);
        if (this.#closed || this.#attachment !== attachment
          || this.#activeAttempt !== atomicAttempt && this.#activeAttempt !== null) {
          fail(
            'browser_kernel_mockttp_outer_host_request_refused',
            'atomic follow-up request is detached from its protected receipt',
          );
        }
        return this.#requestCandidate(request, attachment, null);
      }, topDocument);
    }
    return this.#runOrdinaryHttpCallback(
      () => this.#requestCandidate(request, attachment, atomicAttempt),
      topDocument,
    );
  }

  async #observedRequestCallback(request) {
    try {
      const markerValues = headerValues(request.headers, BROWSER_KERNEL_ARTIFACT_CORRELATION_HEADER);
      const rawMarkers = request.rawHeaders.filter(([name]) => name.toLowerCase() === BROWSER_KERNEL_ARTIFACT_CORRELATION_HEADER);
      const applicationMarkers = headerValues(request.headers, BROWSER_KERNEL_APPLICATION_READ_CORRELATION_HEADER);
      const rawApplicationMarkers = request.rawHeaders.filter(([name]) => name.toLowerCase() === BROWSER_KERNEL_APPLICATION_READ_CORRELATION_HEADER);
      let forwarded = request;
      let replacement = null;
      if (markerValues.length !== 0 || rawMarkers.length !== 0 || applicationMarkers.length !== 0 || rawApplicationMarkers.length !== 0) {
        const applicationRead = applicationMarkers.length !== 0 || rawApplicationMarkers.length !== 0;
        const values = applicationRead ? applicationMarkers : markerValues;
        const rawValues = applicationRead ? rawApplicationMarkers : rawMarkers;
        const marker = applicationRead ? BROWSER_KERNEL_APPLICATION_READ_CORRELATION_HEADER
          : BROWSER_KERNEL_ARTIFACT_CORRELATION_HEADER;
        const state = this.#artifactLeases.get(values[0]);
        if (markerValues.length !== 0 && applicationMarkers.length !== 0
          || rawMarkers.length !== 0 && rawApplicationMarkers.length !== 0
          || values.length !== 1 || rawValues.length !== 1 || rawValues[0][1] !== values[0]
          || state?.purpose !== (applicationRead ? 'application-read' : 'artifact')
          || !state || state.phase !== 'prepared' || !this.#artifactCurrent(state)
          || request.method !== 'GET' || request.url !== state.binding.url
          || !['empty', undefined].includes(header(request.headers, 'sec-fetch-dest'))
          || bodyBytes(request.body, 'artifact request body') !== 0
          || headerValues(request.headers, 'proxy-authorization').length !== 0) {
          fail('browser_kernel_artifact_request_refused', 'artifact request is detached or replayed');
        }
        // Claim the exact request before any asynchronous authorization. The
        // private token never reaches provider headers or signed header input.
        state.phase = 'requested';
        state.wireRequestId = request.id;
        this.#artifactRequests.set(request.id, state);
        replacement = Object.fromEntries(Object.entries(request.headers)
          .filter(([name]) => name.toLowerCase() !== marker));
        forwarded = { ...request, headers: replacement,
          rawHeaders: request.rawHeaders.filter(([name]) => name.toLowerCase() !== marker) };
      }
      const result = await this.#requestCallback(forwarded);
      if (replacement !== null) {
        const state = this.#artifactRequests.get(request.id);
        if (!state || state.phase !== 'requested' || !this.#artifactCurrent(state)) {
          fail('browser_kernel_artifact_request_refused', 'artifact lifetime ended before forwarding');
        }
      }
      if (this.#runtimePolicy === null) return replacement === null ? result : { headers: replacement };
      const target = new URL(request.url);
      if (target.protocol !== 'https:') return replacement === null ? result : { headers: replacement };
      // Authorization, immutable original-origin metadata and the HTTPS pin
      // already exist before this private transport-only rewrite. Mockttp's
      // pinned proxy agent uses CONNECT, then plaintext for this internal URL;
      // the dialer alone restores provider TLS from the consumed pin. No raw
      // browser field can select plaintext provider transport for an HTTPS pin.
      if (result !== undefined || !this.#pending.has(request.id) && !this.#pendingCarrierProbes.has(request.id)) {
        fail('browser_kernel_mockttp_outer_host_request_refused', 'HTTPS bridge lacks its original authorized request');
      }
      // Keep the port explicit even at :80/:443. Do not return replacement
      // headers: that would let Mockttp synthesize a bodyless Content-Length
      // and alter an exact carrier template. Its private Host is checked against
      // the pin; the provider Host is derived from the original HTTPS authority.
      return Object.freeze({
        url: `http://${target.hostname}:${target.port || 443}${browserKernelOriginFormRequestTarget(target)}`,
        ...(replacement === null ? {} : { headers: replacement }),
      });
    } catch (error) {
      // Also includes refusals outside the ordinary callback counter, such as
      // an unsupported proxy-authorization marker taking the carrier branch.
      this.#invalidateR3TargetEvidence();
      this.#abandonArtifact(this.#artifactRequests.get(request.id));
      throw error;
    }
  }

  #assertSignedRequestHost(request, target) {
    if (this.#runtimePolicy === null) return;
    const hosts = headerValues(request.headers, 'host');
    const rawHosts = request.rawHeaders.filter(([name]) => name.toLowerCase() === 'host');
    if (hosts.length !== 1 || hosts[0] !== target.host
      || rawHosts.length !== 1 || rawHosts[0][1] !== target.host) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'signed request Host is not its canonical original authority');
    }
  }

  #providerRequestHeaders(request, target) {
    const headers = clonedRequestHeaders(request.headers);
    return this.#runtimePolicy === null ? headers
      : canonicalBrowserKernelSignedRequestHeaders(headers, { host: target.host, method: request.method });
  }

  async #requestCandidate(request, attachment, atomicAttempt) {
    let target;
    try { target = new URL(request.url); } catch {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'proxy target is invalid');
    }
    if (!METHODS.has(request.method) || !this.#allowedOrigins.includes(target.origin)) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'proxy target is outside APC authority');
    }
    if (this.#r3ApplicationTarget !== null) {
      this.#readR3TargetDomain();
      if (request.url !== target.href) {
        fail('browser_kernel_mockttp_outer_host_request_refused', 'R3 request URL is not canonical');
      }
    }
    this.#assertSignedRequestHost(request, target);
    const initialTargetMatch = this.#initialNavigationTargetUrlSha256 !== null
      && sha256(target.href) === this.#initialNavigationTargetUrlSha256;
    // R3 begins from one source-pinned, complete root URL. Enforce that
    // commitment before DNS, transition construction, authority invocation, or
    // an upstream pin can occur. Later same-origin GET/HEAD subresources stay
    // available to the transition authority after this first root request.
    if (this.#requireExactInitialNavigation && this.#nextSequence === 0
      && (request.method !== 'GET' || header(request.headers, 'sec-fetch-dest') !== 'document'
        || this.#currentTopDocument !== null
        || !initialTargetMatch || this.#pendingRedirects.size !== 0
        || this.#pendingDocumentContinuation !== null)) {
      fail(
        'browser_kernel_mockttp_outer_host_initial_navigation_refused',
        'first R3 navigation differs from the exact source-owned root',
      );
    }
    if (initialTargetMatch) {
      this.#initialTargetRequestObserved = true;
      this.#initialTargetRequestWasFirst ||= this.#nextSequence === 0;
      this.#initialTargetRequestMethod ??= request.method;
      this.#initialTargetRequestStage ??= 'observed';
    }
    const destination = header(request.headers, 'sec-fetch-dest') ?? '';
    const headerTopDocument = destination === 'document';
    const isFrame = ['iframe', 'frame'].includes(destination);
    const redirectKey = `${request.method}\0${target.href}`;
    const pendingRedirect = this.#pendingRedirects.get(redirectKey) ?? null;
    // A redirect continuation is a one-use immediate causal edge, not a URL
    // cache. Every request consumes all pending continuations; only the exact
    // next navigation on the same atomic attempt may inherit its lineage.
    this.#pendingRedirects.clear();
    const activeAttemptId = this.#activeAttempt?.attemptId ?? null;
    const currentRedirect = pendingRedirect
      && pendingRedirect.deadlineAtMs > this.#clock()
      && pendingRedirect.expectedNextSequence === this.#nextSequence
      && pendingRedirect.activeAttemptId === activeAttemptId
      ? pendingRedirect : null;
    const pendingContinuation = this.#pendingDocumentContinuation;
    const currentContinuation = pendingContinuation
      && request.method === 'POST'
      && target.origin === pendingContinuation.origin
      && pendingContinuation.deadlineAtMs > this.#clock()
      ? pendingContinuation : null;
    if (currentContinuation !== null || headerTopDocument) {
      this.#pendingDocumentContinuation = null;
    }
    const initialAuthorityDocument = this.#currentTopDocument === null
      && this.#nextSequence === 0 && request.method === 'GET'
      && this.#initialNavigationTargetUrlSha256 !== null
      && sha256(target.href) === this.#initialNavigationTargetUrlSha256;
    const isTopDocument = headerTopDocument || initialAuthorityDocument
      || currentRedirect?.topDocument === true;
    const redirect = currentContinuation ?? (currentRedirect && (isTopDocument || isFrame)
      ? currentRedirect : null);
    const isWorker = ['worker', 'sharedworker'].includes(destination);
    const isServiceWorker = destination === 'serviceworker';
    const accept = header(request.headers, 'accept');
    const fetchMode = header(request.headers, 'sec-fetch-mode');
    const acceptsHtml = typeof accept === 'string'
      && accept.split(',').some(value => [
        'text/html', 'application/xhtml+xml',
      ].includes(value.split(';', 1)[0].trim().toLowerCase()));
    this.#allowedHttpRequestCount += 1;
    if (!isTopDocument && acceptsHtml && !header(request.headers, 'referer')
      && ['GET', 'HEAD'].includes(request.method)) {
      this.#htmlAcceptWithoutDocumentCount += 1;
    }
    if (!isTopDocument && fetchMode === 'navigate' && acceptsHtml) {
      this.#navigationHintWithoutDocumentCount += 1;
    }
    const isStream = typeof accept === 'string' && accept.split(',').some(value => (
      value.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream'
    ));
    let transitionKind = currentContinuation ? 'authentication_continuation'
      : redirect ? 'redirect_navigation'
      : isTopDocument ? 'initial_navigation'
        : isFrame ? 'frame_navigation'
          : isWorker ? 'worker_request'
            : isServiceWorker ? 'service_worker_request'
              : isStream ? 'stream' : 'subresource';
    if (currentContinuation === null && redirect && !isTopDocument && !isFrame) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'redirect target is not a navigation');
    }
    const referer = header(request.headers, 'referer');
    let sourceOrigin = null;
    if (typeof referer === 'string') {
      try { sourceOrigin = new URL(referer).origin; } catch {}
    }
    const sourceOriginSha256 = redirect?.sourceOriginSha256
      ?? (sourceOrigin === null ? null : sha256(sourceOrigin));
    const destinationOriginSha256 = sha256(target.origin);
    const r3Fence = this.#checkR3RequestFence(request, target, isTopDocument, atomicAttempt,
      initialAuthorityDocument, transitionKind);
    const resolution = await this.#resolveDestination(Object.freeze({
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? '443' : '80'),
      destinationOriginSha256,
      candidateOnly: true,
      browserAuthority: false,
    }));
    if (this.#r3ApplicationTarget !== null) this.#readR3TargetDomain();
    this.#checkR3RequestFence(request, target, isTopDocument, atomicAttempt,
      initialAuthorityDocument, transitionKind);
    exact(resolution, [
      'dnsDecisionSha256', 'resolvedAddressClass', 'resolvedAddress', 'addressFamily',
    ], 'DNS decision');
    digest(resolution.dnsDecisionSha256, 'dnsDecisionSha256');
    if (!['public', 'loopback_test'].includes(resolution.resolvedAddressClass)
      || isIP(resolution.resolvedAddress) !== resolution.addressFamily
      || ![4, 6].includes(resolution.addressFamily)
      || !resolutionMatchesClass(resolution)
      || resolution.resolvedAddressClass === 'loopback_test'
        && (!this.#allowLoopbackTest || !LOOPBACK.has(target.hostname))) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'DNS decision is unsupported');
    }
    if (initialTargetMatch) this.#initialTargetRequestStage = 'dns_resolved';
    const credentialsForwarded = typeof header(request.headers, 'cookie') === 'string'
      || typeof header(request.headers, 'authorization') === 'string';
    const observedAtMs = this.#clock();
    const transitionId = randomUUID();
    const authenticationCarrierForwardingHmacSha256 = this.#commit(
      'AUTHENTICATION-CARRIER-FORWARDING',
      {
        transitionId,
        cookie: headerValues(request.headers, 'cookie'),
        authorization: headerValues(request.headers, 'authorization'),
      },
    );
    this.#observePreCredentialRequest(request.headers);
    const matchedCarrierEntries = this.#forwardedAuthenticationCarriers(
      request.headers, target,
    );
    const matchedCarrierTokens = matchedCarrierEntries.map(([token]) => token).sort();
    const forwardedCredentialRoots = [...new Set(matchedCarrierEntries.map(
      ([, carrier]) => carrier.credentialRootAttemptId,
    ))];
    if (forwardedCredentialRoots.length > 1) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'forwarded authentication carriers have ambiguous credential lineage',
      );
    }
    const forwardedCredentialRootAttemptId = forwardedCredentialRoots[0] ?? null;
    const authenticationCarrierForwarded = matchedCarrierTokens.length > 0;
    const authenticationCarrierContinuityHmacSha256 = this.#commit(
      'AUTHENTICATION-CARRIER-CONTINUITY',
      {
        transitionId,
        carrierTokens: matchedCarrierTokens,
      },
    );
    if (atomicAttempt !== null && this.#activeAttempt !== atomicAttempt) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'atomic request is detached from its captured attempt',
      );
    }
    const protectedTransition = atomicAttempt !== null
      && isTopDocument
      && (['credential', 'factor'].includes(atomicAttempt.dispatchClass)
        ? request.method === 'POST'
        : atomicAttempt.dispatchClass === 'nonsecret'
          && ['GET', 'HEAD'].includes(request.method));
    if (atomicAttempt?.settling === true
      || protectedTransition && atomicAttempt.protectedTransitionClaimed === true) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'atomic request concurrency is unsupported');
    }
    if (protectedTransition) atomicAttempt.protectedTransitionClaimed = true;
    const protectedCredentialRootAttemptId = !protectedTransition ? null
      : atomicAttempt.dispatchClass === 'credential' ? atomicAttempt.attemptId
        : atomicAttempt.dispatchClass === 'factor' ? this.#credentialRootAttemptId
          : null;
    // An ordinary request may rotate an already-proved carrier, but only when
    // that exact request forwarded one unambiguous carrier root. This permits
    // same-session cookie rotation without reviving global temporal causality.
    const establishmentCredentialRootAttemptId = redirect?.credentialRootAttemptId
      ?? protectedCredentialRootAttemptId
      ?? forwardedCredentialRootAttemptId;
    const credentialRootAttemptId = establishmentCredentialRootAttemptId
      ?? forwardedCredentialRootAttemptId;
    if (establishmentCredentialRootAttemptId !== null
      && establishmentCredentialRootAttemptId !== undefined
      && forwardedCredentialRootAttemptId !== null
      && forwardedCredentialRootAttemptId !== establishmentCredentialRootAttemptId) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'protected or redirect lineage disagrees with forwarded carrier lineage',
      );
    }
    // V1 never infers a credential-causal carrier from an Authorization header.
    // A future HTTP-auth action must carry an explicit custody-materialization
    // commitment; form-login authority is insufficient.
    if (protectedTransition && this.#currentTopDocument === null) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'protected transition has no current document');
    }
    const candidate = Object.freeze({
      schema: 'apc-browser-kernel-outer-transition-candidate.v1',
      leaseId: attachment.leaseId,
      transitionId,
      parentTransitionId: redirect?.transitionId ?? null,
      sequence: this.#nextSequence++,
      transitionKind,
      pageRole: 'main',
      frameRole: isTopDocument ? 'top'
        : isFrame ? (sourceOrigin === target.origin ? 'same_origin_child' : 'cross_origin_child')
          : isServiceWorker ? 'service_worker' : isWorker ? 'worker' : 'top',
      attemptId: protectedTransition ? atomicAttempt.attemptId : null,
      dispatchClass: protectedTransition ? atomicAttempt.dispatchClass : null,
      actionGrantSha256: protectedTransition ? atomicAttempt.permitSha256 : null,
      sourceDocumentGeneration: protectedTransition
        ? this.#currentTopDocument.documentGeneration : null,
      sourceDocumentOriginSha256: protectedTransition
        ? this.#currentTopDocument.originSha256 : null,
      sourceDocumentPathHmacSha256: protectedTransition
        ? this.#currentTopDocument.pathHmacSha256 : null,
      method: currentContinuation !== null ? request.method : redirect?.method ?? request.method,
      effectiveMethod: request.method,
      redirectFromStatus: redirect?.statusCode ?? null,
      sourceOriginSha256,
      destinationOriginSha256,
      pathHmacSha256: this.#commit('PATH', {
        transitionId, pathname: target.pathname, search: target.search,
      }),
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      resolvedAddressClass: resolution.resolvedAddressClass,
      credentialMode: credentialsForwarded ? 'include' : 'same_origin',
      credentialsForwarded,
      originGraphEdgeSha256: this.#commit('ORIGIN-GRAPH', {
        sourceOriginSha256, destinationOriginSha256,
      }),
      observedAtMs,
      deadlineAtMs: observedAtMs + 30_000,
      candidateOnly: true,
    });
    this.#checkRuntimePolicyTransition(candidate);
    const permit = await attachment.authorityPort.authorizeTransition(candidate);
    if (!permit || permit.transitionId !== transitionId
      || permit.candidateSha256 !== sha256(canonicalJson(candidate))
      || permit.browserAuthority !== false || permit.oneUse !== true) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'APC permit is detached');
    }
    if (initialTargetMatch) this.#initialTargetRequestStage = 'transition_authorized';
    if (protectedTransition && this.#activeAttempt !== atomicAttempt) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'atomic request authority is detached from its captured attempt',
      );
    }
    if (this.#r3ApplicationTarget !== null) this.#readR3TargetDomain();
    this.#checkR3RequestFence(request, target, isTopDocument, atomicAttempt,
      initialAuthorityDocument, transitionKind);
    const issuePin = this.#runtimePolicy !== null && target.protocol === 'https:'
      ? this.#dialer.issueHttpsPin.bind(this.#dialer) : this.#dialer.issueHttpPin.bind(this.#dialer);
    const native = this.#nativeRequestBinding(request, target);
    const pin = issuePin({
      hostname: target.hostname,
      port: Number(target.port || (target.protocol === 'https:' ? 443 : 80)),
      resolvedAddress: resolution.resolvedAddress,
      addressFamily: resolution.addressFamily,
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      expiresAtMs: Math.min(permit.expiresAtMs, observedAtMs + 30_000),
      browserAuthority: false,
    }, {
      maxRequestBytes: MAX_BUFFERED_MESSAGE_BYTES,
      maxResponseBytes: MAX_BUFFERED_MESSAGE_BYTES,
    }, ...(native === null ? [] : [native.binding]));
    if (initialTargetMatch) this.#initialTargetRequestStage = 'upstream_pin_issued';
    const authorityKey = this.#authorityKey(target.hostname, Number(
      target.port || (target.protocol === 'https:' ? 443 : 80),
    ));
    this.#enqueuePin(authorityKey, resolution.resolvedAddress, pin);
    const carrierTemplateCandidate = this.#carrierTemplateCandidate({
      request,
      target,
      resolution,
      isTopDocument,
      matchedCarrierEntries,
      forwardedCredentialRootAttemptId,
      permit,
    });
    if (this.#activeAttempt === atomicAttempt && protectedTransition) {
      atomicAttempt.authorizedRequests += 1;
      atomicAttempt.protectedTransitionIssued = true;
    }
    this.#pending.set(request.id, Object.freeze({
      candidate, permit, requestId: request.id, targetHref: target.href,
      resolution: Object.freeze({ ...resolution }),
      protectedResourceHmacSha256: this.#protectedResourceHmac(
        target, request.method,
      ),
      bytesSent: headerBytes(request.rawHeaders) + bodyBytes(request.body, 'request body'),
      isDocument: isTopDocument || isFrame,
      isTopDocument,
      atomicAttemptId: protectedTransition ? atomicAttempt.attemptId : null,
      r3ReadDispatchBinding: protectedTransition ? r3Fence?.commitment ?? null : null,
      protectedTransition,
      authenticationCarrierForwarded,
      authenticationCarrierForwardingHmacSha256,
      authenticationCarrierContinuityHmacSha256,
      credentialRootAttemptId,
      continuationRemaining: currentContinuation !== null
        ? currentContinuation.remaining - 1
        : redirect?.continuationRemaining
          ?? (protectedTransition && atomicAttempt.dispatchClass === 'credential' ? 4 : 0),
      establishmentCredentialRootAttemptId,
      forwardedCredentialRootAttemptId,
      matchedCarrierEntries: Object.freeze(matchedCarrierEntries),
      carrierTemplateCandidate,
      authorityKey,
      authorityPin: pin,
      nativeExpected: native?.expected ?? null,
    }));
    if (initialTargetMatch) this.#initialTargetRequestStage = 'request_pending';
  }

  #responseCallback(response, request) {
    if (this.#pendingCarrierProbes.has(request.id)) {
      return this.#carrierResponseReceipt(response, request);
    }
    const pending = this.#pending.get(request.id);
    const topDocument = pending?.isTopDocument === true;
    const artifact = this.#artifactRequests.get(request.id) ?? null;
    return this.#runOrdinaryHttpCallback(
      () => this.#responseReceipt(response, request),
      topDocument,
    ).then(result => artifact === null ? result : {
      // Compiler bytes stay at the outer owner; neither page scripts nor the
      // worker receive the body, cookies, redirect location or provider status.
      statusCode: 200, statusMessage: 'OK',
      headers: { 'content-type': 'text/plain; charset=utf-8', 'content-length': '0', 'cache-control': 'no-store' },
      body: '',
    }).catch(error => {
      this.#wipeCarrierTemplate(pending?.carrierTemplateCandidate);
      if (pending?.carrierTemplateCandidate?.sensitiveBytes
        === this.#retainedCarrierTemplate?.sensitiveBytes) this.#wipeRetainedCarrierTemplate();
      this.#abandonArtifact(this.#artifactRequests.get(request.id));
      throw error;
    }).finally(() => {
      // The request/receipt callback has finished using Mockttp's original
      // representation; only the separately owned private copy may survive.
      if (artifact !== null && Buffer.isBuffer(response.body?.buffer)) response.body.buffer.fill(0);
    });
  }

  async prepareDocumentWitness(input) {
    exact(input, [
      'sourceSequence', 'operation', 'deadlineAtMs',
    ], 'document witness preparation');
    if (!Number.isSafeInteger(input.sourceSequence) || input.sourceSequence < 0
      || typeof input.operation !== 'string' || input.operation.length === 0
      || !Number.isSafeInteger(input.deadlineAtMs)) {
      fail(
        'browser_kernel_mockttp_outer_host_document_witness_invalid',
        'document witness preparation is malformed',
      );
    }
    while (this.#clock() < input.deadlineAtMs) {
      if (this.#closed || !this.#server || !this.#attachment) {
        fail(
          'browser_kernel_mockttp_outer_host_document_witness_invalid',
          'document witness preparation is detached',
        );
      }
      const pendingTopDocument = [...this.#pending.values()].some(
        pending => pending.isTopDocument === true,
      );
      if (!pendingTopDocument && this.#inFlightTopDocumentCallbacks === 0) {
        if (this.#currentTopDocument !== null) return true;
        const fallbackClass = this.#navigationHintWithoutDocumentCount > 0
          ? 'navigation_hint_without_document'
          : this.#htmlAcceptWithoutDocumentCount > 0
            ? 'html_accept_without_document'
            : this.#allowedHttpRequestCount > 0
              ? 'allowed_requests_without_document' : 'request_unobserved';
        const responseClass = this.#lastTopDocumentResponseClass
          ?? (this.#initialNavigationTargetUrlSha256 !== null
            && this.#initialTargetRequestObserved === false
            ? `initial_target_unobserved_after_${this.#allowedHttpRequestCount > 0
              ? 'admitted_request' : 'no_request'}`
            : this.#initialTargetRequestObserved
              && this.#initialTargetRequestWasFirst === false
              ? 'initial_target_not_first'
              : this.#initialTargetRequestObserved
                && this.#initialTargetRequestMethod !== 'GET'
                ? 'initial_target_method_unsupported'
                : this.#initialTargetRequestStage !== null
                  ? `initial_target_stalled_after_${this.#initialTargetRequestStage}`
                : fallbackClass);
        fail(
          `browser_kernel_mockttp_outer_host_document_${responseClass}`,
          `outer top-document witness is unavailable (${responseClass})`,
        );
      }
      await new Promise(resolve => setTimeout(
        resolve,
        Math.min(10, Math.max(1, input.deadlineAtMs - this.#clock())),
      ));
    }
    if (this.#currentTopDocument !== null) return true;
    const responseClass = this.#initialTargetRequestStage !== null
      ? `initial_target_stalled_after_${this.#initialTargetRequestStage}`
      : 'deadline';
    fail(
      `browser_kernel_mockttp_outer_host_document_${responseClass}`,
      `outer top-document witness is unavailable (${responseClass})`,
    );
  }

  async #responseReceipt(response, request) {
    const pending = this.#pending.get(request.id);
    if (!pending || !this.#attachment || !this.#signer) {
      fail('browser_kernel_mockttp_outer_host_receipt_invalid', 'response has no authorized transition');
    }
    const nativeEvidence = this.#nativeTransportEvidence(pending.authorityPin, pending.nativeExpected);
    let completedCarrierTemplate;
    try { completedCarrierTemplate = this.#completeNativeCarrierTemplate(pending.carrierTemplateCandidate, nativeEvidence); }
    catch (error) { this.#wipeCarrierTemplate(pending.carrierTemplateCandidate); throw error; }
    if (pending.isTopDocument && this.#initialTargetRequestStage === 'request_pending') {
      this.#initialTargetRequestStage = 'response_received';
    }
    this.#pending.delete(request.id);
    this.#releaseAuthorityPin(pending.authorityKey);
    const statusCode = response.statusCode;
    const artifact = this.#artifactRequests.get(request.id) ?? null;
    let artifactAcquisition = null;
    let applicationReadReceipt = null;
    if (artifact !== null) {
      if (!this.#artifactCurrent(artifact) || artifact.phase !== 'requested' || pending.isDocument
        || pending.targetHref !== artifact.binding.url || pending.candidate.effectiveMethod !== 'GET') {
        fail('browser_kernel_artifact_response_refused', 'artifact response lost its current request binding');
      }
      // The decoder takes an owned encoded copy synchronously before yielding.
      const copied = artifact.purpose === 'application-read'
        ? await copyBrowserKernelApplicationReadResponse(response, artifact.binding.maxBytes, artifact.abort.signal)
        : await copyBrowserKernelArtifactResponse(response, artifact.binding.maxBytes, artifact.abort.signal);
      if (!this.#artifactCurrent(artifact) || artifact.phase !== 'requested') {
        copied.body.fill(0);
        this.#abandonArtifact(artifact);
        fail('browser_kernel_artifact_response_refused', 'artifact response became stale');
      }
      artifact.response = copied;
      if (artifact.purpose === 'artifact' && REDIRECTS.has(statusCode) && copied.mitigation !== 'challenge') {
        let location;
        try { location = new URL(copied.headers.location, artifact.binding.url); } catch {}
        if (!location || location.origin !== new URL(artifact.binding.url).origin
          || location.username || location.password || location.hash) {
          fail('browser_kernel_artifact_response_refused', 'artifact redirect is not same-origin');
        }
      }
      const common = {
        bindingSha256: artifact.purpose === 'application-read'
          ? browserKernelApplicationReadBindingSha256(artifact.binding)
          : browserKernelArtifactBindingSha256(artifact.binding),
        requestId: artifact.binding.requestId, permitSha256: artifact.binding.permitSha256,
        sourceDocumentGeneration: artifact.binding.sourceDocumentGeneration,
        sourceOriginSha256: sha256(new URL(artifact.binding.url).origin),
        targetUrlSha256: sha256(artifact.binding.url), statusCode,
        responseHeadersSha256: sha256(canonicalJson(copied.headers)), bodySha256: copied.bodySha256,
        compressedBytes: copied.compressedBytes, decodedBytes: copied.decodedBytes,
        contentType: copied.contentType,
        ...(copied.mitigation === 'challenge' ? { mitigation: 'challenge' } : {}),
      };
      if (artifact.purpose === 'application-read') {
        applicationReadReceipt = Object.freeze({ ...common,
          executionAuthoritySha256: artifact.binding.executionAuthoritySha256 });
      } else artifactAcquisition = Object.freeze(common);
    }
    const responseCarriers = this.#responseCarrierRecords(response, pending);
    if (pending.isTopDocument) {
      this.#lastTopDocumentResponseClass = topDocumentResponseClass(response);
    }
    // Any browser-accepted overwrite or deletion revokes the prior causal
    // identity before a live replacement can be admitted.
    this.#revokeAuthenticationCarrierIdentities(responseCarriers.actions);
    if (this.#credentialRootAttemptId === null
      && pending.establishmentCredentialRootAttemptId === null) {
      for (const pairHmacSha256 of responseCarriers.pairHmacs) {
        this.#preCredentialCarrierPairs.add(pairHmacSha256);
      }
    }
    const establishedCarrierTokens = responseCarriers.records.map(record => record.token).sort();
    // Artifact responses are replaced by an empty acknowledgement, so their
    // Set-Cookie fields cannot establish a browser carrier. Overwrites of an
    // existing witnessed identity still conservatively revoke its proof.
    const authenticationCarrierEstablished = artifact === null && pending.establishmentCredentialRootAttemptId !== null
      && establishedCarrierTokens.length > 0;
    const authenticationCarrierEstablishmentHmacSha256 = this.#commit(
      'AUTHENTICATION-CARRIER-ESTABLISHMENT',
      {
        transitionId: pending.candidate.transitionId,
        carrierTokens: establishedCarrierTokens,
      },
    );
    let documentGeneration = null;
    let committedOriginSha256 = null;
    const mitigationChallenge = isApplicationMitigationChallenge(response.headers);
    const challengeDocument = mitigationChallenge && isInlineHtmlResponse(response)
      && (statusCode >= 200 && statusCode < 300 || statusCode >= 400 && statusCode <= 599)
      && ![204, 205].includes(statusCode);
    if (pending.isTopDocument && (isRenderableHtmlDocument(response) || challengeDocument)) {
      documentGeneration = ++this.#documentGeneration;
      committedOriginSha256 = pending.candidate.destinationOriginSha256;
    }
    if (pending.isDocument && REDIRECTS.has(statusCode)) {
      const location = header(response.headers, 'location');
      if (typeof location === 'string') {
        let next;
        try { next = new URL(location, pending.targetHref); } catch {}
        if (next && this.#allowedOrigins.includes(next.origin)) {
          const method = effectiveRedirectMethod(pending.candidate.effectiveMethod, statusCode);
          this.#pendingRedirects.clear();
          this.#pendingRedirects.set(`${method}\0${next.href}`, Object.freeze({
            transitionId: pending.candidate.transitionId,
            statusCode,
            method: pending.candidate.effectiveMethod,
            sourceOriginSha256: pending.candidate.destinationOriginSha256,
            activeAttemptId: pending.atomicAttemptId,
            expectedNextSequence: this.#nextSequence,
            deadlineAtMs: Math.min(pending.permit.expiresAtMs, this.#clock() + 5_000),
            topDocument: pending.isTopDocument,
            // Only a protected credential/factor lineage may establish new
            // carriers on redirect descendants. Merely forwarding a known
            // carrier does not turn an unrelated redirect into an
            // establishment root.
            credentialRootAttemptId: pending.establishmentCredentialRootAttemptId,
            continuationRemaining: pending.continuationRemaining,
          }));
        }
      }
    }
    const unsigned = {
      schema: `apc-browser-kernel-outer-transition-receipt.v${documentGeneration === null || completedCarrierTemplate?.nativeTransport === undefined ? 1 : 2}`,
      ...(documentGeneration === null || completedCarrierTemplate?.nativeTransport === undefined ? {} : {
        transportBindingHmacSha256: completedCarrierTemplate.commitments.transportBindingHmacSha256,
      }),
      leaseId: this.#attachment.leaseId,
      boundaryId: this.#attachment.boundaryId,
      transitionId: pending.candidate.transitionId,
      candidateSha256: pending.permit.candidateSha256,
      transitionPermitSha256: pending.permit.transitionPermitSha256,
      outerAttestationSha256: this.#hostIdentity.outerAttestationSha256,
      boundarySequence: this.#attachment.nextBoundarySequence++,
      protocol: pending.candidate.transitionKind === 'stream' ? 'stream' : 'http1',
      statusCode,
      ...(artifactAcquisition === null ? {} : { artifactAcquisition }),
      ...(applicationReadReceipt === null ? {} : { applicationRead: applicationReadReceipt }),
      bytesSent: pending.bytesSent,
      bytesReceived: headerBytes(response.rawHeaders) + bodyBytes(response.body, 'response body'),
      openSockets: 1,
      documentGeneration,
      committedOriginSha256,
      // Only the owned main-document response may assert or clear this signal.
      // The receipt signature covers the enum; raw response headers stay here.
      ...(documentGeneration === null ? {} : {
        documentMitigation: mitigationChallenge ? 'challenge' : null,
      }),
      protectedResourceHmacSha256: pending.protectedResourceHmacSha256,
      observedAtMs: this.#clock(),
      credentialRootAttemptId: pending.credentialRootAttemptId,
      authenticationCarrierEstablished,
      authenticationCarrierEstablishmentHmacSha256,
      authenticationCarrierForwarded: pending.authenticationCarrierForwarded,
      authenticationCarrierForwardingHmacSha256:
        pending.authenticationCarrierForwardingHmacSha256,
      authenticationCarrierContinuityHmacSha256:
        pending.authenticationCarrierContinuityHmacSha256,
      candidateOnly: true,
    };
    const receipt = this.#signer.sign(unsigned);
    const record = await this.#attachment.authorityPort.recordReceipt(receipt);
    exact(record, [
      'schema', 'transitionId', 'candidateSha256', 'receiptHmacSha256',
      'evidenceSha256', 'egressProxySequence', 'documentProxySequence',
      'browserAuthority',
    ], 'outer transition record');
    if (record.schema !== 'apc-browser-kernel-outer-transition-record.v1'
      || record.transitionId !== pending.candidate.transitionId
      || record.candidateSha256 !== pending.permit.candidateSha256
      || record.receiptHmacSha256 !== receipt.receiptHmacSha256
      || record.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_receipt_invalid', 'recorded receipt is detached');
    }
    this.#recordR3Resource(response, pending, receipt, record);
    if (pending.candidate.dispatchClass === 'credential') {
      this.#credentialRootAttemptId = pending.candidate.attemptId;
    }
    if (pending.credentialRootAttemptId !== null
      && pending.continuationRemaining > 0 && statusCode === 200) {
      this.#pendingDocumentContinuation = Object.freeze({
        transitionId: pending.candidate.transitionId,
        statusCode,
        method: pending.candidate.effectiveMethod,
        sourceOriginSha256: pending.candidate.destinationOriginSha256,
        activeAttemptId: null,
        expectedNextSequence: this.#nextSequence,
        // Authentication documents may deliberately finish bounded client-side
        // fingerprint/geolocation work before issuing their first causal POST.
        // The settled document permit is already consumed; its causal
        // continuation receives fresh transition authority. Retain only this
        // bounded one-use provenance window instead of inheriting the consumed
        // permit's shorter response deadline.
        deadlineAtMs: this.#clock() + 30_000,
        origin: new URL(pending.targetHref).origin,
        credentialRootAttemptId: pending.credentialRootAttemptId,
        remaining: pending.continuationRemaining,
      });
    }
    if (authenticationCarrierEstablished) {
      for (const record of responseCarriers.records) {
        this.#authenticationCarriers.set(record.token, Object.freeze({
          ...record,
          credentialRootAttemptId: pending.credentialRootAttemptId,
        }));
      }
    }
    this.#lastProjectedProxySequence = Math.max(
      this.#lastProjectedProxySequence,
      record.egressProxySequence,
      record.documentProxySequence ?? -1,
    );
    if (this.#activeAttempt?.attemptId === pending.atomicAttemptId) {
      this.#activeAttempt.completedReceipts += 1;
      if (pending.protectedTransition) {
        this.#activeAttempt.protectedReceiptCompleted = true;
        this.#activeAttempt.resolveProtectedReceipt?.();
      }
    }
    if (documentGeneration !== null) {
      this.#artifactDocumentEligible = !mitigationChallenge;
      this.#wipeRetainedCarrierTemplate();
      this.#currentTopDocument = Object.freeze({
        documentGeneration,
        originSha256: pending.candidate.destinationOriginSha256,
        pathHmacSha256: pending.candidate.pathHmacSha256,
        entryProxySequence: record.documentProxySequence,
        protectedResourceHmacSha256: pending.protectedResourceHmacSha256,
      });
      const candidate = completedCarrierTemplate;
      if (candidate && record.documentProxySequence !== null
        && candidate.expiresAtMs > this.#clock()
        && candidate.carriers.every(carrier => {
          const current = this.#authenticationCarriers.get(carrier.token);
          return current?.pairHmacSha256 === carrier.pairHmacSha256
            && current.credentialRootAttemptId === carrier.credentialRootAttemptId
            && current.expiresAtMs > this.#clock();
        })) {
        this.#retainedCarrierTemplate = Object.freeze({
          ...candidate,
          documentGeneration,
          entryProxySequence: record.documentProxySequence,
        });
      } else {
        this.#wipeCarrierTemplate(candidate);
      }
    } else {
      this.#wipeCarrierTemplate(pending.carrierTemplateCandidate);
    }
    if (artifact !== null) {
      if (!this.#artifactCurrent(artifact) || artifact.phase !== 'requested') {
        this.#abandonArtifact(artifact);
        fail('browser_kernel_artifact_response_refused', 'artifact publication became stale');
      }
      artifact.response = { ...artifact.response, requestId: artifact.binding.requestId,
        status: statusCode, finalUrl: artifact.binding.url,
        receiptEvidence: Object.freeze({
          schema: artifact.purpose === 'application-read'
            ? 'apc-browser-kernel-application-read-evidence.v1'
            : 'apc-browser-kernel-artifact-acquisition-evidence.v1',
          leaseId: this.#attachment.leaseId,
          ...(artifact.purpose === 'application-read' ? applicationReadReceipt : artifactAcquisition),
          transitionId: receipt.transitionId, candidateSha256: receipt.candidateSha256,
          receiptHmacSha256: receipt.receiptHmacSha256, evidenceSha256: record.evidenceSha256,
          egressProxySequence: record.egressProxySequence,
        }) };
      delete artifact.response.contentType;
      artifact.phase = 'ready';
      artifact.resolve();
    }
    return undefined;
  }

  async #websocketCandidate(request, expectedOrigin) {
    if (this.#r3ApplicationTarget !== null) {
      this.#invalidateR3TargetEvidence();
      fail('browser_kernel_mockttp_outer_host_request_refused', 'R3 immutable reads do not permit WebSocket attempts');
    }
    const attachment = this.#attachment;
    if (this.#closed || !attachment) {
      fail('browser_kernel_mockttp_outer_host_not_current', 'outer host is not attached');
    }
    if (this.#activeCarrierFence !== null
        && this.#activeCarrierFence.phase !== 'sealed_pending_consume'
      || this.#carrierPoisoned) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'WebSocket creation during a carrier challenge is unsupported',
      );
    }
    if (this.#activeAttempt !== null) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'WebSocket creation during an atomic interval is unsupported');
    }
    let target;
    try {
      target = new URL(request.url);
      if (target.protocol === 'ws:') target.protocol = 'http:';
      else if (target.protocol === 'wss:') target.protocol = 'https:';
    } catch {
      target = null;
    }
    if (target && target.origin !== expectedOrigin) return false;
    if (!target || request.method !== 'GET' || !this.#allowedOrigins.includes(target.origin)) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'WebSocket target is outside APC authority');
    }
    const originHeader = header(request.headers, 'origin');
    let sourceOrigin = null;
    if (typeof originHeader === 'string') {
      try { sourceOrigin = new URL(originHeader).origin; } catch {}
    }
    const sourceOriginSha256 = sourceOrigin === null ? null : sha256(sourceOrigin);
    const destinationOriginSha256 = sha256(target.origin);
    const resolution = await this.#resolveDestination(Object.freeze({
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? '443' : '80'),
      destinationOriginSha256,
      candidateOnly: true,
      browserAuthority: false,
    }));
    exact(resolution, [
      'dnsDecisionSha256', 'resolvedAddressClass', 'resolvedAddress', 'addressFamily',
    ], 'DNS decision');
    digest(resolution.dnsDecisionSha256, 'dnsDecisionSha256');
    if (!['public', 'loopback_test'].includes(resolution.resolvedAddressClass)
      || isIP(resolution.resolvedAddress) !== resolution.addressFamily
      || ![4, 6].includes(resolution.addressFamily)
      || !resolutionMatchesClass(resolution)
      || resolution.resolvedAddressClass === 'loopback_test'
        && (!this.#allowLoopbackTest || !LOOPBACK.has(target.hostname))) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'WebSocket DNS decision is unsupported');
    }
    const credentialsForwarded = typeof header(request.headers, 'cookie') === 'string'
      || typeof header(request.headers, 'authorization') === 'string';
    const observedAtMs = this.#clock();
    const transitionId = randomUUID();
    const authenticationCarrierForwardingHmacSha256 = this.#commit(
      'AUTHENTICATION-CARRIER-FORWARDING',
      {
        transitionId,
        cookie: headerValues(request.headers, 'cookie'),
        authorization: headerValues(request.headers, 'authorization'),
      },
    );
    this.#observePreCredentialRequest(request.headers);
    const matchedCarrierEntries = this.#forwardedAuthenticationCarriers(
      request.headers, target,
    );
    const matchedCarrierTokens = matchedCarrierEntries.map(([token]) => token).sort();
    const forwardedCredentialRoots = [...new Set(matchedCarrierEntries.map(
      ([, carrier]) => carrier.credentialRootAttemptId,
    ))];
    if (forwardedCredentialRoots.length > 1) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'forwarded WebSocket carriers have ambiguous credential lineage',
      );
    }
    const credentialRootAttemptId = forwardedCredentialRoots[0] ?? null;
    const authenticationCarrierForwarded = matchedCarrierTokens.length > 0;
    const authenticationCarrierContinuityHmacSha256 = this.#commit(
      'AUTHENTICATION-CARRIER-CONTINUITY',
      {
        transitionId,
        carrierTokens: matchedCarrierTokens,
      },
    );
    const candidate = Object.freeze({
      schema: 'apc-browser-kernel-outer-transition-candidate.v1',
      leaseId: attachment.leaseId,
      transitionId,
      parentTransitionId: null,
      sequence: this.#nextSequence++,
      transitionKind: 'websocket',
      pageRole: 'background',
      frameRole: 'top',
      attemptId: null,
      dispatchClass: null,
      actionGrantSha256: null,
      sourceDocumentGeneration: null,
      sourceDocumentOriginSha256: null,
      sourceDocumentPathHmacSha256: null,
      method: 'GET',
      effectiveMethod: 'GET',
      redirectFromStatus: null,
      sourceOriginSha256,
      destinationOriginSha256,
      pathHmacSha256: this.#commit('PATH', {
        transitionId, pathname: target.pathname, search: target.search,
      }),
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      resolvedAddressClass: resolution.resolvedAddressClass,
      credentialMode: credentialsForwarded ? 'include' : 'same_origin',
      credentialsForwarded,
      originGraphEdgeSha256: this.#commit('ORIGIN-GRAPH', {
        sourceOriginSha256, destinationOriginSha256,
      }),
      observedAtMs,
      deadlineAtMs: observedAtMs + 30_000,
      candidateOnly: true,
    });
    this.#checkRuntimePolicyTransition(candidate);
    const permit = await attachment.authorityPort.authorizeTransition(candidate);
    if (!permit || permit.transitionId !== transitionId
      || permit.candidateSha256 !== sha256(canonicalJson(candidate))
      || permit.browserAuthority !== false || permit.oneUse !== true) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'WebSocket APC permit is detached');
    }
    const authorityKey = this.#authorityKey(target.hostname, Number(
      target.port || (target.protocol === 'https:' ? 443 : 80),
    ));
    const pin = this.#dialer.issueWebSocketPin({
      hostname: target.hostname,
      port: Number(target.port || (target.protocol === 'https:' ? 443 : 80)),
      resolvedAddress: resolution.resolvedAddress,
      addressFamily: resolution.addressFamily,
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      expiresAtMs: Math.min(permit.expiresAtMs, observedAtMs + 30_000),
      browserAuthority: false,
    }, {
      maxClientBytes: MAX_WEBSOCKET_DIRECTION_BYTES,
      maxServerBytes: MAX_WEBSOCKET_DIRECTION_BYTES,
      onTerminal: result => this.#runOrdinaryWebSocketCallback(
        () => this.#websocketTerminal(request.id, result),
      ),
    });
    this.#enqueuePin(authorityKey, resolution.resolvedAddress, pin, 'websocket');
    this.#pendingWebSockets.set(request.id, {
      candidate,
      permit,
      authorityKey,
      handshakeBytesSent: headerBytes(request.rawHeaders),
      accepted: false,
      handshakeBytesReceived: 0,
      authenticationCarrierForwardingHmacSha256,
      authenticationCarrierForwarded,
      authenticationCarrierContinuityHmacSha256,
      credentialRootAttemptId,
      protectedResourceHmacSha256: this.#protectedResourceHmac(target, 'GET'),
    });
    return true;
  }

  #websocketAccepted(response) {
    const pending = this.#pendingWebSockets.get(response.id);
    if (!pending) return;
    pending.accepted = response.statusCode === 101;
    pending.handshakeBytesReceived = headerBytes(response.rawHeaders);
  }

  async #websocketTerminal(requestId, result) {
    exact(result, [
      'clientBytes', 'serverBytes', 'budgetExceeded', 'reasonCode',
    ], 'WebSocket terminal result');
    if (!Number.isSafeInteger(result.clientBytes) || result.clientBytes < 0
      || !Number.isSafeInteger(result.serverBytes) || result.serverBytes < 0
      || typeof result.budgetExceeded !== 'boolean'
      || !WEBSOCKET_TERMINAL_REASONS.has(result.reasonCode)) {
      fail('browser_kernel_mockttp_outer_host_receipt_invalid', 'WebSocket terminal result is invalid');
    }
    const pending = this.#pendingWebSockets.get(requestId);
    if (!pending || !this.#attachment || !this.#signer || !pending.accepted) return;
    this.#pendingWebSockets.delete(requestId);
    this.#releaseAuthorityPin(pending.authorityKey);
    if (result.budgetExceeded) this.#channelViolationCount += 1;
    const unsigned = {
      schema: 'apc-browser-kernel-outer-transition-receipt.v1',
      leaseId: this.#attachment.leaseId,
      boundaryId: this.#attachment.boundaryId,
      transitionId: pending.candidate.transitionId,
      candidateSha256: pending.permit.candidateSha256,
      transitionPermitSha256: pending.permit.transitionPermitSha256,
      outerAttestationSha256: this.#hostIdentity.outerAttestationSha256,
      boundarySequence: this.#attachment.nextBoundarySequence++,
      protocol: 'websocket',
      statusCode: 101,
      bytesSent: pending.handshakeBytesSent + result.clientBytes,
      bytesReceived: pending.handshakeBytesReceived + result.serverBytes,
      openSockets: 0,
      documentGeneration: null,
      committedOriginSha256: null,
      protectedResourceHmacSha256: pending.protectedResourceHmacSha256,
      observedAtMs: this.#clock(),
      credentialRootAttemptId: pending.credentialRootAttemptId,
      authenticationCarrierEstablished: false,
      authenticationCarrierEstablishmentHmacSha256: this.#commit(
        'AUTHENTICATION-CARRIER-ESTABLISHMENT',
        { transitionId: pending.candidate.transitionId, setCookie: [] },
      ),
      authenticationCarrierForwarded: pending.authenticationCarrierForwarded,
      authenticationCarrierForwardingHmacSha256:
        pending.authenticationCarrierForwardingHmacSha256,
      authenticationCarrierContinuityHmacSha256:
        pending.authenticationCarrierContinuityHmacSha256,
      candidateOnly: true,
    };
    const receipt = this.#signer.sign(unsigned);
    const record = await this.#attachment.authorityPort.recordReceipt(receipt);
    exact(record, [
      'schema', 'transitionId', 'candidateSha256', 'receiptHmacSha256',
      'evidenceSha256', 'egressProxySequence', 'documentProxySequence',
      'browserAuthority',
    ], 'WebSocket transition record');
    if (record.schema !== 'apc-browser-kernel-outer-transition-record.v1'
      || record.transitionId !== pending.candidate.transitionId
      || record.candidateSha256 !== pending.permit.candidateSha256
      || record.receiptHmacSha256 !== receipt.receiptHmacSha256
      || record.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_receipt_invalid', 'WebSocket record is detached');
    }
    this.#lastProjectedProxySequence = Math.max(
      this.#lastProjectedProxySequence,
      record.egressProxySequence,
      record.documentProxySequence ?? -1,
    );
  }

  async start() {
    if (this.#closed || this.#server) {
      fail('browser_kernel_mockttp_outer_host_lifecycle_invalid', 'outer host cannot be started');
    }
    await this.#dialer.start();
    const server = this.#getLocal({
      cors: false,
      debug: false,
      recordTraffic: false,
      suggestChanges: false,
      maxBodySize: 1_048_576,
      http2: false,
      socks: false,
      passthrough: [],
      ...(this.#https ? { https: this.#https } : {}),
    });
    try {
      await server.start();
      for (const origin of this.#allowedOrigins) {
        const matcher = new RegExp(`^${escapeRegExp(origin)}(?:/|$)`, 'u');
        const parsedOrigin = new URL(origin);
        const authorityKey = this.#authorityKey(parsedOrigin.hostname, Number(
          parsedOrigin.port || (parsedOrigin.protocol === 'https:' ? 443 : 80),
        ));
        await server.forAnyRequest().withUrlMatching(matcher).always().thenPassThrough({
          // Signed HTTPS verifies the provider in the numeric pinned dialer.
          // Loopback address eligibility must never disable that TLS trust.
          // Preserve the explicitly controlled legacy fixture path only.
          ignoreHostHttpsErrors: this.#runtimePolicy === null && this.#allowLoopbackTest,
          beforeRequest: request => this.#observedRequestCallback(request),
          proxyConfig: () => this.#claimPin(authorityKey),
          beforeResponse: (response, request) => this.#responseCallback(response, request),
        });
        await server.forAnyWebSocket()
          .matching(request => this.#runOrdinaryWebSocketCallback(
            () => this.#websocketCandidate(request, origin),
          ))
          .always()
          .thenPassThrough({
            ignoreHostHttpsErrors: this.#runtimePolicy === null && this.#allowLoopbackTest,
            proxyConfig: () => this.#claimPin(authorityKey, 'websocket'),
          });
      }
      // Mockttp selects the first matching rule. Register the fail-closed
      // catch-all only after the exact admitted-origin rules, otherwise it
      // shadows every allowed request and turns the real composition into a
      // blanket 403 proxy.
      await server.forAnyRequest().always().thenCallback(() => {
        this.#invalidateR3TargetEvidence();
        return { statusCode: 403, body: '' };
      });
      await server.on('response', response => {
        this.#retireHttpTransport(response.id);
      });
      await server.on('abort', request => {
        // An abort can race DNS/authority before a pending entry exists, or
        // receipt recording after that entry was removed. Either is incomplete.
        this.#invalidateR3TargetEvidence();
        this.#retireHttpTransport(request.id);
      });
      await server.on('websocket-accepted', response => this.#websocketAccepted(response));
      // Unmatched upgrades fail closed. Matched channels are authorized once
      // and then byte/deadline-gated by the pinned dialer before forwarding.
      const advertised = new URL(server.url);
      if (!LOOPBACK.has(advertised.hostname)
        || !['http:', 'https:'].includes(advertised.protocol)
        || advertised.protocol === 'https:' && this.#https === null) {
        fail('browser_kernel_mockttp_outer_host_lifecycle_invalid', 'Mockttp listener is not loopback');
      }
      // Mockttp's combo listener accepts ordinary HTTP proxy requests and
      // CONNECT on the same loopback port. Supplying a CA changes its advertised
      // direct URL to HTTPS, but APC never exposes an HTTPS forward-proxy hop.
      advertised.protocol = 'http:';
      advertised.hostname = '127.0.0.1';
      this.#server = server;
      this.#proxyUrl = advertised.origin;
      return Object.freeze({
        schema: 'apc-browser-kernel-mockttp-outer-host-listener.v1',
        proxyUrl: this.#proxyUrl,
        httpsInterceptionConfigured: this.#https !== null,
        proxyTrustSpkiSha256Base64: this.#proxyTrustSpkiSha256Base64,
        browserAuthority: false,
      });
    } catch (error) {
      try { await server.stop(); } catch {}
      try { await this.#dialer.close(); } catch {}
      this.#server = null;
      this.#proxyUrl = null;
      throw error;
    }
  }

  proxyUrl() {
    if (!this.#server) fail('browser_kernel_mockttp_outer_host_lifecycle_invalid', 'outer host is not started');
    return this.#proxyUrl;
  }

  #artifactLive() {
    return !this.#closed && this.#server !== null && this.#attachment !== null;
  }

  #artifactCurrent(state) {
    const now = this.#clock();
    return this.#artifactLive() && this.#artifactDocumentEligible
      && state.binding.leaseId === this.#attachment.leaseId
      && state.binding.issuedAtMs <= now && state.binding.expiresAtMs > now
      && this.#currentTopDocument?.documentGeneration === state.binding.sourceDocumentGeneration
      && this.#currentTopDocument.originSha256 === sha256(new URL(state.binding.url).origin)
      && state.carrierCommitment === this.#artifactCarrierCommitment()
      && !this.#activeAttempt && !this.#activeCarrierFence && !this.#carrierPoisoned;
  }

  #artifactCarrierCommitment() {
    return sha256(canonicalJson([...this.#authenticationCarriers.values()].map(record => ({
      token: record.token, pairHmacSha256: record.pairHmacSha256,
      credentialRootAttemptId: record.credentialRootAttemptId, expiresAtMs: record.expiresAtMs,
    })).sort((left, right) => left.token.localeCompare(right.token))));
  }

  #abandonArtifact(state, code = null) {
    if (!state || state.phase === 'consumed' || state.phase === 'abandoned') return false;
    const resolvedCode = code ?? (state.purpose === 'application-read'
      ? 'browser_kernel_application_read_abandoned' : 'browser_kernel_artifact_abandoned');
    state.phase = 'abandoned';
    clearTimeout(state.timer);
    state.abort.abort();
    state.response?.body.fill(0);
    state.response = null;
    this.#artifactLeases.delete(state.binding.permitSha256);
    // Keep the nonsecret request tombstone until its transport terminates. A
    // late response after abandon must still be withheld and wiped, never
    // fall through to ordinary browser forwarding.
    state.reject(new BrowserKernelMockttpOuterHostError(resolvedCode,
      state.purpose === 'application-read' ? 'private application read is unavailable' : 'private artifact acquisition is unavailable'));
    return true;
  }

  #abandonArtifacts() {
    for (const state of this.#artifactLeases.values()) this.#abandonArtifact(state);
  }

  #acquisitionMethods(purpose) {
    const applicationRead = purpose === 'application-read';
    const prefix = applicationRead ? 'browser_kernel_application_read' : 'browser_kernel_artifact';
    const noun = applicationRead ? 'application read' : 'artifact';
    const bindingSnapshot = applicationRead
      ? snapshotBrowserKernelApplicationReadBinding : snapshotBrowserKernelArtifactAcquisitionBinding;
    return Object.freeze({
      prepare: value => {
        const binding = bindingSnapshot(value);
        const state = { purpose, binding, phase: 'prepared', used: false, wireRequestId: null,
          response: null, timer: null, abort: new AbortController(),
          carrierCommitment: this.#artifactCarrierCommitment() };
        // Both purposes share a single browser context and cannot overlap.
        if (!this.#artifactCurrent(state) || this.#artifactLeases.size !== 0
          || this.#pending.size !== 0 || this.#inFlightOrdinaryHttpCallbacks !== 0
          || this.#runtimePolicy !== null && this.#runtimePolicy.flowId !== binding.flowId
          || this.#artifactSeenPermits.has(binding.permitSha256)
          || this.#artifactSeenRequests.has(binding.requestId) || this.#artifactSeenRequests.size >= 256) {
          fail(`${prefix}_binding_refused`, `${noun} binding is not current or one-use`);
        }
        const handle = Object.freeze({});
        state.ready = new Promise((resolve, reject) => { state.resolve = resolve; state.reject = reject; });
        void state.ready.catch(() => {});
        state.timer = setTimeout(() => this.#abandonArtifact(state, `${prefix}_expired`),
          Math.max(1, binding.expiresAtMs - this.#clock()));
        state.timer.unref();
        this.#artifactHandles.set(handle, state);
        this.#artifactLeases.set(binding.permitSha256, state);
        this.#artifactSeenPermits.add(binding.permitSha256);
        this.#artifactSeenRequests.add(binding.requestId);
        return handle;
      },
      consume: async handle => {
        const state = this.#artifactHandles.get(handle);
        if (!state || state.purpose !== purpose || state.used) {
          fail(`${prefix}_consume_refused`, `${noun} consumption is detached or replayed`);
        }
        if (!this.#artifactCurrent(state)) {
          this.#abandonArtifact(state);
          fail(`${prefix}_consume_refused`, `${noun} consumption is detached or replayed`);
        }
        state.used = true;
        await state.ready;
        if (!this.#artifactCurrent(state) || state.phase !== 'ready') {
          this.#abandonArtifact(state);
          fail(`${prefix}_consume_refused`, `${noun} consumption is no longer current`);
        }
        const response = state.response;
        state.response = null; // The trusted compiler owner now owns and wipes this Buffer.
        state.phase = 'consumed';
        clearTimeout(state.timer);
        this.#artifactLeases.delete(state.binding.permitSha256);
        this.#artifactRequests.delete(state.wireRequestId);
        return Object.freeze(response);
      },
      abandon: handle => {
        const state = this.#artifactHandles.get(handle);
        if (!state || state.purpose !== purpose) fail(`${prefix}_handle_invalid`, `${noun} handle is foreign`);
        return this.#abandonArtifact(state);
      },
    });
  }

  artifactAcquisitionPort() {
    if (!this.#artifactLive()) fail('browser_kernel_artifact_port_unavailable', 'artifact owner is not attached');
    if (this.#artifactPort !== null) return this.#artifactPort;
    const port = Object.freeze({ schema: 'apc-browser-kernel-private-artifact-port.v1', browserAuthority: false });
    MOCKTTP_ARTIFACT_PORTS.set(port, Object.freeze({ current: () => this.#artifactLive(),
      methods: this.#acquisitionMethods('artifact') }));
    this.#artifactPort = port;
    return port;
  }

  applicationReadAcquisitionPort() {
    if (!this.#artifactLive()) fail('browser_kernel_application_read_port_unavailable', 'application read owner is not attached');
    if (this.#applicationReadPort !== null) return this.#applicationReadPort;
    const port = Object.freeze({ schema: 'apc-browser-kernel-private-application-read-port.v1', browserAuthority: false });
    MOCKTTP_APPLICATION_READ_PORTS.set(port, Object.freeze({ current: () => this.#artifactLive(),
      methods: this.#acquisitionMethods('application-read') }));
    this.#applicationReadPort = port;
    return port;
  }

  carrierChallengePort(boundaryPort) {
    if (this.#closed || !this.#server || !this.#attachment
      || !isBrowserKernelOuterCarrierBoundaryPort(boundaryPort)) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_port_invalid',
        'carrier challenge requires a boundary-owned port',
      );
    }
    if (this.#carrierChallengePort !== null) {
      if (this.#carrierBoundaryPort !== boundaryPort) {
        fail(
          'browser_kernel_mockttp_outer_host_carrier_port_invalid',
          'carrier challenge port is already bound to another boundary',
        );
      }
      return this.#carrierChallengePort;
    }
    const boundaryMethods = browserKernelOuterCarrierBoundaryPortMethods(boundaryPort);
    const port = Object.freeze({
      schema: 'apc-browser-kernel-mockttp-carrier-challenge-port.v1',
      browserAuthority: false,
    });
    MOCKTTP_CARRIER_PORTS.set(port, Object.freeze({
      ready: () => this.#carrierChallengeReady(),
      prepare: request => this.#prepareCarrierChallenge(request, boundaryMethods),
      registerOuterArmDispatch: request => this.#registerCarrierDispatch(request, false),
      registerFreshReadDispatch: request => this.#registerCarrierDispatch(request, true),
      run: request => this.#runCarrierOperation(request),
      verify: request => this.#verifyCarrierRecord(request),
      release: request => this.#releaseCarrierChallenge(request),
      recover: request => this.#recoverCarrierChallenge(request),
      snapshot: () => this.#carrierChallengeSnapshot(),
    }));
    this.#carrierBoundaryPort = boundaryPort;
    this.#carrierChallengePort = port;
    return port;
  }

  #carrierChallengeReady() {
    return Boolean(this.#server && this.#attachment && !this.#closed
      && !this.#carrierPoisoned && this.#activeCarrierFence === null
      && this.#activeAttempt === null && this.#pending.size === 0
      && this.#pendingRedirects.size === 0 && this.#pendingWebSockets.size === 0
      && this.#pendingCarrierProbes.size === 0
      && this.#inFlightOrdinaryHttpCallbacks === 0
      && this.#inFlightOrdinaryWebSocketCallbacks === 0
      && this.#activeAuthorityPins.size === 0 && this.#pinQueues.size === 0);
  }

  #prepareCarrierChallenge(request, boundaryMethods) {
    exact(request, [
      'schema', 'leaseId', 'flowId', 'effectTransactionId',
      'credentialOriginSha256', 'credentialDispatchAttemptId',
      'credentialDispatchProxySequence', 'entryObservationSha256',
      'entryDocumentGeneration', 'entryProxySequence',
      'sessionChallengeSha256', 'verificationPermitSha256',
      'freshnessNonceSha256', 'expiresAtMs', 'browserAuthority',
    ], 'carrier challenge prepare request');
    if (!this.#carrierChallengeReady()
      || request.schema !== 'apc-browser-kernel-outer-carrier-prepare-request.v1'
      || request.leaseId !== this.#attachment.leaseId
      || request.browserAuthority !== false) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_prepare_invalid',
        'carrier challenge cannot fence the current host state',
      );
    }
    for (const field of [
      'leaseId', 'flowId', 'effectTransactionId', 'credentialDispatchAttemptId',
    ]) identity(request[field], field);
    for (const field of [
      'credentialOriginSha256', 'entryObservationSha256',
      'sessionChallengeSha256', 'verificationPermitSha256',
      'freshnessNonceSha256',
    ]) digest(request[field], field);
    for (const field of [
      'credentialDispatchProxySequence', 'entryDocumentGeneration',
      'entryProxySequence', 'expiresAtMs',
    ]) {
      if (!Number.isSafeInteger(request[field]) || request[field] < 0) {
        fail('browser_kernel_mockttp_outer_host_carrier_prepare_invalid', `${field} is invalid`);
      }
    }
    const template = this.#retainedCarrierTemplate;
    if (template?.nativeTransport !== undefined && (request.flowId !== this.#runtimePolicy?.flowId
      || request.leaseId !== this.#runtimePolicy?.leaseId)) {
      fail('browser_kernel_mockttp_outer_host_carrier_prepare_invalid', 'native carrier challenge is detached from the admitted flow');
    }
    const nowMs = this.#clock();
    const carrierDetached = template?.carriers.some(carrier => {
        const current = this.#authenticationCarriers.get(carrier.token);
        return !current || current.pairHmacSha256 !== carrier.pairHmacSha256
          || current.credentialRootAttemptId !== carrier.credentialRootAttemptId
          || current.expiresAtMs <= nowMs;
      }) ?? false;
    const templateContradiction = !template ? 'absent'
      : template.expiresAtMs <= nowMs ? 'expired'
        : request.expiresAtMs <= nowMs ? 'request_expired'
          : request.entryDocumentGeneration < 1 ? 'generation_invalid'
            : request.entryDocumentGeneration !== template.documentGeneration
              ? 'generation_mismatch'
              : request.entryProxySequence !== template.entryProxySequence
                ? 'entry_sequence_mismatch'
                : request.entryProxySequence > this.#lastProjectedProxySequence
                  ? 'current_sequence_invalid'
                  : request.credentialDispatchAttemptId
                      !== template.credentialRootAttemptId
                    ? 'credential_root_mismatch'
                    : request.credentialDispatchProxySequence
                        >= request.entryProxySequence
                      ? 'credential_sequence_invalid'
                      : this.#currentTopDocument?.documentGeneration
                          !== template.documentGeneration
                        ? 'current_generation_mismatch'
                        : this.#currentTopDocument?.entryProxySequence
                            !== template.entryProxySequence
                          ? 'current_document_mismatch'
                          : carrierDetached ? 'carrier_detached' : null;
    if (templateContradiction !== null) {
      this.#wipeRetainedCarrierTemplate();
      fail(
        `browser_kernel_mockttp_outer_host_carrier_${templateContradiction}`,
        'retained carrier request is absent, stale, or detached',
      );
    }
    const expiresAtMs = Math.min(request.expiresAtMs, template.expiresAtMs);
    const nativeBinding = template.nativeTransport === undefined ? {} : {
      transportBindingHmacSha256: template.commitments.transportBindingHmacSha256,
    };
    const version = template.nativeTransport === undefined ? 1 : 2;
    const publicBinding = Object.freeze({
      schema: `apc-browser-kernel-outer-carrier-source-binding.v${version}`,
      ...nativeBinding,
      leaseId: request.leaseId,
      flowId: request.flowId,
      effectTransactionId: request.effectTransactionId,
      targetOriginSha256: template.commitments.targetOriginSha256,
      targetUrlSha256: template.commitments.targetUrlHmacSha256,
      credentialOriginSha256: request.credentialOriginSha256,
      credentialDispatchAttemptId: request.credentialDispatchAttemptId,
      credentialDispatchProxySequence: request.credentialDispatchProxySequence,
      entryObservationSha256: request.entryObservationSha256,
      entryDocumentGeneration: request.entryDocumentGeneration,
      entryProxySequence: request.entryProxySequence,
      verificationStartProxySequence: this.#lastProjectedProxySequence,
      sessionChallengeSha256: request.sessionChallengeSha256,
      verificationPermitSha256: request.verificationPermitSha256,
      freshnessNonceSha256: request.freshnessNonceSha256,
      protectedResourceHmacSha256: template.commitments.protectedResourceHmacSha256,
      dnsDecisionSha256: template.commitments.dnsDecisionSha256,
      upstreamStackHmacSha256: template.commitments.upstreamStackHmacSha256,
      candidateCarrierSetSha256: template.commitments.candidateCarrierSetHmacSha256,
      ambientCarrierSetSha256: template.commitments.ambientCarrierSetHmacSha256,
      noncandidateRequestHeadersSha256:
        template.commitments.noncandidateRequestHeadersHmacSha256,
      strippedRequestHeadersSha256:
        template.commitments.strippedRequestHeadersHmacSha256,
      presentRequestHeadersSha256: template.commitments.presentRequestHeadersHmacSha256,
      issuedAtMs: nowMs,
      expiresAtMs,
      browserAuthority: false,
    });
    const fenceToken = Object.freeze({
      schema: 'apc-browser-kernel-mockttp-carrier-fence-token.v1',
      browserAuthority: false,
    });
    const state = {
      boundaryMethods,
      request: Object.freeze({ ...request }),
      binding: publicBinding,
      template,
      fenceToken,
      reservation: null,
      phase: 'acquiring_boundary_fence',
      registrations: new Map(),
      records: new Map(),
      issuedRecordKeys: new Map(),
      consumedRecordKeys: new Set(),
      pendingProbeCount: 0,
      bytesMayHaveLeft: false,
      freshWait: null,
      lastCarrierFailureCode: null,
      sessionTransactionId: null,
    };
    // The ordinary-request fence is visible before the boundary acquisition or
    // any other potentially re-entrant operation begins.
    this.#activeCarrierFence = state;
    this.#retainedCarrierTemplate = null;
    MOCKTTP_CARRIER_FENCE_TOKENS.set(fenceToken, state);
    try {
      state.reservation = boundaryMethods.acquire(Object.freeze({
        schema: `apc-browser-kernel-outer-carrier-fence-request.v${version}`,
        ...nativeBinding,
        leaseId: request.leaseId,
        flowId: request.flowId,
        effectTransactionId: request.effectTransactionId,
        entryDocumentGeneration: request.entryDocumentGeneration,
        entryProxySequence: request.entryProxySequence,
        verificationStartProxySequence: this.#lastProjectedProxySequence,
        credentialOriginSha256: request.credentialOriginSha256,
        credentialDispatchAttemptId: request.credentialDispatchAttemptId,
        credentialDispatchProxySequence: request.credentialDispatchProxySequence,
        protectedResourceHmacSha256: template.commitments.protectedResourceHmacSha256,
        upstreamStackHmacSha256: template.commitments.upstreamStackHmacSha256,
        noncandidateRequestHeadersHmacSha256:
          template.commitments.noncandidateRequestHeadersHmacSha256,
        ambientCarrierSetHmacSha256: template.commitments.ambientCarrierSetHmacSha256,
        candidateCarrierSetHmacSha256: template.commitments.candidateCarrierSetHmacSha256,
        strippedRequestHeadersHmacSha256:
          template.commitments.strippedRequestHeadersHmacSha256,
        presentRequestHeadersHmacSha256:
          template.commitments.presentRequestHeadersHmacSha256,
        expiresAtMs,
        browserAuthority: false,
      }));
      state.phase = 'awaiting_candidate_stripped_registration';
    } catch (error) {
      this.#wipeCarrierTemplate(state.template);
      state.template = null;
      MOCKTTP_CARRIER_FENCE_TOKENS.delete(fenceToken);
      this.#activeCarrierFence = null;
      throw error;
    }
    return Object.freeze({
      schema: 'apc-browser-kernel-mockttp-carrier-preparation.v1',
      binding: publicBinding,
      reservation: state.reservation,
      fenceToken,
      oneUse: true,
      browserAuthority: false,
    });
  }

  #registerCarrierDispatch(request, fresh) {
    exact(request, ['authorization', 'dispatch'], 'carrier dispatch registration');
    const state = this.#activeCarrierFence;
    const authorization = request.authorization;
    const dispatch = request.dispatch;
    const operation = fresh ? 'fresh_browser_read'
      : authorization?.registration?.arm;
    const expectedPhase = `awaiting_${operation}_registration`;
    if (!state || MOCKTTP_CARRIER_FENCE_TOKENS.get(state.fenceToken) !== state
      || !['candidate_stripped', 'candidate_present', 'fresh_browser_read'].includes(operation)
      || state.phase !== expectedPhase || state.binding.expiresAtMs <= this.#clock()) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_registration_invalid',
        'carrier dispatch registration is out of order or expired',
      );
    }
    const outerAuthorizationKeys = [
      'schema', 'registration', 'registrationSha256', 'journalAttemptId',
      'journalIntentSha256', 'capabilityId', 'operationId', 'effectKey',
      'permitSha256', 'issuedAtMs', 'expiresAtMs', 'oneUse', 'browserAuthority',
    ];
    const freshAuthorizationKeys = [
      'schema', 'transactionId', 'operation', 'leaseId', 'flowId',
      'targetOriginSha256', 'targetUrlSha256', 'credentialOriginSha256',
      'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
      'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
      'verificationStartProxySequence',
      'sessionChallengeSha256', 'verificationPermitSha256', 'freshnessNonceSha256',
      'protectedResourceHmacSha256', 'dnsDecisionSha256',
      'candidateCarrierSetSha256', 'ambientCarrierSetSha256',
      'noncandidateRequestHeadersSha256', 'requestHeadersSha256',
      'preByteProxySequence', 'issuedAtMs', 'expiresAtMs', 'browserAuthority',
      'journalAttemptId', 'journalIntentSha256', 'capabilityId', 'operationId',
      'effectKey', 'permitSha256', 'oneUse',
    ];
    const native = state.binding.schema === 'apc-browser-kernel-outer-carrier-source-binding.v2';
    const version = native ? 2 : 1;
    if (native) freshAuthorizationKeys.push('transportBindingHmacSha256');
    exact(
      authorization,
      fresh ? freshAuthorizationKeys : outerAuthorizationKeys,
      'carrier dispatch authorization',
    );
    exact(dispatch, [
      'schema', 'transactionId', 'leaseId', 'flowId', 'operation',
      'authorizationSha256', 'journalAttemptId', 'journalIntentSha256',
      'permitSha256', 'dispatchedAtMs', 'expiresAtMs', 'oneUse',
      'browserAuthority',
    ], 'carrier dispatch');
    const registration = fresh ? authorization : authorization.registration;
    const expectedHeaders = operation === 'candidate_stripped'
      ? state.binding.strippedRequestHeadersSha256
      : operation === 'candidate_present'
        ? state.binding.presentRequestHeadersSha256 : null;
    const expectedPreByte = operation === 'candidate_stripped'
      ? state.binding.verificationStartProxySequence
      : operation === 'candidate_present'
        ? state.reservation.firstProxySequence : state.reservation.secondProxySequence;
    if (!registration || authorization.schema !== (fresh
      ? `apc-browser-kernel-session-verification-fresh-read-authorization.v${version}`
      : 'apc-browser-kernel-session-verification-outer-arm-authorization.v1')
      || !fresh && (registration.schema
        !== `apc-browser-kernel-session-verification-outer-arm-registration.v${version}`
        || registration.arm !== operation
        || authorization.registrationSha256 !== sha256(canonicalJson(registration)))
      || registration.operation !== operation
      || registration.leaseId !== state.binding.leaseId
      || registration.flowId !== state.binding.flowId
      || registration.targetOriginSha256 !== state.binding.targetOriginSha256
      || registration.targetUrlSha256 !== state.binding.targetUrlSha256
      || registration.credentialOriginSha256 !== state.binding.credentialOriginSha256
      || registration.credentialDispatchAttemptId
        !== state.binding.credentialDispatchAttemptId
      || registration.credentialDispatchProxySequence
        !== state.binding.credentialDispatchProxySequence
      || registration.entryObservationSha256 !== state.binding.entryObservationSha256
      || registration.entryDocumentGeneration !== state.binding.entryDocumentGeneration
      || registration.entryProxySequence !== state.binding.entryProxySequence
      || registration.verificationStartProxySequence
        !== state.binding.verificationStartProxySequence
      || registration.sessionChallengeSha256 !== state.binding.sessionChallengeSha256
      || registration.verificationPermitSha256 !== state.binding.verificationPermitSha256
      || registration.freshnessNonceSha256 !== state.binding.freshnessNonceSha256
      || registration.protectedResourceHmacSha256
        !== state.binding.protectedResourceHmacSha256
      || registration.dnsDecisionSha256 !== state.binding.dnsDecisionSha256
      || native && registration.transportBindingHmacSha256 !== state.binding.transportBindingHmacSha256
      || !native && Object.hasOwn(registration, 'transportBindingHmacSha256')
      || registration.candidateCarrierSetSha256 !== state.binding.candidateCarrierSetSha256
      || registration.ambientCarrierSetSha256 !== state.binding.ambientCarrierSetSha256
      || registration.noncandidateRequestHeadersSha256
        !== state.binding.noncandidateRequestHeadersSha256
      || registration.requestHeadersSha256 !== expectedHeaders
      || registration.preByteProxySequence !== expectedPreByte
      || registration.expiresAtMs !== state.binding.expiresAtMs
      || registration.browserAuthority !== false
      || authorization.oneUse !== true || authorization.browserAuthority !== false
      || dispatch.schema !== 'apc-browser-kernel-session-verification-dispatch.v1'
      || dispatch.transactionId !== registration.transactionId
      || dispatch.leaseId !== registration.leaseId
      || dispatch.flowId !== registration.flowId || dispatch.operation !== operation
      || dispatch.authorizationSha256 !== sha256(canonicalJson(authorization))
      || dispatch.journalAttemptId !== authorization.journalAttemptId
      || dispatch.journalIntentSha256 !== authorization.journalIntentSha256
      || dispatch.permitSha256 !== authorization.permitSha256
      || dispatch.expiresAtMs !== authorization.expiresAtMs
      || dispatch.expiresAtMs !== state.binding.expiresAtMs
      || dispatch.dispatchedAtMs > this.#clock()
      || dispatch.expiresAtMs <= this.#clock()
      || dispatch.oneUse !== true || dispatch.browserAuthority !== false
      || state.sessionTransactionId !== null
        && state.sessionTransactionId !== registration.transactionId) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_registration_invalid',
        'carrier dispatch authority is detached',
      );
    }
    identity(registration.transactionId, 'transactionId');
    identity(authorization.journalAttemptId, 'journalAttemptId');
    for (const field of ['journalIntentSha256', 'permitSha256']) {
      digest(authorization[field], field);
    }
    state.sessionTransactionId ??= registration.transactionId;
    const registered = Object.freeze({
      operation,
      journalAttemptId: authorization.journalAttemptId,
      journalIntentSha256: authorization.journalIntentSha256,
      permitSha256: authorization.permitSha256,
      authorizationSha256: sha256(canonicalJson(authorization)),
      dispatchSha256: sha256(canonicalJson(dispatch)),
      expiresAtMs: dispatch.expiresAtMs,
    });
    state.registrations.set(operation, registered);
    state.phase = `${operation}_registered`;
    return true;
  }

  async #runCarrierOperation(request) {
    exact(request, [
      'schema', 'fenceToken', 'operation', 'browserAuthority',
    ], 'carrier operation request');
    const state = this.#activeCarrierFence;
    const operation = request.operation;
    if (!state || request.schema !== 'apc-browser-kernel-outer-carrier-run-request.v1'
      || request.fenceToken !== state.fenceToken
      || MOCKTTP_CARRIER_FENCE_TOKENS.get(request.fenceToken) !== state
      || !['candidate_stripped', 'candidate_present', 'fresh_browser_read'].includes(operation)
      || request.browserAuthority !== false
      || state.phase !== `${operation}_registered`
      || state.registrations.get(operation)?.expiresAtMs <= this.#clock()) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_dispatch_invalid',
        'carrier operation is unregistered, replayed, or expired',
      );
    }
    state.phase = `${operation}_dispatching`;
    try {
      if (operation === 'fresh_browser_read') {
        return await new Promise((resolve, reject) => {
          const waiter = { resolve, reject, timer: null };
          state.freshWait = waiter;
          const delayMs = Math.max(1, state.binding.expiresAtMs - this.#clock());
          waiter.timer = setTimeout(() => {
            if (state.freshWait !== waiter) return;
            state.phase = 'recovery_required';
            this.#settleFreshWait(state, {
              error: this.#freshWaitError(
                'browser_kernel_mockttp_outer_host_carrier_dispatch_expired',
                'fresh browser carrier read expired before a document arrived',
              ),
            });
          }, delayMs);
          waiter.timer.unref?.();
        });
      }
      const markerTag = `apc-carrier-probe:${randomUUID()}:${randomUUID()}`;
      const metadata = Buffer.from(JSON.stringify({ tags: [markerTag] }), 'utf8')
        .toString('base64url');
      const marker = `Basic ${Buffer.from(`metadata:${metadata}`, 'utf8').toString('base64')}`;
      this.#carrierProbeMarkers.set(
        `socket-metadata:${markerTag}`, Object.freeze({ state, operation }),
      );
      const sensitive = this.#carrierSensitive(state.template);
      const headers = {
        ...(operation === 'candidate_stripped'
          ? sensitive.strippedHeaders : sensitive.presentHeaders),
        'proxy-authorization': marker,
      };
      const proxy = new URL(this.#proxyUrl);
      return await new Promise((resolve, reject) => {
        const probe = nodeHttpRequest({
          hostname: proxy.hostname,
          port: proxy.port,
          method: 'GET',
          path: sensitive.targetHref,
          headers,
        }, response => {
          let received = 0;
          response.on('data', chunk => {
            received += chunk.length;
            if (received > MAX_BUFFERED_MESSAGE_BYTES) response.destroy();
          });
          response.once('end', () => {
            const record = state.records.get(operation);
            if (!record) {
              const code = typeof state.lastCarrierFailureCode === 'string'
                ? state.lastCarrierFailureCode
                : 'browser_kernel_mockttp_outer_host_carrier_record_absent';
              reject(new BrowserKernelMockttpOuterHostError(
                code,
                'carrier response could not be source-recorded',
              ));
              return;
            }
            resolve(record);
          });
          response.once('error', reject);
        });
        // ClientRequest otherwise synthesizes a hop-by-hop Connection header.
        // The retained Chromium request did not carry one, and the two carrier
        // arms must enter Mockttp with the exact same provider-visible vector.
        if (!Object.hasOwn(headers, 'connection')) probe.removeHeader('connection');
        probe.once('error', reject);
        probe.once('close', () => {
          this.#carrierProbeMarkers.delete(`socket-metadata:${markerTag}`);
        });
        probe.end();
      });
    } catch (error) {
      state.phase = 'recovery_required';
      if (error instanceof BrowserKernelMockttpOuterHostError) throw error;
      fail(
        'browser_kernel_mockttp_outer_host_carrier_dispatch_unknown',
        'carrier operation failed with an unknown outer-network outcome',
      );
    }
  }

  async #requestDuringCarrierFence(request) {
    const state = this.#activeCarrierFence;
    if (!state || this.#carrierPoisoned || state.binding.expiresAtMs <= this.#clock()) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'carrier fence is absent, poisoned, or expired',
      );
    }
    let target;
    try { target = new URL(request.url); } catch { target = null; }
    if (target === null) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'carrier target is invalid');
    }
    this.#assertSignedRequestHost(request, target);
    const proxyMarkers = headerValues(request.headers, 'proxy-authorization');
    const metadataMarkers = Array.isArray(request.tags)
      ? request.tags.filter(tag => this.#carrierProbeMarkers.has(tag)) : [];
    let operation;
    let outgoingHeaders;
    const sensitive = this.#carrierSensitive(state.template);
    if (proxyMarkers.length > 0 || metadataMarkers.length > 0) {
      if (proxyMarkers.length !== 0 || metadataMarkers.length !== 1) {
        fail('browser_kernel_mockttp_outer_host_request_refused', 'carrier probe marker is ambiguous');
      }
      const marker = this.#carrierProbeMarkers.get(metadataMarkers[0]);
      this.#carrierProbeMarkers.delete(metadataMarkers[0]);
      if (!marker || marker.state !== state
        || state.phase !== `${marker.operation}_dispatching`) {
        fail('browser_kernel_mockttp_outer_host_request_refused', 'carrier probe marker is detached');
      }
      operation = marker.operation;
      outgoingHeaders = this.#providerRequestHeaders(request, target);
      const expected = operation === 'candidate_stripped'
        ? sensitive.strippedHeaders : sensitive.presentHeaders;
      if (canonicalJson(outgoingHeaders) !== canonicalJson(expected)) {
        const outgoingNames = Object.keys(outgoingHeaders).sort();
        const expectedNames = Object.keys(expected).sort();
        const namesMatch = canonicalJson(outgoingNames) === canonicalJson(expectedNames);
        const nameDelta = new Set([
          ...outgoingNames.filter(name => !expectedNames.includes(name)),
          ...expectedNames.filter(name => !outgoingNames.includes(name)),
        ]);
        const connectionOnly = nameDelta.size === 1 && nameDelta.has('connection');
        fail(
          namesMatch
            ? 'browser_kernel_mockttp_outer_host_carrier_probe_header_values'
            : connectionOnly
              ? 'browser_kernel_mockttp_outer_host_carrier_probe_header_connection'
              : 'browser_kernel_mockttp_outer_host_carrier_probe_header_names',
          namesMatch
            ? 'carrier probe header values drifted before the proxy boundary'
            : connectionOnly
              ? 'carrier probe transport synthesized a Connection header'
              : 'carrier probe header names drifted before the proxy boundary',
        );
      }
    } else {
      operation = 'fresh_browser_read';
      const destination = header(request.headers, 'sec-fetch-dest') ?? '';
      if (state.phase !== 'fresh_browser_read_dispatching'
        || request.method !== 'GET' || target?.href !== sensitive.targetHref
        || destination !== 'document') {
        fail(
          'browser_kernel_mockttp_outer_host_request_refused',
          'ordinary traffic is fenced during carrier verification',
        );
      }
      outgoingHeaders = this.#providerRequestHeaders(request, target);
      const actualStableHeaders = headersWithout(
        outgoingHeaders, ['cache-control', 'pragma'],
      );
      const retainedStableHeaders = headersWithout(
        sensitive.presentHeaders, ['cache-control', 'pragma'],
      );
      if (canonicalJson(actualStableHeaders) !== canonicalJson(retainedStableHeaders)) {
        fail(
          'browser_kernel_mockttp_outer_host_fresh_stable_headers',
          'fresh browser stable headers drifted from the retained provider template',
        );
      }
    }
    if (request.method !== 'GET' || target?.href !== sensitive.targetHref
      || !this.#allowedOrigins.includes(target.origin)) {
      fail('browser_kernel_mockttp_outer_host_request_refused', 'carrier target is detached');
    }
    const resolution = await this.#resolveDestination(Object.freeze({
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? '443' : '80'),
      destinationOriginSha256: state.template.commitments.targetOriginSha256,
      candidateOnly: true,
      browserAuthority: false,
    }));
    exact(resolution, [
      'dnsDecisionSha256', 'resolvedAddressClass', 'resolvedAddress', 'addressFamily',
    ], 'carrier DNS decision');
    if (state.binding.expiresAtMs <= this.#clock()
      || canonicalJson(resolution) !== canonicalJson(state.template.resolution)) {
      fail(
        'browser_kernel_mockttp_outer_host_request_refused',
        'carrier DNS decision drifted or expired before egress',
      );
    }
    this.#checkRuntimePolicyTransition(
      this.#carrierRuntimePolicyCandidate(target, resolution, request.method),
    );
    const native = this.#nativeRequestBinding(request, target, state.template.nativeTransport?.alpn ?? null);
    if ((native !== null) !== (state.template.nativeTransport !== undefined)) {
      fail('browser_kernel_mockttp_native_transport_detached', 'carrier transport changed before dispatch');
    }
    const issuePin = this.#runtimePolicy !== null && target.protocol === 'https:'
      ? this.#dialer.issueHttpsPin.bind(this.#dialer) : this.#dialer.issueHttpPin.bind(this.#dialer);
    const pin = issuePin({
      hostname: target.hostname,
      port: Number(target.port || (target.protocol === 'https:' ? 443 : 80)),
      resolvedAddress: resolution.resolvedAddress,
      addressFamily: resolution.addressFamily,
      dnsDecisionSha256: resolution.dnsDecisionSha256,
      expiresAtMs: state.binding.expiresAtMs,
      browserAuthority: false,
    }, {
      maxRequestBytes: MAX_BUFFERED_MESSAGE_BYTES,
      maxResponseBytes: MAX_BUFFERED_MESSAGE_BYTES,
    }, ...(native === null ? [] : [native.binding]));
    const authorityKey = this.#authorityKey(target.hostname, Number(
      target.port || (target.protocol === 'https:' ? 443 : 80),
    ));
    this.#enqueuePin(authorityKey, resolution.resolvedAddress, pin);
    const registration = state.registrations.get(operation);
    state.bytesMayHaveLeft = true;
    state.pendingProbeCount += 1;
    this.#pendingCarrierProbes.set(request.id, Object.freeze({
      state,
      operation,
      registration,
      authorityKey,
      authorityPin: pin,
      nativeExpected: native?.expected ?? null,
      bytesSent: headerBytes(Object.entries(outgoingHeaders)),
      requestHeadersHmacSha256: operation === 'candidate_stripped'
        ? state.template.commitments.strippedRequestHeadersHmacSha256
        : operation === 'candidate_present'
          ? state.template.commitments.presentRequestHeadersHmacSha256
          : native === null ? this.#commit('CARRIER-FRESH-HEADERS', outgoingHeaders)
            : this.#commit('NATIVE-CARRIER-REQUEST-V2', this.#nativeCarrierProjection(
              outgoingHeaders, target.href, state.template.nativeTransport.alpn)),
    }));
    // Mockttp has already consumed and stripped the private Proxy-Authorization
    // metadata before this callback. Returning no transform preserves the
    // provider-visible header vector byte-for-byte (a callback replacement can
    // otherwise synthesize Content-Length: 0 on bodyless GETs).
    return undefined;
  }

  async #carrierResponseReceipt(response, request) {
    const pending = this.#pendingCarrierProbes.get(request.id);
    try {
      if (!pending || pending.state !== this.#activeCarrierFence || !this.#signer) {
        fail('browser_kernel_mockttp_outer_host_carrier_receipt_invalid', 'carrier response is detached');
      }
      this.#nativeTransportEvidence(pending.authorityPin, pending.nativeExpected,
        pending.state.template.nativeTransport ?? null);
      this.#pendingCarrierProbes.delete(request.id);
      pending.state.pendingProbeCount -= 1;
      this.#releaseAuthorityPin(pending.authorityKey);
      const state = pending.state;
      const operation = pending.operation;
    const statusCode = response.statusCode;
    const renderableHtml = isRenderableHtmlDocument(response);
    const redirected = REDIRECTS.has(statusCode) || typeof header(response.headers, 'location') === 'string';
    const responseSetCookiePresent = headerValues(response.headers, 'set-cookie').length > 0;
    const statusValid = operation === 'candidate_stripped'
      ? [401, 403].includes(statusCode)
      : statusCode === 200 && renderableHtml;
    if (!statusValid || isApplicationMitigationChallenge(response.headers)
      || redirected || responseSetCookiePresent
      || state.binding.expiresAtMs <= this.#clock()) {
      state.phase = 'recovery_required';
      fail(
        'browser_kernel_mockttp_outer_host_carrier_receipt_invalid',
        'carrier response does not prove the required effect',
      );
    }
    const observedAtMs = this.#clock();
    const bytesReceived = headerBytes(response.rawHeaders)
      + bodyBytes(response.body, 'carrier response body');
    const documentGeneration = operation === 'fresh_browser_read'
      ? this.#documentGeneration + 1 : null;
    const unsigned = {
      schema: `apc-browser-kernel-outer-carrier-arm-receipt.v${state.template.nativeTransport === undefined ? 1 : 2}`,
      ...(state.template.nativeTransport === undefined ? {} : {
        transportBindingHmacSha256: state.binding.transportBindingHmacSha256,
      }),
      leaseId: this.#attachment.leaseId,
      boundaryId: this.#attachment.boundaryId,
      flowId: state.binding.flowId,
      effectTransactionId: state.binding.effectTransactionId,
      arm: operation,
      proxySequence: operation === 'candidate_stripped'
        ? state.reservation.firstProxySequence
        : operation === 'candidate_present'
          ? state.reservation.secondProxySequence
          : state.reservation.freshEgressProxySequence,
      journalAttemptId: pending.registration.journalAttemptId,
      journalIntentSha256: pending.registration.journalIntentSha256,
      permitSha256: pending.registration.permitSha256,
      authorizationSha256: pending.registration.authorizationSha256,
      dispatchSha256: pending.registration.dispatchSha256,
      outerAttestationSha256: this.#hostIdentity.outerAttestationSha256,
      protectedResourceHmacSha256: state.template.commitments.protectedResourceHmacSha256,
      requestHeadersHmacSha256: pending.requestHeadersHmacSha256,
      noncandidateRequestHeadersHmacSha256:
        state.template.commitments.noncandidateRequestHeadersHmacSha256,
      ambientCarrierSetHmacSha256: state.template.commitments.ambientCarrierSetHmacSha256,
      candidateCarrierSetHmacSha256: state.template.commitments.candidateCarrierSetHmacSha256,
      candidateCarriersIncluded: operation !== 'candidate_stripped',
      upstreamStackHmacSha256: state.template.commitments.upstreamStackHmacSha256,
      statusCode,
      renderableHtml,
      redirected,
      responseSetCookiePresent,
      bytesSent: pending.bytesSent,
      bytesReceived,
      documentGeneration,
      committedOriginSha256: documentGeneration === null
        ? null : state.template.commitments.targetOriginSha256,
      ...(documentGeneration === null ? {} : { documentMitigation: null }),
      responseEvidenceHmacSha256: this.#commit('CARRIER-RESPONSE-EVIDENCE', {
        operation,
        statusCode,
        headers: headersWithout(clonedRequestHeaders(response.headers), ['set-cookie']),
        bodySha256: sha256(response.body.buffer),
      }),
      observedAtMs,
      expiresAtMs: state.binding.expiresAtMs,
      browserAuthority: false,
    };
    const receipt = this.#signer.signCarrierArm(unsigned);
    const record = await state.boundaryMethods.recordArm(Object.freeze({
      reservation: state.reservation,
      receipt,
    }));
    if (record?.schema !== `apc-browser-kernel-outer-carrier-arm-record.v${state.template.nativeTransport === undefined ? 1 : 2}`
      || state.template.nativeTransport !== undefined
        && record.transportBindingHmacSha256 !== state.binding.transportBindingHmacSha256
      || record.leaseId !== state.binding.leaseId
      || record.flowId !== state.binding.flowId
      || record.effectTransactionId !== state.binding.effectTransactionId
      || record.arm !== operation
      || record.journalAttemptId !== pending.registration.journalAttemptId
      || record.proxySequence !== unsigned.proxySequence
      || record.receiptHmacSha256 !== receipt.receiptHmacSha256
      || record.browserAuthority !== false) {
      state.phase = 'recovery_required';
      fail(
        'browser_kernel_mockttp_outer_host_carrier_receipt_invalid',
        'boundary carrier record is detached',
      );
    }
    this.#lastProjectedProxySequence = Math.max(
      this.#lastProjectedProxySequence,
      record.proxySequence,
      record.documentProxySequence ?? -1,
    );
    if (operation === 'fresh_browser_read') {
      this.#artifactDocumentEligible = true;
      this.#documentGeneration = documentGeneration;
      this.#currentTopDocument = Object.freeze({
        documentGeneration,
        originSha256: state.template.commitments.targetOriginSha256,
        pathHmacSha256: this.#currentTopDocument.pathHmacSha256,
        entryProxySequence: record.documentProxySequence,
        protectedResourceHmacSha256: state.template.commitments.protectedResourceHmacSha256,
      });
    }
    if (state.records.has(operation) || state.issuedRecordKeys.has(operation)) {
      state.phase = 'recovery_required';
      fail(
        'browser_kernel_mockttp_outer_host_carrier_receipt_invalid',
        'carrier arm record was issued more than once',
      );
    }
    state.records.set(operation, record);
    const recordSha256 = sha256(canonicalJson(record));
    state.issuedRecordKeys.set(operation, recordSha256);
    this.#issuedCarrierRecords.set(recordSha256, { state, operation, record });
    state.phase = operation === 'candidate_stripped'
      ? 'awaiting_candidate_present_registration'
      : operation === 'candidate_present'
        ? 'awaiting_fresh_browser_read_registration' : 'sealed_pending_consume';
    if (operation === 'fresh_browser_read') {
      this.#settleFreshWait(state, { record });
    }
    } catch (error) {
      const state = pending?.state ?? this.#activeCarrierFence;
      if (state) {
        state.phase = 'recovery_required';
        state.lastCarrierFailureCode = typeof error?.code === 'string'
          && /^browser_kernel_[a-z0-9_]+$/u.test(error.code)
          ? error.code : 'browser_kernel_mockttp_outer_host_carrier_receipt_unknown';
        this.#settleFreshWait(state, { error });
      }
      throw error;
    }
  }

  #verifyCarrierRecord(request) {
    exact(request, ['record', 'consume'], 'carrier record verification request');
    if (request.consume !== true) return false;
    let key;
    try { key = sha256(canonicalJson(request.record)); } catch { return false; }
    const issued = this.#issuedCarrierRecords.get(key);
    const state = this.#activeCarrierFence;
    if (!issued || !state || issued.state !== state
      || MOCKTTP_CARRIER_FENCE_TOKENS.get(state.fenceToken) !== state
      || state.binding.expiresAtMs <= this.#clock()
      || request.record?.expiresAtMs <= this.#clock()
      || issued.operation !== request.record?.arm
      || state.issuedRecordKeys.get(issued.operation) !== key
      || state.consumedRecordKeys.has(key)
      || request.record?.leaseId !== state.binding.leaseId
      || request.record?.flowId !== state.binding.flowId
      || request.record?.effectTransactionId !== state.binding.effectTransactionId
      || canonicalJson(issued.record) !== canonicalJson(request.record)) return false;
    this.#issuedCarrierRecords.delete(key);
    state.consumedRecordKeys.add(key);
    return true;
  }

  #releaseCarrierChallenge(request) {
    exact(request, [
      'schema', 'fenceToken', 'status', 'browserAuthority',
    ], 'carrier challenge release');
    const state = this.#activeCarrierFence;
    const allRecordsConsumed = state !== null && CARRIER_ARMS.every(operation => {
      const record = state.records.get(operation);
      const key = state.issuedRecordKeys.get(operation);
      return record && key === sha256(canonicalJson(record))
        && state.consumedRecordKeys.has(key)
        && !this.#issuedCarrierRecords.has(key);
    });
    if (!state || request.schema !== 'apc-browser-kernel-outer-carrier-release-request.v1'
      || request.fenceToken !== state.fenceToken
      || MOCKTTP_CARRIER_FENCE_TOKENS.get(request.fenceToken) !== state
      || request.status !== 'verified' || request.browserAuthority !== false
      || state.phase !== 'sealed_pending_consume'
      || state.binding.expiresAtMs <= this.#clock()
      || state.pendingProbeCount !== 0 || this.#pendingCarrierProbes.size !== 0
      || this.#carrierProbeMarkers.size !== 0
      || state.records.size !== CARRIER_ARMS.length
      || state.issuedRecordKeys.size !== CARRIER_ARMS.length
      || state.consumedRecordKeys.size !== CARRIER_ARMS.length
      || !allRecordsConsumed) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_release_invalid',
        'carrier challenge release is unproved',
      );
    }
    const released = state.boundaryMethods.release(Object.freeze({
      reservation: state.reservation,
      status: 'verified',
      browserAuthority: false,
    }));
    if (released !== true) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_release_invalid',
        'boundary did not literally release the carrier fence',
      );
    }
    MOCKTTP_CARRIER_FENCE_TOKENS.delete(state.fenceToken);
    this.#wipeCarrierTemplate(state.template);
    state.template = null;
    state.registrations.clear();
    state.records.clear();
    state.issuedRecordKeys.clear();
    state.consumedRecordKeys.clear();
    this.#activeCarrierFence = null;
    return true;
  }

  #recoverCarrierChallenge(request) {
    exact(request, [
      'schema', 'fenceToken', 'status', 'browserAuthority',
    ], 'carrier challenge recovery');
    const state = this.#activeCarrierFence;
    if (!state || request.schema !== 'apc-browser-kernel-outer-carrier-recovery-request.v1'
      || request.fenceToken !== state.fenceToken
      || MOCKTTP_CARRIER_FENCE_TOKENS.get(request.fenceToken) !== state
      || request.status !== 'unknown_outcome' || request.browserAuthority !== false) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_recovery_invalid',
        'carrier recovery is detached',
      );
    }
    if (state.pendingProbeCount !== 0 || this.#pendingCarrierProbes.size !== 0
      || this.#activeAuthorityPins.size !== 0 || this.#pinQueues.size !== 0) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_recovery_invalid',
        'carrier recovery still has pending network activity',
      );
    }
    const recovery = state.boundaryMethods.recover(Object.freeze({
      reservation: state.reservation,
      status: 'unknown_outcome',
      bytesMayHaveLeft: state.bytesMayHaveLeft,
      pendingProbeCount: state.pendingProbeCount,
      browserAuthority: false,
    }));
    this.#settleFreshWait(state, {
      error: this.#freshWaitError(
        'browser_kernel_mockttp_outer_host_carrier_recovered',
        'fresh browser carrier read was cancelled by recovery',
      ),
    });
    this.#wipeCarrierTemplate(state.template);
    state.template = null;
    state.registrations.clear();
    state.records.clear();
    state.issuedRecordKeys.clear();
    state.consumedRecordKeys.clear();
    this.#carrierProbeMarkers.clear();
    this.#issuedCarrierRecords.clear();
    MOCKTTP_CARRIER_FENCE_TOKENS.delete(state.fenceToken);
    this.#activeCarrierFence = null;
    if (recovery?.teardownRequired === true) {
      this.#carrierPoisoned = true;
      state.phase = 'poisoned_teardown_required';
      return Object.freeze({ status: 'poisoned_unknown', teardownRequired: true });
    }
    return Object.freeze({ status: 'recovered_prebyte', teardownRequired: false });
  }

  #carrierChallengeSnapshot() {
    const state = this.#activeCarrierFence;
    return Object.freeze({
      schema: 'apc-browser-kernel-mockttp-carrier-challenge-snapshot.v1',
      active: state !== null,
      phase: state?.phase ?? (this.#carrierPoisoned ? 'poisoned' : 'idle'),
      registeredOperationCount: state?.registrations.size ?? 0,
      recordedOperationCount: state?.records.size ?? 0,
      pendingProbeCount: state?.pendingProbeCount ?? 0,
      bytesMayHaveLeft: state?.bytesMayHaveLeft ?? false,
      teardownRequired: this.#carrierPoisoned,
      browserAuthority: false,
    });
  }


  atomicPort() {
    const requireLive = () => {
      if (this.#closed || !this.#server || !this.#attachment) {
        fail(
          'browser_kernel_mockttp_outer_host_atomic_invalid',
          'atomic runtime is not attached to a live outer host',
        );
      }
    };
    return Object.freeze({
      beginAtomic: input => {
        requireLive();
        exact(input, ['attemptId', 'dispatchClass', 'permitSha256'], 'atomic begin');
        if (this.#activeAttempt !== null || this.#activeCarrierFence !== null) {
          fail('browser_kernel_mockttp_outer_host_atomic_invalid', 'atomic interval overlaps');
        }
        identity(input.attemptId, 'attemptId');
        digest(input.permitSha256, 'permitSha256');
        if (this.#r3ApplicationTarget !== null) {
          try {
            this.#readR3TargetDomain();
            const fence = this.#r3ReadFence;
            if (fence === null || fence.phase !== 'armed' || fence.binding.expiresAtMs <= this.#clock()
              || input.dispatchClass !== 'nonsecret'
              || input.attemptId !== fence.binding.activationRequest.payload.attemptId
              || input.permitSha256 !== fence.binding.activationRequest.payload.actionPermitSha256) {
              fail('browser_kernel_mockttp_outer_host_r3_fence_invalid', 'R3 atomic begin has no matching live source fence');
            }
            fence.phase = 'active';
          } catch (error) { this.#invalidateR3TargetEvidence(); throw error; }
        }
        let resolveProtectedReceipt;
        const protectedReceipt = new Promise(resolve => { resolveProtectedReceipt = resolve; });
        this.#activeAttempt = {
          ...input,
          startProxySequence: this.#lastProjectedProxySequence,
          authorizedRequests: 0,
          completedReceipts: 0,
          protectedTransitionClaimed: false,
          protectedTransitionIssued: false,
          protectedReceiptCompleted: false,
          protectedReceiptTerminal: false,
          protectedReceipt,
          resolveProtectedReceipt,
          settling: false,
        };
      },
      checkpointAtomic: input => {
        requireLive();
        exact(input, ['attemptId'], 'atomic checkpoint');
        if (this.#activeAttempt?.attemptId !== input.attemptId) {
          fail('browser_kernel_mockttp_outer_host_atomic_invalid', 'atomic interval is detached');
        }
        return Object.freeze({
          bytesLeftBoundary: this.#activeAttempt.authorizedRequests > 0,
        });
      },
      finishAtomic: async input => {
        requireLive();
        exact(input, ['attemptId'], 'atomic finish');
        if (this.#activeAttempt?.attemptId !== input.attemptId) {
          fail('browser_kernel_mockttp_outer_host_atomic_invalid', 'atomic interval is detached');
        }
        const attempt = this.#activeAttempt;
        // A click-triggered page action (form or fetch) issues its egress
        // asynchronously after the activation primitive returns. Finishing the
        // atomic interval before that egress claims its protected transition
        // detaches the receipt chain and stalls every request queued behind
        // it. Settle bounded: allow the click's egress to claim and complete
        // its receipt before the interval closes. A dispatch whose click
        // produces no egress clears immediately after the grace window.
        const deadlineAtMs = this.#clock() + ATOMIC_FINISH_SETTLE_MS;
        while (!attempt.protectedTransitionClaimed && this.#clock() < deadlineAtMs) {
          await new Promise(resolve => setTimeout(resolve, ATOMIC_FINISH_SETTLE_POLL_MS));
          if (this.#activeAttempt?.attemptId !== input.attemptId) return;
        }
        if (attempt.protectedTransitionClaimed && !attempt.protectedReceiptCompleted) {
          await Promise.race([
            attempt.protectedReceipt,
            new Promise(resolve => setTimeout(resolve, ATOMIC_RECEIPT_SETTLE_MS)),
          ]);
        }
        requireLive();
        if (this.#activeAttempt?.attemptId !== input.attemptId) {
          fail('browser_kernel_mockttp_outer_host_atomic_invalid', 'atomic interval is detached');
        }
        if (this.#r3ApplicationTarget !== null) {
          if (this.#r3ReadFence?.phase !== 'active'
            || !this.#activeAttempt.protectedReceiptCompleted
            || !this.#hasR3ProtectedResourceRecord(this.#r3ReadFence, this.#activeAttempt)) {
            this.#invalidateR3TargetEvidence();
            fail('browser_kernel_mockttp_outer_host_r3_fence_invalid',
              'R3 atomic completion lacks its accepted protected resource receipt');
          }
          if (this.#r3ReadFence !== null) this.#r3ReadFence.phase = 'completed';
        }
        this.#activeAttempt = null;
      },
      snapshot: () => {
        requireLive();
        return Object.freeze({
          pendingRequestCount: this.#pending.size + this.#pendingWebSockets.size
            + this.#inFlightOrdinaryHttpCallbacks
            + this.#inFlightOrdinaryWebSocketCallbacks,
        });
      },
    });
  }

  settlementPort() {
    return Object.freeze({
      settleAtomic: candidate => this.settleAtomic(candidate),
      verifyAtomicSettlementEvent: event => this.verifyAtomicSettlementEvent(event),
      diagnoseAtomic: candidate => this.diagnoseAtomic(candidate),
    });
  }

  diagnoseAtomic(candidate) {
    const active = this.#activeAttempt;
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-host-atomic-diagnostic.v1',
      activeAttempt: active !== null,
      attemptMatches: active?.attemptId === candidate?.attemptId,
      permitMatches: active?.permitSha256 === candidate?.actionGrantSha256,
      dispatchClassMatches: active?.dispatchClass === candidate?.dispatchClass,
      startSequenceMatches: active?.startProxySequence === candidate?.startProxySequence,
      authorizedRequests: active?.authorizedRequests ?? 0,
      completedReceipts: active?.completedReceipts ?? 0,
      observedEgressRequests: candidate?.observedEgressRequests ?? null,
      protectedReceiptCompleted: active?.protectedReceiptCompleted ?? false,
      bytesClaimMatches: candidate?.bytesLeftBoundary
        === (active?.protectedTransitionIssued ?? false),
      browserAuthority: false,
    });
  }

  async settleAtomic(candidate) {
    exact(candidate, [
      'schema', 'leaseId', 'attemptId', 'actionGrantSha256', 'dispatchClass',
      'startProxySequence', 'observedEgressRequests', 'bytesLeftBoundary',
    ], 'atomic settlement candidate');
    const active = this.#activeAttempt;
    if (!active || candidate.schema !== 'apc-browser-kernel-proxy-atomic-settlement-candidate.v1'
      || candidate.leaseId !== this.#attachment?.leaseId
      || candidate.attemptId !== active.attemptId
      || candidate.actionGrantSha256 !== active.permitSha256
      || candidate.dispatchClass !== active.dispatchClass
      || candidate.startProxySequence !== active.startProxySequence) {
      fail('browser_kernel_mockttp_outer_host_atomic_uncertain', 'atomic settlement is incomplete or detached');
    }
    active.settling = true;
    if (active.protectedTransitionIssued && !active.protectedReceiptCompleted) {
      await new Promise(resolve => {
        const timer = setTimeout(resolve, 2_000);
        active.protectedReceipt.then(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    const observedEgressRequests = active.protectedReceiptCompleted ? 1 : 0;
    const bytesLeftBoundary = active.protectedTransitionIssued;
    const candidateCanAdvance = candidate.observedEgressRequests === observedEgressRequests
        && candidate.bytesLeftBoundary === bytesLeftBoundary
      || candidate.observedEgressRequests === 0 && candidate.bytesLeftBoundary === false
        && observedEgressRequests === 1 && bytesLeftBoundary === true;
    if (!candidateCanAdvance
      || active.protectedTransitionIssued !== active.protectedReceiptCompleted) {
      fail('browser_kernel_mockttp_outer_host_atomic_uncertain', 'atomic settlement is incomplete or detached');
    }
    const settledCandidate = Object.freeze({
      ...candidate,
      observedEgressRequests,
      bytesLeftBoundary,
    });
    const settlementCandidateSha256 = sha256(canonicalJson(settledCandidate));
    const sequence = await this.#attachment.authorityPort.reserveAtomicSettlement(Object.freeze({
      schema: 'apc-browser-kernel-atomic-settlement-sequence-request.v1',
      leaseId: candidate.leaseId,
      settlementCandidateSha256,
      browserAuthority: false,
    }));
    exact(sequence, [
      'schema', 'leaseId', 'settlementCandidateSha256', 'proxySequence', 'browserAuthority',
    ], 'atomic settlement sequence');
    if (sequence.schema !== 'apc-browser-kernel-atomic-settlement-sequence.v1'
      || sequence.leaseId !== candidate.leaseId
      || sequence.settlementCandidateSha256 !== settlementCandidateSha256
      || !Number.isSafeInteger(sequence.proxySequence) || sequence.proxySequence < 0
      || sequence.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_atomic_uncertain', 'atomic settlement sequence is detached');
    }
    const observedAtMs = this.#clock();
    const settlement = Object.freeze({
      schema: 'apc-browser-kernel-proxy-atomic-settlement.v1',
      leaseId: candidate.leaseId,
      attemptId: candidate.attemptId,
      actionGrantSha256: candidate.actionGrantSha256,
      dispatchClass: candidate.dispatchClass,
      proxySequence: sequence.proxySequence,
      observedEgressRequests,
      bytesLeftBoundary,
      observedAtMs,
      settlementHmacSha256: this.#commit('SETTLEMENT', {
        candidate: settledCandidate, proxySequence: sequence.proxySequence, observedAtMs,
      }),
    });
    this.#lastProjectedProxySequence = Math.max(
      this.#lastProjectedProxySequence, settlement.proxySequence,
    );
    this.#issuedSettlements.add(this.#commit('ISSUED-SETTLEMENT', settlement));
    return settlement;
  }

  verifyAtomicSettlementEvent(event) {
    try {
      return this.#issuedSettlements.delete(this.#commit('ISSUED-SETTLEMENT', event));
    } catch {
      return false;
    }
  }

  targetHostPort() {
    return Object.freeze({
      attach: request => this.attach(request),
      detach: request => this.detach(request),
    });
  }

  async attach(request) {
    exact(request, [
      'schema', 'attachmentId', 'targetId', 'leaseId', 'boundaryId',
      'outerAttestationSha256', 'authorityPort', 'browserAuthority',
    ], 'outer-host attach request');
    if (this.#closed || !this.#server || this.#attachment
      || request.schema !== 'apc-browser-kernel-outer-host-attach-request.v1'
      || request.outerAttestationSha256 !== this.#hostIdentity.outerAttestationSha256
      || this.#runtimePolicy !== null && request.leaseId !== this.#runtimePolicy.leaseId
      || request.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_not_current', 'outer-host attachment is invalid');
    }
    for (const field of ['attachmentId', 'targetId', 'leaseId', 'boundaryId']) identity(request[field], field);
    exact(request.authorityPort, [
      'authorizeTransition', 'recordReceipt', 'reserveAtomicSettlement',
    ], 'authority port');
    if (typeof request.authorityPort.authorizeTransition !== 'function'
      || typeof request.authorityPort.recordReceipt !== 'function'
      || typeof request.authorityPort.reserveAtomicSettlement !== 'function') {
      fail('browser_kernel_mockttp_outer_host_invalid', 'authority port is invalid');
    }
    this.#signer = new BrowserKernelOuterReceiptSigner({
      leaseId: request.leaseId,
      boundaryId: request.boundaryId,
      receiptKey: this.#receiptKey,
    });
    this.#attachment = {
      ...request,
      nextBoundarySequence: 0,
    };
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-host-attachment.v1',
      attachmentId: request.attachmentId,
      targetId: request.targetId,
      leaseId: request.leaseId,
      boundaryId: request.boundaryId,
      outerAttestationSha256: request.outerAttestationSha256,
      hostProcessSha256: this.#hostIdentity.hostProcessSha256,
      profileSha256: this.#hostIdentity.profileSha256,
      networkNamespaceSha256: this.#hostIdentity.networkNamespaceSha256,
      attachedAtMs: this.#clock(),
      browserAuthority: false,
    });
  }

  async detach(request) {
    exact(request, [
      'schema', 'attachmentId', 'targetId', 'leaseId', 'boundaryId',
      'reasonCode', 'browserAuthority',
    ], 'outer-host detach request');
    const attachment = this.#attachment;
    if (!attachment || request.attachmentId !== attachment.attachmentId
      || request.targetId !== attachment.targetId || request.leaseId !== attachment.leaseId
      || request.boundaryId !== attachment.boundaryId || request.browserAuthority !== false) {
      fail('browser_kernel_mockttp_outer_host_not_current', 'outer-host teardown is detached');
    }
    this.#r3TargetFailed = true;
    this.#r3ResourceRecords.clear();
    this.#r3ReadFence = null;
    this.#revokeCarrierAuthority(this.#freshWaitError(
      'browser_kernel_mockttp_outer_host_carrier_detached',
      'fresh browser carrier read was cancelled by host detach',
    ));
    if (this.#server) await this.#server.stop();
    await this.#dialer.close();
    for (const requestId of [...this.#pending.keys()]) this.#retireHttpTransport(requestId);
    const unsettled = this.#pending.size + this.#pendingRedirects.size
      + this.#pendingWebSockets.size + this.#pendingCarrierProbes.size
      + this.#inFlightOrdinaryHttpCallbacks
      + this.#inFlightOrdinaryWebSocketCallbacks
      + this.#activeAuthorityPins.size + this.#pinQueues.size
      + this.#carrierProbeMarkers.size + this.#issuedCarrierRecords.size
      + (this.#activeCarrierFence === null ? 0 : 1)
      + this.#channelViolationCount;
    this.#server = null;
    this.#proxyUrl = null;
    this.#signer?.close();
    this.#signer = null;
    this.#attachment = null;
    this.#activeAttempt = null;
    this.#authenticationCarriers.clear();
    this.#preCredentialCarrierPairs.clear();
    this.#credentialRootAttemptId = null;
    this.#commitKey.fill(0);
    this.#receiptKey.fill(0);
    this.#pending.clear();
    this.#artifactRequests.clear();
    if (this.#artifactPort !== null) MOCKTTP_ARTIFACT_PORTS.delete(this.#artifactPort);
    if (this.#applicationReadPort !== null) MOCKTTP_APPLICATION_READ_PORTS.delete(this.#applicationReadPort);
    this.#pendingDocumentContinuation = null;
    this.#pendingRedirects.clear();
    this.#pendingWebSockets.clear();
    this.#pendingCarrierProbes.clear();
    this.#carrierProbeMarkers.clear();
    this.#issuedCarrierRecords.clear();
    if (this.#activeCarrierFence !== null) {
      MOCKTTP_CARRIER_FENCE_TOKENS.delete(this.#activeCarrierFence.fenceToken);
    }
    this.#wipeCarrierTemplate(this.#activeCarrierFence?.template);
    this.#activeCarrierFence = null;
    this.#wipeRetainedCarrierTemplate();
    if (this.#carrierChallengePort !== null) {
      MOCKTTP_CARRIER_PORTS.delete(this.#carrierChallengePort);
    }
    this.#carrierChallengePort = null;
    this.#carrierBoundaryPort = null;
    this.#carrierPoisoned = false;
    this.#activeAuthorityPins.clear();
    this.#pinQueues.clear();
    this.#issuedSettlements.clear();
    this.#channelViolationCount = 0;
    this.#currentTopDocument = null;
    this.#lastTopDocumentResponseClass = null;
    this.#allowedHttpRequestCount = 0;
    this.#htmlAcceptWithoutDocumentCount = 0;
    this.#navigationHintWithoutDocumentCount = 0;
    this.#initialTargetRequestObserved = false;
    this.#initialTargetRequestWasFirst = false;
    this.#initialTargetRequestMethod = null;
    this.#closed = true;
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-host-teardown.v1',
      attachmentId: request.attachmentId,
      targetId: request.targetId,
      leaseId: request.leaseId,
      boundaryId: request.boundaryId,
      outerAttestationSha256: this.#hostIdentity.outerAttestationSha256,
      hostProcessSha256: this.#hostIdentity.hostProcessSha256,
      profileSha256: this.#hostIdentity.profileSha256,
      networkNamespaceSha256: this.#hostIdentity.networkNamespaceSha256,
      openSocketCount: 0,
      postCloseActivityCount: unsettled,
      processTreeGone: true,
      profileDestroyed: true,
      networkNamespaceDestroyed: true,
      observedAtMs: this.#clock(),
      browserAuthority: false,
    });
  }

  async abortUnattached() {
    if (this.#attachment !== null) {
      fail('browser_kernel_mockttp_outer_host_lifecycle_invalid', 'attached outer host requires attested detach');
    }
    this.#r3TargetFailed = true;
    this.#r3ResourceRecords.clear();
    this.#r3ReadFence = null;
    this.#revokeCarrierAuthority(this.#freshWaitError(
      'browser_kernel_mockttp_outer_host_carrier_aborted',
      'fresh browser carrier read was cancelled by host abort',
    ));
    if (this.#server) await this.#server.stop();
    await this.#dialer.close();
    this.#server = null;
    this.#proxyUrl = null;
    this.#signer?.close();
    this.#signer = null;
    this.#activeAttempt = null;
    this.#authenticationCarriers.clear();
    this.#preCredentialCarrierPairs.clear();
    this.#credentialRootAttemptId = null;
    this.#commitKey.fill(0);
    this.#receiptKey.fill(0);
    this.#pending.clear();
    this.#artifactRequests.clear();
    if (this.#artifactPort !== null) MOCKTTP_ARTIFACT_PORTS.delete(this.#artifactPort);
    if (this.#applicationReadPort !== null) MOCKTTP_APPLICATION_READ_PORTS.delete(this.#applicationReadPort);
    this.#pendingDocumentContinuation = null;
    this.#pendingRedirects.clear();
    this.#pendingWebSockets.clear();
    this.#pendingCarrierProbes.clear();
    this.#carrierProbeMarkers.clear();
    this.#issuedCarrierRecords.clear();
    if (this.#activeCarrierFence !== null) {
      MOCKTTP_CARRIER_FENCE_TOKENS.delete(this.#activeCarrierFence.fenceToken);
    }
    this.#wipeCarrierTemplate(this.#activeCarrierFence?.template);
    this.#activeCarrierFence = null;
    this.#wipeRetainedCarrierTemplate();
    if (this.#carrierChallengePort !== null) {
      MOCKTTP_CARRIER_PORTS.delete(this.#carrierChallengePort);
    }
    this.#carrierChallengePort = null;
    this.#carrierBoundaryPort = null;
    this.#carrierPoisoned = false;
    this.#activeAuthorityPins.clear();
    this.#pinQueues.clear();
    this.#issuedSettlements.clear();
    this.#channelViolationCount = 0;
    this.#currentTopDocument = null;
    this.#lastTopDocumentResponseClass = null;
    this.#allowedHttpRequestCount = 0;
    this.#htmlAcceptWithoutDocumentCount = 0;
    this.#navigationHintWithoutDocumentCount = 0;
    this.#initialTargetRequestObserved = false;
    this.#initialTargetRequestWasFirst = false;
    this.#initialTargetRequestMethod = null;
    this.#closed = true;
  }
}

export function isBrowserKernelMockttpCarrierChallengePort(value) {
  return MOCKTTP_CARRIER_PORTS.has(value);
}

export function isBrowserKernelMockttpArtifactAcquisitionPort(value) {
  return MOCKTTP_ARTIFACT_PORTS.get(value)?.current() === true;
}

export function browserKernelMockttpArtifactAcquisitionPortMethods(value) {
  const current = () => {
    const record = MOCKTTP_ARTIFACT_PORTS.get(value);
    if (!record || !record.current()) {
      fail('browser_kernel_artifact_port_invalid', 'artifact port is not owned by a live outer host');
    }
    return record.methods;
  };
  current();
  return Object.freeze({
    prepare: binding => current().prepare(binding),
    consume: handle => current().consume(handle),
    abandon: handle => current().abandon(handle),
  });
}

export function isBrowserKernelMockttpApplicationReadAcquisitionPort(value) {
  return MOCKTTP_APPLICATION_READ_PORTS.get(value)?.current() === true;
}

export function browserKernelMockttpApplicationReadAcquisitionPortMethods(value) {
  const current = () => {
    const record = MOCKTTP_APPLICATION_READ_PORTS.get(value);
    if (!record || !record.current()) {
      fail('browser_kernel_application_read_port_invalid', 'application read port is not owned by a live outer host');
    }
    return record.methods;
  };
  current();
  return Object.freeze({
    prepare: binding => current().prepare(binding),
    consume: handle => current().consume(handle),
    abandon: handle => current().abandon(handle),
  });
}

export function browserKernelMockttpCarrierChallengePortMethods(value) {
  const current = () => {
    const methods = MOCKTTP_CARRIER_PORTS.get(value);
    if (!methods) {
      fail(
        'browser_kernel_mockttp_outer_host_carrier_port_invalid',
        'carrier challenge port is not owned by a live outer host',
      );
    }
    return methods;
  };
  current();
  return Object.freeze({
    ready: () => current().ready(),
    prepare: request => current().prepare(request),
    registerOuterArmDispatch: request => current().registerOuterArmDispatch(request),
    registerFreshReadDispatch: request => current().registerFreshReadDispatch(request),
    run: request => current().run(request),
    verify: request => current().verify(request),
    release: request => current().release(request),
    recover: request => current().recover(request),
    snapshot: () => current().snapshot(),
  });
}

export function browserKernelMockttpOuterHostVersion() {
  return 'p1-browser-kernel-mockttp-outer-host-v1';
}
