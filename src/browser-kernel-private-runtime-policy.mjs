import { createHash, X509Certificate } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { readBrowserKernelPrivateProductStartAdmission } from './browser-kernel-private-product-start-admission.mjs';
import { assertBrowserKernelPrivateStartConsumptionCurrent } from './browser-kernel-private-start-consumption-store.mjs';
import { browserKernelUpstreamTlsTrustDigest } from './browser-kernel-upstream-tls-trust.mjs';

const POLICIES = new WeakMap();
const COMPILED = new WeakMap();
const CONSUMPTIONS = new WeakMap();
const ENFORCERS = new WeakSet();
const ENFORCER_BINDINGS = new WeakMap();
const BOUND = new WeakSet();
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const HTTP_METHOD = /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}$/u;
const FUNCTION_BIND = Function.prototype.bind;
const WALL_NOW = Date.now;
const MONOTONIC_NOW = Reflect.apply(FUNCTION_BIND, performance.now, [performance]);
const monotonicMilliseconds = () => Math.floor(MONOTONIC_NOW());
const ADDRESS_CLASSES = new Set([
  'public', 'documentation', 'ipv4_mapped_private', 'link_local', 'loopback',
  'multicast', 'private', 'reserved', 'unspecified',
]);
const KINDS = new Set([
  'initial_navigation', 'redirect_navigation', 'authentication_continuation', 'subresource',
  'frame_navigation', 'popup_navigation', 'worker_request', 'service_worker_request', 'websocket', 'stream',
]);

export class BrowserKernelPrivateRuntimePolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateRuntimePolicyError';
    this.code = code;
  }
}
function fail(code, message) { throw new BrowserKernelPrivateRuntimePolicyError(code, message); }
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function plain(value, field) {
  return snapshotBrowserKernelPlainData(value, { fail, code: 'browser_kernel_runtime_policy_invalid', field });
}
function integer(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) fail('browser_kernel_runtime_policy_invalid', `${field} must be a nonnegative safe integer`);
  return value;
}

/** Compiles only a genuinely signed, same-module admitted start; no raw policy factory. */
export function compileBrowserKernelPrivateRuntimePolicy(admission) {
  const admitted = readBrowserKernelPrivateProductStartAdmission(admission);
  if (admitted.durableConsumption !== null) {
    assertBrowserKernelPrivateStartConsumptionCurrent(admitted.durableConsumption);
  }
  if (COMPILED.has(admission)) return COMPILED.get(admission);
  const projection = plain({
    schema: 'apc-browser-kernel-compiled-runtime-policy.v1',
    expectedStart: admitted.expectedStart,
    installedIdentity: admitted.installedIdentity,
    scopePolicy: admitted.scopePolicy,
    componentPolicy: admitted.componentPolicy,
    budgetPolicy: admitted.budgetPolicy,
    resetPolicy: admitted.resetPolicy,
    controlledLoopbackHttp: admitted.controlledLoopbackHttp,
    approvalEnvelopeDigest: admission.approvalEnvelopeDigest,
    approvalTokenDigest: admission.approvalTokenDigest,
    durableConsumptionSha256: admitted.durableConsumption?.claimSha256 ?? null,
    issuedAtMs: admitted.issuedAtMs,
    admittedAtMs: admitted.admittedAtMs,
    expiresAtMs: admitted.expiresAtMs,
    effectClass: 'authentication',
    // This compiled constraint set is not proof that every enforcing owner is
    // installed. Native metering, reset/teardown and durable consume must join.
    executionPermit: false,
    allowedOriginSha256s: admitted.scopePolicy.approvedOrigins.map(sha256).sort(),
  }, 'compiled runtime policy');
  const policySha256 = sha256(`APC-BROWSER-KERNEL-RUNTIME-POLICY-V1\0${canonicalJson(projection)}`);
  const policy = Object.freeze({ schema: projection.schema, policySha256, executionPermit: false });
  POLICIES.set(policy, Object.freeze({ ...projection, policySha256 }));
  COMPILED.set(admission, policy);
  CONSUMPTIONS.set(policy, admitted.durableConsumption);
  return policy;
}

/** Installed signed roots must prove their exact durable admission, not a flag. */
export function assertBrowserKernelPrivateRuntimePolicyDurableConsumption(policy) {
  readBrowserKernelPrivateRuntimePolicy(policy);
  const receipt = CONSUMPTIONS.get(policy);
  if (!receipt) fail('browser_kernel_runtime_policy_durable_consumption_required', 'installed signed policy requires a durable consumed start');
  return assertBrowserKernelPrivateStartConsumptionCurrent(receipt);
}

export function isBrowserKernelPrivateRuntimePolicy(value) { return POLICIES.has(value); }
export function readBrowserKernelPrivateRuntimePolicy(value) {
  const policy = POLICIES.get(value);
  if (!policy) fail('browser_kernel_runtime_policy_required', 'a compiled signed runtime policy is required');
  return policy;
}

/** Checks scope only. This never substitutes for journaled action/effect authority. */
export function assertBrowserKernelPrivateRuntimePolicyTransition(policy, input) {
  const { scopePolicy: scope, allowedOriginSha256s } = readBrowserKernelPrivateRuntimePolicy(policy);
  const candidate = plain(input, 'runtime policy transition');
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    fail('browser_kernel_runtime_policy_scope_refused', 'transition must be an inert record');
  }
  const destination = candidate.destinationOriginSha256;
  const source = candidate.sourceOriginSha256;
  const sourceDocument = candidate.sourceDocumentOriginSha256;
  const addressClass = candidate.resolvedAddressClass === 'loopback_test'
    ? 'loopback' : candidate.resolvedAddressClass;
  if (typeof candidate.method !== 'string' || !HTTP_METHOD.test(candidate.method)
    || typeof candidate.effectiveMethod !== 'string' || !HTTP_METHOD.test(candidate.effectiveMethod)
    || !KINDS.has(candidate.transitionKind)
    || !['main', 'popup', 'background'].includes(candidate.pageRole)
    || !['top', 'same_origin_child', 'cross_origin_child', 'worker', 'service_worker'].includes(candidate.frameRole)
    || !SHA256.test(destination ?? '') || !allowedOriginSha256s.includes(destination)
    || source !== null && (!SHA256.test(source ?? '') || !allowedOriginSha256s.includes(source))
    || sourceDocument !== undefined && sourceDocument !== null
      && (!SHA256.test(sourceDocument) || !allowedOriginSha256s.includes(sourceDocument))
    || !ADDRESS_CLASSES.has(addressClass)
    || scope.forbiddenAddressClasses.includes(addressClass)
    || !scope.allowedMethods.includes(candidate.method)
    || !scope.allowedMethods.includes(candidate.effectiveMethod)) {
    fail('browser_kernel_runtime_policy_scope_refused', 'transition is outside the signed runtime scope');
  }
  const sameOrigin = source !== null && source === destination;
  if (['redirect_navigation', 'authentication_continuation'].includes(candidate.transitionKind)
    && scope.redirectPolicy === 'same_approved_origin_only' && !sameOrigin) {
    fail('browser_kernel_runtime_policy_scope_refused', 'cross-origin redirect is not approved');
  }
  if (candidate.transitionKind === 'frame_navigation'
    || ['same_origin_child', 'cross_origin_child'].includes(candidate.frameRole)) {
    // Site relationships come from this run's scope, not a global same-origin
    // ceiling. Membership of every supplied origin was checked above. Keep
    // existing narrower signed policies unchanged.
    if (scope.framePolicy === 'deny'
      || scope.framePolicy === 'same_approved_origin_only'
        && (!sameOrigin || candidate.frameRole === 'cross_origin_child')) {
      fail('browser_kernel_runtime_policy_scope_refused', 'frame transition is not approved');
    }
  }
  if (candidate.transitionKind === 'popup_navigation' || candidate.pageRole === 'popup') {
    if (scope.popupPolicy === 'deny'
      || scope.popupPolicy === 'same_approved_origin_only' && !sameOrigin) {
      fail('browser_kernel_runtime_policy_scope_refused', 'popup transition is not approved');
    }
  }
  return true;
}

/**
 * Private per-flow accounting owner. Call begin before upstream dispatch and
 * accountBytes before forwarding each increment. A violation aborts signal
 * synchronously; the upstream/native owner must listen and retain teardown.
 * Encoded and decoded counters include both directions; consumers must use
 * one consistent representation and must never send bodies through this API.
 * This owner intentionally has no caller-supplied CPU/RSS sample ingress.
 * A genuine same-instance host meter and retained native teardown are still
 * unbound; this accounting capability is not an executable product admission.
 * Clock overrides are private composition/test inputs, not operator/browser
 * fields. The installed product root must supply its own attested clock route;
 * inert callback capture alone cannot establish clock authority.
 */
export function createBrowserKernelPrivateRuntimePolicyEnforcer(value) {
  const configuration = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_runtime_policy_invalid', field: 'policy enforcer configuration',
  });
  const keys = Object.keys(configuration);
  if (keys.some(key => !['flowId', 'leaseId', 'policy', 'clock', 'monotonicClock'].includes(key))
    || ['flowId', 'leaseId', 'policy'].some(key => !Object.hasOwn(configuration, key))) {
    fail('browser_kernel_runtime_policy_invalid', 'policy enforcer configuration has an invalid fixed shape');
  }
  const { policy, leaseId, flowId } = configuration;
  const clock = Object.hasOwn(configuration, 'clock') ? configuration.clock : WALL_NOW;
  const monotonicClock = Object.hasOwn(configuration, 'monotonicClock')
    ? configuration.monotonicClock : monotonicMilliseconds;
  const compiled = readBrowserKernelPrivateRuntimePolicy(policy);
  const durableConsumption = CONSUMPTIONS.get(policy);
  if (durableConsumption !== null) assertBrowserKernelPrivateStartConsumptionCurrent(durableConsumption);
  if (typeof clock !== 'function' || types.isProxy(clock)
    || typeof monotonicClock !== 'function' || types.isProxy(monotonicClock)
    || typeof leaseId !== 'string' || !UUID.test(leaseId) || flowId !== compiled.expectedStart.flowId) {
    fail('browser_kernel_runtime_policy_invalid', 'policy enforcer binding is invalid');
  }
  if (BOUND.has(policy)) fail('browser_kernel_runtime_policy_replayed', 'compiled admission already owns one accounting lifetime');
  const trustedClock = Reflect.apply(FUNCTION_BIND, clock, [undefined]);
  const trustedMonotonicClock = Reflect.apply(FUNCTION_BIND, monotonicClock, [undefined]);
  const startedAtMs = integer(trustedClock(), 'clock');
  const startedAtMonotonicMs = integer(trustedMonotonicClock(), 'monotonicClock');
  if (startedAtMs < compiled.admittedAtMs) {
    fail('browser_kernel_runtime_policy_clock_invalid', 'enforcer time predates the signed admission');
  }
  const budget = compiled.budgetPolicy;
  const wallRemaining = Math.min(budget.maxWallMs, compiled.expiresAtMs - startedAtMs);
  if (wallRemaining <= 0) fail('browser_kernel_runtime_policy_expired', 'signed approval is no longer current');
  const deadlineAtMs = startedAtMs + wallRemaining;
  const deadlineAtMonotonicMs = integer(startedAtMonotonicMs + wallRemaining, 'monotonic deadline');
  const controller = new AbortController();
  const requests = new WeakMap();
  const active = new Set();
  let requestCount = 0;
  const minuteBuckets = new Map();
  let minuteCount = 0;
  let encodedBytes = 0;
  let decodedBytes = 0;
  let lastNow = startedAtMs;
  let lastMonotonicNow = startedAtMonotonicMs;
  let state = 'active';
  let reasonCode = null;
  let timer = null;
  const abort = code => {
    if (state !== 'active') return;
    state = 'violated';
    reasonCode = code;
    clearTimeout(timer);
    controller.abort(Object.freeze({ code, flowId, leaseId, policySha256: compiled.policySha256 }));
  };
  const breach = code => {
    abort(code);
    fail(code, 'signed runtime policy is exhausted or no longer current');
  };
  const check = () => {
    if (state !== 'active') fail('browser_kernel_runtime_policy_closed', 'runtime policy accounting is closed');
    if (durableConsumption !== null) {
      try { assertBrowserKernelPrivateStartConsumptionCurrent(durableConsumption); }
      catch { breach('browser_kernel_runtime_policy_consumption_invalid'); }
    }
    let now;
    let monotonicNow;
    try {
      now = integer(trustedClock(), 'clock');
      monotonicNow = integer(trustedMonotonicClock(), 'monotonicClock');
    } catch {
      breach('browser_kernel_runtime_policy_clock_invalid');
    }
    if (now < lastNow || monotonicNow < lastMonotonicNow) breach('browser_kernel_runtime_policy_clock_invalid');
    lastNow = now;
    lastMonotonicNow = monotonicNow;
    if (now >= deadlineAtMs || monotonicNow >= deadlineAtMonotonicMs) breach('browser_kernel_runtime_policy_wall_exceeded');
    return monotonicNow;
  };
  const requireActive = ticket => {
    check();
    if (!requests.has(ticket) || !active.has(ticket)) breach('browser_kernel_runtime_policy_request_invalid');
  };
  const accounting = (value, field, code) => {
    try { return plain(value, field); } catch { breach(code); }
  };
  const accountingInteger = (value, code) => {
    if (!Number.isSafeInteger(value) || value < 0 || Object.is(value, -0)) breach(code);
    return value;
  };
  const sum = (total, delta, maximum, code) => {
    accountingInteger(delta, 'browser_kernel_runtime_policy_bytes_invalid');
    if (delta > maximum - total) breach(code);
    return total + delta;
  };
  const owner = Object.freeze({
    signal: controller.signal,
    policySha256: compiled.policySha256,
    assertCurrent() {
      if (arguments.length !== 0) breach('browser_kernel_runtime_policy_liveness_invalid');
      check();
      return true;
    },
    checkTransition(candidate) {
      check();
      try { return assertBrowserKernelPrivateRuntimePolicyTransition(policy, candidate); } catch (error) {
        abort('browser_kernel_runtime_policy_scope_refused');
        throw error;
      }
    },
    beginRequest() {
      const now = check();
      if (arguments.length !== 0) breach('browser_kernel_runtime_policy_request_invalid');
      if (requestCount >= budget.maxRequests) breach('browser_kernel_runtime_policy_requests_exceeded');
      if (active.size >= budget.maxConcurrentRequests) breach('browser_kernel_runtime_policy_concurrency_exceeded');
      // Exact elapsed sliding minute, compressed by integral millisecond.
      // Wall-clock jumps cannot replenish this budget. Monotonic time bounds
      // the map to 60,000 buckets regardless of request count.
      for (const [atMs, count] of minuteBuckets) {
        if (atMs > now - 60_000) break;
        minuteBuckets.delete(atMs);
        minuteCount -= count;
      }
      if (minuteCount >= budget.maxRequestsPerMinute) breach('browser_kernel_runtime_policy_rate_exceeded');
      const ticket = Object.freeze({ requestId: requestCount, flowId, leaseId });
      requests.set(ticket, true);
      active.add(ticket);
      requestCount += 1;
      minuteBuckets.set(now, (minuteBuckets.get(now) ?? 0) + 1);
      minuteCount += 1;
      return ticket;
    },
    accountBytes(ticket, increments) {
      requireActive(ticket);
      const delta = accounting(increments, 'byte increments', 'browser_kernel_runtime_policy_bytes_invalid');
      if (!delta || Object.keys(delta).sort().join(',') !== 'decodedBytes,encodedBytes') {
        breach('browser_kernel_runtime_policy_bytes_invalid');
      }
      const nextEncoded = sum(encodedBytes, delta.encodedBytes, budget.maxEncodedBytes, 'browser_kernel_runtime_policy_encoded_bytes_exceeded');
      const nextDecoded = sum(decodedBytes, delta.decodedBytes, budget.maxDecodedBytes, 'browser_kernel_runtime_policy_decoded_bytes_exceeded');
      encodedBytes = nextEncoded;
      decodedBytes = nextDecoded;
      return true;
    },
    finishRequest(ticket) {
      // Completion remains legal after cancellation so transport owners can
      // release accounting without regaining any request authority.
      if (!requests.has(ticket) || !active.delete(ticket)) fail('browser_kernel_runtime_policy_request_invalid', 'request accounting is absent or already completed');
    },
    snapshot() {
      return Object.freeze({ state, reasonCode, policySha256: compiled.policySha256, flowId, leaseId,
        requestCount, activeRequests: active.size, encodedBytes, decodedBytes,
        startedAtMs, deadlineAtMs, browserAuthority: false, executionPermit: false,
        nativeResourceEnforcement: 'unbound', nativeTeardownEnforcement: 'unbound', resetEnforcement: 'unbound' });
    },
    destroy() {
      if (state === 'active') {
        state = 'closed'; reasonCode = 'browser_kernel_runtime_policy_closed';
        controller.abort(Object.freeze({ code: reasonCode, flowId, leaseId, policySha256: compiled.policySha256 }));
      }
      clearTimeout(timer);
    },
  });
  // Elapsed time also terminates a frozen wall clock. For very long signed
  // lifetimes use bounded timer segments, never Node's overflow-to-1ms path.
  const schedule = remaining => {
    const segment = Math.min(remaining, 2_147_483_647);
    timer = setTimeout(() => {
      if (state !== 'active') return;
      if (remaining <= segment) abort('browser_kernel_runtime_policy_wall_exceeded');
      else schedule(remaining - segment);
    }, segment);
    timer.unref();
  };
  schedule(wallRemaining);
  BOUND.add(policy);
  ENFORCERS.add(owner);
  ENFORCER_BINDINGS.set(owner, Object.freeze({ policy, leaseId, flowId }));
  return owner;
}

export function isBrowserKernelPrivateRuntimePolicyEnforcer(value) { return ENFORCERS.has(value); }

/** Private owner join; never supplied by a browser or unbranded budget DTO. */
export function readBrowserKernelPrivateRuntimePolicyEnforcer(value) {
  const binding = ENFORCER_BINDINGS.get(value);
  if (!binding) fail('browser_kernel_runtime_policy_enforcer_required', 'a genuine policy accounting owner is required');
  return binding;
}

/** Source-private transport selection from the already admitted request. No
 * caller certificate, path, callback or new origin authority enters here.
 * The returned public CA bytes are request/flow/lease bound, not credentials.
 * Unlisted admitted origins use the unchanged system trust store; listed
 * origins replace (never augment globally) that handshake's anchor set.
 */
export function readBrowserKernelPrivateUpstreamTlsSelection(owner, origin) {
  if (arguments.length !== 2) fail('browser_kernel_runtime_policy_trust_invalid', 'exact trust selection required');
  const { policy, flowId, leaseId } = readBrowserKernelPrivateRuntimePolicyEnforcer(owner);
  owner.assertCurrent();
  const compiled = readBrowserKernelPrivateRuntimePolicy(policy);
  if (!Object.hasOwn(compiled.expectedStart, 'upstreamTlsTrust')) return null;
  let url;
  try { url = new URL(origin); } catch { /* refuse below */ }
  if (typeof origin !== 'string' || !url || url.protocol !== 'https:' || url.origin !== origin
    || !compiled.scopePolicy.approvedOrigins.includes(origin)) {
    fail('browser_kernel_runtime_policy_trust_invalid', 'trust selection is outside the admitted origin graph');
  }
  const descriptor = compiled.expectedStart.upstreamTlsTrust;
  const upstreamTlsTrustSha256 = browserKernelUpstreamTlsTrustDigest(descriptor, compiled.scopePolicy.approvedOrigins);
  const entry = descriptor.origins.find(item => item.origin === origin);
  const binding = { policySha256: compiled.policySha256, flowId, leaseId, origin,
    upstreamTlsTrustSha256, caCertificatesDerBase64: entry?.caCertificatesDerBase64 ?? null };
  return Object.freeze({
    selectionSha256: sha256(`APC-UPSTREAM-TLS-SELECTION-V1\0${canonicalJson(binding)}`),
    // Node's TLS ca input expects PEM, not DER. Parsing already checked the
    // exact DER at admission; this conversion has no filesystem/global state.
    caCertificatesPem: entry ? Object.freeze(entry.caCertificatesDerBase64.map(value =>
      new X509Certificate(Buffer.from(value, 'base64')).toString())) : null,
  });
}
