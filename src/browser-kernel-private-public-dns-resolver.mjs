import { createHmac } from 'node:crypto';
import { isIP, BlockList } from 'node:net';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const MAX_ANSWERS = 16;
const MAX_CACHE = 64;
const MAX_QUERIES = 256;
const MAX_EVIDENCE_AGE_MS = 30_000;
const RESOLVER_BRANDS = new WeakSet();

const ipv6Special = new BlockList();
for (const [address, prefix] of [
  ['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b:1::', 48],
  ['100::', 64], ['2001::', 23], ['2001:db8::', 32], ['2002::', 16],
  // Preserve the Direct Delegation AS112 exclusion recorded in
  // APC_BROWSER_KERNEL_DNS_CANDIDATE_EVIDENCE_SOURCE_CHECKPOINT_2026-09-04.md.
  ['3fff::', 20], ['5f00::', 16], ['2620:4f:8000::', 48],
  ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
]) ipv6Special.addSubnet(address, prefix, 'ipv6');

export class BrowserKernelPublicDnsResolverError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPublicDnsResolverError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPublicDnsResolverError(code, message);
}

function snapshotExact(value, keys, field, code = 'browser_kernel_dns_shape_invalid') {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(code, `${field} has an invalid fixed shape`), code, field,
  });
}

function snapshotShallow(value, field, code = 'browser_kernel_dns_configuration_invalid') {
  const snapshot = snapshotBrowserKernelShallowRecord(value, {
    fail: () => fail(code, `${field} has an invalid fixed shape`), code, field,
  });
  const allowed = new Set([
    'commitmentKey', 'resolverEpochSha256', 'query', 'verifyObservation',
    'familyOrder', 'queryTimeoutMs', 'clock',
  ]);
  if (Object.keys(snapshot).some(key => !allowed.has(key))) {
    fail(code, `${field} has an invalid fixed shape`);
  }
  return snapshot;
}

function snapshotPlain(value, field, code) {
  return snapshotBrowserKernelPlainData(value, {
    fail: () => fail(code, `${field} has invalid inert data`), code, field,
  });
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_dns_configuration_invalid', `${field} is not an inert callable`);
  }
  return value;
}

function trustedNow(clock) {
  const nowMs = clock();
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('browser_kernel_dns_clock_invalid', 'trusted DNS time is invalid');
  }
  return nowMs;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_dns_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function normalizeHostname(value) {
  if (typeof value !== 'string') return '';
  const lowered = value.toLowerCase();
  const unwrapped = lowered.startsWith('[') && lowered.endsWith(']')
    ? lowered.slice(1, -1) : lowered;
  return isIP(unwrapped) !== 0 || HOSTNAME.test(unwrapped) ? unwrapped : '';
}

function publicIpv4(value) {
  const octets = value.split('.').map(Number);
  if (octets.length !== 4 || octets.some(item => !Number.isInteger(item) || item < 0 || item > 255)) {
    return false;
  }
  const [a, b, c] = octets;
  return !(a === 0 || a === 10 || a === 100 && b >= 64 && b <= 127
    || a === 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31
    || a === 192 && b === 0 && c === 0 || a === 192 && b === 0 && c === 2
    || a === 192 && b === 31 && c === 196 || a === 192 && b === 52 && c === 193
    || a === 192 && b === 88 && c === 99 || a === 192 && b === 168
    || a === 192 && b === 175 && c === 48 || a === 198 && [18, 19].includes(b)
    || a === 198 && b === 51 && c === 100 || a === 203 && b === 0 && c === 113
    || a >= 224);
}

export function browserKernelAddressClass(value) {
  const family = isIP(value);
  if (family === 4) return publicIpv4(value) ? 'public' : 'prohibited';
  if (family === 6) {
    const firstWord = Number.parseInt(value.split(':', 1)[0] || '0', 16);
    return firstWord >= 0x2000 && firstWord <= 0x3fff
      && !ipv6Special.check(value, 'ipv6') ? 'public' : 'prohibited';
  }
  return 'invalid';
}

function answer(value, index) {
  const snapshot = snapshotExact(value, ['address', 'family', 'ttlSeconds'], `DNS answer ${index}`);
  if (![4, 6].includes(snapshot.family) || isIP(snapshot.address) !== snapshot.family
    || browserKernelAddressClass(snapshot.address) !== 'public'
    || !Number.isSafeInteger(snapshot.ttlSeconds) || snapshot.ttlSeconds < 1
    || snapshot.ttlSeconds > 86_400) {
    fail('browser_kernel_dns_address_refused', 'DNS answer is not a supported public address');
  }
  return snapshot;
}

function normalizedAnswers(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_ANSWERS) {
    fail('browser_kernel_dns_answer_invalid', 'DNS answer set is empty or over budget');
  }
  const answers = value.map(answer).sort((left, right) => (
    left.family - right.family || left.address.localeCompare(right.address)
  ));
  if (new Set(answers.map(item => `${item.family}\0${item.address}`)).size !== answers.length) {
    fail('browser_kernel_dns_answer_invalid', 'DNS answer set contains duplicate addresses');
  }
  return Object.freeze(answers);
}

function validateObservation(value, { hostname, resolverEpochSha256, nowMs }) {
  const snapshot = snapshotExact(value, [
    'schema', 'hostname', 'resolverEpochSha256', 'answers', 'observedAtMs', 'expiresAtMs',
  ], 'DNS observation');
  if (snapshot.schema !== 'apc-browser-kernel-dns-observation.v1'
    || snapshot.hostname !== hostname || snapshot.resolverEpochSha256 !== resolverEpochSha256
    || !Number.isSafeInteger(snapshot.observedAtMs) || snapshot.observedAtMs > nowMs
    || snapshot.observedAtMs < nowMs - MAX_EVIDENCE_AGE_MS
    || !Number.isSafeInteger(snapshot.expiresAtMs) || snapshot.expiresAtMs <= nowMs
    || snapshot.expiresAtMs > nowMs + MAX_EVIDENCE_AGE_MS) {
    fail('browser_kernel_dns_observation_invalid', 'DNS observation is stale or detached');
  }
  const answers = normalizedAnswers(snapshot.answers);
  const ttlExpiry = snapshot.observedAtMs
    + Math.min(...answers.map(item => item.ttlSeconds)) * 1_000;
  if (snapshot.expiresAtMs > ttlExpiry) {
    fail('browser_kernel_dns_observation_invalid', 'DNS observation exceeds its answer TTL');
  }
  return Object.freeze({ ...snapshot, answers });
}

/**
 * APC-owned public-address resolver boundary.
 *
 * `query` is an independently contained host resolver port, not page or
 * browser code. It returns a complete bounded answer set. APC rejects a mixed
 * public/private set, authenticates the observation, deterministically
 * selects one address, and binds the complete set into the socket-pin decision.
 */
export class BrowserKernelPublicDnsResolver {
  #cache = new Map();
  #clock;
  #commitmentKey;
  #destroyed = false;
  #destroyRejects = new Set();
  #familyOrder;
  #query;
  #queryCount = 0;
  #queryTimeoutMs;
  #resolverEpochSha256;
  #verifyObservation;

  constructor(configuration = {}) {
    const config = snapshotShallow(configuration, 'DNS resolver configuration');
    const familyOrder = config.familyOrder === undefined
      ? Object.freeze(['ipv4', 'ipv6'])
      : snapshotPlain(config.familyOrder, 'familyOrder', 'browser_kernel_dns_configuration_invalid');
    const queryTimeoutMs = config.queryTimeoutMs === undefined ? 5_000 : config.queryTimeoutMs;
    const clock = callable(config.clock === undefined ? Date.now : config.clock, 'clock');
    const query = callable(config.query, 'query');
    const verifyObservation = callable(config.verifyObservation, 'verifyObservation');
    const { commitmentKey, resolverEpochSha256 } = config;
    if (!Buffer.isBuffer(commitmentKey) || commitmentKey.length !== 32
      || typeof resolverEpochSha256 !== 'string' || !SHA256.test(resolverEpochSha256)
      || !Array.isArray(familyOrder) || familyOrder.length !== 2
      || new Set(familyOrder).size !== 2
      || !familyOrder.every(item => ['ipv4', 'ipv6'].includes(item))
      || !Number.isSafeInteger(queryTimeoutMs) || queryTimeoutMs < 1 || queryTimeoutMs > 5_000
      || typeof clock !== 'function') {
      fail('browser_kernel_dns_configuration_invalid', 'public DNS resolver is invalid');
    }
    this.#commitmentKey = Buffer.from(commitmentKey);
    this.#resolverEpochSha256 = resolverEpochSha256;
    this.#query = query;
    this.#verifyObservation = verifyObservation;
    this.#familyOrder = Object.freeze([...familyOrder]);
    this.#queryTimeoutMs = queryTimeoutMs;
    this.#clock = clock;
    RESOLVER_BRANDS.add(this);
  }

  #assertActive() {
    if (this.#destroyed) {
      fail('browser_kernel_dns_destroyed', 'public DNS resolver is destroyed');
    }
  }

  #commit(label, value) {
    this.#assertActive();
    return createHmac('sha256', this.#commitmentKey)
      .update(`APC-BROWSER-KERNEL-DNS-${label}-V1\0${canonicalJson(value)}`)
      .digest('hex');
  }

  async #answers(hostname) {
    this.#assertActive();
    const nowMs = trustedNow(this.#clock);
    const cached = this.#cache.get(hostname);
    if (cached && cached.expiresAtMs > nowMs) return cached;
    if (this.#queryCount >= MAX_QUERIES) {
      fail('browser_kernel_dns_budget_exceeded', 'DNS query budget is exhausted');
    }
    this.#queryCount += 1;
    const query = Object.freeze({
      schema: 'apc-browser-kernel-dns-query.v1',
      hostname,
      resolverEpochSha256: this.#resolverEpochSha256,
      querySequence: this.#queryCount - 1,
      deadlineAtMs: nowMs + this.#queryTimeoutMs,
      candidateOnly: true,
      browserAuthority: false,
    });
    let timer;
    let rejectDestroyed;
    let raw;
    try {
      raw = (await Promise.race([
        settleBrowserKernelPortValue(this.#query(query)),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new BrowserKernelPublicDnsResolverError(
            'browser_kernel_dns_timeout', 'DNS observation exceeded its deadline',
          )), this.#queryTimeoutMs);
        }),
        new Promise((_, reject) => {
          rejectDestroyed = reject;
          if (this.#destroyed) {
            reject(new BrowserKernelPublicDnsResolverError(
              'browser_kernel_dns_destroyed', 'public DNS resolver is destroyed',
            ));
          } else {
            this.#destroyRejects.add(reject);
          }
        }),
      ])).value;
    } finally {
      clearTimeout(timer);
      this.#destroyRejects.delete(rejectDestroyed);
    }
    this.#assertActive();
    const completedAtMs = trustedNow(this.#clock);
    if (completedAtMs < nowMs || completedAtMs >= query.deadlineAtMs) {
      fail('browser_kernel_dns_timeout', 'DNS observation exceeded its deadline');
    }
    const observed = validateObservation(raw, {
      hostname, resolverEpochSha256: this.#resolverEpochSha256, nowMs: completedAtMs,
    });
    const observationSha256 = this.#commit('OBSERVATION', observed);
    const verified = this.#verifyObservation(observed, observationSha256);
    if (verified !== true) {
      fail('browser_kernel_dns_observer_untrusted', 'DNS observation is not authenticated');
    }
    this.#assertActive();
    const entry = Object.freeze({
      answers: observed.answers,
      expiresAtMs: observed.expiresAtMs,
      observationSha256,
    });
    if (this.#cache.size >= MAX_CACHE) this.#cache.delete(this.#cache.keys().next().value);
    this.#cache.set(hostname, entry);
    return entry;
  }

  async resolveDestination(input) {
    this.#assertActive();
    const request = snapshotExact(input, [
      'hostname', 'port', 'destinationOriginSha256', 'candidateOnly', 'browserAuthority',
    ], 'DNS destination request');
    const hostname = normalizeHostname(request.hostname);
    const port = Number(request.port);
    digest(request.destinationOriginSha256, 'destinationOriginSha256');
    if (hostname === '' || !Number.isSafeInteger(port) || port < 1 || port > 65_535
      || String(port) !== request.port || request.candidateOnly !== true
      || request.browserAuthority !== false) {
      fail('browser_kernel_dns_request_invalid', 'DNS destination request is invalid');
    }
    const literalFamily = isIP(hostname);
    let answers;
    let observationSha256;
    if (literalFamily !== 0) {
      if (browserKernelAddressClass(hostname) !== 'public') {
        fail('browser_kernel_dns_address_refused', 'literal destination is not public');
      }
      answers = Object.freeze([{ address: hostname, family: literalFamily, ttlSeconds: 30 }]);
      observationSha256 = this.#commit('LITERAL', { hostname, family: literalFamily });
    } else {
      const cached = await this.#answers(hostname);
      this.#assertActive();
      if (cached.expiresAtMs <= trustedNow(this.#clock)) {
        fail('browser_kernel_dns_observation_invalid', 'DNS observation is stale or detached');
      }
      answers = cached.answers;
      observationSha256 = cached.observationSha256;
    }
    const familyRank = new Map(this.#familyOrder.map((item, index) => [
      item === 'ipv4' ? 4 : 6, index,
    ]));
    const selected = [...answers].sort((left, right) => (
      familyRank.get(left.family) - familyRank.get(right.family)
        || left.address.localeCompare(right.address)
    ))[0];
    return Object.freeze({
      dnsDecisionSha256: this.#commit('DECISION', {
        hostname,
        port,
        destinationOriginSha256: request.destinationOriginSha256,
        resolverEpochSha256: this.#resolverEpochSha256,
        observationSha256,
        answers,
        selectedAddress: selected.address,
        selectedFamily: selected.family,
      }),
      resolvedAddressClass: 'public',
      resolvedAddress: selected.address,
      addressFamily: selected.family,
    });
  }

  destroy() {
    if (this.#destroyed) return;
    this.#destroyed = true;
    for (const reject of this.#destroyRejects) {
      reject(new BrowserKernelPublicDnsResolverError(
        'browser_kernel_dns_destroyed', 'public DNS resolver is destroyed',
      ));
    }
    this.#destroyRejects.clear();
    this.#cache.clear();
    this.#commitmentKey.fill(0);
  }
}

export function isBrowserKernelPublicDnsResolver(value) {
  return RESOLVER_BRANDS.has(value);
}

export function browserKernelPublicDnsResolverVersion() {
  return 'b2-browser-kernel-public-dns-resolver-v1';
}
