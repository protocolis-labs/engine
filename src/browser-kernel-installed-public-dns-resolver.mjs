import { createHash, randomBytes } from 'node:crypto';
import { resolve4 as nodeResolve4, resolve6 as nodeResolve6 } from 'node:dns/promises';

import { BrowserKernelPublicDnsResolver } from './browser-kernel-private-public-dns-resolver.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const QUERY_PORTS = new WeakSet();
const MAX_TTL_SECONDS = 30;
const MAX_QUERIES = 256;
const SHA256 = /^[a-f0-9]{64}$/u;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

export class BrowserKernelInstalledPublicDnsResolverError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelInstalledPublicDnsResolverError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelInstalledPublicDnsResolverError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_installed_dns_configuration_invalid', `${field} is unavailable`);
  }
  return value;
}

function digest(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

function options(field) {
  return { fail, code: 'browser_kernel_installed_dns_request_invalid', field };
}

function configuration(value, allowed, field) {
  const captured = snapshotBrowserKernelShallowRecord(value, options(field));
  if (Object.keys(captured).some(key => !allowed.includes(key))) {
    fail('browser_kernel_installed_dns_configuration_invalid', `${field} has unknown fields`);
  }
  return captured;
}

function checkedAnswers(value, family) {
  value = snapshotBrowserKernelPlainData(value, options('DNS family answers'));
  if (!Array.isArray(value) || value.length > 16) {
    fail('browser_kernel_installed_dns_observation_invalid', 'host DNS answers exceed the fixed bound');
  }
  return value.map(item => {
    if (!item || typeof item !== 'object' || Array.isArray(item)
      || Object.keys(item).sort().join(',') !== ['address', 'ttl'].sort().join(',')
      || typeof item.address !== 'string' || !Number.isSafeInteger(item.ttl)
      || item.ttl < 1 || item.ttl > 86_400) {
      fail('browser_kernel_installed_dns_observation_invalid', 'host DNS answer is malformed');
    }
    return Object.freeze({ address: item.address, family, ttlSeconds: item.ttl });
  });
}

async function familyQuery(resolve, hostname, family) {
  try {
    return checkedAnswers(await resolve(hostname, { ttl: true }), family);
  } catch (error) {
    // ENODATA is authoritative evidence that this exact family is empty.
    // Transient failure and NXDOMAIN cannot be weakened into a partial answer
    // set: APC's socket pin must commit to the complete A+AAAA observation.
    if (error?.code === 'ENODATA') return [];
    throw error;
  }
}

/**
 * Source-owned host DNS observation port. It exposes no browser socket,
 * resolver configuration, arbitrary server, or page callback. Tests may
 * replace only the two exact Node DNS functions through this branded seam.
 */
export function createBrowserKernelNodeDnsQueryPort(value = {}) {
  const {
    resolve4 = nodeResolve4, resolve6 = nodeResolve6, clock = Date.now,
  } = configuration(value, ['resolve4', 'resolve6', 'clock'], 'Node DNS query configuration');
  const query4 = callable(resolve4, 'resolve4');
  const query6 = callable(resolve6, 'resolve6');
  const time = callable(clock, 'clock');
  const issued = new Set();
  let destroyed = false;
  let queryCount = 0;
  const port = Object.freeze({
    async query(request) {
      request = snapshotBrowserKernelExactRecord(request, [
        'schema', 'hostname', 'resolverEpochSha256', 'querySequence',
        'deadlineAtMs', 'candidateOnly', 'browserAuthority',
      ], options('DNS query request'));
      const nowMs = time();
      if (destroyed || queryCount >= MAX_QUERIES
        || !Number.isSafeInteger(nowMs) || nowMs < 0
        || request.schema !== 'apc-browser-kernel-dns-query.v1'
        || typeof request.hostname !== 'string' || !HOSTNAME.test(request.hostname)
        || typeof request.resolverEpochSha256 !== 'string' || !SHA256.test(request.resolverEpochSha256)
        || !Number.isSafeInteger(request.querySequence) || request.querySequence < 0
        || request.querySequence >= MAX_QUERIES
        || !Number.isSafeInteger(request.deadlineAtMs) || request.deadlineAtMs <= nowMs
        || request.deadlineAtMs > nowMs + 5_000
        || request.candidateOnly !== true || request.browserAuthority !== false) {
        fail('browser_kernel_installed_dns_request_invalid', 'host DNS request is detached');
      }
      queryCount += 1;
      const [ipv4, ipv6] = await Promise.all([
        familyQuery(query4, request.hostname, 4),
        familyQuery(query6, request.hostname, 6),
      ]);
      const answers = [...ipv4, ...ipv6].sort((left, right) => (
        left.family - right.family || left.address.localeCompare(right.address)
      ));
      if (answers.length < 1 || answers.length > 16) {
        fail('browser_kernel_installed_dns_observation_invalid', 'host DNS returned no bounded answer set');
      }
      const observedAtMs = time();
      if (destroyed || !Number.isSafeInteger(observedAtMs) || observedAtMs < nowMs
        || observedAtMs >= request.deadlineAtMs) {
        fail('browser_kernel_installed_dns_observation_invalid', 'host DNS evidence is not current');
      }
      const ttlSeconds = Math.min(
        MAX_TTL_SECONDS,
        ...answers.map(item => item.ttlSeconds),
      );
      const observation = Object.freeze({
        schema: 'apc-browser-kernel-dns-observation.v1',
        hostname: request.hostname,
        resolverEpochSha256: request.resolverEpochSha256,
        answers: Object.freeze(answers),
        observedAtMs,
        expiresAtMs: Math.min(request.deadlineAtMs, observedAtMs + ttlSeconds * 1_000),
      });
      issued.add(digest(observation));
      return observation;
    },
    verify(value) {
      if (destroyed) return false;
      try {
        const fingerprint = digest(snapshotBrowserKernelPlainData(value, options('DNS observation')));
        return issued.delete(fingerprint);
      } catch { return false; }
    },
    destroy() { destroyed = true; issued.clear(); },
  });
  QUERY_PORTS.add(port);
  return port;
}

/** Fixed installed resolver used only by APC's outer-network boundary. */
export function createInstalledBrowserKernelPublicDnsResolver(value = {}) {
  const {
    queryPort = createBrowserKernelNodeDnsQueryPort(), clock = Date.now,
    commitmentKey = randomBytes(32),
    resolverEpochSha256 = createHash('sha256')
      .update(`APC-BROWSER-KERNEL-INSTALLED-DNS-EPOCH-V1\0${process.pid}\0${Date.now()}`)
      .digest('hex'),
  } = configuration(value, ['queryPort', 'clock', 'commitmentKey', 'resolverEpochSha256'],
    'installed DNS configuration');
  if (!QUERY_PORTS.has(queryPort) || !Buffer.isBuffer(commitmentKey)
    || commitmentKey.length !== 32) {
    if (Buffer.isBuffer(commitmentKey)) commitmentKey.fill(0);
    fail('browser_kernel_installed_dns_configuration_invalid', 'installed DNS source is untrusted');
  }
  try {
    const resolver = new BrowserKernelPublicDnsResolver({
      commitmentKey,
      resolverEpochSha256,
      query: request => queryPort.query(request),
      verifyObservation: value => queryPort.verify(value),
      clock,
    });
    const destroyResolver = resolver.destroy.bind(resolver);
    resolver.destroy = () => {
      try { destroyResolver(); } finally { queryPort.destroy(); }
    };
    return resolver;
  } finally {
    commitmentKey.fill(0);
  }
}

export function browserKernelInstalledPublicDnsResolverVersion() {
  return 'b4-browser-kernel-installed-public-dns-resolver-v1';
}
