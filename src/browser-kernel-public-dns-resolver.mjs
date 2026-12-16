import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

/**
 * This module deliberately models DNS-shaped *candidate evidence* only.  It
 * does not resolve names, attest freshness, select an address, or authorize a
 * socket/browser action.  A runtime owner must independently obtain and bind
 * any live DNS result behind its private authority boundary.
 */
export const BROWSER_KERNEL_DNS_CANDIDATE_QUERY_SCHEMA =
  'apc.browser-kernel.dns-candidate-query.v1';
export const BROWSER_KERNEL_DNS_CANDIDATE_OBSERVATION_SCHEMA =
  'apc.browser-kernel.dns-candidate-observation.v1';
export const BROWSER_KERNEL_DNS_CANDIDATE_EVIDENCE_SCHEMA =
  'apc.browser-kernel.dns-candidate-evidence.v1';

const MAX_ANSWERS = 16;
const MAX_TTL_SECONDS = 86_400;
const SHA256_HEX = /^[a-f0-9]{64}$/;
const PORT_TEXT = /^(?:[1-9][0-9]{0,4})$/;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const CANDIDATE_FLAGS = Object.freeze({
  candidateOnly: true,
  browserAuthority: false,
  dnsAuthority: false,
  socketAuthority: false,
  freshnessAttested: false,
});

const QUERY_KEYS = Object.freeze([
  'browserAuthority',
  'candidateOnly',
  'destinationOriginSha256',
  'dnsAuthority',
  'freshnessAttested',
  'hostname',
  'port',
  'resolverEpochSha256',
  'schema',
  'socketAuthority',
]);

const OBSERVATION_KEYS = Object.freeze([
  'answers',
  'browserAuthority',
  'candidateOnly',
  'dnsAuthority',
  'expiresAtMs',
  'freshnessAttested',
  'hostname',
  'observedAtMs',
  'resolverEpochSha256',
  'schema',
  'socketAuthority',
]);

const ANSWER_KEYS = Object.freeze(['address', 'family', 'ttlSeconds']);
const EVALUATION_KEYS = Object.freeze(['observation', 'query']);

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

// Legacy compatibility name only. Excluded installed/outer modules may still
// import the former resolver class, but construction cannot observe caller
// configuration or recreate live DNS, freshness, selection, or socket power.
export class BrowserKernelPublicDnsResolver {
  static [Symbol.hasInstance]() {
    return false;
  }

  constructor() {
    fail(
      'browser_kernel_dns_runtime_unavailable',
      'live DNS resolution requires the private installed product root',
    );
  }
}
Object.freeze(BrowserKernelPublicDnsResolver.prototype);
Object.freeze(BrowserKernelPublicDnsResolver);

function exactRecord(value, keys, code, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail: () => fail(code, `${field} contains malformed inert data`),
    code,
    field,
  });
}

function candidateFlags(value, field) {
  for (const [name, expected] of Object.entries(CANDIDATE_FLAGS)) {
    if (value[name] !== expected) {
      fail('browser_kernel_dns_candidate_flags_invalid', `${field}.${name} is not candidate-only`);
    }
  }
}

function canonicalSha256(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('browser_kernel_dns_candidate_value_invalid', `${field} is not a canonical sha256 digest`);
  }
  return value;
}

function canonicalPort(value, field) {
  if (typeof value !== 'string' || !PORT_TEXT.test(value)) {
    fail('browser_kernel_dns_candidate_value_invalid', `${field} is not a canonical port`);
  }
  const number = Number(value);
  if (number < 1 || number > 65_535) {
    fail('browser_kernel_dns_candidate_value_invalid', `${field} is outside the TCP/UDP port range`);
  }
  return value;
}

function canonicalHostname(value, field) {
  if (typeof value !== 'string' || value !== value.toLowerCase()
    || !HOSTNAME.test(value) || /[^\x00-\x7f]/.test(value) || canonicalIp(value)) {
    fail('browser_kernel_dns_candidate_hostname_invalid', `${field} is not a canonical lower-case ASCII hostname`);
  }
  return value;
}

function canonicalIpv4(value) {
  if (typeof value !== 'string' || isIP(value) !== 4 || !/^[0-9]+(?:\.[0-9]+){3}$/.test(value)) {
    return null;
  }
  const parts = value.split('.');
  const numbers = parts.map(part => Number(part));
  if (numbers.some((number, index) => number > 255 || String(number) !== parts[index])) return null;
  return Object.freeze({ address: numbers.join('.'), family: 'ipv4', groups: Object.freeze(numbers) });
}

function renderIpv6(groups) {
  let bestStart = -1;
  let bestLength = 0;
  for (let index = 0; index < groups.length;) {
    if (groups[index] !== 0) {
      index += 1;
      continue;
    }
    let end = index;
    while (end < groups.length && groups[end] === 0) end += 1;
    if (end - index >= 2 && end - index > bestLength) {
      bestStart = index;
      bestLength = end - index;
    }
    index = end;
  }
  const text = groups.map(group => group.toString(16));
  if (bestStart === -1) return text.join(':');
  const before = text.slice(0, bestStart).join(':');
  const after = text.slice(bestStart + bestLength).join(':');
  if (!before && !after) return '::';
  if (!before) return `::${after}`;
  if (!after) return `${before}::`;
  return `${before}::${after}`;
}

function canonicalIpv6(value) {
  if (typeof value !== 'string' || value !== value.toLowerCase() || value.includes('.') || isIP(value) !== 6) {
    return null;
  }
  const split = value.split('::');
  if (split.length > 2) return null;
  const parseSide = side => {
    if (!side) return [];
    const items = side.split(':');
    if (items.some(item => !/^[0-9a-f]{1,4}$/.test(item))) return null;
    return items.map(item => Number.parseInt(item, 16));
  };
  const head = parseSide(split[0]);
  const tail = split.length === 2 ? parseSide(split[1]) : [];
  if (!head || !tail) return null;
  let groups;
  if (split.length === 1) {
    if (head.length !== 8) return null;
    groups = head;
  } else {
    if (head.length + tail.length >= 8) return null;
    groups = [...head, ...Array(8 - head.length - tail.length).fill(0), ...tail];
  }
  const address = renderIpv6(groups);
  if (value !== address) return null;
  return Object.freeze({ address, family: 'ipv6', groups: Object.freeze(groups) });
}

function canonicalIp(value) {
  return canonicalIpv4(value) ?? canonicalIpv6(value);
}

function prohibitedIpv4(groups) {
  const [first, second, third] = groups;
  return first === 0
    || first === 10
    || (first === 100 && second >= 64 && second <= 127)
    || first === 127
    || (first === 169 && second === 254)
    || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 0 && third === 0)
    || (first === 192 && second === 0 && third === 2)
    || (first === 192 && second === 31 && third === 196)
    || (first === 192 && second === 52 && third === 193)
    || (first === 192 && second === 88 && third === 99)
    || (first === 192 && second === 168)
    || (first === 192 && second === 175 && third === 48)
    || (first === 198 && (second === 18 || second === 19))
    || (first === 198 && second === 51 && third === 100)
    || (first === 203 && second === 0 && third === 113)
    || first >= 224;
}

function allZero(groups, endExclusive) {
  for (let index = 0; index < endExclusive; index += 1) {
    if (groups[index] !== 0) return false;
  }
  return true;
}

function prohibitedIpv6(groups) {
  const [first, second, third, fourth, , sixth, , eighth] = groups;
  // A candidate may be structurally public only in the global-unicast
  // envelope.  The special-purpose exclusions below remain explicit so the
  // policy is stable if a future parser narrows that envelope differently.
  return (first & 0xe000) !== 0x2000
    || allZero(groups, 8)
    || (allZero(groups, 7) && eighth === 1)
    || allZero(groups, 6)
    || (allZero(groups, 5) && sixth === 0xffff)
    || (first === 0x64 && second === 0xff9b && third === 0 && fourth === 0
      && groups[4] === 0 && sixth === 0)
    || (first === 0x64 && second === 0xff9b && third === 1)
    || (first === 0x100 && second === 0 && third === 0 && fourth === 0)
    || (first === 0x2001 && (second & 0xfe00) === 0)
    || (first === 0x2001 && second === 0x0db8)
    || first === 0x2002
    || (first === 0x2620 && second === 0x004f && third === 0x8000)
    || (first === 0x3fff && (second & 0xf000) === 0)
    || first === 0x5f00
    || (first & 0xfe00) === 0xfc00
    || (first & 0xffc0) === 0xfe80
    || (first & 0xffc0) === 0xfec0
    || (first & 0xff00) === 0xff00;
}

/** Returns a primitive classification and never coerces an active input. */
export function browserKernelAddressClass(value) {
  const candidate = canonicalIp(value);
  if (!candidate) return 'invalid';
  if (candidate.family === 'ipv4') {
    return prohibitedIpv4(candidate.groups) ? 'prohibited' : 'public';
  }
  return prohibitedIpv6(candidate.groups) ? 'prohibited' : 'public';
}

function answerOrder(answer) {
  return `${answer.family}\u0000${answer.address}`;
}

function validateAnswer(value, index) {
  const answer = exactRecord(value, ANSWER_KEYS, 'browser_kernel_dns_answer_invalid', `observation.answers.${index}`);
  const candidate = canonicalIp(answer.address);
  if (!candidate || answer.address !== candidate.address || answer.family !== candidate.family) {
    fail('browser_kernel_dns_answer_invalid', `observation.answers.${index} is not canonical IP text`);
  }
  if (browserKernelAddressClass(candidate.address) !== 'public') {
    fail('browser_kernel_dns_answer_invalid', `observation.answers.${index} is not a public address`);
  }
  if (!Number.isSafeInteger(answer.ttlSeconds) || answer.ttlSeconds < 1 || answer.ttlSeconds > MAX_TTL_SECONDS) {
    fail('browser_kernel_dns_answer_invalid', `observation.answers.${index}.ttlSeconds is outside the candidate bound`);
  }
  return Object.freeze({
    address: candidate.address,
    family: candidate.family,
    ttlSeconds: answer.ttlSeconds,
    ...CANDIDATE_FLAGS,
  });
}

export function validateBrowserKernelPublicDnsCandidateQuery(value) {
  const query = exactRecord(value, QUERY_KEYS, 'browser_kernel_dns_candidate_query_invalid', 'query');
  if (query.schema !== BROWSER_KERNEL_DNS_CANDIDATE_QUERY_SCHEMA) {
    fail('browser_kernel_dns_candidate_query_invalid', 'query.schema is not the candidate query schema');
  }
  candidateFlags(query, 'query');
  return Object.freeze({
    schema: BROWSER_KERNEL_DNS_CANDIDATE_QUERY_SCHEMA,
    hostname: canonicalHostname(query.hostname, 'query.hostname'),
    port: canonicalPort(query.port, 'query.port'),
    destinationOriginSha256: canonicalSha256(query.destinationOriginSha256, 'query.destinationOriginSha256'),
    resolverEpochSha256: canonicalSha256(query.resolverEpochSha256, 'query.resolverEpochSha256'),
    ...CANDIDATE_FLAGS,
  });
}

export function validateBrowserKernelPublicDnsCandidateObservation(value) {
  const observation = exactRecord(
    value,
    OBSERVATION_KEYS,
    'browser_kernel_dns_candidate_observation_invalid',
    'observation',
  );
  if (observation.schema !== BROWSER_KERNEL_DNS_CANDIDATE_OBSERVATION_SCHEMA) {
    fail('browser_kernel_dns_candidate_observation_invalid', 'observation.schema is not the candidate observation schema');
  }
  candidateFlags(observation, 'observation');
  if (!Number.isSafeInteger(observation.observedAtMs) || observation.observedAtMs < 0
    || !Number.isSafeInteger(observation.expiresAtMs) || observation.expiresAtMs <= observation.observedAtMs) {
    fail('browser_kernel_dns_candidate_time_invalid', 'observation times are not a positive structural interval');
  }
  if (!Array.isArray(observation.answers) || observation.answers.length === 0
    || observation.answers.length > MAX_ANSWERS) {
    fail('browser_kernel_dns_answer_invalid', 'observation.answers is not a bounded non-empty answer set');
  }
  const answers = observation.answers.map((answer, index) => validateAnswer(answer, index));
  for (let index = 1; index < answers.length; index += 1) {
    if (answerOrder(answers[index - 1]) >= answerOrder(answers[index])) {
      fail('browser_kernel_dns_answer_invalid', 'observation.answers is not sorted and unique');
    }
  }
  const minimumTtl = answers.reduce((minimum, answer) => Math.min(minimum, answer.ttlSeconds), MAX_TTL_SECONDS);
  if (observation.expiresAtMs - observation.observedAtMs > minimumTtl * 1_000) {
    fail('browser_kernel_dns_candidate_time_invalid', 'observation expiry exceeds the shortest structural TTL');
  }
  return Object.freeze({
    schema: BROWSER_KERNEL_DNS_CANDIDATE_OBSERVATION_SCHEMA,
    hostname: canonicalHostname(observation.hostname, 'observation.hostname'),
    resolverEpochSha256: canonicalSha256(observation.resolverEpochSha256, 'observation.resolverEpochSha256'),
    observedAtMs: observation.observedAtMs,
    expiresAtMs: observation.expiresAtMs,
    answers: Object.freeze(answers),
    ...CANDIDATE_FLAGS,
  });
}

function candidateEvidenceDigest(value) {
  let serialized;
  try {
    serialized = canonicalJson(value);
  } catch {
    fail('browser_kernel_dns_candidate_evidence_invalid', 'candidate evidence cannot be serialized');
  }
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-DNS-CANDIDATE-EVIDENCE-V1\u0000${serialized}`, 'utf8')
    .digest('hex');
}

/**
 * Cross-binds inert candidate grammar.  Its digest is unkeyed evidence for
 * comparison only; it is neither a receipt nor a live DNS/sockets decision.
 */
export function evaluateBrowserKernelPublicDnsCandidateEvidence(value) {
  const evaluation = exactRecord(
    value,
    EVALUATION_KEYS,
    'browser_kernel_dns_candidate_evidence_invalid',
    'evaluation',
  );
  const query = validateBrowserKernelPublicDnsCandidateQuery(evaluation.query);
  const observation = validateBrowserKernelPublicDnsCandidateObservation(evaluation.observation);
  if (query.hostname !== observation.hostname || query.resolverEpochSha256 !== observation.resolverEpochSha256) {
    fail('browser_kernel_dns_candidate_binding_invalid', 'candidate query and observation are not exactly bound');
  }
  const material = Object.freeze({
    schema: BROWSER_KERNEL_DNS_CANDIDATE_EVIDENCE_SCHEMA,
    hostname: query.hostname,
    port: query.port,
    destinationOriginSha256: query.destinationOriginSha256,
    resolverEpochSha256: query.resolverEpochSha256,
    observedAtMs: observation.observedAtMs,
    expiresAtMs: observation.expiresAtMs,
    answers: observation.answers.map(answer => Object.freeze({
      address: answer.address,
      family: answer.family,
      ttlSeconds: answer.ttlSeconds,
    })),
  });
  return Object.freeze({
    ...material,
    answers: Object.freeze(observation.answers.map(answer => Object.freeze({
      address: answer.address,
      family: answer.family,
      ttlSeconds: answer.ttlSeconds,
      ...CANDIDATE_FLAGS,
    }))),
    candidateEvidenceSha256: candidateEvidenceDigest(material),
    ...CANDIDATE_FLAGS,
  });
}
