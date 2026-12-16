import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import {
  canonicalDomain,
  CookieJar,
  domainMatch,
  getPublicSuffix,
  MemoryCookieStore,
} from 'tough-cookie';

import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE,
  validateCheckpointKeyring,
  validateCheckpointSealedRecord,
} from './authenticated-session-checkpoint-keyring.mjs';

export const AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_SCHEMA =
  'apc-authenticated-session-transport-capsule.v1';
export const AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA =
  'apc-authenticated-session-transport-context.v1';
export const AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA =
  'apc-authenticated-session-transport-state.v1';
export const ORIGIN_AUTHORITY_GRAPH_SCHEMA = 'apc-origin-authority-graph.v1';

const TRANSPORT_KIND = 'ambient_cookie';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const AMBIENT_SESSION_REF = /^uwc-session:\/\/[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const MAX_CONTEXT_BYTES = 16 * 1024;
const MAX_STATE_BYTES = 384 * 1024;
export const AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES = 544 * 1024;
const MAX_COOKIE_JAR_BYTES = 256 * 1024;
const MAX_COOKIES = 256;
const MAX_COOKIE_KEY_BYTES = 1_024;
const MAX_COOKIE_VALUE_BYTES = 4_096;
const MAX_COOKIE_ATTRIBUTE_BYTES = 1_024;
const MAX_COOKIE_EXTENSIONS = 8;
const MAX_COOKIE_EXTENSION_BYTES = 4_096;
export const AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE = Object.freeze({
  library: 'tough-cookie@6.0.2',
  storeType: 'MemoryCookieStore',
  rejectPublicSuffixes: true,
  enableLooseMode: false,
  allowSpecialUseDomain: false,
  prefixSecurity: 'strict',
  maximumCookies: MAX_COOKIES,
  maximumSerializedBytes: MAX_COOKIE_JAR_BYTES,
});
const AUTHORITY_DOMAIN = Buffer.from('APC-ORIGIN-AUTHORITY-GRAPH-V1\0', 'utf8');
const CAPSULE_AAD_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-TRANSPORT-CAPSULE-AAD-V1\0',
  'utf8',
);
const COOKIE_FIELDS = new Set([
  'creation', 'domain', 'expires', 'extensions', 'hostOnly', 'httpOnly', 'key',
  'lastAccessed', 'maxAge', 'path', 'pathIsDefault', 'sameSite', 'secure', 'value',
]);
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/u;
const COOKIE_VALUE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/u;
const COOKIE_PATH = /^[\x20-\x3A\x3C-\x7E]+$/u;
const COOKIE_PRIORITY_EXTENSION = /^Priority=(?:Low|Medium|High)$/iu;
const COOKIE_POLICY_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-COOKIE-TRANSPORT-POLICY-V1\0',
  'utf8',
);

const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = (value, options) => JSON.parse(canonicalJson(value, options));

export class AuthenticatedSessionTransportCapsuleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSessionTransportCapsuleError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new AuthenticatedSessionTransportCapsuleError(code, message);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    fail('authenticated_session_capsule_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function numericLoopbackHostname(hostname) {
  const unbracketed = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1) : hostname;
  return unbracketed === '127.0.0.1' || unbracketed === '::1';
}

export function authenticatedSessionCookieTransportPolicy({ allowLoopbackHttp = false } = {}) {
  if (typeof allowLoopbackHttp !== 'boolean') {
    fail(
      'authenticated_session_cookie_state_invalid',
      'cookie transport loopback policy must be boolean',
    );
  }
  return Object.freeze({
    schema: 'apc-authenticated-session-cookie-transport-policy.v1',
    allowSecureOnLocal: allowLoopbackHttp,
  });
}

export function authenticatedSessionCookieTransportPolicySha256(options = {}) {
  const policy = authenticatedSessionCookieTransportPolicy(options);
  return sha256(Buffer.concat([
    COOKIE_POLICY_DOMAIN,
    Buffer.from(canonicalJson(policy), 'utf8'),
  ]));
}

function checkedOrigin(value, { allowLoopbackHttp = false, field = 'origin' } = {}) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('authenticated_session_authority_invalid', `${field} is not a canonical origin`);
  }
  if (typeof value !== 'string' || parsed.origin === 'null' || parsed.origin !== value
    || parsed.username || parsed.password || parsed.search || parsed.hash
    || (parsed.protocol !== 'https:'
      && !(parsed.protocol === 'http:' && allowLoopbackHttp
        && numericLoopbackHostname(parsed.hostname)))) {
    fail(
      'authenticated_session_authority_invalid',
      `${field} must be HTTPS or explicitly enabled numeric-loopback HTTP`,
    );
  }
  return parsed.origin;
}

function checkedUrl(value, { allowLoopbackHttp, field, expectedOrigin }) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('authenticated_session_state_invalid', `${field} is not a canonical URL`);
  }
  if (typeof value !== 'string' || parsed.href !== value || parsed.username || parsed.password
    || parsed.search || parsed.hash || parsed.origin !== expectedOrigin
    || (parsed.protocol !== 'https:'
      && !(parsed.protocol === 'http:' && allowLoopbackHttp
        && numericLoopbackHostname(parsed.hostname)))) {
    fail('authenticated_session_state_invalid', `${field} is outside the bound authority`);
  }
  return parsed.href;
}

function authorityGraph(value, { allowLoopbackHttp = false } = {}) {
  canonicalJson(value, { maxDepth: 6, maxNodes: 32, maxBytes: 8 * 1024 });
  exactKeys(value, ['edges', 'nodes', 'schema'], 'origin authority graph');
  if (value.schema !== ORIGIN_AUTHORITY_GRAPH_SCHEMA
    || !Array.isArray(value.nodes) || value.nodes.length !== 1
    || !Array.isArray(value.edges) || value.edges.length !== 0) {
    fail(
      'authenticated_session_authority_invalid',
      'P1 authority graph requires exactly one application node and no edges',
    );
  }
  exactKeys(value.nodes[0], ['origin', 'roles'], 'origin authority node');
  if (!Array.isArray(value.nodes[0].roles) || value.nodes[0].roles.length !== 1
    || value.nodes[0].roles[0] !== 'application_entry') {
    fail(
      'authenticated_session_authority_invalid',
      'P1 authority node requires the application_entry role',
    );
  }
  const origin = checkedOrigin(value.nodes[0].origin, {
    allowLoopbackHttp,
    field: 'application origin',
  });
  return Object.freeze({
    schema: ORIGIN_AUTHORITY_GRAPH_SCHEMA,
    nodes: Object.freeze([Object.freeze({
      origin,
      roles: Object.freeze(['application_entry']),
    })]),
    edges: Object.freeze([]),
  });
}

export function compileOriginAuthorityGraph({
  applicationOrigin,
  allowLoopbackHttp = false,
} = {}) {
  if (typeof allowLoopbackHttp !== 'boolean') {
    fail('authenticated_session_authority_invalid', 'loopback authority switch must be boolean');
  }
  const graph = authorityGraph({
    schema: ORIGIN_AUTHORITY_GRAPH_SCHEMA,
    nodes: [{
      origin: applicationOrigin,
      roles: ['application_entry'],
    }],
    edges: [],
  }, { allowLoopbackHttp });
  return Object.freeze({
    graph,
    originAuthorityBindingSha256: originAuthorityGraphSha256(graph, {
      allowLoopbackHttp,
    }),
  });
}

export function originAuthorityGraphSha256(graph, { allowLoopbackHttp = false } = {}) {
  const checked = authorityGraph(graph, { allowLoopbackHttp });
  return sha256(Buffer.concat([
    AUTHORITY_DOMAIN,
    Buffer.from(canonicalJson(checked), 'utf8'),
  ]));
}

function checkedContext(context) {
  canonicalJson(context, {
    maxDepth: 5,
    maxNodes: 32,
    maxBytes: MAX_CONTEXT_BYTES,
  });
  exactKeys(context, [
    'accountBindingSha256',
    'checkpointEpoch',
    'cookieTransportPolicySha256',
    'custodyClass',
    'custodySecurityEpoch',
    'expiresAtMs',
    'flowId',
    'originAuthorityBindingSha256',
    'presencePlanDigest',
    'previousCheckpointSha256',
    'schema',
    'sessionGeneration',
    'transportCapabilityDigest',
    'transportKind',
    'transportProfileDigest',
  ], 'authenticated session transport context');
  if (context.schema !== AUTHENTICATED_SESSION_TRANSPORT_CONTEXT_SCHEMA
    || !UUID.test(context.flowId ?? '')
    || !Number.isSafeInteger(context.sessionGeneration) || context.sessionGeneration < 1
    || !Number.isSafeInteger(context.checkpointEpoch) || context.checkpointEpoch < 1
    || !Number.isSafeInteger(context.expiresAtMs) || context.expiresAtMs < 1
    || (context.previousCheckpointSha256 !== null
      && !SHA256_HEX.test(context.previousCheckpointSha256 ?? ''))
    || (context.checkpointEpoch === 1) !== (context.previousCheckpointSha256 === null)
    || [
      context.accountBindingSha256,
      context.cookieTransportPolicySha256,
      context.transportCapabilityDigest,
      context.transportProfileDigest,
      context.presencePlanDigest,
      context.originAuthorityBindingSha256,
    ].some(value => !SHA256_HEX.test(value ?? ''))
    || context.transportKind !== TRANSPORT_KIND
    || !['ephemeral_test', 'device_only'].includes(context.custodyClass)
    || !Number.isSafeInteger(context.custodySecurityEpoch)
    || context.custodySecurityEpoch < 1) {
    fail(
      'authenticated_session_context_invalid',
      'authenticated session transport context is invalid or incomplete',
    );
  }
  return Object.freeze(clone(context, {
    maxDepth: 5,
    maxNodes: 32,
    maxBytes: MAX_CONTEXT_BYTES,
  }));
}

function exactAccountBinding(accountBinding) {
  exactKeys(accountBinding, ['kind', 'opaqueId'], 'account binding');
  if (!['opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(accountBinding.kind)
    || typeof accountBinding.opaqueId !== 'string'
    || Buffer.byteLength(accountBinding.opaqueId, 'utf8') < 1
    || Buffer.byteLength(accountBinding.opaqueId, 'utf8') > 256) {
    fail('authenticated_session_state_invalid', 'account binding is invalid');
  }
  return { ...accountBinding };
}

function exactSessionWitness(witness) {
  exactKeys(witness, [
    'kind', 'principalVerified', 'protectedTargetObserved', 'schema',
    'targetTransportStateObserved',
  ], 'authenticated session witness');
  if (witness.schema !== 'apc-rendererless-session-witness.v1'
    || witness.kind !== 'protected_target_round_trip'
    || witness.protectedTargetObserved !== true
    || witness.targetTransportStateObserved !== true
    || witness.principalVerified !== false) {
    fail('authenticated_session_state_invalid', 'authenticated session witness is invalid');
  }
  return { ...witness };
}

function exactPresencePlan(plan, { targetOrigin, allowLoopbackHttp }) {
  exactKeys(plan, [
    'authenticationOrigins', 'maximumDecodedBytes', 'method', 'planDigest',
    'protectedTargetObserved', 'redirectPolicy', 'schema', 'sessionTransportKind',
    'targetOrigin', 'url', 'verificationMode',
  ], 'authenticated session presence plan');
  if (plan.schema !== 'apc-authenticated-session-presence-plan.v1'
    || plan.method !== 'GET' || plan.targetOrigin !== targetOrigin
    || plan.sessionTransportKind !== TRANSPORT_KIND
    || plan.verificationMode !== 'witnessed_protected_get_no_challenge'
    || plan.protectedTargetObserved !== true
    || plan.redirectPolicy !== 'classify_then_refuse'
    || !Number.isSafeInteger(plan.maximumDecodedBytes)
    || plan.maximumDecodedBytes < 1 || plan.maximumDecodedBytes > 2 * 1024 * 1024
    || !Array.isArray(plan.authenticationOrigins)
    || plan.authenticationOrigins.length < 1 || plan.authenticationOrigins.length > 16
    || !SHA256_HEX.test(plan.planDigest ?? '')) {
    fail('authenticated_session_state_invalid', 'authenticated session presence plan is invalid');
  }
  const origins = plan.authenticationOrigins.map(origin => checkedOrigin(origin, {
    allowLoopbackHttp,
    field: 'presence authentication origin',
  }));
  if (new Set(origins).size !== origins.length
    || canonicalJson(origins) !== canonicalJson([...origins].sort())
    || !origins.includes(targetOrigin)) {
    fail('authenticated_session_state_invalid', 'presence origins are invalid or unordered');
  }
  const url = checkedUrl(plan.url, {
    allowLoopbackHttp,
    field: 'presence URL',
    expectedOrigin: targetOrigin,
  });
  const payload = {
    schema: plan.schema,
    method: plan.method,
    url,
    targetOrigin,
    sessionTransportKind: plan.sessionTransportKind,
    verificationMode: plan.verificationMode,
    protectedTargetObserved: plan.protectedTargetObserved,
    authenticationOrigins: origins,
    maximumDecodedBytes: plan.maximumDecodedBytes,
    redirectPolicy: plan.redirectPolicy,
  };
  if (plan.planDigest !== sha256(canonicalJson(payload))) {
    fail('authenticated_session_state_invalid', 'presence plan digest is stale');
  }
  return { ...payload, planDigest: plan.planDigest };
}

function checkedCookieTimestamp(value, field) {
  if (typeof value !== 'string' || value.length !== 24) {
    fail('authenticated_session_cookie_state_invalid', `${field} is invalid`);
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    fail('authenticated_session_cookie_state_invalid', `${field} is invalid`);
  }
  return parsed.getTime();
}

function validSerializedCookieValue(value) {
  if (typeof value !== 'string') return false;
  if (COOKIE_VALUE.test(value)) return true;
  return value.length >= 2 && value.startsWith('"') && value.endsWith('"')
    && COOKIE_VALUE.test(value.slice(1, -1));
}

function checkedCookie(cookie, allowedHosts, {
  allowLoopbackHttp,
  capturedAtMs = null,
  restoreStartedAtMs = null,
  capsuleExpiresAtMs = null,
} = {}) {
  if (!cookie || typeof cookie !== 'object' || Array.isArray(cookie)
    || Object.keys(cookie).some(key => !COOKIE_FIELDS.has(key))) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie has unknown fields');
  }
  for (const required of ['key', 'domain', 'path', 'hostOnly', 'creation', 'lastAccessed']) {
    if (!Object.hasOwn(cookie, required)) {
      fail('authenticated_session_cookie_state_invalid', `serialized cookie lacks ${required}`);
    }
  }
  let normalizedDomain = null;
  try {
    normalizedDomain = canonicalDomain(cookie.domain);
  } catch {}
  const value = Object.hasOwn(cookie, 'value') ? cookie.value : '';
  const keyBytes = typeof cookie.key === 'string'
    ? Buffer.byteLength(cookie.key, 'utf8') : Number.MAX_SAFE_INTEGER;
  const valueBytes = typeof value === 'string'
    ? Buffer.byteLength(value, 'utf8') : Number.MAX_SAFE_INTEGER;
  if (typeof cookie.key !== 'string' || !COOKIE_NAME.test(cookie.key)
    || keyBytes < 1 || keyBytes > MAX_COOKIE_KEY_BYTES
    || !validSerializedCookieValue(value)
    || valueBytes > MAX_COOKIE_VALUE_BYTES || keyBytes + valueBytes > 4_096
    || Object.hasOwn(cookie, 'value') && value.length === 0
    || typeof cookie.domain !== 'string' || cookie.domain.length === 0
    || Buffer.byteLength(cookie.domain, 'utf8') > 253
    || cookie.domain.startsWith('.') || cookie.domain.endsWith('.')
    || normalizedDomain !== cookie.domain
    || typeof cookie.path !== 'string' || !cookie.path.startsWith('/')
    || Buffer.byteLength(cookie.path, 'utf8') > MAX_COOKIE_ATTRIBUTE_BYTES
    || !COOKIE_PATH.test(cookie.path)
    || typeof cookie.hostOnly !== 'boolean') {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie identity is invalid');
  }
  if (Object.hasOwn(cookie, 'secure') && cookie.secure !== true
    || Object.hasOwn(cookie, 'httpOnly') && cookie.httpOnly !== true
    || Object.hasOwn(cookie, 'pathIsDefault') && cookie.pathIsDefault !== true) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie flags are invalid');
  }
  if (Object.hasOwn(cookie, 'sameSite')
    && !['lax', 'none', 'strict'].includes(cookie.sameSite)) {
    fail('authenticated_session_cookie_state_invalid', 'serialized SameSite value is invalid');
  }
  if (Object.hasOwn(cookie, 'extensions')
    && (!Array.isArray(cookie.extensions)
      || cookie.extensions.length < 1
      || cookie.extensions.length > MAX_COOKIE_EXTENSIONS
      || cookie.extensions.some(value => typeof value !== 'string'
        || Buffer.byteLength(value, 'utf8') < 1
        || Buffer.byteLength(value, 'utf8') > MAX_COOKIE_ATTRIBUTE_BYTES
        || !COOKIE_PRIORITY_EXTENSION.test(value))
      || cookie.extensions.reduce(
        (total, extension) => total + Buffer.byteLength(extension, 'utf8'),
        0,
      ) > MAX_COOKIE_EXTENSION_BYTES)) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie extensions are invalid');
  }
  if (Object.hasOwn(cookie, 'maxAge')
    && (!Number.isSafeInteger(cookie.maxAge)
      || cookie.maxAge < 1 || cookie.maxAge > 2_147_483_647)) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie max-age is invalid');
  }
  const creationMs = checkedCookieTimestamp(cookie.creation, 'cookie creation');
  const lastAccessedMs = checkedCookieTimestamp(cookie.lastAccessed, 'cookie last access');
  if (lastAccessedMs < creationMs
    || capturedAtMs !== null && (!Number.isSafeInteger(capturedAtMs)
      || creationMs > capturedAtMs || lastAccessedMs > capturedAtMs)) {
    fail('authenticated_session_cookie_state_invalid', 'cookie timestamps are inconsistent');
  }
  const expiresMs = Object.hasOwn(cookie, 'expires')
    ? checkedCookieTimestamp(cookie.expires, 'cookie expiry')
    : null;
  let effectiveExpiryMs = capsuleExpiresAtMs;
  if (Object.hasOwn(cookie, 'maxAge')) {
    effectiveExpiryMs = lastAccessedMs + cookie.maxAge * 1_000;
  } else if (expiresMs !== null) {
    effectiveExpiryMs = expiresMs;
  }
  if (restoreStartedAtMs !== null
    && (!Number.isSafeInteger(restoreStartedAtMs)
      || !Number.isSafeInteger(effectiveExpiryMs)
      || effectiveExpiryMs <= restoreStartedAtMs)) {
    fail('authenticated_session_cookie_state_expired', 'serialized cookie is expired');
  }
  let publicSuffix = null;
  let applicableHosts = [];
  try {
    applicableHosts = allowedHosts.filter(host => cookie.hostOnly
      ? host === cookie.domain : domainMatch(host, cookie.domain, true) === true);
    publicSuffix = getPublicSuffix(cookie.domain, {
      allowSpecialUseDomain: false,
      ignoreError: true,
    });
  } catch {}
  const cookieDomainIsIp = isIP(cookie.domain) !== 0;
  const appliesToNumericLoopback = applicableHosts.some(host => numericLoopbackHostname(host));
  if (applicableHosts.length === 0
    || !cookie.hostOnly && (cookieDomainIsIp || !publicSuffix)
    || allowLoopbackHttp && appliesToNumericLoopback && !cookie.hostOnly) {
    fail(
      'authenticated_session_cookie_state_invalid',
      'serialized cookie expands beyond the capsule authority',
    );
  }
  const lowerKey = cookie.key.toLowerCase();
  if (lowerKey.startsWith('__secure-') && cookie.secure !== true) {
    fail('authenticated_session_cookie_state_invalid', '__Secure- cookie is not secure');
  }
  if (lowerKey.startsWith('__host-')
    && (cookie.secure !== true || cookie.hostOnly !== true || cookie.path !== '/'
      || Object.hasOwn(cookie, 'pathIsDefault')
      || !applicableHosts.includes(cookie.domain))) {
    fail('authenticated_session_cookie_state_invalid', '__Host- cookie is not host confined');
  }
  if (cookie.sameSite === 'none' && cookie.secure !== true) {
    fail(
      'authenticated_session_cookie_state_invalid',
      'SameSite=None cookie is not secure',
    );
  }
  return { ...cookie };
}

function exactCookieJar(cookieJar, allowedOrigins, options = {}) {
  exactKeys(cookieJar, [
    'allowSpecialUseDomain', 'cookies', 'enableLooseMode', 'prefixSecurity',
    'rejectPublicSuffixes', 'storeType', 'version',
  ], 'serialized cookie jar');
  if (cookieJar.version !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.library
    || cookieJar.storeType !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.storeType
    || cookieJar.rejectPublicSuffixes
      !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.rejectPublicSuffixes
    || cookieJar.enableLooseMode
      !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.enableLooseMode
    || cookieJar.allowSpecialUseDomain
      !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.allowSpecialUseDomain
    || cookieJar.prefixSecurity
      !== AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.prefixSecurity
    || !Array.isArray(cookieJar.cookies)
    || cookieJar.cookies.length
      > AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.maximumCookies) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie jar profile is invalid');
  }
  canonicalJson(cookieJar, {
    maxDepth: 8,
    maxNodes: 6_000,
    maxBytes: AUTHENTICATED_SESSION_COOKIE_CHECKPOINT_PROFILE.maximumSerializedBytes,
  });
  const hosts = allowedOrigins.map(origin => new URL(origin).hostname)
    .map(host => host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host);
  const cookies = cookieJar.cookies.map(cookie => checkedCookie(cookie, hosts, options));
  const identities = cookies.map(cookie => canonicalJson([
    cookie.domain, cookie.path, cookie.key,
  ]));
  if (new Set(identities).size !== identities.length) {
    fail('authenticated_session_cookie_state_invalid', 'serialized cookie identities collide');
  }
  return { ...cookieJar, cookies };
}

export function validateAuthenticatedSessionCookieCheckpoint(cookieJar, {
  allowedOrigins,
  allowLoopbackHttp = false,
  capturedAtMs = null,
  restoreStartedAtMs = null,
  capsuleExpiresAtMs = null,
} = {}) {
  if (typeof allowLoopbackHttp !== 'boolean' || !Array.isArray(allowedOrigins)
    || allowedOrigins.length < 1 || allowedOrigins.length > 16) {
    fail(
      'authenticated_session_cookie_state_invalid',
      'cookie checkpoint requires one bounded authority set',
    );
  }
  const origins = allowedOrigins.map(origin => checkedOrigin(origin, {
    allowLoopbackHttp,
    field: 'cookie checkpoint origin',
  }));
  if (new Set(origins).size !== origins.length
    || canonicalJson(origins) !== canonicalJson([...origins].sort())) {
    fail(
      'authenticated_session_cookie_state_invalid',
      'cookie checkpoint origins must be unique and canonically ordered',
    );
  }
  return Object.freeze(clone(exactCookieJar(cookieJar, origins, {
    allowLoopbackHttp,
    capturedAtMs,
    restoreStartedAtMs,
    capsuleExpiresAtMs,
  }), {
    maxDepth: 8,
    maxNodes: 6_000,
    maxBytes: MAX_COOKIE_JAR_BYTES,
  }));
}

export function projectAuthenticatedSessionCookieCheckpoint(cookieJar, {
  sourceAllowedOrigins,
  targetAllowedOrigins,
  allowLoopbackHttp = false,
  capturedAtMs = null,
  capsuleExpiresAtMs = null,
} = {}) {
  if (!Array.isArray(sourceAllowedOrigins) || sourceAllowedOrigins.length < 1
    || sourceAllowedOrigins.length > 16
    || !Array.isArray(targetAllowedOrigins) || targetAllowedOrigins.length < 1
    || targetAllowedOrigins.length > 16
    || !Number.isSafeInteger(capturedAtMs) || capturedAtMs < 0
    || !Number.isSafeInteger(capsuleExpiresAtMs)
    || capsuleExpiresAtMs <= capturedAtMs) {
    fail(
      'authenticated_session_cookie_projection_invalid',
      'cookie checkpoint projection requires source and target authority sets',
    );
  }
  const sourceTemporal = {
    capturedAtMs,
    capsuleExpiresAtMs,
  };
  const source = validateAuthenticatedSessionCookieCheckpoint(cookieJar, {
    allowedOrigins: sourceAllowedOrigins,
    allowLoopbackHttp,
    ...sourceTemporal,
  });
  try {
    const canonicalSourceOrigins = sourceAllowedOrigins.map(origin => checkedOrigin(origin, {
      allowLoopbackHttp,
      field: 'cookie projection source origin',
    }));
    const targetOrigins = targetAllowedOrigins.map(origin => checkedOrigin(origin, {
      allowLoopbackHttp,
      field: 'cookie projection target origin',
    }));
    if (new Set(targetOrigins).size !== targetOrigins.length
      || canonicalJson(targetOrigins) !== canonicalJson([...targetOrigins].sort())
      || targetOrigins.some(origin => !canonicalSourceOrigins.includes(origin))) {
      fail(
        'authenticated_session_cookie_projection_invalid',
        'cookie checkpoint projection targets must be a canonical subset of source authority',
      );
    }
    const targetHosts = targetOrigins.map(origin => new URL(origin).hostname)
      .map(host => host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host);
    const cookies = source.cookies.filter(cookie => targetHosts.some(host => cookie.hostOnly
      ? host === cookie.domain : domainMatch(host, cookie.domain, true) === true));
    return validateAuthenticatedSessionCookieCheckpoint({
      ...source,
      cookies,
    }, {
      allowedOrigins: targetOrigins,
      allowLoopbackHttp,
      ...sourceTemporal,
      restoreStartedAtMs: capturedAtMs,
    });
  } finally {
    for (const cookie of source.cookies) {
      for (const key of Object.keys(cookie)) {
        if (typeof cookie[key] === 'string') cookie[key] = '';
        else if (Array.isArray(cookie[key])) cookie[key].fill('');
      }
    }
    source.cookies.length = 0;
  }
}

export function restoreAuthenticatedSessionCookieCheckpoint(cookieJar, options = {}) {
  if (!Number.isSafeInteger(options.capturedAtMs) || options.capturedAtMs < 0
    || !Number.isSafeInteger(options.restoreStartedAtMs) || options.restoreStartedAtMs < 0
    || options.capturedAtMs > options.restoreStartedAtMs
    || !Number.isSafeInteger(options.capsuleExpiresAtMs)
    || options.capsuleExpiresAtMs <= options.restoreStartedAtMs) {
    fail(
      'authenticated_session_cookie_restore_time_required',
      'cookie restore requires fixed capture, restore, and capsule expiry times',
    );
  }
  const checked = validateAuthenticatedSessionCookieCheckpoint(cookieJar, options);
  let jar = null;
  try {
    jar = CookieJar.deserializeSync(checked, new MemoryCookieStore());
    jar.allowSecureOnLocal = options.allowLoopbackHttp === true;
    if (jar.rejectPublicSuffixes !== true || jar.enableLooseMode !== false
      || jar.allowSpecialUseDomain !== false || jar.prefixSecurity !== 'strict'
      || jar.allowSecureOnLocal !== (options.allowLoopbackHttp === true)) {
      fail(
        'authenticated_session_cookie_restore_invalid',
        'restored cookie jar policy differs from the authenticated profile',
      );
    }
    const readback = validateAuthenticatedSessionCookieCheckpoint(jar.serializeSync(), options);
    if (canonicalJson(readback) !== canonicalJson(checked)) {
      fail(
        'authenticated_session_cookie_restore_mismatch',
        'restored cookie jar differs from its authenticated checkpoint',
      );
    }
    return jar;
  } catch (error) {
    try {
      jar?.removeAllCookiesSync();
    } catch {}
    if (error instanceof AuthenticatedSessionTransportCapsuleError) throw error;
    fail(
      'authenticated_session_cookie_restore_invalid',
      'serialized cookie jar could not be restored',
    );
  }
}

function checkedState(state, {
  capturedAtMs = null,
  restoreStartedAtMs = null,
  capsuleExpiresAtMs = null,
} = {}) {
  canonicalJson(state, {
    maxDepth: 12,
    maxNodes: 8_000,
    maxBytes: MAX_STATE_BYTES,
  });
  exactKeys(state, [
    'accountBinding', 'allowLoopbackHttp', 'allowedOrigins', 'cookieJar', 'entryUrl',
    'presencePlan', 'schema', 'sessionRef', 'sessionWitness', 'targetOrigin',
    'transportKind',
  ], 'authenticated session transport state');
  if (state.schema !== AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA
    || state.transportKind !== TRANSPORT_KIND
    || typeof state.allowLoopbackHttp !== 'boolean'
    || !AMBIENT_SESSION_REF.test(state.sessionRef ?? '')
    || !Array.isArray(state.allowedOrigins)
    || state.allowedOrigins.length !== 1) {
    fail(
      'authenticated_session_state_invalid',
      'authenticated session transport state is invalid or unsupported',
    );
  }
  const targetOrigin = checkedOrigin(state.targetOrigin, {
    allowLoopbackHttp: state.allowLoopbackHttp,
    field: 'target origin',
  });
  const allowedOrigins = state.allowedOrigins.map(origin => checkedOrigin(origin, {
    allowLoopbackHttp: state.allowLoopbackHttp,
    field: 'allowed origin',
  }));
  if (allowedOrigins[0] !== targetOrigin) {
    fail('authenticated_session_state_invalid', 'allowed origins are invalid or unordered');
  }
  const checked = {
    schema: AUTHENTICATED_SESSION_TRANSPORT_STATE_SCHEMA,
    transportKind: TRANSPORT_KIND,
    sessionRef: state.sessionRef,
    targetOrigin,
    entryUrl: checkedUrl(state.entryUrl, {
      allowLoopbackHttp: state.allowLoopbackHttp,
      field: 'entry URL',
      expectedOrigin: targetOrigin,
    }),
    allowedOrigins,
    allowLoopbackHttp: state.allowLoopbackHttp,
    accountBinding: exactAccountBinding(state.accountBinding),
    presencePlan: exactPresencePlan(state.presencePlan, {
      targetOrigin,
      allowLoopbackHttp: state.allowLoopbackHttp,
    }),
    sessionWitness: exactSessionWitness(state.sessionWitness),
    cookieJar: exactCookieJar(state.cookieJar, allowedOrigins, {
      allowLoopbackHttp: state.allowLoopbackHttp,
      capturedAtMs,
      restoreStartedAtMs,
      capsuleExpiresAtMs,
    }),
  };
  if (checked.cookieJar.cookies.length === 0) {
    fail(
      'authenticated_session_cookie_authority_unavailable',
      'ambient-cookie checkpoint contains no resumable cookie authority',
    );
  }
  return Object.freeze(clone(checked, {
    maxDepth: 12,
    maxNodes: 8_000,
    maxBytes: MAX_STATE_BYTES,
  }));
}

function assertContextStateBinding(context, state) {
  if (context.transportKind !== state.transportKind
    || context.accountBindingSha256 !== sha256(canonicalJson(state.accountBinding))
    || context.presencePlanDigest !== state.presencePlan.planDigest
    || context.cookieTransportPolicySha256
      !== authenticatedSessionCookieTransportPolicySha256({
        allowLoopbackHttp: state.allowLoopbackHttp,
      })) {
    fail(
      'authenticated_session_capsule_binding_mismatch',
      'capsule context does not match its authenticated transport state',
    );
  }
  const compiled = compileOriginAuthorityGraph({
    applicationOrigin: state.targetOrigin,
    allowLoopbackHttp: state.allowLoopbackHttp,
  });
  if (context.originAuthorityBindingSha256 !== compiled.originAuthorityBindingSha256) {
    fail(
      'authenticated_session_capsule_binding_mismatch',
      'capsule authority graph binding does not match its transport state',
    );
  }
}

function assertCustodyBinding(context, state, keyring) {
  if (context.custodyClass !== keyring.custodyClass
    || context.custodySecurityEpoch !== keyring.custodySecurityEpoch) {
    fail(
      'authenticated_session_capsule_custody_mismatch',
      'capsule custody binding does not match the injected keyring',
    );
  }
  if (!keyring.realOriginAllowed
    && !(state.allowLoopbackHttp && numericLoopbackHostname(new URL(state.targetOrigin).hostname))) {
    fail(
      'authenticated_session_capsule_real_origin_disabled',
      'ephemeral checkpoint custody is limited to explicit numeric-loopback conformance',
    );
  }
}

function frame(...parts) {
  const chunks = [];
  for (const part of parts) {
    const bytes = Buffer.isBuffer(part) ? part : Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks);
}

function capsuleAad(context) {
  return frame(
    CAPSULE_AAD_DOMAIN,
    AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_SCHEMA,
    canonicalJson(context),
  );
}

function assertExpectedCapsuleContext(context, expectedContext) {
  if (expectedContext === null) return;
  const expected = checkedContext(expectedContext);
  if (canonicalJson(expected) !== canonicalJson(context)) {
    fail(
      'authenticated_session_capsule_context_mismatch',
      'authenticated capsule differs from journal expectations',
    );
  }
}

function decodeAuthenticatedSessionTransportState(plaintext, options) {
  let decoded;
  try {
    const encoded = plaintext.toString('utf8');
    decoded = JSON.parse(encoded);
    if (canonicalJson(decoded, {
      maxDepth: 12,
      maxNodes: 8_000,
      maxBytes: MAX_STATE_BYTES,
    }) !== encoded) throw new Error('noncanonical');
  } catch {
    fail(
      'authenticated_session_capsule_plaintext_invalid',
      'authenticated capsule plaintext is invalid',
    );
  }
  return checkedState(decoded, options);
}

export function validateAuthenticatedSessionTransportContext(context) {
  return checkedContext(context);
}

export function validateAuthenticatedSessionTransportState(state) {
  return checkedState(state);
}

export function validateAuthenticatedSessionTransportCapsule(capsule) {
  canonicalJson(capsule, {
    maxDepth: 8,
    maxNodes: 128,
    maxBytes: AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES,
  });
  exactKeys(capsule, ['context', 'crypto', 'schema'], 'authenticated session capsule');
  if (capsule.schema !== AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_SCHEMA) {
    fail('authenticated_session_capsule_invalid', 'authenticated session capsule schema is invalid');
  }
  const context = checkedContext(capsule.context);
  const crypto = validateCheckpointSealedRecord(capsule.crypto);
  return Object.freeze(clone({
    schema: AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_SCHEMA,
    context,
    crypto,
  }, {
    maxDepth: 8,
    maxNodes: 128,
    maxBytes: AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES,
  }));
}

export function authenticatedSessionTransportCapsuleSha256(capsule) {
  const checked = validateAuthenticatedSessionTransportCapsule(capsule);
  return sha256(canonicalJson(checked));
}

export function sealAuthenticatedSessionTransportCapsule({
  context,
  state,
  keyring,
  nowMs = Date.now(),
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const checkedContextValue = checkedContext(context);
  if (!Number.isSafeInteger(nowMs) || nowMs < 0
    || checkedContextValue.expiresAtMs <= nowMs) {
    fail('authenticated_session_capsule_expired', 'authenticated session capsule is expired');
  }
  const checkedStateValue = checkedState(state, {
    capturedAtMs: nowMs,
    restoreStartedAtMs: nowMs,
    capsuleExpiresAtMs: checkedContextValue.expiresAtMs,
  });
  assertContextStateBinding(checkedContextValue, checkedStateValue);
  assertCustodyBinding(checkedContextValue, checkedStateValue, custody);
  const plaintext = Buffer.from(canonicalJson(checkedStateValue), 'utf8');
  try {
    const crypto = custody.seal({
      purpose: AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE,
      aad: capsuleAad(checkedContextValue),
      bytes: plaintext,
    });
    return validateAuthenticatedSessionTransportCapsule({
      schema: AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_SCHEMA,
      context: checkedContextValue,
      crypto,
    });
  } finally {
    plaintext.fill(0);
  }
}

// This narrow primitive authenticates a committed capsule before advancing an
// external high-water tuple. It deliberately ignores current freshness and
// returns no transport state, so an expired capsule can close the exact
// journal-commit/keyring-CAS crash cut but can never be adopted through this
// API.
export function authenticateAuthenticatedSessionTransportCapsuleForReconciliation({
  capsule,
  keyring,
  expectedContext,
  capturedAtMs,
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const checkedCapsule = validateAuthenticatedSessionTransportCapsule(capsule);
  if (expectedContext === null || expectedContext === undefined) {
    fail(
      'authenticated_session_capsule_reconciliation_context_required',
      'capsule reconciliation requires the exact durable journal context',
    );
  }
  if (!Number.isSafeInteger(capturedAtMs) || capturedAtMs < 0
    || capturedAtMs >= checkedCapsule.context.expiresAtMs) {
    fail(
      'authenticated_session_capsule_reconciliation_time_invalid',
      'capsule reconciliation requires its exact durable capture time',
    );
  }
  const plaintext = custody.open({
    purpose: AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE,
    aad: capsuleAad(checkedCapsule.context),
    record: checkedCapsule.crypto,
  });
  try {
    assertExpectedCapsuleContext(checkedCapsule.context, expectedContext);
    const state = decodeAuthenticatedSessionTransportState(plaintext, {
      capturedAtMs,
      restoreStartedAtMs: capturedAtMs,
      capsuleExpiresAtMs: checkedCapsule.context.expiresAtMs,
    });
    assertContextStateBinding(checkedCapsule.context, state);
    assertCustodyBinding(checkedCapsule.context, state, custody);
    return Object.freeze({
      context: checkedCapsule.context,
      capsuleSha256: sha256(canonicalJson(checkedCapsule)),
      transportStateExposed: false,
    });
  } finally {
    plaintext.fill(0);
  }
}

export function openAuthenticatedSessionTransportCapsule({
  capsule,
  keyring,
  expectedContext = null,
  nowMs = Date.now(),
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const checkedCapsule = validateAuthenticatedSessionTransportCapsule(capsule);
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('authenticated_session_capsule_time_invalid', 'capsule clock is invalid');
  }
  const plaintext = custody.open({
    purpose: AUTHENTICATED_SESSION_CHECKPOINT_PURPOSE,
    aad: capsuleAad(checkedCapsule.context),
    record: checkedCapsule.crypto,
  });
  try {
    assertExpectedCapsuleContext(checkedCapsule.context, expectedContext);
    if (checkedCapsule.context.expiresAtMs <= nowMs) {
      fail('authenticated_session_capsule_expired', 'authenticated session capsule is expired');
    }
    if (checkedCapsule.context.custodyClass !== custody.custodyClass
      || checkedCapsule.context.custodySecurityEpoch !== custody.custodySecurityEpoch) {
      fail(
        'authenticated_session_capsule_custody_mismatch',
        'capsule custody binding does not match the injected keyring',
      );
    }
    const state = decodeAuthenticatedSessionTransportState(plaintext, {
      capturedAtMs: nowMs,
      restoreStartedAtMs: nowMs,
      capsuleExpiresAtMs: checkedCapsule.context.expiresAtMs,
    });
    assertContextStateBinding(checkedCapsule.context, state);
    assertCustodyBinding(checkedCapsule.context, state, custody);
    return state;
  } finally {
    plaintext.fill(0);
  }
}

export const authenticatedSessionTransportCapsuleVersion = () =>
  'p1-authenticated-session-transport-capsule-v1';
