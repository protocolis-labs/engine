import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  BROWSER_KERNEL_SESSION_CAPSULE_PURPOSE,
  validateCheckpointKeyring,
  validateCheckpointSealedRecord,
} from './authenticated-session-checkpoint-keyring.mjs';

export const BROWSER_KERNEL_SESSION_CAPSULE_SCHEMA =
  'apc-browser-kernel-session-capsule.v1';
export const BROWSER_KERNEL_SESSION_CONTEXT_SCHEMA =
  'apc-browser-kernel-session-context.v1';
export const BROWSER_KERNEL_STORAGE_STATE_SCHEMA =
  'apc-browser-kernel-storage-state.v1';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const COOKIE_NAME = /^[\x21-\x2B\x2D-\x3A\x3C\x3E-\x7E]{1,1024}$/u;
const COOKIE_VALUE = /^[\x20-\x7E]{0,4096}$/u;
const COOKIE_PATH = /^\/[\x20-\x7E]{0,1023}$/u;
const MAX_STATE_BYTES = 120 * 1024;
const MAX_COOKIES = 256;
const MAX_ORIGINS = 32;
const MAX_LOCAL_STORAGE = 256;
const AAD_DOMAIN = Buffer.from('APC-BROWSER-KERNEL-SESSION-CAPSULE-AAD-V1\0', 'utf8');

export class BrowserKernelSessionCapsuleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSessionCapsuleError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSessionCapsuleError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_session_capsule_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_session_capsule_value_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    fail('browser_kernel_session_capsule_value_invalid', `${field} is invalid`);
  }
  return value;
}

function origins(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_ORIGINS) {
    fail('browser_kernel_session_capsule_authority_invalid', 'allowed origins are invalid');
  }
  const normalized = value.map(item => {
    let parsed;
    try { parsed = new URL(item); } catch {
      fail('browser_kernel_session_capsule_authority_invalid', 'allowed origin is invalid');
    }
    const numericLoopback = parsed.protocol === 'http:'
      && (parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]');
    if (!(parsed.protocol === 'https:' || numericLoopback) || parsed.origin !== item
      || parsed.username || parsed.password || parsed.search || parsed.hash) {
      fail('browser_kernel_session_capsule_authority_invalid', 'allowed origin is not canonical');
    }
    return parsed.origin;
  });
  if (new Set(normalized).size !== normalized.length
    || [...normalized].sort().join('\0') !== normalized.join('\0')) {
    fail('browser_kernel_session_capsule_authority_invalid', 'allowed origins are not unique and sorted');
  }
  return Object.freeze(normalized);
}

function allowedOriginsSha256(value) {
  return sha256(`APC-BROWSER-KERNEL-ALLOWED-ORIGINS-V1\0${canonicalJson(value)}`);
}

function context(value) {
  canonicalJson(value, { maxDepth: 4, maxNodes: 64, maxBytes: 16 * 1024 });
  exact(value, [
    'schema', 'leaseId', 'flowId', 'principalScopeSha256', 'accountBindingSha256',
    'componentSetSha256', 'browserBinarySha256', 'controllerSha256',
    'environmentProfileSha256', 'allowedOriginsSha256', 'sessionGeneration',
    'checkpointEpoch', 'issuedAtMs', 'expiresAtMs', 'custodyClass',
    'custodySecurityEpoch', 'keyIdSha256', 'browserAuthority',
  ], 'capsule context');
  if (value.schema !== BROWSER_KERNEL_SESSION_CONTEXT_SCHEMA
    || !UUID.test(value.leaseId ?? '') || !UUID.test(value.flowId ?? '')
    || value.browserAuthority !== false
    || !['ephemeral_test', 'device_only'].includes(value.custodyClass)
    || value.expiresAtMs <= value.issuedAtMs) {
    fail('browser_kernel_session_capsule_context_invalid', 'capsule context is invalid');
  }
  for (const field of [
    'principalScopeSha256', 'accountBindingSha256', 'componentSetSha256',
    'browserBinarySha256', 'controllerSha256', 'environmentProfileSha256',
    'allowedOriginsSha256', 'keyIdSha256',
  ]) digest(value[field], field);
  integer(value.sessionGeneration, 'sessionGeneration', 1);
  integer(value.checkpointEpoch, 'checkpointEpoch', 1);
  integer(value.issuedAtMs, 'issuedAtMs');
  integer(value.expiresAtMs, 'expiresAtMs', 1);
  integer(value.custodySecurityEpoch, 'custodySecurityEpoch', 1);
  return Object.freeze({ ...value });
}

function cookieApplies(cookieDomain, allowed) {
  const canonical = cookieDomain.startsWith('.') ? cookieDomain.slice(1) : cookieDomain;
  return allowed.some(origin => {
    const hostname = new URL(origin).hostname.toLowerCase();
    return hostname === canonical || hostname.endsWith(`.${canonical}`);
  });
}

function storageState(value, { allowedOrigins }) {
  canonicalJson(value, { maxDepth: 8, maxNodes: 4_096, maxBytes: MAX_STATE_BYTES });
  exact(value, ['schema', 'cookies', 'origins'], 'storage state');
  if (value.schema !== BROWSER_KERNEL_STORAGE_STATE_SCHEMA
    || !Array.isArray(value.cookies) || value.cookies.length > MAX_COOKIES
    || !Array.isArray(value.origins) || value.origins.length > MAX_ORIGINS) {
    fail('browser_kernel_session_state_invalid', 'storage state is invalid');
  }
  const checkedCookies = value.cookies.map((cookie, index) => {
    const required = ['name', 'value', 'domain', 'path', 'expires', 'httpOnly', 'secure', 'sameSite'];
    const optional = [];
    if (Object.hasOwn(cookie ?? {}, 'partitionKey')) optional.push('partitionKey');
    if (Object.hasOwn(cookie ?? {}, '_crHasCrossSiteAncestor')) {
      optional.push('_crHasCrossSiteAncestor');
    }
    exact(cookie, [...required, ...optional], `cookies[${index}]`);
    if (!COOKIE_NAME.test(cookie.name) || !COOKIE_VALUE.test(cookie.value)
      || typeof cookie.domain !== 'string' || cookie.domain.length < 1 || cookie.domain.length > 253
      || cookie.domain !== cookie.domain.toLowerCase()
      || !/^[.a-z0-9-]+$/u.test(cookie.domain) || !COOKIE_PATH.test(cookie.path)
      || typeof cookie.expires !== 'number' || !Number.isFinite(cookie.expires)
      || typeof cookie.httpOnly !== 'boolean' || typeof cookie.secure !== 'boolean'
      || !['Strict', 'Lax', 'None'].includes(cookie.sameSite)
      || cookie.sameSite === 'None' && cookie.secure !== true
      || !cookieApplies(cookie.domain, allowedOrigins)
      || Object.hasOwn(cookie, 'partitionKey')
        && (typeof cookie.partitionKey !== 'string' || cookie.partitionKey.length > 512)
      || Object.hasOwn(cookie, '_crHasCrossSiteAncestor')
        && (!Object.hasOwn(cookie, 'partitionKey')
          || typeof cookie._crHasCrossSiteAncestor !== 'boolean')) {
      fail('browser_kernel_session_state_invalid', 'cookie state is outside the capsule policy');
    }
    return Object.freeze({ ...cookie });
  });
  const checkedOrigins = value.origins.map((origin, index) => {
    exact(origin, ['origin', 'localStorage'], `origins[${index}]`);
    if (!allowedOrigins.includes(origin.origin) || !Array.isArray(origin.localStorage)
      || origin.localStorage.length > MAX_LOCAL_STORAGE) {
      fail('browser_kernel_session_state_invalid', 'origin state is outside the capsule authority');
    }
    const names = new Set();
    const localStorage = origin.localStorage.map((item, itemIndex) => {
      exact(item, ['name', 'value'], `origins[${index}].localStorage[${itemIndex}]`);
      if (typeof item.name !== 'string' || typeof item.value !== 'string'
        || item.name.length > 1024 || item.value.length > 8192 || names.has(item.name)
        || /\u0000/u.test(item.name) || /\u0000/u.test(item.value)) {
        fail('browser_kernel_session_state_invalid', 'local storage state is invalid');
      }
      names.add(item.name);
      return Object.freeze({ name: item.name, value: item.value });
    });
    return Object.freeze({ origin: origin.origin, localStorage: Object.freeze(localStorage) });
  });
  if (new Set(checkedOrigins.map(item => item.origin)).size !== checkedOrigins.length) {
    fail('browser_kernel_session_state_invalid', 'storage origins are duplicated');
  }
  return Object.freeze({
    schema: BROWSER_KERNEL_STORAGE_STATE_SCHEMA,
    cookies: Object.freeze(checkedCookies),
    origins: Object.freeze(checkedOrigins),
  });
}

export function validateBrowserKernelStorageState(value, { allowedOrigins } = {}) {
  return storageState(value, { allowedOrigins: origins(allowedOrigins) });
}

function capsule(value) {
  canonicalJson(value, { maxDepth: 8, maxNodes: 128, maxBytes: 180 * 1024 });
  exact(value, ['schema', 'context', 'crypto'], 'session capsule');
  if (value.schema !== BROWSER_KERNEL_SESSION_CAPSULE_SCHEMA) {
    fail('browser_kernel_session_capsule_invalid', 'session capsule schema is invalid');
  }
  return Object.freeze({
    schema: value.schema,
    context: context(value.context),
    crypto: validateCheckpointSealedRecord(value.crypto),
  });
}

function aad(value) {
  return Buffer.concat([AAD_DOMAIN, Buffer.from(canonicalJson(value), 'utf8')]);
}

function same(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

export function createBrowserKernelSessionContext(input, {
  keyring, allowedOrigins,
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const allowed = origins(allowedOrigins);
  return context({
    ...input,
    schema: BROWSER_KERNEL_SESSION_CONTEXT_SCHEMA,
    allowedOriginsSha256: allowedOriginsSha256(allowed),
    custodyClass: custody.custodyClass,
    custodySecurityEpoch: custody.custodySecurityEpoch,
    keyIdSha256: sha256(custody.currentKeyId()),
    browserAuthority: false,
  });
}

export function sealBrowserKernelSessionCapsule({
  context: contextInput, state, keyring, allowedOrigins, expectedHighWater = null,
  nowMs = Date.now(),
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const checkedContext = context(contextInput);
  const allowed = origins(allowedOrigins);
  if (checkedContext.allowedOriginsSha256 !== allowedOriginsSha256(allowed)
    || checkedContext.custodyClass !== custody.custodyClass
    || checkedContext.custodySecurityEpoch !== custody.custodySecurityEpoch
    || checkedContext.keyIdSha256 !== sha256(custody.currentKeyId())
    || !Number.isSafeInteger(nowMs) || nowMs < checkedContext.issuedAtMs
    || nowMs >= checkedContext.expiresAtMs) {
    fail('browser_kernel_session_capsule_binding_invalid', 'capsule seal binding is invalid');
  }
  const checkedState = storageState(state, { allowedOrigins: allowed });
  const plaintext = Buffer.from(canonicalJson(checkedState), 'utf8');
  let sealed;
  try {
    sealed = capsule({
      schema: BROWSER_KERNEL_SESSION_CAPSULE_SCHEMA,
      context: checkedContext,
      crypto: custody.seal({
        purpose: BROWSER_KERNEL_SESSION_CAPSULE_PURPOSE,
        aad: aad(checkedContext),
        bytes: plaintext,
      }),
    });
  } finally {
    plaintext.fill(0);
  }
  const capsuleSha256 = sha256(canonicalJson(sealed));
  const next = {
    scope: checkedContext.flowId,
    sessionGeneration: checkedContext.sessionGeneration,
    checkpointEpoch: checkedContext.checkpointEpoch,
    capsuleSha256,
  };
  if (custody.advanceHighWater(expectedHighWater, next) !== true) {
    fail('browser_kernel_session_capsule_high_water_race', 'capsule high-water advance was refused');
  }
  return Object.freeze({ capsule: sealed, capsuleSha256 });
}

export function claimBrowserKernelSessionCapsule({
  capsule: capsuleInput, keyring, expectedContext, allowedOrigins, nowMs = Date.now(),
} = {}) {
  const custody = validateCheckpointKeyring(keyring);
  const checkedCapsule = capsule(capsuleInput);
  const checkedExpected = context(expectedContext);
  const allowed = origins(allowedOrigins);
  if (!same(checkedCapsule.context, checkedExpected)
    || checkedExpected.allowedOriginsSha256 !== allowedOriginsSha256(allowed)
    || !Number.isSafeInteger(nowMs) || nowMs < checkedExpected.issuedAtMs
    || nowMs >= checkedExpected.expiresAtMs) {
    fail('browser_kernel_session_capsule_binding_invalid', 'capsule claim binding is invalid');
  }
  const capsuleSha256 = sha256(canonicalJson(checkedCapsule));
  const current = {
    scope: checkedExpected.flowId,
    sessionGeneration: checkedExpected.sessionGeneration,
    checkpointEpoch: checkedExpected.checkpointEpoch,
    capsuleSha256,
  };
  if (!same(custody.readHighWater(checkedExpected.flowId), current)) {
    fail('browser_kernel_session_capsule_stale', 'capsule is stale, replayed, or not current');
  }
  const plaintext = custody.open({
    purpose: BROWSER_KERNEL_SESSION_CAPSULE_PURPOSE,
    aad: aad(checkedCapsule.context),
    record: checkedCapsule.crypto,
  });
  try {
    let decoded;
    try { decoded = JSON.parse(plaintext.toString('utf8')); } catch {
      fail('browser_kernel_session_capsule_plaintext_invalid', 'capsule plaintext is invalid');
    }
    const state = storageState(decoded, { allowedOrigins: allowed });
    if (canonicalJson(state) !== plaintext.toString('utf8')) {
      fail('browser_kernel_session_capsule_plaintext_invalid', 'capsule plaintext is not canonical');
    }
    const claimed = {
      ...current,
      sessionGeneration: current.sessionGeneration + 1,
      checkpointEpoch: current.checkpointEpoch + 1,
    };
    if (custody.advanceHighWater(current, claimed) !== true) {
      fail('browser_kernel_session_capsule_high_water_race', 'capsule restore claim was refused');
    }
    return Object.freeze({
      schema: 'apc-browser-kernel-session-claim.v1',
      capsuleSha256,
      sessionGeneration: claimed.sessionGeneration,
      checkpointEpoch: claimed.checkpointEpoch,
      state,
      automaticRedispatch: false,
      browserAuthority: false,
    });
  } finally {
    plaintext.fill(0);
  }
}

export function browserKernelSessionCapsuleVersion() {
  return 'b3-browser-kernel-session-capsule-v1';
}
