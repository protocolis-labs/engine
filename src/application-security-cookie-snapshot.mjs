const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/u;
const COOKIE_VALUE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/u;
const FORBIDDEN_FIELD_BYTES = /[\u0000\r\n]/u;
const PARTITION_EXTENSION = /^\s*(?:partitioned|chips)(?:\s|=|;|$)/iu;
const MAX_COOKIE_COUNT = 128;
const MAX_COOKIE_PAIR_BYTES = 4_096;
const MAX_COOKIE_HEADER_BYTES = 8_192;

export class ApplicationSecurityCookieSnapshotError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityCookieSnapshotError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationSecurityCookieSnapshotError(code, message);
}

function checkedTarget(target) {
  if (!(typeof target === 'string' || target instanceof URL)) {
    fail(
      'application_security_cookie_snapshot_input_invalid',
      'application security cookie snapshot requires one HTTP request target',
    );
  }
  let parsed;
  try {
    parsed = new URL(target);
  } catch {
    fail(
      'application_security_cookie_snapshot_input_invalid',
      'application security cookie snapshot target is invalid',
    );
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    fail(
      'application_security_cookie_snapshot_input_invalid',
      'application security cookie snapshot target must be an authority-free HTTP URL',
    );
  }
  return target;
}

function checkedRequiredNames(input) {
  if (!Array.isArray(input) || input.length > 64
    || input.some(name => typeof name !== 'string' || !COOKIE_NAME.test(name))) {
    fail(
      'application_security_cookie_snapshot_input_invalid',
      'required script-visible cookie names are invalid or exceed their bound',
    );
  }
  return [...new Set(input)].sort();
}

function activePartitionMarker(cookie) {
  let extensions;
  let ownKeys;
  try {
    extensions = cookie.extensions;
    ownKeys = Object.keys(cookie);
  } catch {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      'application security cookie state contains an unreadable cookie',
    );
  }
  if (extensions !== null && extensions !== undefined) {
    if (!Array.isArray(extensions) || extensions.some(value => typeof value !== 'string')) {
      fail(
        'application_security_cookie_snapshot_state_invalid',
        'application security cookie extensions have an invalid shape',
      );
    }
    if (extensions.some(value => PARTITION_EXTENSION.test(value))) return true;
  }
  if (ownKeys.some((key) => {
    if (!/^(?:partitioned|partitionkey|chips)$/iu.test(key)) return false;
    let value;
    try {
      value = cookie[key];
    } catch {
      fail(
        'application_security_cookie_snapshot_state_invalid',
        'application security cookie state contains an unreadable partition marker',
      );
    }
    return value !== false && value !== null && value !== undefined;
  })) return true;
  for (const key of ['partitioned', 'partitionKey', 'chips']) {
    let present;
    let value;
    try {
      present = key in cookie;
      if (!present) continue;
      value = cookie[key];
    } catch {
      fail(
        'application_security_cookie_snapshot_state_invalid',
        'application security cookie state contains an unreadable partition marker',
      );
    }
    if (value !== false && value !== null && value !== undefined) return true;
  }
  return false;
}

function checkedCookie(cookie, index) {
  if (!cookie || typeof cookie !== 'object') {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      `application security cookie ${index} is not serializable`,
    );
  }
  let serialize;
  try {
    serialize = cookie.cookieString;
  } catch {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      `application security cookie ${index} is not serializable`,
    );
  }
  if (typeof serialize !== 'function') {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      `application security cookie ${index} is not serializable`,
    );
  }
  if (activePartitionMarker(cookie)) {
    fail(
      'application_security_cookie_snapshot_partitioned_refused',
      'partitioned cookie state is not modeled by the ambient transport proof',
    );
  }
  let pair;
  let key;
  let value;
  let httpOnly;
  try {
    pair = serialize.call(cookie);
    key = cookie.key;
    value = cookie.value;
    httpOnly = cookie.httpOnly;
  } catch {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      `application security cookie ${index} could not be serialized`,
    );
  }
  if (typeof pair !== 'string' || pair.length < 1
    || typeof key !== 'string' || typeof value !== 'string'
    || !COOKIE_NAME.test(key) || !COOKIE_VALUE.test(value)
    || typeof httpOnly !== 'boolean' || pair !== `${key}=${value}`
    || FORBIDDEN_FIELD_BYTES.test(pair) || FORBIDDEN_FIELD_BYTES.test(key)
    || FORBIDDEN_FIELD_BYTES.test(value)) {
    fail(
      'application_security_cookie_snapshot_field_invalid',
      `application security cookie ${index} is not a bounded HTTP field pair`,
    );
  }
  const pairByteLength = Buffer.byteLength(pair, 'utf8');
  if (pairByteLength > MAX_COOKIE_PAIR_BYTES) {
    fail(
      'application_security_cookie_snapshot_pair_budget_exceeded',
      `application security cookie ${index} exceeds the cookie-pair byte budget`,
    );
  }
  return {
    pair,
    pairByteLength,
    key,
    value,
    scriptVisible: httpOnly !== true,
  };
}

class ApplicationSecurityCookieSnapshot {
  #ambientCookieHeader;
  #echoes;
  #ownedBuffers;
  #destroyed = false;

  constructor({ ambientCookieHeader, echoes, metadata }) {
    this.#ambientCookieHeader = ambientCookieHeader;
    this.#echoes = echoes;
    this.#ownedBuffers = [ambientCookieHeader, ...echoes.values()];
    Object.defineProperty(this, 'metadata', {
      configurable: false,
      enumerable: true,
      value: metadata,
      writable: false,
    });
    Object.freeze(this);
  }

  borrowAmbientCookieHeaderBuffer() {
    this.#requireLive();
    return this.#ambientCookieHeader;
  }

  borrowScriptVisibleCookieEchoBuffer(name) {
    this.#requireLive();
    if (!this.#echoes.has(name)) {
      fail(
        'application_security_cookie_snapshot_echo_not_requested',
        'script-visible cookie echo was not requested by this snapshot',
      );
    }
    return this.#echoes.get(name);
  }

  destroy() {
    if (this.#destroyed) return;
    this.#destroyed = true;
    for (const buffer of this.#ownedBuffers) buffer.fill(0);
  }

  toJSON() {
    return this.metadata;
  }

  [Symbol.for('nodejs.util.inspect.custom')]() {
    return { applicationSecurityCookieSnapshot: this.metadata };
  }

  #requireLive() {
    if (this.#destroyed) {
      fail(
        'application_security_cookie_snapshot_destroyed',
        'application security cookie snapshot has been destroyed',
      );
    }
  }
}

export async function captureApplicationSecurityCookieSnapshot({
  jar,
  target,
  requiredScriptVisibleCookieNames = [],
} = {}) {
  const checked = checkedTarget(target);
  const requiredNames = checkedRequiredNames(requiredScriptVisibleCookieNames);
  let getCookies;
  try {
    getCookies = jar?.getCookies;
  } catch {
    getCookies = null;
  }
  if (typeof getCookies !== 'function') {
    fail(
      'application_security_cookie_snapshot_input_invalid',
      'application security cookie snapshot requires one cookie-jar reader',
    );
  }

  let cookies;
  try {
    cookies = await getCookies.call(jar, checked, {
      http: true,
      sameSiteContext: 'strict',
      sort: true,
    });
  } catch {
    fail(
      'application_security_cookie_snapshot_read_failed',
      'application security cookie state could not be read',
    );
  }
  if (!Array.isArray(cookies)) {
    fail(
      'application_security_cookie_snapshot_state_invalid',
      'application security cookie store returned an invalid snapshot',
    );
  }
  if (cookies.length === 0) {
    fail(
      'application_security_cookie_snapshot_empty',
      'ambient cookie transport requires at least one selected cookie',
    );
  }
  if (cookies.length > MAX_COOKIE_COUNT) {
    fail(
      'application_security_cookie_snapshot_count_exceeded',
      'ambient cookie transport exceeds the selected-cookie count budget',
    );
  }

  const selected = cookies.map(checkedCookie);
  const headerByteLength = selected.reduce(
    (total, cookie) => total + cookie.pairByteLength,
    Math.max(0, selected.length - 1) * 2,
  );
  if (headerByteLength > MAX_COOKIE_HEADER_BYTES) {
    fail(
      'application_security_cookie_snapshot_header_budget_exceeded',
      'ambient Cookie header exceeds its combined byte budget',
    );
  }

  const echoSources = new Map();
  for (const name of requiredNames) {
    const matches = selected.filter(cookie => cookie.scriptVisible && cookie.key === name);
    if (matches.length === 0) {
      fail(
        'application_security_cookie_snapshot_echo_missing',
        `required script-visible cookie ${name} is unavailable for the exact target`,
      );
    }
    if (matches.length !== 1) {
      fail(
        'application_security_cookie_snapshot_echo_ambiguous',
        `required script-visible cookie ${name} is ambiguous for the exact target`,
      );
    }
    echoSources.set(name, matches[0].value);
  }

  const ownedBuffers = [];
  try {
    const ambientCookieHeader = Buffer.alloc(headerByteLength);
    ownedBuffers.push(ambientCookieHeader);
    let offset = 0;
    for (const [index, cookie] of selected.entries()) {
      if (index > 0) offset += ambientCookieHeader.write('; ', offset, 2, 'utf8');
      offset += ambientCookieHeader.write(
        cookie.pair,
        offset,
        cookie.pairByteLength,
        'utf8',
      );
    }
    if (offset !== headerByteLength) {
      fail(
        'application_security_cookie_snapshot_state_invalid',
        'ambient Cookie header serialization did not preserve the selected pairs',
      );
    }
    const echoes = new Map();
    for (const [name, value] of echoSources) {
      const bytes = Buffer.from(value, 'utf8');
      ownedBuffers.push(bytes);
      echoes.set(name, bytes);
    }
    const metadata = Object.freeze({
      schema: 'apc-application-security-cookie-snapshot-metadata.v1',
      status: 'ready',
      selection: Object.freeze({
        http: true,
        sameSiteContext: 'strict',
        sort: true,
      }),
      cookieStoreReads: 1,
      cookieCount: selected.length,
      cookieHeaderByteLength: headerByteLength,
      maximumCookiePairByteLength: Math.max(...selected.map(cookie => cookie.pairByteLength)),
      requiredScriptVisibleCookieNames: Object.freeze([...requiredNames]),
      scriptVisibleCookieEchoCount: requiredNames.length,
      partitionedCookieStatePresent: false,
      authorityValuesPresent: false,
      authorityDigestsPresent: false,
      targetRequests: 0,
      materializationAuthority: false,
      dispatchAuthority: false,
    });
    return new ApplicationSecurityCookieSnapshot({ ambientCookieHeader, echoes, metadata });
  } catch (error) {
    for (const buffer of ownedBuffers) buffer.fill(0);
    throw error;
  }
}
