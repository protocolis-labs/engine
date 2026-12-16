import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import { types } from 'node:util';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

import { parse as parseJavaScript } from '@babel/parser';
import { Parser } from 'htmlparser2';
import { Cookie, CookieJar, MemoryCookieStore } from 'tough-cookie';
import { Agent, request } from 'undici';

import { requestTransportHeaders } from './request-transport-headers.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { isApplicationMitigationChallenge } from './application-response-challenge.mjs';
import { compileAuthenticationFailureObservation, snapshotAuthenticationFailureObservation } from './authentication-failure-observation.mjs';
import { emptyAuthenticationSourceAnalysis } from './authentication-response-assessment.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
  compileAuthenticatedSessionTransportCapability,
  deriveAuthenticatedSessionTransportScopeId,
} from './authenticated-session-transport-capability.mjs';
import { createCredentialFreeMediatedSession } from './mediated-session.mjs';
import {
  compileMetadataFactorConsumers,
  compileMetadataFactorProducers,
  compileResponseDerivedFormContinuations,
  compileResponseFormReturnConsumers,
  compileResponseFormReturnProducers,
} from './auth-response-continuation.mjs';
import {
  compileApplicationSecurityBindingReceipt,
  validateApplicationSecurityBindingReceipt,
} from './application-security-materialization.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import { captureApplicationSecurityCookieSnapshot } from './application-security-cookie-snapshot.mjs';
import {
  compileApplicationSecurityMaterialEpoch,
  compileApplicationSecurityMaterialSetAttestation,
  compileApplicationSecurityMaterializationCommitment,
  deriveApplicationSecurityCustodyKey,
  extractSessionDocumentToken,
  validateApplicationSecurityMaterialSetAttestation,
  validateApplicationSecurityMaterializationCommitment,
} from './application-security-lease.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const CONTINUATION_NAMES = new Set(['samlresponse', 'relaystate', 'wresult', 'wctx', 'wa']);
const USERNAME_NAMES = new Set(['email', 'login', 'loginid', 'user', 'userid', 'username', 'usernamedisplay']);
const MAX_AUTH_BODY_BYTES = 2 * 1024 * 1024;
const MAX_AUTH_STEPS = 24;
const MAX_REDIRECTS_PER_REQUEST = 8;
const MAX_HTML_TOKENS = 20_000;
const MAX_INLINE_AUTH_SCRIPT_BYTES = 128 * 1024;
const MAX_STATIC_SCRIPT_STATEMENTS = 256;
const MAX_AUTH_SPA_SCRIPTS = 8;
const MAX_AUTH_SPA_SCRIPT_BYTES = 2 * 1024 * 1024;
const MAX_AUTH_SPA_AST_NODES = 500_000;
const MAX_AUTH_SPA_DYNAMIC_SCRIPTS = 8;
const MAX_AUTH_INLINE_SCRIPTS = 16;
const MAX_AUTH_INLINE_SCRIPT_BYTES = 256 * 1024;
const MAX_COMPILED_JSON_CONTINUATIONS = 4;
const MAX_COMPILED_JSON_VALUE_BYTES = 8 * 1024;
const MAX_COMPILED_AUTH_RESPONSE_BYTES = 64 * 1024;
const MAX_ACTION_BODY_BYTES = 64 * 1024;
const MAX_ACTION_RESPONSE_BYTES = 64 * 1024;
const MAX_AUTHENTICATED_DISPATCH_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_CONDITIONAL_VALIDATOR_BYTES = 1_024;
const WARM_RESPONSE_HEADERS = [
  'cache-control', 'content-type', 'etag', 'last-modified', 'location', 'vary',
];
const AUTHENTICATED_AMBIENT_COOKIE_CAPABILITIES = Object.freeze([
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.APPLICATION_SECURITY,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.PUBLIC_OMIT_LIFECYCLE,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
]);
const FORBIDDEN_APPLICATION_CALLER_HEADER = /^(?:authorization|connection|cookie|host|proxy-authorization|proxy-connection|transfer-encoding|x-api-key)$/iu;
const STATIC_SCRIPT_REDIRECTS = [
  /(?:window\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]/giu,
  /(?:window\.)?location\.(?:assign|replace)\(\s*['"]([^'"]+)['"]\s*\)/giu,
];

const sha256 = value => createHash('sha256').update(value).digest('hex');
const normalizedName = value => String(value ?? '').toLowerCase().replace(/[^a-z0-9]/gu, '');
const UNKNOWN_STATIC_VALUE = Symbol('unknown-static-value');
const authenticatedSessionCheckpointOwnerCapabilities = new WeakMap();
const authenticatedSessionCheckpointOwnerCapabilityBySession = new WeakMap();
const authenticatedSessionAwaitedCookieCaptureCapabilities = new WeakMap();
const authenticatedSessionAwaitedCookieCaptureCapabilityByProvider = new WeakMap();
const authenticatedSessionAwaitedCookieCaptureDispatches = new WeakMap();
const authenticatedSessionAwaitedCheckpointHolds = new WeakSet();
const authenticatedSessionResponseCheckpointHandlers = new WeakMap();
const authenticatedSessionProviderAwaitedDispatches = new WeakMap();
const authenticatedSessionProviderOwnedCloses = new WeakMap();
const authenticatedMediatedSessionOwnedDispatches = new WeakMap();
const authenticatedMediatedSessionOwnedSourceEffectDispatches = new WeakMap();
const authenticatedMediatedSessionOwnedCloses = new WeakMap();
const rendererlessSourceEffectGuards = new WeakMap();
// Error identity, never an error code or a public property, proves that native
// request admission failed before receiving any response/ingesting cookies.
const authenticatedSourceEffectPreResponseFailures = new WeakMap();
const AUTHENTICATED_SESSION_INTERNAL_SOURCE_EFFECT_GUARD = Symbol(
  'authenticated-session-internal-source-effect-guard',
);
const AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE = Symbol(
  'authenticated-session-response-checkpoint-failure',
);
const AUTHENTICATED_SESSION_RESPONSE_RELEASE = Symbol(
  'authenticated-session-response-release',
);
// These symbols are intentionally module-private: only the authenticated
// provider can turn an owner-installed awaited handler into a raw transport
// checkpoint. Public request options cannot select this path.
const AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT = Symbol(
  'authenticated-session-internal-response-checkpoint',
);
const AUTHENTICATED_SESSION_INTERNAL_AWAITED_RESPONSE_CHECKPOINT = Symbol(
  'authenticated-session-internal-awaited-response-checkpoint',
);
const AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT_ASSERTION = Symbol(
  'authenticated-session-internal-response-checkpoint-assertion',
);

function checkedAuthenticatedSessionResponseCheckpointHooks(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort())
      !== canonicalJson(['failClosed', 'responseCheckpoint', 'responseRelease'])
    || typeof value.responseCheckpoint !== 'function'
    || typeof value.responseRelease !== 'function'
    || typeof value.failClosed !== 'function') {
    throw new WebAuthError(
      'auth_session_response_checkpoint_handler_invalid',
      'authenticated-session response checkpoint owner returned invalid request hooks',
    );
  }
  return value;
}

function snapshotAwaitedAuthenticatedSessionResponseCheckpointHooks(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort())
      !== canonicalJson(['failClosed', 'responseCheckpoint', 'responseRelease'])) {
    throw new WebAuthError(
      'auth_session_response_checkpoint_handler_invalid',
      'authenticated-session response checkpoint owner returned invalid request hooks',
    );
  }
  const snapshot = {};
  for (const name of ['responseCheckpoint', 'responseRelease', 'failClosed']) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true
      || typeof descriptor.value !== 'function') {
      throw new WebAuthError(
        'auth_session_response_checkpoint_handler_invalid',
        'awaited authenticated-session response checkpoint hooks must be inert functions',
      );
    }
    Object.defineProperty(snapshot, name, {
      value: descriptor.value,
      enumerable: true,
    });
  }
  return Object.freeze(snapshot);
}

function markAuthenticatedSessionResponseCheckpointFailure(error) {
  const failure = error instanceof Error
    ? error
    : new WebAuthError(
      'auth_session_response_checkpoint_failed',
      'authenticated-session response checkpoint failed safely',
    );
  try {
    Object.defineProperty(failure, AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE, {
      value: true,
      enumerable: false,
    });
    if (failure[AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE] === true) {
      return failure;
    }
  } catch {}
  const wrapped = new WebAuthError(
    typeof failure?.code === 'string'
      ? failure.code : 'auth_session_response_checkpoint_failed',
    'authenticated-session response checkpoint failed safely',
  );
  Object.defineProperty(wrapped, AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE, {
    value: true,
    enumerable: false,
  });
  Object.defineProperty(wrapped, 'cause', {
    value: failure,
    enumerable: false,
  });
  return wrapped;
}

function validatedApplicationHeaders(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length > 32) {
    throw new WebAuthError(
      'auth_application_headers_invalid',
      'application action headers are invalid',
    );
  }
  const result = {};
  for (const [name, headerValue] of Object.entries(value)) {
    const normalized = name.toLowerCase();
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(normalized)
      || FORBIDDEN_APPLICATION_CALLER_HEADER.test(normalized)
      || typeof headerValue !== 'string'
      || Buffer.byteLength(headerValue, 'utf8') > 8_192
      || /[\r\n]/u.test(headerValue) || Object.hasOwn(result, normalized)) {
      throw new WebAuthError(
        'auth_application_headers_invalid',
        'application action headers contain an invalid, duplicate, or authority-bearing field',
      );
    }
    result[normalized] = headerValue;
  }
  return result;
}

const SOURCE_EFFECT_REQUEST_KEYS = Object.freeze([
  'method', 'url', 'headers', 'body', 'bodySha256', 'bodyBytes',
  'credentialsMode', 'maxResponseBytes',
]);

function ownInertSourceEffectField(value, name) {
  const descriptor = Object.getOwnPropertyDescriptor(value, name);
  if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request must contain inert exact fields');
  }
  return descriptor.value;
}

function snapshotSourceEffectHeaders(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request headers must be inert public data');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length > 32 || keys.some(key => typeof key !== 'string')) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request headers are invalid');
  }
  const copy = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request headers must not contain accessors');
    }
    Object.defineProperty(copy, key, { value: descriptor.value, enumerable: true });
  }
  return Object.freeze(validatedApplicationHeaders(copy));
}

function snapshotAuthenticatedSourceEffectRequest(owner, value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request must be inert exact data');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== SOURCE_EFFECT_REQUEST_KEYS.length
    || keys.some(key => typeof key !== 'string' || !SOURCE_EFFECT_REQUEST_KEYS.includes(key))) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request fields are invalid');
  }
  const method = ownInertSourceEffectField(value, 'method');
  const input = ownInertSourceEffectField(value, 'url');
  const headers = snapshotSourceEffectHeaders(ownInertSourceEffectField(value, 'headers'));
  const body = ownInertSourceEffectField(value, 'body');
  const bodySha256 = ownInertSourceEffectField(value, 'bodySha256');
  const bodyBytes = ownInertSourceEffectField(value, 'bodyBytes');
  const credentialsMode = ownInertSourceEffectField(value, 'credentialsMode');
  const maxResponseBytes = ownInertSourceEffectField(value, 'maxResponseBytes');
  if (!/^[A-Z]+$/u.test(method ?? '') || ['GET', 'HEAD'].includes(method)
    || typeof input !== 'string' || !['include', 'same-origin'].includes(credentialsMode)
    || !Number.isInteger(maxResponseBytes) || maxResponseBytes <= 0
    || maxResponseBytes > MAX_AUTHENTICATED_DISPATCH_RESPONSE_BYTES
    || (body !== null && typeof body !== 'string')) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request is invalid');
  }
  const target = owner.session.validate(input);
  if (target.origin !== owner.origin || target.href !== input) {
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request must use one canonical same-origin URL');
  }
  const ownedBody = body === null ? null : Buffer.from(body, 'utf8');
  if (ownedBody?.length > MAX_ACTION_BODY_BYTES || bodyBytes !== (ownedBody?.length ?? 0)
    || !/^[a-f0-9]{64}$/u.test(bodySha256 ?? '')
    || bodySha256 !== sha256(ownedBody ?? Buffer.alloc(0))) {
    ownedBody?.fill(0);
    throw new WebAuthError('auth_source_effect_request_invalid', 'source effect request body commitment is invalid');
  }
  return Object.freeze({
    method,
    url: target.href,
    headers,
    body: ownedBody,
    bodySha256,
    bodyBytes,
    credentialsMode,
    maxResponseBytes,
    headersJson: canonicalJson(headers),
  });
}

function sourceEffectRequestsEqual(left, right) {
  return left.method === right.method && left.url === right.url
    && left.headersJson === right.headersJson && left.bodySha256 === right.bodySha256
    && left.bodyBytes === right.bodyBytes && left.credentialsMode === right.credentialsMode
    && left.maxResponseBytes === right.maxResponseBytes;
}

function copiedAuthenticatedSourceEffectResponse(value, maximumResponseBytes) {
  if (!value || typeof value !== 'object' || !Number.isInteger(value.status)
    || value.status < 100 || value.status > 599 || typeof value.url !== 'string'
    || !(value.redirect === null || typeof value.redirect === 'string')
    || !Buffer.isBuffer(value.body) || value.body.length > maximumResponseBytes) {
    throw new WebAuthError('auth_source_effect_response_invalid', 'source effect dispatch returned an invalid response');
  }
  const body = Buffer.from(value.body);
  const headers = {};
  if (typeof value.headers?.['content-type'] === 'string') headers['content-type'] = value.headers['content-type'];
  if (typeof value.headers?.location === 'string') headers.location = value.headers.location;
  if (isApplicationMitigationChallenge(value.headers)) headers['cf-mitigated'] = 'challenge';
  return Object.freeze({
    status: value.status,
    url: value.url,
    headers: Object.freeze(headers),
    redirect: value.redirect,
    body,
    bodySha256: sha256(body),
    decodedBytes: body.length,
  });
}

function updatePrivateHmacField(hmac, value) {
  const bytes = Buffer.isBuffer(value)
    ? Buffer.from(value)
    : Buffer.from(String(value ?? ''), 'utf8');
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(bytes.length);
  try {
    hmac.update(length);
    hmac.update(bytes);
  } finally {
    length.fill(0);
    bytes.fill(0);
  }
}

function boundedConditionalValidator(value, name) {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string' || value.length === 0
    || Buffer.byteLength(value, 'utf8') > MAX_CONDITIONAL_VALIDATOR_BYTES
    || /[\r\n]/u.test(value)) {
    throw new WebAuthError('auth_conditional_validator_invalid', `${name} validator is invalid`);
  }
  return value;
}

function sanitizedWarmResponseHeaders(headers) {
  const result = {};
  for (const name of WARM_RESPONSE_HEADERS) {
    const value = headers?.[name];
    if (typeof value === 'string' && !/[\r\n]/u.test(value)
      && Buffer.byteLength(value, 'utf8') <= 4_096) result[name] = value;
  }
  if (isApplicationMitigationChallenge(headers)) result['cf-mitigated'] = 'challenge';
  return result;
}

function memberPath(node) {
  if (!node) return null;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'Identifier') return node.name;
  if (node.type !== 'MemberExpression' || node.computed) return null;
  const object = memberPath(node.object);
  const property = node.property?.type === 'Identifier' ? node.property.name : null;
  return object && property ? `${object}.${property}` : null;
}

function evaluateStaticExpression(node, environment) {
  if (!node) return UNKNOWN_STATIC_VALUE;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'NumericLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0]?.value?.cooked ?? '';
  if (node.type === 'Identifier') return environment.has(node.name) ? environment.get(node.name) : UNKNOWN_STATIC_VALUE;
  const path = memberPath(node);
  if (path === 'window.location.hash' || path === 'location.hash') return '';
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluateStaticExpression(node.left, environment);
    const right = evaluateStaticExpression(node.right, environment);
    return typeof left === 'string' && typeof right === 'string' ? left + right : UNKNOWN_STATIC_VALUE;
  }
  if (node.type === 'CallExpression' && node.arguments.length <= 2 && node.callee.type === 'MemberExpression') {
    const receiver = evaluateStaticExpression(node.callee.object, environment);
    const method = node.callee.computed ? null : node.callee.property?.name;
    const args = node.arguments.map(argument => evaluateStaticExpression(argument, environment));
    if (typeof receiver === 'string' && ['slice', 'substring'].includes(method) && args.every(value => Number.isInteger(value))) {
      return receiver[method](...args);
    }
  }
  return UNKNOWN_STATIC_VALUE;
}

function evaluateStaticTruth(node, environment) {
  const value = evaluateStaticExpression(node, environment);
  if (value !== UNKNOWN_STATIC_VALUE) return Boolean(value);
  if (node?.type === 'UnaryExpression' && node.operator === '!') {
    const argument = evaluateStaticTruth(node.argument, environment);
    return argument === UNKNOWN_STATIC_VALUE ? UNKNOWN_STATIC_VALUE : !argument;
  }
  return UNKNOWN_STATIC_VALUE;
}

function extractParsedScriptRedirects(source) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'script' });
  } catch {
    return [];
  }
  const environment = new Map();
  const redirects = [];
  let statements = 0;
  let exhausted = false;
  const visit = statement => {
    if (exhausted) return;
    statements += 1;
    if (statements > MAX_STATIC_SCRIPT_STATEMENTS) {
      exhausted = true;
      return;
    }
    if (statement.type === 'BlockStatement') {
      for (const child of statement.body) visit(child);
      return;
    }
    if (statement.type === 'VariableDeclaration') {
      for (const declaration of statement.declarations) {
        if (declaration.id.type !== 'Identifier') continue;
        const value = evaluateStaticExpression(declaration.init, environment);
        if (value !== UNKNOWN_STATIC_VALUE) environment.set(declaration.id.name, value);
      }
      return;
    }
    if (statement.type === 'IfStatement') {
      const truth = evaluateStaticTruth(statement.test, environment);
      if (truth === true) visit(statement.consequent);
      else if (truth === false && statement.alternate) visit(statement.alternate);
      return;
    }
    if (statement.type !== 'ExpressionStatement') return;
    const expression = statement.expression;
    if (expression.type === 'AssignmentExpression' && expression.operator === '=') {
      const value = evaluateStaticExpression(expression.right, environment);
      if (expression.left.type === 'Identifier') {
        if (value !== UNKNOWN_STATIC_VALUE) environment.set(expression.left.name, value);
        else environment.delete(expression.left.name);
        return;
      }
      const destination = memberPath(expression.left);
      if (typeof value === 'string' && ['window.location', 'window.location.href', 'location.href'].includes(destination)) {
        redirects.push(value);
      }
      return;
    }
    if (expression.type !== 'CallExpression' || expression.arguments.length !== 1) return;
    const destination = memberPath(expression.callee);
    if (!['window.location.assign', 'window.location.replace', 'location.assign', 'location.replace'].includes(destination)) return;
    const value = evaluateStaticExpression(expression.arguments[0], environment);
    if (typeof value === 'string') redirects.push(value);
  };
  for (const statement of ast.program.body) visit(statement);
  return exhausted ? [] : redirects;
}

export class WebAuthError extends Error {
  constructor(code, message, { retryable = false, diagnostic = null, ambiguous = false,
    authenticationFailureObservation = null } = {}) {
    super(message);
    this.name = 'WebAuthError';
    this.code = code;
    this.retryable = retryable;
    this.ambiguous = ambiguous;
    if (diagnostic) this.diagnostic = diagnostic;
    const observation = snapshotAuthenticationFailureObservation(authenticationFailureObservation);
    if (observation) Object.defineProperty(this, 'authenticationFailureObservation', { value: observation, enumerable: true });
  }
}

function canonicalUrl(input, { allowLoopbackHttp = false } = {}) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new WebAuthError('auth_url_invalid', 'authentication URL is invalid');
  }
  const allowedHttp = allowLoopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !allowedHttp) {
    throw new WebAuthError('auth_transport_forbidden', 'authentication requires HTTPS except on numeric-loopback conformance origins');
  }
  if (url.username || url.password) throw new WebAuthError('auth_url_invalid', 'URL userinfo is forbidden');
  url.hash = '';
  return url;
}

function safeTraceUrl(input) {
  const url = new URL(input);
  return `${url.origin}${url.pathname || '/'}`;
}

function boundedDecode(bytes, encoding, limit) {
  const options = { maxOutputLength: limit };
  try {
    if (!encoding || encoding === 'identity') return bytes;
    if (encoding === 'gzip') return gunzipSync(bytes, options);
    if (encoding === 'deflate') return inflateSync(bytes, options);
    if (encoding === 'br') return brotliDecompressSync(bytes, options);
  } catch (error) {
    throw new WebAuthError(
      error?.code === 'ERR_BUFFER_TOO_LARGE' ? 'auth_body_too_large' : 'auth_decode_failed',
      'authentication response decoding failed',
    );
  }
  throw new WebAuthError('auth_encoding_unsupported', 'authentication response encoding is unsupported');
}

function setCookieValues(headers) {
  const value = headers['set-cookie'];
  if (Array.isArray(value)) return value;
  return typeof value === 'string' ? [value] : [];
}

function validatedLiveSetCookieValues(headers, { ambiguous = false } = {}) {
  const values = setCookieValues(headers);
  for (const value of values) {
    let cookie;
    try {
      cookie = typeof value === 'string' ? Cookie.parse(value, { loose: false }) : null;
    } catch {}
    const key = cookie?.key?.toLowerCase() ?? '';
    const attributes = typeof value === 'string'
      ? value.split(';').slice(1).map(part => part.split('=', 1)[0].trim().toLowerCase())
      : [];
    const invalidSecurePrefix = key.startsWith('__secure-') && cookie?.secure !== true;
    const invalidHostPrefix = key.startsWith('__host-')
      && (cookie?.secure !== true || cookie?.path !== '/' || attributes.includes('domain'));
    const invalidSameSiteNone = cookie?.sameSite?.toLowerCase() === 'none'
      && cookie.secure !== true;
    if (!cookie || invalidSecurePrefix || invalidHostPrefix || invalidSameSiteNone) {
      throw new WebAuthError(
        'auth_cookie_invalid',
        'authentication response supplied an invalid cookie',
        { ambiguous },
      );
    }
  }
  return values;
}

class AuthDocumentBuilder {
  constructor() {
    this.forms = [];
    this.form = null;
    this.select = null;
    this.option = null;
    this.text = '';
    this.title = '';
    this.inTitle = false;
    this.tokens = 0;
    this.metaRefreshes = [];
    this.scriptRedirects = [];
    this.linkedResources = [];
    this.inlineScripts = [];
    this.script = null;
    this.scriptBytes = 0;
    this.inlineScriptBytes = 0;
  }

  tick() {
    this.tokens += 1;
    if (this.tokens > MAX_HTML_TOKENS) throw new WebAuthError('auth_html_budget_exceeded', 'authentication HTML token budget was exhausted');
  }
}

function parseMetaRefresh(content) {
  const match = /(?:^|;)\s*url\s*=\s*['"]?([^'"]+)['"]?\s*$/iu.exec(content ?? '');
  return match?.[1]?.trim() ?? null;
}

export function parseAuthDocument(body) {
  const builder = new AuthDocumentBuilder();
  const parser = new Parser({
    onopentag(name, attributes) {
      builder.tick();
      const tag = name.toLowerCase();
      if (tag === 'title') builder.inTitle = true;
      if (tag === 'script') builder.script = [];
      if (['frame', 'iframe', 'script'].includes(tag) && attributes.src) {
        builder.linkedResources.push({ kind: tag === 'script' ? 'script' : 'frame', url: attributes.src });
      }
      if (tag === 'meta' && String(attributes['http-equiv'] ?? '').toLowerCase() === 'refresh') {
        const target = parseMetaRefresh(attributes.content);
        if (target) builder.metaRefreshes.push(target);
      }
      if (tag === 'form') {
        if (builder.form) throw new WebAuthError('auth_nested_form', 'nested authentication forms are unsupported');
        builder.form = {
          index: builder.forms.length,
          action: attributes.action ?? '',
          method: String(attributes.method ?? 'GET').toUpperCase(),
          enctype: String(attributes.enctype ?? 'application/x-www-form-urlencoded').toLowerCase(),
          controls: [],
        };
        return;
      }
      if (!builder.form) return;
      if (tag === 'input' || tag === 'button') {
        builder.form.controls.push({
          tag,
          name: attributes.name ?? '',
          type: String(attributes.type ?? (tag === 'button' ? 'submit' : 'text')).toLowerCase(),
          autocomplete: String(attributes.autocomplete ?? '').toLowerCase(),
          value: attributes.value ?? '',
          disabled: Object.hasOwn(attributes, 'disabled'),
          checked: Object.hasOwn(attributes, 'checked'),
          options: [],
        });
      } else if (tag === 'select') {
        builder.select = {
          tag,
          name: attributes.name ?? '',
          type: 'select',
          value: '',
          disabled: Object.hasOwn(attributes, 'disabled'),
          checked: false,
          options: [],
        };
      } else if (tag === 'option' && builder.select) {
        builder.option = {
          value: attributes.value ?? '',
          selected: Object.hasOwn(attributes, 'selected'),
          text: '',
        };
      }
    },
    ontext(text) {
      if (builder.script) {
        builder.scriptBytes += Buffer.byteLength(text, 'utf8');
        builder.inlineScriptBytes += Buffer.byteLength(text, 'utf8');
        if (builder.scriptBytes > MAX_INLINE_AUTH_SCRIPT_BYTES) {
          throw new WebAuthError('auth_html_budget_exceeded', 'authentication inline-script budget was exhausted');
        }
        if (builder.inlineScriptBytes > MAX_AUTH_INLINE_SCRIPT_BYTES) {
          throw new WebAuthError('auth_html_budget_exceeded', 'authentication total inline-script budget was exhausted');
        }
        builder.script.push(text);
      }
      if (builder.inTitle && builder.title.length < 512) builder.title += text;
      if (builder.text.length < 4096) builder.text += ` ${text}`;
      if (builder.option) builder.option.text += text;
    },
    onclosetag(name) {
      builder.tick();
      const tag = name.toLowerCase();
      if (tag === 'title') builder.inTitle = false;
      if (tag === 'script' && builder.script) {
        const source = builder.script.join('');
        for (const pattern of STATIC_SCRIPT_REDIRECTS) {
          pattern.lastIndex = 0;
          for (const match of source.matchAll(pattern)) builder.scriptRedirects.push(match[1]);
        }
        builder.scriptRedirects.push(...extractParsedScriptRedirects(source));
        if (source.trim()) {
          if (builder.inlineScripts.length >= MAX_AUTH_INLINE_SCRIPTS) {
            throw new WebAuthError('auth_html_budget_exceeded', 'authentication inline-script count budget was exhausted');
          }
          builder.inlineScripts.push(source);
        }
        builder.script = null;
        builder.scriptBytes = 0;
      }
      if (tag === 'option' && builder.option && builder.select) {
        builder.select.options.push({
          value: builder.option.value || builder.option.text.trim(),
          label: builder.option.text.trim(),
          selected: builder.option.selected,
        });
        builder.option = null;
      } else if (tag === 'select' && builder.select && builder.form) {
        builder.form.controls.push(builder.select);
        builder.select = null;
      } else if (tag === 'form' && builder.form) {
        builder.forms.push(builder.form);
        builder.form = null;
      }
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  try {
    parser.end(body.toString('utf8'));
  } catch (error) {
    if (error instanceof WebAuthError) throw error;
    throw new WebAuthError('auth_html_parse_failed', 'authentication HTML could not be tokenized');
  }
  const result = {
    forms: builder.forms,
    title: builder.title.replace(/\s+/gu, ' ').trim(),
    textSample: builder.text.replace(/\s+/gu, ' ').trim(),
    metaRefreshes: builder.metaRefreshes,
    scriptRedirects: [...new Set(builder.scriptRedirects)],
    linkedResources: builder.linkedResources,
  };
  Object.defineProperty(result, 'inlineScripts', {
    value: builder.inlineScripts,
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return result;
}

function boundedLabel(value) {
  return String(value ?? '').slice(0, 128);
}

function diagnosticUrl(value, base) {
  try {
    return safeTraceUrl(new URL(value, base).href);
  } catch {
    return null;
  }
}

function sanitizedStateDiagnostic({ response, document, trace, credentialsSubmitted, cookieNames }) {
  return {
    schema: 'uwc-auth-state-diagnostic.v1',
    credentialsSubmitted,
    response: {
      url: safeTraceUrl(response.url),
      status: response.status,
      contentType: boundedLabel(response.contentType),
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
    },
    trace: trace.slice(-MAX_AUTH_STEPS),
    cookieNames: cookieNames.slice(0, 64).map(boundedLabel),
    forms: document.forms.slice(0, 8).map(form => ({
      action: diagnosticUrl(form.action || response.url, response.url),
      method: form.method,
      enctype: boundedLabel(form.enctype),
      controls: form.controls.slice(0, 32).map(control => ({
        name: boundedLabel(control.name),
        type: boundedLabel(control.type),
        disabled: control.disabled,
        optionCount: control.options.length,
      })),
    })),
    staticContinuations: [...document.metaRefreshes, ...document.scriptRedirects]
      .slice(0, 16)
      .map(value => diagnosticUrl(value, response.url))
      .filter(Boolean),
    linkedResources: document.linkedResources.slice(0, 32).map(resource => ({
      kind: resource.kind,
      url: diagnosticUrl(resource.url, response.url),
    })).filter(resource => resource.url),
    queryParameterNames: [...new Set(new URL(response.url).searchParams.keys())].slice(0, 32).map(boundedLabel),
  };
}

function propertyName(node) {
  if (!node || (node.type !== 'ObjectProperty' && node.type !== 'ObjectMethod')) return null;
  if (!node.computed && node.key?.type === 'Identifier') return node.key.name;
  if (node.key?.type === 'StringLiteral') return node.key.value;
  return null;
}

function childNodes(node) {
  const children = [];
  for (const [key, value] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'errors', 'comments'].includes(key)) continue;
    if (Array.isArray(value)) {
      for (const child of value) if (child && typeof child === 'object') children.push(child);
    } else if (value && typeof value === 'object') children.push(value);
  }
  return children;
}

function memberPropertyName(node) {
  if (!node || !['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return null;
  if (!node.computed && node.property?.type === 'Identifier') return node.property.name;
  if (node.computed && node.property?.type === 'StringLiteral') return node.property.value;
  return null;
}

function callableProperty(node) {
  if (!node || !['ObjectProperty', 'ObjectMethod'].includes(node.type)) return null;
  const name = propertyName(node);
  if (!name || !/^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/u.test(name)) return null;
  if (node.type === 'ObjectMethod') return { name, callable: node };
  return ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.value?.type)
    ? { name, callable: node.value }
    : null;
}

function jsonShape(value, depth = 0) {
  if (depth >= 6) return 'depth-limit';
  if (value === null) return 'null';
  if (Array.isArray(value)) {
    return {
      type: 'array',
      length: value.length,
      items: value.slice(0, 3).map(item => jsonShape(item, depth + 1)),
    };
  }
  if (typeof value !== 'object') return typeof value;
  const entries = Object.entries(value).slice(0, 64).map(([key, child]) => [
    /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(key) ? key : '<redacted-key>',
    jsonShape(child, depth + 1),
  ]);
  return { type: 'object', fields: Object.fromEntries(entries) };
}

function scanFunctionForFormProcess(factory) {
  const strings = new Set();
  const members = new Set();
  let postFetch = false;
  let nodes = 0;
  const stack = [factory];
  while (stack.length) {
    const node = stack.pop();
    nodes += 1;
    if (nodes > MAX_AUTH_SPA_AST_NODES) return { endpoints: [], parameters: [] };
    if (node.type === 'StringLiteral') strings.add(node.value);
    if (node.type === 'MemberExpression') {
      const name = node.computed && node.property?.type === 'StringLiteral'
        ? node.property.value
        : node.property?.type === 'Identifier' ? node.property.name : null;
      if (name) members.add(name);
    }
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'fetch') {
      const options = node.arguments[1];
      if (options?.type === 'ObjectExpression') {
        const method = options.properties.find(candidate => propertyName(candidate) === 'method');
        const body = options.properties.find(candidate => propertyName(candidate) === 'body');
        if (method?.value?.type === 'StringLiteral' && method.value.value.toUpperCase() === 'POST' && body) postFetch = true;
      }
    }
    stack.push(...childNodes(node));
  }
  if (
    !postFetch
    || !strings.has('application/x-www-form-urlencoded')
    || !members.has('tokenName')
    || !members.has('tokenValue')
  ) return { endpoints: [], parameters: [] };
  return {
    endpoints: [...strings].filter(value => /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]+\/process$/u.test(value)),
    parameters: [...members],
  };
}

function scanNamedFormProcessMethods(factory) {
  const methods = [];
  let nodes = 0;
  const stack = [factory];
  while (stack.length) {
    const node = stack.pop();
    nodes += 1;
    if (nodes > MAX_AUTH_SPA_AST_NODES) return [];
    const candidate = callableProperty(node);
    if (candidate) {
      const scan = scanFunctionForFormProcess(candidate.callable);
      if (scan.endpoints.length > 0) methods.push({ name: candidate.name, ...scan });
    }
    stack.push(...childNodes(node));
  }
  return methods;
}

function scanFactoryPrimaryRoutes(factory) {
  let primaryTokenAssignment = false;
  let literalRedirect = false;
  const routes = new Set();
  walkBoundedSyntax(factory, node => {
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && memberPath(node.left)?.split('.').at(-1)?.toLowerCase() === 'tokname'
      && node.right?.type === 'StringLiteral') primaryTokenAssignment = true;
    if (node.type === 'ObjectProperty' && propertyName(node) === 'redirect'
      && node.value?.type === 'StringLiteral' && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/u.test(node.value.value)) {
      literalRedirect = true;
    }
    if (node.type === 'ObjectProperty' && propertyName(node) === 'path'
      && node.value?.type === 'StringLiteral' && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/u.test(node.value.value)) {
      routes.add(node.value.value);
    }
  });
  return primaryTokenAssignment || literalRedirect ? [...routes] : [];
}

function producerCallName(node, producerNames) {
  const call = node?.type === 'AwaitExpression' ? node.argument : node;
  if (!call || !['CallExpression', 'OptionalCallExpression'].includes(call.type)) return null;
  const name = memberPropertyName(call.callee);
  return name && producerNames.has(name) ? name : null;
}

function responsePropertyPath(node, rootName) {
  const path = [];
  let cursor = node;
  while (cursor && ['MemberExpression', 'OptionalMemberExpression'].includes(cursor.type)) {
    const property = memberPropertyName(cursor);
    if (!property || !/^[A-Za-z_$][A-Za-z0-9_$-]{0,127}$/u.test(property)) return null;
    path.unshift(property);
    cursor = cursor.object;
  }
  return cursor?.type === 'Identifier' && cursor.name === rootName && path.length > 0 ? path : null;
}

function walkBoundedSyntax(root, visitor, { skipNestedFunctions = false } = {}) {
  let nodes = 0;
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    nodes += 1;
    if (nodes > MAX_AUTH_SPA_AST_NODES) return false;
    visitor(node);
    if (skipNestedFunctions && node !== root && [
      'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
      'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod',
    ].includes(node.type)) continue;
    stack.push(...childNodes(node));
  }
  return true;
}

function responseConsumerSinks(root, responseRoot) {
  const navigationPaths = [];
  const storageWrites = [];
  const completed = walkBoundedSyntax(root, node => {
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      const destination = memberPath(node.left);
      if (['window.location', 'window.location.href', 'location.href'].includes(destination)) {
        const path = responsePropertyPath(node.right, responseRoot);
        if (path) navigationPaths.push(path);
      }
      return;
    }
    if (!['CallExpression', 'OptionalCallExpression'].includes(node.type)) return;
    const destination = memberPath(node.callee);
    if (['window.location.assign', 'window.location.replace', 'location.assign', 'location.replace'].includes(destination)
      && node.arguments.length === 1) {
      const path = responsePropertyPath(node.arguments[0], responseRoot);
      if (path) navigationPaths.push(path);
      return;
    }
    if (!['window.localStorage.setItem', 'localStorage.setItem'].includes(destination)
      || node.arguments.length !== 2 || node.arguments[0]?.type !== 'StringLiteral'
      || !/^[A-Za-z0-9_.:-]{1,128}$/u.test(node.arguments[0].value)) return;
    const path = responsePropertyPath(node.arguments[1], responseRoot);
    if (path) storageWrites.push({ key: node.arguments[0].value, path });
  }, { skipNestedFunctions: true });
  return completed ? { navigationPaths, storageWrites } : { navigationPaths: [], storageWrites: [] };
}

function analyzeSpaResponseConsumers(source, producerNames, analysis = null) {
  if (analysis) analysis.examined += 1;
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    if (analysis) analysis.parseFailures += 1;
    return [];
  }
  if (analysis) {
    if (ast.errors?.length) analysis.parseRecoveries += 1;
    if (!walkBoundedSyntax(ast.program, () => {})) analysis.nodeBudgetExceeded += 1;
  }
  const candidates = [];
  const containers = [ast.program];
  walkBoundedSyntax(ast.program, node => {
    if (['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type)) containers.push(node);
    if (!['CallExpression', 'OptionalCallExpression'].includes(node.type)
      || memberPropertyName(node.callee) !== 'then') return;
    const methodName = producerCallName(node.callee.object, producerNames);
    const callback = node.arguments[0];
    const responseRoot = callback?.params?.length === 1 && callback.params[0]?.type === 'Identifier'
      ? callback.params[0].name
      : null;
    if (!methodName || !responseRoot || !['FunctionExpression', 'ArrowFunctionExpression'].includes(callback.type)) return;
    const sinks = responseConsumerSinks(callback.body, responseRoot);
    if (sinks.navigationPaths.length === 1) {
      candidates.push({ methodName, navigationPath: sinks.navigationPaths[0], storageWrites: sinks.storageWrites });
    }
  });
  for (const container of containers) {
    const bindings = [];
    walkBoundedSyntax(container.type === 'Program' ? container : container.body, node => {
      if (node.type !== 'VariableDeclarator' || node.id?.type !== 'Identifier' || node.init?.type !== 'AwaitExpression') return;
      const methodName = producerCallName(node.init, producerNames);
      if (methodName) bindings.push({ methodName, responseRoot: node.id.name });
    }, { skipNestedFunctions: true });
    for (const binding of bindings) {
      const sinks = responseConsumerSinks(container.type === 'Program' ? container : container.body, binding.responseRoot);
      if (sinks.navigationPaths.length === 1) {
        candidates.push({ methodName: binding.methodName, navigationPath: sinks.navigationPaths[0], storageWrites: sinks.storageWrites });
      }
    }
  }
  return candidates;
}

function analyzeSpaProcessScript(source) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    return { strings: new Set(), endpoints: [], parameters: [], primaryTokenNames: [], processMethods: [], routePaths: [], viewModelPrefixes: [], viewPrefixes: [] };
  }
  const strings = new Set();
  const factories = [];
  const primaryTokenNames = new Set();
  let nodes = 0;
  const stack = [ast.program];
  while (stack.length) {
    const node = stack.pop();
    nodes += 1;
    if (nodes > MAX_AUTH_SPA_AST_NODES) return { strings: new Set(), endpoints: [], parameters: [], primaryTokenNames: [], processMethods: [], routePaths: [], viewModelPrefixes: [], viewPrefixes: [] };
    if (node.type === 'StringLiteral') strings.add(node.value);
    if (
      node.type === 'AssignmentExpression'
      && node.operator === '='
      && memberPath(node.left)?.split('.').at(-1)?.toLowerCase() === 'tokname'
      && node.right?.type === 'StringLiteral'
    ) primaryTokenNames.add(node.right.value);
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'define') {
      const factory = [...node.arguments].reverse().find(argument => ['FunctionExpression', 'ArrowFunctionExpression'].includes(argument?.type));
      if (factory) factories.push(factory);
    }
    stack.push(...childNodes(node));
  }
  const processMethods = factories.flatMap(scanNamedFormProcessMethods);
  const scans = processMethods.length > 0 ? processMethods : factories.map(scanFunctionForFormProcess);
  return {
    strings,
    endpoints: scans.flatMap(scan => scan.endpoints),
    parameters: [...new Set(scans.flatMap(scan => scan.parameters))],
    primaryTokenNames: [...primaryTokenNames],
    processMethods,
    routePaths: [...new Set(factories.flatMap(scanFactoryPrimaryRoutes))],
    viewModelPrefixes: [...strings].filter(value => /^(?:\.\/)?(?:js\/)?viewModels\/$/u.test(value)),
    viewPrefixes: [...strings].filter(value => /^(?:\.\/)?(?:js\/)?views\/$/u.test(value)),
  };
}

function compiledAuthRequestCommitment(state, endpoint, fields) {
  const hmac = createHmac('sha256', state.commitmentKey);
  updatePrivateHmacField(hmac, 'apc-compiled-auth-request.v1');
  updatePrivateHmacField(hmac, endpoint);
  for (const [name, value] of fields) {
    updatePrivateHmacField(hmac, name);
    updatePrivateHmacField(hmac, value);
  }
  return hmac.digest('hex');
}

function jsonValueAtPath(value, path) {
  let cursor = value;
  for (const property of path) {
    if (!cursor || typeof cursor !== 'object' || Array.isArray(cursor) || !Object.hasOwn(cursor, property)) return undefined;
    cursor = cursor[property];
  }
  return cursor;
}

function materializeDerivedFormField(recipe, payload, responseUrl) {
  const query = new URL(responseUrl).searchParams;
  const object = {};
  for (const item of recipe.template) {
    let value;
    if (item.value.kind === 'constant') value = item.value.value;
    else if (item.value.kind === 'query') {
      const values = query.getAll(item.value.name);
      if (values.length !== 1) {
        throw new WebAuthError('compiled_auth_derived_query_invalid', 'compiled authentication derived form requires one exact query value');
      }
      [value] = values;
    } else if (item.value.kind === 'response') value = jsonValueAtPath(payload, item.value.path);
    else throw new WebAuthError('compiled_auth_derived_recipe_invalid', 'compiled authentication derived form contains an unsupported value source');
    if (typeof value === 'string' && Buffer.byteLength(value, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
      throw new WebAuthError('compiled_auth_derived_value_invalid', 'compiled authentication derived form value is oversized');
    }
    if (!['string', 'boolean', 'number'].includes(typeof value) && value !== null) {
      throw new WebAuthError('compiled_auth_derived_value_invalid', 'compiled authentication derived form value is missing or malformed');
    }
    object[item.name] = value;
  }
  const encoded = Buffer.from(JSON.stringify(object), 'utf8').toString('base64');
  if (Buffer.byteLength(encoded, 'utf8') > MAX_ACTION_BODY_BYTES) {
    throw new WebAuthError('compiled_auth_derived_value_invalid', 'compiled authentication derived form body is oversized');
  }
  return [recipe.fieldName, encoded];
}

function boundedContextMap(payload, recipe) {
  const entries = jsonValueAtPath(payload, recipe.contextPath);
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > 64) {
    throw new WebAuthError('compiled_factor_metadata_invalid', 'compiled factor metadata map is missing or unbounded');
  }
  const result = new Map();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new WebAuthError('compiled_factor_metadata_invalid', 'compiled factor metadata entry is malformed');
    }
    const key = entry[recipe.contextEntry.key];
    const value = entry[recipe.contextEntry.value];
    if (typeof key !== 'string' || key.length === 0 || Buffer.byteLength(key, 'utf8') > 256
      || typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES
      || result.has(key)) {
      throw new WebAuthError('compiled_factor_metadata_invalid', 'compiled factor metadata entry is duplicate, malformed, or oversized');
    }
    result.set(key, value);
  }
  return result;
}

function compiledFactorViewTypes(sources) {
  const result = new Map();
  const pattern = /fieldType\s*===\s*['"]([A-Za-z][A-Za-z0-9_-]{0,63})['"][\s\S]{0,1024}?<oj-input-(text|number|password)\b/giu;
  for (const source of sources.filter(item => item.kind === 'compiled-dynamic-view')) {
    for (const match of source.source.matchAll(pattern)) {
      const type = match[1].toLowerCase();
      const widget = match[2].toLowerCase();
      if (result.has(type) && result.get(type) !== widget) return new Map();
      result.set(type, widget);
    }
  }
  return result;
}

async function tryResponseFormReturnContinuation({
  session, response, sources, trace, state,
}) {
  const producerProofs = sources.flatMap(source => compileResponseFormReturnProducers(source.source));
  const producerNames = [...new Set(producerProofs.map(proof => proof.producerMethodName))];
  const consumerProofs = sources.flatMap(source => compileResponseFormReturnConsumers(source.source, {
    producerMethodNames: producerNames,
  }));
  const producers = [...new Map(producerProofs.map(proof => [canonicalJson(proof), proof])).values()];
  const consumers = [...new Map(consumerProofs.map(proof => [canonicalJson(proof), proof])).values()];
  if (producers.length !== 1 || consumers.length !== 1) return null;
  const [producer] = producers;
  const [consumer] = consumers;
  if (producer.producerMethodName !== consumer.producerMethodName
    || canonicalJson(producer.queryBindings) !== canonicalJson(consumer.queryBindings)) return null;
  const page = new URL(response.url);
  const endpoint = session.validate(new URL(producer.path, response.url).href);
  const queryFields = [];
  for (const binding of producer.queryBindings) {
    const values = page.searchParams.getAll(binding.name);
    if (values.length !== 1 || values[0].length === 0
      || Buffer.byteLength(values[0], 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) return null;
    endpoint.searchParams.set(binding.name, values[0]);
    queryFields.push([binding.name, values[0]]);
  }
  const returnResponse = await session.requestFollowingRedirects('GET', endpoint.href, {
    bodyLimit: MAX_COMPILED_AUTH_RESPONSE_BYTES,
  });
  if (returnResponse.status !== 200 || !returnResponse.contentType.toLowerCase().includes('json')) {
    throw new WebAuthError('compiled_return_response_unknown', 'compiled authentication return producer yielded an unsupported response');
  }
  let payload;
  try {
    payload = JSON.parse(returnResponse.body.toString('utf8'));
  } catch {
    throw new WebAuthError('compiled_return_response_invalid', 'compiled authentication return producer yielded invalid JSON');
  }
  const method = jsonValueAtPath(payload, consumer.methodPath);
  const actionValue = jsonValueAtPath(payload, consumer.actionPath);
  const data = jsonValueAtPath(payload, consumer.dataPath);
  if (typeof method !== 'string' || method.toUpperCase() !== 'POST') {
    throw new WebAuthError('compiled_return_method_refused', 'compiled authentication return form method is not POST');
  }
  if (typeof actionValue !== 'string' || actionValue.length === 0
    || Buffer.byteLength(actionValue, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
    throw new WebAuthError('compiled_return_action_invalid', 'compiled authentication return form action is missing or malformed');
  }
  const action = session.validate(new URL(actionValue, response.url).href);
  if (!data || typeof data !== 'object' || Array.isArray(data)
    || Object.keys(data).length === 0 || Object.keys(data).length > 32) {
    throw new WebAuthError('compiled_return_data_invalid', 'compiled authentication return form data is missing or unbounded');
  }
  const fields = [];
  for (const [name, value] of Object.entries(data)) {
    if (!/^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/u.test(name) || typeof value !== 'string'
      || Buffer.byteLength(value, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
      throw new WebAuthError('compiled_return_data_invalid', 'compiled authentication return form data contains an unsupported field');
    }
    fields.push([name, value]);
  }
  const commitment = compiledAuthRequestCommitment(state, action.href, fields);
  if (state.requestCommitments.has(commitment)) {
    throw new WebAuthError('compiled_auth_request_replay_refused', 'compiled authentication return request was already attempted');
  }
  state.requestCommitments.add(commitment);
  const nextResponse = await session.requestFollowingRedirects('POST', action.href, {
    fields,
    headers: { origin: page.origin, referer: response.url },
    bodyLimit: MAX_AUTH_BODY_BYTES,
  });
  return {
    kind: 'response',
    response: nextResponse,
    traceEntries: [
      { step: trace.length, url: safeTraceUrl(endpoint.href), kind: 'compiled_return_metadata', status: returnResponse.status },
      { step: trace.length + 1, url: safeTraceUrl(action.href), kind: 'compiled_return_form', status: nextResponse.status },
    ],
  };
}

async function tryMetadataFactorContinuation({
  session, response, sources, credentialOrigin, trace, state, readMfa,
}) {
  const producerProofs = sources.flatMap(source => compileMetadataFactorProducers(source.source));
  const producerNames = [...new Set(producerProofs.map(proof => proof.producerMethodName))];
  const consumerProofs = sources.flatMap(source => compileMetadataFactorConsumers(source.source, {
    producerMethodNames: producerNames,
  }));
  const uniqueProducers = [...new Map(producerProofs.map(proof => [canonicalJson(proof), proof])).values()];
  const uniqueConsumers = [...new Map(consumerProofs.map(proof => [canonicalJson(proof), proof])).values()];
  if (uniqueProducers.length !== 1 || uniqueConsumers.length !== 1) return null;
  const [producer] = uniqueProducers;
  const [consumer] = uniqueConsumers;
  if (producer.producerMethodName !== consumer.producerMethodName
    || canonicalJson(producer.queryBindings) !== canonicalJson(consumer.queryBindings)
    || consumer.serviceMode !== 'first-path-segment') return null;
  const page = new URL(response.url);
  const service = page.pathname.split('/').filter(Boolean)[0];
  if (!service || !/^[A-Za-z0-9_-]{1,128}$/u.test(service)) return null;
  const endpoint = session.validate(new URL(`/${service}${producer.serviceSuffix}`, response.url).href);
  if (endpoint.origin !== credentialOrigin) return null;
  const queryFields = [];
  for (const binding of producer.queryBindings) {
    const values = page.searchParams.getAll(binding.name);
    if (values.length !== 1 || values[0].length === 0
      || Buffer.byteLength(values[0], 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) return null;
    endpoint.searchParams.set(binding.name, values[0]);
    queryFields.push([binding.name, values[0]]);
  }
  const metadataResponse = await session.requestFollowingRedirects('GET', endpoint.href, {
    bodyLimit: MAX_COMPILED_AUTH_RESPONSE_BYTES,
  });
  if (metadataResponse.status !== 200 || !metadataResponse.contentType.toLowerCase().includes('json')) {
    throw new WebAuthError('compiled_factor_response_unknown', 'compiled factor metadata producer returned an unsupported response');
  }
  let payload;
  try {
    payload = JSON.parse(metadataResponse.body.toString('utf8'));
  } catch {
    throw new WebAuthError('compiled_factor_response_invalid', 'compiled factor metadata producer returned invalid JSON');
  }
  const validationToken = jsonValueAtPath(payload, consumer.validationPath);
  if (typeof validationToken !== 'string' || validationToken.length === 0
    || Buffer.byteLength(validationToken, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
    throw new WebAuthError('compiled_factor_validation_token_invalid', 'compiled factor validation token is missing or malformed');
  }
  const metadata = boundedContextMap(payload, consumer);
  const factorViewTypes = compiledFactorViewTypes(sources);
  const logicalFields = String(metadata.get(consumer.metadata.fields) ?? '')
    .split(',').map(value => value.trim()).filter(Boolean);
  if (logicalFields.length !== 1 || !/^[A-Za-z0-9_-]{1,64}$/u.test(logicalFields[0])) {
    throw new WebAuthError('compiled_factor_field_count_refused', 'compiled factor continuation requires exactly one bounded input field');
  }
  const [logicalField] = logicalFields;
  const prefix = `${consumer.metadata.fieldPrefix}${logicalField}.`;
  const fieldId = metadata.get(`${prefix}${consumer.metadata.fieldIdSuffix}`);
  const fieldType = String(metadata.get(`${prefix}${consumer.metadata.fieldTypeSuffix}`) ?? '').toLowerCase();
  const required = String(metadata.get(`${prefix}${consumer.metadata.requiredSuffix}`) ?? '').toLowerCase();
  if (typeof fieldId !== 'string' || !/^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/u.test(fieldId)
    || !factorViewTypes.has(fieldType) || required !== 'true') {
    throw new WebAuthError('compiled_factor_field_refused', 'compiled factor input field is unsupported or optional');
  }
  const actionValue = metadata.get(consumer.metadata.action);
  if (typeof actionValue !== 'string' || actionValue.length === 0
    || Buffer.byteLength(actionValue, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
    throw new WebAuthError('compiled_factor_action_invalid', 'compiled factor form action is missing or malformed');
  }
  const action = session.validate(new URL(actionValue, response.url).href);
  if (action.origin !== credentialOrigin) {
    throw new WebAuthError('compiled_factor_action_origin_refused', 'compiled factor form action escaped the credential origin');
  }
  if (typeof readMfa !== 'function') throw new WebAuthError('mfa_required', 'MFA input is required on the attached terminal');
  const otp = String(await readMfa({ kind: 'otp', url: safeTraceUrl(response.url) })).trim();
  if (!/^[0-9A-Za-z-]{4,16}$/u.test(otp)) {
    throw new WebAuthError('mfa_invalid', 'MFA input must be 4-16 letters, digits, or hyphens');
  }
  const fields = [
    ...queryFields,
    ['validationToken', validationToken],
    ...Object.entries(consumer.fixedFields),
    [fieldId, otp],
  ];
  const commitment = compiledAuthRequestCommitment(state, action.href, fields);
  if (state.requestCommitments.has(commitment)) {
    throw new WebAuthError('compiled_auth_request_replay_refused', 'compiled factor continuation request was already attempted');
  }
  state.requestCommitments.add(commitment);
  const nextResponse = await session.requestFollowingRedirects('POST', action.href, {
    fields,
    headers: { origin: page.origin, referer: response.url },
    bodyLimit: MAX_AUTH_BODY_BYTES,
  });
  return {
    kind: 'response',
    response: nextResponse,
    traceEntries: [
      { step: trace.length, url: safeTraceUrl(endpoint.href), kind: 'compiled_factor_metadata', status: metadataResponse.status },
      { step: trace.length + 1, url: safeTraceUrl(action.href), kind: 'compiled_factor_submit', status: nextResponse.status },
    ],
  };
}

async function tryAdvanceCompiledAuth(session, response, document, credentialOrigin, trace, state, readMfa) {
  if (new URL(response.url).origin !== credentialOrigin || document.forms.length !== 0) return null;
  const queryEntries = [...new URL(response.url).searchParams.entries()];
  if (queryEntries.length === 0 || queryEntries.length > 16 || queryEntries.some(entry => !entry[0] || !entry[1])) return null;
  const scriptUrls = [...new Set(document.linkedResources
    .filter(resource => resource.kind === 'script')
    .map(resource => {
      try {
        return new URL(resource.url, response.url).href;
      } catch {
        return null;
      }
    })
    .filter(Boolean))];
  if (scriptUrls.length === 0 || scriptUrls.length > MAX_AUTH_SPA_SCRIPTS) return null;
  const evidence = [];
  const sources = (document.inlineScripts ?? []).map((source, index) => ({
    kind: 'inline-script',
    url: `${response.url}#apc-inline-${index + 1}`,
    source,
    bodySha256: sha256(Buffer.from(source, 'utf8')),
    decodedBytes: Buffer.byteLength(source, 'utf8'),
  }));
  const allStrings = new Set();
  const endpointPaths = [];
  const acceptedParameters = new Set();
  const primaryTokenNames = new Set();
  const processMethods = [];
  const routePaths = new Set();
  const viewModelPrefixes = new Set();
  const viewPrefixes = new Set();
  for (const scriptUrl of scriptUrls) {
    if (new URL(scriptUrl).origin !== credentialOrigin) continue;
    const artifact = await session.requestOnce('GET', scriptUrl, { bodyLimit: MAX_AUTH_SPA_SCRIPT_BYTES });
    if (artifact.status !== 200 || (!artifact.contentType.toLowerCase().includes('javascript') && !new URL(scriptUrl).pathname.endsWith('.js'))) continue;
    sources.push({
      kind: 'linked-script',
      url: scriptUrl,
      source: artifact.body.toString('utf8'),
      bodySha256: artifact.bodySha256,
      decodedBytes: artifact.decodedBytes,
    });
  }
  for (const source of sources) {
    const analysis = analyzeSpaProcessScript(source.source);
    for (const value of analysis.strings) allStrings.add(value);
    endpointPaths.push(...analysis.endpoints);
    for (const value of analysis.parameters) acceptedParameters.add(value);
    for (const value of analysis.primaryTokenNames) primaryTokenNames.add(value);
    processMethods.push(...analysis.processMethods);
    for (const value of analysis.routePaths) routePaths.add(value);
    for (const value of analysis.viewModelPrefixes) viewModelPrefixes.add(value);
    for (const value of analysis.viewPrefixes) viewPrefixes.add(value);
    evidence.push({
      kind: source.kind,
      url: safeTraceUrl(source.url),
      bodySha256: source.bodySha256,
      decodedBytes: source.decodedBytes,
    });
  }
  const dynamicUrls = [];
  for (const source of sources.filter(item => item.kind === 'linked-script')) {
    for (const prefix of [...viewModelPrefixes].sort()) {
      for (const route of [...routePaths].sort()) {
        try {
          const candidate = new URL(`${prefix}${route}.js`, source.url);
          if (candidate.origin === credentialOrigin) dynamicUrls.push(candidate.href);
        } catch {}
      }
    }
  }
  const uniqueDynamicUrls = [...new Set(dynamicUrls)].filter(url => !scriptUrls.includes(url));
  if (uniqueDynamicUrls.length <= MAX_AUTH_SPA_DYNAMIC_SCRIPTS) {
    for (const dynamicUrl of uniqueDynamicUrls) {
      const artifact = await session.requestOnce('GET', dynamicUrl, { bodyLimit: MAX_AUTH_SPA_SCRIPT_BYTES });
      if (artifact.status !== 200 || (!artifact.contentType.toLowerCase().includes('javascript') && !new URL(dynamicUrl).pathname.endsWith('.js'))) continue;
      const dynamicSource = {
        kind: 'compiled-dynamic-script',
        url: dynamicUrl,
        source: artifact.body.toString('utf8'),
        bodySha256: artifact.bodySha256,
        decodedBytes: artifact.decodedBytes,
      };
      sources.push(dynamicSource);
      const analysis = analyzeSpaProcessScript(dynamicSource.source);
      for (const value of analysis.strings) allStrings.add(value);
      endpointPaths.push(...analysis.endpoints);
      for (const value of analysis.parameters) acceptedParameters.add(value);
      for (const value of analysis.primaryTokenNames) primaryTokenNames.add(value);
      processMethods.push(...analysis.processMethods);
      evidence.push({
        kind: dynamicSource.kind,
        url: safeTraceUrl(dynamicSource.url),
        bodySha256: dynamicSource.bodySha256,
        decodedBytes: dynamicSource.decodedBytes,
      });
    }
  }
  const dynamicViewUrls = [];
  for (const source of sources.filter(item => item.kind === 'linked-script')) {
    for (const prefix of [...viewPrefixes].sort()) {
      for (const route of [...routePaths].sort()) {
        try {
          const candidate = new URL(`${prefix}${route}.html`, source.url);
          if (candidate.origin === credentialOrigin) dynamicViewUrls.push(candidate.href);
        } catch {}
      }
    }
  }
  const uniqueDynamicViewUrls = [...new Set(dynamicViewUrls)];
  if (uniqueDynamicViewUrls.length <= MAX_AUTH_SPA_DYNAMIC_SCRIPTS) {
    for (const dynamicUrl of uniqueDynamicViewUrls) {
      const artifact = await session.requestOnce('GET', dynamicUrl, { bodyLimit: MAX_AUTH_SPA_SCRIPT_BYTES });
      if (artifact.status !== 200 || (!artifact.contentType.toLowerCase().includes('html') && !new URL(dynamicUrl).pathname.endsWith('.html'))) continue;
      const dynamicSource = {
        kind: 'compiled-dynamic-view',
        url: dynamicUrl,
        source: artifact.body.toString('utf8'),
        bodySha256: artifact.bodySha256,
        decodedBytes: artifact.decodedBytes,
      };
      sources.push(dynamicSource);
      evidence.push({
        kind: dynamicSource.kind,
        url: safeTraceUrl(dynamicSource.url),
        bodySha256: dynamicSource.bodySha256,
        decodedBytes: dynamicSource.decodedBytes,
      });
    }
  }
  const returnAdvance = await tryResponseFormReturnContinuation({
    session,
    response,
    sources,
    trace,
    state,
  });
  if (returnAdvance) return returnAdvance;
  const factorAdvance = await tryMetadataFactorContinuation({
    session,
    response,
    sources,
    credentialOrigin,
    trace,
    state,
    readMfa,
  });
  if (factorAdvance) return factorAdvance;
  const primaryEntries = queryEntries.filter(([name]) => primaryTokenNames.has(name));
  if (primaryEntries.length !== 1 || !allStrings.has(primaryEntries[0][0])) return null;
  const [tokenEntry] = primaryEntries;
  const uniqueEndpoints = [...new Set(endpointPaths)];
  if (uniqueEndpoints.length !== 1) return null;
  const endpoint = session.validate(new URL(uniqueEndpoints[0], response.url).href);
  if (endpoint.origin !== credentialOrigin) return null;
  const fields = [tokenEntry];
  for (const entry of queryEntries) {
    if (entry === tokenEntry || entry[0] === tokenEntry[0]) continue;
    if (acceptedParameters.has(entry[0])) fields.push(entry);
  }
  const requestCommitment = compiledAuthRequestCommitment(state, endpoint.href, fields);
  if (state.requestCommitments.has(requestCommitment)) {
    throw new WebAuthError('compiled_auth_request_replay_refused', 'compiled authentication producer request was already attempted');
  }
  state.requestCommitments.add(requestCommitment);
  const factorResponse = await session.requestFollowingRedirects('POST', endpoint.href, {
    fields,
    headers: { origin: new URL(response.url).origin, referer: response.url },
    bodyLimit: MAX_COMPILED_AUTH_RESPONSE_BYTES,
  });
  if (factorResponse.status !== 200 || !factorResponse.contentType.toLowerCase().includes('json')) {
    throw new WebAuthError('compiled_auth_response_unknown', 'compiled authentication bootstrap returned an unsupported response', {
      authenticationFailureObservation: compileAuthenticationFailureObservation({ boundary: 'response_media', response: factorResponse, assessmentInput: {} }),
    });
  }
  let payload;
  try {
    payload = JSON.parse(factorResponse.body.toString('utf8'));
  } catch {
    throw new WebAuthError('compiled_auth_response_invalid', 'compiled authentication bootstrap returned invalid JSON', {
      authenticationFailureObservation: compileAuthenticationFailureObservation({ boundary: 'response_json', response: factorResponse, assessmentInput: {} }),
    });
  }
  const challengeInfo = payload?.authResponse?.challengeInfo;
  if (!Array.isArray(challengeInfo) || challengeInfo.length === 0 || challengeInfo.length > 16) {
    const factorEnvelope = challengeInfo === undefined ? 'missing'
      : !Array.isArray(challengeInfo) ? 'wrong_type' : challengeInfo.length === 0 ? 'empty' : 'oversized';
    const producerNames = new Set(processMethods
      .filter(method => method.endpoints.includes(uniqueEndpoints[0]))
      .map(method => method.name));
    const navigationAnalysis = emptyAuthenticationSourceAnalysis();
    const formAnalysis = emptyAuthenticationSourceAnalysis();
    // Keep existing compilation behavior; these new JavaScript-analysis
    // counters must not call an ordinary fetched HTML view a script failure.
    const continuationProofs = sources
      .flatMap(source => analyzeSpaResponseConsumers(source.source, producerNames,
        source.kind === 'compiled-dynamic-view' ? null : navigationAnalysis))
      .filter(proof => producerNames.has(proof.methodName));
    const uniqueProofs = [...new Map(continuationProofs.map(proof => [canonicalJson(proof), proof])).values()];
    const derivedFormProofs = sources
      .flatMap(source => compileResponseDerivedFormContinuations(source.source, {
        producerMethodNames: [...producerNames],
        analysis: source.kind === 'compiled-dynamic-view' ? null : formAnalysis,
      }))
      .filter(proof => producerNames.has(proof.producerMethodName));
    const uniqueDerivedFormProofs = [...new Map(derivedFormProofs.map(proof => [canonicalJson(proof), proof])).values()];
    if (uniqueProofs.length === 1 && uniqueDerivedFormProofs.length === 0) {
      const [proof] = uniqueProofs;
      const destinationValue = jsonValueAtPath(payload, proof.navigationPath);
      if (typeof destinationValue !== 'string' || destinationValue.length === 0
        || Buffer.byteLength(destinationValue, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
        throw new WebAuthError('compiled_auth_navigation_value_invalid', 'compiled authentication navigation value is missing, malformed, or oversized');
      }
      const destination = session.validate(new URL(destinationValue, factorResponse.url).href);
      if (state.navigationCount >= MAX_COMPILED_JSON_CONTINUATIONS) {
        throw new WebAuthError('compiled_auth_navigation_limit', 'compiled authentication JSON navigation budget was exhausted');
      }
      for (const write of proof.storageWrites) {
        const storedValue = jsonValueAtPath(payload, write.path);
        if (typeof storedValue !== 'string' || Buffer.byteLength(storedValue, 'utf8') > MAX_COMPILED_JSON_VALUE_BYTES) {
          throw new WebAuthError('compiled_auth_storage_value_invalid', 'compiled authentication storage value is malformed or oversized');
        }
        state.localStorage.set(write.key, storedValue);
      }
      state.navigationCount += 1;
      const nextResponse = await session.requestFollowingRedirects('GET', destination.href);
      return {
        kind: 'response',
        response: nextResponse,
        traceEntries: [
          { step: trace.length, url: safeTraceUrl(endpoint.href), kind: 'compiled_spa_json_response', status: factorResponse.status },
          { step: trace.length + 1, url: safeTraceUrl(destination.href), kind: 'compiled_json_navigation', status: nextResponse.status },
        ],
      };
    }
    if (uniqueDerivedFormProofs.length === 1 && uniqueProofs.length === 0) {
      const [proof] = uniqueDerivedFormProofs;
      const destination = session.validate(new URL(proof.action, response.url).href);
      if (destination.origin !== credentialOrigin) {
        throw new WebAuthError('compiled_auth_derived_origin_refused', 'compiled authentication derived form escaped the credential origin');
      }
      if (state.navigationCount >= MAX_COMPILED_JSON_CONTINUATIONS) {
        throw new WebAuthError('compiled_auth_navigation_limit', 'compiled authentication JSON continuation budget was exhausted');
      }
      const field = materializeDerivedFormField(proof, payload, response.url);
      const continuationCommitment = compiledAuthRequestCommitment(state, destination.href, [field]);
      if (state.requestCommitments.has(continuationCommitment)) {
        throw new WebAuthError('compiled_auth_request_replay_refused', 'compiled authentication continuation request was already attempted');
      }
      state.requestCommitments.add(continuationCommitment);
      state.navigationCount += 1;
      const nextResponse = await session.requestFollowingRedirects('POST', destination.href, {
        fields: [field],
        headers: { origin: new URL(response.url).origin, referer: response.url },
        bodyLimit: MAX_AUTH_BODY_BYTES,
      });
      return {
        kind: 'response',
        response: nextResponse,
        traceEntries: [
          { step: trace.length, url: safeTraceUrl(endpoint.href), kind: 'compiled_spa_json_response', status: factorResponse.status },
          { step: trace.length + 1, url: safeTraceUrl(destination.href), kind: 'compiled_json_derived_form', status: nextResponse.status },
        ],
      };
    }
    throw new WebAuthError('compiled_auth_response_unknown', 'compiled authentication bootstrap did not yield a bounded factor screen', {
      authenticationFailureObservation: compileAuthenticationFailureObservation({
        boundary: 'factor_or_continuation', response: factorResponse, jsonDecoded: true, payload,
        navigationCandidates: uniqueProofs.length, formCandidates: uniqueDerivedFormProofs.length,
        assessmentInput: { factorEnvelope, producerBinding: producerNames.size > 0 ? 'named_candidates' : 'none',
          navigationAnalysis, formAnalysis },
      }),
      diagnostic: {
        schema: 'uwc-compiled-auth-response-diagnostic.v1',
        request: {
          method: 'POST',
          url: safeTraceUrl(endpoint.href),
          fieldNames: fields.map(([name]) => boundedLabel(name)),
        },
        response: {
          status: factorResponse.status,
          contentType: boundedLabel(factorResponse.contentType),
          decodedBytes: factorResponse.decodedBytes,
          bodySha256: factorResponse.bodySha256,
          shape: jsonShape(payload),
        },
        artifacts: evidence,
        targetCodeExecuted: false,
        dispatched: false,
      },
    });
  }
  const factors = challengeInfo.map((factor, index) => ({
    index: index + 1,
    name: boundedLabel(factor?.factorName || factor?.factorKey || `Factor ${index + 1}`),
    promptCount: Array.isArray(factor?.factorContext?.prompts) ? factor.factorContext.prompts.length : 0,
  }));
  if (factors.some(factor => factor.promptCount < 1 || factor.promptCount > 16)) {
    throw new WebAuthError('compiled_auth_response_unknown', 'compiled authentication factor screen has an unsupported prompt shape', {
      authenticationFailureObservation: compileAuthenticationFailureObservation({
        boundary: 'factor_prompt_shape', response: factorResponse, jsonDecoded: true, payload,
        assessmentInput: { factorEnvelope: 'invalid_prompts' },
      }),
    });
  }
  return {
    kind: 'factor_screen',
    diagnostic: {
      schema: 'uwc-mfa-factor-screen.v1',
      reached: true,
      url: safeTraceUrl(response.url),
      factors,
      factorCount: factors.length,
      queryParameterName: boundedLabel(tokenEntry[0]),
      compiledRequest: {
        method: 'POST',
        url: safeTraceUrl(endpoint.href),
        encoding: 'application/x-www-form-urlencoded',
        responseSha256: factorResponse.bodySha256,
      },
      artifacts: evidence,
      trace: [...trace, { step: trace.length, url: safeTraceUrl(endpoint.href), kind: 'compiled_spa_factor_screen', status: factorResponse.status }],
      targetCodeExecuted: false,
      dispatched: false,
    },
  };
}

function visibleControls(form) {
  return form.controls.filter(control => control.name && !control.disabled && control.type !== 'hidden');
}

function firstControl(form, predicate) {
  return visibleControls(form).find(predicate) ?? null;
}

function classifyDocument(document, responseUrl, targetOrigin, credentialOrigin, {
  credentialsSubmitted = false,
  cookieNames = [],
  protectedTargetObserved = false,
} = {}) {
  for (const form of document.forms) {
    const password = firstControl(form, control => control.type === 'password' || normalizedName(control.name).includes('password'));
    if (password) {
      const username = firstControl(form, control => {
        const name = normalizedName(control.name);
        return ['email', 'text'].includes(control.type) || /user|login|email/u.test(name);
      });
      const usernameFields = [...new Set([
        ...(username?.name ? [username.name] : []),
        ...form.controls
          .filter(control => control.name && !control.disabled && USERNAME_NAMES.has(normalizedName(control.name)))
          .map(control => control.name),
      ])];
      return { kind: 'credential', form, usernameFields, passwordField: password.name };
    }
  }
  for (const form of document.forms) {
    const otp = firstControl(form, control => /otp|totp|passcode|verificationcode|tokencode/u.test(normalizedName(control.name)));
    if (otp) return { kind: 'mfa_otp', form, otpField: otp.name };
  }
  for (const form of document.forms) {
    const names = new Set(form.controls.filter(control => control.name).map(control => normalizedName(control.name)));
    if ([...names].some(name => CONTINUATION_NAMES.has(name))) return { kind: 'protocol_continuation', form };
  }
  if (credentialsSubmitted && document.forms.length === 1) {
    const [form] = document.forms;
    let actionOrigin = null;
    try {
      actionOrigin = new URL(form.action || responseUrl, responseUrl).origin;
    } catch {}
    if (
      form.method === 'POST'
      && form.controls.length > 0
      && form.controls.every(control => control.type === 'hidden' && control.name && !control.disabled)
      && actionOrigin === credentialOrigin
    ) return { kind: 'opaque_protocol_continuation', form };
  }
  for (const form of document.forms) {
    const choices = form.controls.filter(control => ['radio', 'select'].includes(control.type)
      && /factor|method|challenge|auth|mfa/u.test(normalizedName(control.name)));
    if (choices.length === 1) {
      const choice = choices[0];
      const values = choice.type === 'select'
        ? choice.options.map(option => option.value)
        : [choice.value];
      if (values.length === 1 && values[0]) return { kind: 'mfa_choice', form, choiceField: choice.name, choiceValue: values[0] };
      if (values.length > 1 && values.length <= 16 && values.every(Boolean)) {
        return {
          kind: 'mfa_factor_selection',
          factors: values.map((value, index) => ({
            index: index + 1,
            name: boundedLabel(choice.type === 'select' ? choice.options[index]?.label || `Factor ${index + 1}` : `Factor ${index + 1}`),
          })),
        };
      }
    }
  }
  const staticContinuations = [...document.metaRefreshes, ...document.scriptRedirects];
  if (staticContinuations.length === 1) return { kind: 'static_continuation', url: new URL(staticContinuations[0], responseUrl).href };
  const normalizedTitle = document.title.toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  const normalizedText = document.textSample.toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  if (
    credentialsSubmitted
    && new URL(responseUrl).origin === credentialOrigin
    && document.forms.length === 0
    && document.linkedResources.length === 0
    && (document.inlineScripts?.length ?? 0) === 0
    && staticContinuations.length === 0
    && /^(?:authentication|login|sign in) failed$/u.test(normalizedTitle)
    && /(?:^| )mfa(?: |$)|multi factor/u.test(normalizedText)
    && /(?:^| )(?:attempts?|disabled|setup|set up)(?: |$)/u.test(normalizedText)
  ) return { kind: 'mfa_account_unavailable' };
  if (
    credentialsSubmitted
    && protectedTargetObserved
    && cookieNames.length > 0
    && new URL(responseUrl).origin === targetOrigin
  ) return { kind: 'authenticated' };
  return { kind: 'unknown' };
}

function hasCompiledCredentialChallengeEvidence(document, state, response) {
  if (state.kind !== 'credential' || state.form.method !== 'POST') return false;
  let action;
  try {
    action = new URL(state.form.action || response.href, response.href);
  } catch {
    return false;
  }
  const passwordControls = visibleControls(state.form).filter(control =>
    control.type === 'password' || normalizedName(control.name).includes('password'));
  if (passwordControls.length !== 1
    || passwordControls.some(control => (control.autocomplete ?? '').split(/\s+/u).includes('new-password'))
    || !state.usernameFields.some(name => name !== state.passwordField)
    || !new Set(['pass', 'passwd', 'password']).has(normalizedName(state.passwordField))) return false;
  const semanticLocations = [response.pathname, action.pathname, document.title]
    .join('\n').toLowerCase();
  const loginSemantic = /(?:^|[^a-z0-9])(?:authenticat(?:e|ion)|log[ -]?in|sign[ -]?in)(?:$|[^a-z0-9])/u
    .test(semanticLocations);
  const modificationSemantic = /(?:chang(?:e|ing)|reset|updat(?:e|ing)|new|confirm)[^a-z0-9]*pass(?:word)?|pass(?:word)?[^a-z0-9]*(?:chang(?:e|ing)|reset|updat(?:e|ing)|new|confirm)|(?:account|security)[^a-z0-9]*settings|sign[ -]?up|register|create[^a-z0-9]*account/u
    .test(semanticLocations);
  // Origin custody and a redirect are not proof that an arbitrary password
  // form is a login. Keep this supported form subset shared with the detector;
  // unknown forms must not gain credential-dispatch authority from their shape.
  return loginSemantic && !modificationSemantic;
}

export function detectRendererlessAuthenticationChallenge({
  body,
  contentType,
  responseUrl,
  authenticationContext = null,
} = {}) {
  if (!Buffer.isBuffer(body) || typeof responseUrl !== 'string'
    || !String(contentType ?? '').toLowerCase().includes('text/html')) return null;
  let response;
  try {
    response = new URL(responseUrl);
  } catch {
    return null;
  }
  let document;
  try {
    document = parseAuthDocument(body);
  } catch {
    return null;
  }
  const state = classifyDocument(
    document,
    response.href,
    response.origin,
    response.origin,
    { credentialsSubmitted: false, cookieNames: [] },
  );
  if (!new Set([
    'credential',
    'mfa_otp',
    'mfa_choice',
    'mfa_factor_selection',
  ]).has(state.kind)) return null;
  const contextCorroboratesChallenge = authenticationContext !== null
    && authenticationContext?.schema === 'apc-rendererless-authentication-context.v1'
    && (authenticationContext.transitionObserved === true
      || Array.isArray(authenticationContext.challengeOrigins)
        && authenticationContext.challengeOrigins.includes(response.origin));
  const compiledChallengeEvidence = hasCompiledCredentialChallengeEvidence(document, state, response);
  if (!contextCorroboratesChallenge && !compiledChallengeEvidence) return null;
  return {
    schema: 'apc-rendererless-authentication-challenge.v1',
    kind: state.kind,
    origin: response.origin,
    pathSha256: sha256(response.pathname || '/'),
  };
}

function successfulControls(form, overrides = {}) {
  const result = [];
  let submitted = false;
  for (const control of form.controls) {
    if (!control.name || control.disabled || ['file', 'reset', 'button'].includes(control.type)) continue;
    if (['checkbox', 'radio'].includes(control.type) && !control.checked && !Object.hasOwn(overrides, control.name)) continue;
    if (['submit', 'image'].includes(control.type)) {
      if (submitted) continue;
      submitted = true;
    }
    let value = Object.hasOwn(overrides, control.name) ? overrides[control.name] : control.value;
    if (control.type === 'select') {
      value = Object.hasOwn(overrides, control.name)
        ? overrides[control.name]
        : control.options.find(option => option.selected)?.value ?? control.options[0]?.value ?? '';
    }
    result.push([control.name, String(value ?? '')]);
  }
  return result;
}

const rendererlessTransportStates = new WeakMap();
const rendererlessCookieJarOwners = new WeakMap();
const applicationSecurityCookieLeaseRecords = new WeakMap();

class OpaqueApplicationSecurityCookieDispatchLease {
  constructor() {
    Object.freeze(this);
  }
}

function rendererlessTransportState(session) {
  const state = rendererlessTransportStates.get(session);
  if (!state) {
    throw new WebAuthError(
      'auth_application_cookie_lease_owner_invalid',
      'application cookie dispatch lease is detached from its rendererless session',
    );
  }
  return state;
}

function beginRendererlessCookieStateRead(session) {
  const state = rendererlessTransportState(session);
  if (session.closed) {
    throw new WebAuthError('auth_session_closed', 'authentication session is closed');
  }
  if (state.checkpoint !== null) {
    throw new WebAuthError(
      'auth_session_checkpoint_reserved',
      'rendererless session cookie state is reserved for checkpoint capture',
    );
  }
  if (state.lease !== null) {
    throw new WebAuthError(
      'auth_application_cookie_lease_reserved',
      'rendererless session cookie state is reserved for one exact dispatch',
    );
  }
  state.activeRequests += 1;
  return state.generation;
}

function finishRendererlessCookieStateRead(session, generation) {
  const state = rendererlessTransportState(session);
  state.activeRequests -= 1;
}

function assertRendererlessCookieStateReadCurrent(session, generation) {
  const state = rendererlessTransportState(session);
  if (session.closed || state.generation !== generation) {
    throw new WebAuthError(
      'auth_session_closed',
      'authentication session closed during cookie-state evaluation',
    );
  }
}

function expectedRendererlessAllowSecureOnLocal(allowedOrigins) {
  return [...allowedOrigins].some((origin) => {
    const parsed = new URL(origin);
    return parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname);
  });
}

function checkedRendererlessCookieJar(cookieJar, { allowSecureOnLocal, owner = null }) {
  const jar = cookieJar ?? new CookieJar(new MemoryCookieStore(), {
    rejectPublicSuffixes: true,
    looseMode: false,
    allowSpecialUseDomain: false,
    prefixSecurity: 'strict',
    allowSecureOnLocal,
  });
  if (!(jar instanceof CookieJar) || jar.constructor !== CookieJar
    || !(jar.store instanceof MemoryCookieStore)
    || jar.store.constructor !== MemoryCookieStore
    || jar.store.synchronous !== true
    || jar.rejectPublicSuffixes !== true
    || jar.enableLooseMode !== false
    || jar.allowSpecialUseDomain !== false
    || jar.prefixSecurity !== 'strict'
    || jar.allowSecureOnLocal !== allowSecureOnLocal) {
    throw new WebAuthError(
      'auth_session_cookie_jar_policy_invalid',
      'rendererless session cookie jar does not match the exact transport policy',
    );
  }
  const currentOwner = rendererlessCookieJarOwners.get(jar);
  if (currentOwner && currentOwner !== owner) {
    throw new WebAuthError(
      'auth_session_cookie_jar_owned',
      'rendererless session cookie jar already belongs to an open session',
    );
  }
  return jar;
}

function eraseSerializedCookieCheckpoint(value) {
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      if (typeof value[index] === 'string') {
        try { value[index] = ''; } catch {}
      } else {
        eraseSerializedCookieCheckpoint(value[index]);
      }
    }
    try { value.length = 0; } catch {}
    return;
  }
  if (!value || typeof value !== 'object') return;
  for (const key of Object.keys(value)) {
    if (typeof value[key] === 'string') {
      try { value[key] = ''; } catch {}
    } else {
      eraseSerializedCookieCheckpoint(value[key]);
    }
  }
}

function rendererlessCookieJarFingerprint(session) {
  let serialized = null;
  try {
    serialized = session.jar.serializeSync();
    return sha256(canonicalJson(serialized));
  } finally {
    eraseSerializedCookieCheckpoint(serialized);
  }
}

function reserveRendererlessResponseCheckpoint(session) {
  const transport = rendererlessTransportState(session);
  if (session.closed) throw new WebAuthError('auth_session_closed', 'authentication session is closed');
  if (transport.activeRequests !== 0 || transport.lease !== null || transport.checkpoint !== null) {
    throw new WebAuthError(
      'auth_session_checkpoint_busy',
      'rendererless session is not quiescent for a response checkpoint',
    );
  }
  const checkpoint = Object.freeze({
    generation: transport.generation,
    kind: 'awaited-response',
    jarSha256: rendererlessCookieJarFingerprint(session),
  });
  transport.checkpoint = checkpoint;
  return checkpoint;
}

function assertRendererlessResponseCheckpointCurrent(
  session,
  transport,
  checkpoint,
  expectedJarSha256 = null,
) {
  if (session.closed || transport.generation !== checkpoint.generation
    || transport.checkpoint !== checkpoint
    || (expectedJarSha256 !== null
      && rendererlessCookieJarFingerprint(session) !== expectedJarSha256)) {
    throw new WebAuthError(
      'auth_session_checkpoint_stale',
      'rendererless session changed during checkpoint capture',
    );
  }
}

function releaseRendererlessResponseCheckpoint(session, checkpoint) {
  const transport = rendererlessTransportState(session);
  if (transport.checkpoint === checkpoint) transport.checkpoint = null;
}

function invokeRendererlessCookieCheckpointCallback(
  session,
  transport,
  checkpoint,
  callback,
  detail = null,
) {
  let serialized = null;
  try {
    const allowSecureOnLocal = expectedRendererlessAllowSecureOnLocal(session.allowedOrigins);
    checkedRendererlessCookieJar(session.jar, { allowSecureOnLocal, owner: session });
    serialized = session.jar.serializeSync();
    const capturedSha256 = sha256(canonicalJson(serialized));
    const result = callback(serialized, detail);
    if (result !== null && result !== undefined
      && (typeof result === 'object' || typeof result === 'function')
      && typeof result.then === 'function') {
      Promise.resolve(result).catch(() => {});
      throw new WebAuthError(
        'auth_session_checkpoint_callback_async',
        'authenticated-session checkpoint callback must complete synchronously',
      );
    }
    if (session.closed || transport.generation !== checkpoint.generation
      || transport.checkpoint !== checkpoint
      || sha256(canonicalJson(session.jar.serializeSync())) !== capturedSha256) {
      throw new WebAuthError(
        'auth_session_checkpoint_stale',
        'rendererless session changed during checkpoint capture',
      );
    }
    return result;
  } finally {
    eraseSerializedCookieCheckpoint(serialized);
  }
}

async function invokeAwaitedRendererlessCookieCheckpointCallback(
  session,
  transport,
  checkpoint,
  callback,
  detail = null,
) {
  let serialized = null;
  try {
    const allowSecureOnLocal = expectedRendererlessAllowSecureOnLocal(session.allowedOrigins);
    checkedRendererlessCookieJar(session.jar, { allowSecureOnLocal, owner: session });
    serialized = session.jar.serializeSync();
    const capturedSha256 = sha256(canonicalJson(serialized));
    const result = await callback(serialized, detail);
    assertRendererlessResponseCheckpointCurrent(session, transport, checkpoint, capturedSha256);
    return result;
  } finally {
    eraseSerializedCookieCheckpoint(serialized);
  }
}

function destroyApplicationSecurityCookieLease(session, lease, terminalState) {
  const transport = rendererlessTransportStates.get(session);
  const record = applicationSecurityCookieLeaseRecords.get(lease);
  if (!record || record.owner !== session) return false;
  record.state = terminalState;
  record.body?.fill(0);
  record.body = null;
  record.snapshot?.destroy();
  record.snapshot = null;
  if (transport?.lease === lease) transport.lease = null;
  applicationSecurityCookieLeaseRecords.delete(lease);
  return true;
}

function ownedApplicationSecurityCookieLeaseRecord(session, lease, expectedState = 'ready') {
  const transport = rendererlessTransportState(session);
  const record = applicationSecurityCookieLeaseRecords.get(lease);
  if (!record || record.owner !== session || transport.lease !== lease
    || record.generation !== transport.generation || record.state !== expectedState) {
    throw new WebAuthError(
      'auth_application_cookie_lease_invalid',
      'application cookie dispatch lease is stale, foreign, or already consumed',
    );
  }
  return record;
}

function copiedLeaseBody(rawBody) {
  if (rawBody === null || rawBody === undefined) return null;
  if (!Buffer.isBuffer(rawBody)) {
    throw new WebAuthError(
      'auth_request_body_invalid',
      'leased application request body must be one exact byte buffer',
    );
  }
  if (rawBody.length > MAX_ACTION_BODY_BYTES) {
    throw new WebAuthError(
      'auth_request_body_too_large',
      'leased application request body exceeded its byte limit',
    );
  }
  return Buffer.from(rawBody);
}

function checkedCookieEchoHeaders(value) {
  if (!Array.isArray(value) || value.length > 16) {
    throw new WebAuthError(
      'auth_application_cookie_lease_invalid',
      'application cookie dispatch echo recipe set is invalid',
    );
  }
  const result = value.map(item => {
    if (!item || typeof item !== 'object' || Array.isArray(item)
      || canonicalJson(Object.keys(item).sort()) !== canonicalJson(['cookieName', 'headerName'])
      || typeof item.cookieName !== 'string' || item.cookieName.length < 1
      || Buffer.byteLength(item.cookieName, 'utf8') > 256
      || typeof item.headerName !== 'string'
      || !/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(item.headerName)
      || item.headerName === 'cookie') {
      throw new WebAuthError(
        'auth_application_cookie_lease_invalid',
        'application cookie dispatch echo recipe is invalid',
      );
    }
    return { cookieName: item.cookieName, headerName: item.headerName };
  });
  result.sort((left, right) => left.headerName.localeCompare(right.headerName));
  if (new Set(result.map(item => item.headerName)).size !== result.length) {
    throw new WebAuthError(
      'auth_application_cookie_lease_invalid',
      'application cookie dispatch echo recipes are ambiguous',
    );
  }
  return result;
}

function applicationSecurityCookieLeasePrivateHeaders(session, lease) {
  const record = ownedApplicationSecurityCookieLeaseRecord(session, lease);
  const headers = [[
    'cookie',
    Buffer.from(record.snapshot.borrowAmbientCookieHeaderBuffer()),
  ]];
  for (const recipe of record.cookieEchoHeaders) {
    headers.push([
      recipe.headerName,
      Buffer.from(record.snapshot
        .borrowScriptVisibleCookieEchoBuffer(recipe.cookieName)),
    ]);
  }
  headers.sort(([left], [right]) => left.localeCompare(right));
  return headers;
}

function applicationSecurityCookieLeaseSnapshot(session, lease) {
  return ownedApplicationSecurityCookieLeaseRecord(session, lease).snapshot;
}

export class RendererlessHttpSession {
  #closePromise = null;

  constructor({
    allowedOrigins,
    allowLoopbackHttp = false,
    maxBodyBytes = MAX_AUTH_BODY_BYTES,
    cookieJar = null,
  } = {}) {
    if (!Array.isArray(allowedOrigins) || allowedOrigins.length === 0) {
      throw new WebAuthError('auth_policy_invalid', 'at least one authentication origin is required');
    }
    if (typeof allowLoopbackHttp !== 'boolean') {
      throw new WebAuthError('auth_policy_invalid', 'loopback HTTP policy must be boolean');
    }
    this.allowLoopbackHttp = allowLoopbackHttp;
    this.allowedOrigins = new Set(allowedOrigins.map(value => canonicalUrl(value, { allowLoopbackHttp }).origin));
    this.maxBodyBytes = maxBodyBytes;
    const allowSecureOnLocal = expectedRendererlessAllowSecureOnLocal(this.allowedOrigins);
    const ownedCookieJar = checkedRendererlessCookieJar(cookieJar, { allowSecureOnLocal });
    Object.defineProperty(this, 'jar', {
      value: ownedCookieJar,
      enumerable: true,
      configurable: false,
      writable: false,
    });
    this.dispatcher = new Agent({
      connect: { timeout: 3_000 },
      headersTimeout: 5_000,
      bodyTimeout: 8_000,
      maxHeaderSize: 32 * 1024,
      connections: 2,
      pipelining: 1,
    });
    this.closed = false;
    rendererlessCookieJarOwners.set(this.jar, this);
    rendererlessTransportStates.set(this, {
      activeRequests: 0,
      checkpoint: null,
      generation: 0,
      lease: null,
    });
  }

  validate(input) {
    const url = canonicalUrl(input, { allowLoopbackHttp: this.allowLoopbackHttp });
    if (!this.allowedOrigins.has(url.origin)) throw new WebAuthError('auth_origin_refused', 'authentication attempted to leave its origin allowlist');
    return url;
  }

  async requestOnce(method, input, options = {}) {
    let {
      fields = null,
      rawBody = null,
      headers = {},
      bodyLimit = this.maxBodyBytes,
      dispatcherOverride = null,
      credentialsMode = 'same-origin',
      authenticatedSessionResponseCheckpoint = null,
    } = options;
    const internalCheckpoint =
      options[AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT] ?? null;
    const awaitedCheckpoint =
      options[AUTHENTICATED_SESSION_INTERNAL_AWAITED_RESPONSE_CHECKPOINT] === true;
    const internalCheckpointAssertion =
      options[AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT_ASSERTION] ?? null;
    const sourceEffectGuard = rendererlessSourceEffectGuards.get(this) ?? null;
    const suppliedEffectGuard = options[AUTHENTICATED_SESSION_INTERNAL_SOURCE_EFFECT_GUARD] ?? null;
    const transport = rendererlessTransportState(this);
    let sourceEffectBody = null;
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authentication session is closed');
    if (sourceEffectGuard !== suppliedEffectGuard) {
      throw new WebAuthError('auth_source_effect_reserved',
        'rendererless session is reserved for one private source effect');
    }
    if (sourceEffectGuard !== null) {
      sourceEffectGuard.assertCurrent();
      const bound = sourceEffectGuard.bound;
      if (rawBody !== null && (types.isProxy(rawBody)
        || typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody))) {
        throw new WebAuthError('auth_source_effect_request_mismatch',
          'private source effect requires inert request body bytes');
      }
      headers = snapshotSourceEffectHeaders(headers);
      const bytes = rawBody === null ? null : Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody);
      if (sourceEffectGuard.entered || fields !== null || method !== bound.method || input !== bound.url
        || credentialsMode !== bound.credentialsMode || bodyLimit !== bound.maxResponseBytes
        || canonicalJson(headers) !== bound.headersJson
        || (bytes?.length ?? 0) !== bound.bodyBytes
        || sha256(bytes ?? Buffer.alloc(0)) !== bound.bodySha256) {
        throw new WebAuthError('auth_source_effect_request_mismatch',
          'private source effect differs from its exact reserved request');
      }
      sourceEffectGuard.entered = true;
    }
    let responseCheckpoint = null;
    let responseCheckpointResult = null;
    const checkpointIsProviderOwned = internalCheckpoint !== null;
    const assertProviderOwnedCheckpoint = (expectedJarSha256 = null) => {
      if (!checkpointIsProviderOwned) return;
      if (typeof internalCheckpointAssertion !== 'function') {
        throw new WebAuthError(
          'auth_session_checkpoint_stale',
          'rendererless session response checkpoint lost its provider assertion',
        );
      }
      internalCheckpointAssertion(expectedJarSha256);
    };
    if (authenticatedSessionResponseCheckpoint !== null) {
      if (typeof authenticatedSessionResponseCheckpoint !== 'function'
        || (!['GET', 'HEAD'].includes(method)
          && !(sourceEffectGuard !== null && checkpointIsProviderOwned && awaitedCheckpoint))
        || !['same-origin', 'include'].includes(credentialsMode)) {
        throw new WebAuthError(
          'auth_session_response_checkpoint_invalid',
          'response checkpointing requires one credential-bearing GET or HEAD callback',
        );
      }
      if (transport.activeRequests !== 0 || transport.lease !== null) {
        throw new WebAuthError(
          'auth_session_checkpoint_busy',
          'rendererless session is not quiescent for a response checkpoint',
        );
      }
      if (checkpointIsProviderOwned) {
        if (!awaitedCheckpoint || transport.checkpoint !== internalCheckpoint
          || internalCheckpoint.kind !== 'awaited-response') {
          throw new WebAuthError(
            'auth_session_checkpoint_stale',
            'rendererless session response checkpoint is not owned by its provider',
          );
        }
        responseCheckpoint = internalCheckpoint;
      } else {
        if (transport.checkpoint !== null) {
          throw new WebAuthError(
            'auth_session_checkpoint_busy',
            'rendererless session is not quiescent for a response checkpoint',
          );
        }
        responseCheckpoint = Object.freeze({
          generation: transport.generation,
          kind: 'response',
        });
        transport.checkpoint = responseCheckpoint;
      }
    } else if (transport.checkpoint !== null) {
      throw new WebAuthError(
        'auth_session_checkpoint_reserved',
        'rendererless session is reserved for checkpoint capture',
      );
    }
    if (transport.lease !== null) {
      throw new WebAuthError(
        'auth_application_cookie_lease_reserved',
        'rendererless session is reserved for one exact application cookie dispatch',
      );
    }
    let response = null;
    const chunks = [];
    let compressed = null;
    let decoded = null;
    let responseReturned = false;
    transport.activeRequests += 1;
    try {
    if (sourceEffectGuard !== null) {
      // A trusted adapter may retain its supplied Buffer/header object. Own
      // inert copies before cookie access yields; later adapter mutations must
      // neither change the wire request nor redefine its original commitment.
      sourceEffectBody = rawBody === null ? null : Buffer.from(rawBody);
      rawBody = sourceEffectBody;
    }
    if (fields !== null && rawBody !== null) {
      throw new WebAuthError('auth_request_body_invalid', 'form fields and raw request body are mutually exclusive');
    }
    if (!['omit', 'same-origin', 'include'].includes(credentialsMode)) {
      throw new WebAuthError(
        'auth_credentials_mode_invalid',
        'rendererless request credentials mode is invalid',
      );
    }
    const url = this.validate(input);
    // tough-cookie's synchronous MemoryCookieStore updates lastAccessed (and
    // may remove expired entries) while getCookieString begins. Fence the
    // state before that owned native transition, then capture its exact
    // post-read state before the returned promise can yield to other work.
    assertProviderOwnedCheckpoint(internalCheckpoint?.jarSha256 ?? null);
    const cookieRead = credentialsMode === 'omit'
      ? null : this.jar.getCookieString(url.href);
    const postCookieReadFingerprint = checkpointIsProviderOwned
      ? rendererlessCookieJarFingerprint(this)
      : null;
    const cookie = cookieRead === null ? '' : await cookieRead;
    assertProviderOwnedCheckpoint(postCookieReadFingerprint);
    let body;
    if (fields !== null) body = new URLSearchParams(fields).toString();
    else if (rawBody !== null) {
      body = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody);
      if (body.length > MAX_ACTION_BODY_BYTES) {
        throw new WebAuthError('auth_request_body_too_large', 'raw request body exceeded its byte limit');
      }
    }
    const requestHeaders = requestTransportHeaders(headers);
    if (credentialsMode === 'omit') {
      for (const name of Object.keys(requestHeaders)) {
        if (name.toLowerCase() === 'cookie') delete requestHeaders[name];
      }
    }
    if (cookie) requestHeaders.cookie = cookie;
    if (fields !== null) requestHeaders['content-type'] = 'application/x-www-form-urlencoded';
    // Last application-level boundary before undici receives the request. No
    // await, callback, or authority mutation may sit between this and request.
    // In particular, a held cookie read cannot outlive the original source
    // intent, approval expiry, session owner or exclusive warm operation.
    sourceEffectGuard?.assertCurrent();
    if (sourceEffectGuard !== null) sourceEffectGuard.dispatched = true;
    try {
      response = await request(url, {
        dispatcher: dispatcherOverride ?? this.dispatcher,
        method,
        body,
        headers: requestHeaders,
        maxRedirections: 0,
        maxResponseSize: bodyLimit,
        headersTimeout: 5_000,
        bodyTimeout: 8_000,
      });
    } catch (error) {
      const failure = new WebAuthError('auth_transport_failed', `authentication transport failed: ${error.code ?? 'request_failed'}`, {
        retryable: true,
        ambiguous: !['GET', 'HEAD'].includes(method),
      });
      if (sourceEffectGuard !== null && checkpointIsProviderOwned && awaitedCheckpoint) {
        // A lost acknowledgement remains an uncertain effect. It is not,
        // however, evidence that this untouched local cookie jar was lost.
        // Only this pre-response native catch can classify that distinction.
        assertProviderOwnedCheckpoint(postCookieReadFingerprint);
        authenticatedSourceEffectPreResponseFailures.set(failure, Object.freeze({
          rawSession: this, reservation: internalCheckpoint, guard: sourceEffectGuard,
          jarSha256: postCookieReadFingerprint,
        }));
      }
      throw failure;
    }
    assertProviderOwnedCheckpoint(postCookieReadFingerprint);
    try {
      let acceptedSetCookieValues = [];
      if (credentialsMode !== 'omit') {
        acceptedSetCookieValues = validatedLiveSetCookieValues(response.headers);
        for (const value of acceptedSetCookieValues) {
          try {
            await this.jar.setCookie(value, url.href);
          } catch {
            throw new WebAuthError('auth_cookie_invalid', 'authentication response supplied an invalid cookie');
          }
          assertProviderOwnedCheckpoint();
        }
      }
      if (responseCheckpoint !== null) {
        const detail = Object.freeze({
          schema: 'apc-authenticated-session-response-checkpoint-detail.v1',
          cookieMutationCount: acceptedSetCookieValues.length,
        });
        responseCheckpointResult = awaitedCheckpoint
          ? await invokeAwaitedRendererlessCookieCheckpointCallback(
            this,
            transport,
            responseCheckpoint,
            authenticatedSessionResponseCheckpoint,
            detail,
          )
          : invokeRendererlessCookieCheckpointCallback(
            this,
            transport,
            responseCheckpoint,
            authenticatedSessionResponseCheckpoint,
            detail,
          );
      }
    } catch (error) {
      // The checkpoint failure itself is returned to the caller. Destroying the
      // unread body with that Error can emit a second unhandled stream error.
      response.body?.once?.('error', () => {});
      response.body?.destroy?.();
      throw error;
    }
    // This is deliberately outside Set-Cookie/checkpoint error translation:
    // an owner fence lost after the awaited callback is not a cookie failure.
    assertProviderOwnedCheckpoint();
    let compressedBytes = 0;
    let currentChunk = null;
    try {
      for await (const chunk of response.body) {
        currentChunk = chunk;
        assertProviderOwnedCheckpoint();
        compressedBytes += chunk.length;
        if (compressedBytes > bodyLimit) {
          currentChunk.fill(0);
          currentChunk = null;
          throw new WebAuthError('auth_body_too_large', 'authentication response exceeded its byte limit');
        }
        chunks.push(chunk);
        currentChunk = null;
      }
    } catch (error) {
      currentChunk?.fill(0);
      if (error instanceof WebAuthError) throw error;
      throw new WebAuthError('auth_body_failed', 'authentication response body could not be read', {
        retryable: true,
        ambiguous: !['GET', 'HEAD'].includes(method),
      });
    }
    compressed = Buffer.concat(chunks, compressedBytes);
    const encoding = String(response.headers['content-encoding'] ?? 'identity').toLowerCase();
    decoded = method === 'HEAD' ? Buffer.alloc(0) : boundedDecode(compressed, encoding, bodyLimit);
    const location = typeof response.headers.location === 'string' ? response.headers.location : null;
    const result = {
      url: url.href,
      status: response.statusCode,
      contentType: String(response.headers['content-type'] ?? ''),
      location,
      responseHeaders: sanitizedWarmResponseHeaders(response.headers),
      body: decoded,
      compressedBytes,
      decodedBytes: decoded.length,
      bodySha256: sha256(decoded),
    };
    const releaseCheckpoint =
      responseCheckpointResult?.[AUTHENTICATED_SESSION_RESPONSE_RELEASE] ?? null;
    if (releaseCheckpoint !== null) {
      try {
        const releaseFingerprint = rendererlessCookieJarFingerprint(this);
        const releaseResult = awaitedCheckpoint
          ? await releaseCheckpoint()
          : releaseCheckpoint();
        assertProviderOwnedCheckpoint();
        if (!awaitedCheckpoint && releaseResult !== null && releaseResult !== undefined
          && (typeof releaseResult === 'object' || typeof releaseResult === 'function')
          && typeof releaseResult.then === 'function') {
          Promise.resolve(releaseResult).catch(() => {});
          throw new WebAuthError(
            'auth_session_checkpoint_callback_async',
            'authenticated-session response release checkpoint must complete synchronously',
          );
        }
        assertRendererlessResponseCheckpointCurrent(
          this,
          transport,
          responseCheckpoint,
          releaseFingerprint,
        );
      } catch (error) {
        decoded.fill(0);
        compressed.fill(0);
        for (const chunk of chunks) chunk.fill(0);
        throw error;
      }
    }
    if (sourceEffectGuard?.adapterPath === true) {
      // Capture the native result before an adapter can inspect or mutate it.
      // Identity proves which request settled; an owned copy proves the bytes
      // and metadata we later publish, even if that same object was modified.
      sourceEffectGuard.response = result;
      sourceEffectGuard.responseSnapshot = Object.freeze({ ...result,
        responseHeaders: Object.freeze({ ...result.responseHeaders }), body: Buffer.from(decoded) });
    }
    responseReturned = true;
    return result;
    } finally {
      sourceEffectBody?.fill(0);
      if (!responseReturned) {
        response?.body?.once?.('error', () => {});
        response?.body?.destroy?.();
        decoded?.fill(0);
        compressed?.fill(0);
        for (const chunk of chunks) chunk.fill(0);
      }
      transport.activeRequests -= 1;
      if (!checkpointIsProviderOwned
        && responseCheckpoint !== null && transport.checkpoint === responseCheckpoint) {
        transport.checkpoint = null;
      }
    }
  }

  async reserveApplicationSecurityCookieDispatch({
    method,
    input,
    headers = {},
    rawBody = null,
    bodyLimit = MAX_ACTION_RESPONSE_BYTES,
    requestDigest,
    cookieEchoHeaders = [],
  } = {}) {
    const transport = rendererlessTransportState(this);
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authentication session is closed');
    if (rendererlessSourceEffectGuards.has(this)) throw new WebAuthError(
      'auth_source_effect_reserved', 'private source effect excludes another application cookie lease',
    );
    if (transport.checkpoint !== null) {
      throw new WebAuthError(
        'auth_session_checkpoint_reserved',
        'rendererless session is reserved for checkpoint capture',
      );
    }
    if (!/^[A-Z]+$/u.test(method ?? '') || ['GET', 'HEAD'].includes(method)) {
      throw new WebAuthError(
        'auth_action_method_invalid',
        'leased application dispatch requires one mutating HTTP method',
      );
    }
    if (!Number.isInteger(bodyLimit) || bodyLimit <= 0 || bodyLimit > 2 * 1024 * 1024
      || !/^[a-f0-9]{64}$/u.test(requestDigest ?? '')) {
      throw new WebAuthError(
        'auth_application_cookie_lease_invalid',
        'application cookie dispatch lease request identity is invalid',
      );
    }
    const url = this.validate(input);
    const callerHeaders = validatedApplicationHeaders(headers);
    const body = copiedLeaseBody(rawBody);
    let echoes;
    try {
      echoes = checkedCookieEchoHeaders(cookieEchoHeaders);
    } catch (error) {
      body?.fill(0);
      throw error;
    }
    if (transport.activeRequests !== 0 || transport.lease !== null) {
      body?.fill(0);
      throw new WebAuthError(
        'auth_application_cookie_lease_busy',
        'rendererless session already has an active request or cookie dispatch lease',
      );
    }
    const lease = new OpaqueApplicationSecurityCookieDispatchLease();
    const record = {
      owner: this,
      generation: transport.generation,
      state: 'snapshot_pending',
      method,
      url: url.href,
      headersJson: canonicalJson(callerHeaders),
      body,
      bodySha256: sha256(body ?? Buffer.alloc(0)),
      bodyBytes: body?.length ?? 0,
      bodyLimit,
      requestDigest,
      cookieEchoHeaders: echoes,
      snapshot: null,
    };
    applicationSecurityCookieLeaseRecords.set(lease, record);
    transport.lease = lease;
    try {
      const snapshot = await captureApplicationSecurityCookieSnapshot({
        jar: this.jar,
        target: url.href,
        requiredScriptVisibleCookieNames: echoes.map(item => item.cookieName),
      });
      if (this.closed || transport.generation !== record.generation
        || transport.lease !== lease || record.state !== 'snapshot_pending') {
        snapshot.destroy();
        throw new WebAuthError(
          'auth_session_closed',
          'rendererless session closed while reserving application cookie dispatch',
        );
      }
      record.snapshot = snapshot;
      record.state = 'ready';
      return lease;
    } catch (error) {
      destroyApplicationSecurityCookieLease(this, lease, 'aborted');
      if (this.closed || transport.generation !== record.generation) {
        throw new WebAuthError(
          'auth_session_closed',
          'rendererless session closed while reserving application cookie dispatch',
        );
      }
      if (error instanceof WebAuthError) throw error;
      throw new WebAuthError(
        error.code ?? 'auth_application_cookie_snapshot_invalid',
        `application cookie dispatch snapshot failed: ${error.message}`,
      );
    }
  }

  cancelApplicationSecurityCookieDispatch(lease) {
    const record = applicationSecurityCookieLeaseRecords.get(lease);
    if (!record || record.owner !== this) return false;
    if (record.state === 'network_started') return false;
    return destroyApplicationSecurityCookieLease(this, lease, 'aborted');
  }

  async requestWithApplicationSecurityCookieLease(lease, {
    method,
    input,
    headers = {},
    rawBody = null,
    bodyLimit = MAX_ACTION_RESPONSE_BYTES,
    requestDigest,
    dispatcherOverride = null,
    credentialsMode = 'same-origin',
  } = {}) {
    let record;
    let callerBody = null;
    try {
      record = ownedApplicationSecurityCookieLeaseRecord(this, lease);
      if (!['same-origin', 'include'].includes(credentialsMode)) {
        throw new WebAuthError(
          'auth_application_cookie_credentials_mode_mismatch',
          'application cookie lease requires an exact credential-bearing Fetch mode',
        );
      }
      const target = this.validate(input);
      const callerHeaders = validatedApplicationHeaders(headers);
      callerBody = copiedLeaseBody(rawBody);
      const bodyMatches = record.body === null
        ? callerBody === null
        : callerBody !== null && callerBody.length === record.body.length
          && timingSafeEqual(callerBody, record.body);
      if (this.closed || record.method !== method || record.url !== target.href
        || record.headersJson !== canonicalJson(callerHeaders)
        || record.bodyLimit !== bodyLimit || record.requestDigest !== requestDigest
        || record.bodySha256 !== sha256(callerBody ?? Buffer.alloc(0))
        || record.bodyBytes !== (callerBody?.length ?? 0) || !bodyMatches) {
        destroyApplicationSecurityCookieLease(this, lease, 'aborted');
        throw new WebAuthError(
          'auth_application_cookie_lease_request_mismatch',
          'application cookie dispatch request differs from its exact reserved lease',
        );
      }
      const privateHeaders = applicationSecurityCookieLeasePrivateHeaders(this, lease);
      const requestHeaders = requestTransportHeaders(callerHeaders);
      try {
        for (const [name, bytes] of privateHeaders) {
          requestHeaders[name] = bytes.toString('utf8');
        }
      } finally {
        for (const [, bytes] of privateHeaders) bytes.fill(0);
      }
      record.state = 'network_started';
      let response;
      try {
        const pendingResponse = request(target, {
          dispatcher: dispatcherOverride ?? this.dispatcher,
          method,
          body: record.body,
          headers: requestHeaders,
          maxRedirections: 0,
          maxResponseSize: bodyLimit,
          headersTimeout: 5_000,
          bodyTimeout: 8_000,
        });
        response = await pendingResponse;
      } catch (error) {
        throw new WebAuthError(
          'auth_transport_failed',
          `authentication transport failed: ${error.code ?? 'request_failed'}`,
          { retryable: false, ambiguous: true },
        );
      }
      for (const value of validatedLiveSetCookieValues(response.headers, { ambiguous: true })) {
        try {
          await this.jar.setCookie(value, target.href);
        } catch {
          throw new WebAuthError(
            'auth_cookie_invalid',
            'authentication response supplied an invalid cookie',
            { ambiguous: true },
          );
        }
      }
      const chunks = [];
      let compressedBytes = 0;
      try {
        for await (const chunk of response.body) {
          compressedBytes += chunk.length;
          if (compressedBytes > bodyLimit) {
            throw new WebAuthError(
              'auth_body_too_large',
              'authentication response exceeded its byte limit',
              { ambiguous: true },
            );
          }
          chunks.push(chunk);
        }
      } catch (error) {
        if (error instanceof WebAuthError) throw error;
        throw new WebAuthError(
          'auth_body_failed',
          'authentication response body could not be read',
          { retryable: false, ambiguous: true },
        );
      }
      const compressed = Buffer.concat(chunks, compressedBytes);
      const encoding = String(response.headers['content-encoding'] ?? 'identity').toLowerCase();
      let decoded;
      try {
        decoded = boundedDecode(compressed, encoding, bodyLimit);
      } catch (error) {
        throw new WebAuthError(
          error.code ?? 'auth_decode_failed',
          'authentication response decoding failed after application dispatch',
          { retryable: false, ambiguous: true },
        );
      }
      const location = typeof response.headers.location === 'string'
        ? response.headers.location : null;
      return {
        url: target.href,
        status: response.statusCode,
        contentType: String(response.headers['content-type'] ?? ''),
        location,
        responseHeaders: sanitizedWarmResponseHeaders(response.headers),
        body: decoded,
        compressedBytes,
        decodedBytes: decoded.length,
        bodySha256: sha256(decoded),
      };
    } finally {
      callerBody?.fill(0);
      if (record) destroyApplicationSecurityCookieLease(this, lease, 'destroyed');
    }
  }

  async requestFollowingRedirects(method, input, options = {}) {
    let currentMethod = method;
    let currentUrl = input;
    let currentOptions = options;
    const redirects = [];
    for (let count = 0; count <= MAX_REDIRECTS_PER_REQUEST; count += 1) {
      const response = await this.requestOnce(currentMethod, currentUrl, currentOptions);
      if (!REDIRECT_STATUSES.has(response.status) || !response.location) return { ...response, redirects };
      if (count === MAX_REDIRECTS_PER_REQUEST) throw new WebAuthError('auth_redirect_limit', 'authentication redirect budget was exhausted');
      const next = this.validate(new URL(response.location, response.url).href);
      redirects.push({ from: safeTraceUrl(response.url), to: safeTraceUrl(next.href), status: response.status });
      let nextMethod = currentMethod;
      let nextOptions = currentOptions;
      if (response.status === 303
        || ((response.status === 301 || response.status === 302) && currentMethod === 'POST')) {
        nextMethod = 'GET';
        nextOptions = {};
      }
      const nextHasBody = nextOptions?.fields !== null && nextOptions?.fields !== undefined
        || nextOptions?.rawBody !== null && nextOptions?.rawBody !== undefined;
      if (next.origin !== new URL(response.url).origin
        && (!['GET', 'HEAD'].includes(nextMethod) || nextHasBody)) {
        throw new WebAuthError(
          'auth_cross_origin_body_redirect_refused',
          'authentication refused to replay a request body across origins',
        );
      }
      currentMethod = nextMethod;
      currentOptions = nextOptions;
      currentUrl = next.href;
    }
    throw new WebAuthError('auth_redirect_limit', 'authentication redirect budget was exhausted');
  }

  async cookieNames(input) {
    const generation = beginRendererlessCookieStateRead(this);
    try {
      const cookies = await this.jar.getCookies(this.validate(input).href);
      assertRendererlessCookieStateReadCurrent(this, generation);
      return cookies.map(cookie => cookie.key).sort();
    } finally {
      finishRendererlessCookieStateRead(this, generation);
    }
  }

  async assertNoCookieAuthorityInPublicValue(value) {
    if (typeof value !== 'string') {
      throw new WebAuthError(
        'auth_public_value_invalid',
        'public authority-erasure inspection requires serialized text',
      );
    }
    const generation = beginRendererlessCookieStateRead(this);
    try {
      const cookies = await new Promise((resolve, reject) => {
        this.jar.store.getAllCookies((error, result) => {
          if (error) reject(error);
          else resolve(result ?? []);
        });
      });
      assertRendererlessCookieStateReadCurrent(this, generation);
      for (const cookie of cookies) {
        const secret = typeof cookie?.value === 'string' ? cookie.value : '';
        if (secret.length < 8) continue;
        const variants = new Set([
          secret,
          encodeURIComponent(secret),
          Buffer.from(secret, 'utf8').toString('base64'),
          Buffer.from(secret, 'utf8').toString('base64url'),
        ]);
        if ([...variants].some(candidate => candidate.length >= 8 && value.includes(candidate))) {
          throw new WebAuthError(
            'auth_public_value_retained_cookie',
            'public compiler value retained private cookie authority',
          );
        }
      }
      return true;
    } finally {
      finishRendererlessCookieStateRead(this, generation);
    }
  }

  captureAuthenticatedSessionCookieCheckpoint(callback) {
    if (typeof callback !== 'function') {
      throw new WebAuthError(
        'auth_session_checkpoint_callback_invalid',
        'authenticated-session checkpoint capture requires one synchronous callback',
      );
    }
    const transport = rendererlessTransportState(this);
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authentication session is closed');
    if (transport.activeRequests !== 0 || transport.lease !== null
      || transport.checkpoint !== null) {
      throw new WebAuthError(
        'auth_session_checkpoint_busy',
        'rendererless session is not quiescent for checkpoint capture',
      );
    }
    const checkpoint = Object.freeze({ generation: transport.generation });
    transport.checkpoint = checkpoint;
    try {
      return invokeRendererlessCookieCheckpointCallback(
        this,
        transport,
        checkpoint,
        callback,
      );
    } finally {
      if (transport.checkpoint === checkpoint) transport.checkpoint = null;
    }
  }

  async close() {
    if (this.#closePromise) return this.#closePromise;
    if (this.closed) return undefined;
    const transport = rendererlessTransportState(this);
    if (transport.checkpoint !== null) {
      throw new WebAuthError(
        'auth_session_checkpoint_reserved',
        'rendererless session cannot close during checkpoint capture',
      );
    }
    this.closed = true;
    transport.generation += 1;
    if (transport.lease !== null) {
      const record = applicationSecurityCookieLeaseRecords.get(transport.lease);
      if (record?.state !== 'network_started') {
        destroyApplicationSecurityCookieLease(this, transport.lease, 'aborted');
      }
    }
    this.#closePromise = (async () => {
      let closeError = null;
      try {
        await this.dispatcher.close();
      } catch (error) {
        closeError = error;
      } finally {
        try {
          await this.jar.removeAllCookies();
        } catch (error) {
          closeError ??= error;
        }
      }
      rendererlessCookieJarOwners.delete(this.jar);
      if (closeError) throw closeError;
    })();
    return this.#closePromise;
  }
}

function validateForm(form, responseUrl, session) {
  if (!['GET', 'POST'].includes(form.method)) throw new WebAuthError('auth_form_method_refused', 'authentication form method is not GET or POST');
  if (!['', 'application/x-www-form-urlencoded'].includes(form.enctype)) {
    throw new WebAuthError('auth_form_encoding_refused', 'authentication form encoding is unsupported');
  }
  return session.validate(new URL(form.action || responseUrl, responseUrl).href);
}

async function submitForm(session, response, form, overrides = {}) {
  const action = validateForm(form, response.url, session);
  const fields = successfulControls(form, overrides);
  return session.requestFollowingRedirects(form.method, action.href, {
    fields,
    headers: { origin: new URL(response.url).origin, referer: response.url },
  });
}

export async function authenticateRendererless({
  targetUrl,
  credentialOrigin,
  allowedOrigins,
  credential,
  readMfa,
  allowLoopbackHttp = false,
  maxSteps = MAX_AUTH_STEPS,
  session = null,
} = {}) {
  const target = canonicalUrl(targetUrl, { allowLoopbackHttp });
  const credentialSite = canonicalUrl(credentialOrigin, { allowLoopbackHttp });
  if (!credential || typeof credential.text !== 'function' || typeof credential.destroy !== 'function') {
    throw new WebAuthError('credential_unavailable', 'an ephemeral broker credential is required');
  }
  const origins = [...new Set([target.origin, credentialSite.origin, ...(allowedOrigins ?? [])])];
  const ownedSession = session === null;
  const activeSession = session ?? new RendererlessHttpSession({ allowedOrigins: origins, allowLoopbackHttp });
  const trace = [];
  const compiledAuthState = {
    commitmentKey: randomBytes(32),
    requestCommitments: new Set(),
    navigationCount: 0,
    localStorage: new Map(),
  };
  const clearCompiledAuthState = () => {
    compiledAuthState.commitmentKey.fill(0);
    compiledAuthState.requestCommitments.clear();
    compiledAuthState.localStorage.clear();
  };
  let credentialsSubmitted = false;
  let protectedTargetObserved = false;
  const authenticationOrigins = new Set([credentialSite.origin]);
  let response;
  try {
    response = await activeSession.requestFollowingRedirects('GET', target.href);
    for (let step = 0; step < maxSteps; step += 1) {
      if (response.status === 429) throw new WebAuthError('auth_rate_limited', 'identity provider rate-limited authentication', { retryable: true });
      if (response.status >= 500) throw new WebAuthError('auth_server_failed', 'identity provider returned a server failure', { retryable: true });
      if (!response.contentType.toLowerCase().includes('text/html')) {
        throw new WebAuthError('auth_content_type_unknown', 'authentication reached an unsupported non-HTML state');
      }
      for (const redirect of response.redirects ?? []) {
        try {
          const from = new URL(redirect.from).origin;
          const to = new URL(redirect.to).origin;
          authenticationOrigins.add(from);
          authenticationOrigins.add(to);
          if ((from === target.origin && to !== target.origin)
            || (credentialsSubmitted && to === target.origin && redirect.from !== redirect.to)) {
            protectedTargetObserved = true;
          }
        } catch {}
      }
      const document = parseAuthDocument(response.body);
      const cookieNames = await activeSession.cookieNames(response.url);
      const state = classifyDocument(document, response.url, target.origin, credentialSite.origin, {
        credentialsSubmitted,
        cookieNames,
        protectedTargetObserved,
      });
      trace.push({ step, url: safeTraceUrl(response.url), kind: state.kind, status: response.status });
      authenticationOrigins.add(new URL(response.url).origin);
      if (state.kind === 'authenticated') {
        credential.destroy();
        clearCompiledAuthState();
        return {
          schema: 'uwc-rendererless-auth-result.v1',
          status: 'authenticated_unverified_principal',
          session: activeSession,
          sessionRef: `uwc-session://${randomUUID()}`,
          targetOrigin: target.origin,
          credentialOrigin: credentialSite.origin,
          finalUrl: response.url,
          trace,
          authenticationOrigins: [...authenticationOrigins].sort(),
          sessionWitness: {
            schema: 'apc-rendererless-session-witness.v1',
            kind: 'protected_target_round_trip',
            protectedTargetObserved,
            targetTransportStateObserved: cookieNames.length > 0,
            principalVerified: false,
          },
          requestCount: trace.length + response.redirects.length,
          cookieNames: await activeSession.cookieNames(target.href),
          credentialAccess: true,
          targetCodeExecuted: false,
        };
      }
      if (state.kind === 'credential') {
        if (credentialsSubmitted) throw new WebAuthError('credential_rejected', 'identity provider returned to the credential challenge');
        const action = validateForm(state.form, response.url, activeSession);
        if (action.origin !== credentialSite.origin) throw new WebAuthError('credential_origin_refused', 'credential form action does not match the broker-authorized credential origin');
        if (!hasCompiledCredentialChallengeEvidence(document, state, new URL(response.url))) {
          throw new WebAuthError('auth_credential_form_unproved', 'password form does not establish a supported sign-in operation', {
            diagnostic: sanitizedStateDiagnostic({ response, document, trace, credentialsSubmitted, cookieNames }),
          });
        }
        const values = credential.text();
        const overrides = { [state.passwordField]: values.password };
        for (const usernameField of state.usernameFields) overrides[usernameField] = values.username;
        credentialsSubmitted = true;
        response = await submitForm(activeSession, response, state.form, overrides);
        credential.destroy();
        continue;
      }
      if (state.kind === 'mfa_otp') {
        if (typeof readMfa !== 'function') throw new WebAuthError('mfa_required', 'MFA input is required on the attached terminal');
        const otp = String(await readMfa({ kind: 'otp', url: safeTraceUrl(response.url) })).trim();
        if (!/^[0-9A-Za-z-]{4,16}$/u.test(otp)) throw new WebAuthError('mfa_invalid', 'MFA input must be 4-16 letters, digits, or hyphens');
        response = await submitForm(activeSession, response, state.form, { [state.otpField]: otp });
        continue;
      }
      if (state.kind === 'mfa_choice') {
        response = await submitForm(activeSession, response, state.form, { [state.choiceField]: state.choiceValue });
        continue;
      }
      if (state.kind === 'mfa_factor_selection') {
        throw new WebAuthError('mfa_factor_selection_required', 'rendererless authentication reached an MFA factor selection screen', {
          diagnostic: {
            schema: 'uwc-mfa-factor-screen.v1',
            reached: true,
            url: safeTraceUrl(response.url),
            factors: state.factors,
            factorCount: state.factors.length,
            trace,
            targetCodeExecuted: false,
            dispatched: false,
          },
        });
      }
      if (state.kind === 'mfa_account_unavailable') {
        throw new WebAuthError(
          'mfa_account_unavailable',
          'identity provider reported that the account MFA state is unavailable',
          {
            diagnostic: sanitizedStateDiagnostic({
              response,
              document,
              trace,
              credentialsSubmitted,
              cookieNames,
            }),
          },
        );
      }
      if (state.kind === 'protocol_continuation' || state.kind === 'opaque_protocol_continuation') {
        response = await submitForm(activeSession, response, state.form);
        continue;
      }
      if (state.kind === 'static_continuation') {
        response = await activeSession.requestFollowingRedirects('GET', state.url);
        continue;
      }
      const compiledAdvance = credentialsSubmitted
        ? await tryAdvanceCompiledAuth(activeSession, response, document, credentialSite.origin, trace, compiledAuthState, readMfa)
        : null;
      if (compiledAdvance?.kind === 'factor_screen') {
        throw new WebAuthError('mfa_factor_selection_required', 'rendererless authentication reached the MFA factor screen', {
          diagnostic: compiledAdvance.diagnostic,
        });
      }
      if (compiledAdvance?.kind === 'response') {
        trace.push(...compiledAdvance.traceEntries);
        response = compiledAdvance.response;
        continue;
      }
      throw new WebAuthError('auth_state_unknown', 'rendererless authentication reached an unknown state', {
        diagnostic: sanitizedStateDiagnostic({ response, document, trace, credentialsSubmitted, cookieNames }),
      });
    }
    throw new WebAuthError('auth_step_limit', 'authentication step budget was exhausted');
  } catch (error) {
    clearCompiledAuthState();
    credential.destroy();
    if (ownedSession) await activeSession.close();
    if (error instanceof WebAuthError) throw error;
    const wrapped = new WebAuthError('auth_failed', 'rendererless authentication failed safely');
    Object.defineProperty(wrapped, 'cause', { value: error, enumerable: false });
    throw wrapped;
  }
}

export function claimAuthenticatedSessionResponseCheckpointOwner(mediated) {
  const capability = authenticatedSessionCheckpointOwnerCapabilityBySession.get(mediated);
  if (!capability) {
    throw new WebAuthError(
      'auth_session_response_checkpoint_owner_unavailable',
      'authenticated-session response checkpoint ownership is unavailable',
    );
  }
  authenticatedSessionCheckpointOwnerCapabilityBySession.delete(mediated);
  return capability;
}

// Awaited checkpoint ownership is pinned to these source-owned rendererless
// methods. An own-method replacement after reservation cannot gain access to
// the private option symbols or redirect cleanup to another raw session.
const nativeRendererlessRequestOnce = RendererlessHttpSession.prototype.requestOnce;
const nativeRendererlessClose = RendererlessHttpSession.prototype.close;

export function installAuthenticatedSessionResponseCheckpointHandler(
  ownerCapability,
  handler,
) {
  const synchronousShape = handler && typeof handler === 'object' && !Array.isArray(handler)
    && canonicalJson(Object.keys(handler).sort()) === canonicalJson(['begin']);
  const synchronousBegin = synchronousShape ? Object.getOwnPropertyDescriptor(handler, 'begin') : null;
  const synchronousHandler = synchronousBegin && Object.hasOwn(synchronousBegin, 'value')
    && synchronousBegin.enumerable === true && typeof synchronousBegin.value === 'function';
  let awaitedBegin = null;
  if (handler && typeof handler === 'object' && !Array.isArray(handler)
    && canonicalJson(Object.keys(handler).sort()) === canonicalJson(['begin', 'mode'])) {
    const begin = Object.getOwnPropertyDescriptor(handler, 'begin');
    const mode = Object.getOwnPropertyDescriptor(handler, 'mode');
    if (begin && mode && Object.hasOwn(begin, 'value') && Object.hasOwn(mode, 'value')
      && begin.enumerable === true && mode.enumerable === true
      && mode.value === 'awaited-response-checkpoint-v1'
      && typeof begin.value === 'function') {
      awaitedBegin = begin.value;
    }
  }
  const awaitedHandler = awaitedBegin !== null;
  const provider = authenticatedSessionCheckpointOwnerCapabilities.get(ownerCapability);
  if (!provider || provider.closed
    || (!synchronousHandler && !awaitedHandler)
    || authenticatedSessionAwaitedCheckpointHolds.has(provider)
    || authenticatedSessionResponseCheckpointHandlers.has(provider)) {
    throw new WebAuthError(
      'auth_session_response_checkpoint_owner_invalid',
      'authenticated-session response checkpoint owner installation is invalid',
    );
  }
  authenticatedSessionCheckpointOwnerCapabilities.delete(ownerCapability);
  authenticatedSessionResponseCheckpointHandlers.set(provider, Object.freeze({
    begin: awaitedHandler ? awaitedBegin : synchronousBegin.value,
    mode: awaitedHandler ? 'awaited-response-checkpoint-v1' : 'synchronous',
  }));
  return true;
}

// This is intentionally separate from handler installation. Claiming an owner
// capability grants both private rights, but installation consumes only the
// one-time response-handler right; a capture uses the retained capture map and
// is never selectable through RendererlessHttpSession's public API.
export async function captureAuthenticatedSessionCookieCheckpointAsync(
  ownerCapability,
  callback,
) {
  const provider = authenticatedSessionAwaitedCookieCaptureCapabilities.get(ownerCapability);
  const dispatch = provider
    ? authenticatedSessionAwaitedCookieCaptureDispatches.get(provider)
    : null;
  if (!provider || provider.closed || typeof callback !== 'function' || typeof dispatch !== 'function') {
    throw new WebAuthError(
      'auth_session_awaited_cookie_capture_owner_invalid',
      'awaited authenticated-session cookie capture requires one live private owner capability',
    );
  }
  return dispatch(callback);
}

export class AuthenticatedSessionProvider {
  #acquireInProgress = false;
  #checkpointedInvocation = null;
  #checkpointedRawSession = null;
  #checkpointedRequestSettlement = null;
  #closePromise = null;
  #ownedRawSession = null;
  #ownedRawSessionClose = null;

  constructor(authResult, { allowedArtifactOrigins = null } = {}) {
    if (!authResult?.session || !authResult?.sessionRef || !authResult?.targetOrigin) {
      throw new WebAuthError('auth_session_invalid', 'authenticated session result is invalid');
    }
    const ownedRawSession = authResult.session;
    this.session = ownedRawSession;
    this.#ownedRawSession = ownedRawSession;
    const capturedClose = ownedRawSession.close;
    this.#ownedRawSessionClose = rendererlessTransportStates.has(ownedRawSession)
      ? () => nativeRendererlessClose.call(ownedRawSession)
      : typeof capturedClose === 'function'
        ? () => Reflect.apply(capturedClose, ownedRawSession, [])
        : null;
    this.sessionRef = authResult.sessionRef;
    this.allowedArtifactOrigins = new Set(allowedArtifactOrigins ?? [authResult.targetOrigin]);
    this.providerName = 'uwc_rendererless_authenticated_session';
    this.closed = false;
    authenticatedSessionAwaitedCookieCaptureDispatches.set(
      this,
      callback => this.#captureAwaitedCookieCheckpoint(callback),
    );
    authenticatedSessionProviderAwaitedDispatches.set(
      this,
      request => this.#dispatchAwaitedResponseCheckpoint(request),
    );
    authenticatedSessionProviderOwnedCloses.set(
      this,
      () => this.#closeOwnedRawSession(),
    );
  }

  #assertAwaitedResponseCheckpointCurrent(
    invocation,
    rawSession,
    reservation,
    expectedJarSha256 = null,
  ) {
    if (this.closed || invocation.abortController.signal.aborted
      || this.#checkpointedInvocation !== invocation
      || this.#checkpointedRawSession !== rawSession
      || this.session !== rawSession) {
      throw new WebAuthError(
        'auth_session_checkpoint_stale',
        'authenticated-session response checkpoint owner changed during reconciliation',
      );
    }
    assertRendererlessResponseCheckpointCurrent(
      rawSession,
      rendererlessTransportState(rawSession),
      reservation,
      expectedJarSha256,
    );
  }

  async #captureAwaitedCookieCheckpoint(callback) {
    if (this.closed || this.#acquireInProgress || this.#checkpointedInvocation !== null
      || authenticatedSessionAwaitedCheckpointHolds.has(this)) {
      throw new WebAuthError(
        'auth_session_checkpoint_busy',
        'authenticated-session already has one awaited checkpoint hold',
      );
    }
    this.#acquireInProgress = true;
    authenticatedSessionAwaitedCheckpointHolds.add(this);
    let rawSession = null;
    let reservation = null;
    let invocation = null;
    let settlement = null;
    let resolveSettlement = null;
    let closeAfterFailure = false;
    try {
      rawSession = this.session;
      reservation = reserveRendererlessResponseCheckpoint(rawSession);
      invocation = Object.freeze({ abortController: new AbortController() });
      settlement = new Promise(resolve => { resolveSettlement = resolve; });
      this.#checkpointedInvocation = invocation;
      this.#checkpointedRawSession = rawSession;
      this.#checkpointedRequestSettlement = settlement;
      this.#assertAwaitedResponseCheckpointCurrent(
        invocation,
        rawSession,
        reservation,
        reservation.jarSha256,
      );
      const captured = await invokeAwaitedRendererlessCookieCheckpointCallback(
        rawSession,
        rendererlessTransportState(rawSession),
        reservation,
        async cookieJar => {
          const result = await callback(cookieJar, Object.freeze({
            abortSignal: invocation.abortController.signal,
          }));
          this.#assertAwaitedResponseCheckpointCurrent(invocation, rawSession, reservation);
          return result;
        },
      );
      this.#assertAwaitedResponseCheckpointCurrent(invocation, rawSession, reservation);
      return captured;
    } catch (error) {
      // Failure to obtain the reservation has not invoked the owner's capture
      // callback or changed custody. Preserve ordinary contention taxonomy.
      if (reservation === null) throw error;
      closeAfterFailure = true;
      throw markAuthenticatedSessionResponseCheckpointFailure(error);
    } finally {
      if (reservation !== null) releaseRendererlessResponseCheckpoint(rawSession, reservation);
      const closeAfterFailurePromise = closeAfterFailure
        ? this.#closeOwnedRawSession().catch(() => undefined)
        : null;
      if (this.#checkpointedInvocation === invocation) {
        this.#checkpointedInvocation = null;
      }
      if (this.#checkpointedRawSession === rawSession) {
        this.#checkpointedRawSession = null;
      }
      if (settlement !== null && this.#checkpointedRequestSettlement === settlement) {
        this.#checkpointedRequestSettlement = null;
      }
      resolveSettlement?.();
      authenticatedSessionAwaitedCheckpointHolds.delete(this);
      this.#acquireInProgress = false;
      if (closeAfterFailurePromise !== null) await closeAfterFailurePromise;
    }
  }

  async #acquireAwaitedResponseCheckpoint({
    handler,
    requestId,
    sessionRef,
    target,
    method,
    purpose,
    budget,
    headers = {},
    body = null,
    credentialsMode = 'same-origin',
    sourceEffectGuard = null,
  }) {
    const rawSession = this.session;
    const reservation = reserveRendererlessResponseCheckpoint(rawSession);
    const invocation = Object.freeze({ abortController: new AbortController() });
    let resolveSettlement;
    const settlement = new Promise(resolve => { resolveSettlement = resolve; });
    this.#checkpointedInvocation = invocation;
    this.#checkpointedRawSession = rawSession;
    this.#checkpointedRequestSettlement = settlement;
    let checkpointHooks = null;
    let closeAfterFailure = false;
    let response = null;
    let responsePublished = false;
    let checkpointCaptured = false;
    let responseReleased = false;
    let responseReleaseStarted = false;
    let checkpointJarSha256 = null;
    let preResponseCustodyRetained = false;
    try {
      this.#assertAwaitedResponseCheckpointCurrent(
        invocation,
        rawSession,
        reservation,
        reservation.jarSha256,
      );
      const begun = await handler.begin(Object.freeze({
        method,
        url: target.href,
        purpose,
        abortSignal: invocation.abortController.signal,
      }));
      this.#assertAwaitedResponseCheckpointCurrent(
        invocation,
        rawSession,
        reservation,
        reservation.jarSha256,
      );
      checkpointHooks = snapshotAwaitedAuthenticatedSessionResponseCheckpointHooks(begun);
      sourceEffectGuard?.assertCurrent();
      response = await nativeRendererlessRequestOnce.call(rawSession, method, target.href, {
        headers,
        rawBody: body,
        bodyLimit: budget?.decodedBytes ?? 32 * 1024 * 1024,
        credentialsMode,
        [AUTHENTICATED_SESSION_INTERNAL_SOURCE_EFFECT_GUARD]: sourceEffectGuard,
        authenticatedSessionResponseCheckpoint: async (cookieJar, detail) => {
          try {
            await checkpointHooks.responseCheckpoint(cookieJar, detail);
            this.#assertAwaitedResponseCheckpointCurrent(invocation, rawSession, reservation);
            // This is the custody boundary.  Later body/release handling may
            // prove that this exact jar is still current, but must never take
            // a fresh snapshot that would normalize a post-checkpoint change.
            checkpointJarSha256 = rendererlessCookieJarFingerprint(rawSession);
            checkpointCaptured = true;
            return Object.freeze({
              [AUTHENTICATED_SESSION_RESPONSE_RELEASE]: async () => {
                try {
                  responseReleaseStarted = true;
                  this.#assertAwaitedResponseCheckpointCurrent(
                    invocation,
                    rawSession,
                    reservation,
                    checkpointJarSha256,
                  );
                  const released = await checkpointHooks.responseRelease();
                  this.#assertAwaitedResponseCheckpointCurrent(
                    invocation,
                    rawSession,
                    reservation,
                    checkpointJarSha256,
                  );
                  responseReleased = true;
                  return released;
                } catch (error) {
                  throw markAuthenticatedSessionResponseCheckpointFailure(error);
                }
              },
            });
          } catch (error) {
            throw markAuthenticatedSessionResponseCheckpointFailure(error);
          }
        },
        [AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT]: reservation,
        [AUTHENTICATED_SESSION_INTERNAL_AWAITED_RESPONSE_CHECKPOINT]: true,
        [AUTHENTICATED_SESSION_INTERNAL_RESPONSE_CHECKPOINT_ASSERTION]: expectedJarSha256 =>
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation,
            rawSession,
            reservation,
            expectedJarSha256,
          ),
      });
      this.#assertAwaitedResponseCheckpointCurrent(invocation, rawSession, reservation);
      const result = {
        schema: 'uwc-session-acquire-result.v1',
        requestId,
        status: response.status,
        finalUrl: response.url,
        sessionScopeId: sha256(sessionRef).slice(0, 24),
        headers: response.responseHeaders,
        redirect: REDIRECT_STATUSES.has(response.status) ? response.location : null,
        body: response.body,
        compressedBytes: response.compressedBytes,
        decodedBytes: response.decodedBytes,
        bodySha256: response.bodySha256,
        timingMs: { headers: null, body: null },
        credentialAccess: true,
      };
      responsePublished = true;
      return result;
    } catch (error) {
      let failure = error;
      response?.body?.fill(0);
      const preResponseFailure = authenticatedSourceEffectPreResponseFailures.get(error);
      authenticatedSourceEffectPreResponseFailures.delete(error);
      if (sourceEffectGuard !== null && checkpointHooks !== null
        && preResponseFailure?.rawSession === rawSession
        && preResponseFailure.reservation === reservation
        && preResponseFailure.guard === sourceEffectGuard && response === null
        && checkpointCaptured === false && responseReleaseStarted === false) {
        // No response object or Set-Cookie was accepted. The original private
        // owner can prove its unchanged custody once, without manufacturing a
        // response checkpoint or acknowledging the possibly applied effect.
        // This continuation gains no further effect authority; its runtime
        // may perform a later independently admitted verification read.
        try {
          responseReleaseStarted = true;
          checkpointJarSha256 = preResponseFailure.jarSha256;
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation, rawSession, reservation, checkpointJarSha256,
          );
          sourceEffectGuard.assertCurrent();
          await checkpointHooks.responseRelease();
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation, rawSession, reservation, checkpointJarSha256,
          );
          sourceEffectGuard.assertCurrent();
          responseReleased = true;
          preResponseCustodyRetained = true;
        } catch (releaseError) {
          failure = releaseError;
        }
      }
      const responseCheckpointFailure = error?.[AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE] === true
        || error?.code === 'auth_cookie_invalid'
        || error?.code === 'auth_session_checkpoint_stale';
      // A body/decoder failure happens before RendererlessHttpSession invokes
      // its normal release fence.  Give the private owner that one exact
      // release opportunity here: it proves currentness without publishing a
      // response.  Checkpoint/ingestion/currentness failures never take this
      // path, and a release that began is never retried.
      if (checkpointHooks !== null && checkpointCaptured === true
        && responseCheckpointFailure === false && responseReleaseStarted === false) {
        try {
          responseReleaseStarted = true;
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation,
            rawSession,
            reservation,
            checkpointJarSha256,
          );
          await checkpointHooks.responseRelease();
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation,
            rawSession,
            reservation,
            checkpointJarSha256,
          );
          responseReleased = true;
        } catch (fallbackError) {
          if (fallbackError?.code === 'auth_cookie_invalid'
            || fallbackError?.code === 'auth_session_checkpoint_stale'
            || fallbackError?.[AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE] === true) {
            failure = fallbackError;
          }
          // Retention below remains false; the ordinary fail-closed path owns
          // cleanup for a failed release/currentness proof.
        }
      }
      // A complete private checkpoint/release fence is sufficient to retain
      // rotated custody after a later body/decoder transport failure.  No
      // response object is returned and the currentness assertion below keeps
      // every ingestion, authority, and body-currentness failure fail-closed.
      let retainCheckpointedCustody = checkpointHooks !== null
        && (checkpointCaptured === true || preResponseCustodyRetained === true)
        && responseReleased === true;
      if (retainCheckpointedCustody) {
        try {
          this.#assertAwaitedResponseCheckpointCurrent(
            invocation,
            rawSession,
            reservation,
            checkpointJarSha256,
          );
        } catch {
          retainCheckpointedCustody = false;
        }
      }
      if (retainCheckpointedCustody) throw error;
      if (checkpointHooks !== null) {
        let failureHookCompleted = false;
        try {
          await checkpointHooks.failClosed(failure);
          failureHookCompleted = true;
          this.#assertAwaitedResponseCheckpointCurrent(invocation, rawSession, reservation);
        } catch (fenceError) {
          // A source-owned failure hook may synchronously schedule provider
          // cleanup. That expected close invalidates this provider-only fence,
          // but must not replace the exact error the owner was handling.
          const cleanupClosed = this.closed || rawSession.closed || this.session !== rawSession
            || invocation.abortController.signal.aborted;
          if (!(failureHookCompleted && cleanupClosed
            && fenceError?.code === 'auth_session_checkpoint_stale')) {
            failure = fenceError;
          }
        }
      }
      closeAfterFailure = true;
      throw markAuthenticatedSessionResponseCheckpointFailure(failure);
    } finally {
      if (!responsePublished) response?.body?.fill(0);
      releaseRendererlessResponseCheckpoint(rawSession, reservation);
      // Capture provider cleanup while the pinned raw session is still
      // installed. A mutable provider.session replacement must never become
      // the target of fail-closed cleanup.
      const closeAfterFailurePromise = closeAfterFailure
        ? this.#closeOwnedRawSession().catch(() => undefined)
        : null;
      if (this.#checkpointedInvocation === invocation) {
        this.#checkpointedInvocation = null;
      }
      if (this.#checkpointedRawSession === rawSession) {
        this.#checkpointedRawSession = null;
      }
      if (this.#checkpointedRequestSettlement === settlement) {
        this.#checkpointedRequestSettlement = null;
      }
      resolveSettlement();
      // A fail-closed hook may schedule mediated cleanup. Do not await that
      // cleanup inside the hook while the raw reservation exists; this outer
      // path releases it first and then shares the provider's close promise.
      if (closeAfterFailurePromise !== null) await closeAfterFailurePromise;
    }
  }

  async #dispatchAwaitedResponseCheckpoint({
    target,
    method,
    headers,
    body,
    maxResponseBytes,
    credentialsMode,
    sourceEffectGuard = null,
  } = {}) {
    const handler = authenticatedSessionResponseCheckpointHandlers.get(this);
    if (handler?.mode !== 'awaited-response-checkpoint-v1'
      || (!['GET', 'HEAD'].includes(method)
        && !(sourceEffectGuard !== null && rendererlessSourceEffectGuards.get(this.session) === sourceEffectGuard))
      || !['same-origin', 'include'].includes(credentialsMode)) return null;
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated provider is closed');
    if (this.#checkpointedInvocation !== null || authenticatedSessionAwaitedCheckpointHolds.has(this)
      || this.#acquireInProgress) {
      throw new WebAuthError(
        'auth_session_acquisition_busy',
        'authenticated provider already has one in-flight acquisition',
      );
    }
    this.#acquireInProgress = true;
    try {
      const response = await this.#acquireAwaitedResponseCheckpoint({
        handler,
        requestId: null,
        sessionRef: this.sessionRef,
        target,
        method,
        purpose: 'authenticated-source-dispatch',
        budget: { decodedBytes: maxResponseBytes },
        headers,
        body,
        credentialsMode,
        sourceEffectGuard,
      });
      return Object.freeze({
        status: response.status,
        url: response.finalUrl,
        headers: Object.freeze({
          'content-type': response.headers['content-type'] ?? '',
          ...(response.headers.location ? { location: response.headers.location } : {}),
          ...(isApplicationMitigationChallenge(response.headers) ? { 'cf-mitigated': 'challenge' } : {}),
        }),
        redirect: response.redirect,
        body: response.body,
        bodySha256: response.bodySha256,
        decodedBytes: response.decodedBytes,
      });
    } finally {
      this.#acquireInProgress = false;
    }
  }

  async acquire({ requestId, sessionRef, url, method = 'GET', purpose, budget, conditionalValidation = null }) {
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated provider is closed');
    if (sessionRef !== this.sessionRef) throw new WebAuthError('auth_session_ref_mismatch', 'opaque APC session reference does not match its provider');
    if (!['GET', 'HEAD'].includes(method)) throw new WebAuthError('acquisition_method_forbidden', 'authenticated artifact acquisition permits GET or HEAD only');
    const target = this.session.validate(url);
    if (!this.allowedArtifactOrigins.has(target.origin)) throw new WebAuthError('artifact_origin_refused', 'authenticated artifact origin is not authorized');
    if (conditionalValidation !== null && purpose !== 'application-artifact') {
      throw new WebAuthError('auth_conditional_purpose_refused', 'conditional validation is restricted to non-authoritative artifact acquisition');
    }
    let conditionalHeaders = {};
    if (conditionalValidation !== null) {
      if (!conditionalValidation || typeof conditionalValidation !== 'object'
        || conditionalValidation.url !== target.href) {
        throw new WebAuthError('auth_conditional_validator_invalid', 'conditional validation is detached from the exact request URL');
      }
      const etag = boundedConditionalValidator(conditionalValidation.etag, 'ETag');
      const lastModified = boundedConditionalValidator(conditionalValidation.lastModified, 'Last-Modified');
      if (!etag && !lastModified) {
        throw new WebAuthError('auth_conditional_validator_invalid', 'conditional validation requires one validator');
      }
      conditionalHeaders = etag
        ? { 'if-none-match': etag }
        : { 'if-modified-since': lastModified };
    }
    const installedCheckpointHandler =
      authenticatedSessionResponseCheckpointHandlers.get(this) ?? null;
    const serializeCheckpointedAcquisition = installedCheckpointHandler !== null;
    if (this.#checkpointedInvocation !== null || authenticatedSessionAwaitedCheckpointHolds.has(this)
      || (serializeCheckpointedAcquisition && this.#acquireInProgress)) {
      throw new WebAuthError(
        'auth_session_acquisition_busy',
        'authenticated provider already has one in-flight acquisition',
      );
    }
    if (serializeCheckpointedAcquisition) this.#acquireInProgress = true;
    if (installedCheckpointHandler?.mode === 'awaited-response-checkpoint-v1') {
      try {
        return await this.#acquireAwaitedResponseCheckpoint({
          handler: installedCheckpointHandler,
          requestId,
          sessionRef,
          target,
          method,
          purpose,
          budget,
          headers: conditionalHeaders,
        });
      } finally {
        this.#acquireInProgress = false;
      }
    }
    try {
    let checkpointHooks = null;
    if (installedCheckpointHandler !== null) {
      try {
        const begun = installedCheckpointHandler.begin(Object.freeze({
          method,
          url: target.href,
          purpose,
        }));
        if (begun !== null && begun !== undefined
          && (typeof begun === 'object' || typeof begun === 'function')
          && typeof begun.then === 'function') {
          Promise.resolve(begun).catch(() => {});
          throw new WebAuthError(
            'auth_session_response_checkpoint_handler_invalid',
            'authenticated-session response checkpoint owner must begin synchronously',
          );
        }
        checkpointHooks = checkedAuthenticatedSessionResponseCheckpointHooks(begun);
      } catch (error) {
        await this.#closeOwnedRawSession().catch(() => undefined);
        throw markAuthenticatedSessionResponseCheckpointFailure(error);
      }
    }
    let settleCheckpointedRequest = null;
    if (checkpointHooks !== null) {
      let resolveCheckpointedRequest;
      const checkpointedRequestSettlement = new Promise(resolve => {
        resolveCheckpointedRequest = resolve;
      });
      this.#checkpointedRequestSettlement = checkpointedRequestSettlement;
      settleCheckpointedRequest = () => {
        if (this.#checkpointedRequestSettlement === checkpointedRequestSettlement) {
          this.#checkpointedRequestSettlement = null;
        }
        resolveCheckpointedRequest();
      };
    }
    let response;
    try {
      try {
        response = await this.session.requestOnce(method, target.href, {
        headers: conditionalHeaders,
        bodyLimit: budget?.decodedBytes ?? 32 * 1024 * 1024,
        ...(checkpointHooks ? {
          authenticatedSessionResponseCheckpoint: (cookieJar, detail) => {
            try {
              const settlement = checkpointHooks.responseCheckpoint(cookieJar, detail);
              if (settlement !== null && settlement !== undefined
                && (typeof settlement === 'object' || typeof settlement === 'function')
                && typeof settlement.then === 'function') {
                Promise.resolve(settlement).catch(() => {});
                throw new WebAuthError(
                  'auth_session_response_checkpoint_handler_invalid',
                  'authenticated-session response checkpoint must complete synchronously',
                );
              }
              return Object.freeze({
                [AUTHENTICATED_SESSION_RESPONSE_RELEASE]: () => {
                  try {
                    const released = checkpointHooks.responseRelease();
                    if (released !== null && released !== undefined
                      && (typeof released === 'object' || typeof released === 'function')
                      && typeof released.then === 'function') {
                      Promise.resolve(released).catch(() => {});
                      throw new WebAuthError(
                        'auth_session_response_checkpoint_handler_invalid',
                        'authenticated-session response release fence must complete synchronously',
                      );
                    }
                    return released;
                  } catch (error) {
                    throw markAuthenticatedSessionResponseCheckpointFailure(error);
                  }
                },
              });
            } catch (error) {
              throw markAuthenticatedSessionResponseCheckpointFailure(error);
            }
          },
        } : {}),
        });
      } finally {
        settleCheckpointedRequest?.();
      }
    } catch (error) {
      const ingestionFailure = error?.code === 'auth_cookie_invalid';
      const responseCheckpointFailure =
        error?.[AUTHENTICATED_SESSION_RESPONSE_CHECKPOINT_FAILURE] === true
        || new Set([
          'auth_session_checkpoint_callback_async',
          'auth_session_checkpoint_stale',
        ]).has(error?.code);
      if (checkpointHooks && (ingestionFailure || responseCheckpointFailure)) {
        let failure = error;
        try {
          const settlement = checkpointHooks.failClosed(error);
          if (settlement !== null && settlement !== undefined
            && (typeof settlement === 'object' || typeof settlement === 'function')
            && typeof settlement.then === 'function') {
            Promise.resolve(settlement).catch(() => {});
            throw new WebAuthError(
              'auth_session_response_checkpoint_handler_invalid',
              'authenticated-session response checkpoint failure fence must be synchronous',
            );
          }
        } catch (fenceError) {
          failure = fenceError;
        }
        await this.#closeOwnedRawSession().catch(() => undefined);
        throw markAuthenticatedSessionResponseCheckpointFailure(failure);
      }
      throw error;
    }
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.status,
      finalUrl: response.url,
      sessionScopeId: sha256(sessionRef).slice(0, 24),
      headers: response.responseHeaders,
      redirect: REDIRECT_STATUSES.has(response.status) ? response.location : null,
      body: response.body,
      compressedBytes: response.compressedBytes,
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
      timingMs: { headers: null, body: null },
      credentialAccess: true,
    };
    } finally {
      if (serializeCheckpointedAcquisition) this.#acquireInProgress = false;
    }
  }

  async close() {
    return await this.#closeOwnedRawSession();
  }

  async #closeOwnedRawSession() {
    if (this.#closePromise) return this.#closePromise;
    this.closed = true;
    this.#checkpointedInvocation?.abortController.abort();
    authenticatedSessionResponseCheckpointHandlers.delete(this);
    const captureCapability = authenticatedSessionAwaitedCookieCaptureCapabilityByProvider.get(this);
    if (captureCapability) {
      authenticatedSessionCheckpointOwnerCapabilities.delete(captureCapability);
      authenticatedSessionAwaitedCookieCaptureCapabilities.delete(captureCapability);
      authenticatedSessionAwaitedCookieCaptureCapabilityByProvider.delete(this);
    }
    authenticatedSessionAwaitedCookieCaptureDispatches.delete(this);
    authenticatedSessionProviderAwaitedDispatches.delete(this);
    authenticatedSessionProviderOwnedCloses.delete(this);
    const rawSession = this.#ownedRawSession;
    const closeRawSession = this.#ownedRawSessionClose;
    if (typeof closeRawSession !== 'function') {
      throw new WebAuthError(
        'auth_session_dispatch_owner_invalid',
        'authenticated provider has no captured original raw-session close route',
      );
    }
    this.#closePromise = (async () => {
      const checkpointedRequestSettlement = this.#checkpointedRequestSettlement;
      try {
        await closeRawSession();
      } catch (error) {
        if (error?.code !== 'auth_session_checkpoint_reserved'
          || checkpointedRequestSettlement === null) {
          throw error;
        }
        await checkpointedRequestSettlement;
        await closeRawSession();
      }
    })();
    return this.#closePromise;
  }
}

export class AuthenticatedMediatedSession {
  #applicationSecurityBindings = new Map();
  #applicationSecurityCommitmentKey = null;
  #applicationSecurityCustodyKey = null;
  #applicationSecurityKeySource = null;
  #lifecycleGeneration = 0;
  #closePromise = null;
  #warmBindingKey = null;

  // A source read may bind only a real APC-created owner, not a self-issued
  // transport metadata object or a prototype-spoofed session. The returned
  // port is execution-local and confers no journal or source admission itself.
  static bindSourceReadPort(value) {
    if (!value || typeof value !== 'object' || !(#closePromise in value)) {
      throw new WebAuthError('auth_source_read_owner_invalid', 'source read requires an APC-owned authenticated session');
    }
    const assertLive = () => {
      if (value.#closePromise !== null || value.closed !== false) {
        throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
      }
    };
    assertLive();
    return Object.freeze({
      maximumResponseBytes: MAX_AUTHENTICATED_DISPATCH_RESPONSE_BYTES,
      assertLive,
      async assertNoTransportAuthorityInPublicValue(serialized) {
        assertLive();
        await sourceReadAuthorityCheck.call(value, serialized);
        assertLive();
      },
      async dispatch(request) {
        assertLive();
        if (request?.method !== 'GET' || request?.body !== null) {
          throw new WebAuthError('auth_source_read_request_invalid', 'source read port accepts only one bodyless GET');
        }
        const response = await sourceReadDispatch.call(value, request);
        assertLive();
        return response;
      },
    });
  }

  // A source effect is bound to one already-admitted concrete request. This is
  // not an approval or intent port: callers must obtain fresh durable effect
  // authority before asking the port to consume its one dispatch.
  static bindSourceEffectPort(value, admittedRequest) {
    if (!value || typeof value !== 'object' || !(#closePromise in value)) {
      throw new WebAuthError('auth_source_effect_owner_invalid', 'source effect requires an APC-owned authenticated session');
    }
    const assertLive = () => {
      if (value.#closePromise !== null || value.closed !== false) {
        throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
      }
    };
    assertLive();
    const bound = snapshotAuthenticatedSourceEffectRequest(value, admittedRequest);
    let consumed = false;
    return Object.freeze({
      maximumResponseBytes: bound.maxResponseBytes,
      assertLive,
      async assertNoTransportAuthorityInPublicValue(serialized) {
        assertLive();
        await sourceEffectAuthorityCheck.call(value, serialized);
        assertLive();
      },
      async dispatch(request, runtimeFence = null) {
        assertLive();
        if (consumed) {
          throw new WebAuthError('auth_source_effect_consumed', 'source effect port has already consumed its one dispatch');
        }
        let supplied;
        try {
          supplied = snapshotAuthenticatedSourceEffectRequest(value, request);
          if (!sourceEffectRequestsEqual(bound, supplied)) {
            throw new WebAuthError('auth_source_effect_request_mismatch', 'source effect request differs from its bound admission');
          }
        } finally {
          supplied?.body?.fill(0);
        }
        // Set this before the first await/native call. A transport failure is
        // an uncertain mutating outcome and must never rearm the port.
        consumed = true;
        try {
          // Delayed import avoids a static transport -> runtime initialization
          // cycle. Only a token minted from native private runtime state can
          // yield this assertion; callers cannot install an arbitrary callback.
          const assertSourceCurrent = runtimeFence === null ? null
            : (await import('./source-action-runtime.mjs')).consumeSourceActionDispatchFence(
              runtimeFence, value, request,
            );
          const dispatch = authenticatedMediatedSessionOwnedSourceEffectDispatches.get(value);
          if (typeof dispatch !== 'function') throw new WebAuthError(
            'auth_source_effect_owner_invalid', 'source effect lost its private transport owner',
          );
          const response = await dispatch(bound, assertSourceCurrent);
          assertLive();
          return copiedAuthenticatedSourceEffectResponse(response, bound.maxResponseBytes);
        } finally {
          bound.body?.fill(0);
        }
      },
    });
  }

  constructor(authResult, {
    accountBinding = null,
    faultAdapter = null,
    applicationSecurityKeySource = null,
  } = {}) {
    this.provider = new AuthenticatedSessionProvider(authResult);
    const checkpointOwnerCapability = Object.freeze({});
    authenticatedSessionCheckpointOwnerCapabilities.set(
      checkpointOwnerCapability,
      this.provider,
    );
    authenticatedSessionAwaitedCookieCaptureCapabilities.set(
      checkpointOwnerCapability,
      this.provider,
    );
    authenticatedSessionAwaitedCookieCaptureCapabilityByProvider.set(
      this.provider,
      checkpointOwnerCapability,
    );
    authenticatedSessionCheckpointOwnerCapabilityBySession.set(
      this,
      checkpointOwnerCapability,
    );
    this.session = authResult.session;
    this.sessionRef = authResult.sessionRef;
    this.sessionScopeId = deriveAuthenticatedSessionTransportScopeId({
      sessionRef: this.sessionRef,
      transportKind: AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE,
      capabilities: AUTHENTICATED_AMBIENT_COOKIE_CAPABILITIES,
    });
    this.origin = authResult.targetOrigin;
    this.entryUrl = authResult.finalUrl;
    this.accountBinding = accountBinding ?? {
      kind: 'opaque_account',
      opaqueId: `authenticated-session:${this.sessionScopeId}`,
    };
    if (!this.accountBinding || !['opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(this.accountBinding.kind)
      || typeof this.accountBinding.opaqueId !== 'string' || this.accountBinding.opaqueId.length === 0
      || Buffer.byteLength(this.accountBinding.opaqueId, 'utf8') > 256) {
      throw new WebAuthError('auth_account_binding_invalid', 'authenticated session account binding is invalid');
    }
    this.accountBinding = { ...this.accountBinding };
    this.maximumConnections = 2;
    if (faultAdapter && faultAdapter.targetOrigin !== this.origin) {
      throw new WebAuthError('auth_fault_adapter_mismatch', 'fault adapter does not match the authenticated origin');
    }
    this.faultAdapter = faultAdapter;
    const ownedProvider = this.provider;
    const ownedRawSession = this.session;
    const closeOwnedProvider = authenticatedSessionProviderOwnedCloses.get(ownedProvider);
    if (typeof closeOwnedProvider !== 'function') {
      throw new WebAuthError(
        'auth_session_dispatch_owner_invalid',
        'authenticated session has no captured original provider close route',
      );
    }
    const ownedOrigin = this.origin;
    const ownedFaultAdapter = faultAdapter;
    const assertOwnedDispatchCurrent = () => {
      if (this.closed || this.provider !== ownedProvider || this.session !== ownedRawSession
        || this.origin !== ownedOrigin || ownedProvider.closed
        || ownedProvider.session !== ownedRawSession || ownedRawSession.closed) {
        throw new WebAuthError(
          'auth_session_dispatch_owner_stale',
          'authenticated dispatch owner changed before its private transport boundary',
        );
      }
    };
    const ownedDispatch = async ({
      method,
      input,
      headers,
      body,
      maxResponseBytes,
      credentialsMode,
      sourceEffectGuard = null,
    }) => {
      assertOwnedDispatchCurrent();
      sourceEffectGuard?.assertCurrent();
      const target = ownedRawSession.validate(input);
      if (target.origin !== ownedOrigin) {
        throw new WebAuthError('auth_action_origin_refused', 'authenticated action attempted to leave the target origin');
      }
      const awaitedDispatch = authenticatedSessionProviderAwaitedDispatches.get(ownedProvider);
      if (typeof awaitedDispatch !== 'function') {
        throw new WebAuthError(
          'auth_session_dispatch_owner_invalid',
          'authenticated dispatch no longer has its source-owned provider',
        );
      }
      const checkpointed = await awaitedDispatch({
        target,
        method,
        headers,
        body,
        maxResponseBytes,
        credentialsMode,
        sourceEffectGuard,
      });
      assertOwnedDispatchCurrent();
      if (checkpointed !== null) return checkpointed;
      sourceEffectGuard?.assertCurrent();
      // The adapter receives only a pinned native request entrypoint for this
      // invocation. Its existing request shape and dispatcher override survive;
      // it cannot drop the private guard, access cookies, or substitute methods.
      const adapterSession = sourceEffectGuard === null ? ownedRawSession : Object.freeze({
        requestOnce: (verb, url, options) => {
          if (rendererlessSourceEffectGuards.get(ownedRawSession) !== sourceEffectGuard) return Promise.reject(
            new WebAuthError('auth_source_effect_reserved', 'source effect adapter no longer owns its native request'),
          );
          if (sourceEffectGuard.nativeSettlement !== null) return Promise.reject(new WebAuthError(
            'auth_source_effect_request_mismatch', 'source effect adapter has consumed its native request',
          ));
          const pending = nativeRendererlessRequestOnce.call(ownedRawSession,
            verb, url, { ...options, [AUTHENTICATED_SESSION_INTERNAL_SOURCE_EFFECT_GUARD]: sourceEffectGuard });
          // Native admission is synchronous, before the cookie await. A
          // mismatched trial cannot consume the single bound request.
          if (sourceEffectGuard.entered) sourceEffectGuard.nativeSettlement = pending;
          // Observe even an adapter-abandoned rejection. The enclosing owner
          // still waits for this exact native settlement before releasing.
          pending.catch(() => undefined);
          return pending;
        },
      });
      if (sourceEffectGuard !== null) sourceEffectGuard.adapterPath = Boolean(ownedFaultAdapter?.dispatchDirect);
      let response = ownedFaultAdapter?.dispatchDirect
        ? await ownedFaultAdapter.dispatchDirect(adapterSession, {
          method,
          url: target.href,
          headers,
          body,
          bodyLimit: maxResponseBytes,
          credentialsMode,
        })
        : await nativeRendererlessRequestOnce.call(ownedRawSession, method, target.href, {
          rawBody: body,
          headers,
          bodyLimit: maxResponseBytes,
          credentialsMode,
          [AUTHENTICATED_SESSION_INTERNAL_SOURCE_EFFECT_GUARD]: sourceEffectGuard,
        });
      if (sourceEffectGuard?.adapterPath === true) {
        if (response !== sourceEffectGuard.response || sourceEffectGuard.responseSnapshot === null) {
          throw new WebAuthError('auth_source_effect_response_unproved',
            'source effect adapter did not return its exact settled native response');
        }
        response = sourceEffectGuard.responseSnapshot;
      }
      return Object.freeze({
        status: response.status,
        url: response.url,
        headers: Object.freeze({
          'content-type': response.contentType,
          ...(response.location ? { location: response.location } : {}),
          ...(isApplicationMitigationChallenge(response.responseHeaders) ? { 'cf-mitigated': 'challenge' } : {}),
        }),
        redirect: REDIRECT_STATUSES.has(response.status) ? response.location : null,
        body: sourceEffectGuard?.adapterPath === true ? Buffer.from(response.body) : response.body,
        bodySha256: response.bodySha256,
        decodedBytes: response.decodedBytes,
      });
    };
    authenticatedMediatedSessionOwnedDispatches.set(this, ownedDispatch);
    authenticatedMediatedSessionOwnedSourceEffectDispatches.set(this, async (bound, assertSourceCurrent) => {
      assertOwnedDispatchCurrent();
      const transport = rendererlessTransportState(ownedRawSession);
      if (rendererlessSourceEffectGuards.has(ownedRawSession) || transport.activeRequests !== 0
        || transport.checkpoint !== null || transport.lease !== null) throw new WebAuthError(
        'auth_source_effect_reserved', 'source effect requires its quiescent original transport',
      );
      const guard = { bound, entered: false, dispatched: false, adapterPath: false,
        nativeSettlement: null, response: null, responseSnapshot: null, assertCurrent: () => {
        assertOwnedDispatchCurrent();
        if (rendererlessSourceEffectGuards.get(ownedRawSession) !== guard) throw new WebAuthError(
          'auth_source_effect_owner_invalid', 'source effect lost its private transport reservation',
        );
        assertSourceCurrent?.();
      } };
      rendererlessSourceEffectGuards.set(ownedRawSession, guard);
      try {
        return await ownedDispatch({ method: bound.method, input: bound.url, headers: bound.headers,
          body: bound.body, maxResponseBytes: bound.maxResponseBytes,
          credentialsMode: bound.credentialsMode, sourceEffectGuard: guard });
      } finally {
        // An adapter cannot return early and release the guard while its
        // already-started native request is still in flight. Never retry it.
        if (guard.nativeSettlement !== null) await guard.nativeSettlement.catch(() => undefined);
        guard.responseSnapshot?.body?.fill(0);
        if (rendererlessSourceEffectGuards.get(ownedRawSession) === guard) {
          rendererlessSourceEffectGuards.delete(ownedRawSession);
        }
      }
    });
    authenticatedMediatedSessionOwnedCloses.set(this, () => closeOwnedProvider());
    this.destinationTransportWitness = faultAdapter?.transportWitness?.() ?? null;
    this.providerName = 'uwc_authenticated_mediated_session';
    Object.defineProperty(this, 'authenticatedTransportCapability', {
      value: compileAuthenticatedSessionTransportCapability({
        transportKind: AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE,
        capabilities: AUTHENTICATED_AMBIENT_COOKIE_CAPABILITIES,
        origin: this.origin,
        sessionScopeId: this.sessionScopeId,
        accountBinding: this.accountBinding,
      }),
      enumerable: true,
      configurable: false,
      writable: false,
    });
    this.closed = false;
    this.#applicationSecurityKeySource = applicationSecurityKeySource;
    if (applicationSecurityKeySource !== null) {
      this.#applicationSecurityCustodyKey =
        deriveApplicationSecurityCustodyKey(applicationSecurityKeySource);
      this.#warmBindingKey = Buffer.from(this.#applicationSecurityCustodyKey);
      this.#applicationSecurityKeySource = null;
    }
  }

  async describeAcquisitionRequestVariant({ url, method = 'GET', purpose = 'application-artifact' } = {}) {
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    if (!this.#warmBindingKey) {
      throw new WebAuthError(
        'auth_warm_binding_key_unavailable',
        'authenticated warm acquisition requires the private APC custody key',
      );
    }
    if (method !== 'GET' || purpose !== 'application-artifact') {
      throw new WebAuthError(
        'auth_warm_acquisition_scope_refused',
        'warm request binding is restricted to non-authoritative application artifact GETs',
      );
    }
    const target = this.session.validate(url);
    if (target.origin !== this.origin) {
      throw new WebAuthError('auth_warm_acquisition_origin_refused', 'warm request binding left the authenticated origin');
    }
    const cookieReadGeneration = beginRendererlessCookieStateRead(this.session);
    let cookie;
    try {
      cookie = await this.session.jar.getCookieString(target.href, {
        http: true,
        sameSiteContext: 'strict',
      });
      assertRendererlessCookieStateReadCurrent(this.session, cookieReadGeneration);
      const accountBindingSha256 = sha256(canonicalJson(this.accountBinding));
      const stable = createHmac('sha256', this.#warmBindingKey)
        .update('APC-AUTHENTICATED-WARM-REUSE-SCOPE-V1\0', 'utf8');
      const exact = createHmac('sha256', this.#warmBindingKey)
        .update('APC-AUTHENTICATED-WARM-REQUEST-VARIANT-V1\0', 'utf8');
      for (const value of [this.origin, accountBindingSha256, method, purpose]) {
        updatePrivateHmacField(stable, value);
        updatePrivateHmacField(exact, value);
      }
      for (const value of [
        target.href,
        'text/html, application/xhtml+xml, application/json;q=0.4, */*;q=0.1',
        'gzip, deflate, br',
        'UWC-Rendererless/0.3',
        this.sessionRef,
        cookie,
      ]) updatePrivateHmacField(exact, value);
      return {
        schema: 'apc-authenticated-acquisition-request-variant.v1',
        exactOrigin: this.origin,
        requestUrl: target.href,
        method,
        purpose,
        reuseScopeSha256: stable.digest('hex'),
        requestVariantSha256: exact.digest('hex'),
        credentialAccess: true,
        secretMaterialExposed: false,
        authority: false,
        dispatchAuthority: false,
      };
    } finally {
      finishRendererlessCookieStateRead(this.session, cookieReadGeneration);
      cookie = null;
      // The cookie string exists only in this method's lexical scope and is never returned.
    }
  }

  async assertNoTransportAuthorityInPublicValue(value) {
    return this.session.assertNoCookieAuthorityInPublicValue(value);
  }

  #assertLiveGeneration(expectedGeneration) {
    if (this.closed || expectedGeneration !== this.#lifecycleGeneration) {
      throw new WebAuthError(
        'auth_session_closed',
        'authenticated mediated session closed during private materialization',
      );
    }
  }

  #assertLiveApplicationSecurityBinding(
    bindingReceiptSha256,
    binding,
    expectedGeneration,
    expectedMaterialSetState = null,
  ) {
    this.#assertLiveGeneration(expectedGeneration);
    if (this.#applicationSecurityBindings.get(bindingReceiptSha256) !== binding
      || binding.lifecycleGeneration !== expectedGeneration
      || expectedMaterialSetState !== null
        && binding.materialSetAttestation !== expectedMaterialSetState) {
      throw new WebAuthError(
        'auth_application_security_binding_invalid',
        'application security binding changed during private materialization',
      );
    }
  }

  async #applicationSecurityKey(
    cookieSnapshot = null,
    expectedGeneration = this.#lifecycleGeneration,
  ) {
    this.#assertLiveGeneration(expectedGeneration);
    if (!cookieSnapshot && this.#applicationSecurityCommitmentKey) {
      return this.#applicationSecurityCommitmentKey;
    }
    if (!this.#applicationSecurityCustodyKey) {
      throw new WebAuthError(
        'auth_application_commitment_key_unavailable',
        'session-derived request material requires the private APC custody key',
      );
    }
    if (!cookieSnapshot && (!this.session.jar || typeof this.session.jar.getCookies !== 'function')) {
      throw new WebAuthError(
        'auth_application_cookie_store_unavailable',
        'authenticated application session cannot derive private session custody',
      );
    }
    let cookies = null;
    if (!cookieSnapshot) {
      let cookieReadGeneration = null;
      try {
        cookieReadGeneration = beginRendererlessCookieStateRead(this.session);
        cookies = await this.session.jar.getCookies(this.entryUrl, {
          http: true,
          sameSiteContext: 'strict',
          sort: true,
        });
        assertRendererlessCookieStateReadCurrent(this.session, cookieReadGeneration);
        this.#assertLiveGeneration(expectedGeneration);
      } catch (error) {
        if (error instanceof WebAuthError) throw error;
        throw new WebAuthError(
          'auth_application_cookie_state_invalid',
          'authenticated application session cookie state could not be evaluated',
        );
      } finally {
        if (cookieReadGeneration !== null) {
          finishRendererlessCookieStateRead(this.session, cookieReadGeneration);
        }
      }
      if (cookies.length < 1 || cookies.length > 128) {
        throw new WebAuthError(
          'auth_application_session_custody_unavailable',
          'session-derived request material requires a bounded target-session cookie set',
        );
      }
    }
    const custodyKey = Buffer.from(this.#applicationSecurityCustodyKey);
    const hmac = createHmac('sha256', custodyKey)
      .update('APC-AUTHENTICATED-COOKIE-SESSION-SECURITY-COMMITMENT-V1\0', 'utf8');
    try {
      updatePrivateHmacField(hmac, canonicalJson({
        schema: 'apc-authenticated-application-security-key-context.v1',
        targetOrigin: this.origin,
        entryUrl: this.entryUrl,
        sessionRef: this.sessionRef,
        sessionScopeId: this.sessionScopeId,
        accountBindingSha256: sha256(canonicalJson(this.accountBinding)),
      }));
      if (cookieSnapshot) {
        updatePrivateHmacField(hmac, 'exact_target_cookie_header_v1');
        updatePrivateHmacField(hmac, cookieSnapshot.borrowAmbientCookieHeaderBuffer());
      } else {
        const ordered = [...cookies].sort((left, right) => canonicalJson({
          domain: left.domain ?? '', path: left.path ?? '', key: left.key ?? '',
        }).localeCompare(canonicalJson({
          domain: right.domain ?? '', path: right.path ?? '', key: right.key ?? '',
        })));
        for (const cookie of ordered) {
          for (const value of [
            cookie.domain ?? '', cookie.path ?? '', cookie.key ?? '', cookie.value ?? '',
            cookie.secure === true ? 'secure' : 'plain',
            cookie.httpOnly === true ? 'http_only' : 'script_visible',
            cookie.hostOnly === true ? 'host_only' : 'domain',
            cookie.sameSite ?? '',
          ]) updatePrivateHmacField(hmac, value);
        }
      }
      const derived = hmac.digest();
      this.#assertLiveGeneration(expectedGeneration);
      if (cookieSnapshot) return derived;
      this.#applicationSecurityCommitmentKey = derived;
      return this.#applicationSecurityCommitmentKey;
    } finally {
      custodyKey.fill(0);
    }
  }

  async #scriptVisibleCookies(target, cookieNames) {
    if (cookieNames.length === 0) return [];
    if (!this.session.jar || typeof this.session.jar.getCookies !== 'function') {
      throw new WebAuthError(
        'auth_application_cookie_store_unavailable',
        'authenticated application session cannot prove script-visible cookie state',
      );
    }
    let cookies;
    let cookieReadGeneration = null;
    try {
      cookieReadGeneration = beginRendererlessCookieStateRead(this.session);
      cookies = await this.session.jar.getCookies(target.href, {
        http: false,
        sameSiteContext: 'strict',
      });
      assertRendererlessCookieStateReadCurrent(this.session, cookieReadGeneration);
    } catch (error) {
      if (error instanceof WebAuthError) throw error;
      throw new WebAuthError(
        'auth_application_cookie_state_invalid',
        'authenticated application cookie state could not be evaluated',
      );
    } finally {
      if (cookieReadGeneration !== null) {
        finishRendererlessCookieStateRead(this.session, cookieReadGeneration);
      }
    }
    return cookieNames.map(name => {
      const cookie = cookies.find(item => item?.key === name && item.httpOnly !== true);
      if (!cookie || typeof cookie.value !== 'string') {
        throw new WebAuthError(
          'auth_application_xsrf_cookie_unavailable',
          `script-visible cookie ${name} is unavailable for the exact request URL`,
        );
      }
      return cookie;
    });
  }

  async preflightApplicationSecurityIntent({
    intent,
    candidateId,
    hypothesisSha256,
    targetUrl,
    sourceUrl = null,
  } = {}) {
    if (this.closed) {
      throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    }
    const lifecycleGeneration = this.#lifecycleGeneration;
    const validatedIntent = validateApplicationHeaderSecurityIntent(intent);
    const target = this.session.validate(targetUrl);
    if (target.origin !== this.origin || validatedIntent.targetOrigin !== this.origin) {
      throw new WebAuthError(
        'auth_application_security_intent_mismatch',
        'application security intent is detached from the authenticated session origin',
      );
    }
    const cookieNames = [...new Set(validatedIntent.intents
      .filter(item => item.kind === 'session_cookie_echo')
      .map(item => item.cookieName))].sort();
    const ambientRecipes = validatedIntent.intents
      .filter(item => item.kind === 'ambient_session_cookie_transport');
    if (ambientRecipes.length > 1) {
      throw new WebAuthError(
        'auth_application_ambient_cookie_recipe_ambiguous',
        'authenticated application security intent contains multiple ambient-cookie transports',
      );
    }
    if (ambientRecipes.length === 0) {
      await this.#scriptVisibleCookies(target, cookieNames);
      this.#assertLiveGeneration(lifecycleGeneration);
    }
    const documentRecipes = validatedIntent.intents
      .filter(item => item.kind === 'session_document_token_echo');
    const materialEpochs = [];
    const leasedHeaderValues = new Map();
    let materialSourceReads = 0;
    let bindingStored = false;
    try {
    if (documentRecipes.length > 0) {
      if (documentRecipes.length > 8 || typeof sourceUrl !== 'string') {
        throw new WebAuthError(
          'auth_application_material_source_invalid',
          'session-derived request material source is missing or exceeds its recipe budget',
        );
      }
      const source = this.session.validate(sourceUrl);
      if (source.origin !== this.origin) {
        throw new WebAuthError(
          'auth_application_material_source_invalid',
          'session-derived request material source left the authenticated origin',
        );
      }
      const response = await this.dispatch({
        method: 'GET',
        url: source.href,
        maxResponseBytes: 2 * 1024 * 1024,
      });
      this.#assertLiveGeneration(lifecycleGeneration);
      materialSourceReads = 1;
      if (response.status < 200 || response.status > 299 || response.redirect !== null
        || response.url !== source.href
        || !/^text\/html(?:\s*;|$)/iu.test(response.headers?.['content-type'] ?? '')) {
        throw new WebAuthError(
          'auth_application_material_source_invalid',
          'session-derived request material requires one exact-origin non-redirected HTML source',
        );
      }
      const key = await this.#applicationSecurityKey(null, lifecycleGeneration);
      this.#assertLiveGeneration(lifecycleGeneration);
      for (const recipe of documentRecipes) {
        const value = extractSessionDocumentToken({ recipe, body: response.body });
        if (leasedHeaderValues.has(recipe.headerName)) {
          throw new WebAuthError(
            'auth_application_material_header_ambiguous',
            'multiple private material recipes target the same header',
          );
        }
        leasedHeaderValues.set(recipe.headerName, Buffer.from(value, 'utf8'));
        materialEpochs.push(compileApplicationSecurityMaterialEpoch({
          key,
          recipe,
          sourceUrl: source.href,
          value,
        }));
      }
    }
    const receipt = compileApplicationSecurityBindingReceipt({
      intent: validatedIntent,
      candidateId,
      hypothesisSha256,
      sessionScopeId: this.sessionScopeId,
      accountBinding: this.accountBinding,
      targetUrlSha256: sha256(target.href),
      readableCookieNames: cookieNames,
      materialEpochs,
      materialSourceReads,
    });
    if (this.#applicationSecurityBindings.has(receipt.bindingReceiptSha256)) {
      throw new WebAuthError(
        'auth_application_security_preflight_replay_refused',
        'application security receipt state is monotonic and cannot be re-armed',
      );
    }
    this.#assertLiveGeneration(lifecycleGeneration);
    this.#applicationSecurityBindings.set(receipt.bindingReceiptSha256, {
      receipt,
      intent: validatedIntent,
      targetUrl: target.href,
      sourceUrl: documentRecipes.length > 0 ? this.session.validate(sourceUrl).href : null,
      documentRecipes,
      leasedHeaderValues,
      materialization: null,
      materialSetAttestation: null,
      materialSetRequest: null,
      dispatchLease: null,
      dispatchLeaseState: 'unavailable',
      cookieNames,
      lifecycleGeneration,
    });
    bindingStored = true;
    return receipt;
    } catch (error) {
      if (!bindingStored) {
        for (const value of leasedHeaderValues.values()) value.fill(0);
      }
      throw error;
    }
  }

  async revalidateApplicationSecurityMaterialization({
    bindingReceipt,
    method = null,
    url = null,
    headers = {},
    body = null,
    requestDigest = null,
    maxResponseBytes = MAX_ACTION_RESPONSE_BYTES,
  } = {}) {
    if (this.closed) {
      throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    }
    const lifecycleGeneration = this.#lifecycleGeneration;
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))
      || binding.lifecycleGeneration !== lifecycleGeneration) {
      throw new WebAuthError(
        'auth_application_security_binding_invalid',
        'application security receipt is not owned by this authenticated session',
      );
    }
    if (receipt.schema === 'apc-application-security-binding-receipt.v2') {
      let ownedBody = null;
      let lease = null;
      let key = null;
      let salt = null;
      let privateHeaders = [];
      try {
        ownedBody = copiedLeaseBody(body);
        const target = this.session.validate(url);
        const callerHeaders = validatedApplicationHeaders(headers);
        const attestation = binding.materialSetAttestation;
        const bodySha256 = sha256(ownedBody ?? Buffer.alloc(0));
        const bodyBytes = ownedBody?.length ?? 0;
        const ambientRecipes = receipt.recipes
          .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
        const cookieEchoRecipes = receipt.recipes
          .filter(recipe => recipe.kind === 'session_cookie_echo');
        if (binding.dispatchLeaseState !== 'attested'
          || !attestation || typeof attestation !== 'object' || Array.isArray(attestation)
          || !binding.materialSetRequest
          || ambientRecipes.length !== 1
          || receipt.recipes.length !== ambientRecipes.length + cookieEchoRecipes.length
          || receipt.materialEpochs.length !== 0 || binding.documentRecipes.length !== 0
          || method !== binding.materialSetRequest.method
          || target.href !== binding.materialSetRequest.url
          || canonicalJson(callerHeaders) !== binding.materialSetRequest.headersJson
          || bodySha256 !== binding.materialSetRequest.bodySha256
          || bodyBytes !== binding.materialSetRequest.bodyBytes
          || requestDigest !== binding.materialSetRequest.requestDigest) {
          throw new WebAuthError(
            'auth_application_cookie_lease_request_mismatch',
            'D1c application request differs from its attested ambient-cookie request',
          );
        }
        binding.dispatchLeaseState = 'snapshot_pending';
        lease = await this.session.reserveApplicationSecurityCookieDispatch({
          method,
          input: target.href,
          headers: callerHeaders,
          rawBody: ownedBody,
          bodyLimit: maxResponseBytes,
          requestDigest,
          cookieEchoHeaders: cookieEchoRecipes.map(recipe => ({
            headerName: recipe.headerName,
            cookieName: recipe.cookieName,
          })),
        });
        this.#assertLiveApplicationSecurityBinding(
          receipt.bindingReceiptSha256,
          binding,
          lifecycleGeneration,
          attestation,
        );
        if (binding.dispatchLeaseState !== 'snapshot_pending') {
          throw new WebAuthError(
            'auth_application_cookie_lease_invalid',
            'D1c application cookie lease state changed during reservation',
          );
        }
        const snapshot = applicationSecurityCookieLeaseSnapshot(this.session, lease);
        privateHeaders = applicationSecurityCookieLeasePrivateHeaders(this.session, lease);
        key = await this.#applicationSecurityKey(snapshot, lifecycleGeneration);
        this.#assertLiveApplicationSecurityBinding(
          receipt.bindingReceiptSha256,
          binding,
          lifecycleGeneration,
          attestation,
        );
        if (binding.dispatchLeaseState !== 'snapshot_pending') {
          throw new WebAuthError(
            'auth_application_cookie_lease_invalid',
            'D1c application cookie lease was cancelled during reprojection',
          );
        }
        salt = Buffer.from(attestation.receiptSalt ?? '', 'base64');
        const reprojected = validateApplicationSecurityMaterialSetAttestation(
          compileApplicationSecurityMaterialSetAttestation({
            key,
            bindingReceipt: receipt,
            request: {
              method,
              url: target.href,
              headers: callerHeaders,
              bodySha256,
              bodyBytes,
              requestDigest,
            },
            privateHeaders,
            publicHeaderProofs: attestation.publicHeaderProofs,
            destinationTransportWitness: this.destinationTransportWitness,
            expectedErasedRequestSha256: attestation.erasedRequestSha256,
            salt,
          }),
        );
        if (canonicalJson(reprojected) !== canonicalJson(attestation)) {
          throw new WebAuthError(
            'auth_application_material_set_changed',
            'application cookie material changed after attestation; no mutation was attempted',
            { retryable: true },
          );
        }
        binding.dispatchLease = lease;
        binding.dispatchLeaseState = 'ready';
        lease = null;
        return {
          schema: 'apc-application-security-freshness.v2',
          bindingReceiptSha256: receipt.bindingReceiptSha256,
          materialSourceReads: 0,
          dispatchSnapshotReads: 1,
          materialSetReprojected: true,
          exactDispatchLeaseReserved: true,
          fresh: true,
          authorityValuesPresent: false,
          targetRequests: 0,
          dispatchAuthority: false,
        };
      } catch (error) {
        if (lease) this.session.cancelApplicationSecurityCookieDispatch(lease);
        if (binding.dispatchLease) {
          this.session.cancelApplicationSecurityCookieDispatch(binding.dispatchLease);
        }
        binding.dispatchLease = null;
        binding.dispatchLeaseState = 'consumed_failed';
        throw error;
      } finally {
        ownedBody?.fill(0);
        key?.fill(0);
        salt?.fill(0);
        for (const [, bytes] of privateHeaders) bytes.fill(0);
      }
    }
    if (receipt.materialEpochs.length === 0) {
      return {
        schema: 'apc-application-security-freshness.v1',
        bindingReceiptSha256: receipt.bindingReceiptSha256,
        materialSourceReads: 0,
        fresh: true,
      };
    }
    if (binding.materialization === null || typeof binding.sourceUrl !== 'string'
      || binding.documentRecipes.length < 1) {
      throw new WebAuthError(
        'auth_application_materialization_unavailable',
        'application security materialization is not ready for freshness validation',
      );
    }
    const response = await this.dispatch({
      method: 'GET',
      url: binding.sourceUrl,
      maxResponseBytes: 2 * 1024 * 1024,
    });
    if (response.status < 200 || response.status > 299 || response.redirect !== null
      || response.url !== binding.sourceUrl
      || !/^text\/html(?:\s*;|$)/iu.test(response.headers?.['content-type'] ?? '')) {
      throw new WebAuthError(
        'auth_application_material_source_invalid',
        'application security freshness requires one exact-origin non-redirected HTML source',
      );
    }
    const key = await this.#applicationSecurityKey();
    const freshValues = new Map();
    const materialEpochs = [];
    try {
      for (const recipe of binding.documentRecipes) {
        const value = extractSessionDocumentToken({ recipe, body: response.body });
        freshValues.set(recipe.headerName, Buffer.from(value, 'utf8'));
        materialEpochs.push(compileApplicationSecurityMaterialEpoch({
          key,
          recipe,
          sourceUrl: binding.sourceUrl,
          value,
        }));
      }
      if (canonicalJson(materialEpochs) !== canonicalJson(receipt.materialEpochs)) {
        throw new WebAuthError(
          'auth_application_material_epoch_changed',
          'application security material changed after approval; no mutation was attempted',
          { retryable: true },
        );
      }
      for (const privateValue of binding.leasedHeaderValues.values()) privateValue.fill(0);
      binding.leasedHeaderValues = freshValues;
      return {
        schema: 'apc-application-security-freshness.v1',
        bindingReceiptSha256: receipt.bindingReceiptSha256,
        materialSourceReads: 1,
        fresh: true,
      };
    } catch (error) {
      for (const privateValue of freshValues.values()) privateValue.fill(0);
      throw error;
    }
  }

  async attestApplicationSecurityMaterialization({
    bindingReceipt,
    method,
    url,
    headers = {},
    bodySha256,
    bodyBytes,
    requestDigest,
    erasedRequestSha256,
    publicHeaderProofs = [],
  } = {}) {
    if (this.closed) {
      throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    }
    const lifecycleGeneration = this.#lifecycleGeneration;
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))
      || binding.lifecycleGeneration !== lifecycleGeneration) {
      throw new WebAuthError(
        'auth_application_security_binding_invalid',
        'application security receipt is not owned by this authenticated session',
      );
    }
    if (binding.materialSetAttestation !== null) {
      throw new WebAuthError(
        'auth_application_material_set_replay_refused',
        'D1b material-set attestation may be issued only once per live binding',
      );
    }
    binding.materialSetAttestation = 'pending';
    const privateHeaders = [];
    let cookieSnapshot = null;
    let cookieCommitmentKey = null;
    try {
      const target = this.session.validate(url);
      const callerHeaders = validatedApplicationHeaders(headers);
      if (method !== receipt.method || target.href !== binding.targetUrl
        || sha256(target.href) !== receipt.targetUrlSha256
        || !/^[a-f0-9]{64}$/u.test(bodySha256 ?? '')
        || !Number.isSafeInteger(bodyBytes) || bodyBytes < 0 || bodyBytes > 64 * 1024
        || !/^[a-f0-9]{64}$/u.test(requestDigest ?? '')
        || !/^[a-f0-9]{64}$/u.test(erasedRequestSha256 ?? '')) {
        throw new WebAuthError(
          'auth_application_security_request_mismatch',
          'D1b application request differs from its private security preflight',
        );
      }
      const ambientRecipes = receipt.recipes
        .filter(recipe => recipe.kind === 'ambient_session_cookie_transport');
      if (ambientRecipes.length !== 1
        || receipt.recipes.some(recipe => recipe.kind === 'broker_bearer')
        || !Array.isArray(binding.cookieNames)) {
        throw new WebAuthError(
          'auth_application_d1b_recipe_unsupported',
          'D1b requires one shipped-source-proved ambient-cookie recipe and one exact jar snapshot',
        );
      }
      const intentAmbient = binding.intent?.intents
        ?.filter(item => item.kind === 'ambient_session_cookie_transport') ?? [];
      if (intentAmbient.length !== 1
        || intentAmbient[0].transportProofSha256 !== ambientRecipes[0].transportProofSha256
        || intentAmbient[0].credentialsMode !== ambientRecipes[0].credentialsMode) {
        throw new WebAuthError(
          'auth_application_d1b_transport_proof_mismatch',
          'D1b cookie recipe is detached from its shipped-source transport proof',
        );
      }
      let cookieReadGeneration = null;
      try {
        cookieReadGeneration = beginRendererlessCookieStateRead(this.session);
        cookieSnapshot = await captureApplicationSecurityCookieSnapshot({
          jar: this.session.jar,
          target: target.href,
          requiredScriptVisibleCookieNames: binding.cookieNames,
        });
        assertRendererlessCookieStateReadCurrent(this.session, cookieReadGeneration);
      } catch (error) {
        if (this.session.closed) {
          throw new WebAuthError(
            'auth_session_closed',
            'authenticated session closed while reading ambient-cookie state',
          );
        }
        if (error instanceof WebAuthError
          && ['auth_session_closed', 'auth_application_cookie_lease_reserved']
            .includes(error.code)) throw error;
        throw new WebAuthError(
          error.code ?? 'auth_application_cookie_snapshot_invalid',
          `authenticated ambient-cookie snapshot failed: ${error.message}`,
        );
      } finally {
        if (cookieReadGeneration !== null) {
          finishRendererlessCookieStateRead(this.session, cookieReadGeneration);
        }
      }
      this.#assertLiveApplicationSecurityBinding(
        receipt.bindingReceiptSha256,
        binding,
        lifecycleGeneration,
        'pending',
      );
      for (const recipe of receipt.recipes) {
        if (recipe.kind === 'ambient_session_cookie_transport') {
          privateHeaders.push([
            'cookie',
            Buffer.from(cookieSnapshot.borrowAmbientCookieHeaderBuffer()),
          ]);
        } else if (recipe.kind === 'session_cookie_echo') {
          privateHeaders.push([
            recipe.headerName,
            Buffer.from(cookieSnapshot
              .borrowScriptVisibleCookieEchoBuffer(recipe.cookieName)),
          ]);
        } else if (recipe.kind === 'session_document_token_echo') {
          const value = binding.leasedHeaderValues.get(recipe.headerName);
          if (!Buffer.isBuffer(value)) {
            throw new WebAuthError(
              'auth_application_materialization_unavailable',
              'D1b session document material is unavailable',
            );
          }
          privateHeaders.push([recipe.headerName, Buffer.from(value)]);
        } else {
          throw new WebAuthError(
            'auth_application_d1b_recipe_unsupported',
            'D1b encountered an unsupported private authority recipe',
          );
        }
      }
      privateHeaders.sort(([left], [right]) => left.localeCompare(right));
      const key = await this.#applicationSecurityKey(
        cookieSnapshot,
        lifecycleGeneration,
      );
      cookieCommitmentKey = key;
      this.#assertLiveApplicationSecurityBinding(
        receipt.bindingReceiptSha256,
        binding,
        lifecycleGeneration,
        'pending',
      );
      const attestation = compileApplicationSecurityMaterialSetAttestation({
        key,
        bindingReceipt: receipt,
        request: {
          method,
          url: target.href,
          headers: callerHeaders,
          bodySha256,
          bodyBytes,
          requestDigest,
        },
        privateHeaders,
        publicHeaderProofs,
        destinationTransportWitness: this.destinationTransportWitness,
        expectedErasedRequestSha256: erasedRequestSha256,
      });
      binding.materialSetAttestation = validateApplicationSecurityMaterialSetAttestation(
        attestation,
      );
      binding.materialSetRequest = {
        method,
        url: target.href,
        headersJson: canonicalJson(callerHeaders),
        bodySha256,
        bodyBytes,
        requestDigest,
      };
      binding.dispatchLeaseState = 'attested';
      return binding.materialSetAttestation;
    } catch (error) {
      binding.materialSetAttestation = 'consumed_failed';
      binding.dispatchLeaseState = 'consumed_failed';
      for (const value of binding.leasedHeaderValues.values()) value.fill(0);
      binding.leasedHeaderValues.clear();
      throw error;
    } finally {
      for (const [, bytes] of privateHeaders) bytes.fill(0);
      cookieCommitmentKey?.fill(0);
      cookieSnapshot?.destroy();
    }
  }

  sealApplicationSecurityMaterialization({
    bindingReceipt,
    method,
    url,
    headers = {},
    bodySha256,
    requestDigest,
  } = {}) {
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || receipt.materialEpochs.length < 1) {
      throw new WebAuthError(
        'auth_application_materialization_unavailable',
        'application security materialization is not owned by this authenticated session',
      );
    }
    if (binding.materialization !== null) {
      throw new WebAuthError(
        'auth_application_materialization_replay_refused',
        'application security materialization may be sealed only once',
      );
    }
    const target = this.session.validate(url);
    const callerHeaders = validatedApplicationHeaders(headers);
    if (method !== receipt.method || target.href !== binding.targetUrl
      || !/^[a-f0-9]{64}$/u.test(bodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestDigest ?? '')) {
      throw new WebAuthError(
        'auth_application_security_request_mismatch',
        'application request differs from its private security preflight',
      );
    }
    if (!this.#applicationSecurityCommitmentKey) {
      throw new WebAuthError(
        'auth_application_materialization_unavailable',
        'application security commitment key is unavailable after its live preflight',
      );
    }
    const materialization = compileApplicationSecurityMaterializationCommitment({
      key: this.#applicationSecurityCommitmentKey,
      bindingReceipt: receipt,
      request: {
        method,
        url: target.href,
        headersDigest: sha256(canonicalJson(callerHeaders)),
        bodySha256,
        requestDigest,
      },
    });
    binding.materialization = materialization;
    return materialization;
  }

  async dispatchWithApplicationSecurity({
    bindingReceipt,
    securityMaterialization = null,
    method,
    url,
    headers = {},
    body = null,
    requestDigest = null,
    maxResponseBytes = MAX_ACTION_RESPONSE_BYTES,
    credentialsMode = null,
  } = {}) {
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))) {
      throw new WebAuthError(
        'auth_application_security_binding_invalid',
        'application security receipt is not owned by this authenticated session',
      );
    }
    const ambientCookieDispatch = receipt.recipes
      .some(recipe => recipe.kind === 'ambient_session_cookie_transport');
    const ambientCredentialsMode = receipt.recipes
      .find(recipe => recipe.kind === 'ambient_session_cookie_transport')
      ?.credentialsMode ?? null;
    const effectiveCredentialsMode = credentialsMode
      ?? ambientCredentialsMode
      ?? 'same-origin';
    const burnReadyAmbientLease = () => {
      if (!ambientCookieDispatch || !binding.dispatchLease) return false;
      const cancelled = this.session
        .cancelApplicationSecurityCookieDispatch(binding.dispatchLease);
      if (!cancelled) return false;
      binding.dispatchLease = null;
      binding.dispatchLeaseState = 'consumed_failed';
      return true;
    };
    let target;
    let callerHeaders;
    try {
      target = this.session.validate(url);
      if (!['omit', 'same-origin', 'include'].includes(effectiveCredentialsMode)
        || ambientCookieDispatch && effectiveCredentialsMode !== ambientCredentialsMode
        || target.origin !== this.origin || method !== receipt.method
        || target.href !== binding.targetUrl
        || sha256(target.href) !== receipt.targetUrlSha256) {
        throw new WebAuthError(
          'auth_application_security_request_mismatch',
          'application request differs from its private security preflight',
        );
      }
      callerHeaders = validatedApplicationHeaders(headers);
      if (receipt.recipes.some(recipe => Object.hasOwn(callerHeaders, recipe.headerName))) {
        throw new WebAuthError(
          'auth_application_headers_invalid',
          'caller attempted to supply a broker-owned application security header',
        );
      }
    } catch (error) {
      burnReadyAmbientLease();
      throw error;
    }
    if (ambientCookieDispatch) {
      let ownedBody = null;
      const lease = binding.dispatchLease;
      try {
        ownedBody = copiedLeaseBody(body);
        const bodySha256 = sha256(ownedBody ?? Buffer.alloc(0));
        const bodyBytes = ownedBody?.length ?? 0;
        if (binding.dispatchLeaseState !== 'ready' || !lease
          || receipt.materialEpochs.length !== 0
          || !binding.materialSetRequest
          || method !== binding.materialSetRequest.method
          || target.href !== binding.materialSetRequest.url
          || canonicalJson(callerHeaders) !== binding.materialSetRequest.headersJson
          || bodySha256 !== binding.materialSetRequest.bodySha256
          || bodyBytes !== binding.materialSetRequest.bodyBytes
          || requestDigest !== binding.materialSetRequest.requestDigest
          || (securityMaterialization !== null && securityMaterialization !== undefined)) {
          if (lease) this.session.cancelApplicationSecurityCookieDispatch(lease);
          binding.dispatchLease = null;
          binding.dispatchLeaseState = 'consumed_failed';
          throw new WebAuthError(
            'auth_application_cookie_lease_request_mismatch',
            'D1c dispatch request differs from its fresh exact cookie lease',
          );
        }
        binding.dispatchLeaseState = 'consuming';
        let response;
        if (this.faultAdapter) {
          if (typeof this.faultAdapter
            .dispatchDirectWithApplicationSecurityCookieLease !== 'function') {
            throw new WebAuthError(
              'auth_application_cookie_lease_transport_unavailable',
              'destination-pinned transport cannot consume an application cookie lease',
            );
          }
          response = await this.faultAdapter
            .dispatchDirectWithApplicationSecurityCookieLease(this.session, {
              lease,
              method,
              url: target.href,
              headers: callerHeaders,
              body: ownedBody,
              requestDigest,
              bodyLimit: maxResponseBytes,
              credentialsMode: effectiveCredentialsMode,
            });
        } else {
          response = await this.session.requestWithApplicationSecurityCookieLease(lease, {
            method,
            input: target.href,
            headers: callerHeaders,
            rawBody: ownedBody,
            requestDigest,
            bodyLimit: maxResponseBytes,
            credentialsMode: effectiveCredentialsMode,
          });
        }
        binding.dispatchLeaseState = 'consumed_response';
        return {
          status: response.status,
          url: response.url,
          headers: {
            'content-type': response.contentType,
            ...(response.location ? { location: response.location } : {}),
            ...(isApplicationMitigationChallenge(response.responseHeaders) ? { 'cf-mitigated': 'challenge' } : {}),
          },
          redirect: REDIRECT_STATUSES.has(response.status) ? response.location : null,
          body: response.body,
          bodySha256: response.bodySha256,
          decodedBytes: response.decodedBytes,
        };
      } catch (error) {
        if (binding.dispatchLeaseState === 'consuming') {
          binding.dispatchLeaseState = error?.ambiguous === true
            ? 'consumed_ambiguous' : 'consumed_failed';
        } else if (binding.dispatchLeaseState === 'ready') {
          binding.dispatchLeaseState = 'consumed_failed';
        }
        throw error;
      } finally {
        ownedBody?.fill(0);
        this.session.cancelApplicationSecurityCookieDispatch(lease);
        binding.dispatchLease = null;
      }
    }
    if (receipt.materialEpochs.length > 0) {
      const supplied = validateApplicationSecurityMaterializationCommitment(
        securityMaterialization,
      );
      const bodyDigest = sha256(body ?? Buffer.alloc(0));
      const rebuilt = compileApplicationSecurityMaterializationCommitment({
        key: await this.#applicationSecurityKey(),
        bindingReceipt: receipt,
        request: {
          method,
          url: target.href,
          headersDigest: sha256(canonicalJson(callerHeaders)),
          bodySha256: bodyDigest,
          requestDigest: supplied.requestDigest,
        },
      });
      if (canonicalJson(supplied) !== canonicalJson(binding.materialization)
        || canonicalJson(supplied) !== canonicalJson(rebuilt)
        || supplied.bodySha256 !== bodyDigest) {
        throw new WebAuthError(
          'auth_application_materialization_mismatch',
          'application request changed after its private materialization was sealed',
        );
      }
    } else if (securityMaterialization !== null && securityMaterialization !== undefined) {
      throw new WebAuthError(
        'auth_application_materialization_unexpected',
        'application request supplied an unexpected security materialization',
      );
    }
    const privateHeaders = { ...callerHeaders };
    for (const [headerName, privateValue] of binding.leasedHeaderValues) {
      privateHeaders[headerName] = privateValue.toString('utf8');
    }
    const cookieRecipes = receipt.recipes
      .filter(recipe => recipe.kind === 'session_cookie_echo');
    const cookies = await this.#scriptVisibleCookies(
      target,
      cookieRecipes.map(recipe => recipe.cookieName),
    );
    for (let index = 0; index < cookieRecipes.length; index += 1) {
      const value = cookies[index].value;
      if (/[\r\n]/u.test(value) || Buffer.byteLength(value, 'utf8') > 8_192) {
        throw new WebAuthError(
          'auth_application_xsrf_cookie_invalid',
          'script-visible cookie value is not a valid bounded HTTP header value',
        );
      }
      privateHeaders[cookieRecipes[index].headerName] = value;
    }
    return this.dispatch({
      method,
      url: target.href,
      headers: privateHeaders,
      body,
      maxResponseBytes,
      credentialsMode: effectiveCredentialsMode,
    });
  }

  cancelApplicationSecurityMaterialization({ bindingReceipt } = {}) {
    let receipt;
    try {
      receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    } catch {
      return false;
    }
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || receipt.schema !== 'apc-application-security-binding-receipt.v2') {
      return false;
    }
    if (binding.dispatchLeaseState === 'snapshot_pending') {
      binding.dispatchLeaseState = 'cancel_requested';
      return true;
    }
    if (binding.dispatchLease === null) return false;
    const cancelled = this.session
      .cancelApplicationSecurityCookieDispatch(binding.dispatchLease);
    if (!cancelled) return false;
    binding.dispatchLease = null;
    if (binding.dispatchLeaseState === 'ready'
      || binding.dispatchLeaseState === 'snapshot_pending') {
      binding.dispatchLeaseState = 'consumed_failed';
    }
    return cancelled;
  }

  async acquire(request) {
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    return this.provider.acquire(request);
  }

  async dispatch({
    method,
    url: input,
    headers = {},
    body = null,
    maxResponseBytes = MAX_ACTION_RESPONSE_BYTES,
    credentialsMode = 'same-origin',
  } = {}) {
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    if (!/^[A-Z]+$/u.test(method ?? '')) throw new WebAuthError('auth_action_method_invalid', 'authenticated action method is invalid');
    if (!['omit', 'same-origin', 'include'].includes(credentialsMode)) {
      throw new WebAuthError('auth_credentials_mode_invalid', 'authenticated action credentials mode is invalid');
    }
    if (!Number.isInteger(maxResponseBytes) || maxResponseBytes <= 0 || maxResponseBytes > MAX_AUTHENTICATED_DISPATCH_RESPONSE_BYTES) {
      throw new WebAuthError('auth_action_budget_invalid', 'authenticated action response budget is invalid');
    }
    const ownedDispatch = authenticatedMediatedSessionOwnedDispatches.get(this);
    if (typeof ownedDispatch !== 'function') {
      throw new WebAuthError(
        'auth_session_dispatch_owner_invalid',
        'authenticated dispatch requires its original source-owned session binding',
      );
    }
    return await ownedDispatch({
      method,
      input,
      headers,
      body,
      maxResponseBytes,
      credentialsMode,
    });
  }

  async dispatchAmbiguous({
    method,
    url: input,
    headers = {},
    body = null,
    maxResponseBytes = MAX_ACTION_RESPONSE_BYTES,
    credentialsMode = 'same-origin',
  } = {}) {
    if (this.closed) throw new WebAuthError('auth_session_closed', 'authenticated mediated session is closed');
    if (!/^[A-Z]+$/u.test(method ?? '') || ['GET', 'HEAD'].includes(method)) {
      throw new WebAuthError('auth_action_method_invalid', 'authenticated fault dispatch requires a mutating method');
    }
    if (!['omit', 'same-origin', 'include'].includes(credentialsMode)) {
      throw new WebAuthError('auth_credentials_mode_invalid', 'authenticated action credentials mode is invalid');
    }
    if (!Number.isInteger(maxResponseBytes) || maxResponseBytes <= 0 || maxResponseBytes > 2 * 1024 * 1024) {
      throw new WebAuthError('auth_action_budget_invalid', 'authenticated action response budget is invalid');
    }
    if (!this.faultAdapter || typeof this.faultAdapter.dispatch !== 'function') {
      throw new WebAuthError('auth_fault_adapter_unavailable', 'authenticated session has no destination-pinned fault adapter');
    }
    const target = this.session.validate(input);
    if (target.origin !== this.origin) {
      throw new WebAuthError('auth_action_origin_refused', 'authenticated action attempted to leave the target origin');
    }
    return this.faultAdapter.dispatch(this.session, {
      method,
      url: target.href,
      headers,
      body,
      bodyLimit: maxResponseBytes,
      credentialsMode,
    });
  }

  async createPublicOmitLifecycleSession() {
    if (this.closed) {
      throw new WebAuthError(
        'auth_session_closed',
        'authenticated mediated session is closed',
      );
    }
    const lifecycleGeneration = this.#lifecycleGeneration;
    try {
      const child = await createCredentialFreeMediatedSession(this.origin, {
        // This child retains the authenticated owner's opaque scope/account
        // binding, but its dispatcher admits no cookie or credential headers.
        allowLoopbackHttp: true,
        sessionRef: `apc-authenticated-public-omit://${sha256(this.sessionRef)}`,
        sessionScopeId: this.sessionScopeId,
        accountBinding: { ...this.accountBinding },
        connections: 1,
      });
      if (this.closed || lifecycleGeneration !== this.#lifecycleGeneration) {
        await child.close().catch(() => undefined);
        throw new WebAuthError(
          'auth_session_closed',
          'authenticated session closed while credential-free lifecycle transport was establishing',
        );
      }
      return child;
    } catch (error) {
      throw new WebAuthError(
        error?.code ?? 'auth_public_omit_transport_unavailable',
        `credential-free lifecycle transport could not be established: ${error?.message ?? 'transport unavailable'}`,
      );
    }
  }

  async close() {
    if (this.#closePromise) return this.#closePromise;
    this.#closePromise = this.#closeOnce();
    return this.#closePromise;
  }

  async #closeOnce() {
    let cleanupError = null;
    if (!this.closed) {
      this.closed = true;
      this.#lifecycleGeneration += 1;
      for (const binding of this.#applicationSecurityBindings.values()) {
        if (binding.dispatchLease) {
          try {
            this.session.cancelApplicationSecurityCookieDispatch(binding.dispatchLease);
          } catch (error) {
            cleanupError ??= error;
          }
          binding.dispatchLease = null;
        }
        for (const value of binding.leasedHeaderValues ?? []) {
          try {
            value[1].fill(0);
          } catch (error) {
            cleanupError ??= error;
          }
        }
      }
      this.#applicationSecurityBindings.clear();
      try {
        this.#applicationSecurityCommitmentKey?.fill(0);
      } catch (error) {
        cleanupError ??= error;
      }
      this.#applicationSecurityCommitmentKey = null;
      try {
        this.#applicationSecurityCustodyKey?.fill(0);
      } catch (error) {
        cleanupError ??= error;
      }
      this.#applicationSecurityCustodyKey = null;
      this.#applicationSecurityKeySource = null;
      try {
        this.#warmBindingKey?.fill(0);
      } catch (error) {
        cleanupError ??= error;
      }
      this.#warmBindingKey = null;
      try {
        await this.faultAdapter?.close?.();
      } catch (error) {
        cleanupError ??= error;
      }
    }
    try {
      const closeOwnedProvider = authenticatedMediatedSessionOwnedCloses.get(this);
      if (typeof closeOwnedProvider !== 'function') {
        throw new WebAuthError(
          'auth_session_dispatch_owner_invalid',
          'authenticated session no longer has its original provider close route',
        );
      }
      await closeOwnedProvider();
    } catch (error) {
      cleanupError ??= error;
    }
    if (cleanupError) throw cleanupError;
  }
}

// Capture the source-owned implementations once. Own/prototype method
// overrides on a supplied session do not replace the source read port.
const sourceReadAuthorityCheck = AuthenticatedMediatedSession.prototype.assertNoTransportAuthorityInPublicValue;
const sourceReadDispatch = AuthenticatedMediatedSession.prototype.dispatch;
const bindSourceReadPort = AuthenticatedMediatedSession.bindSourceReadPort;
export function bindAuthenticatedMediatedSourceReadSession(session) {
  return bindSourceReadPort(session);
}

// Keep the mutating port separate from the GET-only read port. Both capture
// source-owned methods once so an own/prototype lookalike cannot substitute
// authority or transport after binding.
const sourceEffectAuthorityCheck = AuthenticatedMediatedSession.prototype.assertNoTransportAuthorityInPublicValue;
const bindSourceEffectPort = AuthenticatedMediatedSession.bindSourceEffectPort;
export function bindAuthenticatedMediatedSourceEffectSession(session, admittedRequest) {
  return bindSourceEffectPort(session, admittedRequest);
}
