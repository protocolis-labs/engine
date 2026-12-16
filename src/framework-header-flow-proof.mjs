import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { normalizeSessionDocumentTokenRecipe } from './application-security-lease.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const COOKIE_NAME = /^[\x21-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{1,128}$/u;
const MAX_INTERCEPTORS = 64;
const MAX_INTENTS = 64;
const ANGULAR_FRAMEWORKS = new Set(['angular-functional-interceptors', 'angular-di-class-interceptors']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

function normalizedIntent(input) {
  const headerName = String(input?.headerName ?? '').toLowerCase();
  if (!HEADER_NAME.test(headerName) || typeof input?.sourceIdentity !== 'string'
    || input.sourceIdentity.length < 1 || input.sourceIdentity.length > 2_048) {
    throw new TypeError('framework header intent is invalid');
  }
  if (input.kind === 'public_literal') {
    if (typeof input.value !== 'string' || Buffer.byteLength(input.value, 'utf8') > 8_192
      || /[\r\n]/u.test(input.value)) {
      throw new TypeError('framework public header literal is invalid');
    }
    return { kind: input.kind, headerName, value: input.value, sourceIdentity: input.sourceIdentity };
  }
  if (input.kind === 'broker_bearer') {
    if (headerName !== 'authorization' || input.scheme !== 'bearer') {
      throw new TypeError('framework bearer header intent is invalid');
    }
    return { kind: input.kind, headerName, scheme: 'bearer', sourceIdentity: input.sourceIdentity };
  }
  if (input.kind === 'optional_authorization') {
    if (headerName !== 'authorization' || !['bearer', 'token'].includes(input.scheme)
      || input.anonymousAllowed !== true || input.condition !== 'dynamic-value-present') {
      throw new TypeError('framework optional authorization intent is invalid');
    }
    return {
      kind: input.kind,
      headerName,
      scheme: input.scheme,
      anonymousAllowed: true,
      condition: 'dynamic-value-present',
      sourceIdentity: input.sourceIdentity,
    };
  }
  if (input.kind === 'session_cookie_echo') {
    if (!COOKIE_NAME.test(input.cookieName ?? '') || input.sameOriginOnly !== true
      || !Array.isArray(input.methods) || input.methods.length < 1
      || input.methods.some(method => !['DELETE', 'PATCH', 'POST', 'PUT'].includes(method))) {
      throw new TypeError('framework cookie-echo header intent is invalid');
    }
    return {
      kind: input.kind,
      headerName,
      cookieName: input.cookieName,
      sameOriginOnly: true,
      methods: [...new Set(input.methods)].sort(),
      sourceIdentity: input.sourceIdentity,
    };
  }
  if (input.kind === 'session_document_token_echo') {
    return {
      ...normalizeSessionDocumentTokenRecipe(input),
      sourceIdentity: input.sourceIdentity,
    };
  }
  throw new TypeError('framework header intent kind is unsupported');
}

function canonicalIntents(values) {
  if (!Array.isArray(values) || values.length > MAX_INTENTS) {
    throw new TypeError('framework header intent budget is invalid');
  }
  const byValue = new Map();
  for (const value of values) {
    const intent = normalizedIntent(value);
    byValue.set(canonicalJson(intent), intent);
  }
  return [...byValue.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, value]) => value);
}

export function compileFrameworkHeaderFlowProof({
  framework,
  frameworkVersion = null,
  chainDigest,
  interceptors = [],
} = {}) {
  if (!ANGULAR_FRAMEWORKS.has(framework)
    || frameworkVersion !== null && (typeof frameworkVersion !== 'string' || frameworkVersion.length > 64)
    || !SHA256_HEX.test(chainDigest ?? '')
    || !Array.isArray(interceptors) || interceptors.length < 1 || interceptors.length > MAX_INTERCEPTORS) {
    throw new TypeError('framework header-flow proof inputs are invalid');
  }
  const normalizedInterceptors = interceptors.map(interceptor => {
    if (typeof interceptor?.identity !== 'string' || interceptor.identity.length < 1
      || interceptor.identity.length > 2_048 || interceptor.headerTransformClosed !== true
      || !Number.isInteger(interceptor.forwardedCalls) || interceptor.forwardedCalls < 1
      || interceptor.closureMode !== undefined && (interceptor.closureMode !== 'exact-method-bypass'
        || !['GET', 'HEAD'].includes(interceptor.method))) {
      throw new TypeError('framework header-flow interceptor is invalid');
    }
    return {
      identity: interceptor.identity,
      headerTransformClosed: true,
      forwardedCalls: interceptor.forwardedCalls,
      intents: canonicalIntents((interceptor.intents ?? []).map(intent => ({
        ...intent,
        sourceIdentity: interceptor.identity,
      }))),
      ...(interceptor.closureMode === 'exact-method-bypass'
        && ['GET', 'HEAD'].includes(interceptor.method)
        ? { closureMode: interceptor.closureMode, method: interceptor.method } : {}),
    };
  });
  const intents = canonicalIntents(normalizedInterceptors.flatMap(interceptor => interceptor.intents));
  const core = {
    schema: 'apc-framework-header-flow-proof.v1',
    status: 'proved',
    framework,
    frameworkVersion,
    chainDigest,
    interceptors: normalizedInterceptors,
    intents,
    headerFlowProved: true,
    authorityValuesPresent: false,
    materializationAuthority: false,
  };
  return { ...core, proofSha256: sha256(canonicalJson(core)) };
}

export function validateFrameworkHeaderFlowProof(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`framework header-flow proof is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-framework-header-flow-proof.v1' || value.status !== 'proved'
    || value.headerFlowProved !== true || value.authorityValuesPresent !== false
    || value.materializationAuthority !== false || !SHA256_HEX.test(value.proofSha256 ?? '')) {
    throw new TypeError('framework header-flow proof envelope is invalid');
  }
  const rebuilt = compileFrameworkHeaderFlowProof({
    framework: value.framework,
    frameworkVersion: value.frameworkVersion,
    chainDigest: value.chainDigest,
    interceptors: value.interceptors,
  });
  if (canonicalJson(rebuilt) !== canonicalJson(value)) {
    throw new TypeError('framework header-flow proof digest or content is invalid');
  }
  return value;
}

export const frameworkHeaderFlowProofLimits = Object.freeze({
  maxInterceptors: MAX_INTERCEPTORS,
  maxIntents: MAX_INTENTS,
});
