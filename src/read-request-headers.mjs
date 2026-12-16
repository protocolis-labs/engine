import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import { publicRequestHeadersAreAuthorityFree } from './public-request-authority.mjs';

export function lowerReadCachePolicy(operation) {
  if (operation.fetchContract === undefined || operation.fetchContract === null) return null;
  const contract = validateApplicationFetchContract(operation.fetchContract, { method: operation.method });
  if (contract.cacheMode === undefined) return null;
  if (operation.method !== 'GET' || contract.cacheMode !== 'no-store'
    || contract.cacheDerivation !== 'explicit_literal') {
    throw new TypeError('read cache semantics require a source-literal no-store GET');
  }
  return { mode: 'no-store', fetchContract: contract, responseReplay: false, fullRequestTransport: true };
}

export function validateReadCachePolicy(policy) {
  if (policy === null || policy === undefined) return null;
  if (canonicalJson(Object.keys(policy).sort()) !== canonicalJson([
    'fetchContract', 'fullRequestTransport', 'mode', 'responseReplay',
  ]) || policy.mode !== 'no-store' || policy.responseReplay !== false || policy.fullRequestTransport !== true) {
    throw new TypeError('read cache policy is invalid');
  }
  const derived = lowerReadCachePolicy({ method: 'GET', fetchContract: policy.fetchContract });
  if (derived === null || canonicalJson(derived) !== canonicalJson(policy)) {
    throw new TypeError('read cache policy is not bound to its source Fetch contract');
  }
  return policy;
}

export function validateReadRequestHeaders(headers = {}, { cachePolicy = null } = {}) {
  const policy = validateReadCachePolicy(cachePolicy);
  let publicHeaders = headers;
  if (policy) {
    if (!headers || Object.getPrototypeOf(headers) !== Object.prototype
      || headers['cache-control'] !== 'no-cache' || headers.pragma !== 'no-cache') {
      throw new TypeError('no-store read requires the exact derived Fetch cache headers');
    }
    const { 'cache-control': ignoredCacheControl, pragma: ignoredPragma, ...rest } = headers;
    publicHeaders = rest;
  }
  if (!publicRequestHeadersAreAuthorityFree(publicHeaders)) {
    throw new TypeError('read headers require exact credential-free transport authority');
  }
  // Fetch uses the Headers byte-string grammar and trims HTTP whitespace.
  const normalized = Object.fromEntries(new Headers(headers));
  if (canonicalJson(normalized) !== canonicalJson(headers)) {
    throw new TypeError('read headers must be fetch-normalized');
  }
  return normalized;
}

function lowerSourceHeaders(operation) {
  const template = operation.requestTemplate;
  if (template === undefined || template === null) return {};
  const { templateSha256, ...core } = template;
  if (template.schema !== 'apc-application-request-template.v1'
    || createHash('sha256').update(canonicalJson(core)).digest('hex') !== templateSha256
    || template.body !== null || template.headers?.kind !== 'object'
    || !Array.isArray(template.headers.fields) || template.headers.fields.length > 64) {
    throw new TypeError('read request template is not a body-free exact header object');
  }
  if (template.headers.fields.length === 0) return {};
  if (template.transportClosure !== 'proved' || template.unresolvedProofObligations?.length !== 0) {
    throw new TypeError('read request header source flow is unclosed');
  }
  const entries = template.headers.fields.map(field => {
    if (typeof field.key !== 'string' || field.value?.kind !== 'literal' || typeof field.value.value !== 'string') {
      throw new TypeError('read request headers require source-declared static strings');
    }
    return [field.key.toLowerCase(), field.value.value];
  });
  if (new Set(entries.map(([name]) => name)).size !== entries.length) {
    throw new TypeError('read request headers contain case-aliased duplicate names');
  }
  return validateReadRequestHeaders(Object.fromEntries(new Headers(entries)));
}

export function lowerReadRequestHeaders(operation) {
  const sourceHeaders = lowerSourceHeaders(operation);
  const cachePolicy = lowerReadCachePolicy(operation);
  if (!cachePolicy) return sourceHeaders;
  // Fetch's no-store mode bypasses the local HTTP cache and adds both headers
  // when absent. Source cache-header overrides remain unclosed, not erased.
  return validateReadRequestHeaders({
    ...sourceHeaders, 'cache-control': 'no-cache', pragma: 'no-cache',
  }, { cachePolicy });
}
