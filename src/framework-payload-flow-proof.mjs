import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_INTERCEPTORS = 64;
const ANGULAR_FRAMEWORKS = new Set(['angular-functional-interceptors', 'angular-di-class-interceptors']);
const IMPLICIT_JSON_BODY_KINDS = new Set(['object', 'array']);
const EXPLICIT_SCALAR_JSON_MODE = 'source-explicit-json-stringify';

const sha256 = value => createHash('sha256').update(value).digest('hex');

function normalizedInterceptors(interceptors) {
  if (!Array.isArray(interceptors) || interceptors.length === 0 || interceptors.length > MAX_INTERCEPTORS) {
    throw new TypeError('framework payload-flow interceptor set is invalid');
  }
  const values = interceptors.map(item => {
    if (typeof item?.identity !== 'string' || item.identity.length === 0 || item.identity.length > 2_048
      || item.bodyPreserved !== true || !Number.isInteger(item.forwardedCalls)
      || item.forwardedCalls < 1 || item.forwardedCalls > 64) {
      throw new TypeError('framework payload-flow interceptor is invalid');
    }
    return {
      identity: item.identity,
      bodyPreserved: true,
      forwardedCalls: item.forwardedCalls,
    };
  });
  if (new Set(values.map(item => item.identity)).size !== values.length) {
    throw new TypeError('framework payload-flow interceptor identities are not unique');
  }
  return values;
}

export function compileFrameworkPayloadFlowProof({
  framework,
  frameworkVersion = null,
  chainDigest,
  bodyKind,
  interceptors,
  encodingMode = null,
  requestTemplateSha256 = null,
  headerFlowProofSha256 = null,
  sourceContentType = null,
} = {}) {
  if (!ANGULAR_FRAMEWORKS.has(framework)
    || frameworkVersion !== null && (typeof frameworkVersion !== 'string' || frameworkVersion.length > 64)
    || !SHA256_HEX.test(chainDigest ?? '')) {
    throw new TypeError('framework payload-flow proof inputs are invalid');
  }
  if (bodyKind === 'argument') {
    if (encodingMode !== EXPLICIT_SCALAR_JSON_MODE
      || !SHA256_HEX.test(requestTemplateSha256 ?? '')
      || !SHA256_HEX.test(headerFlowProofSha256 ?? '')
      || sourceContentType !== 'application/json') {
      throw new TypeError('framework scalar JSON payload-flow proof inputs are invalid');
    }
    const core = {
      schema: 'apc-framework-payload-flow-proof.v2',
      status: 'proved',
      scope: 'request-body',
      framework,
      frameworkVersion,
      chainDigest,
      bodyKind: 'argument',
      bodyPreserved: true,
      encodingMode: EXPLICIT_SCALAR_JSON_MODE,
      explicitBodyEncoding: 'json',
      implicitBodyEncoding: null,
      sourceContentType: 'application/json',
      requestTemplateSha256,
      headerFlowProofSha256,
      headerFlowProved: false,
      interceptors: normalizedInterceptors(interceptors),
    };
    return { ...core, payloadFlowProofSha256: sha256(canonicalJson(core)) };
  }
  if (!IMPLICIT_JSON_BODY_KINDS.has(bodyKind)
    || encodingMode !== null || requestTemplateSha256 !== null
    || headerFlowProofSha256 !== null || sourceContentType !== null) {
    throw new TypeError('framework payload-flow proof inputs are invalid');
  }
  const core = {
    schema: 'apc-framework-payload-flow-proof.v1',
    status: 'proved',
    scope: 'request-body',
    framework,
    frameworkVersion,
    chainDigest,
    bodyKind,
    bodyPreserved: true,
    implicitBodyEncoding: 'json',
    headerFlowProved: false,
    interceptors: normalizedInterceptors(interceptors),
  };
  return { ...core, payloadFlowProofSha256: sha256(canonicalJson(core)) };
}

export function validateFrameworkPayloadFlowProof(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`framework payload-flow proof is not canonical JSON: ${error.message}`);
  }
  const v1 = value?.schema === 'apc-framework-payload-flow-proof.v1';
  const v2 = value?.schema === 'apc-framework-payload-flow-proof.v2';
  if ((!v1 && !v2)
    || value.status !== 'proved' || value.scope !== 'request-body'
    || !ANGULAR_FRAMEWORKS.has(value.framework)
    || value.frameworkVersion !== null && (typeof value.frameworkVersion !== 'string' || value.frameworkVersion.length > 64)
    || !SHA256_HEX.test(value.chainDigest ?? '')
    || value.bodyPreserved !== true || value.headerFlowProved !== false
    || !SHA256_HEX.test(value.payloadFlowProofSha256 ?? '')
    || v1 && (!IMPLICIT_JSON_BODY_KINDS.has(value.bodyKind) || value.implicitBodyEncoding !== 'json')
    || v2 && (value.bodyKind !== 'argument'
      || value.encodingMode !== EXPLICIT_SCALAR_JSON_MODE
      || value.explicitBodyEncoding !== 'json' || value.implicitBodyEncoding !== null
      || value.sourceContentType !== 'application/json'
      || !SHA256_HEX.test(value.requestTemplateSha256 ?? '')
      || !SHA256_HEX.test(value.headerFlowProofSha256 ?? ''))) {
    throw new TypeError('framework payload-flow proof envelope is invalid');
  }
  value.interceptors = normalizedInterceptors(value.interceptors);
  const { payloadFlowProofSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== payloadFlowProofSha256) {
    throw new TypeError('framework payload-flow proof digest is invalid');
  }
  const rebuilt = compileFrameworkPayloadFlowProof({
    framework: value.framework,
    frameworkVersion: value.frameworkVersion,
    chainDigest: value.chainDigest,
    bodyKind: value.bodyKind,
    interceptors: value.interceptors,
    ...(v2 ? {
      encodingMode: value.encodingMode,
      requestTemplateSha256: value.requestTemplateSha256,
      headerFlowProofSha256: value.headerFlowProofSha256,
      sourceContentType: value.sourceContentType,
    } : {}),
  });
  if (canonicalJson(rebuilt) !== canonicalJson(value)) {
    throw new TypeError('framework payload-flow proof content is invalid');
  }
  return value;
}

export const frameworkPayloadFlowProofLimits = Object.freeze({ maxInterceptors: MAX_INTERCEPTORS });
