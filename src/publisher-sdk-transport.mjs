import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_AST_NODES = 1_200_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function walk(node, visitor) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') visitor(node);
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) child.forEach(item => walk(item, visitor));
    else if (child && typeof child === 'object') walk(child, visitor);
  }
}

function byteEvidence(source, node, role) {
  const start = Number.isInteger(node?.start) ? node.start : 0;
  const end = Number.isInteger(node?.end) && node.end > start ? node.end : source.length;
  const prefix = Buffer.from(source.slice(0, start), 'utf8');
  const bytes = Buffer.from(source.slice(start, end), 'utf8');
  return {
    role,
    byteStart: prefix.length,
    byteEnd: prefix.length + bytes.length,
    sha256: sha256(bytes),
  };
}

function functionCandidates(ast) {
  const result = [];
  walk(ast, node => {
    if (['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
      'ClassMethod', 'ClassPrivateMethod', 'ObjectMethod'].includes(node.type)) {
      result.push(node);
    }
  });
  return result;
}

function requestMaterializer(source, functions) {
  for (const node of functions) {
    const text = source.slice(node.start, node.end);
    const strings = [
      'method', 'baseUrl', 'url', 'headers', 'request', 'mediaType',
      'GET', 'HEAD', 'PATCH', 'PUT', 'data', 'application/json; charset=utf-8',
    ];
    if (strings.some(value => !text.includes(`"${value}"`) && !text.includes(`'${value}'`))) continue;
    const required = [
      /\.method\.toUpperCase\s*\(/u,
      /\.expand\s*\(/u,
      /\.baseUrl\s*\+/u,
      /Object\.keys\s*\(/u,
      /\.includes\s*\(/u,
      /["']content-type["']/u,
      /\bbody\b/u,
      /Object\.assign\s*\(/u,
    ];
    if (required.some(pattern => !pattern.test(text))) continue;
    return {
      schema: 'apc-publisher-request-materializer-proof.v1',
      status: 'structurally_closed',
      pathExpansion: 'rfc6570_style_named_parameters',
      baseResolution: 'client_default_or_endpoint_override',
      queryMaterialization: 'remaining_parameters_for_get_head',
      bodyMaterialization: 'data_or_remaining_parameters_for_non_get_head',
      bodyEncoding: 'json_when_plain_object',
      defaultContentType: 'application/json; charset=utf-8',
      closureParts: ['body-routing', 'content-type', 'path-expansion', 'payload-encoding', 'query-routing'],
      chainEntry: 'endpoint',
      chainTarget: 'request',
      evidence: byteEvidence(source, node, 'publisher-request-materializer'),
      targetCodeExecuted: false,
    };
  }
  return null;
}

function resourceRequestRouter(source, functions) {
  for (const node of functions) {
    const text = source.slice(node.start, node.end);
    const required = [
      /_makeRequest\s*\(/u,
      /\.toUpperCase\s*\(/u,
      /===\s*["']GET["']/u,
      /===\s*["']DELETE["']/u,
      /\bdataInQuery\b/u,
      /\bbodyData\b/u,
      /\bqueryData\b/u,
      /queryStringifyRequestData\s*\(/u,
      /\._request\s*\(/u,
    ];
    if (required.some(pattern => !pattern.test(text))) continue;
    return {
      schema: 'apc-publisher-request-materializer-proof.v1',
      status: 'structurally_closed',
      pathExpansion: 'uri_component_at_resource_call_site',
      baseResolution: 'client_transport_default',
      queryMaterialization: 'parameters_for_get_delete',
      bodyMaterialization: 'parameters_for_non_get_delete',
      bodyEncoding: 'delegated_to_request_sender',
      defaultContentType: null,
      closureParts: ['body-routing', 'path-expansion', 'query-routing'],
      chainEntry: '_makeRequest',
      chainTarget: '_request',
      evidence: byteEvidence(source, node, 'publisher-resource-request-router'),
      targetCodeExecuted: false,
    };
  }
  return null;
}

function versionedRequestEncoder(source, functions) {
  for (const node of functions) {
    const text = source.slice(node.start, node.end);
    const required = [
      /getAPIMode\s*\(/u,
      /application\/x-www-form-urlencoded/u,
      /application\/json/u,
      /queryStringifyRequestData\s*\(/u,
      /jsonStringifyRequestData\s*\(/u,
      /apiMode\s*==?=?\s*["']v2["']/u,
      /\brequestData\b/u,
    ];
    if (required.some(pattern => !pattern.test(text))) continue;
    return {
      schema: 'apc-publisher-request-materializer-proof.v1',
      status: 'structurally_closed',
      pathExpansion: 'upstream_resource_router',
      baseResolution: 'client_transport_default',
      queryMaterialization: 'upstream_resource_router',
      bodyMaterialization: 'request_data',
      bodyEncoding: 'path_versioned_form_or_json',
      defaultContentType: 'application/x-www-form-urlencoded',
      mediaTypes: {
        v1: 'application/x-www-form-urlencoded',
        v2: 'application/json',
      },
      closureParts: ['content-type', 'payload-encoding'],
      chainEntry: '_request',
      chainTarget: 'http_client.makeRequest',
      evidence: byteEvidence(source, node, 'publisher-versioned-request-encoder'),
      targetCodeExecuted: false,
    };
  }
  return null;
}

function responseDecoder(source, functions) {
  const jsonNode = functions.find(node => {
    const text = source.slice(node.start, node.end);
    return /headers\.get\s*\(\s*["']content-type["']\s*\)/u.test(text)
      && /JSON\.parse\s*\(/u.test(text)
      && /\.text\s*\(\s*\)/u.test(text)
      && /\.arrayBuffer\s*\(\s*\)/u.test(text);
  });
  if (!jsonNode) return null;
  const wrapperNode = functions.find(node => {
    const text = source.slice(node.start, node.end);
    return /\.status\b/u.test(text)
      && /204/u.test(text) && /205/u.test(text)
      && /HEAD/u.test(text)
      && />=\s*400/u.test(text)
      && /\.headers\b/u.test(text);
  });
  if (!wrapperNode) return null;
  return {
    schema: 'apc-publisher-response-decoder-proof.v1',
    status: 'structurally_closed',
    representationSelection: 'response_content_type',
    jsonMediaTypes: ['application/json', 'application/scim+json'],
    emptySuccessStatuses: [204, 205],
    errorThreshold: 400,
    evidence: [
      byteEvidence(source, jsonNode, 'publisher-response-media-decoder'),
      byteEvidence(source, wrapperNode, 'publisher-response-status-dispatch'),
    ].sort((left, right) => left.byteStart - right.byteStart),
    targetCodeExecuted: false,
  };
}

function fixedJsonResponseDecoder(source, functions) {
  const node = functions.find(candidate => {
    const text = source.slice(candidate.start, candidate.end);
    return /\.toJSON\s*\(\s*\)/u.test(text)
      && /\bjsonResponse\.error\b/u.test(text)
      && /getStatusCode\s*\(\s*\)/u.test(text)
      && /\bcallback\s*\(/u.test(text)
      && /lastResponse/u.test(text);
  });
  if (!node) return null;
  return {
    schema: 'apc-publisher-response-decoder-proof.v1',
    status: 'structurally_closed',
    representationSelection: 'fixed_json',
    jsonMediaTypes: ['application/json'],
    emptySuccessStatuses: [],
    errorThreshold: null,
    errorSemantics: 'json_error_envelope',
    evidence: [byteEvidence(source, node, 'publisher-fixed-json-response-decoder')],
    targetCodeExecuted: false,
  };
}

function authorizationMaterializer(source, functions) {
  const prefixNode = functions.find(node => {
    const text = source.slice(node.start, node.end);
    return /\.split\s*\(\s*\/\\\./u.test(text)
      && /\.length\s*===?\s*3/u.test(text)
      && /bearer\s+\$\{/u.test(text)
      && /token\s+\$\{/u.test(text);
  });
  if (!prefixNode) return null;
  const hookNode = functions.find(node => {
    const text = source.slice(node.start, node.end);
    return /\.endpoint\.merge\s*\(/u.test(text)
      && /\.headers\.authorization\s*=/u.test(text);
  });
  if (!hookNode) return null;
  return {
    schema: 'apc-publisher-authorization-materializer-proof.v1',
    status: 'structurally_closed',
    headerName: 'authorization',
    supportedSchemes: ['bearer', 'token'],
    valueSource: 'constructor_auth_argument',
    evidence: [
      byteEvidence(source, prefixNode, 'publisher-authorization-prefix'),
      byteEvidence(source, hookNode, 'publisher-authorization-request-hook'),
    ].sort((left, right) => left.byteStart - right.byteStart),
    authorityValuesPresent: false,
    targetCodeExecuted: false,
  };
}

function bearerAuthorizationMaterializer(source, functions) {
  const node = functions.find(candidate => {
    const text = source.slice(candidate.start, candidate.end);
    return /\.headers\.Authorization\s*=\s*["']Bearer\s+["']\s*\+/u.test(text)
      && /Promise\.resolve\s*\(/u.test(text);
  });
  if (!node) return null;
  return {
    schema: 'apc-publisher-authorization-materializer-proof.v1',
    status: 'structurally_closed',
    headerName: 'authorization',
    supportedSchemes: ['bearer'],
    valueSource: 'constructor_or_request_api_key',
    evidence: [byteEvidence(source, node, 'publisher-bearer-authorization-hook')],
    authorityValuesPresent: false,
    targetCodeExecuted: false,
  };
}

function idempotencyMaterializer(source, functions) {
  const policyNode = functions.find(candidate => {
    const text = source.slice(candidate.start, candidate.end);
    return /_defaultIdempotencyKey\s*\(/u.test(text)
      && /method\s*===\s*["']POST["']/u.test(text)
      && /maxRetries\s*>\s*0/u.test(text)
      && /uuid4\s*\(\s*\)/u.test(text)
      && /apiMode\s*===\s*["']v1["']/u.test(text);
  });
  const headerNode = functions.find(candidate => {
    const text = source.slice(candidate.start, candidate.end);
    return /["']Idempotency-Key["']\s*:/u.test(text)
      && /_defaultIdempotencyKey\s*\(/u.test(text);
  });
  if (!policyNode || !headerNode) return null;
  return {
    schema: 'apc-publisher-idempotency-materializer-proof.v1',
    status: 'structurally_closed',
    headerName: 'idempotency-key',
    v1Methods: ['POST'],
    generation: 'publisher_random_uuid_when_retries_enabled',
    apcBindingRequired: true,
    evidence: [
      byteEvidence(source, policyNode, 'publisher-idempotency-policy'),
      byteEvidence(source, headerNode, 'publisher-idempotency-header-hook'),
    ].sort((left, right) => left.byteStart - right.byteStart),
    authorityValuesPresent: false,
    targetCodeExecuted: false,
  };
}

export function discoverPublisherSdkTransport({ source, artifactUrl, bodySha256 = null } = {}) {
  if (typeof source !== 'string' || typeof artifactUrl !== 'string') {
    throw new TypeError('publisher SDK transport discovery requires source and artifactUrl strings');
  }
  let sourceArtifactUrl;
  try {
    sourceArtifactUrl = new URL(artifactUrl).href;
  } catch {
    throw new TypeError('publisher SDK transport discovery requires a valid artifact URL');
  }
  const sourceArtifactSha256 = bodySha256 ?? sha256(source);
  if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
    return {
      schema: 'apc-publisher-sdk-transport-discovery.v1',
      status: 'refused',
      sourceArtifactUrl,
      sourceArtifactSha256,
      requestMaterializer: null,
      responseDecoder: null,
      authorizationMaterializer: null,
      idempotencyMaterializer: null,
      refusals: ['publisher_sdk_transport_source_budget_exceeded'],
      targetCodeExecuted: false,
    };
  }
  let ast;
  try {
    ast = parse(source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
    });
  } catch {
    return {
      schema: 'apc-publisher-sdk-transport-discovery.v1',
      status: 'refused',
      sourceArtifactUrl,
      sourceArtifactSha256,
      requestMaterializer: null,
      responseDecoder: null,
      authorizationMaterializer: null,
      idempotencyMaterializer: null,
      refusals: ['publisher_sdk_transport_parse_unsupported'],
      targetCodeExecuted: false,
    };
  }
  let nodes = 0;
  try {
    walk(ast, () => {
      nodes += 1;
      if (nodes > MAX_AST_NODES) throw new RangeError('publisher SDK transport AST budget exceeded');
    });
  } catch {
    return {
      schema: 'apc-publisher-sdk-transport-discovery.v1',
      status: 'refused',
      sourceArtifactUrl,
      sourceArtifactSha256,
      requestMaterializer: null,
      responseDecoder: null,
      authorizationMaterializer: null,
      idempotencyMaterializer: null,
      refusals: ['publisher_sdk_transport_ast_budget_exceeded'],
      targetCodeExecuted: false,
    };
  }
  const functions = functionCandidates(ast);
  const materializer = requestMaterializer(source, functions)
    ?? resourceRequestRouter(source, functions)
    ?? versionedRequestEncoder(source, functions);
  const decoder = responseDecoder(source, functions) ?? fixedJsonResponseDecoder(source, functions);
  const authorization = authorizationMaterializer(source, functions)
    ?? bearerAuthorizationMaterializer(source, functions);
  const idempotency = idempotencyMaterializer(source, functions);
  return {
    schema: 'apc-publisher-sdk-transport-discovery.v1',
    status: materializer || decoder || authorization || idempotency ? 'discovered' : 'not_applicable',
    sourceArtifactUrl,
    sourceArtifactSha256,
    requestMaterializer: materializer,
    responseDecoder: decoder,
    authorizationMaterializer: authorization,
    idempotencyMaterializer: idempotency,
    refusals: [],
    targetCodeExecuted: false,
  };
}

export const publisherSdkTransportLimits = Object.freeze({
  maxSourceBytes: MAX_SOURCE_BYTES,
  maxAstNodes: MAX_AST_NODES,
});
