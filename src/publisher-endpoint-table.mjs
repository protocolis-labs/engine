import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_AST_NODES = 1_200_000;
const MAX_ENDPOINTS = 4_096;
const MAX_BASE_URLS = 16;
const ROUTE = /^(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(\/[^\s]*)$/u;
const ROUTE_PREFILTER = /["'](?:GET|HEAD|POST|PUT|PATCH|DELETE)\s+\/|\.\s*_makeRequest\s*\(/u;
const HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);

const sha256 = value => createHash('sha256').update(value).digest('hex');

function staticName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function walk(node, visitor, ancestors = []) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') visitor(node, ancestors);
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) for (const item of child) walk(item, visitor, [...ancestors, node]);
    else if (child && typeof child === 'object') walk(child, visitor, [...ancestors, node]);
  }
}

function byteAnchor(source, node, role) {
  const start = Number.isInteger(node?.start) ? node.start : 0;
  const end = Number.isInteger(node?.end) && node.end > start ? node.end : start + 1;
  const prefix = Buffer.from(source.slice(0, start), 'utf8');
  const snippet = Buffer.from(source.slice(start, end), 'utf8');
  return {
    role,
    byteStart: prefix.length,
    byteEnd: prefix.length + snippet.length,
    sha256: sha256(snippet),
  };
}

function enclosingMethod(ancestors) {
  for (let index = ancestors.length - 1; index >= 0; index -= 1) {
    const node = ancestors[index];
    if (['ClassMethod', 'ClassPrivateMethod', 'ObjectMethod'].includes(node?.type)) {
      const operationName = staticName(node.key);
      if (!operationName) return null;
      const classNode = ancestors.slice(0, index).reverse()
        .find(item => ['ClassDeclaration', 'ClassExpression'].includes(item?.type));
      return {
        namespace: classNode?.id?.name ?? 'default',
        operationName,
      };
    }
    if (node?.type === 'FunctionDeclaration' && node.id?.name) {
      return { namespace: 'default', operationName: node.id.name };
    }
  }
  return null;
}

function callName(node) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  return node.computed ? staticName(node.property) : node.property?.name ?? null;
}

function encodedIdentifier(node) {
  if (node?.type !== 'CallExpression' || node.arguments?.length !== 1
    || node.arguments[0]?.type !== 'Identifier') return null;
  const name = node.callee?.type === 'Identifier' ? node.callee.name : callName(node.callee);
  return name === 'encodeURIComponent' ? node.arguments[0].name : null;
}

function requestPath(node) {
  if (node?.type === 'StringLiteral') return /^\/[^\s]*$/u.test(node.value) ? node.value : null;
  if (node?.type !== 'TemplateLiteral' || node.quasis.length !== node.expressions.length + 1) return null;
  let value = '';
  for (let index = 0; index < node.quasis.length; index += 1) {
    value += node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
    if (node.expressions[index]) {
      const name = encodedIdentifier(node.expressions[index]);
      if (!name) return null;
      value += `{${name}}`;
    }
  }
  return /^\/[^\s]*$/u.test(value) ? value : null;
}

function inspectRequestCall(node, ancestors, source, artifactUrl, endpoints, refusals) {
  if (node.type !== 'CallExpression' || callName(node.callee) !== '_makeRequest') return;
  if (endpoints.length >= MAX_ENDPOINTS) {
    refusals.add('publisher_endpoint_table_budget_exceeded');
    return;
  }
  const method = node.arguments?.[0]?.type === 'StringLiteral'
    ? node.arguments[0].value.toUpperCase() : null;
  const pathTemplate = requestPath(node.arguments?.[1]);
  const owner = enclosingMethod(ancestors);
  if (!method || !HTTP_METHODS.has(method) || !pathTemplate || !owner) {
    refusals.add('publisher_request_call_route_unresolved');
    return;
  }
  endpoints.push({
    namespace: owner.namespace,
    operationName: owner.operationName,
    method,
    pathTemplate,
    parameterNames: [...new Set([...pathTemplate.matchAll(/\{([^}]+)\}/gu)]
      .map(match => match[1]))].sort(),
    sourceArtifactUrl: artifactUrl,
    evidence: byteAnchor(source, node, 'publisher-resource-request-call'),
    baseUrlOverride: null,
  });
}

function inspectEndpointObject(node, path, source, artifactUrl, endpoints, refusals, depth = 0) {
  if (node?.type !== 'ObjectExpression' || depth > 6) return;
  for (const property of node.properties) {
    if (property.type === 'SpreadElement' || property.type === 'ObjectMethod'
      || property.computed || property.method) {
      refusals.add('publisher_endpoint_table_dynamic_property');
      continue;
    }
    if (property.type !== 'ObjectProperty') continue;
    const name = staticName(property.key);
    if (!name) {
      refusals.add('publisher_endpoint_table_property_name_unresolved');
      continue;
    }
    if (property.value.type === 'ObjectExpression') {
      inspectEndpointObject(
        property.value,
        [...path, name],
        source,
        artifactUrl,
        endpoints,
        refusals,
        depth + 1,
      );
      continue;
    }
    if (property.value.type !== 'ArrayExpression' || property.value.elements.length === 0) continue;
    const routeNode = property.value.elements[0];
    if (routeNode?.type !== 'StringLiteral') continue;
    const route = ROUTE.exec(routeNode.value);
    if (!route) continue;
    if (endpoints.length >= MAX_ENDPOINTS) {
      refusals.add('publisher_endpoint_table_budget_exceeded');
      continue;
    }
    let baseUrlOverride = null;
    for (const element of property.value.elements.slice(1)) {
      if (element?.type !== 'ObjectExpression') continue;
      for (const option of element.properties) {
        if (option.type !== 'ObjectProperty' || option.computed || option.method
          || staticName(option.key) !== 'baseUrl' || option.value?.type !== 'StringLiteral') continue;
        try {
          const value = new URL(option.value.value);
          if (value.protocol === 'https:' && !value.username && !value.password && !value.hash) {
            baseUrlOverride = {
              url: value.href.replace(/\/$/u, ''),
              evidence: byteAnchor(source, option.value, 'publisher-endpoint-base-url'),
            };
          }
        } catch {}
      }
    }
    const namespace = path.at(-1) ?? 'default';
    endpoints.push({
      namespace,
      operationName: name,
      method: route[1],
      pathTemplate: route[2],
      parameterNames: [...new Set([...route[2].matchAll(/\{([^}]+)\}/gu)].map(match => match[1]))]
        .sort(),
      sourceArtifactUrl: artifactUrl,
      evidence: byteAnchor(source, routeNode, 'publisher-endpoint-route'),
      baseUrlOverride,
    });
  }
}

export function discoverPublisherEndpointTable({ source, artifactUrl, bodySha256 = null } = {}) {
  if (typeof source !== 'string' || typeof artifactUrl !== 'string') {
    throw new TypeError('publisher endpoint discovery requires source and artifactUrl strings');
  }
  let canonicalUrl;
  try {
    canonicalUrl = new URL(artifactUrl).href;
  } catch {
    throw new TypeError('publisher endpoint discovery requires a valid artifact URL');
  }
  const sourceBytes = Buffer.byteLength(source, 'utf8');
  const sourceSha256 = bodySha256 ?? sha256(source);
  if (sourceBytes > MAX_SOURCE_BYTES) {
    return {
      schema: 'apc-publisher-endpoint-table.v1',
      status: 'refused',
      sourceArtifactUrl: canonicalUrl,
      sourceArtifactSha256: sourceSha256,
      endpoints: [],
      baseUrls: [],
      refusals: ['publisher_endpoint_source_budget_exceeded'],
      targetCodeExecuted: false,
    };
  }
  if (!ROUTE_PREFILTER.test(source) && !/\bbaseUrl\s*:/u.test(source)) {
    return {
      schema: 'apc-publisher-endpoint-table.v1',
      status: 'not_applicable',
      sourceArtifactUrl: canonicalUrl,
      sourceArtifactSha256: sourceSha256,
      endpoints: [],
      baseUrls: [],
      refusals: [],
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
      schema: 'apc-publisher-endpoint-table.v1',
      status: 'refused',
      sourceArtifactUrl: canonicalUrl,
      sourceArtifactSha256: sourceSha256,
      endpoints: [],
      baseUrls: [],
      refusals: ['publisher_endpoint_parse_unsupported'],
      targetCodeExecuted: false,
    };
  }
  const endpoints = [];
  const baseUrls = [];
  const refusals = new Set();
  let nodes = 0;
  try {
    walk(ast, (node, ancestors) => {
      nodes += 1;
      if (nodes > MAX_AST_NODES) throw new RangeError('publisher endpoint AST budget exceeded');
      inspectRequestCall(node, ancestors, source, canonicalUrl, endpoints, refusals);
      if (node.type === 'VariableDeclarator' && node.init?.type === 'ObjectExpression') {
        inspectEndpointObject(node.init, [], source, canonicalUrl, endpoints, refusals);
      }
      if (node.type !== 'ObjectProperty' || node.computed || node.method
        || staticName(node.key) !== 'baseUrl' || node.value?.type !== 'StringLiteral') return;
      if (ancestors.some(ancestor => ancestor.type === 'ArrayExpression'
        && ancestor.elements?.[0]?.type === 'StringLiteral'
        && ROUTE.test(ancestor.elements[0].value))) return;
      try {
        const value = new URL(node.value.value);
        if (value.protocol !== 'https:' || value.username || value.password || value.hash) {
          refusals.add('publisher_client_base_url_invalid');
          return;
        }
        if (baseUrls.length < MAX_BASE_URLS) {
          baseUrls.push({
            url: value.href.replace(/\/$/u, ''),
            sourceArtifactUrl: canonicalUrl,
            evidence: byteAnchor(source, node.value, 'publisher-client-base-url'),
          });
        } else {
          refusals.add('publisher_client_base_url_budget_exceeded');
        }
      } catch {
        refusals.add('publisher_client_base_url_invalid');
      }
    });
  } catch {
    refusals.add('publisher_endpoint_ast_budget_exceeded');
  }
  const uniqueEndpoints = [...new Map(endpoints
    .sort((left, right) => left.namespace.localeCompare(right.namespace)
      || left.operationName.localeCompare(right.operationName)
      || left.method.localeCompare(right.method)
      || left.pathTemplate.localeCompare(right.pathTemplate))
    .map(endpoint => [`${endpoint.namespace}\0${endpoint.operationName}\0${endpoint.method}\0${endpoint.pathTemplate}`, endpoint]))
    .values()];
  const uniqueBaseUrls = [...new Map(baseUrls
    .sort((left, right) => left.url.localeCompare(right.url))
    .map(baseUrl => [baseUrl.url, baseUrl])).values()];
  return {
    schema: 'apc-publisher-endpoint-table.v1',
    status: uniqueEndpoints.length > 0 || uniqueBaseUrls.length > 0 ? 'discovered' : 'not_applicable',
    sourceArtifactUrl: canonicalUrl,
    sourceArtifactSha256: sourceSha256,
    endpoints: uniqueEndpoints,
    baseUrls: uniqueBaseUrls,
    refusals: [...refusals].sort(),
    targetCodeExecuted: false,
  };
}

export const publisherEndpointTableLimits = Object.freeze({
  maxSourceBytes: MAX_SOURCE_BYTES,
  maxAstNodes: MAX_AST_NODES,
  maxEndpoints: MAX_ENDPOINTS,
  maxBaseUrls: MAX_BASE_URLS,
});
