import { isClientCallSiteInference } from './application-call-site-inference.mjs';
import { createHash } from 'node:crypto';

import SwaggerParser from '@apidevtools/swagger-parser';
import { load as parseYaml } from 'js-yaml';

import { projectApiDescriptionProtocolClaims } from './api-description-protocol-claims.mjs';
import { projectOpenApiOperationRelationships } from './application-operation-relationship.mjs';
import { canonicalJson } from './canonical-json.mjs';

const MAX_DESCRIPTION_CANDIDATES = 2;
const MAX_DESCRIPTION_BYTES = 1024 * 1024;
const MAX_PINNED_DESCRIPTION_BYTES = 16 * 1024 * 1024;
const MAX_DISCOVERY_BYTES = 2 * 1024 * 1024;
const MAX_DESCRIPTION_OPERATIONS = 128;
const MAX_EXTERNAL_DESCRIPTION_DOCUMENTS = 64;
const MAX_EXTERNAL_DESCRIPTION_BYTES = 8 * 1024 * 1024;
const MAX_EXTERNAL_DESCRIPTION_DOCUMENT_BYTES = 1024 * 1024;
const EXTERNAL_DESCRIPTION_TIMEOUT_MS = 20_000;
const PLACEHOLDER = /\{([^}]+)\}/gu;
const DESCRIPTION_MARKER = /(?:openapi|swagger|api[-_]?docs)/iu;
const DESCRIPTION_ASSET = /\.(?:css|gif|ico|jpe?g|js|mjs|png|svg|webp)(?:$|\?)/iu;
const RISKY_READ = /(?:^|[^a-z])(?:cancel|checkout|delete|destroy|logout|order|purchase|remove|reset|send|submit|subscribe|unsubscribe|update|write)(?:[^a-z]|$)/iu;
const JSON_MEDIA = /(?:^|\/)(?:[^;]+\+)?json(?:;|$)/iu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const DESCRIPTION_ROUTE = /^\/[\x21-\x7e]{0,511}$/u;
const DESCRIPTION_METHODS = new Set(['delete', 'get', 'head', 'patch', 'post', 'put']);

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class DestinationProofError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'DestinationProofError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function validateReusableDescriptionResponse(acquired, {
  requestedUrl,
  locatorExposure,
  maximumBytes,
  privateCode = 'api_description_private_source_refused',
  provenanceCode = 'api_description_provenance_unknown',
  responseCode = 'api_description_response_refused',
} = {}) {
  if (acquired?.credentialAccess === true || acquired?.bodyExposure === 'session_private') {
    throw new DestinationProofError(
      privateCode,
      'a reusable API-description inventory requires independently public bytes',
    );
  }
  if (acquired?.credentialAccess !== false
    || acquired?.bodyExposure !== 'public_static'
    || acquired?.locatorExposure !== locatorExposure
    || !['caller_input', 'public_static'].includes(locatorExposure)) {
    throw new DestinationProofError(
      provenanceCode,
      'API-description acquisition did not provide complete public provenance',
    );
  }
  const actualDigest = Buffer.isBuffer(acquired.body) ? sha256(acquired.body) : null;
  if (acquired.status !== 200
    || !Buffer.isBuffer(acquired.body)
    || acquired.bodySha256 !== actualDigest
    || acquired.decodedBytes !== acquired.body.length
    || acquired.decodedBytes < 1
    || acquired.decodedBytes > maximumBytes
    || acquired.finalUrl !== requestedUrl
    || !Array.isArray(acquired.redirects)
    || acquired.redirects.length > 0) {
    throw new DestinationProofError(
      responseCode,
      'API-description response was redirected, empty, oversized, corrupted, or unsuccessful',
    );
  }
  return acquired;
}

function normalizedDescriptionSourceExposure(source) {
  if (!source || typeof source !== 'object'
    || ![true, false].includes(source.credentialAccess)
    || !['public_static', 'session_private'].includes(source.bodyExposure)) return null;
  return source.credentialAccess === true || source.bodyExposure === 'session_private'
    ? 'session_private' : 'public_static';
}

function unique(values) {
  return [...new Set(values.filter(value => value !== null && value !== undefined && value !== ''))].sort();
}

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function semanticDescriptionBranch(value) {
  if (Array.isArray(value)) return value.map(semanticDescriptionBranch);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => key !== 'externalDocs' && key !== 'x-codeSamples')
    .map(([key, child]) => [key, semanticDescriptionBranch(child)]));
}

function normalizedReferenceResolution(value, description) {
  if (value === null || value === undefined) return null;
  if (!exactKeys(value, ['rootSha256', 'schema', 'selectors'])
    || value.schema !== 'apc-pinned-api-description-resolution.v1'
    || !SHA256_HEX.test(value.rootSha256 ?? '')
    || !Array.isArray(value.selectors) || value.selectors.length < 1 || value.selectors.length > 16) {
    throw new DestinationProofError(
      'api_description_resolution_policy_invalid',
      'pinned API-description resolution requires the exact root hash and 1-16 route/method selectors',
    );
  }
  if (value.rootSha256 !== description.bodySha256) {
    throw new DestinationProofError(
      'api_description_root_pin_mismatch',
      'pinned API-description resolution does not match the acquired root bytes',
    );
  }
  const selectors = value.selectors.map((selector, index) => {
    if (!exactKeys(selector, ['method', 'route'])
      || typeof selector.method !== 'string' || typeof selector.route !== 'string') {
      throw new DestinationProofError(
        'api_description_resolution_policy_invalid',
        `API-description selector ${index} has an invalid fixed shape`,
      );
    }
    const method = selector.method.toLowerCase();
    if (!DESCRIPTION_METHODS.has(method) || !DESCRIPTION_ROUTE.test(selector.route)) {
      throw new DestinationProofError(
        'api_description_resolution_policy_invalid',
        `API-description selector ${index} has an invalid route or method`,
      );
    }
    return { method, route: selector.route };
  });
  if (new Set(selectors.map(selector => canonicalJson(selector))).size !== selectors.length) {
    throw new DestinationProofError(
      'api_description_resolution_policy_invalid',
      'API-description selectors must be unique',
    );
  }
  const root = new URL(description.finalUrl);
  const pathPrefix = root.pathname.slice(0, root.pathname.lastIndexOf('/') + 1);
  return {
    schema: value.schema,
    rootSha256: value.rootSha256,
    selectors: selectors.sort((left, right) => (
      left.route.localeCompare(right.route) || left.method.localeCompare(right.method)
    )),
    rootUrl: root.href,
    rootOrigin: root.origin,
    pathPrefix,
  };
}

function jsonPointerParts(reference) {
  if (typeof reference !== 'string' || !reference.startsWith('#/')) return null;
  try {
    return reference.slice(2).split('/').map(part => decodeURIComponent(part)
      .replace(/~1/gu, '/').replace(/~0/gu, '~'));
  } catch {
    throw new DestinationProofError(
      'api_description_internal_reference_invalid',
      'selected API-description closure contains a malformed internal reference',
    );
  }
}

function valueAtPath(document, parts) {
  let current = document;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || Array.isArray(current) || !Object.hasOwn(current, part)) {
      throw new DestinationProofError(
        'api_description_internal_reference_missing',
        'selected API-description closure contains a missing internal reference',
      );
    }
    current = current[part];
  }
  return current;
}

function installAtPath(document, parts, value) {
  let current = document;
  for (const part of parts.slice(0, -1)) {
    if (!Object.hasOwn(current, part)) current[part] = {};
    if (!current[part] || typeof current[part] !== 'object' || Array.isArray(current[part])) {
      throw new DestinationProofError(
        'api_description_internal_reference_conflict',
        'selected API-description closure has conflicting internal reference paths',
      );
    }
    current = current[part];
  }
  current[parts.at(-1)] = semanticDescriptionBranch(value);
}

function internalReferences(value, found = new Set()) {
  if (Array.isArray(value)) {
    for (const item of value) internalReferences(item, found);
  } else if (value && typeof value === 'object') {
    if (typeof value.$ref === 'string' && value.$ref.startsWith('#/')) found.add(value.$ref);
    for (const child of Object.values(value)) internalReferences(child, found);
  }
  return found;
}

function referencedSecuritySchemeNames(document) {
  const names = new Set();
  const visit = security => {
    if (!Array.isArray(security)) return;
    for (const requirement of security) {
      if (!requirement || typeof requirement !== 'object' || Array.isArray(requirement)) continue;
      for (const name of Object.keys(requirement)) names.add(name);
    }
  };
  visit(document.security);
  for (const pathItem of Object.values(document.paths ?? {})) {
    if (!pathItem || typeof pathItem !== 'object' || Array.isArray(pathItem)) continue;
    visit(pathItem.security);
    for (const operation of Object.values(pathItem)) {
      if (operation && typeof operation === 'object' && !Array.isArray(operation)) visit(operation.security);
    }
  }
  return names;
}

function sparseDescriptionDocument(document, policy) {
  const paths = {};
  for (const selector of policy.selectors) {
    const source = document.paths?.[selector.route];
    if (!source || typeof source !== 'object' || Array.isArray(source) || !source[selector.method]) {
      throw new DestinationProofError(
        'api_description_selected_operation_missing',
        `pinned API description does not contain ${selector.method.toUpperCase()} ${selector.route}`,
      );
    }
    const pathItem = paths[selector.route] ?? {};
    for (const key of ['description', 'parameters', 'servers', 'summary']) {
      if (Object.hasOwn(source, key)) pathItem[key] = semanticDescriptionBranch(source[key]);
    }
    pathItem[selector.method] = semanticDescriptionBranch(source[selector.method]);
    paths[selector.route] = pathItem;
  }
  const sparse = {
    openapi: document.openapi,
    info: {
      title: document.info?.title,
      version: document.info?.version,
      ...(document.info?.summary ? { summary: document.info.summary } : {}),
    },
    paths,
  };
  for (const key of ['jsonSchemaDialect', 'security', 'servers']) {
    if (Object.hasOwn(document, key)) sparse[key] = semanticDescriptionBranch(document[key]);
  }
  const securitySchemes = {};
  for (const name of referencedSecuritySchemeNames(sparse)) {
    const scheme = document.components?.securitySchemes?.[name];
    if (scheme !== undefined) securitySchemes[name] = semanticDescriptionBranch(scheme);
  }
  if (Object.keys(securitySchemes).length > 0) sparse.components = { securitySchemes };
  const installed = new Set();
  while (true) {
    const pending = [...internalReferences(sparse)].filter(reference => !installed.has(reference)).sort();
    if (pending.length === 0) break;
    for (const reference of pending) {
      const parts = jsonPointerParts(reference);
      installAtPath(sparse, parts, valueAtPath(document, parts));
      installed.add(reference);
    }
  }
  return sparse;
}

function boundedDescriptionResolver({ client, policy, locatorExposure = 'public_static' }) {
  const records = new Map();
  const pending = new Map();
  const reserved = new Set();
  const startedAt = Date.now();
  let totalBytes = 0;

  const canonicalExternalUrl = input => {
    let target;
    try {
      target = new URL(input);
    } catch {
      throw new DestinationProofError(
        'api_description_reference_refused',
        'external API-description reference is not an absolute HTTPS URL',
      );
    }
    target.hash = '';
    if (target.protocol !== 'https:' || target.origin !== policy.rootOrigin
      || !target.pathname.startsWith(policy.pathPrefix) || target.username || target.password
      || target.search) {
      throw new DestinationProofError(
        'api_description_reference_refused',
        'external API-description reference escaped its exact HTTPS origin or source subtree',
      );
    }
    return target;
  };

  const read = async file => {
    if (Date.now() - startedAt > EXTERNAL_DESCRIPTION_TIMEOUT_MS) {
      throw new DestinationProofError(
        'api_description_reference_budget_exceeded',
        'external API-description resolution exceeded its total time budget',
      );
    }
    const target = canonicalExternalUrl(file.url);
    if (records.has(target.href)) return Buffer.from(records.get(target.href).resolvedBody);
    if (pending.has(target.href)) return Buffer.from(await pending.get(target.href));
    if (!reserved.has(target.href)) {
      if (reserved.size >= MAX_EXTERNAL_DESCRIPTION_DOCUMENTS) {
        throw new DestinationProofError(
          'api_description_reference_budget_exceeded',
          'external API-description reference count exceeded its fixed budget',
        );
      }
      reserved.add(target.href);
    }
    const acquisition = (async () => {
      const acquired = await client.get(target.href, {
        locatorExposure,
        redirectPolicy: 'refuse',
      });
      if (Date.now() - startedAt > EXTERNAL_DESCRIPTION_TIMEOUT_MS) {
        throw new DestinationProofError(
          'api_description_reference_budget_exceeded',
          'external API-description resolution exceeded its total time budget',
        );
      }
      validateReusableDescriptionResponse(acquired, {
        requestedUrl: target.href,
        locatorExposure,
        maximumBytes: MAX_EXTERNAL_DESCRIPTION_DOCUMENT_BYTES,
        privateCode: 'api_description_reference_private_source_refused',
        provenanceCode: 'api_description_reference_provenance_unknown',
        responseCode: 'api_description_reference_response_refused',
      });
      const actualDigest = sha256(acquired.body);
      if (totalBytes + acquired.decodedBytes > MAX_EXTERNAL_DESCRIPTION_BYTES) {
        throw new DestinationProofError(
          'api_description_reference_budget_exceeded',
          'external API-description references exceeded their total byte budget',
        );
      }
      totalBytes += acquired.decodedBytes;
      const body = Buffer.from(acquired.body);
      let resolvedBody = body;
      try {
        let parsed;
        try {
          parsed = JSON.parse(body.toString('utf8'));
        } catch {
          parsed = parseYaml(body.toString('utf8'), { json: false });
        }
        if (parsed && typeof parsed === 'object') {
          resolvedBody = Buffer.from(JSON.stringify(semanticDescriptionBranch(parsed)));
        }
      } catch {}
      records.set(target.href, {
        url: target.href,
        body,
        resolvedBody,
        bodySha256: actualDigest,
        decodedBytes: body.length,
        locatorExposure: acquired.locatorExposure,
        bodyExposure: acquired.bodyExposure,
      });
      return resolvedBody;
    })();
    pending.set(target.href, acquisition);
    try {
      return Buffer.from(await acquisition);
    } finally {
      pending.delete(target.href);
    }
  };

  return {
    plugin: {
      order: 1,
      canRead(file) {
        try {
          return new URL(file.url).protocol === 'https:';
        } catch {
          return false;
        }
      },
      read,
    },
    summary() {
      const documents = [...records.values()]
        .map(({ url, bodySha256, decodedBytes, locatorExposure: documentLocatorExposure,
          bodyExposure }) => ({
          url,
          bodySha256,
          decodedBytes,
          locatorExposure: documentLocatorExposure,
          bodyExposure,
        }))
        .sort((left, right) => left.url.localeCompare(right.url));
      return {
        schema: 'apc-api-description-reference-set.v1',
        mode: 'pinned-sparse-same-origin-subtree',
        rootUrl: policy.rootUrl,
        rootSha256: policy.rootSha256,
        pathPrefix: policy.pathPrefix,
        selectors: policy.selectors,
        normalizationRules: ['drop-externalDocs', 'drop-x-codeSamples'],
        externalDocumentCount: documents.length,
        externalDecodedBytes: documents.reduce((sum, item) => sum + item.decodedBytes, 0),
        documents,
        referenceSetDigest: sha256(canonicalJson({
          rootUrl: policy.rootUrl,
          rootSha256: policy.rootSha256,
          selectors: policy.selectors,
          normalizationRules: ['drop-externalDocs', 'drop-x-codeSamples'],
          documents,
        })),
      };
    },
  };
}

function words(value) {
  return String(value ?? '')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter(Boolean)
    .map(word => word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
      : word.length > 3 && word.endsWith('s') && !word.endsWith('ss') ? word.slice(0, -1) : word);
}

function protectedUrl(template, baseUrl = undefined) {
  const placeholders = [];
  const protectedTemplate = String(template).replace(PLACEHOLDER, (_match, name) => {
    const token = `apcplaceholder${placeholders.length}x`;
    placeholders.push({ token, name });
    return token;
  });
  const parsed = baseUrl === undefined ? new URL(protectedTemplate) : new URL(protectedTemplate, baseUrl);
  let href = parsed.href;
  for (const { token, name } of placeholders) href = href.replaceAll(token, `{${name}}`);
  return { href, origin: parsed.origin };
}

export function destinationOriginFromTemplate(template, baseUrl = undefined) {
  try {
    return protectedUrl(template, baseUrl).origin;
  } catch {
    return null;
  }
}

export function createDestinationProof({ kind, transport, urlTemplate, baseUrl, evidence, sourceClass } = {}) {
  const targetOrigin = destinationOriginFromTemplate(urlTemplate, baseUrl);
  if (!targetOrigin || !Array.isArray(evidence) || evidence.length === 0) {
    throw new DestinationProofError('destination_proof_input_invalid', 'destination proof requires an exact URL and evidence set');
  }
  return {
    schema: 'apc-destination-proof.v1',
    status: 'proved',
    kind,
    transport,
    targetOrigin,
    sourceClass,
    evidenceDigest: sha256(canonicalJson(evidence)),
  };
}

export function createUnprovedDestination({ urlTemplate, baseUrl, sourceClass, reasonCode } = {}) {
  return {
    schema: 'apc-destination-proof.v1',
    status: 'unproved',
    kind: 'client-chain',
    transport: 'framework-client',
    targetOrigin: destinationOriginFromTemplate(urlTemplate, baseUrl),
    sourceClass,
    reasonCode,
  };
}

export function validateDestinationProof(operation, { requireProved = true } = {}) {
  const proof = operation?.destinationProof;
  if (!proof || proof.schema !== 'apc-destination-proof.v1') {
    throw new DestinationProofError('destination_proof_missing', 'operation has no destination-proof contract');
  }
  if (proof.status !== 'proved' && !isClientCallSiteInference(operation)) {
    if (requireProved) {
      throw new DestinationProofError(
        proof.reasonCode ?? 'destination_proof_unproved',
        'operation destination remains behind an unresolved client or interceptor chain',
      );
    }
    return proof;
  }
  const allowed = new Map([
    ['document-url', ['native-fetch', 'browser-fetch']],
    ['absolute-url', ['native-fetch', 'browser-fetch']],
    ['transparent-fetch-wrapper', ['transparent-fetch-wrapper', 'browser-fetch']],
    ['closed-client-chain', ['closed-client-chain', 'framework-client']],
    ['client-call-site', ['client-call', 'client-call']], // REQUEST33: its own class, never the proved native one.
    ['publisher-client-default', ['publisher-sdk-endpoint-table', 'https-client']],
    ['publisher-protocol-claim', ['publisher-sdk-endpoint-table', 'https-client']],
    ['api-description', ['api-description', 'independent-description']],
    ['acquired-document', ['document-acquisition', 'http-document']],
  ]);
  const expected = allowed.get(operation.baseResolution);
  if (!expected || proof.kind !== expected[0] || proof.transport !== expected[1]
    || !SHA256_HEX.test(proof.evidenceDigest ?? '')
    || proof.evidenceDigest !== sha256(canonicalJson(operation.evidence))) {
    throw new DestinationProofError('destination_proof_invalid', 'operation destination proof does not bind its evidence or transport class');
  }
  const actualOrigin = destinationOriginFromTemplate(operation.urlTemplate);
  if (!actualOrigin || actualOrigin !== proof.targetOrigin) {
    throw new DestinationProofError('destination_proof_origin_invalid', 'operation destination proof does not match its URL origin');
  }
  return proof;
}

function literalDescriptionUrls(sources, entryUrl) {
  const values = new Map();
  let admittedBytes = 0;
  for (const source of sources) {
    if (admittedBytes >= MAX_DISCOVERY_BYTES) break;
    const textValue = typeof source === 'string' ? source : source?.text;
    const locatorExposure = typeof source === 'string'
      ? 'public_static' : source?.bodyExposure;
    if (!['public_static', 'session_private'].includes(locatorExposure)) continue;
    const sourceUrl = typeof source === 'string' ? entryUrl : source?.baseUrl;
    let sourceBase;
    try {
      sourceBase = new URL(sourceUrl ?? entryUrl);
    } catch {
      continue;
    }
    const text = String(textValue).slice(0, Math.min(String(textValue).length, MAX_DISCOVERY_BYTES - admittedBytes));
    admittedBytes += Buffer.byteLength(text, 'utf8');
    const candidates = [
      ...(text.match(/https:\/\/[^\s"'<>\\`,;()[\]{}]+/giu) ?? []),
      ...(text.match(/(?:"|')((?:\/|\.\/)[^"']{1,240})(?:"|')/gu) ?? []).map(match => match.slice(1, -1)),
    ];
    for (const raw of candidates) {
      if (!DESCRIPTION_MARKER.test(raw)) continue;
      try {
        const url = new URL(raw.replaceAll('&amp;', '&'), sourceBase);
        const conformanceLoopback = sourceBase.protocol === 'http:'
          && url.protocol === 'http:'
          && ['127.0.0.1', '[::1]'].includes(sourceBase.hostname)
          && ['127.0.0.1', '[::1]'].includes(url.hostname);
        if ((url.protocol === 'https:' || conformanceLoopback)
          && url.origin === sourceBase.origin && !url.username && !url.password && !url.hash
          && !DESCRIPTION_ASSET.test(`${url.pathname}${url.search}`)) {
          const prior = values.get(url.href);
          values.set(url.href, prior === 'public_static' || locatorExposure === 'public_static'
            ? 'public_static' : 'session_private');
        }
      } catch {}
    }
  }
  return [...values.entries()]
    .map(([url, locatorExposure]) => ({ url, locatorExposure }))
    .sort((left, right) => left.url.localeCompare(right.url))
    .slice(0, MAX_DESCRIPTION_CANDIDATES);
}

function localReference(document, value) {
  const reference = value?.$ref;
  if (typeof reference !== 'string' || !reference.startsWith('#/')) return value;
  return reference.slice(2).split('/').reduce((current, encoded) => {
    if (!current || typeof current !== 'object') return null;
    return current[encoded.replaceAll('~1', '/').replaceAll('~0', '~')];
  }, document);
}

function effectiveParameters(document, pathItem, operation) {
  const values = new Map();
  for (const raw of [...(pathItem.parameters ?? []), ...(operation.parameters ?? [])]) {
    const parameter = localReference(document, raw);
    if (!parameter || typeof parameter.name !== 'string' || typeof parameter.in !== 'string') continue;
    values.set(`${parameter.in.toLowerCase()}:${parameter.name}`, parameter);
  }
  return [...values.values()];
}

function openSecurity(document, operation) {
  const security = operation.security ?? document.security;
  if (!Array.isArray(security) || security.length === 0
    || security.some(requirement => requirement && Object.keys(requirement).length === 0)) {
    return { satisfied: true, mode: 'anonymous' };
  }
  const fixedUserAgent = security.some(requirement => {
    if (!requirement || Array.isArray(requirement) || typeof requirement !== 'object') return false;
    const names = Object.keys(requirement);
    return names.length > 0 && names.every(name => {
      const scheme = document.components?.securitySchemes?.[name];
      return scheme?.type === 'apiKey'
        && String(scheme.in).toLowerCase() === 'header'
        && String(scheme.name).toLowerCase() === 'user-agent';
    });
  });
  const bearerAlternatives = security.filter(requirement => {
    if (!requirement || Array.isArray(requirement) || typeof requirement !== 'object') return false;
    const names = Object.keys(requirement);
    if (names.length !== 1) return false;
    const scheme = document.components?.securitySchemes?.[names[0]];
    return scheme?.type === 'http' && String(scheme.scheme).toLowerCase() === 'bearer';
  });
  return {
    satisfied: fixedUserAgent,
    mode: fixedUserAgent ? 'fixed-public-user-agent' : bearerAlternatives.length === 1 ? 'bearer' : 'unresolved',
  };
}

function hasJsonSuccess(operation) {
  for (const [status, response] of Object.entries(operation.responses ?? {})) {
    if (!/^(?:2\d\d|2XX)$/iu.test(status)) continue;
    const content = response?.content;
    if (!content || Object.keys(content).some(mediaType => JSON_MEDIA.test(mediaType))) return true;
  }
  return false;
}

function serverBase(document, pathItem, operation, descriptionUrl) {
  const servers = operation.servers ?? pathItem.servers ?? document.servers ?? [{ url: '/' }];
  const literal = servers.find(server => typeof server?.url === 'string' && !server.url.includes('{'))?.url;
  if (!literal) return null;
  try {
    const url = new URL(literal, descriptionUrl);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) return null;
    return `${url.href.replace(/\/$/u, '')}/`;
  } catch {
    return null;
  }
}

function joinRoute(base, route) {
  try {
    return protectedUrl(route.replace(/^\//u, ''), base).href;
  } catch {
    return null;
  }
}

function operationFromDescription({ document, route, pathItem, operation, description, typedArguments, validation, sourceFormalArguments = false }) {
  const security = openSecurity(document, operation);
  if (!security.satisfied || !hasJsonSuccess(operation) || operation.requestBody
    || RISKY_READ.test(`${route} ${operation.operationId ?? ''} ${operation.summary ?? ''}`)) return null;
  const parameters = effectiveParameters(document, pathItem, operation);
  const requiredNonUrl = parameters.some(parameter => parameter.required === true && !['path', 'query'].includes(String(parameter.in).toLowerCase()));
  if (requiredNonUrl) return null;
  const base = serverBase(document, pathItem, operation, description.finalUrl);
  if (!base) return null;
  let urlTemplate = joinRoute(base, route);
  if (!urlTemplate) return null;
  const names = [];
  for (const placeholder of unique([...urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]))) {
    const parameter = parameters.find(item => item.in === 'path' && item.name === placeholder);
    if (!parameter || !sourceFormalArguments && !Object.hasOwn(typedArguments, placeholder)) return null;
    names.push(placeholder);
  }
  const query = parameters
    .filter(parameter => parameter.in === 'query' && (parameter.required === true
      || !sourceFormalArguments && Object.hasOwn(typedArguments, parameter.name)))
    .sort((left, right) => left.name.localeCompare(right.name));
  if (!sourceFormalArguments && query.some(parameter => !Object.hasOwn(typedArguments, parameter.name))) return null;
  for (const parameter of query) {
    urlTemplate += `${urlTemplate.includes('?') ? '&' : '?'}${encodeURIComponent(parameter.name)}={${parameter.name}}`;
    names.push(parameter.name);
  }
  const operationCore = {
    method: 'GET',
    route,
    operationId: operation.operationId ?? null,
    summary: operation.summary ?? null,
    tags: Array.isArray(operation.tags) ? operation.tags : [],
    securityMode: security.mode,
    urlTemplate,
  };
  const operationSha256 = sha256(canonicalJson(operationCore));
  const evidence = [{
    role: 'api-description-operation',
    byteStart: 0,
    byteEnd: description.decodedBytes,
    sha256: operationSha256,
    sourceUrl: description.finalUrl,
    representation: 'api-description',
    provenance: {
      mode: 'api-description',
      descriptionUrl: description.finalUrl,
      descriptionSha256: description.bodySha256,
      operationSha256,
      validator: '@apidevtools/swagger-parser@12.1.0',
      validationMode: validation.mode,
      repairDigest: validation.repairDigest,
      repairRules: validation.repairRules,
      securityMode: security.mode,
      externalReferencesResolved: validation.externalReferencesResolved,
      ...(validation.referenceSet ? {
        externalReferenceSetSha256: validation.referenceSet.referenceSetDigest,
      } : {}),
      generatedAnchorValid: true,
      roundTripExact: null,
    },
  }];
  const functionHint = operation.operationId ?? operation.summary ?? route;
  return {
    id: `${description.bodySha256.slice(0, 12)}:${operationSha256.slice(0, 12)}`,
    protocol: 'http',
    method: 'GET',
    effectClass: 'read',
    functionHint,
    sourceUrl: description.finalUrl,
    representation: 'api-description',
    urlTemplate,
    baseResolution: 'api-description',
    urlText: route,
    urlLiterals: [route, base],
    parameterNames: unique(names),
    securityMode: security.mode,
    bodySymbols: [],
    response: { decoder: 'json', projections: [] },
    semanticTokens: unique(words(`${route} ${functionHint} ${(operation.tags ?? []).join(' ')}`)),
    evidence,
    destinationProof: createDestinationProof({
      kind: 'api-description',
      transport: 'independent-description',
      urlTemplate,
      evidence,
      sourceClass: 'proof-gap-triggered-current-api-description',
    }),
    proofValid: true,
  };
}

function reconciliationClaimFromDescription({ document, route, pathItem, operation, method, description, validation }) {
  const security = openSecurity(document, operation);
  const base = serverBase(document, pathItem, operation, description.finalUrl);
  if (!base) return null;
  let urlTemplate = joinRoute(base, route);
  if (!urlTemplate) return null;
  const parameters = effectiveParameters(document, pathItem, operation);
  const requiredQuery = parameters
    .filter(parameter => parameter.in === 'query' && parameter.required === true)
    .sort((left, right) => left.name.localeCompare(right.name));
  for (const parameter of requiredQuery) {
    urlTemplate += `${urlTemplate.includes('?') ? '&' : '?'}${encodeURIComponent(parameter.name)}={${parameter.name}}`;
  }
  const inputLocations = parameters
    .filter(parameter => ['path', 'query', 'header', 'cookie'].includes(String(parameter.in).toLowerCase()))
    .map(parameter => ({ name: parameter.name, location: String(parameter.in).toLowerCase() }))
    .sort((left, right) => left.location.localeCompare(right.location) || left.name.localeCompare(right.name));
  const operationCore = {
    method: method.toUpperCase(),
    route,
    operationId: operation.operationId ?? null,
    securityMode: security.mode,
    inputLocations,
    urlTemplate,
    responseRepresentation: hasJsonSuccess(operation) ? 'application/json' : null,
  };
  const operationSha256 = sha256(canonicalJson(operationCore));
  const evidence = [{
    role: 'api-description-operation-claim',
    byteStart: 0,
    byteEnd: description.decodedBytes,
    sha256: operationSha256,
    sourceUrl: description.finalUrl,
    representation: 'api-description',
    provenance: {
      mode: 'api-description',
      descriptionUrl: description.finalUrl,
      descriptionSha256: description.bodySha256,
      operationSha256,
      validator: '@apidevtools/swagger-parser@12.1.0',
      validationMode: validation.mode,
      repairDigest: validation.repairDigest,
      repairRules: validation.repairRules,
      securityMode: security.mode,
      externalReferencesResolved: validation.externalReferencesResolved,
      ...(validation.referenceSet ? {
        externalReferenceSetSha256: validation.referenceSet.referenceSetDigest,
      } : {}),
      generatedAnchorValid: true,
      roundTripExact: null,
    },
  }];
  return {
    id: `${description.bodySha256.slice(0, 12)}:${operationSha256.slice(0, 12)}:claim`,
    protocol: 'http',
    method: method.toUpperCase(),
    effectClass: ['GET', 'HEAD'].includes(method.toUpperCase()) ? 'read' : 'mutation',
    functionHint: operation.operationId ?? operation.summary ?? route,
    sourceUrl: description.finalUrl,
    representation: 'api-description',
    urlTemplate,
    inputLocations,
    securityMode: security.mode,
    response: { decoder: hasJsonSuccess(operation) ? 'json' : 'unknown', projections: [] },
    evidence,
    reconciliationOnly: true,
    proofValid: false,
  };
}

function repairSecurityArrays(document) {
  const repaired = structuredClone(document);
  const repairs = [];
  const normalize = (owner, path) => {
    if (!Array.isArray(owner?.security)) return;
    const next = owner.security.map((requirement, index) => {
      if (Array.isArray(requirement) && requirement.length === 0) {
        repairs.push({ path: `${path}/security/${index}`, rule: 'empty-array-to-empty-security-requirement' });
        return {};
      }
      return requirement;
    });
    owner.security = next;
  };
  normalize(repaired, '#');
  for (const [route, pathItem] of Object.entries(repaired.paths ?? {})) {
    normalize(pathItem, `#/paths/${route}`);
    for (const method of ['get', 'head', 'post', 'put', 'patch', 'delete', 'options', 'trace']) {
      normalize(pathItem?.[method], `#/paths/${route}/${method}`);
    }
  }
  return { repaired, repairs };
}

async function validatedDocument(body, {
  description,
  client,
  referenceResolution = null,
} = {}) {
  let document;
  try {
    document = JSON.parse(body.toString('utf8'));
  } catch {
    try {
      document = parseYaml(body.toString('utf8'), { json: false });
    } catch {
      throw new DestinationProofError('api_description_parse_invalid', 'API description is not bounded JSON or YAML');
    }
  }
  if (document?.swagger === '2.0' && typeof document.openapi !== 'string') {
    throw new DestinationProofError(
      'api_description_dialect_unsupported',
      'Swagger 2.0 was discovered but requires an explicit normalized-dialect compiler path',
    );
  }
  if (!document || typeof document !== 'object' || typeof document.openapi !== 'string' || !document.paths) {
    throw new DestinationProofError('api_description_shape_invalid', 'API description is not OpenAPI 3.x');
  }
  const validate = value => SwaggerParser.validate(value, {
      resolve: { external: false, file: false, http: false },
      dereference: { circular: 'ignore' },
    });
  let referenceSet = null;
  if (referenceResolution !== null) {
    if (!description || !client || typeof client.get !== 'function') {
      throw new DestinationProofError(
        'api_description_resolution_policy_invalid',
        'pinned API-description resolution requires its acquired root and bounded client',
      );
    }
    const policy = normalizedReferenceResolution(referenceResolution, description);
    const resolver = boundedDescriptionResolver({
      client,
      policy,
      locatorExposure: description.bodyExposure === 'session_private'
        || description.credentialAccess === true ? 'session_private' : 'public_static',
    });
    try {
      document = await SwaggerParser.bundle(description.finalUrl, sparseDescriptionDocument(document, policy), {
        resolve: {
          external: true,
          file: false,
          http: false,
          apcPinnedDescription: resolver.plugin,
        },
        dereference: { circular: 'ignore' },
        mutateInputSchema: false,
        timeoutMs: EXTERNAL_DESCRIPTION_TIMEOUT_MS,
      });
      referenceSet = resolver.summary();
    } catch (error) {
      throw new DestinationProofError(
        error.code ?? 'api_description_reference_resolution_failed',
        'API description failed bounded external-reference resolution',
        { message: String(error.message ?? error).slice(0, 400) },
      );
    }
  }
  try {
    await validate(document);
    return {
      document,
      mode: referenceSet ? 'schema-valid-pinned-bundle' : 'schema-valid',
      repairRules: [],
      repairDigest: sha256(canonicalJson([])),
      externalReferencesResolved: referenceSet !== null,
      referenceSet,
    };
  } catch (error) {
    const { repaired, repairs } = repairSecurityArrays(document);
    if (repairs.length > 0) {
      try {
        await validate(repaired);
        return {
          document: repaired,
          mode: referenceSet ? 'schema-repaired-pinned-bundle' : 'schema-repaired',
          repairRules: repairs,
          repairDigest: sha256(canonicalJson(repairs)),
          externalReferencesResolved: referenceSet !== null,
          referenceSet,
        };
      } catch {}
    }
    throw new DestinationProofError('api_description_validation_failed', 'API description failed hardened schema validation', {
      message: String(error.message ?? error).slice(0, 400),
      repairsAttempted: repairs,
    });
  }
}

async function compileAcquiredDescription(acquired, typedArguments, {
  client = null,
  referenceResolution = null,
  projectProtocolClaims = false,
  sourceFormalArguments = false,
} = {}) {
  const validation = await validatedDocument(acquired.body, {
    description: acquired,
    client,
    referenceResolution,
  });
  const document = validation.document;
  const operations = [];
  const claims = [];
  for (const route of Object.keys(document.paths).sort()) {
    const pathItem = localReference(document, document.paths[route]);
    if (!pathItem) continue;
    for (const method of ['get', 'head', 'post', 'put', 'patch', 'delete']) {
      const operation = localReference(document, pathItem?.[method]);
      if (!operation) continue;
      const candidate = method === 'get' ? operationFromDescription({
        document,
        route,
        pathItem,
        operation,
        description: acquired,
        typedArguments,
        validation,
        sourceFormalArguments,
      }) : null;
      if (candidate) operations.push(candidate);
      else {
        const claim = reconciliationClaimFromDescription({
          document,
          route,
          pathItem,
          operation,
          method,
          description: acquired,
          validation,
        });
        if (claim) claims.push(claim);
      }
    }
    if (operations.length >= MAX_DESCRIPTION_OPERATIONS) break;
  }
  const protocolClaims = referenceResolution === null && !projectProtocolClaims ? [] : projectApiDescriptionProtocolClaims({
    document,
    source: {
      finalUrl: acquired.finalUrl,
      bodySha256: acquired.bodySha256,
      referenceSet: validation.referenceSet,
    },
  });
  const operationRelationships = protocolClaims.length === 0 ? [] : projectOpenApiOperationRelationships({
    document,
    source: {
      finalUrl: acquired.finalUrl,
      bodySha256: acquired.bodySha256,
    },
    protocolClaims,
  });
  return { validation, operations, claims, protocolClaims, operationRelationships };
}

export async function acquireApiDescriptionOperations({
  url,
  client,
  arguments: typedArguments = {},
  referenceResolution = null,
  sourceFormalArguments = false,
} = {}) {
  if (typeof sourceFormalArguments !== 'boolean') throw new DestinationProofError(
    'api_description_formal_mode_invalid', 'source-formal mode must be an explicit boolean',
  );
  let requested;
  try {
    requested = new URL(url);
  } catch {
    throw new DestinationProofError('api_description_url_invalid', 'API description URL is invalid');
  }
  if (requested.protocol !== 'https:' || requested.username || requested.password || requested.hash
    || !client || typeof client.get !== 'function') {
    throw new DestinationProofError('api_description_url_invalid', 'direct API description acquisition requires public HTTPS');
  }
  const acquired = await client.get(requested.href, {
    locatorExposure: 'caller_input',
    redirectPolicy: 'refuse',
  });
  const maximumBytes = referenceResolution === null
    ? MAX_DESCRIPTION_BYTES : MAX_PINNED_DESCRIPTION_BYTES;
  validateReusableDescriptionResponse(acquired, {
    requestedUrl: requested.href,
    locatorExposure: 'caller_input',
    maximumBytes,
  });
  const compiled = await compileAcquiredDescription(acquired, typedArguments, {
    client,
    referenceResolution,
    sourceFormalArguments,
  });
  return {
    schema: 'apc-api-description-inventory.v1',
    status: 'compiled',
    source: {
      url: requested.href,
      finalUrl: acquired.finalUrl,
      bodySha256: acquired.bodySha256,
      decodedBytes: acquired.decodedBytes,
      locatorExposure: acquired.locatorExposure,
      bodyExposure: acquired.bodyExposure,
      validator: '@apidevtools/swagger-parser@12.1.0',
      validationMode: compiled.validation.mode,
      repairDigest: compiled.validation.repairDigest,
      externalReferencesResolved: compiled.validation.externalReferencesResolved,
      ...(compiled.validation.referenceSet ? {
        referenceSet: compiled.validation.referenceSet,
      } : {}),
    },
    operations: compiled.operations,
    claims: compiled.claims,
    protocolClaims: compiled.protocolClaims,
    operationRelationships: compiled.operationRelationships,
  };
}

export async function discoverApiDescriptionOperations({ entry, artifacts, client, arguments: typedArguments = {}, sourceFormalArguments = false } = {}) {
  if (typeof sourceFormalArguments !== 'boolean') throw new DestinationProofError(
    'api_description_formal_mode_invalid', 'source-formal mode must be an explicit boolean',
  );
  const report = {
    attempted: false,
    candidates: [],
    observations: [],
    failures: [],
    operations: [],
    claims: [],
    protocolClaims: [],
    operationRelationships: [],
    privateCandidateCount: 0,
    unknownSourceCount: 0,
  };
  if (!entry || !Buffer.isBuffer(entry.body) || !client || typeof client.get !== 'function') return report;
  const rawSources = [{
    text: entry.body.toString('utf8'),
    baseUrl: entry.finalUrl,
    bodyExposure: normalizedDescriptionSourceExposure(entry),
  }, ...(artifacts ?? []).map(artifact => ({
    text: artifact.source ?? '',
    baseUrl: artifact.url ?? entry.finalUrl,
    bodyExposure: normalizedDescriptionSourceExposure(artifact),
  }))];
  report.unknownSourceCount = rawSources.filter(source => source.bodyExposure === null).length;
  if (report.unknownSourceCount > 0) {
    report.failures.push({
      url: null,
      reasonCode: 'api_description_source_provenance_unknown',
      status: null,
      count: report.unknownSourceCount,
    });
  }
  const sources = rawSources.filter(source => source.bodyExposure !== null);
  const discovered = literalDescriptionUrls(sources, entry.finalUrl);
  const publicCandidates = discovered.filter(candidate => candidate.locatorExposure === 'public_static');
  report.privateCandidateCount = discovered.length - publicCandidates.length;
  report.candidates = publicCandidates.map(candidate => candidate.url);
  report.attempted = discovered.length > 0;
  if (report.privateCandidateCount > 0) {
    report.failures.push({
      url: null,
      reasonCode: 'api_description_private_source_refused',
      status: null,
      count: report.privateCandidateCount,
    });
  }
  for (const { url, locatorExposure } of publicCandidates) {
    let acquired;
    try {
      acquired = await client.get(url, {
        locatorExposure,
        redirectPolicy: 'refuse',
      });
      validateReusableDescriptionResponse(acquired, {
        requestedUrl: url,
        locatorExposure,
        maximumBytes: MAX_DESCRIPTION_BYTES,
      });
      const {
        validation, operations, claims, protocolClaims, operationRelationships,
      } = await compileAcquiredDescription(acquired, typedArguments, {
        projectProtocolClaims: true,
        sourceFormalArguments,
      });
      report.operations.push(...operations);
      report.claims.push(...claims);
      report.protocolClaims.push(...protocolClaims);
      report.operationRelationships.push(...operationRelationships);
      report.observations.push({
        url,
        finalUrl: acquired.finalUrl,
        status: acquired.status,
        bodySha256: acquired.bodySha256,
        decodedBytes: acquired.decodedBytes,
        operationCount: operations.length,
        reconciliationClaimCount: claims.length,
        protocolClaimCount: protocolClaims.length,
        operationRelationshipCount: operationRelationships.length,
        validator: '@apidevtools/swagger-parser@12.1.0',
        validationMode: validation.mode,
        repairDigest: validation.repairDigest,
      });
    } catch (error) {
      report.failures.push({
        url,
        reasonCode: error.code ?? 'api_description_acquisition_failed',
        message: String(error.diagnostic?.message ?? error.message ?? error).slice(0, 400),
      });
    }
  }
  const seen = new Set();
  report.operations = report.operations.filter(operation => {
    const key = canonicalJson([operation.method, operation.urlTemplate]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const seenClaims = new Set();
  report.claims = report.claims.filter(operation => {
    const key = canonicalJson([operation.method, operation.urlTemplate, operation.functionHint]);
    if (seenClaims.has(key)) return false;
    seenClaims.add(key);
    return true;
  });
  const seenProtocolClaims = new Set();
  report.protocolClaims = report.protocolClaims.filter(claim => {
    if (seenProtocolClaims.has(claim.claimDigest)) return false;
    seenProtocolClaims.add(claim.claimDigest);
    return true;
  });
  const seenRelationships = new Set();
  report.operationRelationships = report.operationRelationships.filter(relationship => {
    if (seenRelationships.has(relationship.relationshipDigest)) return false;
    seenRelationships.add(relationship.relationshipDigest);
    return true;
  });
  return report;
}
