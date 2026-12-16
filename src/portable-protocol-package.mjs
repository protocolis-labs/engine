import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { lowerOperationGraphToReadProof } from './operation-graph-read-lowering.mjs';

export const PORTABLE_PROTOCOL_PACKAGE_SCHEMA = 'apc-portable-protocol-package.v0.2';
export const PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE =
  'application/vnd.apc.portable-protocol-package.v0.2+json';
export const PORTABLE_PROTOCOL_PACKAGE_ID_PREFIX = 'apc_ppp_sha256:';

const VERIFIED_SCHEMA = 'apc-verified-portable-protocol-package.v0.2';
const QUALIFICATION_SCHEMA = 'apc-portable-protocol-qualification.v0.2';
const PROJECTION_SCHEMA = 'apc-portable-protocol-interface-projection.v0.2';
const PROGRAM_SCHEMA = 'apc-portable-operation-graph-program.v0.2';
const ERASURE_SCHEMA = 'apc-portable-structural-erasure.v0.2';
const OBSERVATION_SCHEMA = 'apc-portable-currentness-observation.v0.2';
const PACKAGE_ID = /^apc_ppp_sha256:[a-f0-9]{64}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const NAMESPACE = /^dns:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/u;
const LOGICAL_NAME = /^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$/u;
const SEMVER = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;
// A DSSE envelope base64-encodes the payload, so its canonical transport bytes
// need a separate bound. Six MiB safely contains a four MiB payload plus the
// single Ed25519 signature record admitted by this profile.
const MAX_ENVELOPE_BYTES = 6 * 1024 * 1024;
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;
const REQUIRED_FEATURES = Object.freeze([
  'apc.operation-graph.v1',
  'apc.verified-read.v1',
]);
const FORBIDDEN_FEATURES = Object.freeze([
  'ambient-filesystem',
  'artifact-network',
  'browser',
  'model',
]);
const EXTERNAL_METADATA_CLASSES = Object.freeze([
  'compatibility-observations',
  'currentness-attestations',
  'deprecation',
  'invalidation-events',
  'publisher-index',
  'revocation',
  'supersession',
  'transparency-receipts',
]);
const FORBIDDEN_MATERIAL_KEYS = new Set([
  'authorization',
  'cookie',
  'credential',
  'executioncapability',
  'password',
  'permit',
  'privatekey',
  'secret',
  'sessionref',
  'token',
]);
const AUTHORITY_MATERIAL_NAMES = new Set([
  'accesskey', 'accesstoken', 'apikey', 'auth', 'authorization', 'bearer',
  'clientsecret', 'cookie', 'credential', 'csrf', 'key', 'nonce', 'otp',
  'password', 'privatekey', 'refreshtoken', 'secret', 'session', 'sessionid',
  'sessionscope', 'sessiontoken', 'signature', 'token', 'xsrf',
]);
const SURFACES = new Set(['cli', 'direct-agent', 'mcp', 'sdk']);
const SPECIAL_HOST_SUFFIXES = Object.freeze([
  '.home', '.internal', '.invalid', '.lan', '.local', '.localhost', '.test',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');
const verifiedRecordBindings = new WeakMap();
const clone = value => JSON.parse(canonicalJson(value, {
  maxBytes: MAX_PAYLOAD_BYTES,
  maxDepth: 256,
  maxNodes: 1_000_000,
}));

export class PortableProtocolPackageError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'PortableProtocolPackageError';
    this.code = code;
    if (diagnostic !== null) this.diagnostic = diagnostic;
  }
}

function fail(code, message, diagnostic = null) {
  throw new PortableProtocolPackageError(code, message, diagnostic);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    fail('portable_protocol_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function digest(value) {
  return `sha256:${sha256(canonicalJson(value, {
    maxBytes: MAX_PAYLOAD_BYTES,
    maxDepth: 256,
    maxNodes: 1_000_000,
  }))}`;
}

function checkedHttpsOrigin(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('portable_protocol_origin_invalid', `${field} is not a URL`);
  }
  if (parsed.protocol !== 'https:' || parsed.origin !== value || parsed.username
    || parsed.password || parsed.search || parsed.hash) {
    fail('portable_protocol_origin_invalid', `${field} must be one canonical HTTPS origin`);
  }
  return parsed;
}

function checkedPublicDnsHostname(hostname, field) {
  const labels = hostname.split('.');
  if (isIP(hostname) !== 0 || hostname.length > 253 || labels.length < 2
    || labels.some(label => label.length < 1 || label.length > 63
      || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label))
    || SPECIAL_HOST_SUFFIXES.some(suffix => hostname === suffix.slice(1)
      || hostname.endsWith(suffix))) {
    fail('portable_protocol_hostname_invalid', `${field} is not a canonical public DNS hostname`);
  }
  return hostname;
}

function checkedSourceUrl(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('portable_protocol_provenance_invalid', `${field} is not a URL`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} must be a public HTTPS locator without userinfo or fragment`,
    );
  }
  checkedPublicDnsHostname(parsed.hostname, field);
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    fail('portable_protocol_provenance_invalid', `${field} has invalid percent encoding`);
  }
  if (/%(?:25|2f|5c)/iu.test(parsed.pathname)
    || encodeURI(decodedPath).toLowerCase() !== parsed.pathname.toLowerCase()
    || [parsed.pathname, decodedPath]
      .flatMap(pathname => pathname.split('/').filter(Boolean))
      .some(authorityLikeName)) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} must use an unambiguous authority-free path encoding`,
    );
  }
  for (const [name, queryValue] of parsed.searchParams) {
    if (authorityLikeName(name) || queryValue !== '') {
      fail(
        'portable_protocol_provenance_invalid',
        `${field} may use only non-authority, valueless query markers`,
      );
    }
  }
  return parsed.href;
}

function checkedIdentity(identity, origin, capabilityId = null) {
  exactKeys(identity, ['name', 'namespace', 'version'], 'identity');
  if (!NAMESPACE.test(identity.namespace ?? '') || !LOGICAL_NAME.test(identity.name ?? '')
    || !SEMVER.test(identity.version ?? '')) {
    fail('portable_protocol_identity_invalid', 'package logical identity is invalid');
  }
  const hostname = checkedPublicDnsHostname(
    checkedHttpsOrigin(origin, 'target.exactOrigin').hostname,
    'target.exactOrigin hostname',
  );
  if (identity.namespace !== `dns:${hostname}`) {
    fail(
      'portable_protocol_namespace_origin_mismatch',
      'v0.2 requires the DNS namespace to equal the exact target hostname',
    );
  }
  if (capabilityId !== null && identity.name !== capabilityId) {
    fail(
      'portable_protocol_identity_interface_mismatch',
      'logical package name must equal the sole projected capability ID',
    );
  }
  return clone(identity);
}

function generatedInputSchema(graph) {
  const names = [...graph.inputContract.names];
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    additionalProperties: false,
    required: names,
    properties: Object.fromEntries(names.map(name => [name, {
      type: 'string',
      'x-apc-maximumUtf8Bytes': graph.inputContract.maximumUtf8BytesEach,
    }])),
  };
}

function generatedOutputSchema(graph) {
  const resultNode = graph.nodes.find(node => node.id === graph.result.nodeId);
  const resultOutput = resultNode?.response.outputs.find(
    output => output.name === graph.result.output,
  );
  if (!resultOutput) {
    fail('portable_protocol_interface_invalid', 'graph result output is unavailable');
  }
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: resultOutput.valueType === 'scalar'
      ? ['boolean', 'null', 'number', 'string']
      : ['array', 'boolean', 'null', 'number', 'object', 'string'],
  };
}

function generatedCapabilityDescription(graph, capabilityId) {
  return `Public read ${capabilityId} at ${graph.origin}.`;
}

function forbiddenMaterialKeyCount(value, key = null) {
  let count = key !== null
    && FORBIDDEN_MATERIAL_KEYS.has(key.replaceAll(/[-_]/gu, '').toLowerCase())
    && value !== null && value !== false
    ? 1 : 0;
  if (!value || typeof value !== 'object') return count;
  if (Array.isArray(value)) {
    for (const child of value) count += forbiddenMaterialKeyCount(child);
    return count;
  }
  for (const [name, child] of Object.entries(value)) {
    count += forbiddenMaterialKeyCount(child, name);
  }
  return count;
}

function literalValueNodeCount(value) {
  if (!value || typeof value !== 'object') return 0;
  if (Array.isArray(value)) return value.reduce((sum, child) => sum + literalValueNodeCount(child), 0);
  return (value.kind === 'literal' ? 1 : 0)
    + Object.values(value).reduce((sum, child) => sum + literalValueNodeCount(child), 0);
}

function authorityLikeName(value) {
  if (typeof value !== 'string') return false;
  const normalized = value.replaceAll(/[^A-Za-z0-9]/gu, '').toLowerCase();
  const tokens = value.toLowerCase().split(/[^a-z0-9]+/gu).filter(Boolean);
  return AUTHORITY_MATERIAL_NAMES.has(normalized)
    || tokens.some(token => AUTHORITY_MATERIAL_NAMES.has(token));
}

function authorityLikeStringCount(value) {
  if (typeof value === 'string') return authorityLikeName(value) ? 1 : 0;
  if (!value || typeof value !== 'object') return 0;
  if (Array.isArray(value)) {
    return value.reduce((sum, child) => sum + authorityLikeStringCount(child), 0);
  }
  return Object.values(value).reduce(
    (sum, child) => sum + authorityLikeStringCount(child),
    0,
  );
}

function publicUrlValueProfile(graph) {
  const authorityNames = new Set(
    graph.inputContract.names.filter(authorityLikeName).map(name => `input:${name}`),
  );
  let staticQueryValueCount = 0;
  for (const node of graph.nodes) {
    for (const binding of node.bindings) {
      if (authorityLikeName(binding.placeholder)) {
        authorityNames.add(`binding:${node.id}:${binding.placeholder}`);
      }
    }
    const target = new URL(node.urlTemplate);
    let decodedPath;
    try {
      decodedPath = decodeURIComponent(target.pathname);
    } catch {
      fail(
        'portable_protocol_erasure_profile_failed',
        `P0 node ${node.id} URL path has invalid percent encoding`,
      );
    }
    if (/%(?:25|2f|5c)/iu.test(target.pathname)
      || encodeURI(decodedPath).toLowerCase() !== target.pathname.toLowerCase()) {
      fail(
        'portable_protocol_erasure_profile_failed',
        `P0 node ${node.id} URL path must use one unambiguous canonical encoding`,
      );
    }
    for (const segment of [target.pathname, decodedPath]
      .flatMap(pathname => pathname.split('/').filter(Boolean))) {
      if (!/^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$/u.test(segment)
        && authorityLikeName(segment)) {
        authorityNames.add(`path:${node.id}:${segment}`);
      }
    }
    for (const [name, value] of target.searchParams) {
      if (authorityLikeName(name)) authorityNames.add(`query:${node.id}:${name}`);
      // The first bounded P0 profile carries no operational query parameters.
      // Supporting even placeholder-valued queries requires a typed public-
      // parameter classification rather than an authority-name blacklist.
      staticQueryValueCount += 1;
    }
  }
  return {
    authorityLikeInputOrBindingCount: authorityNames.size,
    staticQueryValueCount,
  };
}

function structuralErasure(graph, programDigest) {
  const requestHeaderCount = graph.nodes.reduce(
    (sum, node) => sum + Object.keys(node.request.headers).length,
    0,
  );
  const requestBodyCount = graph.nodes.filter(node => node.request.body !== null).length;
  const literalCount = literalValueNodeCount(graph.nodes);
  const forbiddenCount = forbiddenMaterialKeyCount(graph);
  const authorityStringCount = authorityLikeStringCount({
    inputContract: graph.inputContract,
    result: graph.result,
    nodes: graph.nodes.map(node => ({
      urlTemplate: node.urlTemplate,
      destinationProof: node.destinationProof,
      evidence: node.evidence,
      bindings: node.bindings,
      response: node.response,
    })),
  });
  const publicUrlProfile = publicUrlValueProfile(graph);
  if (requestHeaderCount !== 0 || requestBodyCount !== 0 || literalCount !== 0
    || forbiddenCount !== 0 || authorityStringCount !== 0
    || publicUrlProfile.authorityLikeInputOrBindingCount !== 0
    || publicUrlProfile.staticQueryValueCount !== 0) {
    fail(
      'portable_protocol_erasure_profile_failed',
      'P0 package program must be headerless, bodyless, value-node-free, and structurally authority-free',
      {
        requestHeaderCount,
        requestBodyCount,
        literalValueNodeCount: literalCount,
        forbiddenMaterialKeyCount: forbiddenCount,
        authorityLikeStringCount: authorityStringCount,
        ...publicUrlProfile,
      },
    );
  }
  return {
    schema: ERASURE_SCHEMA,
    profile: 'bodyless-headerless-value-node-free-read',
    inspectedProgramDigest: programDigest,
    requestHeaderCount,
    requestBodyCount,
    literalValueNodeCount: literalCount,
    forbiddenMaterialKeyCount: forbiddenCount,
    authorityLikeStringCount: authorityStringCount,
    ...publicUrlProfile,
    status: 'passed',
  };
}

function fullSourceBinding(evidence) {
  const provenance = evidence?.provenance ?? {};
  if (typeof provenance.descriptionUrl === 'string'
    && SHA256.test(provenance.descriptionSha256 ?? '')) {
    return {
      sourceClass: 'api-description',
      sourceUrl: checkedSourceUrl(provenance.descriptionUrl, 'description evidence URL'),
      sourceSha256: provenance.descriptionSha256,
    };
  }
  const bundleUrl = provenance.bundleUrl ?? evidence?.sourceUrl;
  if (typeof bundleUrl === 'string' && SHA256.test(provenance.bundleSha256 ?? '')) {
    return {
      sourceClass: evidence?.representation === 'source-map' ? 'source-map' : 'shipped-client',
      sourceUrl: checkedSourceUrl(bundleUrl, 'bundle evidence URL'),
      sourceSha256: provenance.bundleSha256,
    };
  }
  return null;
}

function evidenceHasExactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.getPrototypeOf(value) === Object.prototype
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function checkedEvidenceRange(evidence, field) {
  if (!Number.isSafeInteger(evidence.byteStart) || evidence.byteStart < 0
    || !Number.isSafeInteger(evidence.byteEnd) || evidence.byteEnd < evidence.byteStart
    || evidence.byteEnd > MAX_SOURCE_BYTES || !SHA256.test(evidence.sha256 ?? '')) {
    fail('portable_protocol_provenance_invalid', `${field} has an invalid bounded source range`);
  }
}

function checkedApiDescriptionEvidence(evidence, field) {
  const provenance = evidence.provenance;
  const keys = [
    'descriptionSha256', 'descriptionUrl', 'externalReferencesResolved',
    'generatedAnchorValid', 'mode', 'operationSha256', 'repairDigest',
    'repairRules', 'roundTripExact', 'securityMode', 'validationMode', 'validator',
  ];
  if (Object.hasOwn(provenance ?? {}, 'externalReferenceSetSha256')) {
    keys.push('externalReferenceSetSha256');
  }
  if (!evidenceHasExactKeys(provenance, keys)
    || provenance.mode !== 'api-description'
    || provenance.securityMode !== 'anonymous'
    || !['schema-valid', 'schema-valid-pinned-bundle'].includes(provenance.validationMode)
    || provenance.generatedAnchorValid !== true
    || ![true, false].includes(provenance.externalReferencesResolved)
    || !Array.isArray(provenance.repairRules) || provenance.repairRules.length !== 0
    || ![null, true, false].includes(provenance.roundTripExact)
    || !SHA256.test(provenance.descriptionSha256 ?? '')
    || !SHA256.test(provenance.operationSha256 ?? '')
    || !SHA256.test(provenance.repairDigest ?? '')
    || (Object.hasOwn(provenance, 'externalReferenceSetSha256')
      && !SHA256.test(provenance.externalReferenceSetSha256 ?? ''))
    || typeof provenance.validator !== 'string' || provenance.validator.length < 1
    || provenance.validator.length > 128 || /\s/u.test(provenance.validator)
    || authorityLikeName(provenance.validator)) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} is outside the exact public API-description evidence profile`,
    );
  }
  const descriptionUrl = checkedSourceUrl(
    provenance.descriptionUrl,
    `${field}.provenance.descriptionUrl`,
  );
  const sourceUrl = checkedSourceUrl(evidence.sourceUrl, `${field}.sourceUrl`);
  if (evidence.representation !== 'api-description'
    || !['api-description-operation', 'api-description-operation-claim'].includes(evidence.role)
    || sourceUrl !== descriptionUrl || evidence.sha256 !== provenance.operationSha256) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} is detached from its public API-description source`,
    );
  }
}

function checkedDirectBundleEvidence(evidence, field) {
  const provenance = evidence.provenance;
  if (!evidenceHasExactKeys(provenance, [
    'bundleSha256', 'bundleUrl', 'generatedAnchorValid', 'mapSha256', 'mapUrl',
    'mode', 'roundTripExact',
  ]) || provenance.mode !== 'direct' || provenance.generatedAnchorValid !== true
    || provenance.mapUrl !== null || provenance.mapSha256 !== null
    || ![null, true, false].includes(provenance.roundTripExact)
    || !SHA256.test(provenance.bundleSha256 ?? '')) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} is outside the exact public shipped-bundle evidence profile`,
    );
  }
  const bundleUrl = checkedSourceUrl(provenance.bundleUrl, `${field}.provenance.bundleUrl`);
  const sourceUrl = checkedSourceUrl(evidence.sourceUrl, `${field}.sourceUrl`);
  if (evidence.representation !== 'bundle' || evidence.role !== 'network-call'
    || sourceUrl !== bundleUrl) {
    fail(
      'portable_protocol_provenance_invalid',
      `${field} is detached from its public shipped-bundle source`,
    );
  }
}

function validateP0GraphEvidence(graph) {
  for (const node of graph.nodes) {
    for (let index = 0; index < node.evidence.length; index += 1) {
      const evidence = node.evidence[index];
      const field = `node ${node.id} evidence ${index}`;
      if (!evidenceHasExactKeys(evidence, [
        'byteEnd', 'byteStart', 'provenance', 'representation', 'role', 'sha256',
        'sourceUrl',
      ])) {
        fail(
          'portable_protocol_provenance_invalid',
          `${field} contains fields outside the bounded public P0 evidence projection`,
        );
      }
      checkedEvidenceRange(evidence, field);
      if (evidence.representation === 'api-description') {
        checkedApiDescriptionEvidence(evidence, field);
      } else if (evidence.representation === 'bundle') {
        checkedDirectBundleEvidence(evidence, field);
      } else {
        fail(
          'portable_protocol_provenance_invalid',
          `${field} uses an unsupported P0 evidence representation`,
        );
      }
    }
  }
}

function currentSourceBindings(graph) {
  const bindings = new Map();
  const uncoveredNodes = [];
  for (const node of graph.nodes) {
    let covered = false;
    for (const evidence of node.evidence) {
      const binding = fullSourceBinding(evidence);
      if (!binding) continue;
      covered = true;
      bindings.set(`${binding.sourceUrl}\0${binding.sourceSha256}`, binding);
    }
    if (!covered) uncoveredNodes.push(node.id);
  }
  if (uncoveredNodes.length > 0) {
    fail(
      'portable_protocol_currentness_dependency_missing',
      'every P0 node requires one full-source digest dependency',
      { uncoveredNodes },
    );
  }
  return [...bindings.values()].sort((left, right) => left.sourceUrl.localeCompare(right.sourceUrl)
    || left.sourceSha256.localeCompare(right.sourceSha256));
}

function compatibility(graph, maximumEvidenceAgeSeconds) {
  if (!Number.isSafeInteger(maximumEvidenceAgeSeconds) || maximumEvidenceAgeSeconds < 1
    || maximumEvidenceAgeSeconds > 86_400) {
    fail(
      'portable_protocol_currentness_policy_invalid',
      'P0 currentness age must be between one second and one day',
    );
  }
  const sourcePredicates = currentSourceBindings(graph).map(binding => ({
    id: `source-${sha256(`${binding.sourceUrl}\0${binding.sourceSha256}`).slice(0, 24)}`,
    kind: 'source-digest',
    evaluator: { id: 'apc.current-source-sha256', version: '1.0.0' },
    acquisition: {
      mode: 'current-public-https',
      locator: binding.sourceUrl,
      credentialMode: 'none',
      redirectPolicy: 'refuse',
      maximumBytes: MAX_SOURCE_BYTES,
    },
    comparison: {
      operator: 'exact-sha256',
      expectedDigest: `sha256:${binding.sourceSha256}`,
    },
    maximumAgeSeconds: maximumEvidenceAgeSeconds,
    onUnavailable: 'unresolved',
  }));
  return {
    evaluator: 'apc.portable-compatibility.v0.2',
    requiredPredicates: [{
      id: 'exact-origin',
      kind: 'exact-origin',
      evaluator: { id: 'apc.exact-origin', version: '1.0.0' },
      acquisition: { mode: 'package-field', credentialMode: 'none' },
      comparison: { operator: 'exact-string', expectedString: graph.origin },
      onUnavailable: 'unresolved',
    }, ...sourcePredicates],
    onMismatch: 'refuse',
    onUnresolved: 'refuse',
  };
}

function nodeClaims(graph) {
  const claims = [];
  for (const node of graph.nodes) {
    for (let evidenceIndex = 0; evidenceIndex < node.evidence.length; evidenceIndex += 1) {
      const evidence = node.evidence[evidenceIndex];
      if (!SHA256.test(evidence?.sha256 ?? '') || typeof evidence?.sourceUrl !== 'string') {
        fail('portable_protocol_provenance_invalid', `node ${node.id} evidence is not digest-bound`);
      }
      const sourceUrl = checkedSourceUrl(evidence.sourceUrl, `node ${node.id} evidence URL`);
      claims.push({
        id: `node-${node.index}-${evidenceIndex}`,
        nodeId: node.id,
        claimClass: 'node-level-evidence',
        sourceClass: evidence.representation ?? evidence.provenance?.mode ?? 'unknown',
        sourceUrl,
        sourceDigest: `sha256:${evidence.sha256}`,
        byteRange: Number.isSafeInteger(evidence.byteStart) && Number.isSafeInteger(evidence.byteEnd)
          ? { start: evidence.byteStart, end: evidence.byteEnd }
          : null,
      });
    }
  }
  return claims;
}

function checkedCapability(capability, graph) {
  exactKeys(capability, ['id'], 'capability');
  if (!LOGICAL_NAME.test(capability.id ?? '')) {
    fail('portable_protocol_interface_invalid', 'P0 projected capability is invalid');
  }
  return {
    id: capability.id,
    description: generatedCapabilityDescription(graph, capability.id),
    inputSchema: generatedInputSchema(graph),
    outputSchema: generatedOutputSchema(graph),
    result: clone(graph.result),
  };
}

function checkedGraphForP0(inputGraph) {
  let graph;
  try {
    graph = clone(inputGraph);
  } catch (error) {
    fail(error.code ?? 'portable_protocol_graph_invalid', 'P0 graph could not be snapshotted');
  }
  try {
    validateOperationGraph(graph);
  } catch (error) {
    fail(error.code ?? 'portable_protocol_graph_invalid', error.message);
  }
  if (graph.origin !== checkedHttpsOrigin(graph.origin, 'program.graph.origin').origin
    || graph.accountBinding.kind !== 'public_credential_free'
    || graph.accountBinding.opaqueId !== `public:${graph.origin}`
    || graph.maximumEffects !== 0 || graph.effectCount !== 0
    || graph.nodes.length < 1 || graph.nodes.length > 4
    || graph.nodes.some(node => node.role !== 'read' || node.method !== 'GET'
      || node.effect.class !== 'read' || node.request.body !== null
      || Object.keys(node.request.headers).length !== 0)) {
    fail(
      'portable_protocol_profile_invalid',
      'v0.2 admits only one to four public, bodyless, headerless GET reads',
    );
  }
  validateP0GraphEvidence(graph);
  try {
    lowerOperationGraphToReadProof({
      graph,
      intent: 'portable protocol package validation',
      sessionScopeId: graph.accountBinding.opaqueId,
      arguments: Object.fromEntries(graph.inputContract.names.map(name => [name, 'x'])),
    });
  } catch (error) {
    fail(
      'portable_protocol_lowering_unsupported',
      `graph is outside the existing verified-read lowering subset: ${error.message}`,
    );
  }
  return graph;
}

export function compileP0PortableProtocolPackage({
  identity,
  graph: inputGraph,
  capability,
  maximumEvidenceAgeSeconds = 300,
} = {}) {
  const graph = checkedGraphForP0(inputGraph);
  const projectedCapability = checkedCapability(capability, graph);
  const checkedPackageIdentity = checkedIdentity(identity, graph.origin, projectedCapability.id);
  const programCore = { schema: PROGRAM_SCHEMA, graph };
  const programDigest = digest(programCore);
  const body = {
    schema: PORTABLE_PROTOCOL_PACKAGE_SCHEMA,
    mediaType: PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE,
    identity: checkedPackageIdentity,
    target: { exactOrigin: graph.origin },
    runtime: {
      profile: 'apc.p0.public-read',
      requiredFeatures: [...REQUIRED_FEATURES],
      forbiddenFeatures: [...FORBIDDEN_FEATURES],
    },
    interface: { capabilities: [projectedCapability] },
    program: { ...programCore, programDigest },
    compatibility: compatibility(graph, maximumEvidenceAgeSeconds),
    authority: {
      accountSlot: { name: 'public', kind: 'public_credential_free', origin: graph.origin },
      effectClasses: ['read'],
      artifactGrantsAuthority: false,
      credentialsIncluded: false,
      sessionMaterialIncluded: false,
      capabilityIncluded: false,
      permitIncluded: false,
      approvalIncluded: false,
      dispatchAuthority: false,
      freshLocalAuthorizationRequired: true,
    },
    provenance: {
      graphArtifactDigest: `sha256:${graph.artifactDigest}`,
      graphCandidateDigest: `sha256:${graph.candidateDigest}`,
      graphDigest: `sha256:${graph.graphDigest}`,
      nodeClaims: nodeClaims(graph),
      structuralErasure: structuralErasure(graph, programDigest),
    },
    metadataPolicy: {
      mutableRecordsExternal: [...EXTERNAL_METADATA_CLASSES],
      importedMetadataGrantsAuthority: false,
    },
  };
  canonicalJson(body, {
    maxBytes: MAX_PAYLOAD_BYTES,
    maxDepth: 256,
    maxNodes: 1_000_000,
  });
  return body;
}

export function validatePortableProtocolPackage(input) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    fail(error.code ?? 'portable_protocol_json_invalid', error.message);
  }
  exactKeys(value, [
    'authority', 'compatibility', 'identity', 'interface', 'mediaType', 'metadataPolicy',
    'program', 'provenance', 'runtime', 'schema', 'target',
  ], 'package');
  if (value.schema !== PORTABLE_PROTOCOL_PACKAGE_SCHEMA
    || value.mediaType !== PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE
    || value.runtime?.profile !== 'apc.p0.public-read'
    || !Array.isArray(value.interface?.capabilities)
    || value.interface.capabilities.length !== 1
    || value.program?.schema !== PROGRAM_SCHEMA
    || !value.program?.graph) {
    fail('portable_protocol_schema_unsupported', 'portable package schema or profile is unsupported');
  }
  const sourcePredicates = value.compatibility?.requiredPredicates?.filter(
    predicate => predicate?.kind === 'source-digest',
  ) ?? [];
  const ageValues = [...new Set(sourcePredicates.map(predicate => predicate.maximumAgeSeconds))];
  if (sourcePredicates.length < 1 || ageValues.length !== 1) {
    fail(
      'portable_protocol_currentness_policy_invalid',
      'P0 package must carry one consistent set of current-source predicates',
    );
  }
  const capability = value.interface.capabilities[0];
  const expected = compileP0PortableProtocolPackage({
    identity: value.identity,
    graph: value.program.graph,
    capability: { id: capability.id },
    maximumEvidenceAgeSeconds: ageValues[0],
  });
  if (canonicalJson(expected) !== canonicalJson(value)) {
    fail(
      'portable_protocol_semantics_invalid',
      'portable package is detached from its canonical graph, interface, currentness, or authority boundary',
    );
  }
  return value;
}

export function signPortableProtocolPackage({ packageBody, signer } = {}) {
  const body = validatePortableProtocolPackage(packageBody);
  return signCanonicalJsonDsse({
    payloadType: PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE,
    value: body,
    signer,
  });
}

export function portableProtocolPackageId(envelope) {
  const bytes = Buffer.from(canonicalJson(envelope, {
    maxBytes: MAX_ENVELOPE_BYTES,
    maxDepth: 256,
    maxNodes: 1_000_000,
  }), 'utf8');
  return `${PORTABLE_PROTOCOL_PACKAGE_ID_PREFIX}${sha256(bytes)}`;
}

function peekPackageNamespace(envelope) {
  if (!envelope || typeof envelope.payload !== 'string'
    || envelope.payload.length > Math.ceil(MAX_PAYLOAD_BYTES / 3) * 4) {
    fail('portable_protocol_envelope_invalid', 'portable package DSSE payload is invalid');
  }
  const bytes = Buffer.from(envelope.payload, 'base64');
  if (bytes.length > MAX_PAYLOAD_BYTES || bytes.toString('base64') !== envelope.payload) {
    fail('portable_protocol_envelope_invalid', 'portable package DSSE payload is not canonical base64');
  }
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    fail('portable_protocol_envelope_invalid', 'portable package DSSE payload is not JSON');
  }
  if (!NAMESPACE.test(value?.identity?.namespace ?? '')) {
    fail('portable_protocol_identity_invalid', 'portable package has no valid namespace');
  }
  return value.identity.namespace;
}

function namespaceKeys(namespaceTrust, namespace) {
  if (!namespaceTrust || typeof namespaceTrust !== 'object' || Array.isArray(namespaceTrust)) {
    fail('portable_protocol_trust_invalid', 'namespace trust must be an explicit local mapping');
  }
  let prototype;
  try {
    prototype = Object.getPrototypeOf(namespaceTrust);
  } catch {
    fail('portable_protocol_trust_invalid', 'namespace trust mapping is unreadable');
  }
  if ((prototype !== Object.prototype && prototype !== null)
    || !Object.hasOwn(namespaceTrust, namespace)) {
    fail(
      'portable_protocol_signature_untrusted',
      'no own local publisher trust binding exists for the package namespace',
    );
  }
  let descriptor;
  try {
    descriptor = Object.getOwnPropertyDescriptor(namespaceTrust, namespace);
  } catch {
    descriptor = null;
  }
  if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
    fail(
      'portable_protocol_signature_untrusted',
      'publisher trust binding must be one own enumerable data property',
    );
  }
  let keys;
  try {
    keys = Array.isArray(descriptor.value) ? [...descriptor.value] : null;
  } catch {
    keys = null;
  }
  if (!keys || keys.length < 1 || keys.some(key => !KEY_ID.test(key ?? ''))
    || new Set(keys).size !== keys.length) {
    fail(
      'portable_protocol_signature_untrusted',
      'no valid local publisher trust binding exists for the package namespace',
    );
  }
  return keys;
}

export function verifyPortableProtocolPackage({
  envelope,
  expectedPackageId,
  namespaceTrust,
  forbiddenAuthorityKeyIds = [],
} = {}) {
  if (!PACKAGE_ID.test(expectedPackageId ?? '')) {
    fail('portable_protocol_id_invalid', 'expected package ID is invalid');
  }
  let snapshotBytes;
  let snapshotEnvelope;
  try {
    snapshotBytes = encodePortableProtocolPackageEnvelope(envelope);
    snapshotEnvelope = parseCanonicalPortableProtocolPackageEnvelope(snapshotBytes);
  } catch (error) {
    if (error instanceof PortableProtocolPackageError) throw error;
    fail(
      error?.code ?? 'portable_protocol_envelope_invalid',
      'portable package envelope could not be snapshotted canonically',
    );
  }
  const observedPackageId = `${PORTABLE_PROTOCOL_PACKAGE_ID_PREFIX}${sha256(snapshotBytes)}`;
  if (observedPackageId !== expectedPackageId) {
    fail(
      'portable_protocol_digest_mismatch',
      'portable package bytes do not match the exact requested ID',
      { expectedPackageId, observedPackageId },
    );
  }
  let forbiddenKeyIds;
  try {
    forbiddenKeyIds = Array.isArray(forbiddenAuthorityKeyIds)
      ? [...forbiddenAuthorityKeyIds]
      : null;
  } catch {
    forbiddenKeyIds = null;
  }
  if (!forbiddenKeyIds
    || forbiddenKeyIds.some(key => !KEY_ID.test(key ?? ''))
    || new Set(forbiddenKeyIds).size !== forbiddenKeyIds.length) {
    fail('portable_protocol_trust_invalid', 'forbidden authority key IDs are invalid');
  }
  const namespace = peekPackageNamespace(snapshotEnvelope);
  const trustedKeyIds = namespaceKeys(namespaceTrust, namespace);
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: snapshotEnvelope,
      payloadType: PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: MAX_PAYLOAD_BYTES,
    });
  } catch (error) {
    fail(error.code ?? 'portable_protocol_signature_invalid', error.message);
  }
  if (forbiddenKeyIds.includes(verified.keyId)) {
    fail(
      'portable_protocol_key_role_collision',
      'publisher provenance key must be distinct from local execution/admission keys',
    );
  }
  const packageBody = validatePortableProtocolPackage(verified.value);
  if (packageBody.identity.namespace !== namespace) {
    fail('portable_protocol_identity_invalid', 'verified package namespace changed after verification');
  }
  const record = {
    schema: VERIFIED_SCHEMA,
    packageId: observedPackageId,
    publisherKeyId: verified.keyId,
    payloadSha256: `sha256:${verified.payloadSha256}`,
    package: packageBody,
    publisherAuthority: false,
    artifactAuthority: false,
    currentnessQualified: false,
    localAuthorizationIssued: false,
    dispatchAuthority: false,
  };
  const canonicalPackage = canonicalJson(record.package);
  const privatePackage = JSON.parse(canonicalPackage);
  verifiedRecordBindings.set(record, Object.freeze({
    packageId: record.packageId,
    publisherKeyId: record.publisherKeyId,
    payloadSha256: record.payloadSha256,
    packageCanonical: canonicalPackage,
    package: privatePackage,
  }));
  return record;
}

export function encodePortableProtocolPackageEnvelope(envelope) {
  return Buffer.from(canonicalJson(envelope, {
    maxBytes: MAX_ENVELOPE_BYTES,
    maxDepth: 256,
    maxNodes: 1_000_000,
  }), 'utf8');
}

export function parseCanonicalPortableProtocolPackageEnvelope(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > MAX_ENVELOPE_BYTES) {
    fail('portable_protocol_byte_limit', 'portable package bytes are empty or oversized');
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    fail('portable_protocol_utf8_invalid', 'portable package bytes are not valid UTF-8');
  }
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    fail('portable_protocol_json_invalid', 'portable package bytes are not JSON');
  }
  let canonical;
  try {
    canonical = canonicalJson(envelope, {
      maxBytes: MAX_ENVELOPE_BYTES,
      maxDepth: 256,
      maxNodes: 1_000_000,
    });
  } catch (error) {
    fail(error.code ?? 'portable_protocol_json_invalid', error.message);
  }
  if (!bytes.equals(Buffer.from(canonical, 'utf8'))) {
    fail(
      'portable_protocol_json_noncanonical',
      'portable package transport bytes must exactly equal canonical JSON bytes',
    );
  }
  return envelope;
}

function checkedVerifiedPackage(value) {
  exactKeys(value, [
    'artifactAuthority', 'currentnessQualified', 'dispatchAuthority', 'localAuthorizationIssued',
    'package', 'packageId', 'payloadSha256', 'publisherAuthority', 'publisherKeyId', 'schema',
  ], 'verifiedPackage');
  const binding = verifiedRecordBindings.get(value);
  if (!binding || value.schema !== VERIFIED_SCHEMA || !PACKAGE_ID.test(value.packageId ?? '')
    || !/^sha256:[a-f0-9]{64}$/u.test(value.payloadSha256 ?? '')
    || !KEY_ID.test(value.publisherKeyId ?? '') || value.publisherAuthority !== false
    || value.artifactAuthority !== false || value.currentnessQualified !== false
    || value.localAuthorizationIssued !== false || value.dispatchAuthority !== false) {
    fail('portable_protocol_verified_record_invalid', 'verified package record is invalid');
  }
  if (value.packageId !== binding.packageId || value.publisherKeyId !== binding.publisherKeyId
    || value.payloadSha256 !== binding.payloadSha256
    || canonicalJson(value.package) !== binding.packageCanonical) {
    fail(
      'portable_protocol_verified_record_invalid',
      'verified package record no longer matches its local verification binding',
    );
  }
  return {
    schema: VERIFIED_SCHEMA,
    packageId: binding.packageId,
    publisherKeyId: binding.publisherKeyId,
    payloadSha256: binding.payloadSha256,
    package: binding.package,
    publisherAuthority: false,
    artifactAuthority: false,
    currentnessQualified: false,
    localAuthorizationIssued: false,
    dispatchAuthority: false,
  };
}

function checkedObservation(observation, predicate) {
  exactKeys(observation, [
    'acquiredAtMs', 'authority', 'credentialMode', 'decodedBytes', 'dispatchAuthority',
    'locator', 'observedDigest', 'predicateId', 'redirectCount', 'schema', 'status',
  ], `observation ${predicate.id}`);
  if (observation.schema !== OBSERVATION_SCHEMA || observation.status !== 'observed'
    || observation.predicateId !== predicate.id
    || observation.locator !== predicate.acquisition.locator
    || observation.credentialMode !== predicate.acquisition.credentialMode
    || !Number.isSafeInteger(observation.acquiredAtMs) || observation.acquiredAtMs < 0
    || !Number.isSafeInteger(observation.decodedBytes) || observation.decodedBytes < 1
    || observation.decodedBytes > predicate.acquisition.maximumBytes
    || observation.redirectCount !== 0 || observation.authority !== false
    || observation.dispatchAuthority !== false
    || !/^sha256:[a-f0-9]{64}$/u.test(observation.observedDigest ?? '')) {
    fail(
      'portable_protocol_observation_invalid',
      `currentness observation ${predicate.id} is invalid`,
    );
  }
  return observation;
}

export function evaluatePortableProtocolPackageCompatibility({
  verifiedPackage,
  observations = [],
  nowMs = Date.now(),
} = {}) {
  const verified = checkedVerifiedPackage(verifiedPackage);
  if (!Array.isArray(observations) || !Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('portable_protocol_qualification_invalid', 'qualification inputs are invalid');
  }
  const byId = new Map();
  for (const observation of observations) {
    if (typeof observation?.predicateId !== 'string' || byId.has(observation.predicateId)) {
      fail('portable_protocol_observation_invalid', 'currentness observations contain duplicate IDs');
    }
    byId.set(observation.predicateId, observation);
  }
  const results = [];
  for (const predicate of verified.package.compatibility.requiredPredicates) {
    if (predicate.kind === 'exact-origin') {
      const matched = verified.package.program.graph.origin === predicate.comparison.expectedString;
      results.push({
        predicateId: predicate.id,
        status: matched ? 'matched' : 'mismatched',
        observationDigest: null,
        reasonCode: matched ? null : 'exact_origin_mismatch',
      });
      continue;
    }
    const raw = byId.get(predicate.id);
    if (!raw) {
      results.push({
        predicateId: predicate.id,
        status: 'unresolved',
        observationDigest: null,
        reasonCode: 'currentness_observation_missing',
      });
      continue;
    }
    const observation = checkedObservation(raw, predicate);
    const ageMs = nowMs - observation.acquiredAtMs;
    const stale = ageMs < 0 || ageMs > predicate.maximumAgeSeconds * 1_000;
    const matched = observation.observedDigest === predicate.comparison.expectedDigest;
    results.push({
      predicateId: predicate.id,
      status: stale ? 'unresolved' : matched ? 'matched' : 'mismatched',
      observationDigest: digest(observation),
      reasonCode: stale ? 'currentness_observation_stale'
        : matched ? null : 'current_source_digest_mismatch',
    });
  }
  const extraIds = [...byId.keys()].filter(id => !results.some(result => result.predicateId === id));
  if (extraIds.length > 0) {
    fail(
      'portable_protocol_observation_invalid',
      'qualification received observations for undeclared predicates',
      { extraIds: extraIds.sort() },
    );
  }
  const status = results.every(result => result.status === 'matched') ? 'qualified' : 'refused';
  const core = {
    schema: QUALIFICATION_SCHEMA,
    status,
    evaluationScope: 'caller-supplied-unattested-observations',
    clockScope: 'caller-supplied-unattested',
    productionAdmissionEligible: false,
    packageId: verified.packageId,
    payloadSha256: verified.payloadSha256,
    publisherKeyId: verified.publisherKeyId,
    evaluatedAtMs: nowMs,
    results,
    publisherAuthority: false,
    artifactAuthority: false,
    localAuthorizationRequired: true,
    localAuthorizationIssued: false,
    dispatchAuthority: false,
  };
  return { ...core, qualificationDigest: digest(core) };
}

export function projectPortableProtocolInterface({ verifiedPackage, surface } = {}) {
  const verified = checkedVerifiedPackage(verifiedPackage);
  if (!SURFACES.has(surface)) {
    fail('portable_protocol_projection_invalid', 'projection surface is unsupported');
  }
  const capability = verified.package.interface.capabilities[0];
  return {
    schema: PROJECTION_SCHEMA,
    surface,
    runtimeEntrypoint: 'apc-runtime.invoke',
    packageId: verified.packageId,
    programDigest: verified.package.program.programDigest,
    capabilityId: capability.id,
    description: capability.description,
    inputSchema: clone(capability.inputSchema),
    outputSchema: clone(capability.outputSchema),
    importedImplementation: false,
    localAuthorizationRequired: true,
    localAuthorizationIssued: false,
    dispatchAuthority: false,
  };
}

export const portableProtocolPackageLimits = Object.freeze({
  maximumPayloadBytes: MAX_PAYLOAD_BYTES,
  maximumEnvelopeBytes: MAX_ENVELOPE_BYTES,
  maximumCurrentSourceBytes: MAX_SOURCE_BYTES,
});
