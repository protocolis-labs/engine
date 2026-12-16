// Dormant P2 preimplementation only. This module compiles value-free topology
// hypotheses and intentionally cannot admit provenance, issue a transport
// lease, join a live P1 session, or dispatch an operation.
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

import { CanonicalJsonError, canonicalJson } from './canonical-json.mjs';

export const APPLICATION_ORIGIN_AUTHORITY_GRAPH_CANDIDATE_SCHEMA =
  'apc-application-origin-authority-graph-candidate.v1';

export const APPLICATION_ORIGIN_AUTHORITY_ROLES = Object.freeze({
  APPLICATION_ENTRY: 'application_entry',
  APPLICATION_API: 'application_api',
  IDENTITY: 'identity',
  FEDERATION: 'federation',
  PUBLIC_ARTIFACT: 'public_artifact',
  UPLOAD: 'upload',
  TOKEN_SERVICE: 'token_service',
});

export const APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS = Object.freeze({
  ARTIFACT_IMPORT: 'artifact_import',
  REDIRECT: 'redirect',
  REQUEST: 'request',
  RESPONSE_NAVIGATION: 'response_navigation',
  TOKEN_EXCHANGE: 'token_exchange',
});

// These are topology requirements only. The later P1-backed lease must bind an
// exact carrier/profile/credential mode before any operation can dispatch.
export const APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES = Object.freeze({
  AUTHENTICATED_SESSION: 'authenticated_session',
  CREDENTIAL_FREE: 'credential_free',
  PRIVATE_CONTINUATION: 'private_continuation',
});

// A claim class names the upstream proof family that a later admission pass
// must validate. A syntactically valid claim is not itself provenance or
// authority; every output keeps provenanceAuthority=false.
export const APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES = Object.freeze({
  AUTHENTICATED_APPLICATION_FAMILY: 'authenticated_application_family',
  AUTHENTICATION_ROUTE: 'authentication_route',
  DESTINATION_PROOF: 'destination_proof',
  PUBLIC_ARTIFACT_ACQUISITION: 'public_artifact_acquisition',
  RESPONSE_CONTINUATION: 'response_continuation',
});

const GRAPH_DOMAIN = Buffer.from(
  'APC-APPLICATION-ORIGIN-AUTHORITY-GRAPH-CANDIDATE-V1\0',
  'utf8',
);
const EDGE_DOMAIN = Buffer.from(
  'APC-APPLICATION-ORIGIN-AUTHORITY-EDGE-CANDIDATE-V1\0',
  'utf8',
);
const LEGACY_P1_GRAPH_DOMAIN = Buffer.from('APC-ORIGIN-AUTHORITY-GRAPH-V1\0', 'utf8');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const SOURCE_SCHEMA = /^[a-z0-9][a-z0-9._:/-]{0,127}$/u;
const MAX_NODES = 16;
const MAX_EDGES = 64;
const MAX_GRAPH_BYTES = 64 * 1024;
const MAX_CANONICAL_NODES = 8_192;
const MAX_ORIGIN_BYTES = 2_048;
const MAX_SOURCE_SCHEMA_BYTES = 128;
const KNOWN_ROLES = new Set(Object.values(APPLICATION_ORIGIN_AUTHORITY_ROLES));
const KNOWN_EDGE_KINDS = new Set(
  Object.values(APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS),
);
const KNOWN_TRANSPORT_CLASSES = new Set(
  Object.values(APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES),
);
const KNOWN_CLAIM_CLASSES = new Set(
  Object.values(APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES),
);
const GRAPH_KEYS = [
  'allowLoopbackHttp', 'applicationEntryOrigin', 'authority', 'dispatchAuthority',
  'edges', 'graphSha256', 'nodes', 'p1SessionAuthority',
  'projectedLegacyP1OriginAuthorityBindingSha256', 'provenanceAuthority',
  'runtimeEnabled', 'schema', 'status',
  'transportLeaseAuthority',
].sort();
const COMPILE_KEYS = [
  'allowLoopbackHttp', 'applicationEntryOrigin', 'edges', 'nodes',
].sort();
const SINGLE_KEYS = [
  'allowLoopbackHttp', 'applicationEntryOrigin', 'sourceSchema', 'sourceSha256',
].sort();
const NODE_KEYS = ['origin', 'roleClaims', 'roles'].sort();
const INPUT_NODE_KEYS = ['origin', 'roleClaims', 'roles'].sort();
const ROLE_CLAIM_KEYS = ['claimClass', 'role', 'sourceSchema', 'sourceSha256'].sort();
const EDGE_KEYS = [
  'edgeSha256', 'fromOrigin', 'fromRole', 'kind', 'sourceClaim', 'toOrigin',
  'toRole', 'transportClass',
].sort();
const INPUT_EDGE_KEYS = [
  'fromOrigin', 'fromRole', 'kind', 'sourceClaim', 'toOrigin', 'toRole',
  'transportClass',
].sort();
const SOURCE_CLAIM_KEYS = ['claimClass', 'sourceSchema', 'sourceSha256'].sort();

const ROLE_CLAIMS = Object.freeze({
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.APPLICATION_ENTRY]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.AUTHENTICATED_APPLICATION_FAMILY,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.APPLICATION_API]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.DESTINATION_PROOF,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.IDENTITY]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.AUTHENTICATION_ROUTE,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.FEDERATION]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.AUTHENTICATION_ROUTE,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.PUBLIC_ARTIFACT]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.PUBLIC_ARTIFACT_ACQUISITION,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.UPLOAD]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.DESTINATION_PROOF,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_ROLES.TOKEN_SERVICE]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.DESTINATION_PROOF,
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.RESPONSE_CONTINUATION,
  ]),
});

const EDGE_CLAIMS = Object.freeze({
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.ARTIFACT_IMPORT]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.PUBLIC_ARTIFACT_ACQUISITION,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REDIRECT]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.AUTHENTICATION_ROUTE,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REQUEST]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.DESTINATION_PROOF,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.RESPONSE_NAVIGATION]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.RESPONSE_CONTINUATION,
  ]),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.TOKEN_EXCHANGE]: new Set([
    APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.RESPONSE_CONTINUATION,
  ]),
});

const EDGE_TRANSPORT_CLASS = Object.freeze({
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.ARTIFACT_IMPORT]:
    APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES.CREDENTIAL_FREE,
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REQUEST]:
    APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES.AUTHENTICATED_SESSION,
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REDIRECT]:
    APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES.PRIVATE_CONTINUATION,
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.RESPONSE_NAVIGATION]:
    APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES.PRIVATE_CONTINUATION,
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.TOKEN_EXCHANGE]:
    APPLICATION_ORIGIN_AUTHORITY_TRANSPORT_CLASSES.PRIVATE_CONTINUATION,
});

const {
  APPLICATION_ENTRY,
  APPLICATION_API,
  IDENTITY,
  FEDERATION,
  PUBLIC_ARTIFACT,
  UPLOAD,
  TOKEN_SERVICE,
} = APPLICATION_ORIGIN_AUTHORITY_ROLES;

const EDGE_ROLE_MATRIX = Object.freeze({
  // fromRole and toRole are dormant topology states, never the artifact that
  // supplied sourceClaim. Public-artifact provenance therefore stays in the
  // claim reference and cannot become an authenticated request principal.
  // Artifact imports are entry/API-to-public and credential-free; requests
  // are entry/API-to-API, upload, or token topology only; redirects enter or
  // continue identity/federation; response navigation returns from those
  // roles to entry/API; token exchange terminates at token_service. Every
  // omitted pair is deliberately outside this preimplementation hypothesis.
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.ARTIFACT_IMPORT]: Object.freeze({
    from: new Set([APPLICATION_ENTRY, APPLICATION_API]),
    to: new Set([PUBLIC_ARTIFACT]),
  }),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REQUEST]: Object.freeze({
    from: new Set([APPLICATION_ENTRY, APPLICATION_API]),
    to: new Set([APPLICATION_API, UPLOAD, TOKEN_SERVICE]),
  }),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.REDIRECT]: Object.freeze({
    from: new Set([APPLICATION_ENTRY, APPLICATION_API, IDENTITY, FEDERATION]),
    to: new Set([IDENTITY, FEDERATION]),
  }),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.RESPONSE_NAVIGATION]: Object.freeze({
    from: new Set([IDENTITY, FEDERATION]),
    to: new Set([APPLICATION_ENTRY, APPLICATION_API]),
  }),
  [APPLICATION_ORIGIN_AUTHORITY_EDGE_KINDS.TOKEN_EXCHANGE]: Object.freeze({
    from: new Set([IDENTITY, FEDERATION]),
    to: new Set([TOKEN_SERVICE]),
  }),
});

const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export const applicationOriginAuthorityGraphLimits = Object.freeze({
  canonicalParserNodeBudget: MAX_CANONICAL_NODES,
  maximumCanonicalBytes: MAX_GRAPH_BYTES,
  maximumEdges: MAX_EDGES,
  maximumNodes: MAX_NODES,
  maximumOriginBytes: MAX_ORIGIN_BYTES,
  maximumRolesPerNode: KNOWN_ROLES.size,
  maximumSourceSchemaBytes: MAX_SOURCE_SCHEMA_BYTES,
});

export const applicationOriginAuthorityGraphVersion = () =>
  'p2-application-origin-authority-graph-candidate-v1';

export class ApplicationOriginAuthorityGraphError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationOriginAuthorityGraphError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationOriginAuthorityGraphError(code, message);
}

function exactPlainObject(value, keys, field) {
  if (!value || typeof value !== 'object' || utilTypes.isProxy(value) || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('application_origin_authority_shape_invalid', `${field} must be one plain object`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const descriptorKeys = Reflect.ownKeys(descriptors);
  const sortedStringKeys = descriptorKeys
    .filter(key => typeof key === 'string')
    .sort(compareAscii);
  if (descriptorKeys.some(key => typeof key !== 'string')
    || Object.values(descriptors).some(item => typeof item.get === 'function'
      || typeof item.set === 'function' || item.enumerable !== true)
    || sortedStringKeys.length !== keys.length
    || sortedStringKeys.some((key, index) => key !== keys[index])) {
    fail('application_origin_authority_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function exactDenseArray(value, field, { minimum = 0, maximum } = {}) {
  const ownKeys = value && typeof value === 'object' && !utilTypes.isProxy(value)
    && Array.isArray(value)
    ? Reflect.ownKeys(value).filter(key => key !== 'length') : [];
  if (!value || typeof value !== 'object' || utilTypes.isProxy(value)
    || !Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype
    || value.length < minimum || value.length > maximum
    || ownKeys.length !== value.length
    || ownKeys.some((key, index) => typeof key !== 'string' || key !== String(index))) {
    fail('application_origin_authority_shape_invalid', `${field} is not one dense bounded array`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).some(key => key !== 'length'
    && (typeof key !== 'string' || typeof descriptors[key].get === 'function'
      || typeof descriptors[key].set === 'function'
      || descriptors[key].enumerable !== true))) {
    fail('application_origin_authority_shape_invalid', `${field} contains an accessor`);
  }
  return value;
}

function rejectProxyOrAccessorTree(value, field, state = {
  nodes: 0,
  seen: new WeakSet(),
}, depth = 0) {
  state.nodes += 1;
  if (state.nodes > MAX_CANONICAL_NODES || depth > 8) {
    fail(
      'application_origin_authority_graph_bounds_exceeded',
      `${field} exceeds its fixed structural bounds`,
    );
  }
  if (value === null || typeof value !== 'object') return;
  if (utilTypes.isProxy(value)) {
    fail(
      'application_origin_authority_shape_invalid',
      `${field} contains a proxy`,
    );
  }
  if (state.seen.has(value)) {
    fail(
      'application_origin_authority_shape_invalid',
      `${field} contains a cycle`,
    );
  }
  const isArray = Array.isArray(value);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== (isArray ? Array.prototype : Object.prototype)
    || isArray && value.length > MAX_CANONICAL_NODES) {
    fail(
      'application_origin_authority_shape_invalid',
      `${field} contains a non-plain value`,
    );
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length > MAX_CANONICAL_NODES + (isArray ? 1 : 0)) {
    fail(
      'application_origin_authority_graph_bounds_exceeded',
      `${field} exceeds its fixed structural bounds`,
    );
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  state.seen.add(value);
  try {
    for (const key of keys) {
      if (isArray && key === 'length') continue;
      const descriptor = descriptors[key];
      if (typeof key !== 'string' || !descriptor
        || typeof descriptor.get === 'function' || typeof descriptor.set === 'function'
        || descriptor.enumerable !== true) {
        fail(
          'application_origin_authority_shape_invalid',
          `${field} contains a hidden, symbolic, or executable property`,
        );
      }
      rejectProxyOrAccessorTree(descriptor.value, field, state, depth + 1);
    }
  } finally {
    state.seen.delete(value);
  }
}

function preflightBoundedCanonical(value, field) {
  rejectProxyOrAccessorTree(value, field);
  try {
    canonicalJson(value, {
      maxDepth: 8,
      maxNodes: MAX_CANONICAL_NODES,
      maxBytes: MAX_GRAPH_BYTES,
    });
  } catch (error) {
    const boundCodes = new Set([
      'canonical_byte_budget',
      'canonical_depth_budget',
      'canonical_node_budget',
    ]);
    if (error instanceof CanonicalJsonError && boundCodes.has(error.code)) {
      fail(
        'application_origin_authority_graph_bounds_exceeded',
        `${field} exceeds its fixed canonical bounds`,
      );
    }
    fail(
      'application_origin_authority_shape_invalid',
      `${field} is not strict canonical data`,
    );
  }
}

function numericLoopbackHostname(hostname) {
  const value = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1) : hostname;
  return value === '127.0.0.1' || value === '::1';
}

function checkedOrigin(value, { allowLoopbackHttp, field }) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_ORIGIN_BYTES) {
    fail('application_origin_authority_origin_invalid', `${field} is invalid or too large`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail('application_origin_authority_origin_invalid', `${field} is invalid`);
  }
  if (parsed.origin !== value || parsed.origin === 'null'
    || parsed.username || parsed.password || parsed.pathname !== '/'
    || parsed.search || parsed.hash
    || (parsed.protocol !== 'https:'
      && !(allowLoopbackHttp === true && parsed.protocol === 'http:'
        && numericLoopbackHostname(parsed.hostname)))) {
    fail(
      'application_origin_authority_origin_invalid',
      `${field} must be one canonical HTTPS origin or explicit numeric-loopback conformance origin`,
    );
  }
  return parsed.origin;
}

function domainDigest(domain, value) {
  return sha256(Buffer.concat([domain, Buffer.from(canonicalJson(value), 'utf8')]));
}

function projectedLegacyP1OriginAuthorityBindingSha256(applicationEntryOrigin) {
  return domainDigest(LEGACY_P1_GRAPH_DOMAIN, {
    schema: 'apc-origin-authority-graph.v1',
    nodes: [{ origin: applicationEntryOrigin, roles: [APPLICATION_ENTRY] }],
    edges: [],
  });
}

function checkedClaim(value, { role = null, edgeKind = null, field }) {
  exactPlainObject(value, role === null ? SOURCE_CLAIM_KEYS : ROLE_CLAIM_KEYS, field);
  const claimClass = value.claimClass;
  if (!KNOWN_CLAIM_CLASSES.has(claimClass)
    || typeof value.sourceSchema !== 'string'
    || Buffer.byteLength(value.sourceSchema, 'utf8') > MAX_SOURCE_SCHEMA_BYTES
    || !SOURCE_SCHEMA.test(value.sourceSchema)
    || !SHA256_HEX.test(value.sourceSha256 ?? '')
    || value.sourceSha256 === '0'.repeat(64)
    || role !== null && (value.role !== role || !ROLE_CLAIMS[role]?.has(claimClass))
    || edgeKind !== null && !EDGE_CLAIMS[edgeKind]?.has(claimClass)) {
    fail(
      'application_origin_authority_claim_invalid',
      `${field} is not an admissible value-free claim reference`,
    );
  }
  return role === null
    ? { claimClass, sourceSchema: value.sourceSchema, sourceSha256: value.sourceSha256 }
    : {
      role,
      claimClass,
      sourceSchema: value.sourceSchema,
      sourceSha256: value.sourceSha256,
    };
}

function checkedNode(value, options) {
  exactPlainObject(value, NODE_KEYS, 'origin topology node');
  const origin = checkedOrigin(value.origin, { ...options, field: 'node origin' });
  const roles = exactDenseArray(value.roles, 'node roles', {
    minimum: 1,
    maximum: KNOWN_ROLES.size,
  });
  const roleClaims = exactDenseArray(value.roleClaims, 'node role claims', {
    minimum: roles.length,
    maximum: roles.length,
  });
  if (roles.some(role => !KNOWN_ROLES.has(role))
    || new Set(roles).size !== roles.length
    || canonicalJson(roles) !== canonicalJson([...roles].sort(compareAscii))) {
    fail(
      'application_origin_authority_role_invalid',
      'node roles must be unique, known, and canonically ordered',
    );
  }
  return {
    origin,
    roles: [...roles],
    roleClaims: roles.map((role, index) => {
      if (roleClaims[index]?.role !== role) {
        fail(
          'application_origin_authority_claim_invalid',
          'node role claims must be canonically paired with every role',
        );
      }
      return checkedClaim(roleClaims[index], {
        role,
        field: `node role claim ${role}`,
      });
    }),
  };
}

function edgeCore(value, options) {
  const kind = value.kind;
  if (!KNOWN_EDGE_KINDS.has(kind) || !KNOWN_ROLES.has(value.fromRole)
    || !KNOWN_ROLES.has(value.toRole)
    || !KNOWN_TRANSPORT_CLASSES.has(value.transportClass)
    || value.transportClass !== EDGE_TRANSPORT_CLASS[kind]
    || !EDGE_ROLE_MATRIX[kind]?.from.has(value.fromRole)
    || !EDGE_ROLE_MATRIX[kind]?.to.has(value.toRole)) {
    fail(
      'application_origin_authority_edge_invalid',
      'edge kind, role direction, or topology transport class is invalid',
    );
  }
  const fromOrigin = checkedOrigin(value.fromOrigin, { ...options, field: 'edge fromOrigin' });
  const toOrigin = checkedOrigin(value.toOrigin, { ...options, field: 'edge toOrigin' });
  if (fromOrigin === toOrigin && value.fromRole === value.toRole) {
    fail(
      'application_origin_authority_edge_invalid',
      'an edge cannot point from one role state to itself',
    );
  }
  return {
    fromOrigin,
    fromRole: value.fromRole,
    kind,
    toOrigin,
    toRole: value.toRole,
    transportClass: value.transportClass,
    sourceClaim: checkedClaim(value.sourceClaim, {
      edgeKind: kind,
      field: `edge ${kind} source claim`,
    }),
  };
}

function checkedEdge(value, options) {
  exactPlainObject(value, EDGE_KEYS, 'origin topology edge');
  const core = edgeCore(value, options);
  const digest = domainDigest(EDGE_DOMAIN, core);
  if (!SHA256_HEX.test(value.edgeSha256 ?? '') || value.edgeSha256 !== digest) {
    fail(
      'application_origin_authority_edge_digest_mismatch',
      'origin topology edge digest is stale or forged',
    );
  }
  return { ...core, edgeSha256: digest };
}

function semanticEdgeKey(edge) {
  return canonicalJson([
    edge.fromOrigin,
    edge.fromRole,
    edge.kind,
    edge.toOrigin,
    edge.toRole,
    edge.transportClass,
  ]);
}

function graphCore(value, expectedLoopback = null) {
  exactPlainObject(value, GRAPH_KEYS, 'application origin graph candidate');
  preflightBoundedCanonical(value, 'application origin graph candidate');
  if (value.schema !== APPLICATION_ORIGIN_AUTHORITY_GRAPH_CANDIDATE_SCHEMA
    || value.status !== 'compiled_dormant'
    || typeof value.allowLoopbackHttp !== 'boolean'
    || expectedLoopback !== null && value.allowLoopbackHttp !== expectedLoopback
    || value.authority !== false || value.dispatchAuthority !== false
    || value.transportLeaseAuthority !== false || value.runtimeEnabled !== false
    || value.provenanceAuthority !== false || value.p1SessionAuthority !== false
    || !SHA256_HEX.test(value.projectedLegacyP1OriginAuthorityBindingSha256 ?? '')
    || !SHA256_HEX.test(value.graphSha256 ?? '')) {
    fail(
      'application_origin_authority_graph_invalid',
      'origin topology candidate schema or mandatory false gates are invalid',
    );
  }
  const options = { allowLoopbackHttp: value.allowLoopbackHttp };
  const applicationEntryOrigin = checkedOrigin(value.applicationEntryOrigin, {
    ...options,
    field: 'application entry origin',
  });
  if (value.projectedLegacyP1OriginAuthorityBindingSha256
    !== projectedLegacyP1OriginAuthorityBindingSha256(applicationEntryOrigin)) {
    fail(
      'application_origin_authority_p1_projection_mismatch',
      'origin topology candidate has an invalid projection of the legacy P1 entry graph',
    );
  }
  const nodes = exactDenseArray(value.nodes, 'origin topology nodes', {
    minimum: 1,
    maximum: MAX_NODES,
  }).map(node => checkedNode(node, options));
  if (new Set(nodes.map(node => node.origin)).size !== nodes.length
    || canonicalJson(nodes.map(node => node.origin))
      !== canonicalJson(nodes.map(node => node.origin).sort(compareAscii))) {
    fail(
      'application_origin_authority_node_collision',
      'origin topology nodes collide or are not canonically ordered',
    );
  }
  const entryAssignments = nodes.flatMap(node => node.roles
    .filter(role => role === APPLICATION_ENTRY)
    .map(() => node.origin));
  if (entryAssignments.length !== 1 || entryAssignments[0] !== applicationEntryOrigin) {
    fail(
      'application_origin_authority_entry_invalid',
      'origin topology requires exactly one application_entry role at the projected P1 origin',
    );
  }
  const rolesByOrigin = new Map(nodes.map(node => [node.origin, new Set(node.roles)]));
  const edges = exactDenseArray(value.edges, 'origin topology edges', {
    minimum: 0,
    maximum: MAX_EDGES,
  }).map(edge => checkedEdge(edge, options));
  for (const edge of edges) {
    if (!rolesByOrigin.get(edge.fromOrigin)?.has(edge.fromRole)
      || !rolesByOrigin.get(edge.toOrigin)?.has(edge.toRole)) {
      fail(
        'application_origin_authority_role_substitution_refused',
        'edge endpoint role is absent from its exact origin node',
      );
    }
  }
  const semanticKeys = edges.map(semanticEdgeKey);
  if (new Set(semanticKeys).size !== semanticKeys.length
    || canonicalJson(semanticKeys) !== canonicalJson([...semanticKeys].sort(compareAscii))) {
    fail(
      'application_origin_authority_edge_collision',
      'semantic origin edges collide or are not canonically ordered',
    );
  }
  const reachedRoles = new Set([canonicalJson([applicationEntryOrigin, APPLICATION_ENTRY])]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of edges) {
      const from = canonicalJson([edge.fromOrigin, edge.fromRole]);
      const to = canonicalJson([edge.toOrigin, edge.toRole]);
      if (reachedRoles.has(from) && !reachedRoles.has(to)) {
        reachedRoles.add(to);
        changed = true;
      }
    }
  }
  const declaredRoles = nodes.flatMap(node => node.roles
    .map(role => canonicalJson([node.origin, role])));
  if (declaredRoles.some(role => !reachedRoles.has(role))) {
    fail(
      'application_origin_authority_graph_disconnected',
      'every declared origin role must be reachable from the P1 application entry role',
    );
  }
  const core = {
    schema: APPLICATION_ORIGIN_AUTHORITY_GRAPH_CANDIDATE_SCHEMA,
    status: 'compiled_dormant',
    applicationEntryOrigin,
    allowLoopbackHttp: value.allowLoopbackHttp,
    projectedLegacyP1OriginAuthorityBindingSha256:
      value.projectedLegacyP1OriginAuthorityBindingSha256,
    nodes,
    edges,
    authority: false,
    dispatchAuthority: false,
    transportLeaseAuthority: false,
    runtimeEnabled: false,
    provenanceAuthority: false,
    p1SessionAuthority: false,
  };
  try {
    canonicalJson(core, {
      maxDepth: 8,
      maxNodes: MAX_CANONICAL_NODES,
      maxBytes: MAX_GRAPH_BYTES,
    });
  } catch {
    fail(
      'application_origin_authority_graph_bounds_exceeded',
      'origin topology candidate exceeds its fixed canonical bounds',
    );
  }
  return core;
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function checkedValidationOptions(options) {
  if (!options || typeof options !== 'object' || utilTypes.isProxy(options)
    || Array.isArray(options) || Object.getPrototypeOf(options) !== Object.prototype) {
    fail(
      'application_origin_authority_shape_invalid',
      'origin topology validation options must be one plain object',
    );
  }
  const ownKeys = Reflect.ownKeys(options);
  const expectedKeys = ownKeys.length === 1 && ownKeys[0] === 'allowLoopbackHttp'
    ? ['allowLoopbackHttp'] : [];
  exactPlainObject(options, expectedKeys, 'origin topology validation options');
  const allowLoopbackHttp = expectedKeys.length === 0 ? null : options.allowLoopbackHttp;
  if (allowLoopbackHttp !== null && typeof allowLoopbackHttp !== 'boolean') {
    fail(
      'application_origin_authority_graph_invalid',
      'expected loopback policy must be boolean or absent',
    );
  }
  return allowLoopbackHttp;
}

export function validateApplicationOriginAuthorityGraphCandidate(
  value,
  options = {},
) {
  const allowLoopbackHttp = checkedValidationOptions(options);
  const core = graphCore(value, allowLoopbackHttp);
  const digest = domainDigest(GRAPH_DOMAIN, core);
  if (value.graphSha256 !== digest) {
    fail(
      'application_origin_authority_graph_digest_mismatch',
      'origin topology candidate digest is stale or forged',
    );
  }
  return deepFreeze(JSON.parse(canonicalJson({ ...core, graphSha256: digest })));
}

export function applicationOriginAuthorityGraphCandidateSha256(value, options = {}) {
  return validateApplicationOriginAuthorityGraphCandidate(value, options).graphSha256;
}

function compileInputNode(value, options) {
  exactPlainObject(value, INPUT_NODE_KEYS, 'candidate input node');
  const origin = checkedOrigin(value.origin, { ...options, field: 'candidate node origin' });
  const rolesInput = exactDenseArray(value.roles, 'candidate node roles', {
    minimum: 1,
    maximum: KNOWN_ROLES.size,
  });
  if (rolesInput.some(role => !KNOWN_ROLES.has(role))
    || new Set(rolesInput).size !== rolesInput.length) {
    fail('application_origin_authority_role_invalid', 'candidate node roles are invalid');
  }
  const roles = [...rolesInput].sort(compareAscii);
  const claimInput = exactDenseArray(value.roleClaims, 'candidate node role claims', {
    minimum: roles.length,
    maximum: roles.length,
  });
  const claimsByRole = new Map();
  for (const claim of claimInput) {
    exactPlainObject(claim, ROLE_CLAIM_KEYS, 'candidate role claim');
    if (claimsByRole.has(claim.role)) {
      fail('application_origin_authority_claim_invalid', 'candidate role claims collide');
    }
    claimsByRole.set(claim.role, claim);
  }
  return {
    origin,
    roles,
    roleClaims: roles.map(role => checkedClaim(claimsByRole.get(role), {
      role,
      field: `candidate role claim ${role}`,
    })),
  };
}

function compileInputEdge(value, options) {
  exactPlainObject(value, INPUT_EDGE_KEYS, 'candidate input edge');
  const core = edgeCore(value, options);
  return { ...core, edgeSha256: domainDigest(EDGE_DOMAIN, core) };
}

export function compileApplicationOriginAuthorityGraphCandidate(input = {}) {
  exactPlainObject(input, COMPILE_KEYS, 'application origin candidate compiler input');
  preflightBoundedCanonical(input, 'application origin candidate compiler input');
  if (typeof input.allowLoopbackHttp !== 'boolean') {
    fail(
      'application_origin_authority_compile_input_invalid',
      'candidate compiler requires one explicit loopback policy',
    );
  }
  const options = { allowLoopbackHttp: input.allowLoopbackHttp };
  const applicationEntryOrigin = checkedOrigin(input.applicationEntryOrigin, {
    ...options,
    field: 'candidate application entry origin',
  });
  const nodes = exactDenseArray(input.nodes, 'candidate input nodes', {
    minimum: 1,
    maximum: MAX_NODES,
  }).map(node => compileInputNode(node, options))
    .sort((left, right) => compareAscii(left.origin, right.origin));
  const edges = exactDenseArray(input.edges, 'candidate input edges', {
    minimum: 0,
    maximum: MAX_EDGES,
  }).map(edge => compileInputEdge(edge, options))
    .sort((left, right) => compareAscii(semanticEdgeKey(left), semanticEdgeKey(right)));
  const core = {
    schema: APPLICATION_ORIGIN_AUTHORITY_GRAPH_CANDIDATE_SCHEMA,
    status: 'compiled_dormant',
    applicationEntryOrigin,
    allowLoopbackHttp: input.allowLoopbackHttp,
    projectedLegacyP1OriginAuthorityBindingSha256:
      projectedLegacyP1OriginAuthorityBindingSha256(applicationEntryOrigin),
    nodes,
    edges,
    authority: false,
    dispatchAuthority: false,
    transportLeaseAuthority: false,
    runtimeEnabled: false,
    provenanceAuthority: false,
    p1SessionAuthority: false,
  };
  return validateApplicationOriginAuthorityGraphCandidate({
    ...core,
    graphSha256: domainDigest(GRAPH_DOMAIN, core),
  });
}

export function compileSingleOriginApplicationAuthorityGraphCandidate(input = {}) {
  exactPlainObject(input, SINGLE_KEYS, 'single-origin candidate compiler input');
  return compileApplicationOriginAuthorityGraphCandidate({
    applicationEntryOrigin: input.applicationEntryOrigin,
    allowLoopbackHttp: input.allowLoopbackHttp,
    nodes: [{
      origin: input.applicationEntryOrigin,
      roles: [APPLICATION_ENTRY],
      roleClaims: [{
        role: APPLICATION_ENTRY,
        claimClass:
          APPLICATION_ORIGIN_AUTHORITY_CLAIM_CLASSES.AUTHENTICATED_APPLICATION_FAMILY,
        sourceSchema: input.sourceSchema,
        sourceSha256: input.sourceSha256,
      }],
    }],
    edges: [],
  });
}

export function assertApplicationOriginAuthorityGraphExecutable(graph, options = {}) {
  validateApplicationOriginAuthorityGraphCandidate(graph, options);
  fail(
    'application_origin_authority_activation_gates_incomplete',
    'dormant P2 topology requires admitted broker custody, authenticated durable authority storage, multiprocess CAS/crash closure, durable owner nonreuse, fixed installed resume grammar, owner/coordinator OS-process restart, external high-water inventory, the separately decided retained-witness policy, and a scoped one-use carrier lease before execution',
  );
}
