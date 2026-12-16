import {
  createHash,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import { TextDecoder } from 'node:util';

import {
  AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS,
  AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS,
  AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
  authenticatedSessionAuthorityAnchorSha256,
  validateAuthenticatedSessionAuthorityAnchor,
} from './authenticated-session-authority-head.mjs';
import { canonicalJson } from './canonical-json.mjs';

/**
 * Fixed provider-off wire contract for the future installed custody broker.
 *
 * Stable public exports are the `DEVICE_AUTHORITY_CUSTODY_*` constants,
 * `DeviceAuthorityCustodyProtocolError`, and every named
 * `*DeviceAuthorityCustody*` helper below. The module deliberately exposes no
 * transport, filesystem, credential-provider, raw-root, or engine integration.
 * The challenge digest proves exact connection/request binding only; the
 * provider-off handshake explicitly refuses to describe it as production
 * client authentication.
 *
 * Creation interfaces are intentionally object-based: `create...Request`
 * accepts the envelope fields plus optional `brokerChallengeSha256`;
 * `create...Response` accepts
 * `{request,status,result,error,actorContextSha256}` (the actor context is
 * required for non-handshake success validation);
 * `create...Record` accepts the exact record body; and `create...Receipt`
 * accepts mutation identity/input plus either the exact result projections or
 * `{record}` from which they are derived. Response validation always receives
 * `{request}` so an operation-specific result cannot be detached or replayed.
 */

export const DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID =
  'apc.authenticated-session-authority-custody.v1';
export const DEVICE_AUTHORITY_CUSTODY_REQUEST_SCHEMA =
  'apc-device-authority-custody-request.v1';
export const DEVICE_AUTHORITY_CUSTODY_RESPONSE_SCHEMA =
  'apc-device-authority-custody-response.v1';
export const DEVICE_AUTHORITY_CUSTODY_RECORD_SCHEMA =
  'apc-device-authority-custody-record.v1';
export const DEVICE_AUTHORITY_CUSTODY_MUTATION_RECEIPT_SCHEMA =
  'apc-device-authority-custody-mutation-receipt.v1';

// The u32 prefix is not counted against the canonical JSON payload budget.
export const DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES = 192 * 1024;

export const DEVICE_AUTHORITY_CUSTODY_OPERATIONS = Object.freeze([
  'handshake',
  'scope.enroll',
  'owner.allocate',
  'owner.burn',
  'scope.read',
  'scope.advance',
  'scope.inventory',
  'scope.recovery.classify',
  'receipt.ack',
]);

export const DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS = Object.freeze([
  'scope.enroll',
  'owner.allocate',
  'owner.burn',
  'scope.advance',
]);

// Receipt acknowledgement does not create an authority record and therefore
// does not use the mutation envelope. It still commits durable state, so a
// transport failure after dispatch must be resolved by replaying the exact
// payload after reconnect rather than by assuming no state change.
export const DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS =
  Object.freeze([
    ...DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS,
    'receipt.ack',
  ]);

// Scope retirement is intentionally not an operation in v1. A caller cannot
// turn policy cleanup into erasure of rollback/non-reuse evidence.
export const DEVICE_AUTHORITY_CUSTODY_UNSUPPORTED_OPERATIONS = Object.freeze([
  'scope.retire',
]);

export const DEVICE_AUTHORITY_CUSTODY_LIMITS = Object.freeze({
  maxFrameBytes: DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES,
  maxRecordBytes: 128 * 1024,
  maxInventoryPageSize: 64,
  maxScopes: 65_536,
  maxReceipts: 262_144,
  maxOwnersPerScope: AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS,
  maxJ2AuthorityRevision: AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS,
  maxRecordRevision: AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS
    + (AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS - 1)
    + (AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS - 1),
});

const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]{1,48})?$/u;
const ERROR_CODE = /^[a-z][a-z0-9_]{0,95}$/u;
const MUTATION_OPERATION_SET = new Set(DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS);
const OPERATION_SET = new Set(DEVICE_AUTHORITY_CUSTODY_OPERATIONS);
const OWNER_DISPOSITIONS = new Set(['active', 'pending', 'retired', 'burned']);
const RECOVERY_CLASSIFICATIONS = new Set([
  'absent',
  'exact',
  'broker_ahead',
  'local_ahead',
  'conflict',
]);
const ERROR_RETRY_CLASSES = new Set([
  'never',
  'after_read',
  'after_reconnect',
]);
const ERROR_STATE_CLASSES = new Set(['unchanged', 'unknown']);
export const DEVICE_AUTHORITY_CUSTODY_PROVIDER_OFF_LIMITATIONS = Object.freeze([
  'provider-off',
  'challenge-binding-is-not-production-client-authentication',
  'no-private-root-material-in-apc',
  'no-provider-traffic',
  'no-scope-retirement',
  'no-production-authorization',
]);

// Fixed wire vocabulary. Implementation diagnostics are never serialized.
export const DEVICE_AUTHORITY_CUSTODY_ERROR_CODES = Object.freeze([
  'corrupt_custody_receipt',
  'corrupt_custody_record',
  'corrupt_custody_store',
  'custody_actor_migration_required',
  'custody_cas_lost',
  'custody_client_substitution_refused',
  'custody_commit_readback_mismatch',
  'custody_commit_state_unknown',
  'custody_enrollment_anchor_invalid',
  'custody_enrollment_predecessor_invalid',
  'custody_failed_safely',
  'custody_handshake_required',
  'custody_inventory_snapshot_invalid',
  'custody_j2_transition_refused',
  'custody_mutation_id_collision',
  'custody_mutation_input_mismatch',
  'custody_owner_activation_refused',
  'custody_owner_allocation_refused',
  'custody_owner_burn_refused',
  'custody_owner_ledger_mismatch',
  'custody_post_commit_readback_unknown',
  'custody_post_commit_state_unknown',
  'custody_protocol_negotiation_failed',
  'custody_receipt_authentication_failed',
  'custody_receipt_capacity_exhausted',
  'custody_receipt_not_found',
  'custody_record_authentication_failed',
  'custody_rollback_state_unknown',
  'custody_scope_exists',
  'custody_scope_inventory_exhausted',
  'custody_security_epoch_rollback',
  'custody_session_proof_refused',
  'custody_setup_required',
  'custody_state_unknown',
  'custody_store_busy',
  'device_authority_custody_anchor_invalid',
  'device_authority_custody_frame_invalid',
  'device_authority_custody_frame_timeout',
  'device_authority_custody_frame_too_large',
  'device_authority_custody_mutation_digest_mismatch',
  'device_authority_custody_owner_history_invalid',
  'device_authority_custody_receipt_invalid',
  'device_authority_custody_record_invalid',
  'device_authority_custody_record_projection_invalid',
  'device_authority_custody_record_revision_invalid',
  'device_authority_custody_record_selector_invalid',
  'device_authority_custody_shape_invalid',
  'device_authority_custody_value_invalid',
  'invalid_custody_store_context',
  'stale_custody_selector',
  'unsafe_custody_store_owner',
  'unsafe_custody_store_path',
  'unsafe_custody_store_permissions',
  'unsupported_custody_operation',
  'unsupported_custody_store_journal',
  'unsupported_custody_store_schema',
]);

const UNKNOWN_STATE_ERROR_CODES = Object.freeze([
  'custody_commit_readback_mismatch',
  'custody_commit_state_unknown',
  'custody_post_commit_readback_unknown',
  'custody_post_commit_state_unknown',
  'custody_rollback_state_unknown',
  'custody_state_unknown',
]);

const FRAME_MAX_DEPTH = 16;
const FRAME_MAX_NODES = 8_192;
const RECORD_MAX_DEPTH = 14;
const RECORD_MAX_NODES = 4_096;
// `installationId` is the stable admitted installation identity;
// `instanceId` is fresh for one client process. UUID syntax alone cannot prove
// either claim, so the broker admission layer must verify those semantics.
const CLIENT_KEYS = Object.freeze([
  'name',
  'version',
  'installationId',
  'instanceId',
  'actorContextSha256',
]);
const REQUEST_KEYS = Object.freeze([
  'schema',
  'protocol',
  'sessionId',
  'counter',
  'requestId',
  'operation',
  'mutationId',
  'inputSha256',
  'payload',
  'clientProofSha256',
]);
const RESPONSE_KEYS = Object.freeze([
  'schema',
  'protocol',
  'sessionId',
  'counter',
  'requestId',
  'operation',
  'status',
  'result',
  'error',
]);
const RECORD_BODY_KEYS = Object.freeze([
  'protocol',
  'protocolContractSha256',
  'providerOff',
  'providerClass',
  'productionReady',
  'realOriginAllowed',
  'actorContextSha256',
  'scope',
  'scopeSha256',
  'lifecycle',
  'recordRevision',
  'previousRecordSelectorSha256',
  'custodySecurityEpoch',
  'ownerSerial',
  'activeOwnerSerial',
  'pendingOwnerSerial',
  'innerAuthorityRevision',
  'previousInnerAnchorSha256',
  'innerAnchorSha256',
  'innerOwnerGenerationSha256',
  'innerKeyIdSha256',
  'issuedOwners',
  'innerAnchor',
]);

const PROOF_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-CONNECTION-PROOF-SHA256-V1\0',
  'utf8',
);
const INPUT_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-MUTATION-INPUT-SHA256-V1\0',
  'utf8',
);
const SCOPE_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-SCOPE-SHA256-V1\0',
  'utf8',
);
const RECORD_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-RECORD-SHA256-V1\0',
  'utf8',
);
const RECEIPT_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-RECEIPT-SHA256-V1\0',
  'utf8',
);
const CONTRACT_DOMAIN = Buffer.from(
  'APC-DEVICE-AUTHORITY-CUSTODY-PROTOCOL-CONTRACT-SHA256-V1\0',
  'utf8',
);

export class DeviceAuthorityCustodyProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeviceAuthorityCustodyProtocolError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new DeviceAuthorityCustodyProtocolError(code, message);
}

function checkedCanonical(value, field, {
  maxDepth = FRAME_MAX_DEPTH,
  maxNodes = FRAME_MAX_NODES,
  maxBytes = DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES,
} = {}) {
  try {
    return canonicalJson(value, { maxDepth, maxNodes, maxBytes });
  } catch (error) {
    fail(
      'device_authority_custody_shape_invalid',
      `${field} is not bounded canonical JSON: ${error?.message ?? 'invalid value'}`,
    );
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('device_authority_custody_shape_invalid', `${field} is not an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (actual.length !== wanted.length
    || actual.some((key, index) => key !== wanted[index])) {
    fail(
      'device_authority_custody_shape_invalid',
      `${field} does not have the fixed v1 shape`,
    );
  }
  return value;
}

function clone(value) {
  return JSON.parse(canonicalJson(value));
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

function frozenClone(value) {
  return deepFreeze(clone(value));
}

function u32be(value) {
  const result = Buffer.alloc(4);
  result.writeUInt32BE(value, 0);
  return result;
}

function bytesForHashPart(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  return Buffer.from(canonicalJson(value), 'utf8');
}

function domainSha256(domain, ...parts) {
  const hash = createHash('sha256').update(domain);
  for (const value of parts) {
    const bytes = bytesForHashPart(value);
    hash.update(u32be(bytes.length)).update(bytes);
  }
  return hash.digest('hex');
}

function checkedUuid(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return value;
  if (!UUID.test(value ?? '')) {
    fail('device_authority_custody_value_invalid', `${field} is not a canonical UUID`);
  }
  return value;
}

function checkedDigest(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return value;
  if (!SHA256_HEX.test(value ?? '')) {
    fail('device_authority_custody_value_invalid', `${field} is not SHA-256`);
  }
  return value;
}

function checkedPositiveInteger(value, field, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    fail('device_authority_custody_value_invalid', `${field} is outside its fixed bound`);
  }
  return value;
}

function checkedNonnegativeInteger(value, field, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) {
    fail('device_authority_custody_value_invalid', `${field} is outside its fixed bound`);
  }
  return value;
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function assertFixedArray(value, expected, field) {
  if (!Array.isArray(value)
    || value.length !== expected.length
    || value.some((item, index) => item !== expected[index])) {
    fail('device_authority_custody_value_invalid', `${field} is not the fixed v1 list`);
  }
}

export const DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT = deepFreeze({
  contractSchema: 'apc-device-authority-custody-semantic-contract.v1',
  protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
  requestSchema: DEVICE_AUTHORITY_CUSTODY_REQUEST_SCHEMA,
  responseSchema: DEVICE_AUTHORITY_CUSTODY_RESPONSE_SCHEMA,
  recordSchema: DEVICE_AUTHORITY_CUSTODY_RECORD_SCHEMA,
  receiptSchema: DEVICE_AUTHORITY_CUSTODY_MUTATION_RECEIPT_SCHEMA,
  j2AnchorSchema: AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
  operations: DEVICE_AUTHORITY_CUSTODY_OPERATIONS,
  mutationOperations: DEVICE_AUTHORITY_CUSTODY_MUTATION_OPERATIONS,
  replayableStateChangeOperations:
    DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS,
  unsupportedOperations: DEVICE_AUTHORITY_CUSTODY_UNSUPPORTED_OPERATIONS,
  limits: DEVICE_AUTHORITY_CUSTODY_LIMITS,
  limitations: DEVICE_AUTHORITY_CUSTODY_PROVIDER_OFF_LIMITATIONS,
  wireErrors: DEVICE_AUTHORITY_CUSTODY_ERROR_CODES,
  errorSettlement: {
    unknownAfterReconnect: UNKNOWN_STATE_ERROR_CODES,
    unchangedAfterReconnect: ['custody_store_busy'],
    unchangedAfterRead: ['stale_custody_selector'],
    allOthers: 'unchanged_never',
  },
  canonicalization: {
    profile: 'rfc8785-jcs-strict-i-json-no-negative-zero.v1',
    encoding: 'utf8',
    exactKeys: true,
    unknownKeys: 'refuse',
  },
  framing: {
    prefix: 'u32be-canonical-json-byte-length',
    maximumFramesPerSession: 2,
    trailingBytes: 'refuse',
    maximumDepth: FRAME_MAX_DEPTH,
    maximumNodes: FRAME_MAX_NODES,
  },
  recordBounds: {
    maximumDepth: RECORD_MAX_DEPTH,
    maximumNodes: RECORD_MAX_NODES,
  },
  hashing: {
    algorithm: 'sha256',
    composition: 'domain-then-u32be-length-prefixed-parts',
    domainsHex: {
      connectionProof: PROOF_DOMAIN.toString('hex'),
      mutationInput: INPUT_DOMAIN.toString('hex'),
      scope: SCOPE_DOMAIN.toString('hex'),
      record: RECORD_DOMAIN.toString('hex'),
      receipt: RECEIPT_DOMAIN.toString('hex'),
      contract: CONTRACT_DOMAIN.toString('hex'),
    },
  },
  envelopeKeys: {
    request: REQUEST_KEYS,
    response: RESPONSE_KEYS,
    handshakeClient: CLIENT_KEYS,
    recordBody: RECORD_BODY_KEYS,
    record: ['schema', 'currentSelectorSha256', 'body'],
    receipt: [
      'schema', 'protocol', 'providerOff', 'providerClass', 'productionReady',
      'realOriginAllowed', 'mutationId', 'operation', 'inputSha256', 'outcome',
      'scope', 'scopeSha256', 'lifecycle', 'recordRevision',
      'previousRecordSelectorSha256', 'currentRecordSelectorSha256',
      'innerAuthorityRevision', 'innerAnchorSha256',
    ],
    error: ['code', 'retryClass', 'state', 'currentSelectorSha256'],
  },
  nestedKeys: {
    handshakeClaimedClient: [
      'installationId', 'instanceId', 'actorContextSha256', 'assurance',
    ],
    handshakeAuthority: [
      'mode', 'providerClass', 'productionReady', 'realOriginAllowed',
      'privateValueUse', 'rootConfidentiality', 'sameUidIsolation',
      'rawRootExposedToApc', 'scopeRetirement', 'clientAuthentication',
      'trustedArtifactMeasurement', 'authenticatedPeer', 'brokerSupervisedLaunch',
      'administratorOwnedInstall', 'nativeShimAdmission', 'oneUseScopedCapabilities',
      'privateRoot', 'rootApiExportAllowed',
    ],
    uninitializedStore: [
      'initialized', 'privateRoot', 'rootApiExportAllowed', 'rootConfidentiality',
      'rootNonExportable', 'productionReady', 'sameUidIsolation',
      'realOriginAllowed', 'privateValueUse', 'retirementAllowed',
    ],
    initializedStore: [
      'initialized', 'schemaVersion', 'installationId', 'providerMode',
      'custodySecurityEpoch', 'syntheticTagContextSha256',
      'syntheticTagAuthenticity', 'privateRoot', 'rootApiExportAllowed',
      'rootConfidentiality', 'rootNonExportable', 'productionReady',
      'sameUidIsolation', 'realOriginAllowed', 'privateValueUse',
      'retirementAllowed',
    ],
    inventoryEntry: [
      'serial', 'scope', 'scopeSha256', 'currentSelectorSha256',
      'recordRevision', 'innerAuthorityRevision', 'custodySecurityEpoch',
      'lifecycle', 'pendingOwner',
    ],
    issuedOwner: ['serial', 'ownerGenerationSha256', 'disposition'],
  },
  operationPayloadKeys: {
    handshake: ['supportedProtocols', 'client'],
    'scope.enroll': ['scope', 'expectedSelectorSha256', 'anchor'],
    'owner.allocate': ['scope', 'expectedSelectorSha256', 'ownerGenerationSha256'],
    'owner.burn': [
      'scope', 'expectedSelectorSha256', 'ownerSerial', 'ownerGenerationSha256',
    ],
    'scope.read': ['scope'],
    'scope.advance': ['scope', 'expectedSelectorSha256', 'anchor'],
    'scope.inventory': ['afterScope', 'limit', 'snapshotMaxSerial'],
    'scope.recovery.classify': ['scope', 'expectedSelectorSha256'],
    'receipt.ack': ['mutationId', 'inputSha256'],
  },
  resultKeys: {
    handshake: [
      'schema', 'selectedProtocol', 'sessionId', 'brokerChallengeSha256',
      'protocolContractSha256', 'claimedClient', 'store', 'limits', 'operations',
      'unsupportedOperations', 'authority', 'limitations',
    ],
    mutation: ['schema', 'receipt'],
    read: ['schema', 'scope', 'found', 'currentSelectorSha256', 'record'],
    inventory: ['schema', 'snapshotMaxSerial', 'entries', 'nextAfterScope'],
    recovery: [
      'schema', 'scope', 'scopeSha256', 'classification',
      'currentSelectorSha256', 'recordRevision', 'quarantineRequired',
      'automaticRepair', 'retirementAllowed',
    ],
    receiptAck: ['schema', 'mutationId', 'inputSha256', 'status'],
  },
  resultSchemas: {
    handshake: 'apc-device-authority-custody-handshake.v1',
    mutation: 'apc-device-authority-custody-mutation-result.v1',
    read: 'apc-device-authority-custody-scope-read.v1',
    inventory: 'apc-device-authority-custody-scope-inventory.v1',
    recovery: 'apc-device-authority-custody-recovery-classification.v1',
    receiptAck: 'apc-device-authority-custody-receipt-ack.v1',
  },
  fixedEnums: {
    ownerDisposition: [...OWNER_DISPOSITIONS].sort(),
    recoveryClassification: [...RECOVERY_CLASSIFICATIONS].sort(),
    errorRetryClass: [...ERROR_RETRY_CLASSES].sort(),
    errorState: [...ERROR_STATE_CLASSES].sort(),
    receiptAckStatus: ['acknowledged', 'already_acknowledged'],
  },
  providerOffHandshakeAuthority: {
    mode: 'provider_off_custody_conformance',
    providerClass: 'synthetic_local_test',
    productionReady: false,
    realOriginAllowed: false,
    privateValueUse: false,
    rootConfidentiality: false,
    sameUidIsolation: false,
    rawRootExposedToApc: false,
    scopeRetirement: 'unsupported',
    clientAuthentication: 'challenge_digest_binding_only',
    trustedArtifactMeasurement: false,
    authenticatedPeer: false,
    brokerSupervisedLaunch: false,
    administratorOwnedInstall: false,
    nativeShimAdmission: false,
    oneUseScopedCapabilities: false,
    privateRoot: false,
    rootApiExportAllowed: false,
  },
  semanticDependencies: {
    j2AuthorityHead: 'p1-authenticated-session-authority-head-v2',
    j2AnchorSchema: AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
  },
  invariants: [
    'mutations-are-expected-selector-adjacent',
    'mutation-id-replay-is-exact-and-permanent',
    'receipt-acknowledgement-is-exactly-replayable-after-ambiguous-delivery',
    'enroll-and-advance-receipts-bind-supplied-anchor-digest-and-revision',
    'scope-inventory-is-stable-bounded-and-strictly-sorted',
    'owner-serial-and-burn-history-never-reuse',
    'scope-retirement-delete-and-recreate-are-unsupported',
    'unknown-state-errors-require-reconnect-exact-replay-and-null-selector',
    'every-scoped-success-result-binds-the-negotiated-actor-context',
  ],
  providerOff: true,
  providerClass: 'synthetic_local_test',
  productionReady: false,
  realOriginAllowed: false,
});

// This digest commits the canonical semantic ABI descriptor, not mutable
// implementation bytes. Release/admission manifests separately bind exact
// native/package artifacts. Formatting-only source edits therefore do not
// invalidate durable v1 records, while a semantic change requires changing
// this descriptor (or a new protocol version).
export const DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256 = domainSha256(
  CONTRACT_DOMAIN,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT,
);

function checkedClient(client) {
  exactKeys(client, CLIENT_KEYS, 'handshake client');
  if (client.name !== 'apc'
    || !VERSION.test(client.version ?? '')
    || Buffer.byteLength(client.version ?? '', 'utf8') > 64) {
    fail('device_authority_custody_client_invalid', 'handshake client is invalid');
  }
  checkedUuid(client.installationId, 'client installation identity');
  checkedUuid(client.instanceId, 'client instance identity');
  checkedDigest(client.actorContextSha256, 'client actor-context digest');
  return client;
}

function checkedAnchor(anchor, scope, field) {
  let checked;
  try {
    checked = validateAuthenticatedSessionAuthorityAnchor(anchor);
  } catch {
    fail(
      'device_authority_custody_anchor_invalid',
      `${field} is not a valid full J2 authority anchor`,
    );
  }
  if (checked.restoreAuthority.scope !== scope) {
    fail(
      'device_authority_custody_anchor_invalid',
      `${field} belongs to a different authority scope`,
    );
  }
  return checked;
}

function validateHandshakePayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys.handshake,
    'handshake payload',
  );
  if (!Array.isArray(payload.supportedProtocols)
    || payload.supportedProtocols.length < 1
    || payload.supportedProtocols.length > 8
    || payload.supportedProtocols.some(protocol => typeof protocol !== 'string'
      || Buffer.byteLength(protocol, 'utf8') > 128)
    || new Set(payload.supportedProtocols).size !== payload.supportedProtocols.length) {
    fail('device_authority_custody_protocol_unsupported', 'handshake protocol list is invalid');
  }
  checkedClient(payload.client);
}

function validateEnrollPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['scope.enroll'],
    'scope enrollment payload',
  );
  const scope = checkedUuid(payload.scope, 'authority scope');
  if (payload.expectedSelectorSha256 !== null) {
    fail(
      'device_authority_custody_value_invalid',
      'initial scope enrollment must assert an absent selector',
    );
  }
  const anchor = checkedAnchor(payload.anchor, scope, 'initial authority anchor');
  if (anchor.restoreAuthority.authorityRevision !== 1
    || anchor.previousAuthorityAnchorSha256 !== null) {
    fail(
      'device_authority_custody_anchor_invalid',
      'initial scope enrollment requires J2 authority revision one',
    );
  }
}

function validateReadPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['scope.read'],
    'scope read payload',
  );
  checkedUuid(payload.scope, 'authority scope');
}

function validateAllocatePayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['owner.allocate'],
    'owner allocation payload',
  );
  checkedUuid(payload.scope, 'authority scope');
  checkedDigest(payload.expectedSelectorSha256, 'expected record selector');
  checkedDigest(payload.ownerGenerationSha256, 'issued owner-generation digest');
}

function validateBurnPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['owner.burn'],
    'owner burn payload',
  );
  checkedUuid(payload.scope, 'authority scope');
  checkedDigest(payload.expectedSelectorSha256, 'expected record selector');
  checkedPositiveInteger(
    payload.ownerSerial,
    'pending owner serial',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope,
  );
  checkedDigest(payload.ownerGenerationSha256, 'pending owner-generation digest');
}

function validateAdvancePayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['scope.advance'],
    'scope advance payload',
  );
  const scope = checkedUuid(payload.scope, 'authority scope');
  checkedDigest(payload.expectedSelectorSha256, 'expected record selector');
  const anchor = checkedAnchor(payload.anchor, scope, 'successor authority anchor');
  if (anchor.restoreAuthority.authorityRevision < 2
    || anchor.previousAuthorityAnchorSha256 === null) {
    fail(
      'device_authority_custody_anchor_invalid',
      'scope advance requires a noninitial J2 authority anchor',
    );
  }
}

function validateInventoryPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['scope.inventory'],
    'scope inventory payload',
  );
  checkedUuid(payload.afterScope, 'scope inventory cursor', { nullable: true });
  checkedPositiveInteger(
    payload.limit,
    'scope inventory page limit',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxInventoryPageSize,
  );
  if (payload.snapshotMaxSerial !== null) {
    checkedNonnegativeInteger(
      payload.snapshotMaxSerial,
      'scope inventory snapshot serial',
      DEVICE_AUTHORITY_CUSTODY_LIMITS.maxScopes,
    );
  }
}

function validateRecoveryPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['scope.recovery.classify'],
    'scope recovery-classification payload',
  );
  checkedUuid(payload.scope, 'authority scope');
  checkedDigest(
    payload.expectedSelectorSha256,
    'expected record selector',
    { nullable: true },
  );
}

function validateReceiptAckPayload(payload) {
  exactKeys(
    payload,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.operationPayloadKeys['receipt.ack'],
    'receipt acknowledgement payload',
  );
  checkedUuid(payload.mutationId, 'acknowledged mutation identity');
  checkedDigest(payload.inputSha256, 'acknowledged mutation input digest');
}

function validateOperationPayload(operation, payload) {
  checkedCanonical(payload, `${operation} payload`, {
    maxDepth: RECORD_MAX_DEPTH,
    maxNodes: RECORD_MAX_NODES,
    maxBytes: DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordBytes,
  });
  if (operation === 'handshake') validateHandshakePayload(payload);
  else if (operation === 'scope.enroll') validateEnrollPayload(payload);
  else if (operation === 'owner.allocate') validateAllocatePayload(payload);
  else if (operation === 'owner.burn') validateBurnPayload(payload);
  else if (operation === 'scope.read') validateReadPayload(payload);
  else if (operation === 'scope.advance') validateAdvancePayload(payload);
  else if (operation === 'scope.inventory') validateInventoryPayload(payload);
  else if (operation === 'scope.recovery.classify') validateRecoveryPayload(payload);
  else if (operation === 'receipt.ack') validateReceiptAckPayload(payload);
  else fail('device_authority_custody_operation_unsupported', 'operation is not in custody v1');
  return payload;
}

export function computeDeviceAuthorityCustodyMutationInputSha256(operation, payload) {
  if (!MUTATION_OPERATION_SET.has(operation)) {
    fail(
      'device_authority_custody_operation_unsupported',
      'mutation input digests are defined only for custody v1 mutators',
    );
  }
  validateOperationPayload(operation, payload);
  return domainSha256(INPUT_DOMAIN, {
    protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    operation,
    payload,
  });
}

function validateRequestShape(request, { allowMissingProof = false } = {}) {
  checkedCanonical(request, 'custody request');
  exactKeys(request, REQUEST_KEYS, 'custody request');
  if (request.schema !== DEVICE_AUTHORITY_CUSTODY_REQUEST_SCHEMA
    || request.protocol !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID
    || !OPERATION_SET.has(request.operation)) {
    fail('device_authority_custody_operation_unsupported', 'request header is unsupported');
  }
  checkedUuid(request.requestId, 'request identity');
  validateOperationPayload(request.operation, request.payload);

  if (request.operation === 'handshake') {
    if (request.sessionId !== null
      || request.counter !== 0
      || request.mutationId !== null
      || request.inputSha256 !== null
      || request.clientProofSha256 !== null) {
      fail(
        'device_authority_custody_session_invalid',
        'handshake must use the unbound counter-zero envelope',
      );
    }
    return request;
  }

  checkedUuid(request.sessionId, 'broker session identity');
  if (request.counter !== 1) {
    fail(
      'device_authority_custody_session_invalid',
      'each authenticated connection permits exactly one counter-one request',
    );
  }
  if (MUTATION_OPERATION_SET.has(request.operation)) {
    checkedUuid(request.mutationId, 'mutation identity');
    checkedDigest(request.inputSha256, 'mutation input digest');
    const expected = computeDeviceAuthorityCustodyMutationInputSha256(
      request.operation,
      request.payload,
    );
    if (request.inputSha256 !== expected) {
      fail(
        'device_authority_custody_mutation_digest_mismatch',
        'mutation input digest does not bind the exact operation payload',
      );
    }
  } else if (request.mutationId !== null || request.inputSha256 !== null) {
    fail(
      'device_authority_custody_session_invalid',
      'nonmutating requests must not carry mutation identity or input digest',
    );
  }
  if (request.clientProofSha256 === null && allowMissingProof) return request;
  checkedDigest(request.clientProofSha256, 'client connection proof');
  return request;
}

export function validateDeviceAuthorityCustodyRequest(request) {
  validateRequestShape(request);
  return frozenClone(request);
}

export function deviceAuthorityCustodyRequestWithoutProof(request) {
  validateRequestShape(request, { allowMissingProof: true });
  if (request.operation === 'handshake') {
    fail(
      'device_authority_custody_session_invalid',
      'the counter-zero handshake has no connection proof',
    );
  }
  const {
    clientProofSha256: ignoredClientProofSha256,
    ...withoutProof
  } = request;
  return frozenClone(withoutProof);
}

export function computeDeviceAuthorityCustodyConnectionProofSha256(
  brokerChallengeSha256,
  request,
) {
  checkedDigest(brokerChallengeSha256, 'broker challenge');
  const withoutProof = deviceAuthorityCustodyRequestWithoutProof(request);
  return domainSha256(
    PROOF_DOMAIN,
    Buffer.from(brokerChallengeSha256, 'hex'),
    withoutProof,
  );
}

export function verifyDeviceAuthorityCustodyConnectionProof(
  brokerChallengeSha256,
  request,
) {
  if (!SHA256_HEX.test(request?.clientProofSha256 ?? '')) return false;
  const expected = computeDeviceAuthorityCustodyConnectionProofSha256(
    brokerChallengeSha256,
    request,
  );
  return timingSafeEqual(
    Buffer.from(expected, 'hex'),
    Buffer.from(request.clientProofSha256, 'hex'),
  );
}

export function createDeviceAuthorityCustodyRequest({
  operation,
  payload,
  sessionId = null,
  counter = operation === 'handshake' ? 0 : 1,
  requestId = randomUUID(),
  mutationId = MUTATION_OPERATION_SET.has(operation) ? randomUUID() : null,
  inputSha256 = MUTATION_OPERATION_SET.has(operation)
    ? computeDeviceAuthorityCustodyMutationInputSha256(operation, payload)
    : null,
  clientProofSha256 = null,
  brokerChallengeSha256 = null,
} = {}) {
  const request = {
    schema: DEVICE_AUTHORITY_CUSTODY_REQUEST_SCHEMA,
    protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    sessionId,
    counter,
    requestId,
    operation,
    mutationId,
    inputSha256,
    payload,
    clientProofSha256,
  };
  if (operation !== 'handshake' && request.clientProofSha256 === null) {
    if (brokerChallengeSha256 === null) {
      fail(
        'device_authority_custody_session_invalid',
        'post-handshake request creation requires the broker challenge',
      );
    }
    request.clientProofSha256 = computeDeviceAuthorityCustodyConnectionProofSha256(
      brokerChallengeSha256,
      request,
    );
  }
  return validateDeviceAuthorityCustodyRequest(request);
}

export function encodeDeviceAuthorityCustodyFrame(value) {
  const canonical = checkedCanonical(value, 'custody frame');
  const payload = Buffer.from(canonical, 'utf8');
  if (payload.length > DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES) {
    fail('device_authority_custody_frame_too_large', 'custody frame exceeds 192 KiB');
  }
  return Buffer.concat([u32be(payload.length), payload]);
}

export function decodeDeviceAuthorityCustodyFrame(frame) {
  if (!(Buffer.isBuffer(frame) || frame instanceof Uint8Array)) {
    fail('device_authority_custody_frame_invalid', 'custody frame is not bytes');
  }
  const bytes = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
  if (bytes.length < 6) {
    fail('device_authority_custody_frame_invalid', 'custody frame is truncated');
  }
  const declared = bytes.readUInt32BE(0);
  if (declared < 2
    || declared > DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES
    || bytes.length !== declared + 4) {
    fail(
      'device_authority_custody_frame_invalid',
      'custody frame length is invalid or has trailing bytes',
    );
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(4));
  } catch {
    fail('device_authority_custody_frame_invalid', 'custody frame is not valid UTF-8');
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    fail('device_authority_custody_frame_invalid', 'custody frame is not JSON');
  }
  const canonical = checkedCanonical(value, 'decoded custody frame');
  if (!Buffer.from(canonical, 'utf8').equals(bytes.subarray(4))) {
    fail(
      'device_authority_custody_frame_noncanonical',
      'custody frame is not byte-canonical JSON',
    );
  }
  return deepFreeze(value);
}

export function computeDeviceAuthorityCustodyScopeSha256(
  actorContextSha256,
  scope,
) {
  checkedDigest(actorContextSha256, 'actor-context digest');
  checkedUuid(scope, 'authority scope');
  return domainSha256(
    SCOPE_DOMAIN,
    Buffer.from(actorContextSha256, 'hex'),
    scope,
  );
}

function recordSelectorSha256(body) {
  return domainSha256(RECORD_DOMAIN, body);
}

function checkedIssuedOwners(issuedOwners, body, innerAnchor) {
  if (!Array.isArray(issuedOwners)
    || issuedOwners.length < 1
    || issuedOwners.length > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope) {
    fail(
      'device_authority_custody_owner_history_invalid',
      'issued-owner history is empty or exceeds the fixed bound',
    );
  }
  const digests = new Set();
  let active = null;
  let pending = null;
  let burnedCount = 0;
  for (let index = 0; index < issuedOwners.length; index += 1) {
    const entry = issuedOwners[index];
    exactKeys(
      entry,
      DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.issuedOwner,
      'issued owner',
    );
    if (entry.serial !== index + 1 || !OWNER_DISPOSITIONS.has(entry.disposition)) {
      fail(
        'device_authority_custody_owner_history_invalid',
        'issued owners must have adjacent serials and fixed dispositions',
      );
    }
    checkedDigest(entry.ownerGenerationSha256, 'issued owner-generation digest');
    if (digests.has(entry.ownerGenerationSha256)) {
      fail(
        'device_authority_custody_owner_history_invalid',
        'an owner generation was issued more than once',
      );
    }
    digests.add(entry.ownerGenerationSha256);
    if (entry.disposition === 'active') {
      if (active !== null) {
        fail('device_authority_custody_owner_history_invalid', 'multiple owners are active');
      }
      active = entry;
    } else if (entry.disposition === 'pending') {
      if (pending !== null || index !== issuedOwners.length - 1) {
        fail(
          'device_authority_custody_owner_history_invalid',
          'only the latest issued owner may be pending',
        );
      }
      pending = entry;
    } else if (entry.disposition === 'burned') {
      burnedCount += 1;
    }
  }
  if (active === null
    || body.ownerSerial !== issuedOwners.length
    || body.activeOwnerSerial !== active.serial
    || body.pendingOwnerSerial !== (pending?.serial ?? null)) {
    fail(
      'device_authority_custody_owner_history_invalid',
      'owner serial summaries do not match the complete issued history',
    );
  }
  const projectedJ2Ledger = issuedOwners
    .filter(entry => entry.disposition === 'retired' || entry.disposition === 'active')
    .map(entry => entry.ownerGenerationSha256);
  if (!sameJson(projectedJ2Ledger, innerAnchor.ownerGenerationLedger)
    || active.ownerGenerationSha256
      !== innerAnchor.restoreAuthority.flow.ownerGenerationSha256) {
    fail(
      'device_authority_custody_owner_history_invalid',
      'issued-owner history does not project to the exact J2 owner ledger',
    );
  }
  const expectedRevision = body.ownerSerial
    + burnedCount
    + body.innerAuthorityRevision
    - 1;
  if (body.recordRevision !== expectedRevision) {
    fail(
      'device_authority_custody_record_revision_invalid',
      'outer record revision does not cover every allocation, burn, and J2 advance',
    );
  }
}

export function validateDeviceAuthorityCustodyRecord(value) {
  checkedCanonical(value, 'custody record', {
    maxDepth: RECORD_MAX_DEPTH,
    maxNodes: RECORD_MAX_NODES,
    maxBytes: DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordBytes,
  });
  exactKeys(
    value,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.envelopeKeys.record,
    'custody record',
  );
  if (value.schema !== DEVICE_AUTHORITY_CUSTODY_RECORD_SCHEMA) {
    fail('device_authority_custody_record_invalid', 'custody record schema is invalid');
  }
  checkedDigest(value.currentSelectorSha256, 'current record selector');
  const body = exactKeys(value.body, RECORD_BODY_KEYS, 'custody record body');
  if (body.protocol !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID
    || body.protocolContractSha256
      !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256
    || body.providerOff !== true
    || body.providerClass !== 'synthetic_local_test'
    || body.productionReady !== false
    || body.realOriginAllowed !== false
    || body.lifecycle !== 'active') {
    fail(
      'device_authority_custody_record_invalid',
      'custody record protocol or provider-off gate is invalid',
    );
  }
  checkedDigest(body.actorContextSha256, 'record actor-context digest');
  const scope = checkedUuid(body.scope, 'record authority scope');
  checkedDigest(body.scopeSha256, 'record scope digest');
  if (body.scopeSha256 !== computeDeviceAuthorityCustodyScopeSha256(
    body.actorContextSha256,
    scope,
  )) {
    fail('device_authority_custody_record_invalid', 'record scope digest is invalid');
  }
  checkedPositiveInteger(
    body.recordRevision,
    'outer record revision',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordRevision,
  );
  checkedDigest(
    body.previousRecordSelectorSha256,
    'previous record selector',
    { nullable: true },
  );
  checkedPositiveInteger(body.custodySecurityEpoch, 'custody security epoch');
  checkedPositiveInteger(
    body.ownerSerial,
    'highest issued owner serial',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope,
  );
  checkedPositiveInteger(
    body.activeOwnerSerial,
    'active owner serial',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope,
  );
  if (body.pendingOwnerSerial !== null) {
    checkedPositiveInteger(
      body.pendingOwnerSerial,
      'pending owner serial',
      DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope,
    );
  }
  checkedPositiveInteger(
    body.innerAuthorityRevision,
    'inner J2 authority revision',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxJ2AuthorityRevision,
  );
  checkedDigest(
    body.previousInnerAnchorSha256,
    'previous inner anchor digest',
    { nullable: true },
  );
  checkedDigest(body.innerAnchorSha256, 'current inner anchor digest');
  checkedDigest(body.innerOwnerGenerationSha256, 'current inner owner digest');
  checkedDigest(body.innerKeyIdSha256, 'current inner checkpoint-key digest');

  const innerAnchor = checkedAnchor(body.innerAnchor, scope, 'record inner authority anchor');
  const restoreAuthority = innerAnchor.restoreAuthority;
  const selectedCheckpoint = restoreAuthority.custodyHead.role === 'current'
    ? restoreAuthority.current
    : restoreAuthority.staged;
  if (body.innerAuthorityRevision !== restoreAuthority.authorityRevision
    || body.previousInnerAnchorSha256 !== innerAnchor.previousAuthorityAnchorSha256
    || body.innerAnchorSha256 !== authenticatedSessionAuthorityAnchorSha256(innerAnchor)
    || body.innerOwnerGenerationSha256 !== restoreAuthority.flow.ownerGenerationSha256
    || body.innerKeyIdSha256 !== selectedCheckpoint?.keyIdSha256
    || body.custodySecurityEpoch !== selectedCheckpoint?.custodySecurityEpoch) {
    fail(
      'device_authority_custody_record_projection_invalid',
      'outer record does not exactly project the full J2 authority anchor',
    );
  }
  checkedIssuedOwners(body.issuedOwners, body, innerAnchor);
  if ((body.recordRevision === 1) !== (body.previousRecordSelectorSha256 === null)
    || body.recordRevision === 1
      && (body.innerAuthorityRevision !== 1
        || body.ownerSerial !== 1
        || body.activeOwnerSerial !== 1
        || body.pendingOwnerSerial !== null
        || body.issuedOwners[0].disposition !== 'active')) {
    fail(
      'device_authority_custody_record_revision_invalid',
      'record predecessor or initial state is invalid',
    );
  }
  if (value.currentSelectorSha256 !== recordSelectorSha256(body)) {
    fail(
      'device_authority_custody_record_selector_invalid',
      'current record selector does not cover the exact canonical record body',
    );
  }
  return frozenClone(value);
}

export function createDeviceAuthorityCustodyRecord(body) {
  checkedCanonical(body, 'custody record body', {
    maxDepth: RECORD_MAX_DEPTH,
    maxNodes: RECORD_MAX_NODES,
    maxBytes: DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordBytes,
  });
  const value = {
    schema: DEVICE_AUTHORITY_CUSTODY_RECORD_SCHEMA,
    currentSelectorSha256: recordSelectorSha256(body),
    body,
  };
  return validateDeviceAuthorityCustodyRecord(value);
}

function checkedMutationReceiptAgainstRecord(receipt, record) {
  if (record === null) return;
  const checked = validateDeviceAuthorityCustodyRecord(record);
  const body = checked.body;
  if (receipt.scope !== body.scope
    || receipt.scopeSha256 !== body.scopeSha256
    || receipt.lifecycle !== body.lifecycle
    || receipt.recordRevision !== body.recordRevision
    || receipt.previousRecordSelectorSha256 !== body.previousRecordSelectorSha256
    || receipt.currentRecordSelectorSha256 !== checked.currentSelectorSha256
    || receipt.innerAuthorityRevision !== body.innerAuthorityRevision
    || receipt.innerAnchorSha256 !== body.innerAnchorSha256) {
    fail(
      'device_authority_custody_receipt_invalid',
      'mutation receipt does not identify the exact resulting record',
    );
  }
}

export function validateDeviceAuthorityCustodyMutationReceipt(
  receipt,
  { record = null } = {},
) {
  checkedCanonical(receipt, 'custody mutation receipt', {
    maxDepth: 5,
    maxNodes: 64,
    maxBytes: 8 * 1024,
  });
  exactKeys(
    receipt,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.envelopeKeys.receipt,
    'custody mutation receipt',
  );
  if (receipt.schema !== DEVICE_AUTHORITY_CUSTODY_MUTATION_RECEIPT_SCHEMA
    || receipt.protocol !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID
    || receipt.providerOff !== true
    || receipt.providerClass !== 'synthetic_local_test'
    || receipt.productionReady !== false
    || receipt.realOriginAllowed !== false
    || !MUTATION_OPERATION_SET.has(receipt.operation)
    || receipt.lifecycle !== 'active'
    || receipt.outcome !== 'applied') {
    fail(
      'device_authority_custody_receipt_invalid',
      'mutation receipt header or provider-off gate is invalid',
    );
  }
  checkedUuid(receipt.mutationId, 'receipt mutation identity');
  checkedDigest(receipt.inputSha256, 'receipt mutation input digest');
  checkedUuid(receipt.scope, 'receipt authority scope');
  checkedDigest(receipt.scopeSha256, 'receipt scope digest');
  checkedPositiveInteger(
    receipt.recordRevision,
    'receipt record revision',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordRevision,
  );
  checkedDigest(
    receipt.previousRecordSelectorSha256,
    'receipt previous record selector',
    { nullable: true },
  );
  checkedDigest(receipt.currentRecordSelectorSha256, 'receipt current record selector');
  checkedPositiveInteger(
    receipt.innerAuthorityRevision,
    'receipt inner authority revision',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxJ2AuthorityRevision,
  );
  checkedDigest(receipt.innerAnchorSha256, 'receipt inner anchor digest');
  if ((receipt.recordRevision === 1)
    !== (receipt.previousRecordSelectorSha256 === null)) {
    fail(
      'device_authority_custody_receipt_invalid',
      'receipt predecessor does not match its record revision',
    );
  }
  if (receipt.previousRecordSelectorSha256 !== null
    && receipt.previousRecordSelectorSha256 === receipt.currentRecordSelectorSha256) {
    fail(
      'device_authority_custody_receipt_invalid',
      'mutation receipt did not advance its exact record selector',
    );
  }
  checkedMutationReceiptAgainstRecord(receipt, record);
  return frozenClone(receipt);
}

export function createDeviceAuthorityCustodyMutationReceipt({
  mutationId,
  operation,
  inputSha256,
  record = null,
  scope = record?.body?.scope,
  scopeSha256 = record?.body?.scopeSha256,
  lifecycle = record?.body?.lifecycle,
  recordRevision = record?.body?.recordRevision,
  previousRecordSelectorSha256 = record?.body?.previousRecordSelectorSha256,
  currentRecordSelectorSha256 = record?.currentSelectorSha256,
  innerAuthorityRevision = record?.body?.innerAuthorityRevision,
  innerAnchorSha256 = record?.body?.innerAnchorSha256,
} = {}) {
  return validateDeviceAuthorityCustodyMutationReceipt({
    schema: DEVICE_AUTHORITY_CUSTODY_MUTATION_RECEIPT_SCHEMA,
    protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    providerOff: true,
    providerClass: 'synthetic_local_test',
    productionReady: false,
    realOriginAllowed: false,
    mutationId,
    operation,
    inputSha256,
    outcome: 'applied',
    scope,
    scopeSha256,
    lifecycle,
    recordRevision,
    previousRecordSelectorSha256,
    currentRecordSelectorSha256,
    innerAuthorityRevision,
    innerAnchorSha256,
  }, { record });
}

export function deviceAuthorityCustodyMutationReceiptSha256(receipt) {
  const checked = validateDeviceAuthorityCustodyMutationReceipt(receipt);
  return domainSha256(RECEIPT_DOMAIN, checked);
}

function validateHandshakeResult(result, request) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.handshake,
    'custody handshake result',
  );
  exactKeys(
    result.claimedClient,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.handshakeClaimedClient,
    'custody handshake claimed client',
  );
  validateHandshakeStoreStatus(result.store);
  exactKeys(result.limits, Object.keys(DEVICE_AUTHORITY_CUSTODY_LIMITS), 'custody limits');
  exactKeys(
    result.authority,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.handshakeAuthority,
    'custody handshake authority',
  );
  if (result.schema
      !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.handshake
    || result.selectedProtocol !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID
    || !request.payload.supportedProtocols.includes(result.selectedProtocol)
    || result.protocolContractSha256
      !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256
    || result.claimedClient.installationId
      !== request.payload.client.installationId
    || result.claimedClient.instanceId !== request.payload.client.instanceId
    || result.claimedClient.actorContextSha256
      !== request.payload.client.actorContextSha256
    || result.claimedClient.assurance !== 'untrusted_self_measurement_only'
    || !sameJson(
      result.authority,
      DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.providerOffHandshakeAuthority,
    )) {
    fail('device_authority_custody_response_invalid', 'custody handshake is invalid');
  }
  checkedUuid(result.sessionId, 'negotiated broker session identity');
  checkedDigest(result.brokerChallengeSha256, 'broker challenge');
  for (const [name, value] of Object.entries(DEVICE_AUTHORITY_CUSTODY_LIMITS)) {
    if (result.limits[name] !== value) {
      fail('device_authority_custody_response_invalid', 'custody limits changed in v1');
    }
  }
  assertFixedArray(result.operations, DEVICE_AUTHORITY_CUSTODY_OPERATIONS, 'custody operations');
  assertFixedArray(
    result.unsupportedOperations,
    DEVICE_AUTHORITY_CUSTODY_UNSUPPORTED_OPERATIONS,
    'unsupported custody operations',
  );
  assertFixedArray(
    result.limitations,
    DEVICE_AUTHORITY_CUSTODY_PROVIDER_OFF_LIMITATIONS,
    'custody limitations',
  );
}

function validateHandshakeStoreStatus(status) {
  const fixedFalseStatus = {
    privateRoot: false,
    rootApiExportAllowed: false,
    rootConfidentiality: false,
    rootNonExportable: false,
    productionReady: false,
    sameUidIsolation: false,
    realOriginAllowed: false,
    privateValueUse: false,
    retirementAllowed: false,
  };
  if (status?.initialized === false) {
    exactKeys(
      status,
      DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.uninitializedStore,
      'custody store status',
    );
  } else {
    exactKeys(
      status,
      DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.initializedStore,
      'custody store status',
    );
    if (status.initialized !== true
      || status.schemaVersion !== 1
      || status.providerMode !== 'synthetic_provider_off'
      || status.custodySecurityEpoch !== 1
      || status.syntheticTagAuthenticity !== 'none_publicly_reproducible') {
      fail('device_authority_custody_response_invalid', 'custody store status is invalid');
    }
    checkedUuid(status.installationId, 'custody store installation identity');
    checkedDigest(status.syntheticTagContextSha256, 'custody synthetic tag context');
  }
  for (const [key, value] of Object.entries(fixedFalseStatus)) {
    if (status[key] !== value) {
      fail('device_authority_custody_response_invalid', 'custody store status promoted a gate');
    }
  }
}

function validateMutationResult(result, request, actorContextSha256) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.mutation,
    'custody mutation result',
  );
  if (result.schema !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.mutation) {
    fail('device_authority_custody_response_invalid', 'mutation result schema is invalid');
  }
  // The exact stored receipt is the idempotent result. The current record is
  // deliberately obtained through `scope.read`: coupling it here would make a
  // valid older receipt unreplayable after a later adjacent advance unless the
  // broker retained every historical full record.
  const receipt = validateDeviceAuthorityCustodyMutationReceipt(result.receipt);
  const suppliedAnchor = ['scope.enroll', 'scope.advance'].includes(request.operation)
    ? request.payload.anchor
    : null;
  if (receipt.mutationId !== request.mutationId
    || receipt.operation !== request.operation
    || receipt.inputSha256 !== request.inputSha256
    || receipt.scope !== request.payload.scope
    || receipt.scopeSha256
      !== computeDeviceAuthorityCustodyScopeSha256(
        actorContextSha256,
        request.payload.scope,
      )
    || request.operation === 'scope.enroll'
      && receipt.previousRecordSelectorSha256 !== null
    || request.operation !== 'scope.enroll'
      && receipt.previousRecordSelectorSha256
        !== request.payload.expectedSelectorSha256
    || suppliedAnchor !== null
      && (receipt.innerAnchorSha256
          !== authenticatedSessionAuthorityAnchorSha256(suppliedAnchor)
        || receipt.innerAuthorityRevision
          !== suppliedAnchor.restoreAuthority.authorityRevision)) {
    fail(
      'device_authority_custody_response_invalid',
      'mutation result does not bind the exact request and expected selector',
    );
  }
}

function validateReadResult(result, request, actorContextSha256) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.read,
    'scope read result',
  );
  if (result.schema !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.read
    || result.scope !== request.payload.scope
    || typeof result.found !== 'boolean') {
    fail('device_authority_custody_response_invalid', 'scope read result is invalid');
  }
  if (!result.found) {
    if (result.currentSelectorSha256 !== null || result.record !== null) {
      fail('device_authority_custody_response_invalid', 'absent scope read leaked state');
    }
    return;
  }
  const record = validateDeviceAuthorityCustodyRecord(result.record);
  if (record.body.scope !== result.scope
    || record.body.actorContextSha256 !== actorContextSha256
    || result.currentSelectorSha256 !== record.currentSelectorSha256) {
    fail('device_authority_custody_response_invalid', 'scope read record is mismatched');
  }
}

function validateInventoryResult(result, request, actorContextSha256) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.inventory,
    'scope inventory result',
  );
  if (result.schema !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.inventory) {
    fail('device_authority_custody_response_invalid', 'scope inventory schema is invalid');
  }
  checkedNonnegativeInteger(
    result.snapshotMaxSerial,
    'inventory snapshot serial',
    DEVICE_AUTHORITY_CUSTODY_LIMITS.maxScopes,
  );
  if (request.payload.snapshotMaxSerial !== null
    && result.snapshotMaxSerial !== request.payload.snapshotMaxSerial) {
    fail('device_authority_custody_response_invalid', 'inventory snapshot changed between pages');
  }
  if (!Array.isArray(result.entries)
    || result.entries.length > request.payload.limit) {
    fail('device_authority_custody_response_invalid', 'inventory page exceeds its request');
  }
  let previousScope = request.payload.afterScope;
  const seenSerials = new Set();
  for (const entry of result.entries) {
    exactKeys(
      entry,
      DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.nestedKeys.inventoryEntry,
      'scope inventory entry',
    );
    checkedPositiveInteger(entry.serial, 'scope inventory serial', result.snapshotMaxSerial);
    checkedUuid(entry.scope, 'inventory authority scope');
    checkedDigest(entry.scopeSha256, 'inventory scope digest');
    if (entry.scopeSha256
      !== computeDeviceAuthorityCustodyScopeSha256(actorContextSha256, entry.scope)) {
      fail('device_authority_custody_response_invalid', 'inventory scope context is invalid');
    }
    checkedDigest(entry.currentSelectorSha256, 'inventory current selector');
    checkedPositiveInteger(
      entry.recordRevision,
      'inventory record revision',
      DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordRevision,
    );
    checkedPositiveInteger(
      entry.innerAuthorityRevision,
      'inventory inner authority revision',
      DEVICE_AUTHORITY_CUSTODY_LIMITS.maxJ2AuthorityRevision,
    );
    checkedPositiveInteger(entry.custodySecurityEpoch, 'inventory custody security epoch');
    if (typeof entry.pendingOwner !== 'boolean'
      || entry.lifecycle !== 'active'
      || previousScope !== null && entry.scope <= previousScope
      || seenSerials.has(entry.serial)) {
      fail(
        'device_authority_custody_response_invalid',
        'inventory entries are duplicated or not strictly scope-sorted',
      );
    }
    previousScope = entry.scope;
    seenSerials.add(entry.serial);
  }
  checkedUuid(result.nextAfterScope, 'next inventory cursor', { nullable: true });
  if (result.nextAfterScope !== null
    && (result.entries.length !== request.payload.limit
      || result.nextAfterScope !== result.entries.at(-1).scope)) {
    fail('device_authority_custody_response_invalid', 'next inventory cursor is invalid');
  }
}

function validateRecoveryResult(result, request, actorContextSha256) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.recovery,
    'scope recovery classification',
  );
  if (result.schema !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.recovery
    || result.scope !== request.payload.scope
    || !RECOVERY_CLASSIFICATIONS.has(result.classification)) {
    fail('device_authority_custody_response_invalid', 'recovery classification is invalid');
  }
  checkedDigest(result.scopeSha256, 'recovery scope digest');
  if (result.scopeSha256
    !== computeDeviceAuthorityCustodyScopeSha256(actorContextSha256, result.scope)) {
    fail('device_authority_custody_response_invalid', 'recovery scope context is invalid');
  }
  checkedDigest(
    result.currentSelectorSha256,
    'recovery current selector',
    { nullable: true },
  );
  if (result.recordRevision !== null) {
    checkedPositiveInteger(
      result.recordRevision,
      'recovery record revision',
      DEVICE_AUTHORITY_CUSTODY_LIMITS.maxRecordRevision,
    );
  }
  const expected = request.payload.expectedSelectorSha256;
  const actual = result.currentSelectorSha256;
  const wantedClassification = expected === null && actual === null
    ? 'absent'
    : expected !== null && actual === expected
      ? 'exact'
      : expected === null
        ? 'broker_ahead'
        : actual === null
          ? 'local_ahead'
          : 'conflict';
  if (result.classification !== wantedClassification
    || (actual === null) !== (result.recordRevision === null)
    || result.quarantineRequired
      !== !['absent', 'exact'].includes(result.classification)
    || result.automaticRepair !== false
    || result.retirementAllowed !== false) {
    fail(
      'device_authority_custody_response_invalid',
      'recovery classification does not match the exact selectors',
    );
  }
}

function validateReceiptAckResult(result, request) {
  exactKeys(
    result,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultKeys.receiptAck,
    'receipt acknowledgement result',
  );
  if (result.schema !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.resultSchemas.receiptAck
    || result.mutationId !== request.payload.mutationId
    || result.inputSha256 !== request.payload.inputSha256
    || !DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.fixedEnums.receiptAckStatus
      .includes(result.status)) {
    fail('device_authority_custody_response_invalid', 'receipt acknowledgement is invalid');
  }
}

function validateSuccessResult(result, request, actorContextSha256) {
  checkedCanonical(result, `${request.operation} result`);
  if (request.operation === 'handshake') validateHandshakeResult(result, request);
  else if (MUTATION_OPERATION_SET.has(request.operation)) {
    validateMutationResult(result, request, actorContextSha256);
  } else if (request.operation === 'scope.read') {
    validateReadResult(result, request, actorContextSha256);
  } else if (request.operation === 'scope.inventory') {
    validateInventoryResult(result, request, actorContextSha256);
  }
  else if (request.operation === 'scope.recovery.classify') {
    validateRecoveryResult(result, request, actorContextSha256);
  } else if (request.operation === 'receipt.ack') validateReceiptAckResult(result, request);
  else fail('device_authority_custody_operation_unsupported', 'response operation is unsupported');
}

/** Validate an already delivered RPC result without inventing wire or peer authority. */
export function validateDeviceAuthorityCustodyOperationResult(result, {
  operation, payload, mutationId = null, actorContextSha256 = null,
} = {}) {
  validateOperationPayload(operation, payload);
  const mutation = MUTATION_OPERATION_SET.has(operation);
  if (mutation) checkedUuid(mutationId, 'result mutation identity');
  else if (mutationId !== null) fail('device_authority_custody_session_invalid',
    'nonmutating result cannot carry a mutation identity');
  const actor = operation === 'handshake' ? payload.client.actorContextSha256
    : checkedDigest(actorContextSha256, 'result actor context');
  validateSuccessResult(result, {
    operation, payload, mutationId,
    inputSha256: mutation ? computeDeviceAuthorityCustodyMutationInputSha256(operation, payload) : null,
  }, actor);
  return frozenClone(result);
}

function validateRedactedError(error) {
  exactKeys(
    error,
    DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT.envelopeKeys.error,
    'redacted custody error',
  );
  if (!ERROR_CODE.test(error.code ?? '')
    || !DEVICE_AUTHORITY_CUSTODY_ERROR_CODES.includes(error.code)
    || !ERROR_RETRY_CLASSES.has(error.retryClass)
    || !ERROR_STATE_CLASSES.has(error.state)) {
    fail('device_authority_custody_response_invalid', 'redacted custody error is invalid');
  }
  checkedDigest(
    error.currentSelectorSha256,
    'error current selector',
    { nullable: true },
  );
  if (error.state === 'unknown' && error.currentSelectorSha256 !== null) {
    fail(
      'device_authority_custody_response_invalid',
      'unknown mutation state cannot assert a current selector',
    );
  }
  const expectedState = UNKNOWN_STATE_ERROR_CODES.includes(error.code)
    ? 'unknown' : 'unchanged';
  const expectedRetryClass = expectedState === 'unknown'
    || error.code === 'custody_store_busy'
    ? 'after_reconnect'
    : error.code === 'stale_custody_selector' ? 'after_read' : 'never';
  if (error.state !== expectedState || error.retryClass !== expectedRetryClass) {
    fail(
      'device_authority_custody_response_invalid',
      'redacted custody error settlement does not match its fixed code',
    );
  }
}

export function validateDeviceAuthorityCustodyResponse(
  response,
  { request, actorContextSha256 = null } = {},
) {
  const checkedRequest = validateDeviceAuthorityCustodyRequest(request);
  checkedCanonical(response, 'custody response');
  exactKeys(response, RESPONSE_KEYS, 'custody response');
  if (response.schema !== DEVICE_AUTHORITY_CUSTODY_RESPONSE_SCHEMA
    || response.protocol !== DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID
    || response.requestId !== checkedRequest.requestId
    || response.operation !== checkedRequest.operation
    || !['ok', 'error'].includes(response.status)
    || response.counter !== checkedRequest.counter) {
    fail('device_authority_custody_response_invalid', 'response header is invalid');
  }
  const checkedActorContextSha256 = checkedRequest.operation === 'handshake'
    ? checkedRequest.payload.client.actorContextSha256
    : response.status === 'ok'
      ? checkedDigest(actorContextSha256, 'negotiated response actor context')
      : null;
  if (checkedRequest.operation === 'handshake') {
    if (response.status === 'ok') {
      if (response.sessionId !== response.result?.sessionId) {
        fail('device_authority_custody_response_invalid', 'handshake session is mismatched');
      }
    } else if (response.sessionId !== null) {
      fail('device_authority_custody_response_invalid', 'failed handshake created a session');
    }
  } else if (response.sessionId !== checkedRequest.sessionId) {
    fail('device_authority_custody_response_invalid', 'response session is mismatched');
  }
  if (response.status === 'ok') {
    if (response.error !== null) {
      fail('device_authority_custody_response_invalid', 'successful response carried an error');
    }
    validateSuccessResult(response.result, checkedRequest, checkedActorContextSha256);
  } else {
    if (response.result !== null) {
      fail('device_authority_custody_response_invalid', 'failed response carried a result');
    }
    validateRedactedError(response.error);
  }
  return frozenClone(response);
}

export function createDeviceAuthorityCustodyResponse({
  request,
  status,
  result = null,
  error = null,
  actorContextSha256 = null,
} = {}) {
  const checkedRequest = validateDeviceAuthorityCustodyRequest(request);
  const response = {
    schema: DEVICE_AUTHORITY_CUSTODY_RESPONSE_SCHEMA,
    protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    sessionId: checkedRequest.operation === 'handshake'
      ? status === 'ok' ? result?.sessionId ?? null : null
      : checkedRequest.sessionId,
    counter: checkedRequest.counter,
    requestId: checkedRequest.requestId,
    operation: checkedRequest.operation,
    status,
    result,
    error,
  };
  return validateDeviceAuthorityCustodyResponse(response, {
    request: checkedRequest,
    actorContextSha256,
  });
}

export const deviceAuthorityCustodyProtocolVersion = () =>
  'provider-off-device-authority-custody-protocol-v1';
