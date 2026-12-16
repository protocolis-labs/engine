import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

export const AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINT_SCHEMA =
  'apc-authenticated-session-authority-checkpoint.v2';
export const AUTHENTICATED_SESSION_RESTORE_AUTHORITY_SCHEMA =
  'apc-authenticated-session-restore-authority.v2';
export const AUTHENTICATED_SESSION_AUTHORITY_HEAD_SCHEMA =
  'apc-checkpoint-authority-head.v2';
export const AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA =
  'apc-authenticated-session-authority-anchor.v1';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const PHASE = /^[a-z][a-z0-9_]{0,95}$/u;
const KEY_ID = /^apc-checkpoint:[A-Za-z0-9._:-]{1,96}$/u;
const OPERATION_PHASES = new Set([
  'in_progress',
  'complete',
  'failed',
  'expired',
  'reauth_required',
  'session_closed',
  'acknowledged',
]);
const CHECKPOINT_PHASES = new Set([
  'active',
  'restore_claimed',
  'restore_staged',
  'superseded',
  'revoked',
  'expired',
]);
const RETAINED_CHECKPOINT_PHASES = new Set([
  'active',
  'restore_claimed',
  'restore_staged',
]);
const TERMINAL_CHECKPOINT_PHASES = new Set(['revoked', 'expired']);
const TERMINAL_REAUTHENTICATION_ENROLLMENT_PHASES = new Set([
  'authenticating',
  'expired',
  'factor_selection_required',
  'failed',
  'mfa_required',
  'reauth_required',
]);
const TERMINAL_REAUTHENTICATION_CONTINUATIONS = new Map([
  ['authenticating', new Set([
    'factor_selection_required',
    'failed',
    'mfa_required',
    'reauth_required',
  ])],
  ['mfa_required', new Set([
    'authenticating',
    'expired',
    'reauth_required',
  ])],
]);
const MAX_CAPSULE_BYTES = 544 * 1024;
const MAX_EVENT_RECORDS = 65_536;
export const AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS = 65_536;
export const AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS = 256;

const OWNER_DOMAIN = Buffer.from('APC-AUTH-OWNER-SHA256-V1\0', 'utf8');
const KEY_ID_DOMAIN = Buffer.from('APC-AUTH-KEY-ID-SHA256-V1\0', 'utf8');
const FLOW_EVENT_CHAIN_DOMAIN = Buffer.from(
  'APC-AUTH-FLOW-EVENT-CHAIN-SHA256-V1\0',
  'utf8',
);
const OPERATION_EVENT_CHAIN_DOMAIN = Buffer.from(
  'APC-AUTH-OPERATION-EVENT-CHAIN-SHA256-V1\0',
  'utf8',
);
const OPERATION_FRONTIER_DOMAIN = Buffer.from(
  'APC-AUTH-OPERATION-FRONTIER-SHA256-V1\0',
  'utf8',
);
const EXTERNAL_HEAD_DOMAIN = Buffer.from(
  'APC-AUTH-EXTERNAL-HEAD-SHA256-V2\0',
  'utf8',
);
const RESTORE_AUTHORITY_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-RESTORE-AUTHORITY-SHA256-V2\0',
  'utf8',
);
const AUTHORITY_ANCHOR_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-AUTHORITY-ANCHOR-SHA256-V1\0',
  'utf8',
);

export class AuthenticatedSessionAuthorityHeadError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSessionAuthorityHeadError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new AuthenticatedSessionAuthorityHeadError(code, message);
}

function checkedCanonical(value, field, {
  maxDepth = 8,
  maxNodes = 512,
  maxBytes = 64 * 1024,
} = {}) {
  try {
    return canonicalJson(value, { maxDepth, maxNodes, maxBytes });
  } catch (error) {
    fail(
      'authenticated_session_authority_shape_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function exactKeys(value, expected, field) {
  checkedCanonical(value, field);
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('authenticated_session_authority_shape_invalid', `${field} is not an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (actual.length !== wanted.length
    || actual.some((key, index) => key !== wanted[index])) {
    fail(
      'authenticated_session_authority_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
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

function domainSha256(domain, value, canonicalOptions = undefined) {
  return createHash('sha256')
    .update(domain)
    .update(typeof value === 'string' || Buffer.isBuffer(value)
      ? value
      : canonicalJson(value, canonicalOptions))
    .digest('hex');
}

function checkedDigest(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (!SHA256_HEX.test(value ?? '')) {
    fail('authenticated_session_authority_digest_invalid', `${field} is not SHA-256`);
  }
  return value;
}

function checkedPositiveInteger(value, field) {
  if (!Number.isSafeInteger(value) || value < 1) {
    fail(
      'authenticated_session_authority_value_invalid',
      `${field} is not a positive safe integer`,
    );
  }
  return value;
}

function checkedNonnegativeInteger(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail(
      'authenticated_session_authority_value_invalid',
      `${field} is not a nonnegative safe integer`,
    );
  }
  return value;
}

function checkedPhase(value, field) {
  if (!PHASE.test(value ?? '')) {
    fail('authenticated_session_authority_value_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedScope(value) {
  if (!UUID.test(value ?? '')) {
    fail(
      'authenticated_session_authority_scope_invalid',
      'authenticated-session authority scope must be one canonical flow UUID',
    );
  }
  return value;
}

function checkedOpaqueLabel(value, field, maximumBytes) {
  if (typeof value !== 'string' || value.length === 0
    || Buffer.byteLength(value, 'utf8') > maximumBytes) {
    fail('authenticated_session_authority_value_invalid', `${field} is invalid`);
  }
  checkedCanonical(value, field, {
    maxDepth: 1,
    maxNodes: 1,
    maxBytes: (maximumBytes * 6) + 2,
  });
  return value;
}

export function authenticatedSessionAuthorityOwnerSha256(ownerGeneration) {
  return domainSha256(
    OWNER_DOMAIN,
    checkedOpaqueLabel(ownerGeneration, 'owner generation', 256),
  );
}

export function authenticatedSessionAuthorityKeyIdSha256(keyId) {
  if (!KEY_ID.test(keyId ?? '')) {
    fail('authenticated_session_authority_value_invalid', 'checkpoint key identity is invalid');
  }
  return domainSha256(
    KEY_ID_DOMAIN,
    checkedOpaqueLabel(keyId, 'checkpoint key identity', 112),
  );
}

function checkedFlowEvent(event, index) {
  exactKeys(event, ['detailSha256', 'ordinal', 'phase'], `flow event ${index}`);
  if (event.ordinal !== index) {
    fail(
      'authenticated_session_authority_event_order_invalid',
      'flow events must have adjacent zero-based ordinals',
    );
  }
  checkedPhase(event.phase, 'flow event phase');
  checkedDigest(event.detailSha256, 'flow event detail digest');
  return event;
}

function checkedOperationEvent(event, index) {
  exactKeys(event, ['ordinal', 'phase', 'stateSha256'], `operation event ${index}`);
  if (event.ordinal !== index || !OPERATION_PHASES.has(event.phase)) {
    fail(
      'authenticated_session_authority_event_order_invalid',
      'operation events must have adjacent zero-based ordinals and valid phases',
    );
  }
  checkedDigest(event.stateSha256, 'operation event state digest');
  return event;
}

function checkedEventArray(events, field, checker) {
  const canonical = checkedCanonical(events, field, {
    maxDepth: 4,
    maxNodes: (MAX_EVENT_RECORDS * 4) + 1,
    maxBytes: 16 * 1024 * 1024,
  });
  if (!Array.isArray(events) || events.length === 0 || events.length > MAX_EVENT_RECORDS) {
    fail(
      'authenticated_session_authority_event_count_invalid',
      `${field} must contain a bounded nonempty event chain`,
    );
  }
  events.forEach(checker);
  return deepFreeze(JSON.parse(canonical));
}

function eventChainLinkSha256(domain, previousEventChainSha256, event) {
  checkedDigest(previousEventChainSha256, 'previous event-chain digest', { nullable: true });
  return domainSha256(domain, {
    previousEventChainSha256,
    event,
  });
}

function flowEventChainLinkSha256(previousEventChainSha256, event) {
  checkedFlowEvent(event, event.ordinal);
  return eventChainLinkSha256(FLOW_EVENT_CHAIN_DOMAIN, previousEventChainSha256, event);
}

export function authenticatedSessionFlowEventChainSha256(events) {
  const checked = checkedEventArray(events, 'flow event chain', checkedFlowEvent);
  return checked.reduce(
    (previous, event) => flowEventChainLinkSha256(previous, event),
    null,
  );
}

export function authenticatedSessionOperationEventChainSha256(events) {
  const checked = checkedEventArray(events, 'operation event chain', checkedOperationEvent);
  return checked.reduce(
    (previous, event) => eventChainLinkSha256(
      OPERATION_EVENT_CHAIN_DOMAIN,
      previous,
      event,
    ),
    null,
  );
}

function checkedOperationFrontierRecord(value, index) {
  checkedCanonical(value, `operation frontier record ${index}`, {
    maxDepth: 8,
    maxNodes: 16,
    maxBytes: 8 * 1024,
  });
  const legacyKeys = [
    'eventChainSha256',
    'eventCount',
    'inputSha256',
    'operationId',
    'ownerGenerationSha256',
    'phase',
    'publicStateRetained',
    'resultSha256',
    'sessionGeneration',
    'stateSha256',
  ];
  const actionKeys = [...legacyKeys, 'sourceAction'];
  const actual = value && typeof value === 'object' && !Array.isArray(value)
    ? Object.keys(value).sort() : [];
  const expectedLegacy = [...legacyKeys].sort();
  const expectedAction = [...actionKeys].sort();
  if ((actual.length !== expectedLegacy.length
      || actual.some((key, keyIndex) => key !== expectedLegacy[keyIndex]))
    && (actual.length !== expectedAction.length
      || actual.some((key, keyIndex) => key !== expectedAction[keyIndex]))) {
    fail(
      'authenticated_session_authority_shape_invalid',
      `operation frontier record ${index} has an invalid fixed shape`,
    );
  }
  if (!UUID.test(value.operationId ?? '')
    || !OPERATION_PHASES.has(value.phase)
    || typeof value.publicStateRetained !== 'boolean') {
    fail(
      'authenticated_session_authority_operation_invalid',
      'operation frontier identity, phase, or retention state is invalid',
    );
  }
  checkedPositiveInteger(value.sessionGeneration, 'operation session generation');
  checkedDigest(value.ownerGenerationSha256, 'operation owner-generation digest');
  checkedDigest(value.inputSha256, 'operation input digest');
  checkedDigest(value.stateSha256, 'operation state digest');
  checkedDigest(value.resultSha256, 'operation result digest', { nullable: true });
  checkedDigest(value.eventChainSha256, 'operation event-chain digest');
  checkedPositiveInteger(value.eventCount, 'operation event count');
  if ((value.phase === 'acknowledged') === value.publicStateRetained
    || value.phase === 'in_progress' && value.eventCount !== 1
    || value.phase === 'acknowledged' && value.eventCount !== 3
    || !['in_progress', 'acknowledged'].includes(value.phase) && value.eventCount !== 2
    || value.phase === 'complete' && value.resultSha256 === null
    || !['complete', 'acknowledged'].includes(value.phase) && value.resultSha256 !== null) {
    fail(
      'authenticated_session_authority_operation_invalid',
      'operation frontier settlement, event count, or retention binding is invalid',
    );
  }
  if (Object.hasOwn(value, 'sourceAction')) {
    exactKeys(value.sourceAction, [
      'childFrontierSha256',
      'jobId',
      'linkSha256',
    ], `operation frontier source action ${index}`);
    if (!UUID.test(value.sourceAction.jobId ?? '')) {
      fail(
        'authenticated_session_authority_operation_invalid',
        'operation frontier source-action child identity is invalid',
      );
    }
    checkedDigest(value.sourceAction.linkSha256, 'operation source-action link digest');
    checkedDigest(
      value.sourceAction.childFrontierSha256,
      'operation source-action child frontier digest',
    );
  }
  return value;
}

export function validateAuthenticatedSessionOperationFrontier(records) {
  const canonical = checkedCanonical(records, 'operation frontier', {
    maxDepth: 8,
    // Legacy rows retain their ten scalar keys. A linked source child adds one
    // exact three-key record, so this is a derived, not heuristic, ceiling.
    maxNodes: (AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS * 15) + 1,
    maxBytes: 64 * 1024 * 1024,
  });
  if (!Array.isArray(records)
    || records.length > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) {
    fail(
      'authenticated_session_authority_operation_invalid',
      'operation frontier is not a bounded array',
    );
  }
  records.forEach(checkedOperationFrontierRecord);
  for (let index = 1; index < records.length; index += 1) {
    if (records[index - 1].operationId >= records[index].operationId) {
      fail(
        'authenticated_session_authority_operation_order_invalid',
        'operation frontier must be unique and lexicographically ordered by operation ID',
      );
    }
  }
  return deepFreeze(JSON.parse(canonical));
}

export function authenticatedSessionOperationFrontierSha256(records) {
  return domainSha256(
    OPERATION_FRONTIER_DOMAIN,
    validateAuthenticatedSessionOperationFrontier(records),
    {
      maxDepth: 8,
      maxNodes: (AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS * 15) + 1,
      maxBytes: 64 * 1024 * 1024,
    },
  );
}

function checkedCheckpoint(value, field) {
  exactKeys(value, [
    'accountBindingSha256',
    'capsuleBytes',
    'capsuleRetained',
    'capsuleSha256',
    'capturedAtMs',
    'checkpointEpoch',
    'claimLeaseExpiresMs',
    'claimOwnerGenerationSha256',
    'claimTokenSha256',
    'cookieTransportPolicySha256',
    'custodyClass',
    'custodySecurityEpoch',
    'expiresAtMs',
    'keyIdSha256',
    'originAuthorityBindingSha256',
    'parentRestoreFence',
    'phase',
    'presenceEvidenceSha256',
    'presencePlanDigest',
    'previousCheckpointSha256',
    'readbackOnly',
    'restoreFence',
    'schema',
    'sealedOwnerGenerationSha256',
    'sessionGeneration',
    'transportCapabilityDigest',
    'transportKind',
    'transportProfileDigest',
  ], field);
  if (value.schema !== AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINT_SCHEMA
    || !CHECKPOINT_PHASES.has(value.phase)
    || typeof value.capsuleRetained !== 'boolean'
    || typeof value.readbackOnly !== 'boolean'
    || value.transportKind !== 'ambient_cookie') {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} header is invalid`,
    );
  }
  if (value.custodyClass === 'device_only') {
    fail(
      'authenticated_session_authority_device_custody_unpromoted',
      'device-only authenticated-session authority has not been promoted',
    );
  }
  if (value.custodyClass !== 'ephemeral_test') {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} custody class is invalid`,
    );
  }
  checkedPositiveInteger(value.checkpointEpoch, `${field} checkpoint epoch`);
  checkedPositiveInteger(value.sessionGeneration, `${field} session generation`);
  checkedPositiveInteger(value.capsuleBytes, `${field} capsule byte count`);
  if (value.capsuleBytes > MAX_CAPSULE_BYTES) {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} capsule byte count exceeds the fixed budget`,
    );
  }
  checkedPositiveInteger(value.custodySecurityEpoch, `${field} custody security epoch`);
  checkedPositiveInteger(value.expiresAtMs, `${field} expiration time`);
  checkedNonnegativeInteger(value.capturedAtMs, `${field} capture time`);
  checkedNonnegativeInteger(value.restoreFence, `${field} restore fence`);
  if (value.capturedAtMs >= value.expiresAtMs) {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} capture is not before expiration`,
    );
  }
  for (const [name, nullable] of [
    ['capsuleSha256', false],
    ['previousCheckpointSha256', true],
    ['keyIdSha256', false],
    ['accountBindingSha256', false],
    ['transportCapabilityDigest', false],
    ['transportProfileDigest', false],
    ['cookieTransportPolicySha256', false],
    ['presencePlanDigest', false],
    ['originAuthorityBindingSha256', false],
    ['sealedOwnerGenerationSha256', false],
    ['claimOwnerGenerationSha256', true],
    ['claimTokenSha256', true],
    ['presenceEvidenceSha256', true],
  ]) checkedDigest(value[name], `${field} ${name}`, { nullable });
  if ((value.checkpointEpoch === 1) !== (value.previousCheckpointSha256 === null)
    || value.capsuleRetained !== RETAINED_CHECKPOINT_PHASES.has(value.phase)) {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} predecessor or ciphertext-retention binding is invalid`,
    );
  }
  const claimed = ['restore_claimed', 'restore_staged'].includes(value.phase);
  const claimFields = [
    value.claimOwnerGenerationSha256,
    value.claimTokenSha256,
    value.claimLeaseExpiresMs,
  ];
  const claimFieldsPresent = claimFields.every(fieldValue => fieldValue !== null);
  const claimFieldsAbsent = claimFields.every(fieldValue => fieldValue === null);
  if (!claimFieldsPresent && !claimFieldsAbsent
    || claimed !== claimFieldsPresent
    || claimed && value.restoreFence < 1
    || claimFieldsPresent && (!Number.isSafeInteger(value.claimLeaseExpiresMs)
      || value.claimLeaseExpiresMs < 1
      || value.claimLeaseExpiresMs <= value.capturedAtMs
      || value.claimLeaseExpiresMs > value.expiresAtMs)
    || (value.phase === 'restore_staged') !== (value.parentRestoreFence !== null)
    || value.parentRestoreFence !== null
      && (!Number.isSafeInteger(value.parentRestoreFence)
        || value.parentRestoreFence < 1
        || value.parentRestoreFence !== value.restoreFence)) {
    fail(
      'authenticated_session_authority_checkpoint_invalid',
      `${field} restore-claim binding is invalid`,
    );
  }
  return frozenClone(value);
}

export function validateAuthenticatedSessionAuthorityCheckpoint(value) {
  return checkedCheckpoint(value, 'authenticated-session authority checkpoint');
}

function checkedFlow(value) {
  exactKeys(value, [
    'eventChainSha256',
    'eventCount',
    'inputSha256',
    'lastEventDetailSha256',
    'lastEventOrdinal',
    'lastEventPhase',
    'ownerGenerationSha256',
    'phase',
    'publicStateSha256',
    'sessionGeneration',
  ], 'authenticated-session authority flow');
  checkedPhase(value.phase, 'flow phase');
  checkedPhase(value.lastEventPhase, 'last flow event phase');
  checkedDigest(value.inputSha256, 'flow input digest');
  checkedDigest(value.ownerGenerationSha256, 'flow owner-generation digest');
  checkedDigest(value.publicStateSha256, 'flow public-state digest');
  checkedDigest(value.lastEventDetailSha256, 'last flow-event detail digest');
  checkedDigest(value.eventChainSha256, 'flow event-chain digest');
  checkedPositiveInteger(value.sessionGeneration, 'flow session generation');
  checkedPositiveInteger(value.eventCount, 'flow event count');
  checkedNonnegativeInteger(value.lastEventOrdinal, 'last flow-event ordinal');
  if (value.eventCount > MAX_EVENT_RECORDS
    || value.lastEventOrdinal !== value.eventCount - 1
    || value.lastEventPhase !== value.phase
    || value.lastEventDetailSha256 !== value.publicStateSha256) {
    fail(
      'authenticated_session_authority_flow_invalid',
      'flow head does not match its adjacent event-chain summary',
    );
  }
  return frozenClone(value);
}

function checkedCustodyHead(value) {
  exactKeys(value, [
    'capsuleSha256',
    'checkpointEpoch',
    'role',
    'sessionGeneration',
  ], 'authenticated-session custody head');
  if (!['current', 'staged'].includes(value.role)) {
    fail(
      'authenticated_session_authority_custody_head_invalid',
      'custody head role is invalid',
    );
  }
  checkedPositiveInteger(value.sessionGeneration, 'custody-head session generation');
  checkedPositiveInteger(value.checkpointEpoch, 'custody-head checkpoint epoch');
  checkedDigest(value.capsuleSha256, 'custody-head capsule digest');
  return frozenClone(value);
}

function checkedOperations(value) {
  exactKeys(value, ['count', 'frontierSha256'], 'authenticated-session operations summary');
  checkedNonnegativeInteger(value.count, 'operation frontier count');
  checkedDigest(value.frontierSha256, 'operation frontier digest');
  if (value.count > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) {
    fail(
      'authenticated_session_authority_operation_invalid',
      'operation frontier count exceeds the fixed authority bound',
    );
  }
  return frozenClone(value);
}

function sameCheckpointTuple(head, checkpoint) {
  return head.sessionGeneration === checkpoint.sessionGeneration
    && head.checkpointEpoch === checkpoint.checkpointEpoch
    && head.capsuleSha256 === checkpoint.capsuleSha256;
}

function sameTransportBinding(left, right) {
  return [
    'keyIdSha256',
    'transportKind',
    'accountBindingSha256',
    'transportCapabilityDigest',
    'transportProfileDigest',
    'cookieTransportPolicySha256',
    'presencePlanDigest',
    'originAuthorityBindingSha256',
    'custodyClass',
    'custodySecurityEpoch',
    'expiresAtMs',
  ].every(field => left[field] === right[field]);
}

function sameApplicationAuthorityBinding(left, right) {
  return [
    'transportKind',
    'accountBindingSha256',
    'transportProfileDigest',
    'cookieTransportPolicySha256',
    'presencePlanDigest',
    'originAuthorityBindingSha256',
    'custodyClass',
  ].every(field => left[field] === right[field]);
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

const IMMUTABLE_CHECKPOINT_FIELDS = [
  'schema',
  'checkpointEpoch',
  'sessionGeneration',
  'capsuleSha256',
  'previousCheckpointSha256',
  'capsuleBytes',
  'keyIdSha256',
  'transportKind',
  'accountBindingSha256',
  'transportCapabilityDigest',
  'transportProfileDigest',
  'cookieTransportPolicySha256',
  'presencePlanDigest',
  'originAuthorityBindingSha256',
  'custodyClass',
  'custodySecurityEpoch',
  'expiresAtMs',
  'capturedAtMs',
  'sealedOwnerGenerationSha256',
];

function sameCheckpointIdentityAndBindings(left, right) {
  return IMMUTABLE_CHECKPOINT_FIELDS.every(field => left[field] === right[field]);
}

function readbackDoesNotRollback(left, right) {
  return left.readbackOnly !== true || right.readbackOnly === true;
}

function activeBecameRestoreClaim(left, right) {
  return left.phase === 'active'
    && right.phase === 'restore_claimed'
    && sameCheckpointIdentityAndBindings(left, right)
    && right.restoreFence === left.restoreFence + 1
    && right.claimOwnerGenerationSha256 !== left.sealedOwnerGenerationSha256
    && right.presenceEvidenceSha256 === left.presenceEvidenceSha256
    && readbackDoesNotRollback(left, right);
}

function restoreClaimAdvanced(left, right) {
  return left.phase === 'restore_claimed'
    && right.phase === 'restore_claimed'
    && sameCheckpointIdentityAndBindings(left, right)
    && right.restoreFence === left.restoreFence + 1
    && right.claimOwnerGenerationSha256 !== left.claimOwnerGenerationSha256
    && right.claimTokenSha256 !== left.claimTokenSha256
    && right.claimLeaseExpiresMs > left.claimLeaseExpiresMs
    && right.presenceEvidenceSha256 === left.presenceEvidenceSha256
    && readbackDoesNotRollback(left, right);
}

function stagedCheckpointAdopted(left, right) {
  return left.phase === 'restore_staged'
    && right.phase === 'active'
    && sameCheckpointIdentityAndBindings(left, right)
    && right.restoreFence === left.restoreFence
    && right.readbackOnly === left.readbackOnly
    && left.presenceEvidenceSha256 === null
    && right.presenceEvidenceSha256 !== null;
}

function stagedCheckpointReclaimed(left, right) {
  return left.phase === 'restore_staged'
    && right.phase === 'restore_claimed'
    && sameCheckpointIdentityAndBindings(left, right)
    && right.restoreFence === left.restoreFence + 1
    && right.claimTokenSha256 !== left.claimTokenSha256
    && right.claimLeaseExpiresMs >= left.claimLeaseExpiresMs
    && (right.claimOwnerGenerationSha256 === left.claimOwnerGenerationSha256
      || right.claimLeaseExpiresMs > left.claimLeaseExpiresMs)
    && right.presenceEvidenceSha256 === left.presenceEvidenceSha256
    && readbackDoesNotRollback(left, right);
}

function checkpointTerminalized(left, right) {
  return TERMINAL_CHECKPOINT_PHASES.has(right.phase)
    && sameCheckpointIdentityAndBindings(left, right)
    && right.restoreFence === left.restoreFence
    && right.readbackOnly === left.readbackOnly
    && right.presenceEvidenceSha256 === left.presenceEvidenceSha256;
}

function sameTupleCheckpointTransitionIsValid(left, right) {
  if (sameJson(left.current, right.current)
    && sameJson(left.staged, right.staged)) return true;
  if (left.staged === null && right.staged === null
    && (activeBecameRestoreClaim(left.current, right.current)
      || restoreClaimAdvanced(left.current, right.current))) return true;
  if (left.staged !== null && right.staged === null
    && (stagedCheckpointAdopted(left.staged, right.current)
      || stagedCheckpointReclaimed(left.staged, right.current))) return true;
  if (!left.terminal && right.terminal
    && checkpointTerminalized(left.current, right.current)
    && (left.staged === null
      ? right.staged === null
      : right.staged !== null && checkpointTerminalized(left.staged, right.staged))) {
    return true;
  }
  return false;
}

function sameProjectedAuthorityState(left, right) {
  return sameJson({
    terminal: left.terminal,
    flow: left.flow,
    custodyHead: left.custodyHead,
    current: left.current,
    staged: left.staged,
    operations: left.operations,
  }, {
    terminal: right.terminal,
    flow: right.flow,
    custodyHead: right.custodyHead,
    current: right.current,
    staged: right.staged,
    operations: right.operations,
  });
}

function sameTerminalTombstone(left, right) {
  return left.terminal
    && right.terminal
    && sameJson(left.custodyHead, right.custodyHead)
    && sameJson(left.current, right.current)
    && sameJson(left.staged, right.staged)
    && sameJson(left.operations, right.operations);
}

function terminalReauthenticationEnrollment(left, right) {
  // A restart may take over a crashed authentication or MFA owner. The exact
  // next flow generation makes that a new enrollment rather than an owner-only
  // substitution; external writer-fence/non-reuse proof remains a J2 boundary.
  return sameTerminalTombstone(left, right)
    && right.flow.eventCount === left.flow.eventCount + 1
    && TERMINAL_REAUTHENTICATION_ENROLLMENT_PHASES.has(left.flow.phase)
    && right.flow.phase === 'authenticating'
    && right.flow.sessionGeneration === left.flow.sessionGeneration + 1
    && right.flow.ownerGenerationSha256 !== left.flow.ownerGenerationSha256;
}

function terminalReauthenticationContinuation(left, right) {
  return sameTerminalTombstone(left, right)
    && right.flow.eventCount === left.flow.eventCount + 1
    && right.flow.sessionGeneration === left.flow.sessionGeneration
    && right.flow.ownerGenerationSha256 === left.flow.ownerGenerationSha256
    && TERMINAL_REAUTHENTICATION_CONTINUATIONS
      .get(left.flow.phase)?.has(right.flow.phase) === true;
}

function terminalReauthenticationActivated(
  left,
  right,
  leftCheckpoint,
  rightCheckpoint,
) {
  return left.terminal
    && !right.terminal
    && right.flow.eventCount === left.flow.eventCount + 1
    && left.flow.phase === 'authenticating'
    && right.flow.phase === 'authenticated_warm'
    && right.flow.sessionGeneration === left.flow.sessionGeneration
    && right.flow.ownerGenerationSha256 === left.flow.ownerGenerationSha256
    && sameJson(right.operations, left.operations)
    && right.staged === null
    && right.current.phase === 'active'
    && right.current.presenceEvidenceSha256 === null
    && right.current.readbackOnly === false
    // Failed replacement attempts can move the flow beyond the last sealed
    // checkpoint generation. Activation binds the checkpoint to the enrolled
    // flow generation instead of assuming checkpoint-generation adjacency.
    && rightCheckpoint.sessionGeneration === right.flow.sessionGeneration
    && rightCheckpoint.sessionGeneration > leftCheckpoint.sessionGeneration
    && rightCheckpoint.checkpointEpoch === leftCheckpoint.checkpointEpoch + 1
    && rightCheckpoint.previousCheckpointSha256 === leftCheckpoint.capsuleSha256
    && rightCheckpoint.capsuleSha256 !== left.current.capsuleSha256
    && (left.staged === null
      || rightCheckpoint.capsuleSha256 !== left.staged.capsuleSha256)
    // A fresh authenticated generation is a new exact transport lease. Its
    // capability digest must rotate even though the capability profile and
    // application/custody bindings remain fixed against downgrade.
    && rightCheckpoint.transportCapabilityDigest
      !== leftCheckpoint.transportCapabilityDigest
    && rightCheckpoint.restoreFence === leftCheckpoint.restoreFence
    && rightCheckpoint.capturedAtMs >= leftCheckpoint.capturedAtMs
    && sameApplicationAuthorityBinding(leftCheckpoint, rightCheckpoint);
}

export function validateAuthenticatedSessionRestoreAuthority(value) {
  checkedCanonical(value, 'authenticated-session restore authority', {
    maxDepth: 8,
    maxNodes: 256,
    maxBytes: 32 * 1024,
  });
  exactKeys(value, [
    'authorityRevision',
    'current',
    'custodyHead',
    'flow',
    'operations',
    'previousRestoreAuthoritySha256',
    'schema',
    'scope',
    'staged',
    'terminal',
  ], 'authenticated-session restore authority');
  if (value.schema !== AUTHENTICATED_SESSION_RESTORE_AUTHORITY_SCHEMA
    || typeof value.terminal !== 'boolean') {
    fail(
      'authenticated_session_restore_authority_invalid',
      'restore authority header is invalid',
    );
  }
  checkedScope(value.scope);
  checkedPositiveInteger(value.authorityRevision, 'authority revision');
  checkedDigest(
    value.previousRestoreAuthoritySha256,
    'previous restore-authority digest',
    { nullable: true },
  );
  if ((value.authorityRevision === 1)
      !== (value.previousRestoreAuthoritySha256 === null)) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'restore authority predecessor does not match its revision',
    );
  }
  const flow = checkedFlow(value.flow);
  const custodyHead = checkedCustodyHead(value.custodyHead);
  const current = checkedCheckpoint(value.current, 'current authority checkpoint');
  const staged = value.staged === null
    ? null : checkedCheckpoint(value.staged, 'staged authority checkpoint');
  const operations = checkedOperations(value.operations);
  if (value.authorityRevision === 1
    && (custodyHead.checkpointEpoch !== 1
      || current.presenceEvidenceSha256 !== null)) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'initial restore authority must begin at checkpoint epoch one',
    );
  }
  const selected = custodyHead.role === 'current' ? current : staged;
  if (selected === null || !sameCheckpointTuple(custodyHead, selected)
    || (staged === null) !== (custodyHead.role === 'current')) {
    fail(
      'authenticated_session_authority_custody_head_invalid',
      'custody head does not select the exact retained journal frontier',
    );
  }
  if (staged !== null && (staged.checkpointEpoch !== current.checkpointEpoch + 1
    || staged.sessionGeneration !== current.sessionGeneration
    || staged.previousCheckpointSha256 !== current.capsuleSha256
    || staged.capturedAtMs < current.capturedAtMs
    || staged.readbackOnly !== current.readbackOnly
    || staged.presenceEvidenceSha256 !== null
    || !sameTransportBinding(current, staged))) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'staged authority checkpoint does not exactly extend the current checkpoint',
    );
  }
  const terminal = TERMINAL_CHECKPOINT_PHASES.has(selected.phase);
  if (terminal !== value.terminal
    || !terminal && (current.phase !== 'active' && current.phase !== 'restore_claimed')
    || !terminal && staged !== null && staged.phase !== 'restore_staged'
    || terminal && ![current, staged].filter(Boolean)
      .every(checkpoint => TERMINAL_CHECKPOINT_PHASES.has(checkpoint.phase))) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'terminal state does not match the selected checkpoint frontier',
    );
  }
  if (!terminal && current.phase === 'active'
    && flow.ownerGenerationSha256 !== current.sealedOwnerGenerationSha256
    || !terminal && current.phase === 'restore_claimed'
      && flow.ownerGenerationSha256 !== current.claimOwnerGenerationSha256
    || staged?.phase === 'restore_staged'
      && (current.phase !== 'restore_claimed'
        || staged.restoreFence !== current.restoreFence
        || staged.parentRestoreFence !== current.restoreFence
        || staged.claimOwnerGenerationSha256 !== current.claimOwnerGenerationSha256
        || staged.claimTokenSha256 !== current.claimTokenSha256
        || staged.claimLeaseExpiresMs !== current.claimLeaseExpiresMs
        || staged.sealedOwnerGenerationSha256 !== current.claimOwnerGenerationSha256)) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'flow owner or staged restore claim differs from the checkpoint authority',
    );
  }
  if (!terminal && flow.sessionGeneration !== current.sessionGeneration
    || terminal && flow.sessionGeneration < selected.sessionGeneration) {
    fail(
      'authenticated_session_restore_authority_invalid',
      'flow session generation does not cover the selected checkpoint generation',
    );
  }
  return deepFreeze({
    schema: value.schema,
    scope: value.scope,
    authorityRevision: value.authorityRevision,
    previousRestoreAuthoritySha256: value.previousRestoreAuthoritySha256,
    terminal: value.terminal,
    flow,
    custodyHead,
    current,
    staged,
    operations,
  });
}

export function authenticatedSessionRestoreAuthoritySha256(value) {
  return domainSha256(
    RESTORE_AUTHORITY_DOMAIN,
    validateAuthenticatedSessionRestoreAuthority(value),
  );
}

export function validateAuthenticatedSessionAuthorityHead(value) {
  exactKeys(value, [
    'authorityRevision',
    'capsuleSha256',
    'checkpointEpoch',
    'restoreAuthoritySha256',
    'schema',
    'scope',
    'sessionGeneration',
    'terminal',
  ], 'authenticated-session external authority head');
  if (value.schema !== AUTHENTICATED_SESSION_AUTHORITY_HEAD_SCHEMA
    || typeof value.terminal !== 'boolean') {
    fail(
      'authenticated_session_authority_head_invalid',
      'external authority head header is invalid',
    );
  }
  checkedScope(value.scope);
  checkedPositiveInteger(value.authorityRevision, 'external authority revision');
  checkedPositiveInteger(value.sessionGeneration, 'external session generation');
  checkedPositiveInteger(value.checkpointEpoch, 'external checkpoint epoch');
  checkedDigest(value.capsuleSha256, 'external capsule digest');
  checkedDigest(value.restoreAuthoritySha256, 'external restore-authority digest');
  if (value.authorityRevision === 1 && value.checkpointEpoch !== 1) {
    fail(
      'authenticated_session_authority_head_invalid',
      'initial external authority head must begin at checkpoint epoch one',
    );
  }
  return frozenClone(value);
}

export function authenticatedSessionAuthorityHeadFromRestoreAuthority(value) {
  const checked = validateAuthenticatedSessionRestoreAuthority(value);
  return validateAuthenticatedSessionAuthorityHead({
    schema: AUTHENTICATED_SESSION_AUTHORITY_HEAD_SCHEMA,
    scope: checked.scope,
    authorityRevision: checked.authorityRevision,
    sessionGeneration: checked.custodyHead.sessionGeneration,
    checkpointEpoch: checked.custodyHead.checkpointEpoch,
    capsuleSha256: checked.custodyHead.capsuleSha256,
    restoreAuthoritySha256: authenticatedSessionRestoreAuthoritySha256(checked),
    terminal: checked.terminal,
  });
}

export function authenticatedSessionAuthorityHeadSha256(value) {
  return domainSha256(
    EXTERNAL_HEAD_DOMAIN,
    validateAuthenticatedSessionAuthorityHead(value),
  );
}

export function assertAuthenticatedSessionAuthorityHeadTransition(previous, next) {
  const right = validateAuthenticatedSessionAuthorityHead(next);
  if (previous === null) {
    if (right.authorityRevision !== 1 || right.checkpointEpoch !== 1
      || right.terminal) {
      fail(
        'authenticated_session_authority_transition_invalid',
        'initial external authority head must be live revision one at checkpoint epoch one',
      );
    }
    return right;
  }
  const left = validateAuthenticatedSessionAuthorityHead(previous);
  if (right.scope !== left.scope
    || !Number.isSafeInteger(left.authorityRevision + 1)
    || right.authorityRevision !== left.authorityRevision + 1
    || right.sessionGeneration < left.sessionGeneration
    || right.checkpointEpoch < left.checkpointEpoch
    || !Number.isSafeInteger(left.checkpointEpoch + 1)
    || right.checkpointEpoch > left.checkpointEpoch + 1
    || right.sessionGeneration > left.sessionGeneration && !left.terminal
    || right.restoreAuthoritySha256 === left.restoreAuthoritySha256) {
    fail(
      'authenticated_session_authority_transition_invalid',
      'external authority head is not one adjacent monotonic revision',
    );
  }
  if (right.checkpointEpoch === left.checkpointEpoch
    && (right.sessionGeneration !== left.sessionGeneration
      || right.capsuleSha256 !== left.capsuleSha256)
    || right.checkpointEpoch > left.checkpointEpoch
      && right.capsuleSha256 === left.capsuleSha256) {
    fail(
      'authenticated_session_authority_transition_invalid',
      'checkpoint identity changed without one newer checkpoint epoch',
    );
  }
  if (left.terminal) {
    const exactTombstoneAdvance = right.terminal
      && right.sessionGeneration === left.sessionGeneration
      && right.checkpointEpoch === left.checkpointEpoch
      && right.capsuleSha256 === left.capsuleSha256;
    const explicitNewGeneration = !right.terminal
      && right.sessionGeneration > left.sessionGeneration
      && right.checkpointEpoch > left.checkpointEpoch
      && right.capsuleSha256 !== left.capsuleSha256;
    if (!exactTombstoneAdvance && !explicitNewGeneration) {
      fail(
        'authenticated_session_authority_terminal_resurrection',
        'terminal authority may exit only through a newer session generation and checkpoint',
      );
    }
  }
  return right;
}

export function assertAuthenticatedSessionRestoreAuthorityTransition(previous, next) {
  const right = validateAuthenticatedSessionRestoreAuthority(next);
  if (previous === null) {
    assertAuthenticatedSessionAuthorityHeadTransition(
      null,
      authenticatedSessionAuthorityHeadFromRestoreAuthority(right),
    );
    return right;
  }
  const left = validateAuthenticatedSessionRestoreAuthority(previous);
  if (right.previousRestoreAuthoritySha256
      !== authenticatedSessionRestoreAuthoritySha256(left)) {
    fail(
      'authenticated_session_restore_authority_predecessor_invalid',
      'restore authority does not commit its exact predecessor',
    );
  }
  if (right.flow.inputSha256 !== left.flow.inputSha256
    || right.flow.eventCount < left.flow.eventCount
    || right.flow.eventCount > left.flow.eventCount + 1
    || right.flow.eventCount === left.flow.eventCount
      && !sameJson(right.flow, left.flow)
    || right.flow.eventCount === left.flow.eventCount + 1
      && right.flow.eventChainSha256 !== flowEventChainLinkSha256(
        left.flow.eventChainSha256,
        {
          ordinal: right.flow.lastEventOrdinal,
          phase: right.flow.lastEventPhase,
          detailSha256: right.flow.lastEventDetailSha256,
        },
      )
    || right.operations.count < left.operations.count
    || right.operations.count > left.operations.count + 1
    || sameProjectedAuthorityState(left, right)) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'restore authority erased, skipped, or replayed durable journal state',
    );
  }
  const leftCheckpoint = left.custodyHead.role === 'current' ? left.current : left.staged;
  const rightCheckpoint = right.custodyHead.role === 'current' ? right.current : right.staged;
  if (rightCheckpoint.custodySecurityEpoch < leftCheckpoint.custodySecurityEpoch) {
    fail(
      'authenticated_session_authority_security_epoch_rollback',
      'authenticated-session custody security epoch rolled back',
    );
  }
  const leftHead = authenticatedSessionAuthorityHeadFromRestoreAuthority(left);
  const rightHead = authenticatedSessionAuthorityHeadFromRestoreAuthority(right);
  assertAuthenticatedSessionAuthorityHeadTransition(leftHead, rightHead);
  const sameTuple = rightHead.sessionGeneration === leftHead.sessionGeneration
    && rightHead.checkpointEpoch === leftHead.checkpointEpoch
    && rightHead.capsuleSha256 === leftHead.capsuleSha256;
  const sameGenerationCheckpointAdvance = !sameTuple
    && rightHead.sessionGeneration === leftHead.sessionGeneration;
  const flowOwnerChanged = right.flow.ownerGenerationSha256
    !== left.flow.ownerGenerationSha256;
  const flowEventAdvanced = right.flow.eventCount === left.flow.eventCount + 1;
  const terminalEnrollment = terminalReauthenticationEnrollment(left, right);
  const terminalContinuation = terminalReauthenticationContinuation(left, right);
  const terminalActivation = terminalReauthenticationActivated(
    left,
    right,
    leftCheckpoint,
    rightCheckpoint,
  );
  if (!sameJson(right.operations, left.operations)
    && (!sameJson(right.flow, left.flow)
      || !sameJson(right.custodyHead, left.custodyHead)
      || !sameJson(right.current, left.current)
      || !sameJson(right.staged, left.staged)
      || right.terminal !== left.terminal)) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'operation authority changed in the same revision as another authority frontier',
    );
  }
  const liveCheckpointRotation = sameGenerationCheckpointAdvance
    && left.staged === null
    && right.staged === null
    && left.current.phase === 'active'
    && right.current.phase === 'active'
    && right.current.presenceEvidenceSha256 === null;
  const stagedCheckpointCreation = sameGenerationCheckpointAdvance
    && left.staged === null
    && right.staged !== null
    && left.current.phase === 'restore_claimed'
    && sameJson(left.current, right.current);
  if (sameGenerationCheckpointAdvance
    && (!liveCheckpointRotation && !stagedCheckpointCreation
      || !sameTransportBinding(leftCheckpoint, rightCheckpoint)
      || rightCheckpoint.capturedAtMs < leftCheckpoint.capturedAtMs
      || rightCheckpoint.restoreFence !== leftCheckpoint.restoreFence
      || rightCheckpoint.readbackOnly !== leftCheckpoint.readbackOnly
      || !sameJson(right.flow, left.flow)
      || !sameJson(right.operations, left.operations))) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'same-generation checkpoint authority changed a fixed binding or chronology',
    );
  }
  if (sameTuple && !sameTupleCheckpointTransitionIsValid(left, right)) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'same-checkpoint authority rewound its owner, claim, fence, or phase',
    );
  }
  if (left.staged === null && right.staged !== null && !stagedCheckpointCreation) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'staged checkpoint authority did not preserve the exact parent claim',
    );
  }
  if (!sameTuple
    && rightCheckpoint.previousCheckpointSha256 !== leftCheckpoint.capsuleSha256) {
    fail(
      'authenticated_session_restore_authority_predecessor_invalid',
      'new checkpoint authority does not extend the exact custody head',
    );
  }
  if ((left.terminal || right.terminal) && flowOwnerChanged && !terminalEnrollment
    || left.terminal && right.terminal && flowEventAdvanced
      && !terminalEnrollment && !terminalContinuation
    || left.terminal && !right.terminal && !terminalActivation) {
    fail(
      'authenticated_session_authority_terminal_resurrection',
      'terminal authority changed owner or authentication phase outside explicit enrollment',
    );
  }
  if (right.flow.sessionGeneration !== left.flow.sessionGeneration
    && !terminalEnrollment) {
    fail(
      'authenticated_session_restore_authority_rollback',
      'flow session generation advanced outside explicit owner enrollment',
    );
  }
  return right;
}

function checkedAuthorityAnchorCanonical(value) {
  try {
    return canonicalJson(value, {
      maxDepth: 10,
      maxNodes: 600,
      maxBytes: 64 * 1024,
    });
  } catch (error) {
    fail(
      'authenticated_session_authority_anchor_invalid',
      'authenticated-session authority anchor is not bounded canonical JSON: '
        + (error?.message ?? 'unknown canonicalization failure'),
    );
  }
}

export function validateAuthenticatedSessionAuthorityAnchor(value) {
  checkedAuthorityAnchorCanonical(value);
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(
      'authenticated_session_authority_anchor_invalid',
      'authenticated-session authority anchor is not an object',
    );
  }
  const actual = Object.keys(value).sort();
  const expected = [
    'ownerGenerationLedger',
    'previousAuthorityAnchorSha256',
    'restoreAuthority',
    'schema',
  ].sort();
  if (actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])
    || value.schema !== AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA
    || value.previousAuthorityAnchorSha256 !== null
      && !SHA256_HEX.test(value.previousAuthorityAnchorSha256 ?? '')) {
    fail(
      'authenticated_session_authority_anchor_invalid',
      'authenticated-session authority anchor has an invalid fixed shape',
    );
  }
  const restoreAuthority = validateAuthenticatedSessionRestoreAuthority(
    value.restoreAuthority,
  );
  const ledger = value.ownerGenerationLedger;
  if (!Array.isArray(ledger)
    || ledger.length < 1
    || ledger.length > AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS
    || ledger.some(entry => !SHA256_HEX.test(entry ?? ''))
    || new Set(ledger).size !== ledger.length
    || ledger.at(-1) !== restoreAuthority.flow.ownerGenerationSha256) {
    fail(
      'authenticated_session_authority_owner_ledger_invalid',
      'authenticated-session owner-generation ledger is invalid, duplicated, or has the wrong tail',
    );
  }
  if ((restoreAuthority.authorityRevision === 1)
      !== (value.previousAuthorityAnchorSha256 === null)) {
    fail(
      'authenticated_session_authority_anchor_invalid',
      'authenticated-session authority anchor predecessor does not match its revision',
    );
  }
  return deepFreeze(JSON.parse(canonicalJson({
    schema: value.schema,
    previousAuthorityAnchorSha256: value.previousAuthorityAnchorSha256,
    ownerGenerationLedger: ledger,
    restoreAuthority,
  })));
}

export function authenticatedSessionAuthorityAnchorSha256(value) {
  return domainSha256(
    AUTHORITY_ANCHOR_DOMAIN,
    validateAuthenticatedSessionAuthorityAnchor(value),
    {
      maxDepth: 10,
      maxNodes: 600,
      maxBytes: 64 * 1024,
    },
  );
}

export function authenticatedSessionAuthorityAnchorFromRestoreAuthority(
  previousAnchor,
  nextRestoreAuthority,
) {
  const next = validateAuthenticatedSessionRestoreAuthority(nextRestoreAuthority);
  if (previousAnchor === null) {
    assertAuthenticatedSessionRestoreAuthorityTransition(null, next);
    return validateAuthenticatedSessionAuthorityAnchor({
      schema: AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
      previousAuthorityAnchorSha256: null,
      ownerGenerationLedger: [next.flow.ownerGenerationSha256],
      restoreAuthority: next,
    });
  }

  const previous = validateAuthenticatedSessionAuthorityAnchor(previousAnchor);
  assertAuthenticatedSessionRestoreAuthorityTransition(
    previous.restoreAuthority,
    next,
  );
  const previousOwner = previous.restoreAuthority.flow.ownerGenerationSha256;
  const nextOwner = next.flow.ownerGenerationSha256;
  let ownerGenerationLedger = previous.ownerGenerationLedger;
  if (nextOwner !== previousOwner) {
    if (previous.ownerGenerationLedger.includes(nextOwner)) {
      fail(
        'authenticated_session_authority_owner_generation_reuse',
        'authenticated-session owner generation was already retired',
      );
    }
    if (previous.ownerGenerationLedger.length
      >= AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS) {
      fail(
        'authenticated_session_authority_owner_ledger_exhausted',
        'authenticated-session owner-generation ledger is full',
      );
    }
    ownerGenerationLedger = [...previous.ownerGenerationLedger, nextOwner];
  }
  return validateAuthenticatedSessionAuthorityAnchor({
    schema: AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
    previousAuthorityAnchorSha256:
      authenticatedSessionAuthorityAnchorSha256(previous),
    ownerGenerationLedger,
    restoreAuthority: next,
  });
}

export const authenticatedSessionAuthorityHeadVersion = () =>
  'p1-authenticated-session-authority-head-v2';
