import { createHash } from 'node:crypto';
import { DatabaseSync, StatementSync } from 'node:sqlite';

import { canonicalJson } from './canonical-json.mjs';
import { authenticatedSessionAuthorityOwnerSha256 } from './authenticated-session-authority-head.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SHA256 = /^[a-f0-9]{64}$/u;
const CAPABILITY = /^cap_sha256:[a-f0-9]{64}$/u;
const MAX_OPERATIONS = 65_536;
const MAX_JOB_EVENTS = 16;
const MAX_ATTEMPT_EVENTS = 16;
const MAX_ROW_BYTES = 256 * 1024;
const MAX_SCAN_BYTES = 8 * 1024 * 1024;
const LINK_DOMAIN = 'APC-SOURCE-SESSION-ACTION-LINK-V1\0';
const CHILD_DOMAIN = 'APC-SOURCE-SESSION-ACTION-CHILD-FRONTIER-V1\0';
const JOB_EVENT_DOMAIN = 'APC-SOURCE-SESSION-ACTION-JOB-EVENT-V1\0';
const ATTEMPT_EVENT_DOMAIN = 'APC-SOURCE-SESSION-ACTION-ATTEMPT-EVENT-V1\0';
const OPERATION_PHASES = new Set([
  'in_progress', 'complete', 'failed', 'expired', 'reauth_required',
  'session_closed', 'acknowledged',
]);
const TERMINAL_SOURCE_ACTION_PHASES = new Set([
  'postcondition_observed', 'unknown_outcome',
]);
const TERMINAL_CHILD_PHASES = new Set([
  'unsupported', 'failed', 'expired', 'reauth_required', 'verified',
  'verified_no_effect', 'postcondition_observed', 'unknown_outcome',
]);
const SOURCE_ACTION_RECEIPT_KEYS = [
  'admissionSha256', 'afterRead', 'attemptId', 'automaticRedispatch', 'beforeRead',
  'capabilityId', 'dispatchEvidence', 'effectCausalityProved', 'jobId', 'mutation',
  'predicateProgramSha256', 'predicateSatisfiedBeforeDispatch', 'rawArgumentsIncluded',
  'rawResponseBodyIncluded', 'readArgumentsSha256', 'readRequestSha256', 'reasonCode',
  'receiptSha256', 'schema', 'semanticOutcomeProved', 'status',
  'uniqueCreationProved', 'writeArgumentsSha256', 'writeRequestSha256',
];
const RESERVATION_KEYS = [
  'admissionSha256', 'approvalSha256', 'automaticRedispatch', 'capabilityId',
  'effectKey', 'jobId', 'operationId', 'requestSha256', 'schema', 'sessionScopeId',
];

const DATABASE_PREPARE = DatabaseSync.prototype.prepare;
const STATEMENT_ALL = StatementSync.prototype.all;
const STATEMENT_GET = StatementSync.prototype.get;

const JOB_TRANSITIONS = new Map([
  ['compiling', new Set(['approval_required', 'unsupported', 'failed', 'reauth_required'])],
  ['approval_required', new Set(['approved', 'expired', 'reauth_required'])],
  ['approved', new Set(['approval_required', 'dispatch_intent_durable', 'reauth_required'])],
  ['dispatch_intent_durable', new Set(['dispatching', 'verifying', 'unknown_outcome'])],
  ['dispatching', new Set(['verifying', 'unknown_outcome'])],
  ['verifying', new Set(['verified', 'verified_no_effect', 'postcondition_observed', 'unknown_outcome'])],
  ['verified', new Set()], ['verified_no_effect', new Set()],
  ['postcondition_observed', new Set()], ['unknown_outcome', new Set()],
  ['unsupported', new Set()], ['failed', new Set()], ['expired', new Set()],
  ['reauth_required', new Set()],
]);
const SETTLEMENT_TRANSITIONS = new Map([
  ['planned', new Set(['approved'])],
  ['approved', new Set(['dispatch_intent_durable', 'planned'])],
  ['dispatch_intent_durable', new Set(['dispatching', 'verifying'])],
  ['dispatching', new Set(['verifying'])],
  ['verifying', new Set(['verified_effect', 'verified_no_effect', 'observed_postcondition', 'uncertain'])],
  ['verified_effect', new Set(['settled_success'])],
  ['verified_no_effect', new Set(['settled_no_effect', 'planned'])],
  ['observed_postcondition', new Set(['settled_postcondition'])],
  ['uncertain', new Set(['settled_uncertain'])],
  ['settled_success', new Set()], ['settled_no_effect', new Set()],
  ['settled_postcondition', new Set()], ['settled_uncertain', new Set()],
]);

export class SourceSessionActionAuthorityFrontierError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SourceSessionActionAuthorityFrontierError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new SourceSessionActionAuthorityFrontierError(code, message);
}

function digest(domain, value) {
  return createHash('sha256').update(domain).update(canonicalJson(value)).digest('hex');
}

function snapshot(value, field, options = {}) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: options.maxDepth ?? 32,
      maxNodes: options.maxNodes ?? 10_000,
      maxBytes: options.maxBytes ?? MAX_SCAN_BYTES,
    }));
  } catch {
    fail('source_session_action_authority_frontier_invalid', `${field} is not bounded inert data`);
  }
}

function frozen(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) frozen(child);
  return Object.freeze(value);
}

function all(database, sql, parameters = []) {
  try {
    return Reflect.apply(STATEMENT_ALL, Reflect.apply(DATABASE_PREPARE, database, [sql]), parameters);
  } catch {
    fail('source_session_action_authority_frontier_database_invalid', 'source-action authority frontier cannot read its native journal tables');
  }
}

function get(database, sql, parameters = []) {
  try {
    return Reflect.apply(STATEMENT_GET, Reflect.apply(DATABASE_PREPARE, database, [sql]), parameters);
  } catch {
    fail('source_session_action_authority_frontier_database_invalid', 'source-action authority frontier cannot read its native journal tables');
  }
}

function checkedHash(value, field) {
  if (!SHA256.test(value ?? '')) fail('source_session_action_authority_frontier_join_invalid', `${field} is invalid`);
  return value;
}

function checkedOpaque(value, field, maximum = 256) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    fail('source_session_action_authority_frontier_join_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedInteger(value, field, { positive = false } = {}) {
  if (!Number.isSafeInteger(Number(value)) || Number(value) < (positive ? 1 : 0)) {
    fail('source_session_action_authority_frontier_join_invalid', `${field} is invalid`);
  }
  return Number(value);
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('source_session_action_authority_frontier_join_invalid', `${field} is invalid`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail('source_session_action_authority_frontier_join_invalid', `${field} has an invalid fixed shape`);
  }
}

function parsedJson(raw, field) {
  if (typeof raw !== 'string' || Buffer.byteLength(raw, 'utf8') > MAX_ROW_BYTES) {
    fail('source_session_action_authority_frontier_budget_invalid', `${field} exceeds its bounded durable size`);
  }
  try {
    return snapshot(JSON.parse(raw), field, { maxDepth: 64, maxNodes: 50_000, maxBytes: MAX_ROW_BYTES });
  } catch (error) {
    if (error instanceof SourceSessionActionAuthorityFrontierError) throw error;
    fail('source_session_action_authority_frontier_join_invalid', `${field} is not valid durable JSON`);
  }
}

function chain(domain, events) {
  return events.reduce((previous, event) => digest(domain, { previous, ...event }), null);
}

function validatePreflight(database, flowId) {
  const counts = get(database, `
    SELECT
      (SELECT count(*) FROM (SELECT 1 FROM authenticated_session_source_action_links
        WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})) AS links,
      (SELECT count(*) FROM (SELECT 1 FROM authenticated_session_operations
        WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})) AS operations,
      (SELECT coalesce(sum(length(CAST(public_json AS BLOB))), 0) FROM (
        SELECT public_json FROM jobs WHERE job_id IN (SELECT job_id
          FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${MAX_OPERATIONS + 1})) AS job_bytes,
      (SELECT coalesce(max(length(CAST(public_json AS BLOB))), 0) FROM (SELECT public_json FROM jobs WHERE job_id IN (SELECT job_id
        FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${MAX_OPERATIONS + 1})) AS job_max_bytes,
      (SELECT coalesce(sum(length(CAST(detail_json AS BLOB))), 0) FROM (
        SELECT detail_json FROM job_events WHERE job_id IN (SELECT job_id
          FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${(MAX_OPERATIONS * MAX_JOB_EVENTS) + 1})) AS job_event_bytes,
      (SELECT coalesce(max(length(CAST(detail_json AS BLOB))), 0) FROM (SELECT detail_json FROM job_events WHERE job_id IN (SELECT job_id
        FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${(MAX_OPERATIONS * MAX_JOB_EVENTS) + 1})) AS job_event_max_bytes,
      (SELECT count(*) FROM (SELECT 1 FROM job_events WHERE job_id IN (SELECT job_id
        FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${(MAX_OPERATIONS * MAX_JOB_EVENTS) + 1})) AS job_events,
      (SELECT coalesce(sum(length(CAST(detail_json AS BLOB))), 0) FROM (
        SELECT detail_json FROM attempt_events WHERE attempt_id IN (SELECT attempt_id
          FROM settlement_bindings WHERE job_id IN (SELECT job_id
            FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
          LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${(MAX_OPERATIONS * MAX_ATTEMPT_EVENTS) + 1})) AS attempt_event_bytes,
      (SELECT coalesce(max(length(CAST(detail_json AS BLOB))), 0) FROM (SELECT detail_json FROM attempt_events WHERE attempt_id IN (SELECT attempt_id
        FROM settlement_bindings WHERE job_id IN (SELECT job_id
          FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${MAX_OPERATIONS + 1}) LIMIT ${(MAX_OPERATIONS * MAX_ATTEMPT_EVENTS) + 1})) AS attempt_event_max_bytes,
      (SELECT count(*) FROM (SELECT 1 FROM attempt_events WHERE attempt_id IN (SELECT attempt_id
        FROM settlement_bindings WHERE job_id IN (SELECT job_id
          FROM authenticated_session_source_action_links WHERE flow_id = ? LIMIT ${MAX_OPERATIONS + 1})
        LIMIT ${MAX_OPERATIONS + 1}) LIMIT ${(MAX_OPERATIONS * MAX_ATTEMPT_EVENTS) + 1})) AS attempt_events
  `, [flowId, flowId, flowId, flowId, flowId, flowId, flowId, flowId, flowId, flowId]);
  const links = checkedInteger(counts?.links, 'source-action link count');
  const operations = checkedInteger(counts?.operations, 'operation count');
  const jobEvents = checkedInteger(counts?.job_events, 'source-action job event count');
  const attemptEvents = checkedInteger(counts?.attempt_events, 'source-action attempt event count');
  const bytes = ['job_bytes', 'job_event_bytes', 'attempt_event_bytes']
    .reduce((total, key) => total + checkedInteger(counts?.[key], key), 0);
  const largest = ['job_max_bytes', 'job_event_max_bytes', 'attempt_event_max_bytes']
    .some(key => checkedInteger(counts?.[key], key) > MAX_ROW_BYTES);
  if (links > MAX_OPERATIONS || operations > MAX_OPERATIONS || jobEvents > links * MAX_JOB_EVENTS
    || attemptEvents > links * MAX_ATTEMPT_EVENTS || bytes > MAX_SCAN_BYTES || largest) {
    fail('source_session_action_authority_frontier_budget_invalid', 'source-action authority frontier exceeds its fixed scan budget');
  }
  const malformed = get(database, `
    SELECT count(*) AS count FROM (
      SELECT flow_id, operation_id, session_generation, owner_generation, input_sha256,
        session_scope_id, job_id, capability_id, admission_sha256, created_ms
      FROM authenticated_session_source_action_links WHERE flow_id = ?
      LIMIT ${MAX_OPERATIONS + 1}
    ) WHERE typeof(flow_id) != 'text' OR typeof(operation_id) != 'text'
      OR typeof(session_generation) != 'integer' OR typeof(owner_generation) != 'text'
      OR typeof(input_sha256) != 'text' OR typeof(session_scope_id) != 'text'
      OR typeof(job_id) != 'text' OR typeof(capability_id) != 'text'
      OR typeof(admission_sha256) != 'text' OR typeof(created_ms) != 'integer'
      OR length(CAST(flow_id AS BLOB)) > 64 OR length(CAST(operation_id AS BLOB)) > 64
      OR length(CAST(owner_generation AS BLOB)) > 256 OR length(CAST(input_sha256 AS BLOB)) != 64
      OR length(CAST(session_scope_id AS BLOB)) > 256 OR length(CAST(job_id AS BLOB)) > 64
      OR length(CAST(capability_id AS BLOB)) > 80 OR length(CAST(admission_sha256 AS BLOB)) != 64
  `, [flowId]);
  if (checkedInteger(malformed?.count, 'source-action malformed link count') !== 0) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action durable link identities are malformed');
  }
  const childMalformed = get(database, `
    SELECT count(*) AS count FROM (
      SELECT j.job_id, j.phase, j.capability_id AS job_capability, j.session_scope_id,
        j.input_sha256, j.owner_generation, j.public_json, j.created_ms, j.updated_ms,
        s.admission_sha256, s.capability_id AS source_capability,
        s.accepted_read_statuses_sha256, s.write_request_sha256, s.read_request_sha256,
        s.predicate_program_sha256, s.write_arguments_sha256, s.read_arguments_sha256,
        s.created_ms AS source_created_ms
      FROM authenticated_session_source_action_links AS l
      LEFT JOIN jobs AS j ON j.job_id = l.job_id
      LEFT JOIN source_action_jobs AS s ON s.job_id = l.job_id
      WHERE l.flow_id = ? LIMIT ${MAX_OPERATIONS + 1}
    ) WHERE typeof(job_id) != 'text' OR typeof(phase) != 'text'
      OR typeof(job_capability) != 'text' OR typeof(session_scope_id) != 'text'
      OR typeof(input_sha256) != 'text' OR typeof(owner_generation) != 'text'
      OR typeof(public_json) != 'text' OR typeof(created_ms) != 'integer'
      OR typeof(updated_ms) != 'integer' OR typeof(admission_sha256) != 'text'
      OR typeof(source_capability) != 'text' OR typeof(accepted_read_statuses_sha256) != 'text'
      OR typeof(write_request_sha256) != 'text' OR typeof(read_request_sha256) != 'text'
      OR typeof(predicate_program_sha256) != 'text' OR typeof(write_arguments_sha256) != 'text'
      OR typeof(read_arguments_sha256) != 'text' OR typeof(source_created_ms) != 'integer'
      OR length(CAST(job_id AS BLOB)) > 64 OR length(CAST(phase AS BLOB)) > 96
      OR length(CAST(job_capability AS BLOB)) > 80 OR length(CAST(session_scope_id AS BLOB)) > 256
      OR length(CAST(input_sha256 AS BLOB)) != 64 OR length(CAST(owner_generation AS BLOB)) > 256
      OR length(CAST(public_json AS BLOB)) > ${MAX_ROW_BYTES}
      OR length(CAST(admission_sha256 AS BLOB)) != 64 OR length(CAST(source_capability AS BLOB)) > 80
      OR length(CAST(accepted_read_statuses_sha256 AS BLOB)) != 64
      OR length(CAST(write_request_sha256 AS BLOB)) != 64 OR length(CAST(read_request_sha256 AS BLOB)) != 64
      OR length(CAST(predicate_program_sha256 AS BLOB)) != 64
      OR length(CAST(write_arguments_sha256 AS BLOB)) != 64 OR length(CAST(read_arguments_sha256 AS BLOB)) != 64
  `, [flowId]);
  if (checkedInteger(childMalformed?.count, 'source-action malformed child count') !== 0) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action durable child identities are malformed');
  }
}

function checkedStructuredAction(value) {
  const action = snapshot(value, 'structured source action', { maxDepth: 16, maxNodes: 256, maxBytes: 32 * 1024 });
  exactKeys(action, ['acceptedReadStatuses', 'readArgumentsSha256', 'readOperationId', 'schema', 'writeArgumentsSha256', 'writeOperationId'], 'structured source action');
  if (action.schema !== 'apc-structured-source-action-selection.v1'
    || !/^apc-operation:[a-f0-9]{64}$/u.test(action.writeOperationId ?? '')
    || !/^apc-operation:[a-f0-9]{64}$/u.test(action.readOperationId ?? '')
    || !Array.isArray(action.acceptedReadStatuses) || action.acceptedReadStatuses.length < 1
    || action.acceptedReadStatuses.length > 32
    || action.acceptedReadStatuses.some(status => !Number.isSafeInteger(status) || status < 100 || status > 599)
    || action.acceptedReadStatuses.some((status, index) => index > 0 && status <= action.acceptedReadStatuses[index - 1])) {
    fail('source_session_action_authority_frontier_join_invalid', 'structured source action selection is invalid');
  }
  checkedHash(action.writeArgumentsSha256, 'structured source write arguments digest');
  checkedHash(action.readArgumentsSha256, 'structured source read arguments digest');
  return action;
}

function sourceBindingFromRow(row) {
  if (!row || !CAPABILITY.test(row.capability_id ?? '')) {
    fail('source_session_action_authority_frontier_join_invalid', 'source action binding is missing or invalid');
  }
  const value = {
    admissionSha256: row.admission_sha256,
    capabilityId: row.capability_id,
    acceptedReadStatusesSha256: row.accepted_read_statuses_sha256,
    writeRequestSha256: row.write_request_sha256,
    readRequestSha256: row.read_request_sha256,
    predicateProgramSha256: row.predicate_program_sha256,
    writeArgumentsSha256: row.write_arguments_sha256,
    readArgumentsSha256: row.read_arguments_sha256,
  };
  for (const [key, item] of Object.entries(value)) {
    if (key !== 'capabilityId') checkedHash(item, `source action ${key}`);
  }
  return value;
}

function checkedTerminalReceipt(detail, job, source) {
  exactKeys(detail, SOURCE_ACTION_RECEIPT_KEYS, 'source-action terminal receipt');
  if (detail.schema !== 'apc-source-action-receipt.v1'
    || !TERMINAL_SOURCE_ACTION_PHASES.has(detail.status)
    || detail.status !== job.phase || detail.jobId !== job.job_id
    || detail.capabilityId !== source.capabilityId
    || detail.admissionSha256 !== source.admissionSha256
    || detail.predicateProgramSha256 !== source.predicateProgramSha256
    || detail.writeRequestSha256 !== source.writeRequestSha256
    || detail.readRequestSha256 !== source.readRequestSha256
    || detail.writeArgumentsSha256 !== source.writeArgumentsSha256
    || detail.readArgumentsSha256 !== source.readArgumentsSha256
    || !UUID.test(detail.attemptId ?? '') || !SHA256.test(detail.receiptSha256 ?? '')
    || detail.automaticRedispatch !== false || detail.rawArgumentsIncluded !== false
    || detail.rawResponseBodyIncluded !== false || detail.effectCausalityProved !== false
    || detail.semanticOutcomeProved !== false || detail.uniqueCreationProved !== false
    || ![true, false, null].includes(detail.predicateSatisfiedBeforeDispatch)) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action terminal receipt is detached');
  }
  return detail;
}

function checkedAttemptDetail(phase, detail, job, source, attemptId) {
  if (['planned', 'approved', 'dispatch_intent_durable'].includes(phase)) {
    exactKeys(detail, RESERVATION_KEYS, 'source-action dispatch reservation');
    if (detail.schema !== 'apc-source-action-dispatch-reservation.v1'
      || detail.jobId !== job.job_id || detail.capabilityId !== source.capabilityId
      || detail.admissionSha256 !== source.admissionSha256
      || detail.requestSha256 !== source.writeRequestSha256
      || detail.sessionScopeId !== job.session_scope_id
      || detail.automaticRedispatch !== false || !SHA256.test(detail.approvalSha256 ?? '')
      || checkedOpaque(detail.operationId, 'source-action settlement operation') !== detail.operationId
      || checkedOpaque(detail.effectKey, 'source-action settlement effect key') !== detail.effectKey) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action reservation event is detached');
    }
    return;
  }
  if (phase === 'dispatching') {
    exactKeys(detail, ['jobId'], 'source-action dispatching event');
    if (detail.jobId !== job.job_id) fail('source_session_action_authority_frontier_event_invalid', 'source-action dispatching event is detached');
    return;
  }
  if (phase === 'verifying') {
    const keys = Object.keys(detail).sort();
    const regular = ['jobId', 'mutation'];
    const recovery = ['jobId', 'reasonCode'];
    if ((keys.length !== regular.length || keys.some((key, index) => key !== regular[index]))
      && (keys.length !== recovery.length || keys.some((key, index) => key !== recovery[index]))) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action verifying event shape is invalid');
    }
    if (detail.jobId !== job.job_id) fail('source_session_action_authority_frontier_event_invalid', 'source-action verifying event is detached');
    if (Object.hasOwn(detail, 'mutation')) {
      exactKeys(detail.mutation, ['redirected', 'responseBytes', 'responseSha256', 'status', 'transport'], 'source-action verifying mutation');
      if (detail.mutation.transport === 'unknown') {
        if (detail.mutation.status !== null || detail.mutation.responseSha256 !== null
          || detail.mutation.responseBytes !== null || detail.mutation.redirected !== null) {
          fail('source_session_action_authority_frontier_event_invalid', 'source-action unknown verifying mutation is detached');
        }
      } else if (detail.mutation.transport !== 'response_received'
        || !Number.isInteger(detail.mutation.status) || detail.mutation.status < 100 || detail.mutation.status > 599
        || !SHA256.test(detail.mutation.responseSha256 ?? '')
        || !Number.isSafeInteger(detail.mutation.responseBytes) || detail.mutation.responseBytes < 0
        || typeof detail.mutation.redirected !== 'boolean') {
        fail('source_session_action_authority_frontier_event_invalid', 'source-action verifying mutation is invalid');
      }
    } else if (typeof detail.reasonCode !== 'string' || !/^[a-z][a-z0-9_]{0,127}$/u.test(detail.reasonCode)) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action recovery verification reason is invalid');
    }
    return;
  }
  if (['observed_postcondition', 'uncertain', 'settled_postcondition', 'settled_uncertain'].includes(phase)) {
    checkedTerminalReceipt(detail, { ...job, phase: detail.status }, source);
    if (detail.attemptId !== attemptId) fail('source_session_action_authority_frontier_event_invalid', 'source-action terminal attempt differs from its receipt');
    return;
  }
  fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement event phase is unsupported');
}

function validateJobEvents(database, job, source) {
  const rows = all(database, `SELECT ordinal, phase, detail_json, created_ms FROM job_events
    WHERE job_id = ? ORDER BY ordinal LIMIT ?`, [job.job_id, MAX_JOB_EVENTS + 1]);
  if (rows.length === 0 || rows.length > MAX_JOB_EVENTS) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action child job event count is invalid');
  }
  let priorPhase = null;
  let priorMs = -1;
  const events = rows.map((row, index) => {
    if (checkedInteger(row.ordinal, 'job event ordinal') !== index
      || typeof row.phase !== 'string' || row.phase.length < 1 || row.phase.length > 96) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action child job event ordering is invalid');
    }
    const createdMs = checkedInteger(row.created_ms, 'job event timestamp');
    if (createdMs < priorMs || (priorPhase !== null && !JOB_TRANSITIONS.get(priorPhase)?.has(row.phase))) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action child job event chain is invalid');
    }
    priorPhase = row.phase;
    priorMs = createdMs;
    const detail = parsedJson(row.detail_json, 'source-action child job event');
    if (TERMINAL_SOURCE_ACTION_PHASES.has(row.phase)) {
      checkedTerminalReceipt(detail, job, source);
    } else if (detail.kind !== 'source_action' || detail.status !== row.phase
      || (row.phase !== 'compiling' && detail.jobId !== job.job_id)
      || (detail.capabilityId !== undefined && detail.capabilityId !== source.capabilityId)) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action child job event detail is detached');
    }
    return { ordinal: index, phase: row.phase, detailSha256: digest('', detail), createdMs };
  });
  if (events[0].phase !== 'compiling' || events.at(-1).phase !== job.phase
    || events[0].createdMs !== checkedInteger(job.created_ms, 'job creation timestamp')
    || priorMs !== checkedInteger(job.updated_ms, 'job update timestamp')) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action child job current phase is detached');
  }
  const currentDetail = parsedJson(job.public_json, 'source-action child job public state');
  if ((TERMINAL_SOURCE_ACTION_PHASES.has(job.phase)
      ? (checkedTerminalReceipt(currentDetail, job, source), false)
      : currentDetail.kind !== 'source_action' || currentDetail.status !== job.phase)
    || canonicalJson(currentDetail) !== canonicalJson(parsedJson(rows.at(-1).detail_json, 'source-action child job current event'))) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action child job current public state is detached');
  }
  return { eventCount: events.length, eventChainSha256: chain(JOB_EVENT_DOMAIN, events), publicStateSha256: digest('', currentDetail) };
}

function validateSettlement(database, job, source) {
  const preflight = get(database, `
    SELECT count(*) AS count, coalesce(max(length(CAST(attempt_id AS BLOB))), 0) AS attempt_id_bytes,
      coalesce(max(length(CAST(operation_id AS BLOB))), 0) AS operation_id_bytes,
      coalesce(max(length(CAST(effect_key AS BLOB))), 0) AS effect_key_bytes,
      coalesce(max(length(CAST(capability_id AS BLOB))), 0) AS capability_bytes,
      coalesce(max(length(CAST(resolved_request_sha256 AS BLOB))), 0) AS request_bytes,
      coalesce(max(length(CAST(approval_sha256 AS BLOB))), 0) AS approval_bytes,
      coalesce(max(length(CAST(session_scope_id AS BLOB))), 0) AS scope_bytes,
      coalesce(min(typeof(attempt_id) = 'text' AND typeof(capability_id) = 'text'
        AND typeof(operation_id) = 'text' AND typeof(effect_key) = 'text'
        AND typeof(resolved_request_sha256) = 'text' AND typeof(approval_sha256) = 'text'
        AND typeof(session_scope_id) = 'text' AND typeof(created_ms) = 'integer'), 1) AS types_valid
    FROM (SELECT attempt_id, capability_id, operation_id, effect_key,
      resolved_request_sha256, approval_sha256, session_scope_id, created_ms
      FROM settlement_bindings WHERE job_id = ? LIMIT 2)
  `, [job.job_id]);
  const count = checkedInteger(preflight?.count, 'settlement binding count');
  if (count > 1 || (count === 1 && (
    checkedInteger(preflight?.types_valid, 'settlement binding type marker') !== 1
    || checkedInteger(preflight?.attempt_id_bytes, 'settlement attempt identity bytes') > 64
    || checkedInteger(preflight?.operation_id_bytes, 'settlement operation identity bytes') > 256
    || checkedInteger(preflight?.effect_key_bytes, 'settlement effect identity bytes') > 256
    || checkedInteger(preflight?.capability_bytes, 'settlement capability bytes') > 80
    || checkedInteger(preflight?.request_bytes, 'settlement request digest bytes') !== 64
    || checkedInteger(preflight?.approval_bytes, 'settlement approval digest bytes') !== 64
    || checkedInteger(preflight?.scope_bytes, 'settlement scope bytes') > 256))) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action settlement binding preflight is invalid');
  }
  const dispatchPhases = new Set([
    'dispatch_intent_durable', 'dispatching', 'verifying',
    'postcondition_observed', 'unknown_outcome',
  ]);
  const bindings = all(database, 'SELECT * FROM settlement_bindings WHERE job_id = ? LIMIT 2', [job.job_id]);
  if (bindings.length > 1) fail('source_session_action_authority_frontier_join_invalid', 'source-action child has multiple settlement attempts');
  if (bindings.length === 0) {
    if (dispatchPhases.has(job.phase)) fail('source_session_action_authority_frontier_join_invalid', 'source-action dispatch phase lacks its exact settlement attempt');
    return null;
  }
  if (!dispatchPhases.has(job.phase)) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action pre-intent or terminal-without-dispatch child has a settlement attempt');
  }
  const binding = bindings[0];
  if (!UUID.test(binding.attempt_id ?? '') || binding.capability_id !== source.capabilityId
    || binding.resolved_request_sha256 !== source.writeRequestSha256
    || binding.session_scope_id !== job.session_scope_id
    || typeof binding.operation_id !== 'string' || binding.operation_id.length === 0
    || typeof binding.effect_key !== 'string' || binding.effect_key.length === 0
    || !SHA256.test(binding.approval_sha256 ?? '')) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action settlement binding is detached');
  }
  const attemptPreflight = get(database, `
    SELECT count(*) AS count, coalesce(max(length(CAST(attempt_id AS BLOB))), 0) AS id_bytes,
      coalesce(max(length(CAST(kind AS BLOB))), 0) AS kind_bytes,
      coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
      coalesce(max(length(CAST(input_sha256 AS BLOB))), 0) AS input_bytes,
      coalesce(min(typeof(attempt_id) = 'text' AND typeof(kind) = 'text'
        AND typeof(phase) = 'text' AND typeof(input_sha256) = 'text'
        AND typeof(created_ms) = 'integer' AND typeof(updated_ms) = 'integer'), 1) AS types_valid
    FROM (SELECT attempt_id, kind, phase, input_sha256, created_ms, updated_ms
      FROM attempts WHERE attempt_id = ? LIMIT 2)
  `, [binding.attempt_id]);
  if (checkedInteger(attemptPreflight?.count, 'settlement attempt count') !== 1
    || checkedInteger(attemptPreflight?.types_valid, 'settlement attempt type marker') !== 1
    || checkedInteger(attemptPreflight?.id_bytes, 'settlement attempt ID bytes') > 64
    || checkedInteger(attemptPreflight?.kind_bytes, 'settlement attempt kind bytes') > 64
    || checkedInteger(attemptPreflight?.phase_bytes, 'settlement attempt phase bytes') > 96
    || checkedInteger(attemptPreflight?.input_bytes, 'settlement attempt input digest bytes') !== 64) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action settlement attempt preflight is invalid');
  }
  const eventPreflight = get(database, `
    SELECT count(*) AS count, coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
      coalesce(max(length(CAST(detail_json AS BLOB))), 0) AS detail_bytes,
      coalesce(min(typeof(ordinal) = 'integer' AND typeof(phase) = 'text'
        AND typeof(detail_json) = 'text' AND typeof(created_ms) = 'integer'), 1) AS types_valid
    FROM (SELECT ordinal, phase, detail_json, created_ms FROM attempt_events
      WHERE attempt_id = ? ORDER BY ordinal LIMIT ${MAX_ATTEMPT_EVENTS + 1})
  `, [binding.attempt_id]);
  if (checkedInteger(eventPreflight?.count, 'settlement event count') === 0
    || checkedInteger(eventPreflight?.count, 'settlement event count') > MAX_ATTEMPT_EVENTS
    || checkedInteger(eventPreflight?.types_valid, 'settlement event type marker') !== 1
    || checkedInteger(eventPreflight?.phase_bytes, 'settlement event phase bytes') > 96
    || checkedInteger(eventPreflight?.detail_bytes, 'settlement event detail bytes') > MAX_ROW_BYTES) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement event preflight is invalid');
  }
  const attempt = get(database, 'SELECT * FROM attempts WHERE attempt_id = ?', [binding.attempt_id]);
  if (!attempt || attempt.kind !== 'settlement') fail('source_session_action_authority_frontier_join_invalid', 'source-action settlement attempt is missing');
  const bindingCreatedMs = checkedInteger(binding.created_ms, 'settlement creation timestamp');
  if (bindingCreatedMs !== checkedInteger(attempt.created_ms, 'attempt creation timestamp')) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action settlement binding and attempt creation timestamps differ');
  }
  const rows = all(database, `SELECT ordinal, phase, detail_json, created_ms FROM attempt_events
    WHERE attempt_id = ? ORDER BY ordinal LIMIT ?`, [binding.attempt_id, MAX_ATTEMPT_EVENTS + 1]);
  if (rows.length === 0 || rows.length > MAX_ATTEMPT_EVENTS) fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement event count is invalid');
  let previous = null;
  let previousMs = -1;
  const events = rows.map((row, index) => {
    if (checkedInteger(row.ordinal, 'attempt event ordinal') !== index
      || typeof row.phase !== 'string' || row.phase.length < 1 || row.phase.length > 96) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement event ordering is invalid');
    }
    const createdMs = checkedInteger(row.created_ms, 'attempt event timestamp');
    if (createdMs < previousMs || (previous !== null && !SETTLEMENT_TRANSITIONS.get(previous)?.has(row.phase))) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement event chain is invalid');
    }
    previous = row.phase; previousMs = createdMs;
    const detail = parsedJson(row.detail_json, 'source-action settlement event');
    checkedAttemptDetail(row.phase, detail, job, source, binding.attempt_id);
    if (['planned', 'approved', 'dispatch_intent_durable'].includes(row.phase)
      && (detail.approvalSha256 !== binding.approval_sha256
        || detail.operationId !== binding.operation_id
        || detail.effectKey !== binding.effect_key)) {
      fail('source_session_action_authority_frontier_event_invalid', 'source-action reservation event differs from its exact settlement binding');
    }
    return { ordinal: index, phase: row.phase, detailSha256: digest('', detail), createdMs };
  });
  if (events[0].phase !== 'planned' || events.at(-1).phase !== attempt.phase
    || attempt.input_sha256 !== source.writeRequestSha256
    || events[0].createdMs !== checkedInteger(attempt.created_ms, 'attempt creation timestamp')
    || checkedInteger(attempt.updated_ms, 'attempt update timestamp') !== previousMs) {
    fail('source_session_action_authority_frontier_event_invalid', 'source-action settlement current state is detached');
  }
  if (job.phase === 'dispatch_intent_durable' && attempt.phase !== 'dispatch_intent_durable'
    || job.phase === 'dispatching' && attempt.phase !== 'dispatching'
    || job.phase === 'verifying' && attempt.phase !== 'verifying'
    || job.phase === 'postcondition_observed' && attempt.phase !== 'settled_postcondition'
    || job.phase === 'unknown_outcome' && attempt.phase !== 'settled_uncertain') {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action child and settlement phases are inconsistent');
  }
  return {
    attemptId: binding.attempt_id,
    phase: attempt.phase,
    eventCount: events.length,
    eventChainSha256: chain(ATTEMPT_EVENT_DOMAIN, events),
    bindingSha256: digest('', {
      attemptId: binding.attempt_id, jobId: job.job_id, capabilityId: binding.capability_id,
      operationId: binding.operation_id, effectKey: binding.effect_key,
      requestSha256: binding.resolved_request_sha256, approvalSha256: binding.approval_sha256,
      sessionScopeId: binding.session_scope_id, createdMs: bindingCreatedMs,
    }),
  };
}

function projectChild(database, operation, link) {
  const job = get(database, 'SELECT * FROM jobs WHERE job_id = ?', [link.job_id]);
  const sourceRow = get(database, 'SELECT * FROM source_action_jobs WHERE job_id = ?', [link.job_id]);
  if (!job || !sourceRow || !UUID.test(job.job_id ?? '') || job.job_id !== link.job_id
    || !CAPABILITY.test(job.capability_id ?? '') || !SHA256.test(job.input_sha256 ?? '')) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action child job is missing or invalid');
  }
  checkedOpaque(job.session_scope_id, 'child job session scope');
  checkedOpaque(job.owner_generation, 'child job owner generation');
  const source = sourceBindingFromRow(sourceRow);
  if (operation.phase !== 'in_progress' && !TERMINAL_CHILD_PHASES.has(job.phase)) {
    fail('source_session_action_authority_frontier_join_invalid', 'terminal outer operation is detached from a nonterminal source-action child');
  }
  if (link.flow_id !== operation.flowId || link.operation_id !== operation.operationId
    || checkedInteger(link.session_generation, 'link session generation', { positive: true }) !== operation.sessionGeneration
    || link.owner_generation !== operation.ownerGeneration || link.input_sha256 !== operation.inputSha256
    || checkedOpaque(link.session_scope_id, 'link session scope') !== job.session_scope_id
    || link.capability_id !== source.capabilityId || link.admission_sha256 !== source.admissionSha256
    || job.capability_id !== source.capabilityId || job.input_sha256 !== source.admissionSha256
    || job.owner_generation !== operation.ownerGeneration) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action link differs from its durable child identity');
  }
  const sourceCreatedMs = checkedInteger(sourceRow.created_ms, 'source binding creation timestamp');
  const linkCreatedMs = checkedInteger(link.created_ms, 'link creation timestamp');
  if (sourceCreatedMs !== linkCreatedMs || sourceCreatedMs !== checkedInteger(job.created_ms, 'job creation timestamp')) {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action link, binding, and child creation timestamps differ');
  }
  if (operation.publicState !== null) {
    const action = checkedStructuredAction(operation.publicState.structuredAction);
    if (operation.publicState.sourceActionJobId !== link.job_id
      || action.writeArgumentsSha256 !== source.writeArgumentsSha256
      || action.readArgumentsSha256 !== source.readArgumentsSha256
      || digest('', action.acceptedReadStatuses) !== source.acceptedReadStatusesSha256) {
      fail('source_session_action_authority_frontier_join_invalid', 'source-action source binding differs from its outer selection');
    }
  } else if (operation.phase !== 'acknowledged') {
    fail('source_session_action_authority_frontier_join_invalid', 'source-action operation lost its public selection before acknowledgement');
  }
  const linkCore = {
    flowId: link.flow_id, operationId: link.operation_id,
    sessionGeneration: checkedInteger(link.session_generation, 'link session generation', { positive: true }),
    ownerGenerationSha256: authenticatedSessionAuthorityOwnerSha256(link.owner_generation),
    inputSha256: link.input_sha256, sessionScopeIdSha256: digest('', link.session_scope_id),
    jobId: link.job_id, capabilityId: link.capability_id, admissionSha256: link.admission_sha256,
    createdMs: linkCreatedMs,
  };
  const linkSha256 = digest(LINK_DOMAIN, linkCore);
  const jobFrontier = validateJobEvents(database, job, source);
  const settlement = validateSettlement(database, job, source);
  const childFrontierSha256 = digest(CHILD_DOMAIN, {
    schema: 'apc-source-session-action-child-frontier.v1', linkSha256,
    job: {
      jobId: job.job_id, phase: job.phase, capabilityId: job.capability_id,
      sessionScopeIdSha256: digest('', job.session_scope_id), inputSha256: job.input_sha256,
      ownerGenerationSha256: authenticatedSessionAuthorityOwnerSha256(job.owner_generation),
      publicStateSha256: jobFrontier.publicStateSha256,
      createdMs: checkedInteger(job.created_ms, 'job creation timestamp'),
      updatedMs: checkedInteger(job.updated_ms, 'job update timestamp'),
      eventCount: jobFrontier.eventCount, eventChainSha256: jobFrontier.eventChainSha256,
    },
    sourceBinding: { ...source, createdMs: sourceCreatedMs },
    settlement,
  });
  return frozen({ sourceAction: { jobId: job.job_id, linkSha256, childFrontierSha256 }, childPhase: job.phase });
}

/**
 * Projects only source-session action children already durably joined to supplied
 * authenticated-session operation rows. It neither grants dispatch authority nor
 * materializes private arguments, requests, response bodies, or approval values.
 */
export function projectSourceSessionActionAuthority(database, input = {}) {
  if (!(database instanceof DatabaseSync)) {
    fail('source_session_action_authority_frontier_database_invalid', 'source-action authority projection requires a native journal database');
  }
  const top = snapshot(input, 'source-action authority projection', { maxDepth: 16, maxNodes: MAX_OPERATIONS * 16, maxBytes: MAX_SCAN_BYTES });
  exactKeys(top, ['flowId', 'operations'], 'source-action authority projection');
  if (!UUID.test(top.flowId ?? '') || !Array.isArray(top.operations) || top.operations.length > MAX_OPERATIONS) {
    fail('source_session_action_authority_frontier_invalid', 'source-action authority projection identity is invalid');
  }
  validatePreflight(database, top.flowId);
  const operations = top.operations.map((operation, index) => {
    exactKeys(operation, ['acknowledgedMs', 'createdMs', 'flowId', 'inputSha256', 'operationId', 'ownerGeneration', 'phase', 'publicState', 'resultSha256', 'sessionGeneration', 'stateSha256', 'updatedMs'], `operation ${index}`);
    if (operation.flowId !== top.flowId || !UUID.test(operation.operationId ?? '')
      || !UUID.test(operation.flowId ?? '') || !Number.isSafeInteger(operation.sessionGeneration)
      || operation.sessionGeneration < 1 || !SHA256.test(operation.inputSha256 ?? '')
      || !SHA256.test(operation.stateSha256 ?? '') || typeof operation.ownerGeneration !== 'string'
      || operation.ownerGeneration.length < 1 || !OPERATION_PHASES.has(operation.phase)
      || !Number.isSafeInteger(operation.createdMs) || operation.createdMs < 0
      || !Number.isSafeInteger(operation.updatedMs) || operation.updatedMs < operation.createdMs
      || !((operation.phase === 'acknowledged') === (operation.publicState === null))) {
      fail('source_session_action_authority_frontier_invalid', 'supplied operation record is invalid');
    }
    return operation;
  });
  const byId = new Map(operations.map(operation => [operation.operationId, operation]));
  if (byId.size !== operations.length) fail('source_session_action_authority_frontier_invalid', 'supplied operation IDs are not unique');
  const links = all(database, `SELECT * FROM authenticated_session_source_action_links
    WHERE flow_id = ? ORDER BY operation_id LIMIT ?`, [top.flowId, MAX_OPERATIONS + 1]);
  if (links.length > MAX_OPERATIONS) fail('source_session_action_authority_frontier_budget_invalid', 'source-action link prefix exceeds its fixed bound');
  const output = new Map();
  for (const link of links) {
    const operation = byId.get(link.operation_id);
    if (!operation) fail('source_session_action_authority_frontier_join_invalid', 'source-action link is orphaned from the projected operation frontier');
    if (output.has(operation.operationId)) fail('source_session_action_authority_frontier_join_invalid', 'source-action operation has multiple durable links');
    output.set(operation.operationId, projectChild(database, operation, link));
  }
  for (const operation of operations) {
    const reserved = operation.publicState?.sourceActionJobId;
    if (reserved !== undefined) {
      if (!UUID.test(reserved ?? '') || !operation.publicState?.structuredAction) {
        fail('source_session_action_authority_frontier_join_invalid', 'reserved source-action child is invalid');
      }
      // Claiming a UUID happens before the child preparation transaction. Its
      // absence is intentionally legacy-compatible; a materialized child with
      // no exact link is not.
      if (!output.has(operation.operationId)
        && get(database, 'SELECT job_id FROM source_action_jobs WHERE job_id = ?', [reserved])) {
        fail('source_session_action_authority_frontier_join_invalid', 'reserved source-action child is orphaned from its outer operation');
      }
    }
  }
  return Object.freeze(output);
}
