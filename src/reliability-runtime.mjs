import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

export const RELIABILITY_MODES = Object.freeze({
  PURE_COLD: 'pure_cold',
  ASSISTED_EVIDENCE: 'assisted_evidence',
  FAST_WARM: 'fast_warm',
  MAX_RELIABILITY: 'max_reliability',
});

const MODE_ALIASES = new Map([
  ['pure_cold', RELIABILITY_MODES.PURE_COLD],
  ['pure-cold', RELIABILITY_MODES.PURE_COLD],
  ['assisted_evidence', RELIABILITY_MODES.ASSISTED_EVIDENCE],
  ['assisted-evidence', RELIABILITY_MODES.ASSISTED_EVIDENCE],
  ['fast_warm', RELIABILITY_MODES.FAST_WARM],
  ['fast-warm', RELIABILITY_MODES.FAST_WARM],
  ['max_reliability', RELIABILITY_MODES.MAX_RELIABILITY],
  ['max-reliability', RELIABILITY_MODES.MAX_RELIABILITY],
]);

const SOURCE_STATUSES = new Set([
  'hit', 'miss', 'refused', 'unavailable', 'stale', 'invalid',
]);
const AUTHORITY_AXES = Object.freeze([
  'publisher',
  'integrity',
  'semantics',
  'effect',
  'verifier',
  'authentication',
  'dispatch',
]);
const OPTIONAL_SOURCE_KEYS = Object.freeze([
  'authority',
  'candidateCount',
  'claimState',
  'correlationClass',
  'observationDigest',
  'observedAt',
  'privacyClass',
  'provenanceDigest',
  'queryDigest',
  'reasonCode',
  'retentionClass',
  'scopeDigest',
  'sourceEpoch',
  'sourceId',
  'sourceKind',
  'status',
  'validUntil',
]);
const HEX_64 = /^[a-f0-9]{64}$/u;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');
const digest = (domain, value) => sha256(`${domain}\0${canonicalJson(value)}`);

export class ReliabilityRuntimeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ReliabilityRuntimeError';
    this.code = code;
  }
}

export function normalizeReliabilityMode(value) {
  const mode = typeof value === 'string' ? MODE_ALIASES.get(value.toLowerCase()) : null;
  if (!mode) {
    throw new ReliabilityRuntimeError(
      'reliability_mode_invalid',
      'reliability mode must be pure-cold, assisted-evidence, fast-warm, or max-reliability',
    );
  }
  return mode;
}

export function reliabilityModeContract(value) {
  const mode = normalizeReliabilityMode(value);
  const warmSnapshotPermitted = [
    RELIABILITY_MODES.FAST_WARM,
    RELIABILITY_MODES.MAX_RELIABILITY,
  ].includes(mode);
  const optionalEvidencePermitted = [
    RELIABILITY_MODES.ASSISTED_EVIDENCE,
    RELIABILITY_MODES.MAX_RELIABILITY,
  ].includes(mode);
  return Object.freeze({
    schema: 'apc-reliability-mode-contract.v1',
    mode,
    warmSnapshotPermitted,
    warmSnapshotRequired: warmSnapshotPermitted,
    optionalEvidencePermitted,
    optionalEvidenceRequired: false,
    independentVerificationRequired: mode === RELIABILITY_MODES.MAX_RELIABILITY,
    providerRequired: false,
    browserPermitted: false,
    domPermitted: false,
    capturedWorkflowPermitted: false,
    externalExecutionPermitted: false,
    optionalEvidenceMayAlterCoreDecision: false,
    optionalEvidenceMayCloseProof: false,
    optionalEvidenceMayAuthorizeDispatch: false,
  });
}

function checkedDigest(value, field) {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string' || !HEX_64.test(value)) {
    throw new ReliabilityRuntimeError(
      'optional_evidence_digest_invalid',
      `${field} must be a lowercase SHA-256 digest or null`,
    );
  }
  return value;
}

function normalizeAuthority(authority) {
  if (!authority || typeof authority !== 'object' || Array.isArray(authority)
    || canonicalJson(Object.keys(authority).sort()) !== canonicalJson([...AUTHORITY_AXES].sort())
    || AUTHORITY_AXES.some(axis => authority[axis] !== false)) {
    throw new ReliabilityRuntimeError(
      'optional_evidence_authority_invalid',
      'optional evidence must explicitly deny every authority axis',
    );
  }
  return Object.fromEntries(AUTHORITY_AXES.map(axis => [axis, false]));
}

function normalizedTimestamp(value, field, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string') {
    throw new ReliabilityRuntimeError(
      'optional_evidence_timestamp_invalid',
      `${field} must be a canonical ISO-8601 timestamp${nullable ? ' or null' : ''}`,
    );
  }
  const instant = new Date(value);
  if (!Number.isFinite(instant.getTime()) || instant.toISOString() !== value) {
    throw new ReliabilityRuntimeError(
      'optional_evidence_timestamp_invalid',
      `${field} must be a canonical ISO-8601 timestamp${nullable ? ' or null' : ''}`,
    );
  }
  return value;
}

export function normalizeOptionalEvidenceAudits(records = []) {
  if (!Array.isArray(records) || records.length > 32) {
    throw new ReliabilityRuntimeError(
      'optional_evidence_set_invalid',
      'optional evidence must contain at most 32 audit-only records',
    );
  }
  const byIdentity = new Map();
  for (const record of records) {
    if (!record || typeof record !== 'object' || Array.isArray(record)
      || canonicalJson(Object.keys(record).sort()) !== canonicalJson([...OPTIONAL_SOURCE_KEYS].sort())
      || !ID.test(record.sourceId ?? '') || !ID.test(record.sourceKind ?? '')
      || !ID.test(record.sourceEpoch ?? '') || !SOURCE_STATUSES.has(record.status)
      || !Number.isInteger(record.candidateCount) || record.candidateCount < 0
      || record.candidateCount > 32
      || (record.status === 'hit' && record.candidateCount < 1)
      || (record.status !== 'hit' && record.candidateCount !== 0)
      || (record.status === 'hit' && record.reasonCode !== null)
      || (record.status !== 'hit' && !ID.test(record.reasonCode ?? ''))
      || !ID.test(record.correlationClass ?? '')
      || record.claimState !== 'observed_only'
      || record.privacyClass !== 'public_metadata'
      || record.retentionClass !== 'trace_only') {
      throw new ReliabilityRuntimeError(
        'optional_evidence_record_invalid',
        'optional evidence record has an invalid or non-audit shape',
      );
    }
    const normalized = {
      sourceId: record.sourceId,
      sourceKind: record.sourceKind,
      sourceEpoch: record.sourceEpoch,
      observedAt: normalizedTimestamp(record.observedAt, 'observedAt'),
      validUntil: normalizedTimestamp(record.validUntil, 'validUntil', { nullable: true }),
      status: record.status,
      reasonCode: record.reasonCode,
      candidateCount: record.candidateCount,
      queryDigest: checkedDigest(record.queryDigest, 'queryDigest'),
      observationDigest: checkedDigest(record.observationDigest, 'observationDigest'),
      scopeDigest: checkedDigest(record.scopeDigest, 'scopeDigest'),
      provenanceDigest: checkedDigest(record.provenanceDigest, 'provenanceDigest'),
      correlationClass: record.correlationClass,
      claimState: 'observed_only',
      privacyClass: 'public_metadata',
      retentionClass: 'trace_only',
      authority: normalizeAuthority(record.authority),
    };
    if (normalized.validUntil !== null
      && normalized.validUntil <= normalized.observedAt) {
      throw new ReliabilityRuntimeError(
        'optional_evidence_timestamp_invalid',
        'validUntil must be strictly later than observedAt',
      );
    }
    if (normalized.queryDigest === null || normalized.scopeDigest === null
      || normalized.provenanceDigest === null
      || (normalized.status === 'hit' && normalized.observationDigest === null)) {
      throw new ReliabilityRuntimeError(
        'optional_evidence_digest_invalid',
        'optional evidence requires query, scope, and provenance digests; every hit also requires an observation digest',
      );
    }
    const identity = [
      normalized.sourceId,
      normalized.sourceEpoch,
      normalized.scopeDigest,
      normalized.queryDigest,
    ].join('\0');
    const existing = byIdentity.get(identity);
    if (existing && canonicalJson(existing) !== canonicalJson(normalized)) {
      throw new ReliabilityRuntimeError(
        'optional_evidence_duplicate_conflict',
        'one optional source identity produced contradictory audit records',
      );
    }
    byIdentity.set(identity, normalized);
  }
  return [...byIdentity.values()].sort((left, right) => (
    left.sourceId.localeCompare(right.sourceId)
      || left.sourceEpoch.localeCompare(right.sourceEpoch)
      || left.scopeDigest.localeCompare(right.scopeDigest)
      || left.queryDigest.localeCompare(right.queryDigest)
  ));
}

const FAILURE_RULES = Object.freeze([
  {
    failureClass: 'optional_source_unavailable',
    recovery: 'continue_pure_core',
    match: /^(optional_source_|provider_)/u,
  },
  {
    failureClass: 'current_evidence_stale',
    recovery: 'revalidate_then_targeted_or_full_recompile',
    match: /(^warm_.*(drift|stale|mismatch)|^read_history_stale$|current_evidence)/u,
  },
  {
    failureClass: 'anti_bot_challenge',
    recovery: 'stop_or_use_explicit_external_fallback',
    match: /(captcha|anti.?bot|bot_challenge)/u,
  },
  {
    failureClass: 'policy_refusal',
    recovery: 'stop_without_retry',
    match: /(hostname_forbidden|destination_private|scheme_forbidden|policy_refused|ssrf)/u,
  },
  {
    failureClass: 'authorization_denied',
    recovery: 'stop_and_request_new_authority',
    match: /(authorization|http_403|permission_denied|access_denied)/u,
  },
  {
    failureClass: 'authentication_unavailable',
    recovery: 'reattach_opaque_session',
    match: /(mfa|auth_challenge|authentication|credential|session_scope_required|session_expired)/u,
  },
  {
    failureClass: 'network_unavailable',
    recovery: 'bounded_retry_if_attempt_state_allows',
    match: /(dns|network|timeout|deadline|transport|fetch_failed|acquisition_failed|tls)/u,
  },
  {
    failureClass: 'parameter_binding_invalid',
    recovery: 'rebind_arguments_then_recompile_affected_request',
    match: /(argument|parameter|input|binding_invalid|url_invalid)/u,
  },
  {
    failureClass: 'verification_failed',
    recovery: 'readback_only_or_recompile_never_blind_redispatch',
    match: /(verification|digest_mismatch|contract_validation|response_unverified)/u,
  },
  {
    failureClass: 'protocol_or_api_drift',
    recovery: 'reconcile_current_artifact_and_description_evidence',
    match: /(protocol.*(drift|mismatch)|api.*(drift|mismatch)|route_mismatch)/u,
  },
  {
    failureClass: 'state_precondition_mismatch',
    recovery: 'refuse_stale_action_and_reacquire_current_evidence',
    match: /(generation_guard|state_precondition|resource_identity_changed)/u,
  },
  {
    failureClass: 'asynchronous_pending',
    recovery: 'bounded_status_read_only',
    match: /(asynchronous_pending|accepted_pending|status_pending)/u,
  },
  {
    failureClass: 'server_rejection',
    recovery: 'return_typed_rejection_without_retry',
    match: /(server_rejection|request_rejected|unprocessable|rate_limited)/u,
  },
  {
    failureClass: 'capability_inference_incomplete',
    recovery: 'targeted_proof_causal_analysis_then_full_recompile',
    match: /(unsupported|unresolved|unclosed|no_evidenced|ambiguous|candidate|proof_obligations)/u,
  },
  {
    failureClass: 'silent_or_ambiguous_effect',
    recovery: 'independent_readback_only',
    match: /(unknown_outcome|no_effect|settlement.*unknown|ambiguous_effect)/u,
  },
]);

export function classifyReliabilityFailure({ status, reasonCode } = {}) {
  if (reasonCode === null || reasonCode === undefined) {
    if (['verified_read', 'compiled', 'compiled_session_private'].includes(status)) return null;
    if (status !== 'unsupported') return null;
    reasonCode = 'unsupported';
  }
  const normalized = String(reasonCode).toLowerCase();
  const rule = FAILURE_RULES.find(candidate => candidate.match.test(normalized));
  return Object.freeze({
    schema: 'apc-reliability-failure.v1',
    failureClass: rule?.failureClass ?? 'unclassified_failure',
    reasonCode: normalized,
    recovery: rule?.recovery ?? 'stop_and_preserve_evidence',
    automaticRedispatch: false,
  });
}

function operationAddresses(report) {
  const operations = Array.isArray(report?.proposal?.operations) ? report.proposal.operations : [];
  return [...new Set(operations.map(operation => (
    `${String(operation.method ?? '').toUpperCase()} ${String(operation.urlTemplate ?? '')}`
  )))].sort();
}

function executionRequestDigests(report) {
  const steps = Array.isArray(report?.execution?.steps) ? report.execution.steps : [];
  return [...new Set(steps.map(step => step?.request?.requestDigest)
    .filter(value => typeof value === 'string' && HEX_64.test(value)))].sort();
}

function coreOutcome(report) {
  return {
    status: report.status ?? null,
    reasonCode: report.reasonCode ?? null,
    operations: operationAddresses(report),
    execution: report.execution ? {
      status: report.execution.status ?? null,
      requestDigests: executionRequestDigests(report),
      resultSha256: HEX_64.test(report.execution.resultSha256 ?? '')
        ? report.execution.resultSha256 : null,
      dispatchCount: Number.isInteger(report.execution.dispatchCount)
        ? report.execution.dispatchCount : 0,
      replayCount: Number.isInteger(report.execution.replayCount)
        ? report.execution.replayCount : 0,
    } : null,
  };
}

function warmOutcome(status) {
  const table = {
    warm_planning_reused: 'planning_reused',
    cold_compiled_and_recorded: 'cold_compiled_and_recorded',
    warm_snapshot_recompiled_and_recorded: 'snapshot_recompiled_and_recorded',
    cold_recompiled_after_drift: 'cold_recompiled_after_drift',
    warm_planning_unavailable: 'planning_unavailable',
  };
  return table[status] ?? 'warm_status_other';
}

function traceEvent(sequence, phase, code, outcome, extra = {}) {
  return {
    sequence,
    phase,
    code,
    outcome,
    ...extra,
    semanticAuthority: false,
    executionAuthority: false,
  };
}

function normalizedStageEvents(report, explicitEvents) {
  const source = explicitEvents
    ?? report?.warmReuse?.compilerStageAttribution?.events
    ?? [];
  if (!Array.isArray(source) || source.length > 256) {
    throw new ReliabilityRuntimeError(
      'reliability_stage_events_invalid',
      'compiler stage observations must be a bounded array',
    );
  }
  return source.map((event, index) => {
    if (!event || event.schema !== 'apc-compiler-stage-observation.v1'
      || !ID.test(event.stage ?? '')
      || !['completed', 'threw'].includes(event.status)
      || !Number.isFinite(event.durationMs) || event.durationMs < 0
      || event.semanticAuthority !== false) {
      throw new ReliabilityRuntimeError(
        'reliability_stage_event_invalid',
        `compiler stage observation ${index} is invalid`,
      );
    }
    return {
      compilerPass: typeof event.compilerPass === 'string' && ID.test(event.compilerPass)
        ? event.compilerPass : 'cold_compile',
      stage: event.stage,
      status: event.status,
      durationMs: Number(event.durationMs.toFixed(3)),
      sourceSequence: Number.isInteger(event.sequence) ? event.sequence : index,
    };
  });
}

export function buildReliabilityTrace({
  mode: requestedMode,
  report,
  optionalEvidence = [],
  compilerStageEvents = null,
} = {}) {
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    throw new ReliabilityRuntimeError(
      'reliability_report_invalid',
      'reliability trace requires one compiler/runtime report',
    );
  }
  const contract = reliabilityModeContract(requestedMode);
  const sources = normalizeOptionalEvidenceAudits(optionalEvidence);
  const hasWarm = report.warmReuse !== null && report.warmReuse !== undefined;
  if (contract.warmSnapshotRequired !== hasWarm) {
    throw new ReliabilityRuntimeError(
      'reliability_mode_warm_contract_mismatch',
      contract.warmSnapshotRequired
        ? 'selected reliability mode requires the signed warm path'
        : 'selected reliability mode forbids warm planning input',
    );
  }
  if (!contract.optionalEvidencePermitted && sources.length > 0) {
    throw new ReliabilityRuntimeError(
      'reliability_mode_optional_evidence_forbidden',
      'selected reliability mode forbids optional evidence',
    );
  }
  if (contract.independentVerificationRequired
    && !['unsupported', 'failed', 'error'].includes(report.status)
    && report.execution?.status !== 'verified_read') {
    throw new ReliabilityRuntimeError(
      'reliability_mode_verification_required',
      'max-reliability requires an independently verified execution result',
    );
  }
  const stages = normalizedStageEvents(report, compilerStageEvents);
  const core = coreOutcome(report);
  const coreOutcomeDigest = digest('APC-RELIABILITY-CORE-OUTCOME-V1', core);
  const events = [];
  const add = (phase, code, outcome, extra = {}) => {
    events.push(traceEvent(events.length, phase, code, outcome, extra));
  };
  add('mode', 'reliability_mode_selected', contract.mode, {
    providerRequired: false,
    browserPermitted: false,
  });
  if (!contract.optionalEvidencePermitted) {
    add('optional_evidence', 'optional_sources_disabled', 'disabled');
  } else if (sources.length === 0) {
    add('optional_evidence', 'optional_sources_none_installed', 'absent');
  } else {
    for (const source of sources) {
      add('optional_evidence', 'optional_source_observed', source.status, {
        sourceId: source.sourceId,
        sourceKind: source.sourceKind,
        sourceEpoch: source.sourceEpoch,
        observedAt: source.observedAt,
        validUntil: source.validUntil,
        reasonCode: source.reasonCode,
        candidateCount: source.candidateCount,
        queryDigest: source.queryDigest,
        observationDigest: source.observationDigest,
        scopeDigest: source.scopeDigest,
        provenanceDigest: source.provenanceDigest,
        correlationClass: source.correlationClass,
        claimState: source.claimState,
        privacyClass: source.privacyClass,
        retentionClass: source.retentionClass,
      });
    }
  }
  if (hasWarm) {
    add('snapshot', 'signed_snapshot_validation', warmOutcome(report.warmReuse.status), {
      reasonCode: report.warmReuse.reasonCode ?? null,
      casHits: Number.isInteger(report.warmReuse.metrics?.casHits)
        ? report.warmReuse.metrics.casHits : 0,
      coldFallbacks: Number.isInteger(report.warmReuse.metrics?.coldFallbacks)
        ? report.warmReuse.metrics.coldFallbacks : 0,
      changedBodies: Number.isInteger(report.warmReuse.metrics?.changedBodies)
        ? report.warmReuse.metrics.changedBodies : 0,
      planningAuthorityReused: report.warmReuse.planningAuthorityReused === true,
      executionCapabilityReused: report.warmReuse.executionCapabilityReused === true,
      executionPermitReused: report.warmReuse.executionPermitReused === true,
    });
  } else {
    add('snapshot', 'signed_snapshot_disabled', 'disabled');
  }
  for (const stage of stages) {
    add('compile', `compiler_stage_${stage.stage}`, stage.status, {
      compilerPass: stage.compilerPass,
      durationMs: stage.durationMs,
      sourceSequence: stage.sourceSequence,
    });
  }
  if (report.execution) {
    add('execution', 'application_dispatch', report.execution.dispatchCount > 0
      ? 'fresh_dispatch' : 'no_fresh_dispatch', {
      dispatchCount: report.execution.dispatchCount ?? 0,
      replayCount: report.execution.replayCount ?? 0,
    });
    add('verification', 'independent_result_verification', report.execution.status ?? 'unknown');
  } else {
    add('execution', 'application_dispatch', 'not_requested');
    add('verification', 'independent_result_verification', 'not_requested');
  }
  const failure = classifyReliabilityFailure(report);
  add('result', 'core_result', report.status ?? 'unknown', {
    failureClass: failure?.failureClass ?? null,
    recovery: failure?.recovery ?? null,
    automaticRedispatch: false,
  });
  const body = {
    schema: 'apc-reliability-trace.v1',
    mode: contract.mode,
    contract,
    coreOutcomeDigest,
    optionalEvidence: sources,
    failure,
    events,
    redaction: {
      valueFree: true,
      targetUrlRetained: false,
      intentRetained: false,
      argumentsRetained: false,
      headersRetained: false,
      bodiesRetained: false,
      credentialsRetained: false,
      cookiesRetained: false,
    },
    semanticAuthority: false,
    executionAuthority: false,
  };
  return Object.freeze({
    ...body,
    traceDigest: digest('APC-RELIABILITY-TRACE-V1', body),
  });
}
