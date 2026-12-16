import { createHash, createPublicKey, randomBytes, randomUUID, verify } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync, StatementSync } from 'node:sqlite';
import { types as utilTypes } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
// HOSTEDSWITCH (a reviewer 1 Dec, ruling 3): reachable from the hosted entries (apc-browser-cli -> apc-request-op ->
// job-coordinator -> here), so GOVERNED: hosted, the attempts store lives in the session's own state folder, never under the
// account's home. On a person's own machine nothing here changes.
import { isHosted, hostedStateRoot } from './apc-hosted.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { projectSourceSessionActionAuthority } from './source-session-action-authority-frontier.mjs';
import {
  acquireCoordinatorProcessLease,
  assertCoordinatorProcessLease,
} from './coordinator-process-lease.mjs';
import {
  validateAuthenticatedFreshCaptureSummary,
} from './authenticated-fresh-capture-closure.mjs';
import {
  validateStructuredSourceActionSelectionBinding,
  validateStructuredOperationSelectionBinding,
} from './structured-operation-selection.mjs';
import { validateAdapterCandidate } from './adapter-candidate.mjs';
import { validateAuthenticatedAdapterActionExecution } from './authenticated-adapter-action-execution.mjs';
import { validateAuthenticatedAdapterCapabilityAdmission } from './authenticated-adapter-capability-admission.mjs';
import { validateAuthenticatedAdapterFirstEdgeExecution } from './authenticated-adapter-first-edge-execution.mjs';
import {
  validateAuthenticatedAdapterContinuationAdmission,
  validateAuthenticatedAdapterContinuationExecution,
} from './authenticated-adapter-phase-continuation.mjs';
import {
  validateAuthenticatedAdapterAdmissionClaim,
  validateAuthenticatedAdapterContinuationClaim,
} from './operation-graph-action-lowering.mjs';
import { validateActionEvidenceLoop } from './dev-action-manifest.mjs';
import { operationGraphLifecycleTopologyDigest } from './operation-graph-lifecycle-recompile.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES,
  authenticatedSessionTransportCapsuleSha256,
  validateAuthenticatedSessionTransportCapsule,
} from './authenticated-session-transport-capsule.mjs';
import {
  R3_READ_DISPATCH_PRECONDITION_SCHEMA,
  r3ReadDispatchPreconditionDigest,
} from './no-auth-read-r3-read-dispatch-precondition.mjs';
import {
  validateNoAuthReadR3IndependentVerificationReceipt,
} from './no-auth-read-r3-independent-verifier.mjs';
import {
  validateBrowserKernelFirecrackerR3NativeAdmissionPersistedForm,
  BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA,
} from './browser-kernel-firecracker-r3-native-admission.mjs';
import {
  isNoAuthReadR3SourceOwnerCapability,
  readNoAuthReadR3PinnedSourceGoal,
} from './no-auth-read-r3-source-owned-executor.mjs';
import {
  assertAuthenticatedSessionRestoreAuthorityTransition,
  authenticatedSessionAuthorityAnchorFromRestoreAuthority,
  authenticatedSessionAuthorityAnchorSha256,
  authenticatedSessionAuthorityHeadFromRestoreAuthority,
  authenticatedSessionAuthorityHeadSha256,
  authenticatedSessionAuthorityKeyIdSha256,
  authenticatedSessionAuthorityOwnerSha256,
  authenticatedSessionFlowEventChainSha256,
  authenticatedSessionOperationEventChainSha256,
  authenticatedSessionOperationFrontierSha256,
  authenticatedSessionRestoreAuthoritySha256,
  AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
  AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS,
  AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS,
  AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINT_SCHEMA,
  AUTHENTICATED_SESSION_RESTORE_AUTHORITY_SCHEMA,
  validateAuthenticatedSessionAuthorityAnchor,
  validateAuthenticatedSessionRestoreAuthority,
} from './authenticated-session-authority-head.mjs';
import {
  computeDeviceAuthorityCustodyScopeSha256,
  computeDeviceAuthorityCustodyMutationInputSha256,
  validateDeviceAuthorityCustodyMutationReceipt,
} from './device-authority-custody-protocol.mjs';

const ATTEMPT_JOURNALS = new WeakSet();
const REQUIRED_AUTHORITY_JOURNALS = new WeakSet();
const CONSTRUCTED_COORDINATOR_PROCESS_LEASES = new WeakMap();
const R3_NATIVE_TERMINAL_CLOCK = Date.now.bind(Date);
const R3_NATIVE_TEARDOWN_SCHEMA = 'apc-no-auth-read-r3-native-teardown-admission.v1';
const R3_NATIVE_FINALIZATIONS = new WeakMap();
const DATABASE_PREPARE = DatabaseSync.prototype.prepare;
const STATEMENT_ALL = StatementSync.prototype.all;
const STATEMENT_GET = StatementSync.prototype.get;

function capturedDatabaseAll(database, sql, parameters) {
  const statement = Reflect.apply(DATABASE_PREPARE, database, [sql]);
  return Reflect.apply(STATEMENT_ALL, statement, parameters);
}

function capturedDatabaseGet(database, sql, parameters) {
  const statement = Reflect.apply(DATABASE_PREPARE, database, [sql]);
  return Reflect.apply(STATEMENT_GET, statement, parameters);
}

const COMPILE_TRANSITIONS = new Map([
  ['compile_planned', new Set(['acquiring', 'failed'])],
  ['acquiring', new Set(['analyzing', 'unsupported', 'failed'])],
  ['analyzing', new Set(['compiled_partial', 'unsupported', 'failed'])],
  ['compiled_partial', new Set()],
  ['unsupported', new Set()],
  ['failed', new Set()],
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
  ['settled_success', new Set()],
  ['settled_no_effect', new Set()],
  ['settled_postcondition', new Set()],
  ['settled_uncertain', new Set()],
]);

const READ_TRANSITIONS = new Map([
  ['planned', new Set(['permit_durable', 'failed'])],
  ['permit_durable', new Set(['dispatching', 'failed'])],
  ['dispatching', new Set(['response_recorded', 'unknown_outcome'])],
  ['response_recorded', new Set(['verified', 'failed'])],
  ['verified', new Set()],
  ['failed', new Set()],
  ['unknown_outcome', new Set()],
]);

const INTERACTION_TRANSITIONS = new Map([
  ['planned', new Set(['approval_durable', 'failed'])],
  ['approval_durable', new Set(['dispatch_intent_durable', 'failed'])],
  ['dispatch_intent_durable', new Set(['dispatching', 'verifying', 'unknown_outcome'])],
  ['verifying', new Set(['response_recorded', 'unknown_outcome', 'failed'])],
  ['dispatching', new Set(['response_recorded', 'unknown_outcome'])],
  ['response_recorded', new Set(['verified', 'failed'])],
  ['verified', new Set()],
  ['failed', new Set()],
  ['unknown_outcome', new Set()],
]);

const JOB_TRANSITIONS = new Map([
  ['compiling', new Set(['approval_required', 'unsupported', 'failed', 'reauth_required'])],
  ['approval_required', new Set(['approved', 'expired', 'reauth_required'])],
  ['approved', new Set(['approval_required', 'dispatch_intent_durable', 'reauth_required'])],
  ['dispatch_intent_durable', new Set(['dispatching', 'verifying', 'unknown_outcome'])],
  ['dispatching', new Set(['verifying', 'unknown_outcome'])],
  ['verifying', new Set(['verified', 'verified_no_effect', 'postcondition_observed', 'unknown_outcome'])],
  ['verified', new Set()],
  ['verified_no_effect', new Set()],
  ['postcondition_observed', new Set()],
  ['unknown_outcome', new Set()],
  ['unsupported', new Set()],
  ['failed', new Set()],
  ['expired', new Set()],
  ['reauth_required', new Set()],
]);

const AUTH_FLOW_TRANSITIONS = new Map([
  ['authenticating', new Set(['mfa_required', 'authenticated_warm', 'approval_required', 'verified_read', 'discovered', 'compiled', 'adapter_validation_ready', 'factor_selection_required', 'unsupported', 'failed', 'reauth_required'])],
  ['mfa_required', new Set(['authenticating', 'expired', 'reauth_required'])],
  ['authenticated_warm', new Set(['expired', 'reauth_required', 'session_closed'])],
  ['approval_required', new Set()],
  ['verified_read', new Set()],
  ['discovered', new Set()],
  ['compiled', new Set()],
  ['adapter_validation_ready', new Set(['adapter_admission_preparing', 'reauth_required'])],
  ['adapter_admission_preparing', new Set(['adapter_capability_ready', 'failed', 'reauth_required'])],
  ['adapter_capability_ready', new Set([
    'adapter_effect_authorized', 'adapter_action_authorized', 'reauth_required',
  ])],
  ['adapter_action_authorized', new Set([
    'adapter_action_reconciliation_required', 'adapter_action_settled',
    'adapter_action_halted', 'reauth_required',
  ])],
  ['adapter_action_reconciliation_required', new Set([
    'adapter_action_reconciliation_required', 'adapter_action_settled',
    'adapter_action_halted', 'reauth_required',
  ])],
  ['adapter_action_settled', new Set()],
  ['adapter_action_halted', new Set()],
  ['adapter_effect_authorized', new Set(['adapter_first_edge_settled', 'adapter_first_edge_halted', 'reauth_required'])],
  ['adapter_first_edge_settled', new Set(['adapter_continuation_preparing', 'reauth_required'])],
  ['adapter_continuation_preparing', new Set(['adapter_continuation_ready', 'failed', 'reauth_required'])],
  ['adapter_continuation_ready', new Set(['adapter_continuation_authorized', 'reauth_required'])],
  ['adapter_continuation_authorized', new Set(['adapter_lifecycle_settled', 'adapter_lifecycle_halted', 'reauth_required'])],
  ['adapter_lifecycle_settled', new Set()],
  ['adapter_lifecycle_halted', new Set()],
  ['adapter_first_edge_halted', new Set()],
  ['factor_selection_required', new Set()],
  ['unsupported', new Set()],
  ['failed', new Set()],
  ['expired', new Set()],
  ['reauth_required', new Set()],
  ['session_closed', new Set()],
]);

const AUTH_FLOW_RESTART_PHASES = new Set([
  'authenticating',
  'authenticated_warm',
  'expired',
  'factor_selection_required',
  'failed',
  'mfa_required',
  'reauth_required',
]);

const AUTHENTICATED_SESSION_OPERATION_SETTLEMENT_PHASES = new Set([
  'complete',
  'failed',
  'expired',
  'reauth_required',
  'session_closed',
]);
const AUTHENTICATED_SESSION_COMPLETE_STATE_KEYS = new Set([
  'schema', 'operationId', 'sessionHandle', 'sessionGeneration', 'status',
  'resultReceipt', 'sourceActionJobId', 'structuredAction', 'structuredSelection',
]);

const CERTIFICATION_TRANSITIONS = new Map([
  ['planned', new Set(['approved', 'refused'])],
  ['approved', new Set(['running', 'refused'])],
  ['running', new Set(['certified', 'refused', 'unknown_outcome'])],
  ['certified', new Set()],
  ['refused', new Set()],
  ['unknown_outcome', new Set()],
]);

const LIFECYCLE_RUN_TRANSITIONS = new Map([
  ['ready', new Set(['edge_approval_required', 'halted_unknown', 'reauth_required'])],
  ['edge_approval_required', new Set(['edge_in_flight', 'ready', 'halted_unknown', 'reauth_required'])],
  ['edge_in_flight', new Set(['ready', 'complete', 'halted_unknown', 'reauth_required'])],
  ['complete', new Set()],
  ['halted_unknown', new Set()],
  ['reauth_required', new Set(['ready', 'edge_in_flight', 'complete', 'halted_unknown'])],
]);

const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_SCHEMA =
  'apc-browser-kernel-guardian-context-binding.v1';
const BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_KEYS = Object.freeze([
  'schema', 'slotId', 'leaseId', 'flowId', 'targetId',
  'flowGrantSha256', 'authoritySha256', 'contextBindingSha256', 'guardianPhaseSha256',
  'commandSequence', 'issuedAtMs', 'expiresAtMs',
]);
const BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_DOMAIN =
  'APC-BROWSER-KERNEL-GUARDIAN-CONTEXT-BINDING-V1\0';
const SENSITIVE_DETAIL_KEY = /(?:authorization|cookie|credential|password|private.?response|raw.?response|secret|session.?cookie|challenge.?value|one.?time.?code)/iu;
const MAX_DETAIL_BYTES = 16 * 1024;
const MAX_GRAPH_RECOVERY_BYTES = 512 * 1024;
const MAX_LIFECYCLE_RUN_BYTES = 1024 * 1024;
const MAX_ADAPTER_SHADOW_RECEIPT_BYTES = 512 * 1024;
const MAX_ADAPTER_PROMOTION_BYTES = 1024 * 1024;
const MAX_ADAPTER_SESSION_VALIDATION_BYTES = 128 * 1024;
const MAX_ADAPTER_SESSION_ADMISSION_BYTES = 128 * 1024;
const MAX_ADAPTER_SESSION_EXECUTION_BYTES = 128 * 1024;
const MAX_ADAPTER_SESSION_CONTINUATION_BYTES = 128 * 1024;
const MAX_APPLICATION_SECURITY_PHASE_EVIDENCE_BYTES = 128 * 1024 * 1024;
const MAX_AUTHENTICATED_SOURCE_SANDWICH_BYTES = 32 * 1024 * 1024;
const MAX_AUTHENTICATED_SESSION_OPERATION_BYTES = 256 * 1024;
const MAX_SOURCE_ACTION_RECEIPT_BYTES = 128 * 1024;
const SOURCE_ACTION_RECEIPT_SCHEMA = 'apc-source-action-receipt.v1';
const SOURCE_ACTION_RECEIPT_DOMAIN = 'APC-SOURCE-ACTION-RECEIPT-V1\0';
const SOURCE_ACTION_BINDING_KEYS = [
  'acceptedReadStatusesSha256', 'admissionSha256', 'capabilityId',
  'predicateProgramSha256', 'readArgumentsSha256', 'readRequestSha256',
  'writeArgumentsSha256', 'writeRequestSha256',
];
const SOURCE_ACTION_RECEIPT_KEYS = [
  'admissionSha256', 'afterRead', 'attemptId', 'automaticRedispatch', 'beforeRead',
  'capabilityId', 'dispatchEvidence', 'effectCausalityProved', 'jobId', 'mutation',
  'predicateProgramSha256', 'predicateSatisfiedBeforeDispatch', 'rawArgumentsIncluded', 'rawResponseBodyIncluded',
  'readArgumentsSha256', 'readRequestSha256', 'reasonCode', 'receiptSha256',
  'schema', 'semanticOutcomeProved', 'status', 'uniqueCreationProved',
  'writeArgumentsSha256', 'writeRequestSha256',
];
const SOURCE_ACTION_READ_RECEIPT_KEYS = [
  'acceptedStatuses', 'automaticRedispatch', 'capabilityId', 'dispatchCount', 'journalAttemptId',
  'lifecycleAuthority', 'mutationAuthority', 'operationId', 'origin', 'predicateObservation',
  'rawArgumentValuesIncluded', 'rawResponseBodyIncluded', 'receiptDigest', 'requestDigest',
  'requestProgramRecordSha256', 'responseBytes', 'responseSha256', 'responseStatus', 'role',
  'schema', 'selectionKind', 'semanticOutcomeProved', 'sessionBindingSha256', 'sourceBindingDigest',
  'sourceOperationId', 'sourceRefetchedDuringExecution', 'status', 'targetUrlSha256',
  'warmInstallationAuthority',
];
const SOURCE_ACTION_PREDICATE_OBSERVATION_KEYS = [
  'capturedSourceRevalidated', 'effectCausalityProved', 'independentAcquisitionProved',
  'mutationAuthority', 'predicateProgramRecordSha256', 'programSha256', 'responseBodySha256',
  'responseBytes', 'semanticOutcomeProved', 'sourceDeclaredPredicateSatisfied',
  'sourceRefetchedDuringExecution', 'status', 'uniqueCreationProved', 'verificationAuthority',
];
const MAX_AUTHENTICATED_SESSION_RESTORE_LEASE_MS = 5 * 60 * 1_000;
const JOURNAL_CHRONOLOGY_DOMAIN = 'APC-JOURNAL-CHRONOLOGY-EVENT-V1';
const AUTHENTICATED_SESSION_RESTORE_TOKEN_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-RESTORE-CLAIM-TOKEN-V1\0',
  'utf8',
);
const AUTHENTICATED_SESSION_AUTHORITY_JOURNAL_HEAD_SCHEMA =
  'apc-authenticated-session-authority-journal-head.v1';
const AUTHENTICATED_SESSION_AUTHORITY_JOURNAL_HISTORY_SCHEMA =
  'apc-authenticated-session-authority-journal-history.v1';
const AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUS = 'unqualified';
const AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUSES = new Set([
  'unqualified',
  'pending',
  'externalized',
]);
const AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SCHEMA =
  'apc-authenticated-session-authority-externalization-page.v1';
const R3_READ_DISPATCH_CLAIM_SCHEMA = 'apc-no-auth-read-r3-durable-dispatch-claim.v1';
const R3_READ_DISPATCH_CLAIM_DOMAIN = 'APC-NO-AUTH-READ-R3-DURABLE-DISPATCH-CLAIM-V1';
const R3_READ_DISPATCH_PRECONDITION_KEYS = Object.freeze([
  'actionClass', 'actionProposalSha256', 'browserAuthority', 'candidateDigest',
  'candidateOnly', 'candidateResolutionSha256', 'captureEvidenceSha256',
  'captureSequence', 'contextGraphSha256', 'controllerProgramSha256',
  'dispatchCount', 'durableClaimObserved', 'durableClaimRequired',
  'durableIntentSha256', 'effectClass', 'effectClassificationSha256',
  'expiresAtMs', 'goalContractDigest', 'grantsAuthority', 'mayDispatch',
  'observationEpoch', 'pinSetSha256', 'preconditionSha256',
  'preDispatchCaptureSha256', 'runtimeBindingSha256', 'schema',
  'sessionNonceSha256', 'singleUseProven', 'verifierPlanExpiresAtMs',
  'verifierPlanSha256', 'viewGeneration',
]);
const R3_READ_DISPATCH_FAILURE_CLASSES = new Set([
  'dispatch_precondition_expired', 'lost_ipc', 'owner_lost',
  'publication_failure', 'teardown_failure', 'timeout', 'verification_failure',
]);
const R3_READ_DISPATCH_OWNED_ATTEMPTS = new WeakMap();
const R3_READ_DISPATCH_OWNER_LOSS = Symbol('r3-read-dispatch-owner-loss');
const R3_SOURCE_OWNED_CAPABILITIES = new WeakMap();
const R3_SOURCE_OWNED_JOURNAL_BINDINGS = new WeakMap();
const R3_SOURCE_OWNED_JOURNAL_API_IDENTITIES = new WeakMap();
const R3_SOURCE_OWNED_JOURNALS = new WeakSet();
const R3_SOURCE_OWNED_RECOVERY = Symbol('r3-source-owned-recovery');
const R3_SOURCE_OWNED_TEARDOWN_SCHEMA =
  'apc-no-auth-read-r3-teardown-admission.v1';
const R3_SOURCE_OWNED_STATUS = new Set(['required', 'admitted', 'quarantined']);
const AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PENDING_SCHEMA =
  'apc-authenticated-session-authority-externalization-pending.v1';
const AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_SCOPE_PAGE_SCHEMA =
  'apc-authenticated-session-authority-externalization-scope-page.v1';
const AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_SCHEMA =
  'apc-authenticated-session-authority-store-intent.v1';
const AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_OPERATIONS = Object.freeze([
  'scope.enroll',
  'owner.allocate',
  'scope.advance',
]);
const AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_OPERATION_SET = new Set(
  AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_OPERATIONS,
);
const AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_PHASES = new Set([
  'prepared',
  'applied',
  'acknowledged',
]);
const MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENTS_PER_REVISION = 3;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_PAYLOAD_BYTES = 48 * 1024;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_RECEIPT_BYTES = 8 * 1024;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE = 256;
const DEFAULT_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE = 64;
const MAX_AUTHENTICATED_SESSION_RESTORE_AUTHORITY_BYTES = 32 * 1024;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS = 65_536;
// J1 deliberately scans fixed local prefixes. These are refusal ceilings, not
// a claim that a journal can grow without archival or a later indexed proof.
const MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS = 65_536;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY = 65_536;
const MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS = 3;
// Corrupt local rows must be refused before node:sqlite materializes an otherwise
// individually bounded prefix into an unbounded aggregate allocation.
const MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES = 128 * 1024 * 1024;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_PHASE_BYTES = 64;
const MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES = 256;
// A settled action status carries the independently validated execution receipt
// plus the full adapter candidate that the live run manufactured. Candidates
// have their own 4 MiB structural bound; the generic 16 KiB event bound is not
// a valid envelope for this deliberately durable terminal artifact.
const MAX_ADAPTER_ACTION_SETTLED_STATE_BYTES = (4 * 1024 * 1024) + (256 * 1024);
const MAX_ADAPTER_SESSION_VALIDATION_AGE_MS = 5 * 60 * 1_000;
const ADAPTER_PROMOTION_SIGNING_DOMAIN = Buffer.from('APC-ADAPTER-PROMOTION-V1\0', 'utf8');
const ADAPTER_PROMOTION_ID_DOMAIN = Buffer.from('APC-ADAPTER-PROMOTION-ID-V1\0', 'utf8');
const ADAPTER_SESSION_VALIDATION_ID_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ADAPTER-VALIDATION-ID-V1\0',
  'utf8',
);
const ADAPTER_DECLARED_SESSION_VALIDATION_ID_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DECLARED-ADAPTER-VALIDATION-ID-V1\0',
  'utf8',
);
const ADAPTER_ACTION_SESSION_VALIDATION_ID_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-ADAPTER-VALIDATION-ID-V1\0',
  'utf8',
);
const ADAPTER_ACTION_IDEMPOTENCY_BINDING_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-ACTION-IDEMPOTENCY-REQUALIFICATION-BINDING-V1\0',
  'utf8',
);
const ADAPTER_PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const ADAPTER_PROMOTION_KEY_ID = /^apc_promotion_key_sha256:[a-f0-9]{64}$/u;
const ADAPTER_SESSION_VALIDATION_ID = /^apc_adapter_validation_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;

export class AttemptJournalError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AttemptJournalError';
    this.code = code;
  }
}

export function validateTransition(kind, before, after) {
  const graph = kind === 'compile' ? COMPILE_TRANSITIONS
    : kind === 'settlement' ? SETTLEMENT_TRANSITIONS
      : kind === 'read' ? READ_TRANSITIONS
        : kind === 'interaction' ? INTERACTION_TRANSITIONS
      : kind === 'job' ? JOB_TRANSITIONS
        : kind === 'auth_flow' ? AUTH_FLOW_TRANSITIONS
          : kind === 'idempotency_certification' ? CERTIFICATION_TRANSITIONS : null;
  if (!graph) throw new AttemptJournalError('attempt_kind_invalid', `unknown attempt kind: ${kind}`);
  if (!graph.has(before) || !graph.get(before).has(after)) {
    throw new AttemptJournalError('transition_invalid', `forbidden ${kind} transition: ${before} -> ${after}`);
  }
  return true;
}

function boundedPublicJson(value, field = 'detail', maximumBytes = MAX_DETAIL_BYTES) {
  const seen = new Set();
  const inspect = (current, depth) => {
    if (depth > 32) throw new AttemptJournalError('attempt_detail_invalid', `${field} exceeds its depth budget`);
    if (current === null || ['string', 'number', 'boolean'].includes(typeof current)) return;
    if (typeof current !== 'object' || seen.has(current)) {
      throw new AttemptJournalError('attempt_detail_invalid', `${field} must be an acyclic JSON value`);
    }
    seen.add(current);
    try {
      if (Array.isArray(current)) {
        for (const item of current) inspect(item, depth + 1);
      } else {
        for (const [key, item] of Object.entries(current)) {
          if (SENSITIVE_DETAIL_KEY.test(key)) {
            throw new AttemptJournalError('attempt_detail_sensitive', `${field} contains a forbidden sensitive field`);
          }
          inspect(item, depth + 1);
        }
      }
    } finally {
      seen.delete(current);
    }
  };
  inspect(value, 0);
  const json = JSON.stringify(value);
  if (Buffer.byteLength(json, 'utf8') > maximumBytes) {
    throw new AttemptJournalError('attempt_detail_too_large', `${field} exceeds ${maximumBytes} bytes`);
  }
  return json;
}

function sourceActionInvalid(message) {
  throw new AttemptJournalError('source_action_settlement_invalid', message);
}

function sourceActionSnapshot(value, field) {
  let json;
  try {
    json = canonicalJson(value, {
      maxDepth: 64, maxNodes: 100_000, maxBytes: MAX_SOURCE_ACTION_RECEIPT_BYTES,
    });
  } catch {
    sourceActionInvalid(`${field} must be bounded inert canonical data`);
  }
  return { value: JSON.parse(json), json };
}

function exactSourceActionKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function checkedSourceActionBinding(value, {
  code = 'source_action_binding_invalid',
  field = 'source-action job binding',
} = {}) {
  let checked;
  try {
    checked = JSON.parse(canonicalJson(value, {
      maxDepth: 32, maxNodes: 512, maxBytes: MAX_SOURCE_ACTION_RECEIPT_BYTES,
    }));
  } catch {
    throw new AttemptJournalError(code, `${field} is not bounded inert canonical data`);
  }
  if (!exactSourceActionKeys(checked, SOURCE_ACTION_BINDING_KEYS)
    || !CAPABILITY_ID.test(checked.capabilityId ?? '')
    || ![checked.acceptedReadStatusesSha256, checked.admissionSha256,
      checked.writeRequestSha256, checked.readRequestSha256, checked.predicateProgramSha256,
      checked.writeArgumentsSha256, checked.readArgumentsSha256]
      .every(item => SHA256_HEX.test(item ?? ''))) {
    throw new AttemptJournalError(code, `${field} is invalid`);
  }
  return checked;
}

function sourceActionBindingFromRow(row) {
  if (!row) return null;
  return {
    admissionSha256: row.admission_sha256,
    capabilityId: row.capability_id,
    acceptedReadStatusesSha256: row.accepted_read_statuses_sha256,
    writeRequestSha256: row.write_request_sha256,
    readRequestSha256: row.read_request_sha256,
    predicateProgramSha256: row.predicate_program_sha256,
    writeArgumentsSha256: row.write_arguments_sha256,
    readArgumentsSha256: row.read_arguments_sha256,
  };
}

function sourceSessionActionLinkFromRow(row) {
  if (!row) return null;
  return {
    flowId: row.flow_id,
    operationId: row.operation_id,
    sessionGeneration: Number(row.session_generation),
    ownerGeneration: row.owner_generation,
    inputSha256: row.input_sha256,
    sessionScopeId: row.session_scope_id,
    jobId: row.job_id,
    capabilityId: row.capability_id,
    admissionSha256: row.admission_sha256,
    createdMs: Number(row.created_ms),
  };
}

function sourceActionReadReceipt(value, binding, field) {
  if (value === null) return null;
  const receipt = sourceActionSnapshot(value, field).value;
  if (!exactSourceActionKeys(receipt, SOURCE_ACTION_READ_RECEIPT_KEYS)
    || receipt.schema !== 'apc-structured-source-fetch-read-receipt.v1'
    || receipt.status !== 'observed_source_predicate'
    || ![receipt.requestDigest, receipt.capabilityId, receipt.journalAttemptId,
      receipt.requestProgramRecordSha256, receipt.responseSha256,
      receipt.sourceBindingDigest, receipt.targetUrlSha256, receipt.sessionBindingSha256,
      receipt.sourceOperationId].every(item => typeof item === 'string')
    || !SHA256_HEX.test(receipt.requestDigest)
    || !CAPABILITY_ID.test(receipt.capabilityId)
    || !UUID.test(receipt.journalAttemptId)
    || ![receipt.requestProgramRecordSha256, receipt.responseSha256,
      receipt.sourceBindingDigest, receipt.targetUrlSha256, receipt.sessionBindingSha256]
      .every(item => SHA256_HEX.test(item))
    || !Array.isArray(receipt.acceptedStatuses)
    || receipt.acceptedStatuses.length === 0
    || receipt.acceptedStatuses.length > 500
    || !receipt.acceptedStatuses.every((status, index) => Number.isInteger(status)
      && status >= 100 && status <= 599
      && (index === 0 || receipt.acceptedStatuses[index - 1] < status))
    || sha256(canonicalJson(receipt.acceptedStatuses)) !== binding.acceptedReadStatusesSha256
    || !Number.isInteger(receipt.responseStatus) || receipt.responseStatus < 100 || receipt.responseStatus > 599
    || !receipt.acceptedStatuses.includes(receipt.responseStatus)
    || !Number.isSafeInteger(receipt.responseBytes) || receipt.responseBytes < 0
    || receipt.dispatchCount !== 1 || receipt.automaticRedispatch !== false
    || receipt.semanticOutcomeProved !== false || receipt.mutationAuthority !== false
    || receipt.lifecycleAuthority !== false || receipt.warmInstallationAuthority !== false
    || receipt.rawResponseBodyIncluded !== false || receipt.rawArgumentValuesIncluded !== false
    || receipt.sourceRefetchedDuringExecution !== false
    || !exactSourceActionKeys(receipt.predicateObservation, SOURCE_ACTION_PREDICATE_OBSERVATION_KEYS)) {
    sourceActionInvalid(`${field} is not an exact owned source-predicate read receipt`);
  }
  const observation = receipt.predicateObservation;
  if (!['interpreted_predicate', 'predicate_unevaluable'].includes(observation.status)
    || !SHA256_HEX.test(observation.programSha256)
    || !SHA256_HEX.test(observation.predicateProgramRecordSha256)
    || observation.responseBodySha256 !== receipt.responseSha256
    || observation.responseBytes !== receipt.responseBytes
    || observation.independentAcquisitionProved !== true
    || observation.capturedSourceRevalidated !== true
    || observation.sourceRefetchedDuringExecution !== false
    || observation.semanticOutcomeProved !== false
    || observation.effectCausalityProved !== false
    || observation.uniqueCreationProved !== false
    || observation.mutationAuthority !== false
    || observation.verificationAuthority !== false
    || (observation.status === 'interpreted_predicate'
      && typeof observation.sourceDeclaredPredicateSatisfied !== 'boolean')
    || (observation.status === 'predicate_unevaluable'
      && observation.sourceDeclaredPredicateSatisfied !== null)
    || observation.programSha256 !== binding.predicateProgramSha256
    || receipt.requestDigest !== binding.readRequestSha256) {
    sourceActionInvalid(`${field} predicate evidence differs from the source-action binding`);
  }
  const { receiptDigest, ...core } = receipt;
  if (!SHA256_HEX.test(receiptDigest)
    || receiptDigest !== sha256(`APC-STRUCTURED-SOURCE-FETCH-READ-RECEIPT-V1\0${canonicalJson(core)}`)) {
    sourceActionInvalid(`${field} source-predicate receipt digest is invalid`);
  }
  return receipt;
}

function checkedSourceSessionApproval(value, binding, jobId) {
  const approval = value?.approval;
  if (!exactSourceActionKeys(value, ['schema', 'kind', 'jobId', 'capabilityId', 'status',
    'automaticRedispatch', 'dispatched', 'admissionSha256', 'approval'])
    || value.schema !== 'apc-source-action-status.v1' || value.kind !== 'source_action'
    || value.jobId !== jobId || value.capabilityId !== binding.capabilityId
    || value.status !== 'approval_required' || value.automaticRedispatch !== false
    || value.dispatched !== false || value.admissionSha256 !== binding.admissionSha256
    || !exactSourceActionKeys(approval, ['challenge', 'expiresMs', 'writeMethod', 'origin',
      'writeRequestSha256', 'readRequestSha256', 'predicateProgramSha256', 'beforeReadReceiptSha256',
      ...(approval?.humanBound === true ? ['humanBound', 'channel', 'displaySha256'] : [])])
    || (approval.humanBound === true && (approval.channel !== 'relay' || !SHA256_HEX.test(approval.displaySha256 ?? '')))
    || !SHA256_HEX.test(approval.challenge ?? '')
    || !SHA256_HEX.test(approval.beforeReadReceiptSha256 ?? '')
    || !Number.isSafeInteger(approval.expiresMs) || approval.expiresMs < 1
    || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(approval.writeMethod)
    || approval.writeRequestSha256 !== binding.writeRequestSha256
    || approval.readRequestSha256 !== binding.readRequestSha256
    || approval.predicateProgramSha256 !== binding.predicateProgramSha256) {
    throw new AttemptJournalError('source_session_action_approval_invalid',
      'source-session approval differs from its exact immutable source binding');
  }
  try {
    const origin = new URL(approval.origin);
    if (!['http:', 'https:'].includes(origin.protocol) || origin.origin !== approval.origin) throw new Error();
  } catch {
    throw new AttemptJournalError('source_session_action_approval_invalid',
      'source-session approval origin is invalid');
  }
  return value;
}

function sourceSessionActionStatus(job, phase, extra = {}) {
  return { schema: 'apc-source-action-status.v1', kind: 'source_action', jobId: job.job_id,
    capabilityId: job.capability_id, status: phase, automaticRedispatch: false, ...extra };
}

// REQUEST33: the contract's outcome on a receipt: closed tokens and numbers, no value.
function sourceActionRequestOutcomeValid(request) {
  if (request === undefined) return true;
  // New call-site receipts state inference; retain old durable records for recovery.
  if (!request || typeof request !== 'object') return false;
  const inference = Object.hasOwn(request, 'inferenceStatus');
  return exactSourceActionKeys(request, ['form', 'formDeclaredBy', 'settlement', 'heldBefore', 'waitedMs', 'reads', 'writeRefused', 'relation', inference ? 'inferenceStatus' : 'closure', 'source'])
    && (!inference || [null, 'inferred_from_client_code'].includes(request.inferenceStatus))
    && ['before_after_readback', 'read_write_read'].includes(request.form)
    && ['selector', 'agent', 'policy'].includes(request.formDeclaredBy)
    && ['confirmed', 'not_observed', 'unknown'].includes(request.settlement)
    && [true, false, null].includes(request.heldBefore) && typeof request.writeRefused === 'boolean'
    && Number.isSafeInteger(request.waitedMs) && request.waitedMs >= 0 && Number.isSafeInteger(request.reads) && request.reads >= 0
    && ['same', 'descendant', 'ancestor', null].includes(request.relation)
    && (inference || ['wrapper', 'native_fetch', 'verb_call', null].includes(request.closure))
    && ['named', 'derived', 'history', 'probed', null].includes(request.source);
}
function checkedSourceActionReceipt(value, binding, { jobId, attemptId }) {
  const { value: receipt, json } = sourceActionSnapshot(value, 'source-action receipt');
  if (!exactSourceActionKeys(receipt, Object.hasOwn(receipt ?? {}, 'request') ? [...SOURCE_ACTION_RECEIPT_KEYS, 'request'] : SOURCE_ACTION_RECEIPT_KEYS)
    || !sourceActionRequestOutcomeValid(receipt.request)
    || receipt.schema !== SOURCE_ACTION_RECEIPT_SCHEMA
    || receipt.jobId !== jobId || receipt.attemptId !== attemptId
    || receipt.capabilityId !== binding.capabilityId
    || receipt.admissionSha256 !== binding.admissionSha256
    || receipt.writeRequestSha256 !== binding.writeRequestSha256
    || receipt.readRequestSha256 !== binding.readRequestSha256
    || receipt.predicateProgramSha256 !== binding.predicateProgramSha256
    || receipt.writeArgumentsSha256 !== binding.writeArgumentsSha256
    || receipt.readArgumentsSha256 !== binding.readArgumentsSha256
    || !['postcondition_observed', 'unknown_outcome'].includes(receipt.status)
    || !['intent_only', 'unacknowledged', 'acknowledged'].includes(receipt.dispatchEvidence)
    || ![true, false, null].includes(receipt.predicateSatisfiedBeforeDispatch)
    || receipt.automaticRedispatch !== false
    || receipt.semanticOutcomeProved !== false
    || receipt.effectCausalityProved !== false
    || receipt.uniqueCreationProved !== false
    || receipt.rawArgumentsIncluded !== false
    || receipt.rawResponseBodyIncluded !== false
    || !(receipt.reasonCode === null
      || typeof receipt.reasonCode === 'string' && /^[a-z][a-z0-9_]{0,127}$/u.test(receipt.reasonCode))) {
    sourceActionInvalid('source-action receipt is malformed or detached from its durable binding');
  }
  if (!exactSourceActionKeys(receipt.mutation, ['redirected', 'responseBytes', 'responseSha256', 'status', 'transport'])
    || !['response_received', 'unknown'].includes(receipt.mutation.transport)) {
    sourceActionInvalid('source-action mutation receipt is malformed');
  }
  if (receipt.mutation.transport === 'response_received') {
    if (receipt.dispatchEvidence !== 'acknowledged' || typeof receipt.mutation.redirected !== 'boolean'
      || !Number.isInteger(receipt.mutation.status)
      || receipt.mutation.status < 100 || receipt.mutation.status > 599
      || !SHA256_HEX.test(receipt.mutation.responseSha256 ?? '')
      || !Number.isSafeInteger(receipt.mutation.responseBytes) || receipt.mutation.responseBytes < 0) {
      sourceActionInvalid('source-action response receipt is malformed');
    }
  } else if (receipt.dispatchEvidence === 'acknowledged'
    || receipt.mutation.redirected !== null || receipt.mutation.status !== null
    || receipt.mutation.responseSha256 !== null || receipt.mutation.responseBytes !== null) {
    sourceActionInvalid('unknown source-action transport may not carry a response claim');
  }
  const beforeRead = sourceActionReadReceipt(receipt.beforeRead, binding, 'source-action before read');
  const afterRead = sourceActionReadReceipt(receipt.afterRead, binding, 'source-action after read');
  if (receipt.predicateSatisfiedBeforeDispatch !== (beforeRead === null
    ? null : beforeRead.predicateObservation.sourceDeclaredPredicateSatisfied)) {
    sourceActionInvalid('source-action predicate discriminator differs from its exact before read');
  }
  if (beforeRead === null && (receipt.status !== 'unknown_outcome' || receipt.reasonCode !== 'source_owner_lost')) {
    sourceActionInvalid('missing source-action before read is reserved for owner loss');
  }
  if (receipt.status === 'postcondition_observed') {
    if (!beforeRead || !afterRead || receipt.mutation.transport !== 'response_received'
      || receipt.mutation.redirected !== false
      || receipt.mutation.status < 200 || receipt.mutation.status > 299
      || afterRead.predicateObservation.status !== 'interpreted_predicate'
      || afterRead.predicateObservation.sourceDeclaredPredicateSatisfied !== true
      || receipt.reasonCode !== null) {
      sourceActionInvalid('observed postcondition lacks exact admitted before/after read evidence');
    }
  }
  const { receiptSha256, ...core } = receipt;
  if (!SHA256_HEX.test(receiptSha256)
    || receiptSha256 !== sha256(`${SOURCE_ACTION_RECEIPT_DOMAIN}${canonicalJson(core)}`)) {
    sourceActionInvalid('source-action receipt digest is invalid');
  }
  return { receipt, receiptJson: json };
}

function boundedPhaseEvidenceJson(value, field) {
  let json;
  try {
    json = canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 2_000_000,
      maxBytes: MAX_APPLICATION_SECURITY_PHASE_EVIDENCE_BYTES,
    });
  } catch (error) {
    throw new AttemptJournalError(
      'application_security_phase_evidence_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
  if (Buffer.byteLength(json, 'utf8') > MAX_APPLICATION_SECURITY_PHASE_EVIDENCE_BYTES) {
    throw new AttemptJournalError(
      'application_security_phase_evidence_invalid',
      `${field} exceeds its durable size budget`,
    );
  }
  return json;
}

// Storage-integrity join only. The closure compiler/validator verifies signer
// trust and lifecycle evidence before writing; matching a digest here does not
// grant execution authority or turn an ingress hash into a signature.
function assertStructuredFreshCaptureCommitments(preCapture, postCapture, closure, code) {
  try {
    const pre = validateAuthenticatedFreshCaptureSummary(preCapture, 'pre');
    const post = validateAuthenticatedFreshCaptureSummary(postCapture, 'post');
    const version = closure.schema === 'apc-authenticated-fresh-capture-closure.v3' ? 3
      : closure.schema === 'apc-authenticated-fresh-capture-closure.v4' ? 4 : null;
    const expectedKeys = [
      'authority', 'boundary', 'closureSha256', 'd3bClosureSha256', 'envelope',
      'postCaptureSha256', 'preCaptureSha256', 'runId', 'schema', 'status',
      'selectionBindingSha256', 'targetRequests',
    ].sort();
    if (version === null || canonicalJson(Object.keys(closure).sort()) !== canonicalJson(expectedKeys)
      || pre.selectionBinding.executeRead !== false || post.selectionBinding.executeRead !== false
      || canonicalJson(pre.selectionBinding) !== canonicalJson(post.selectionBinding)
      || pre.selectionBindingSha256 !== post.selectionBindingSha256
      || closure.selectionBindingSha256 !== pre.selectionBindingSha256
      || closure.preCaptureSha256 !== pre.captureSha256
      || closure.postCaptureSha256 !== post.captureSha256
      || typeof closure.envelope?.payload !== 'string'
      || closure.envelope.payloadType !== `application/vnd.apc.authenticated-fresh-capture-closure.v${version}+json`) {
      throw new Error('selection or schema mismatch');
    }
    const bytes = Buffer.from(closure.envelope.payload, 'base64');
    const statement = JSON.parse(bytes.toString('utf8'));
    const predicate = statement.predicate;
    if (bytes.toString('base64') !== closure.envelope.payload
      || sha256(bytes) !== closure.closureSha256
      || !bytes.equals(Buffer.from(canonicalJson(statement), 'utf8'))
      || statement.predicateType !== `https://apc.local/attestation/authenticated-fresh-capture-closure/v${version}`
      || predicate?.schema !== `apc-authenticated-fresh-capture-closure-predicate.v${version}`
      || predicate.runId !== closure.runId || predicate.status !== closure.status
      || predicate.d3bClosureSha256 !== closure.d3bClosureSha256
      || predicate.preCaptureSha256 !== pre.captureSha256
      || predicate.postCaptureSha256 !== post.captureSha256
      || predicate.selectionBindingSha256 !== pre.selectionBindingSha256
      || canonicalJson(predicate.selectionBinding) !== canonicalJson(pre.selectionBinding)) {
      throw new Error('closure commitment mismatch');
    }
  } catch {
    throw new AttemptJournalError(code, 'D3c structured selection, capture, or closure commitment is detached');
  }
}

function boundedSourceSandwichJson(value, field) {
  let json;
  try {
    json = canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 1_000_000,
      maxBytes: MAX_AUTHENTICATED_SOURCE_SANDWICH_BYTES,
    });
  } catch (error) {
    throw new AttemptJournalError(
      'authenticated_source_sandwich_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
  if (Buffer.byteLength(json, 'utf8') > MAX_AUTHENTICATED_SOURCE_SANDWICH_BYTES) {
    throw new AttemptJournalError(
      'authenticated_source_sandwich_invalid',
      `${field} exceeds its durable size budget`,
    );
  }
  return json;
}

function boundedAuthenticatedSessionOperationJson(value, field) {
  let json;
  try {
    json = canonicalJson(value, {
      maxDepth: 256,
      maxNodes: 1_000_000,
      maxBytes: MAX_AUTHENTICATED_SESSION_OPERATION_BYTES,
    });
    if (Object.hasOwn(value, 'structuredSelection')) {
      validateStructuredOperationSelectionBinding(value.structuredSelection);
    }
    if (Object.hasOwn(value, 'structuredAction')) {
      validateStructuredSourceActionSelectionBinding(value.structuredAction);
    }
    if (Object.hasOwn(value, 'sourceActionJobId')
      && (!UUID.test(value.sourceActionJobId ?? '')
        || !Object.hasOwn(value, 'structuredAction'))) {
      throw new Error('source-action job identity requires a structured source-action binding');
    }
  } catch (error) {
    throw new AttemptJournalError(
      'authenticated_session_operation_state_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
  if (Buffer.byteLength(json, 'utf8') > MAX_AUTHENTICATED_SESSION_OPERATION_BYTES) {
    throw new AttemptJournalError(
      'authenticated_session_operation_state_invalid',
      `${field} exceeds its durable size budget`,
    );
  }
  return json;
}

function normalizedAuthenticatedSessionResultReceipt(receipt) {
  const production = receipt?.schema === 'apc-private-session-result-receipt.v1';
  const inlineTest = receipt?.schema === 'apc-inline-test-session-result-receipt.v1';
  const allowedKeys = new Set([
    'schema', 'path', 'resultSha256', 'resultBytes', 'expiresAtMs', 'mode',
  ]);
  if ((!production && !inlineTest)
    || !receipt || typeof receipt !== 'object' || Array.isArray(receipt)
    || Object.keys(receipt).some(key => !allowedKeys.has(key))
    || typeof receipt.path !== 'string' || receipt.path.length === 0
    || Buffer.byteLength(receipt.path, 'utf8') > 4_096
    || !SHA256_HEX.test(receipt.resultSha256 ?? '')
    || !Number.isSafeInteger(receipt.resultBytes) || receipt.resultBytes <= 0
    || receipt.resultBytes > 32 * 1024 * 1024
    || !Number.isSafeInteger(receipt.expiresAtMs) || receipt.expiresAtMs <= 0
    || production && (receipt.mode !== '0600' || !receipt.path.startsWith('/'))
    || inlineTest && (receipt.mode !== 'memory'
      || !receipt.path.startsWith('apc-inline-test://'))) {
    throw new AttemptJournalError(
      'authenticated_session_operation_result_receipt_invalid',
      'authenticated session operation result receipt is invalid',
    );
  }
  return {
    schema: receipt.schema,
    path: receipt.path,
    resultSha256: receipt.resultSha256,
    resultBytes: receipt.resultBytes,
    expiresAtMs: receipt.expiresAtMs,
    mode: receipt.mode,
  };
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

/**
 * Durable Guardian context records contain only fixed identifiers and
 * commitments.  In particular, this is evidence of a one-use admission cut,
 * not an authority token or a serialized context/credential payload.
 */
function checkedBrowserKernelGuardianContextBinding(value) {
  let input;
  try {
    input = snapshotBrowserKernelExactRecord(value, BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_KEYS, {
      fail: () => { throw new AttemptJournalError(
        'browser_kernel_guardian_context_binding_invalid',
        'guardian context binding has an invalid exact shape',
      ); },
      code: 'browser_kernel_guardian_context_binding_invalid',
      field: 'guardian context binding',
    });
  } catch (error) {
    if (error instanceof AttemptJournalError) throw error;
    throw new AttemptJournalError(
      'browser_kernel_guardian_context_binding_invalid',
      'guardian context binding has an invalid exact shape',
    );
  }
  const identifiers = ['slotId', 'leaseId', 'flowId', 'targetId'];
  const commitments = [
    'flowGrantSha256', 'authoritySha256', 'contextBindingSha256', 'guardianPhaseSha256',
  ];
  if (input.schema !== BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_SCHEMA
    || identifiers.some(field => typeof input[field] !== 'string' || !UUID.test(input[field]))
    || commitments.some(field => typeof input[field] !== 'string' || !SHA256_HEX.test(input[field]))
    || !Number.isSafeInteger(input.commandSequence) || input.commandSequence < 0
      || Object.is(input.commandSequence, -0)
    || !Number.isSafeInteger(input.issuedAtMs) || input.issuedAtMs < 0
      || Object.is(input.issuedAtMs, -0)
    || !Number.isSafeInteger(input.expiresAtMs) || input.expiresAtMs <= input.issuedAtMs
      || Object.is(input.expiresAtMs, -0)) {
    throw new AttemptJournalError(
      'browser_kernel_guardian_context_binding_invalid',
      'guardian context binding has invalid identifiers, commitments, or lifetime',
    );
  }
  return Object.freeze(Object.fromEntries(
    BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_KEYS.map(key => [key, input[key]]),
  ));
}

/** Domain: APC-BROWSER-KERNEL-GUARDIAN-CONTEXT-BINDING-V1 NUL canonical core. */
function browserKernelGuardianContextBindingDigest(core) {
  return sha256(`${BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_DOMAIN}${canonicalJson(core)}`);
}

function checkedR3ReadDispatchPrecondition(value, nowMs) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort())
      !== canonicalJson([...R3_READ_DISPATCH_PRECONDITION_KEYS].sort())) {
    throw new AttemptJournalError(
      'r3_read_dispatch_precondition_invalid',
      'R3 read dispatch claim requires one exact admitted precondition shape',
    );
  }
  const {
    preconditionSha256,
    ...preconditionCore
  } = value;
  const digestFields = [
    preconditionSha256, value.actionProposalSha256, value.candidateDigest,
    value.candidateResolutionSha256, value.captureEvidenceSha256,
    value.contextGraphSha256, value.controllerProgramSha256,
    value.durableIntentSha256, value.effectClassificationSha256,
    value.goalContractDigest, value.pinSetSha256, value.preDispatchCaptureSha256,
    value.runtimeBindingSha256, value.sessionNonceSha256,
    value.verifierPlanSha256,
  ];
  if (value.schema !== R3_READ_DISPATCH_PRECONDITION_SCHEMA
    || digestFields.some(item => !SHA256_HEX.test(item ?? ''))
    || r3ReadDispatchPreconditionDigest(preconditionCore) !== preconditionSha256
    || value.effectClass !== 'read'
    || value.durableClaimRequired !== true
    || value.durableClaimObserved !== false
    || value.singleUseProven !== false
    || value.dispatchCount !== 0
    || value.candidateOnly !== true
    || value.mayDispatch !== false
    || value.grantsAuthority !== false
    || value.browserAuthority !== false
    || !Number.isSafeInteger(value.expiresAtMs)
    || value.expiresAtMs <= nowMs
    || !Number.isSafeInteger(value.verifierPlanExpiresAtMs)
    || value.verifierPlanExpiresAtMs <= nowMs
    || value.expiresAtMs > value.verifierPlanExpiresAtMs) {
    throw new AttemptJournalError(
      'r3_read_dispatch_precondition_invalid',
      'R3 read dispatch precondition is malformed, expired, widened, or detached',
    );
  }
  return JSON.parse(canonicalJson(value));
}

function r3ReadDispatchClaimRootFromCommitments({
  actionAdapterSha256,
  actionProposalSha256,
  captureEvidenceSha256,
  durableIntentSha256,
  expiresAtMs,
  goalContractDigest,
  pinSetSha256,
  preDispatchCaptureSha256,
  preconditionSha256,
  runtimeBindingSha256,
  runtimeSourceWitnessSha256,
  sessionNonceSha256,
}) {
  return sha256(`${R3_READ_DISPATCH_CLAIM_DOMAIN}\0${canonicalJson({
    actionAdapterSha256,
    actionProposalSha256,
    captureEvidenceSha256,
    durableIntentSha256,
    expiresAtMs,
    goalContractDigest,
    pinSetSha256,
    preDispatchCaptureSha256,
    preconditionSha256,
    runtimeBindingSha256,
    runtimeSourceWitnessSha256,
    sessionNonceSha256,
  })}`);
}

function r3ReadDispatchClaimRoot({ actionAdapterSha256, precondition,
  runtimeSourceWitnessSha256 }) {
  return r3ReadDispatchClaimRootFromCommitments({
    actionAdapterSha256,
    actionProposalSha256: precondition.actionProposalSha256,
    captureEvidenceSha256: precondition.captureEvidenceSha256,
    durableIntentSha256: precondition.durableIntentSha256,
    expiresAtMs: precondition.expiresAtMs,
    goalContractDigest: precondition.goalContractDigest,
    pinSetSha256: precondition.pinSetSha256,
    preDispatchCaptureSha256: precondition.preDispatchCaptureSha256,
    preconditionSha256: precondition.preconditionSha256,
    runtimeBindingSha256: precondition.runtimeBindingSha256,
    runtimeSourceWitnessSha256,
    sessionNonceSha256: precondition.sessionNonceSha256,
  });
}

function checkedR3SourceOwnership(value, precondition) {
  const keys = [
    'expiresAtMs', 'lastCaptureSha256', 'ownerGeneration', 'ownerNonceSha256',
    'runtimeBindingSha256', 'runtimeSourceSha256',
  ];
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson(keys.sort())
    || ![
      value.lastCaptureSha256, value.ownerNonceSha256,
      value.runtimeBindingSha256, value.runtimeSourceSha256,
    ].every(item => SHA256_HEX.test(item ?? ''))
    || !Number.isSafeInteger(value.ownerGeneration) || value.ownerGeneration < 1
    || !Number.isSafeInteger(value.expiresAtMs) || value.expiresAtMs < 1
    || value.runtimeBindingSha256 !== precondition.runtimeBindingSha256
    || value.lastCaptureSha256 !== precondition.preDispatchCaptureSha256
    || value.expiresAtMs !== precondition.expiresAtMs) {
    throw new AttemptJournalError(
      'r3_source_owned_ownership_invalid',
      'R3 source ownership is malformed or detached from its admitted precondition',
    );
  }
  return JSON.parse(canonicalJson(value));
}

function r3SourceOwnedStateDigest(value) {
  return sha256(`APC-NO-AUTH-READ-R3-SOURCE-OWNED-STATE-V1\0${canonicalJson(value)}`);
}

function r3SourceOwnedStateFromRow(row) {
  return {
    attemptId: row.attempt_id,
    claimRootSha256: row.claim_root_sha256,
    runtimeBindingSha256: row.runtime_binding_sha256,
    runtimeSourceSha256: row.runtime_source_sha256,
    ownerNonceSha256: row.owner_nonce_sha256,
    ownerGeneration: Number(row.owner_generation),
    expiresAtMs: Number(row.expires_at_ms),
    lastCaptureSha256: row.last_capture_sha256,
    closureStatus: row.closure_status,
    teardownSha256: row.teardown_sha256 ?? null,
    verificationReceiptSha256: row.verification_receipt_sha256 ?? null,
    createdMs: Number(row.created_ms),
    updatedMs: Number(row.updated_ms),
  };
}

function checkedR3SourceOwnedTeardown(value, row) {
  if (value?.schema === R3_NATIVE_TEARDOWN_SCHEMA) {
    const keys = ['schema', 'runtimeBindingSha256', 'sessionNonceSha256',
      'lastCaptureSha256', 'closedAtMs', 'terminalClass', 'candidateOnly',
      'grantsAuthority', 'browserAuthority', 'nativeReceipt', 'teardownSha256'];
    const { teardownSha256, ...core } = value;
    const native = value.nativeReceipt;
    if (canonicalJson(Object.keys(value).sort()) !== canonicalJson(keys.sort())
      || !validateBrowserKernelFirecrackerR3NativeAdmissionPersistedForm(native)
      || native.schema !== BROWSER_KERNEL_FIRECRACKER_R3_COLD_NATIVE_PERSISTED_SCHEMA
      || native.attemptId !== row.attempt_id || native.claimRootSha256 !== row.claim_root_sha256
      || native.runtimeBindingSha256 !== row.runtime_binding_sha256
      || native.runtimeSourceSha256 !== row.runtime_source_sha256
      || native.ownerNonceSha256 !== row.owner_nonce_sha256
      || native.ownerGeneration !== Number(row.owner_generation)
      || native.postCaptureSha256 !== row.last_capture_sha256
      || value.runtimeBindingSha256 !== native.runtimeBindingSha256
      || value.lastCaptureSha256 !== native.postCaptureSha256
      || !SHA256_HEX.test(value.sessionNonceSha256 ?? '')
      || !Number.isSafeInteger(value.closedAtMs) || value.closedAtMs < Number(row.created_ms)
      || value.terminalClass !== 'clean_native_teardown'
      || value.candidateOnly !== true || value.grantsAuthority !== false
      || value.browserAuthority !== false
      || teardownSha256 !== sha256(`APC-NO-AUTH-READ-R3-NATIVE-TEARDOWN-ADMISSION-V1\0${canonicalJson(core)}`)) {
      throw new AttemptJournalError('r3_source_owned_teardown_invalid',
        'native closure readback is malformed or detached from its canonical run');
    }
    return JSON.parse(canonicalJson(value));
  }
  const keys = [
    'browserAuthority', 'candidateOnly', 'closedAtMs', 'grantsAuthority',
    'lastCaptureSha256', 'runtimeBindingSha256', 'schema', 'sessionNonceSha256',
    'teardownSha256', 'terminalClass',
  ];
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson(keys.sort())
    || value.schema !== R3_SOURCE_OWNED_TEARDOWN_SCHEMA
    || value.runtimeBindingSha256 !== row.runtime_binding_sha256
    || value.lastCaptureSha256 !== row.last_capture_sha256
    || value.terminalClass !== 'clean_teardown'
    || value.candidateOnly !== true || value.grantsAuthority !== false
    || value.browserAuthority !== false
    || !SHA256_HEX.test(value.sessionNonceSha256 ?? '')
    || !SHA256_HEX.test(value.teardownSha256 ?? '')
    || value.teardownSha256 !== sha256(
      `APC-NO-AUTH-READ-R3-TEARDOWN-ADMISSION-V1\0${canonicalJson({
        schema: value.schema,
        runtimeBindingSha256: value.runtimeBindingSha256,
        sessionNonceSha256: value.sessionNonceSha256,
        lastCaptureSha256: value.lastCaptureSha256,
        closedAtMs: value.closedAtMs,
        terminalClass: value.terminalClass,
        candidateOnly: value.candidateOnly,
        grantsAuthority: value.grantsAuthority,
        browserAuthority: value.browserAuthority,
      })}`,
    )
    || !Number.isSafeInteger(value.closedAtMs) || value.closedAtMs < 0) {
    throw new AttemptJournalError(
      'r3_source_owned_teardown_invalid',
      'R3 source-owned teardown admission is malformed or closure-detached',
    );
  }
  return JSON.parse(canonicalJson(value));
}

function r3SourceOwnedCapabilities(journal) {
  let capabilities = R3_SOURCE_OWNED_CAPABILITIES.get(journal);
  if (!capabilities) {
    capabilities = new Map();
    R3_SOURCE_OWNED_CAPABILITIES.set(journal, capabilities);
  }
  return capabilities;
}

function r3ReadDispatchOwnedAttempts(journal) {
  let owned = R3_READ_DISPATCH_OWNED_ATTEMPTS.get(journal);
  if (!owned) {
    owned = new Set();
    R3_READ_DISPATCH_OWNED_ATTEMPTS.set(journal, owned);
  }
  return owned;
}

function assertR3ChronologyAppendTime(database, createdMs) {
  const latest = database.prepare(`
    SELECT created_ms FROM journal_chronology_events
    ORDER BY event_id DESC LIMIT 1
  `).get();
  if (latest && createdMs < Number(latest.created_ms)) {
    throw new AttemptJournalError(
      'r3_read_dispatch_time_invalid',
      'R3 read dispatch time may not roll back the global journal chronology',
    );
  }
}

function authenticatedSessionOperationFromRow(row) {
  if (!row) return null;
  if (row.public_json !== null
    && (typeof row.public_json !== 'string'
      || Buffer.byteLength(row.public_json, 'utf8')
        > MAX_AUTHENTICATED_SESSION_OPERATION_BYTES)) {
    throw new AttemptJournalError(
      'authenticated_session_operation_state_invalid',
      'authenticated session operation public state exceeds its exact durable byte bound',
    );
  }
  let publicState = null;
  if (row.public_json !== null) {
    try {
      publicState = JSON.parse(row.public_json);
    } catch (error) {
      throw new AttemptJournalError(
        'authenticated_session_operation_state_invalid',
        `authenticated session operation public state is not JSON: ${error.message}`,
      );
    }
  }
  if (publicState !== null
    && sha256(canonicalJson(publicState)) !== row.state_sha256) {
    throw new AttemptJournalError(
      'authenticated_session_operation_state_digest_invalid',
      'authenticated session operation state failed its durable digest check',
    );
  }
  if (row.phase === 'complete') {
    const receipt = normalizedAuthenticatedSessionResultReceipt(
      publicState?.resultReceipt,
    );
    if (Object.hasOwn(publicState, 'result')
      || Object.keys(publicState).some(
        key => !AUTHENTICATED_SESSION_COMPLETE_STATE_KEYS.has(key),
      )
      || receipt.resultSha256 !== row.result_sha256) {
      throw new AttemptJournalError(
        'authenticated_session_operation_result_digest_invalid',
        'authenticated session operation result receipt failed its durable digest check',
      );
    }
  }
  return {
    flowId: row.flow_id,
    operationId: row.operation_id,
    sessionGeneration: Number(row.session_generation),
    ownerGeneration: row.owner_generation,
    inputSha256: row.input_sha256,
    phase: row.phase,
    publicState,
    stateSha256: row.state_sha256,
    resultSha256: row.result_sha256 ?? null,
    acknowledgedMs: row.acknowledged_ms === null
      ? null : Number(row.acknowledged_ms),
    createdMs: Number(row.created_ms),
    updatedMs: Number(row.updated_ms),
  };
}

const AUTHENTICATED_SESSION_CHECKPOINT_PHASES = new Set([
  'active',
  'restore_claimed',
  'restore_staged',
  'superseded',
  'revoked',
  'expired',
]);
const AUTHENTICATED_SESSION_CHECKPOINT_SEALED_PHASES = new Set([
  'active',
  'restore_claimed',
  'restore_staged',
]);
const AUTHENTICATED_SESSION_CHECKPOINT_BINDINGS = [
  ['accountBindingSha256', 'account_binding_sha256'],
  ['transportCapabilityDigest', 'transport_capability_digest'],
  ['transportProfileDigest', 'transport_profile_digest'],
  ['cookieTransportPolicySha256', 'cookie_transport_policy_sha256'],
  ['presencePlanDigest', 'presence_plan_digest'],
  ['originAuthorityBindingSha256', 'origin_authority_binding_sha256'],
  ['custodyClass', 'custody_class'],
  ['custodySecurityEpoch', 'custody_security_epoch'],
];

function checkedCheckpointNowMs(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_time_invalid',
      'authenticated session checkpoint clock is invalid',
    );
  }
  return nowMs;
}

function checkedCheckpointOwnerGeneration(ownerGeneration, field = 'owner generation') {
  if (typeof ownerGeneration !== 'string' || ownerGeneration.length === 0
    || Buffer.byteLength(ownerGeneration, 'utf8') > 256) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_owner_invalid',
      `authenticated session checkpoint ${field} is invalid`,
    );
  }
  return ownerGeneration;
}

function checkedCheckpointIdentity(flowId, checkpointEpoch, capsuleSha256 = null) {
  if (!UUID.test(flowId ?? '')
    || !Number.isSafeInteger(checkpointEpoch) || checkpointEpoch < 1
    || capsuleSha256 !== null && !SHA256_HEX.test(capsuleSha256 ?? '')) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_identity_invalid',
      'authenticated session checkpoint identity is invalid',
    );
  }
}

function checkedCheckpointClaim({
  ownerGeneration,
  claimToken = null,
  restoreFence = null,
  leaseDurationMs = null,
} = {}) {
  checkedCheckpointOwnerGeneration(ownerGeneration, 'claim owner generation');
  if (claimToken !== null && checkpointClaimTokenSha256(claimToken) === null
    || restoreFence !== null
      && (!Number.isSafeInteger(restoreFence) || restoreFence < 1)
    || leaseDurationMs !== null
      && (!Number.isSafeInteger(leaseDurationMs) || leaseDurationMs < 1
        || leaseDurationMs > MAX_AUTHENTICATED_SESSION_RESTORE_LEASE_MS)) {
    throw new AttemptJournalError(
      'authenticated_session_restore_claim_invalid',
      'authenticated session restore claim is invalid',
    );
  }
}

function checkpointClaimTokenSha256(claimToken) {
  if (typeof claimToken !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(claimToken)) {
    return null;
  }
  const bytes = Buffer.from(claimToken, 'base64url');
  try {
    if (bytes.length !== 32 || bytes.toString('base64url') !== claimToken) return null;
    return createHash('sha256')
      .update(AUTHENTICATED_SESSION_RESTORE_TOKEN_DOMAIN)
      .update(bytes)
      .digest('hex');
  } finally {
    bytes.fill(0);
  }
}

function newCheckpointClaimToken() {
  const bytes = randomBytes(32);
  try {
    const claimToken = bytes.toString('base64url');
    return {
      claimToken,
      claimTokenSha256: checkpointClaimTokenSha256(claimToken),
    };
  } finally {
    bytes.fill(0);
  }
}

function validatedAuthenticatedSessionCheckpointCapsule(capsule, {
  nowMs = 0,
  permitExpired = false,
} = {}) {
  checkedCheckpointNowMs(nowMs);
  let checked;
  try {
    checked = validateAuthenticatedSessionTransportCapsule(capsule);
  } catch (error) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_capsule_invalid',
      `authenticated session checkpoint capsule is invalid: ${error.message}`,
    );
  }
  const capsuleJson = canonicalJson(checked, {
    maxDepth: 8,
    maxNodes: 128,
    maxBytes: AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES,
  });
  const capsuleBytes = Buffer.byteLength(capsuleJson, 'utf8');
  if (capsuleBytes < 1 || capsuleBytes > AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_capsule_invalid',
      'authenticated session checkpoint capsule exceeds its durable size budget',
    );
  }
  if (!permitExpired && checked.context.expiresAtMs <= nowMs) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_expired',
      'authenticated session checkpoint capsule is expired',
    );
  }
  return {
    capsule: checked,
    capsuleJson,
    capsuleBytes,
    capsuleSha256: authenticatedSessionTransportCapsuleSha256(checked),
    context: checked.context,
    keyId: checked.crypto.keyId,
  };
}

function authenticatedSessionCheckpointFromRow(row) {
  if (!row) return null;
  const checkpoint = {
    flowId: row.flow_id,
    checkpointEpoch: Number(row.checkpoint_epoch),
    sessionGeneration: Number(row.session_generation),
    phase: row.phase,
    capsuleSha256: row.capsule_sha256,
    previousCheckpointSha256: row.previous_checkpoint_sha256 ?? null,
    capsule: null,
    capsuleBytes: Number(row.capsule_bytes),
    keyId: row.key_id,
    transportKind: row.transport_kind,
    accountBindingSha256: row.account_binding_sha256,
    transportCapabilityDigest: row.transport_capability_digest,
    transportProfileDigest: row.transport_profile_digest,
    cookieTransportPolicySha256: row.cookie_transport_policy_sha256,
    presencePlanDigest: row.presence_plan_digest,
    originAuthorityBindingSha256: row.origin_authority_binding_sha256,
    custodyClass: row.custody_class,
    custodySecurityEpoch: Number(row.custody_security_epoch),
    expiresAtMs: Number(row.expires_at_ms),
    capturedAtMs: Number(row.captured_at_ms),
    sealedOwnerGeneration: row.sealed_owner_generation,
    restoreFence: Number(row.restore_fence),
    claimOwnerGeneration: row.claim_owner_generation ?? null,
    claimTokenSha256: row.claim_token_sha256 ?? null,
    claimLeaseExpiresMs: row.claim_lease_expires_ms === null
      ? null : Number(row.claim_lease_expires_ms),
    parentRestoreFence: row.parent_restore_fence === null
      ? null : Number(row.parent_restore_fence),
    readbackOnly: Number(row.readback_only) === 1,
    presenceEvidenceSha256: row.presence_evidence_sha256 ?? null,
    createdMs: Number(row.created_ms),
    updatedMs: Number(row.updated_ms),
  };
  if (!UUID.test(checkpoint.flowId)
    || !Number.isSafeInteger(checkpoint.checkpointEpoch) || checkpoint.checkpointEpoch < 1
    || !Number.isSafeInteger(checkpoint.sessionGeneration) || checkpoint.sessionGeneration < 1
    || !AUTHENTICATED_SESSION_CHECKPOINT_PHASES.has(checkpoint.phase)
    || !SHA256_HEX.test(checkpoint.capsuleSha256 ?? '')
    || checkpoint.previousCheckpointSha256 !== null
      && !SHA256_HEX.test(checkpoint.previousCheckpointSha256)
    || (checkpoint.checkpointEpoch === 1)
      !== (checkpoint.previousCheckpointSha256 === null)
    || !Number.isSafeInteger(checkpoint.capsuleBytes) || checkpoint.capsuleBytes < 1
    || checkpoint.capsuleBytes > AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES
    || checkpoint.transportKind !== 'ambient_cookie'
    || !SHA256_HEX.test(checkpoint.accountBindingSha256 ?? '')
    || !SHA256_HEX.test(checkpoint.transportCapabilityDigest ?? '')
    || !SHA256_HEX.test(checkpoint.transportProfileDigest ?? '')
    || !SHA256_HEX.test(checkpoint.cookieTransportPolicySha256 ?? '')
    || !SHA256_HEX.test(checkpoint.presencePlanDigest ?? '')
    || !SHA256_HEX.test(checkpoint.originAuthorityBindingSha256 ?? '')
    || !['ephemeral_test', 'device_only'].includes(checkpoint.custodyClass)
    || !Number.isSafeInteger(checkpoint.custodySecurityEpoch)
    || checkpoint.custodySecurityEpoch < 1
    || !Number.isSafeInteger(checkpoint.expiresAtMs) || checkpoint.expiresAtMs < 1
    || !Number.isSafeInteger(checkpoint.capturedAtMs) || checkpoint.capturedAtMs < 0
    || checkpoint.capturedAtMs >= checkpoint.expiresAtMs
    || !Number.isSafeInteger(checkpoint.restoreFence) || checkpoint.restoreFence < 0
    || ![0, 1].includes(Number(row.readback_only))
    || checkpoint.presenceEvidenceSha256 !== null
      && !SHA256_HEX.test(checkpoint.presenceEvidenceSha256)
    || !Number.isSafeInteger(checkpoint.createdMs) || checkpoint.createdMs < 0
    || !Number.isSafeInteger(checkpoint.updatedMs)
    || checkpoint.updatedMs < checkpoint.createdMs) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_row_invalid',
      'authenticated session checkpoint row is invalid',
    );
  }
  checkedCheckpointOwnerGeneration(checkpoint.sealedOwnerGeneration, 'sealed owner generation');
  const claimed = checkpoint.phase === 'restore_claimed';
  const staged = checkpoint.phase === 'restore_staged';
  const claimFieldsPresent = checkpoint.claimOwnerGeneration !== null
    && checkpoint.claimTokenSha256 !== null
    && checkpoint.claimLeaseExpiresMs !== null;
  if ((claimed || staged) !== claimFieldsPresent
    || claimFieldsPresent && (!SHA256_HEX.test(checkpoint.claimTokenSha256)
      || !Number.isSafeInteger(checkpoint.claimLeaseExpiresMs)
      || checkpoint.claimLeaseExpiresMs < 1
      || checkpoint.claimLeaseExpiresMs > checkpoint.expiresAtMs)
    || staged !== (checkpoint.parentRestoreFence !== null)
    || staged && checkpoint.parentRestoreFence !== checkpoint.restoreFence) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_claim_row_invalid',
      'authenticated session checkpoint claim row is invalid',
    );
  }
  if (claimFieldsPresent) {
    checkedCheckpointOwnerGeneration(checkpoint.claimOwnerGeneration, 'durable claim owner generation');
  }
  const sealed = AUTHENTICATED_SESSION_CHECKPOINT_SEALED_PHASES.has(checkpoint.phase);
  if (sealed !== (row.capsule_json !== null)) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_ciphertext_state_invalid',
      'authenticated session checkpoint ciphertext does not match its phase',
    );
  }
  if (sealed) {
    if (typeof row.capsule_json !== 'string'
      || Buffer.byteLength(row.capsule_json, 'utf8')
        > AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_capsule_invalid',
        'authenticated session checkpoint capsule exceeds its exact durable byte bound',
      );
    }
    let parsed;
    try {
      parsed = JSON.parse(row.capsule_json);
    } catch (error) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_capsule_invalid',
        `authenticated session checkpoint capsule is not JSON: ${error.message}`,
      );
    }
    const durable = validatedAuthenticatedSessionCheckpointCapsule(parsed, {
      permitExpired: true,
    });
    if (durable.capsuleJson !== row.capsule_json
      || durable.capsuleBytes !== checkpoint.capsuleBytes
      || durable.capsuleSha256 !== checkpoint.capsuleSha256
      || durable.context.flowId !== checkpoint.flowId
      || durable.context.checkpointEpoch !== checkpoint.checkpointEpoch
      || durable.context.sessionGeneration !== checkpoint.sessionGeneration
      || durable.context.previousCheckpointSha256 !== checkpoint.previousCheckpointSha256
      || durable.context.expiresAtMs !== checkpoint.expiresAtMs
      || durable.context.transportKind !== checkpoint.transportKind
      || durable.keyId !== checkpoint.keyId
      || AUTHENTICATED_SESSION_CHECKPOINT_BINDINGS.some(
        ([contextField, rowField]) => durable.context[contextField] !== row[rowField],
      )) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_capsule_digest_invalid',
        'authenticated session checkpoint capsule failed its durable digest or binding check',
      );
    }
    checkpoint.capsule = durable.capsule;
  }
  return checkpoint;
}

// This is a private-journal result: it deliberately carries encrypted capsule
// bytes to the restore owner, but never returns the durable claim-token digest.
function authenticatedSessionCheckpointResult(checkpoint) {
  if (!checkpoint) return null;
  const { claimTokenSha256: _claimTokenSha256, ...publicCheckpoint } = checkpoint;
  return publicCheckpoint;
}

function authenticatedSessionCheckpointFromDatabaseRow(database, row) {
  const checkpoint = authenticatedSessionCheckpointFromRow(row);
  if (!checkpoint) return checkpoint;
  const rows = database.prepare(`
    SELECT * FROM authenticated_session_checkpoints
    WHERE flow_id = ? AND checkpoint_epoch <= ?
    ORDER BY checkpoint_epoch DESC
  `).all(checkpoint.flowId, checkpoint.checkpointEpoch);
  if (rows.length !== checkpoint.checkpointEpoch) {
    throw new AttemptJournalError(
      'authenticated_session_checkpoint_predecessor_invalid',
      'authenticated session checkpoint predecessor chain is incomplete',
    );
  }
  let successor = null;
  for (const [index, chainRow] of rows.entries()) {
    const current = index === 0
      ? checkpoint : authenticatedSessionCheckpointFromRow(chainRow);
    const expectedEpoch = checkpoint.checkpointEpoch - index;
    const generationContinuous = successor === null
      || successor.sessionGeneration >= current.sessionGeneration;
    const fenceContinuous = successor === null
      || successor.restoreFence === current.restoreFence
      || Number.isSafeInteger(current.restoreFence + 1)
        && successor.restoreFence === current.restoreFence + 1;
    const readbackMonotonic = successor === null
      || successor.sessionGeneration !== current.sessionGeneration
      || current.readbackOnly !== true
      || successor.readbackOnly === true;
    const captureMonotonic = successor === null
      || successor.capturedAtMs >= current.capturedAtMs;
    if (current.checkpointEpoch !== expectedEpoch
      || !generationContinuous
      || !fenceContinuous
      || !readbackMonotonic
      || !captureMonotonic
      || successor !== null
        && successor.previousCheckpointSha256 !== current.capsuleSha256) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_predecessor_invalid',
        'authenticated session checkpoint predecessor chain is missing or substituted',
      );
    }
    successor = current;
  }
  return checkpoint;
}

function authenticatedSessionAuthorityCheckpointProjection(checkpoint) {
  if (!checkpoint) {
    throw new AttemptJournalError(
      'authenticated_session_authority_checkpoint_missing',
      'authenticated-session authority requires one durable checkpoint frontier',
    );
  }
  try {
    return {
      schema: AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINT_SCHEMA,
      checkpointEpoch: checkpoint.checkpointEpoch,
      sessionGeneration: checkpoint.sessionGeneration,
      phase: checkpoint.phase,
      capsuleSha256: checkpoint.capsuleSha256,
      previousCheckpointSha256: checkpoint.previousCheckpointSha256,
      capsuleBytes: checkpoint.capsuleBytes,
      capsuleRetained: AUTHENTICATED_SESSION_CHECKPOINT_SEALED_PHASES.has(checkpoint.phase),
      keyIdSha256: authenticatedSessionAuthorityKeyIdSha256(checkpoint.keyId),
      transportKind: checkpoint.transportKind,
      accountBindingSha256: checkpoint.accountBindingSha256,
      transportCapabilityDigest: checkpoint.transportCapabilityDigest,
      transportProfileDigest: checkpoint.transportProfileDigest,
      cookieTransportPolicySha256: checkpoint.cookieTransportPolicySha256,
      presencePlanDigest: checkpoint.presencePlanDigest,
      originAuthorityBindingSha256: checkpoint.originAuthorityBindingSha256,
      custodyClass: checkpoint.custodyClass,
      custodySecurityEpoch: checkpoint.custodySecurityEpoch,
      expiresAtMs: checkpoint.expiresAtMs,
      capturedAtMs: checkpoint.capturedAtMs,
      sealedOwnerGenerationSha256:
        authenticatedSessionAuthorityOwnerSha256(checkpoint.sealedOwnerGeneration),
      restoreFence: checkpoint.restoreFence,
      claimOwnerGenerationSha256: checkpoint.claimOwnerGeneration === null
        ? null
        : authenticatedSessionAuthorityOwnerSha256(checkpoint.claimOwnerGeneration),
      claimTokenSha256: checkpoint.claimTokenSha256,
      claimLeaseExpiresMs: checkpoint.claimLeaseExpiresMs,
      parentRestoreFence: checkpoint.parentRestoreFence,
      readbackOnly: checkpoint.readbackOnly,
      presenceEvidenceSha256: checkpoint.presenceEvidenceSha256,
    };
  } catch (error) {
    throw new AttemptJournalError(
      error?.code ?? 'authenticated_session_authority_checkpoint_invalid',
      `authenticated-session checkpoint authority projection failed: ${error.message}`,
    );
  }
}

function authenticatedSessionAuthorityParsedPublicJson(json, field) {
  if (typeof json !== 'string'
    || Buffer.byteLength(json, 'utf8') > MAX_DETAIL_BYTES) {
    throw new AttemptJournalError(
      'authenticated_session_authority_public_state_invalid',
      `${field} exceeds its exact durable byte bound`,
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(json);
  } catch (error) {
    throw new AttemptJournalError(
      'authenticated_session_authority_public_state_invalid',
      `${field} is not JSON: ${error.message}`,
    );
  }
  boundedPublicJson(parsed, field);
  return {
    parsed,
    canonical: canonicalJson(parsed),
  };
}

function authenticatedSessionAuthoritySafeInteger(value, field, {
  code,
  maximum = Number.MAX_SAFE_INTEGER,
  minimum = 0,
  nullable = false,
} = {}) {
  if (value === null && nullable) return null;
  const numeric = typeof value === 'number'
    ? value
    : typeof value === 'string' && /^-?(?:0|[1-9][0-9]*)$/u.test(value)
      ? Number(value)
      : Number.NaN;
  if (!Number.isSafeInteger(numeric) || numeric < minimum || numeric > maximum) {
    throw new AttemptJournalError(code, `${field} is outside its exact safe-integer bound`);
  }
  return numeric;
}

function authenticatedSessionAuthorityHistoryEntry(row) {
  if (!row) return null;
  const authorityRevision = authenticatedSessionAuthoritySafeInteger(
    row.authority_revision,
    'authenticated-session authority history revision',
    {
      code: 'authenticated_session_authority_history_invalid',
      minimum: 1,
      maximum: MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY,
    },
  );
  const createdMs = authenticatedSessionAuthoritySafeInteger(
    row.created_ms,
    'authenticated-session authority history timestamp',
    { code: 'authenticated_session_authority_history_invalid' },
  );
  authenticatedSessionAuthoritySafeInteger(
    row.external_authority_revision,
    'authenticated-session external authority revision',
    {
      code: 'authenticated_session_authority_history_invalid',
      minimum: 1,
      maximum: MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY,
      nullable: true,
    },
  );
  authenticatedSessionAuthoritySafeInteger(
    row.externalized_ms,
    'authenticated-session authority externalization timestamp',
    { code: 'authenticated_session_authority_history_invalid', nullable: true },
  );
  if (typeof row.restore_authority_json !== 'string'
    || Buffer.byteLength(row.restore_authority_json, 'utf8')
      > MAX_AUTHENTICATED_SESSION_RESTORE_AUTHORITY_BYTES) {
    throw new AttemptJournalError(
      'authenticated_session_authority_history_invalid',
      'authenticated-session authority history exceeds its exact canonical byte bound',
    );
  }
  let restoreAuthority;
  try {
    restoreAuthority = JSON.parse(row.restore_authority_json);
  } catch (error) {
    throw new AttemptJournalError(
      'authenticated_session_authority_history_invalid',
      `authenticated-session authority history is not JSON: ${error.message}`,
    );
  }
  let checked;
  try {
    checked = validateAuthenticatedSessionRestoreAuthority(restoreAuthority);
  } catch (error) {
    throw new AttemptJournalError(
      error?.code ?? 'authenticated_session_authority_history_invalid',
      `authenticated-session authority history is invalid: ${error.message}`,
    );
  }
  const canonical = canonicalJson(checked);
  const restoreAuthoritySha256 = authenticatedSessionRestoreAuthoritySha256(checked);
  const authorityHead = authenticatedSessionAuthorityHeadFromRestoreAuthority(checked);
  const authorityHeadSha256 = authenticatedSessionAuthorityHeadSha256(authorityHead);
  if (canonical !== row.restore_authority_json
    || checked.scope !== row.flow_id
    || checked.authorityRevision !== authorityRevision
    || checked.previousRestoreAuthoritySha256
      !== (row.previous_restore_authority_sha256 ?? null)
    || restoreAuthoritySha256 !== row.restore_authority_sha256
    || authorityHeadSha256 !== row.authority_head_sha256
    || row.externalization_status
      !== AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUS
    || row.external_authority_head_sha256 !== null
    || row.external_authority_revision !== null
    || row.externalized_ms !== null) {
    throw new AttemptJournalError(
      'authenticated_session_authority_history_invalid',
      'authenticated-session authority history failed its canonical digest or boundary check',
    );
  }
  return {
    schema: AUTHENTICATED_SESSION_AUTHORITY_JOURNAL_HISTORY_SCHEMA,
    flowId: row.flow_id,
    authorityRevision,
    previousRestoreAuthoritySha256: row.previous_restore_authority_sha256 ?? null,
    restoreAuthoritySha256,
    authorityHeadSha256,
    restoreAuthority: checked,
    authorityHead,
    externalization: {
      status: AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUS,
      externalAuthorityHeadSha256: null,
      externalAuthorityRevision: null,
      externalizedMs: null,
    },
    createdMs,
  };
}

function freezeJsonValue(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) freezeJsonValue(child);
  return Object.freeze(value);
}

function checkedAuthenticatedSessionAuthorityStoreIntentPayload(operation, payload) {
  if (!AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_OPERATION_SET.has(operation)) {
    throw new AttemptJournalError(
      'authenticated_session_authority_store_intent_invalid',
      'authenticated-session authority store intent operation is unsupported',
    );
  }
  let payloadJson;
  let checked;
  let inputSha256;
  try {
    payloadJson = canonicalJson(payload, {
      maxDepth: 16,
      maxNodes: 1_024,
      maxBytes: MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_PAYLOAD_BYTES,
    });
    checked = JSON.parse(payloadJson);
    inputSha256 = computeDeviceAuthorityCustodyMutationInputSha256(operation, checked);
  } catch (error) {
    throw new AttemptJournalError(
      error?.code ?? 'authenticated_session_authority_store_intent_invalid',
      'authenticated-session authority store intent payload is not one exact custody mutation',
    );
  }
  return { payload: freezeJsonValue(checked), payloadJson, inputSha256 };
}

function checkedAuthenticatedSessionAuthorityStoreIntentReceipt(receipt) {
  let checked;
  let receiptJson;
  try {
    checked = validateDeviceAuthorityCustodyMutationReceipt(receipt);
    receiptJson = canonicalJson(checked, {
      maxDepth: 8,
      maxNodes: 128,
      maxBytes: MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_RECEIPT_BYTES,
    });
  } catch (error) {
    throw new AttemptJournalError(
      error?.code ?? 'authenticated_session_authority_store_receipt_invalid',
      'authenticated-session authority store receipt is not one exact custody receipt',
    );
  }
  return { receipt: freezeJsonValue(checked), receiptJson };
}

function sameAuthenticatedSessionCheckpointBindings(parent, context) {
  return context.flowId === parent.flowId
    && context.sessionGeneration === parent.sessionGeneration
    && context.transportKind === parent.transportKind
    && context.expiresAtMs === parent.expiresAtMs
    && AUTHENTICATED_SESSION_CHECKPOINT_BINDINGS.every(
      ([contextField]) => context[contextField] === parent[contextField],
    );
}

function insertAuthenticatedSessionCheckpoint(database, {
  durable,
  phase,
  capturedAtMs,
  sealedOwnerGeneration,
  restoreFence = 0,
  claimOwnerGeneration = null,
  claimTokenSha256 = null,
  claimLeaseExpiresMs = null,
  parentRestoreFence = null,
  readbackOnly = false,
  presenceEvidenceSha256 = null,
  createdMs,
}) {
  database.prepare(`
    INSERT INTO authenticated_session_checkpoints(
      flow_id, checkpoint_epoch, session_generation, phase,
      capsule_sha256, previous_checkpoint_sha256, capsule_json, capsule_bytes,
      key_id, transport_kind, account_binding_sha256,
      transport_capability_digest, transport_profile_digest,
      cookie_transport_policy_sha256, presence_plan_digest,
      origin_authority_binding_sha256, custody_class, custody_security_epoch,
      expires_at_ms, captured_at_ms, sealed_owner_generation, restore_fence,
      claim_owner_generation, claim_token_sha256, claim_lease_expires_ms,
      parent_restore_fence, readback_only, presence_evidence_sha256,
      created_ms, updated_ms
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
    )
  `).run(
    durable.context.flowId,
    durable.context.checkpointEpoch,
    durable.context.sessionGeneration,
    phase,
    durable.capsuleSha256,
    durable.context.previousCheckpointSha256,
    durable.capsuleJson,
    durable.capsuleBytes,
    durable.keyId,
    durable.context.transportKind,
    durable.context.accountBindingSha256,
    durable.context.transportCapabilityDigest,
    durable.context.transportProfileDigest,
    durable.context.cookieTransportPolicySha256,
    durable.context.presencePlanDigest,
    durable.context.originAuthorityBindingSha256,
    durable.context.custodyClass,
    durable.context.custodySecurityEpoch,
    durable.context.expiresAtMs,
    capturedAtMs,
    sealedOwnerGeneration,
    restoreFence,
    claimOwnerGeneration,
    claimTokenSha256,
    claimLeaseExpiresMs,
    parentRestoreFence,
    readbackOnly ? 1 : 0,
    presenceEvidenceSha256,
    createdMs,
    createdMs,
  );
}

function authenticatedSessionCheckpointFlowPublicJson(flow, detail) {
  let current;
  try {
    current = JSON.parse(flow.public_json);
  } catch (error) {
    throw new AttemptJournalError(
      'auth_flow_state_invalid',
      `auth flow public state is not JSON: ${error.message}`,
    );
  }
  const base = current && typeof current === 'object' && !Array.isArray(current)
    ? current : {};
  return boundedPublicJson({ ...base, ...detail }, 'auth flow public state');
}

function appendAuthenticatedSessionCheckpointChronology(database, {
  eventKind,
  referenceId,
  checkpoint,
  createdMs,
  detail = {},
}) {
  return appendChronologyEvent(database, {
    eventKind,
    referenceType: 'authenticated_session_checkpoint',
    referenceId,
    detailSha256: sha256(canonicalJson({
      flowId: checkpoint.flowId,
      checkpointEpoch: checkpoint.checkpointEpoch,
      sessionGeneration: checkpoint.sessionGeneration,
      capsuleSha256: checkpoint.capsuleSha256,
      previousCheckpointSha256: checkpoint.previousCheckpointSha256,
      phase: checkpoint.phase,
      restoreFence: checkpoint.restoreFence,
      readbackOnly: checkpoint.readbackOnly,
      ...detail,
    })),
    createdMs,
  });
}

function chronologyEventFromRow(row) {
  return {
    ordinal: Number(row.event_id),
    eventKind: row.event_kind,
    referenceType: row.reference_type,
    referenceId: row.reference_id,
    detailSha256: row.detail_sha256,
    previousEventSha256: row.previous_event_sha256 ?? null,
    eventSha256: row.event_sha256,
    createdMs: Number(row.created_ms),
  };
}

function chronologyEventCore({
  ordinal,
  eventKind,
  referenceType,
  referenceId,
  detailSha256,
  previousEventSha256,
  createdMs,
}) {
  return {
    schema: 'apc-journal-chronology-event.v1',
    ordinal,
    eventKind,
    referenceType,
    referenceId,
    detailSha256,
    previousEventSha256,
    createdMs,
  };
}

function chronologyEventDigest(core) {
  return sha256(`${JOURNAL_CHRONOLOGY_DOMAIN}\0${canonicalJson(core)}`);
}

function appendChronologyEvent(database, {
  eventKind,
  referenceType,
  referenceId,
  detailSha256,
  createdMs,
}) {
  if (typeof eventKind !== 'string' || eventKind.length < 1 || eventKind.length > 96
    || typeof referenceType !== 'string' || referenceType.length < 1
    || referenceType.length > 64 || typeof referenceId !== 'string'
    || referenceId.length < 1 || Buffer.byteLength(referenceId, 'utf8') > 512
    || !SHA256_HEX.test(detailSha256 ?? '')
    || !Number.isSafeInteger(createdMs) || createdMs < 0) {
    throw new AttemptJournalError(
      'journal_chronology_event_invalid',
      'journal chronology event identity is invalid',
    );
  }
  const previous = database.prepare(`
    SELECT event_id, event_sha256 FROM journal_chronology_events
    ORDER BY event_id DESC LIMIT 1
  `).get();
  const ordinal = previous ? Number(previous.event_id) + 1 : 1;
  const core = chronologyEventCore({
    ordinal,
    eventKind,
    referenceType,
    referenceId,
    detailSha256,
    previousEventSha256: previous?.event_sha256 ?? null,
    createdMs,
  });
  const eventSha256 = chronologyEventDigest(core);
  database.prepare(`
    INSERT INTO journal_chronology_events(
      event_id, event_kind, reference_type, reference_id, detail_sha256,
      previous_event_sha256, event_sha256, created_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    ordinal,
    eventKind,
    referenceType,
    referenceId,
    detailSha256,
    core.previousEventSha256,
    eventSha256,
    createdMs,
  );
  return { ...core, eventSha256 };
}

export function defaultJournalPath() {
  if (isHosted()) return join(hostedStateRoot(), 'uwc', 'attempts.sqlite');
  return join(homedir(), '.local', 'state', 'uwc', 'attempts.sqlite');
}

function readAttemptFromDatabase(database, attemptId) {
  const attempt = capturedDatabaseGet(
    database,
    'SELECT * FROM attempts WHERE attempt_id = ?',
    [attemptId],
  );
  if (!attempt) return null;
  const events = capturedDatabaseAll(
    database,
    'SELECT ordinal, phase, detail_json, created_ms FROM attempt_events WHERE attempt_id = ? ORDER BY ordinal',
    [attemptId],
  )
    .map(event => ({
      ordinal: Number(event.ordinal),
      phase: event.phase,
      detail: JSON.parse(event.detail_json),
      createdMs: Number(event.created_ms),
    }));
  return {
    attemptId: attempt.attempt_id,
    kind: attempt.kind,
    phase: attempt.phase,
    inputSha256: attempt.input_sha256,
    events,
  };
}

export class AttemptJournal {
  #authenticatedSessionAuthorityCapacity;
  #authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes;
  #authenticatedSessionAuthorityHistoryCapacityBytes;
  #authenticatedSessionAuthorityExternalizationRequired;

  constructor(databasePath = defaultJournalPath(), {
    authenticatedSessionAuthorityCapacity = MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY,
    authenticatedSessionAuthorityHistoryCapacityBytes =
      MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES,
    authenticatedSessionAuthorityExternalizationRequired = false,
    authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes =
      MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES,
    coordinatorProcessOwner = null,
  } = {}) {
    if (!Number.isSafeInteger(authenticatedSessionAuthorityCapacity)
      || authenticatedSessionAuthorityCapacity < 1
      || authenticatedSessionAuthorityCapacity
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY) {
      throw new AttemptJournalError(
        'authenticated_session_authority_capacity_invalid',
        'authenticated-session authority capacity must be one positive bounded integer',
      );
    }
    if (!Number.isSafeInteger(authenticatedSessionAuthorityHistoryCapacityBytes)
      || authenticatedSessionAuthorityHistoryCapacityBytes < 1
      || authenticatedSessionAuthorityHistoryCapacityBytes
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_capacity_invalid',
        'authenticated-session authority history byte capacity must be positive and bounded',
      );
    }
    if (typeof authenticatedSessionAuthorityExternalizationRequired !== 'boolean') {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_option_invalid',
        'authenticated-session authority externalization requirement must be boolean',
      );
    }
    if (!Number.isSafeInteger(
      authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes,
    ) || authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes < 1
      || authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_capacity_invalid',
        'authenticated-session authority recovery capacity must be positive and bounded',
      );
    }
    this.#authenticatedSessionAuthorityCapacity = authenticatedSessionAuthorityCapacity;
    this.#authenticatedSessionAuthorityHistoryCapacityBytes =
      authenticatedSessionAuthorityHistoryCapacityBytes;
    this.#authenticatedSessionAuthorityExternalizationRequired =
      authenticatedSessionAuthorityExternalizationRequired;
    this.#authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes =
      authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes;
    this.path = resolve(databasePath);
    const parent = dirname(this.path);
    mkdirSync(parent, { recursive: true, mode: 0o700 });
    chmodSync(parent, 0o700);
    const database = new DatabaseSync(this.path, {
      timeout: 1_000,
      allowBareNamedParameters: false,
      allowUnknownNamedParameters: false,
    });
    Object.defineProperty(this, 'database', {
      value: database, writable: false, configurable: false, enumerable: true,
    });
    ATTEMPT_JOURNALS.add(this);
    if (authenticatedSessionAuthorityExternalizationRequired) REQUIRED_AUTHORITY_JOURNALS.add(this);
    R3_SOURCE_OWNED_JOURNALS.add(this);
    let processLease;
    try {
      // Establish the coordinator role before any journal schema migration.
      // The constructor does not expose this branded, partially initialized
      // instance; only the native lease module sees its fixed database identity.
      if (coordinatorProcessOwner !== null) {
        processLease = acquireCoordinatorProcessLease({
          journal: this,
          socketPath: coordinatorProcessOwner.socketPath,
          ownerGeneration: coordinatorProcessOwner.ownerGeneration,
        });
      }
      this.#initializeSchema();
      if (processLease) CONSTRUCTED_COORDINATOR_PROCESS_LEASES.set(this, processLease);
    } catch (error) {
      try { processLease?.release(); } catch {}
      try { database.close(); } catch {}
      ATTEMPT_JOURNALS.delete(this);
      R3_SOURCE_OWNED_JOURNALS.delete(this);
      throw error;
    }
  }

  #initializeSchema() {
    chmodSync(this.path, 0o600);
    this.database.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA trusted_schema = OFF;
      CREATE TABLE IF NOT EXISTS attempts (
        attempt_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        phase TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS attempt_events (
        event_id INTEGER PRIMARY KEY,
        attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(attempt_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS jobs (
        job_id TEXT PRIMARY KEY,
        phase TEXT NOT NULL,
        capability_id TEXT NOT NULL,
        session_scope_id TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        owner_generation TEXT NOT NULL,
        public_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS job_events (
        event_id INTEGER PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES jobs(job_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(job_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS settlement_bindings (
        attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
        job_id TEXT NOT NULL REFERENCES jobs(job_id),
        capability_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        effect_key TEXT NOT NULL,
        resolved_request_sha256 TEXT NOT NULL,
        approval_sha256 TEXT NOT NULL,
        session_scope_id TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS source_action_jobs (
        job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
        admission_sha256 TEXT NOT NULL CHECK(length(admission_sha256) = 64),
        capability_id TEXT NOT NULL,
        accepted_read_statuses_sha256 TEXT NOT NULL CHECK(length(accepted_read_statuses_sha256) = 64),
        write_request_sha256 TEXT NOT NULL CHECK(length(write_request_sha256) = 64),
        read_request_sha256 TEXT NOT NULL CHECK(length(read_request_sha256) = 64),
        predicate_program_sha256 TEXT NOT NULL CHECK(length(predicate_program_sha256) = 64),
        write_arguments_sha256 TEXT NOT NULL CHECK(length(write_arguments_sha256) = 64),
        read_arguments_sha256 TEXT NOT NULL CHECK(length(read_arguments_sha256) = 64),
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS browser_kernel_guardian_context_bindings (
        lease_id TEXT PRIMARY KEY CHECK(length(lease_id) = 36),
        slot_id TEXT NOT NULL UNIQUE CHECK(length(slot_id) = 36),
        flow_id TEXT NOT NULL CHECK(length(flow_id) = 36),
        target_id TEXT NOT NULL CHECK(length(target_id) = 36),
        flow_grant_sha256 TEXT NOT NULL CHECK(length(flow_grant_sha256) = 64),
        authority_sha256 TEXT NOT NULL CHECK(length(authority_sha256) = 64),
        context_binding_sha256 TEXT NOT NULL CHECK(length(context_binding_sha256) = 64),
        guardian_phase_sha256 TEXT NOT NULL CHECK(length(guardian_phase_sha256) = 64),
        command_sequence INTEGER NOT NULL CHECK(command_sequence >= 0),
        issued_at_ms INTEGER NOT NULL CHECK(issued_at_ms >= 0),
        expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > issued_at_ms),
        record_sha256 TEXT NOT NULL UNIQUE CHECK(length(record_sha256) = 64)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS application_security_phase_evidence (
        job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
        attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
        request_sha256 TEXT NOT NULL,
        phase_intent_sha256 TEXT NOT NULL UNIQUE,
        phase_intent_json TEXT NOT NULL,
        phase_settlement_sha256 TEXT UNIQUE,
        phase_settlement_json TEXT,
        created_ms INTEGER NOT NULL,
        settled_ms INTEGER,
        CHECK (
          (phase_settlement_sha256 IS NULL AND phase_settlement_json IS NULL AND settled_ms IS NULL)
          OR
          (phase_settlement_sha256 IS NOT NULL AND phase_settlement_json IS NOT NULL AND settled_ms IS NOT NULL)
        )
      ) STRICT;
      CREATE TABLE IF NOT EXISTS application_broker_operation_value_flow_evidence (
        job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
        attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
        phase_intent_sha256 TEXT NOT NULL UNIQUE,
        attestation_sha256 TEXT NOT NULL UNIQUE,
        attestation_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS graph_job_recovery (
        job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
        payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS lifecycle_runs (
        run_id TEXT PRIMARY KEY,
        phase TEXT NOT NULL,
        graph_digest TEXT NOT NULL,
        lifecycle_digest TEXT NOT NULL,
        session_scope_id TEXT NOT NULL,
        account_binding_sha256 TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        owner_generation TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        public_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS lifecycle_run_events (
        event_id INTEGER PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES lifecycle_runs(run_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(run_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS journal_chronology_events (
        event_id INTEGER PRIMARY KEY CHECK(event_id > 0),
        event_kind TEXT NOT NULL,
        reference_type TEXT NOT NULL,
        reference_id TEXT NOT NULL,
        detail_sha256 TEXT NOT NULL CHECK(length(detail_sha256) = 64),
        previous_event_sha256 TEXT CHECK(
          previous_event_sha256 IS NULL OR length(previous_event_sha256) = 64
        ),
        event_sha256 TEXT NOT NULL UNIQUE CHECK(length(event_sha256) = 64),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        UNIQUE(event_kind, reference_type, reference_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS application_broker_lifecycle_value_flow_evidence (
        run_id TEXT PRIMARY KEY REFERENCES lifecycle_runs(run_id),
        attestation_sha256 TEXT NOT NULL UNIQUE CHECK(length(attestation_sha256) = 64),
        proof_sha256 TEXT NOT NULL UNIQUE CHECK(length(proof_sha256) = 64),
        attestation_json TEXT NOT NULL,
        chronology_order_id INTEGER NOT NULL UNIQUE
          REFERENCES journal_chronology_events(event_id),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_source_sandwiches (
        sandwich_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL UNIQUE REFERENCES lifecycle_runs(run_id),
        phase TEXT NOT NULL CHECK(phase IN ('pre_registered', 'closed')),
        pre_evidence_sha256 TEXT NOT NULL UNIQUE CHECK(length(pre_evidence_sha256) = 64),
        pre_evidence_json TEXT NOT NULL,
        pre_witness_sha256 TEXT NOT NULL UNIQUE CHECK(length(pre_witness_sha256) = 64),
        pre_witness_json TEXT NOT NULL,
        pre_revalidation_sha256 TEXT NOT NULL UNIQUE CHECK(length(pre_revalidation_sha256) = 64),
        pre_revalidation_json TEXT NOT NULL,
        pre_order_id INTEGER NOT NULL UNIQUE REFERENCES journal_chronology_events(event_id),
        post_witness_sha256 TEXT UNIQUE CHECK(
          post_witness_sha256 IS NULL OR length(post_witness_sha256) = 64
        ),
        post_witness_json TEXT,
        post_revalidation_sha256 TEXT UNIQUE CHECK(
          post_revalidation_sha256 IS NULL OR length(post_revalidation_sha256) = 64
        ),
        post_revalidation_json TEXT,
        closure_sha256 TEXT UNIQUE CHECK(
          closure_sha256 IS NULL OR length(closure_sha256) = 64
        ),
        closure_json TEXT,
        post_order_id INTEGER UNIQUE REFERENCES journal_chronology_events(event_id),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        closed_ms INTEGER CHECK(closed_ms IS NULL OR closed_ms >= created_ms),
        CHECK(
          (phase = 'pre_registered' AND post_witness_sha256 IS NULL
            AND post_witness_json IS NULL AND post_revalidation_sha256 IS NULL
            AND post_revalidation_json IS NULL AND closure_sha256 IS NULL
            AND closure_json IS NULL AND post_order_id IS NULL AND closed_ms IS NULL)
          OR
          (phase = 'closed' AND post_witness_sha256 IS NOT NULL
            AND post_witness_json IS NOT NULL AND post_revalidation_sha256 IS NOT NULL
            AND post_revalidation_json IS NOT NULL AND closure_sha256 IS NOT NULL
            AND closure_json IS NOT NULL AND post_order_id IS NOT NULL
            AND closed_ms IS NOT NULL)
        )
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_source_security_closures (
        run_id TEXT PRIMARY KEY REFERENCES lifecycle_runs(run_id),
        source_closure_sha256 TEXT NOT NULL UNIQUE CHECK(length(source_closure_sha256) = 64),
        closure_sha256 TEXT NOT NULL UNIQUE CHECK(length(closure_sha256) = 64),
        closure_json TEXT NOT NULL,
        close_order_id INTEGER NOT NULL UNIQUE REFERENCES journal_chronology_events(event_id),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_fresh_capture_closures (
        run_id TEXT PRIMARY KEY REFERENCES lifecycle_runs(run_id),
        source_security_closure_sha256 TEXT NOT NULL UNIQUE
          CHECK(length(source_security_closure_sha256) = 64),
        pre_capture_sha256 TEXT NOT NULL UNIQUE CHECK(length(pre_capture_sha256) = 64),
        pre_capture_json TEXT NOT NULL,
        post_capture_sha256 TEXT NOT NULL UNIQUE CHECK(length(post_capture_sha256) = 64),
        post_capture_json TEXT NOT NULL,
        closure_sha256 TEXT NOT NULL UNIQUE CHECK(length(closure_sha256) = 64),
        closure_json TEXT NOT NULL,
        close_order_id INTEGER NOT NULL UNIQUE REFERENCES journal_chronology_events(event_id),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS read_bindings (
        attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
        capability_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        effect_key TEXT NOT NULL,
        resolved_request_sha256 TEXT NOT NULL,
        permit_sha256 TEXT NOT NULL,
        session_scope_id TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS one_shot_read_authorizations (
        capability_id TEXT PRIMARY KEY,
        attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
        operation_id TEXT NOT NULL,
        resolved_request_sha256 TEXT NOT NULL,
        session_scope_id TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS r3_read_dispatch_claims (
        claim_root_sha256 TEXT PRIMARY KEY CHECK(length(claim_root_sha256) = 64),
        attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
        precondition_sha256 TEXT NOT NULL UNIQUE CHECK(length(precondition_sha256) = 64),
        runtime_binding_sha256 TEXT NOT NULL CHECK(length(runtime_binding_sha256) = 64),
        session_nonce_sha256 TEXT NOT NULL CHECK(length(session_nonce_sha256) = 64),
        goal_contract_digest TEXT NOT NULL CHECK(length(goal_contract_digest) = 64),
        pin_set_sha256 TEXT NOT NULL CHECK(length(pin_set_sha256) = 64),
        pre_dispatch_capture_sha256 TEXT NOT NULL
          CHECK(length(pre_dispatch_capture_sha256) = 64),
        capture_evidence_sha256 TEXT NOT NULL CHECK(length(capture_evidence_sha256) = 64),
        action_adapter_sha256 TEXT NOT NULL CHECK(length(action_adapter_sha256) = 64),
        action_proposal_sha256 TEXT NOT NULL CHECK(length(action_proposal_sha256) = 64),
        durable_intent_sha256 TEXT NOT NULL CHECK(length(durable_intent_sha256) = 64),
        runtime_source_witness_sha256 TEXT NOT NULL
          CHECK(length(runtime_source_witness_sha256) = 64),
        expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 0),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS r3_source_owned_read_runs (
        attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
        claim_root_sha256 TEXT NOT NULL UNIQUE CHECK(length(claim_root_sha256) = 64),
        runtime_binding_sha256 TEXT NOT NULL UNIQUE
          CHECK(length(runtime_binding_sha256) = 64),
        runtime_source_sha256 TEXT NOT NULL CHECK(length(runtime_source_sha256) = 64),
        owner_nonce_sha256 TEXT NOT NULL CHECK(length(owner_nonce_sha256) = 64),
        owner_generation INTEGER NOT NULL CHECK(owner_generation >= 1),
        expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 1),
        last_capture_sha256 TEXT NOT NULL CHECK(length(last_capture_sha256) = 64),
        closure_status TEXT NOT NULL
          CHECK(closure_status IN ('required', 'admitted', 'quarantined')),
        teardown_admission_json TEXT,
        teardown_sha256 TEXT CHECK(teardown_sha256 IS NULL OR length(teardown_sha256) = 64),
        verification_receipt_json TEXT,
        verification_receipt_sha256 TEXT
          CHECK(verification_receipt_sha256 IS NULL OR length(verification_receipt_sha256) = 64),
        state_sha256 TEXT NOT NULL CHECK(length(state_sha256) = 64),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        updated_ms INTEGER NOT NULL CHECK(updated_ms >= created_ms),
        CHECK(
          (closure_status = 'required' AND teardown_admission_json IS NULL
            AND teardown_sha256 IS NULL AND verification_receipt_json IS NULL
            AND verification_receipt_sha256 IS NULL)
          OR (closure_status = 'admitted' AND teardown_admission_json IS NOT NULL
            AND teardown_sha256 IS NOT NULL)
          OR (closure_status = 'quarantined' AND teardown_admission_json IS NULL
            AND teardown_sha256 IS NULL AND verification_receipt_json IS NULL
            AND verification_receipt_sha256 IS NULL)
        )
      ) STRICT;
      CREATE TABLE IF NOT EXISTS public_query_bindings (
        attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
        capability_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        resolved_request_sha256 TEXT NOT NULL,
        approval_sha256 TEXT NOT NULL,
        public_scope_id TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS one_shot_public_query_authorizations (
        capability_id TEXT PRIMARY KEY,
        attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
        operation_id TEXT NOT NULL,
        resolved_request_sha256 TEXT NOT NULL,
        public_scope_id TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_live_shadow_receipts (
        run_id TEXT NOT NULL REFERENCES lifecycle_runs(run_id),
        phase_index INTEGER NOT NULL CHECK(phase_index >= 0 AND phase_index < 4),
        effect_node_id TEXT NOT NULL,
        readback_node_id TEXT NOT NULL,
        child_job_id TEXT NOT NULL,
        source_capability_id TEXT NOT NULL,
        current_evidence_check_digest TEXT NOT NULL,
        portable_program_digest TEXT NOT NULL,
        receipt_digest TEXT NOT NULL UNIQUE,
        receipt_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        PRIMARY KEY(run_id, phase_index)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS application_action_live_shadow_receipts (
        job_id TEXT PRIMARY KEY REFERENCES jobs(job_id),
        source_capability_id TEXT NOT NULL,
        current_evidence_check_digest TEXT NOT NULL,
        portable_program_digest TEXT NOT NULL,
        receipt_digest TEXT NOT NULL UNIQUE,
        receipt_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_promotions (
        promotion_id TEXT PRIMARY KEY,
        adapter_digest TEXT NOT NULL,
        origin_digest TEXT NOT NULL,
        promotion_generation INTEGER NOT NULL CHECK(promotion_generation >= 1),
        previous_promotion_id TEXT,
        signer_key_id TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(adapter_digest, origin_digest, promotion_generation)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_deployment_watermarks (
        issuer_id TEXT NOT NULL,
        deployment_identity_digest TEXT NOT NULL,
        origin_digest TEXT NOT NULL,
        highest_generation INTEGER NOT NULL CHECK(highest_generation >= 1),
        witness_id TEXT NOT NULL,
        updated_ms INTEGER NOT NULL,
        PRIMARY KEY(issuer_id, deployment_identity_digest, origin_digest)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS auth_flows (
        flow_id TEXT PRIMARY KEY,
        phase TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        owner_generation TEXT NOT NULL,
        public_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS auth_flow_events (
        event_id INTEGER PRIMARY KEY,
        flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(flow_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_session_operations (
        flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        operation_id TEXT NOT NULL,
        session_generation INTEGER NOT NULL CHECK(session_generation >= 1),
        owner_generation TEXT NOT NULL,
        input_sha256 TEXT NOT NULL CHECK(length(input_sha256) = 64),
        phase TEXT NOT NULL CHECK(phase IN (
          'in_progress', 'complete', 'failed', 'expired',
          'reauth_required', 'session_closed', 'acknowledged'
        )),
        public_json TEXT,
        state_sha256 TEXT NOT NULL CHECK(length(state_sha256) = 64),
        result_sha256 TEXT CHECK(result_sha256 IS NULL OR length(result_sha256) = 64),
        acknowledged_ms INTEGER,
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        updated_ms INTEGER NOT NULL CHECK(updated_ms >= created_ms),
        PRIMARY KEY(flow_id, operation_id),
        CHECK(
          (phase = 'acknowledged' AND public_json IS NULL AND acknowledged_ms IS NOT NULL)
          OR
          (phase != 'acknowledged' AND public_json IS NOT NULL AND acknowledged_ms IS NULL)
        )
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_session_operation_events (
        event_id INTEGER PRIMARY KEY,
        flow_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
        phase TEXT NOT NULL,
        state_sha256 TEXT NOT NULL CHECK(length(state_sha256) = 64),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        FOREIGN KEY(flow_id, operation_id)
          REFERENCES authenticated_session_operations(flow_id, operation_id),
        UNIQUE(flow_id, operation_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_session_source_action_links (
        flow_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        session_generation INTEGER NOT NULL CHECK(session_generation >= 1),
        owner_generation TEXT NOT NULL,
        input_sha256 TEXT NOT NULL CHECK(length(input_sha256) = 64),
        session_scope_id TEXT NOT NULL,
        job_id TEXT NOT NULL UNIQUE REFERENCES jobs(job_id),
        capability_id TEXT NOT NULL,
        admission_sha256 TEXT NOT NULL CHECK(length(admission_sha256) = 64),
        created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
        PRIMARY KEY(flow_id, operation_id),
        FOREIGN KEY(flow_id, operation_id)
          REFERENCES authenticated_session_operations(flow_id, operation_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_session_checkpoints (
        flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        checkpoint_epoch INTEGER NOT NULL CHECK(checkpoint_epoch >= 1),
        session_generation INTEGER NOT NULL CHECK(session_generation >= 1),
        phase TEXT NOT NULL CHECK(phase IN (
          'active', 'restore_claimed', 'restore_staged',
          'superseded', 'revoked', 'expired'
        )),
        capsule_sha256 TEXT NOT NULL CHECK(length(capsule_sha256) = 64),
        previous_checkpoint_sha256 TEXT CHECK(
          previous_checkpoint_sha256 IS NULL
          OR length(previous_checkpoint_sha256) = 64
        ),
        capsule_json TEXT,
        capsule_bytes INTEGER NOT NULL CHECK(
          capsule_bytes >= 1
          AND capsule_bytes <= ${AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES}
        ),
        key_id TEXT NOT NULL CHECK(length(key_id) >= 1 AND length(key_id) <= 112),
        transport_kind TEXT NOT NULL CHECK(transport_kind = 'ambient_cookie'),
        account_binding_sha256 TEXT NOT NULL CHECK(length(account_binding_sha256) = 64),
        transport_capability_digest TEXT NOT NULL
          CHECK(length(transport_capability_digest) = 64),
        transport_profile_digest TEXT NOT NULL CHECK(length(transport_profile_digest) = 64),
        cookie_transport_policy_sha256 TEXT NOT NULL
          CHECK(length(cookie_transport_policy_sha256) = 64),
        presence_plan_digest TEXT NOT NULL CHECK(length(presence_plan_digest) = 64),
        origin_authority_binding_sha256 TEXT NOT NULL
          CHECK(length(origin_authority_binding_sha256) = 64),
        custody_class TEXT NOT NULL CHECK(custody_class IN ('ephemeral_test', 'device_only')),
        custody_security_epoch INTEGER NOT NULL CHECK(custody_security_epoch >= 1),
        expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms >= 1),
        captured_at_ms INTEGER NOT NULL CHECK(
          captured_at_ms >= 0 AND captured_at_ms < expires_at_ms
        ),
        sealed_owner_generation TEXT NOT NULL,
        restore_fence INTEGER NOT NULL DEFAULT 0 CHECK(restore_fence >= 0),
        claim_owner_generation TEXT,
        claim_token_sha256 TEXT CHECK(
          claim_token_sha256 IS NULL OR length(claim_token_sha256) = 64
        ),
        claim_lease_expires_ms INTEGER CHECK(
          claim_lease_expires_ms IS NULL
          OR (claim_lease_expires_ms >= 1 AND claim_lease_expires_ms <= expires_at_ms)
        ),
        parent_restore_fence INTEGER CHECK(
          parent_restore_fence IS NULL OR parent_restore_fence >= 1
        ),
        readback_only INTEGER NOT NULL DEFAULT 0 CHECK(readback_only IN (0, 1)),
        presence_evidence_sha256 TEXT CHECK(
          presence_evidence_sha256 IS NULL OR length(presence_evidence_sha256) = 64
        ),
        created_ms INTEGER NOT NULL CHECK(created_ms >= captured_at_ms),
        updated_ms INTEGER NOT NULL CHECK(updated_ms >= created_ms),
        PRIMARY KEY(flow_id, checkpoint_epoch),
        UNIQUE(flow_id, capsule_sha256),
        CHECK(
          (checkpoint_epoch = 1 AND previous_checkpoint_sha256 IS NULL)
          OR
          (checkpoint_epoch > 1 AND previous_checkpoint_sha256 IS NOT NULL)
        ),
        CHECK(
          (phase IN ('active', 'restore_claimed', 'restore_staged')
            AND capsule_json IS NOT NULL)
          OR
          (phase IN ('superseded', 'revoked', 'expired')
            AND capsule_json IS NULL)
        ),
        CHECK(
          (phase = 'active'
            AND claim_owner_generation IS NULL
            AND claim_token_sha256 IS NULL
            AND claim_lease_expires_ms IS NULL
            AND parent_restore_fence IS NULL)
          OR
          (phase = 'restore_claimed'
            AND claim_owner_generation IS NOT NULL
            AND claim_token_sha256 IS NOT NULL
            AND claim_lease_expires_ms IS NOT NULL
            AND parent_restore_fence IS NULL)
          OR
          (phase = 'restore_staged'
            AND claim_owner_generation IS NOT NULL
            AND claim_token_sha256 IS NOT NULL
            AND claim_lease_expires_ms IS NOT NULL
            AND parent_restore_fence = restore_fence)
          OR
          (phase IN ('superseded', 'revoked', 'expired')
            AND claim_owner_generation IS NULL
            AND claim_token_sha256 IS NULL
            AND claim_lease_expires_ms IS NULL
            AND parent_restore_fence IS NULL)
        )
      ) STRICT;
      CREATE UNIQUE INDEX IF NOT EXISTS authenticated_session_checkpoint_current
      ON authenticated_session_checkpoints(flow_id)
      WHERE phase IN ('active', 'restore_claimed');
      CREATE UNIQUE INDEX IF NOT EXISTS authenticated_session_checkpoint_staged
      ON authenticated_session_checkpoints(
        flow_id, previous_checkpoint_sha256, parent_restore_fence
      )
      WHERE phase = 'restore_staged';
      CREATE INDEX IF NOT EXISTS authenticated_session_checkpoint_restorable
      ON authenticated_session_checkpoints(
        phase, claim_lease_expires_ms, expires_at_ms, flow_id
      );
      CREATE TABLE IF NOT EXISTS authenticated_session_authority_history (
        flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        authority_revision INTEGER NOT NULL CHECK(
          authority_revision BETWEEN 1 AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY}
        ),
        previous_restore_authority_sha256 TEXT CHECK(
          previous_restore_authority_sha256 IS NULL
          OR length(previous_restore_authority_sha256) = 64
        ),
        restore_authority_sha256 TEXT NOT NULL UNIQUE
          CHECK(length(restore_authority_sha256) = 64),
        authority_head_sha256 TEXT NOT NULL UNIQUE
          CHECK(length(authority_head_sha256) = 64),
        restore_authority_json TEXT NOT NULL CHECK(
          length(CAST(restore_authority_json AS BLOB)) BETWEEN 1 AND 32768
        ),
        externalization_status TEXT NOT NULL DEFAULT 'unqualified'
          CHECK(externalization_status = 'unqualified'),
        external_authority_head_sha256 TEXT CHECK(external_authority_head_sha256 IS NULL),
        external_authority_revision INTEGER CHECK(external_authority_revision IS NULL),
        externalized_ms INTEGER CHECK(externalized_ms IS NULL),
        created_ms INTEGER NOT NULL CHECK(created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}),
        PRIMARY KEY(flow_id, authority_revision),
        UNIQUE(flow_id, authority_revision, restore_authority_sha256),
        UNIQUE(
          flow_id, authority_revision, restore_authority_sha256, authority_head_sha256
        ),
        CHECK(
          (authority_revision = 1 AND previous_restore_authority_sha256 IS NULL)
          OR
          (authority_revision > 1 AND previous_restore_authority_sha256 IS NOT NULL)
        )
      ) STRICT;
      CREATE TABLE IF NOT EXISTS authenticated_session_authority_heads (
        flow_id TEXT PRIMARY KEY REFERENCES auth_flows(flow_id),
        authority_revision INTEGER NOT NULL CHECK(
          authority_revision BETWEEN 1 AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY}
        ),
        restore_authority_sha256 TEXT NOT NULL CHECK(length(restore_authority_sha256) = 64),
        authority_head_sha256 TEXT NOT NULL CHECK(length(authority_head_sha256) = 64),
        externalization_status TEXT NOT NULL DEFAULT 'unqualified'
          CHECK(externalization_status IN ('unqualified', 'pending', 'externalized')),
        external_authority_head_sha256 TEXT CHECK(
          external_authority_head_sha256 IS NULL
          OR length(external_authority_head_sha256) = 64
        ),
        external_authority_anchor_sha256 TEXT CHECK(
          external_authority_anchor_sha256 IS NULL
          OR length(external_authority_anchor_sha256) = 64
        ),
        external_authority_revision INTEGER CHECK(
          external_authority_revision IS NULL
          OR external_authority_revision BETWEEN 1
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY}
        ),
        externalized_ms INTEGER CHECK(
          externalized_ms IS NULL
          OR externalized_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
        ),
        created_ms INTEGER NOT NULL CHECK(created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}),
        updated_ms INTEGER NOT NULL CHECK(
          updated_ms BETWEEN created_ms AND ${Number.MAX_SAFE_INTEGER}
        ),
        FOREIGN KEY(
          flow_id, authority_revision, restore_authority_sha256, authority_head_sha256
        )
          REFERENCES authenticated_session_authority_history(
            flow_id, authority_revision, restore_authority_sha256, authority_head_sha256
          ),
        CHECK(
          (externalization_status = 'unqualified'
            AND external_authority_head_sha256 IS NULL
            AND external_authority_anchor_sha256 IS NULL
            AND external_authority_revision IS NULL
            AND externalized_ms IS NULL)
          OR
          (externalization_status = 'pending'
            AND external_authority_head_sha256 IS NOT NULL
            AND external_authority_head_sha256 = authority_head_sha256
            AND external_authority_anchor_sha256 IS NOT NULL
            AND external_authority_revision IS NOT NULL
            AND external_authority_revision = authority_revision
            AND externalized_ms IS NULL)
          OR
          (externalization_status = 'externalized'
            AND external_authority_head_sha256 IS NOT NULL
            AND external_authority_head_sha256 = authority_head_sha256
            AND external_authority_anchor_sha256 IS NOT NULL
            AND external_authority_revision IS NOT NULL
            AND external_authority_revision = authority_revision
            AND externalized_ms IS NOT NULL
            AND externalized_ms >= created_ms)
        )
      ) STRICT;
      CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_history_no_update
      BEFORE UPDATE ON authenticated_session_authority_history
      BEGIN
        SELECT RAISE(ABORT, 'authenticated session authority history is immutable');
      END;
      CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_history_no_delete
      BEFORE DELETE ON authenticated_session_authority_history
      BEGIN
        SELECT RAISE(ABORT, 'authenticated session authority history is immutable');
      END;
      CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_head_no_delete
      BEFORE DELETE ON authenticated_session_authority_heads
      BEGIN
        SELECT RAISE(ABORT, 'authenticated session authority head cannot be deleted');
      END;
      CREATE TABLE IF NOT EXISTS authenticated_session_authority_store_intents (
        flow_id TEXT NOT NULL,
        actor_context_sha256 TEXT NOT NULL CHECK(length(actor_context_sha256) = 64),
        authority_revision INTEGER NOT NULL CHECK(
          authority_revision BETWEEN 1 AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY}
        ),
        target_authority_anchor_sha256 TEXT NOT NULL CHECK(
          length(target_authority_anchor_sha256) = 64
        ),
        operation TEXT NOT NULL CHECK(operation IN (
          'scope.enroll', 'owner.allocate', 'scope.advance'
        )),
        mutation_id TEXT NOT NULL UNIQUE CHECK(length(mutation_id) = 36),
        payload_json TEXT NOT NULL CHECK(
          length(CAST(payload_json AS BLOB)) BETWEEN 1
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_PAYLOAD_BYTES}
        ),
        input_sha256 TEXT NOT NULL CHECK(length(input_sha256) = 64),
        phase TEXT NOT NULL CHECK(phase IN ('prepared', 'applied', 'acknowledged')),
        receipt_json TEXT CHECK(
          receipt_json IS NULL OR length(CAST(receipt_json AS BLOB)) BETWEEN 1
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_RECEIPT_BYTES}
        ),
        created_ms INTEGER NOT NULL CHECK(created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}),
        applied_ms INTEGER CHECK(
          applied_ms IS NULL OR applied_ms BETWEEN created_ms AND ${Number.MAX_SAFE_INTEGER}
        ),
        acknowledged_ms INTEGER CHECK(
          acknowledged_ms IS NULL OR acknowledged_ms BETWEEN applied_ms
            AND ${Number.MAX_SAFE_INTEGER}
        ),
        PRIMARY KEY(flow_id, authority_revision, operation),
        FOREIGN KEY(flow_id, authority_revision)
          REFERENCES authenticated_session_authority_history(flow_id, authority_revision),
        CHECK(
          (phase = 'prepared' AND receipt_json IS NULL
            AND applied_ms IS NULL AND acknowledged_ms IS NULL)
          OR
          (phase = 'applied' AND receipt_json IS NOT NULL
            AND applied_ms IS NOT NULL AND acknowledged_ms IS NULL)
          OR
          (phase = 'acknowledged' AND receipt_json IS NOT NULL
            AND applied_ms IS NOT NULL AND acknowledged_ms IS NOT NULL)
        )
      ) STRICT;
      CREATE INDEX IF NOT EXISTS authenticated_session_authority_store_intents_pending
      ON authenticated_session_authority_store_intents(flow_id, phase, authority_revision);
      CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_store_intents_no_delete
      BEFORE DELETE ON authenticated_session_authority_store_intents
      BEGIN
        SELECT RAISE(ABORT, 'authenticated session authority store intents cannot be deleted');
      END;
      CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_store_intents_progression_only
      BEFORE UPDATE ON authenticated_session_authority_store_intents
      BEGIN
        SELECT CASE WHEN
          NEW.flow_id IS NOT OLD.flow_id
          OR NEW.actor_context_sha256 IS NOT OLD.actor_context_sha256
          OR NEW.authority_revision IS NOT OLD.authority_revision
          OR NEW.target_authority_anchor_sha256 IS NOT OLD.target_authority_anchor_sha256
          OR NEW.operation IS NOT OLD.operation
          OR NEW.mutation_id IS NOT OLD.mutation_id
          OR NEW.payload_json IS NOT OLD.payload_json
          OR NEW.input_sha256 IS NOT OLD.input_sha256
          OR NEW.created_ms IS NOT OLD.created_ms
        THEN RAISE(ABORT, 'authenticated session authority store intent is immutable') END;
        SELECT CASE WHEN NOT (
          (OLD.phase = 'prepared' AND NEW.phase = 'applied'
            AND NEW.receipt_json IS NOT NULL AND NEW.applied_ms IS NOT NULL
            AND NEW.acknowledged_ms IS NULL)
          OR
          (OLD.phase = 'applied' AND NEW.phase = 'acknowledged'
            AND NEW.receipt_json IS OLD.receipt_json
            AND NEW.applied_ms IS OLD.applied_ms AND NEW.acknowledged_ms IS NOT NULL)
        ) THEN RAISE(ABORT, 'authenticated session authority store intent has an invalid progression') END;
      END;
      CREATE TABLE IF NOT EXISTS adapter_session_validations (
        validation_id TEXT PRIMARY KEY,
        promotion_id TEXT NOT NULL,
        auth_flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        current_graph_digest TEXT NOT NULL,
        current_lifecycle_digest TEXT NOT NULL,
        portable_program_digest TEXT NOT NULL,
        account_binding_digest TEXT NOT NULL,
        session_scope_digest TEXT NOT NULL,
        owner_generation_digest TEXT NOT NULL,
        input_digest TEXT NOT NULL,
        validation_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(promotion_id, auth_flow_id, session_scope_digest, input_digest)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_admissions (
        admission_id TEXT PRIMARY KEY,
        validation_id TEXT NOT NULL UNIQUE REFERENCES adapter_session_validations(validation_id),
        auth_flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        phase TEXT NOT NULL,
        owner_generation_digest TEXT NOT NULL,
        session_scope_digest TEXT NOT NULL,
        symbolic_manifest_digest TEXT NOT NULL,
        bound_manifest_digest TEXT NOT NULL,
        run_id TEXT UNIQUE,
        child_job_id TEXT UNIQUE,
        capability_id TEXT UNIQUE,
        policy_decision_id TEXT,
        approval_challenge TEXT,
        receipt_json TEXT,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_admission_events (
        event_id INTEGER PRIMARY KEY,
        admission_id TEXT NOT NULL REFERENCES adapter_session_admissions(admission_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(admission_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_executions (
        execution_id TEXT PRIMARY KEY,
        admission_id TEXT NOT NULL UNIQUE REFERENCES adapter_session_admissions(admission_id),
        auth_flow_id TEXT NOT NULL UNIQUE REFERENCES auth_flows(flow_id),
        run_id TEXT NOT NULL UNIQUE REFERENCES lifecycle_runs(run_id),
        child_job_id TEXT NOT NULL UNIQUE REFERENCES jobs(job_id),
        capability_id TEXT NOT NULL UNIQUE,
        approval_challenge TEXT NOT NULL,
        phase TEXT NOT NULL,
        receipt_json TEXT,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_execution_events (
        event_id INTEGER PRIMARY KEY,
        execution_id TEXT NOT NULL REFERENCES adapter_session_executions(execution_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(execution_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_action_executions (
        execution_id TEXT PRIMARY KEY,
        admission_id TEXT NOT NULL UNIQUE REFERENCES adapter_session_admissions(admission_id),
        auth_flow_id TEXT NOT NULL UNIQUE REFERENCES auth_flows(flow_id),
        job_id TEXT NOT NULL UNIQUE REFERENCES jobs(job_id),
        capability_id TEXT NOT NULL UNIQUE,
        approval_challenge TEXT NOT NULL,
        phase TEXT NOT NULL,
        receipt_json TEXT,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_action_execution_events (
        event_id INTEGER PRIMARY KEY,
        execution_id TEXT NOT NULL REFERENCES adapter_action_executions(execution_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(execution_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_continuations (
        continuation_id TEXT PRIMARY KEY,
        first_execution_id TEXT NOT NULL REFERENCES adapter_session_executions(execution_id),
        admission_id TEXT NOT NULL REFERENCES adapter_session_admissions(admission_id),
        auth_flow_id TEXT NOT NULL REFERENCES auth_flows(flow_id),
        run_id TEXT NOT NULL REFERENCES lifecycle_runs(run_id),
        phase_index INTEGER NOT NULL,
        phase TEXT NOT NULL,
        owner_generation_digest TEXT NOT NULL,
        session_scope_digest TEXT NOT NULL,
        symbolic_manifest_digest TEXT NOT NULL,
        bound_manifest_digest TEXT NOT NULL,
        child_job_id TEXT UNIQUE,
        capability_id TEXT UNIQUE,
        policy_decision_id TEXT,
        approval_challenge TEXT,
        receipt_json TEXT,
        execution_receipt_json TEXT,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL,
        UNIQUE(first_execution_id, phase_index)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS adapter_session_continuation_events (
        event_id INTEGER PRIMARY KEY,
        continuation_id TEXT NOT NULL REFERENCES adapter_session_continuations(continuation_id),
        ordinal INTEGER NOT NULL,
        phase TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(continuation_id, ordinal)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS evidence_loops (
        root_digest TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        attempt_id TEXT,
        job_id TEXT,
        manifest_digest TEXT NOT NULL,
        decision_id TEXT NOT NULL,
        loop_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS idempotency_certifications (
        certification_id TEXT PRIMARY KEY,
        phase TEXT NOT NULL,
        input_sha256 TEXT NOT NULL UNIQUE,
        session_scope_id TEXT NOT NULL,
        public_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS idempotency_certification_events (
        event_id INTEGER PRIMARY KEY,
        certification_id TEXT NOT NULL REFERENCES idempotency_certifications(certification_id),
        ordinal INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        UNIQUE(certification_id, ordinal)
      ) STRICT;
    `);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const sourceOwnedColumns = this.database.prepare(
        'PRAGMA table_info(r3_source_owned_read_runs)',
      ).all();
      const missingSourceOwnedReceiptColumns = !sourceOwnedColumns.some(
        column => column.name === 'verification_receipt_json',
      );
      if (missingSourceOwnedReceiptColumns) {
        this.database.exec(`
          ALTER TABLE r3_source_owned_read_runs ADD COLUMN verification_receipt_json TEXT;
          ALTER TABLE r3_source_owned_read_runs ADD COLUMN verification_receipt_sha256 TEXT
            CHECK(verification_receipt_sha256 IS NULL
              OR length(verification_receipt_sha256) = 64);
        `);
        const legacyRows = this.database.prepare(`
          SELECT * FROM r3_source_owned_read_runs ORDER BY created_ms, attempt_id
        `).all();
        const latestChronology = this.database.prepare(`
          SELECT created_ms FROM journal_chronology_events ORDER BY event_id DESC LIMIT 1
        `).get();
        const migrationMs = Math.max(
          Date.now(), Number(latestChronology?.created_ms ?? 0),
        );
        for (const row of legacyRows) {
          const stateSha256 = r3SourceOwnedStateDigest(r3SourceOwnedStateFromRow(row));
          this.database.prepare(`
            UPDATE r3_source_owned_read_runs SET state_sha256 = ? WHERE attempt_id = ?
          `).run(stateSha256, row.attempt_id);
          appendChronologyEvent(this.database, {
            eventKind: 'r3_source_owned_schema_migrated',
            referenceType: 'attempt', referenceId: row.attempt_id,
            detailSha256: stateSha256, createdMs: migrationMs,
          });
        }
      }
      const authorityHeadColumns = this.database.prepare(
        'PRAGMA table_info(authenticated_session_authority_heads)',
      ).all();
      if (!authorityHeadColumns.some(
        column => column.name === 'external_authority_anchor_sha256',
      )) {
        this.database.exec(`
          ALTER TABLE authenticated_session_authority_heads
          ADD COLUMN external_authority_anchor_sha256 TEXT CHECK(
            external_authority_anchor_sha256 IS NULL
            OR length(external_authority_anchor_sha256) = 64
          );
        `);
      }
      const sourceActionColumns = this.database.prepare(
        'PRAGMA table_info(source_action_jobs)',
      ).all();
      if (!sourceActionColumns.some(column => column.name === 'accepted_read_statuses_sha256')) {
        // Existing rows cannot be retroactively assigned a policy without raw policy data.
        // They remain non-admissible because receipt validation requires this field.
        this.database.exec(`
          ALTER TABLE source_action_jobs
          ADD COLUMN accepted_read_statuses_sha256 TEXT CHECK(
            accepted_read_statuses_sha256 IS NULL
            OR length(accepted_read_statuses_sha256) = 64
          );
        `);
      }
      this.database.exec(`
        CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_head_external_anchor_insert
        BEFORE INSERT ON authenticated_session_authority_heads
        WHEN NOT (
          (NEW.externalization_status = 'unqualified'
            AND NEW.external_authority_anchor_sha256 IS NULL)
          OR
          (NEW.externalization_status IN ('pending', 'externalized')
            AND NEW.external_authority_anchor_sha256 IS NOT NULL
            AND length(NEW.external_authority_anchor_sha256) = 64)
        )
        BEGIN
          SELECT RAISE(ABORT, 'authenticated session external authority anchor is invalid');
        END;
        CREATE TRIGGER IF NOT EXISTS authenticated_session_authority_head_external_anchor_update
        BEFORE UPDATE ON authenticated_session_authority_heads
        WHEN NOT (
          (NEW.externalization_status = 'unqualified'
            AND NEW.external_authority_anchor_sha256 IS NULL)
          OR
          (NEW.externalization_status IN ('pending', 'externalized')
            AND NEW.external_authority_anchor_sha256 IS NOT NULL
            AND length(NEW.external_authority_anchor_sha256) = 64)
        )
        BEGIN
          SELECT RAISE(ABORT, 'authenticated session external authority anchor is invalid');
        END;
      `);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  #projectAuthenticatedSessionRestoreAuthority(flowId, {
    authorityRevision,
    previousRestoreAuthoritySha256,
    enforceCapacity = false,
  }) {
    const flowPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
        coalesce(max(length(CAST(input_sha256 AS BLOB))), 0) AS input_bytes,
        coalesce(max(length(CAST(owner_generation AS BLOB))), 0) AS owner_bytes,
        coalesce(max(length(CAST(public_json AS BLOB))), 0) AS public_bytes,
        total(
          length(CAST(phase AS BLOB))
          + length(CAST(input_sha256 AS BLOB))
          + length(CAST(owner_generation AS BLOB))
          + length(CAST(public_json AS BLOB))
        ) AS aggregate_bytes
      FROM (
        SELECT phase, input_sha256, owner_generation, public_json
        FROM auth_flows WHERE flow_id = ? LIMIT 2
      )
    `).get(flowId);
    if (Number(flowPreflight.row_count) === 0) {
      throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
    }
    if (Number(flowPreflight.row_count) !== 1
      || Number(flowPreflight.phase_bytes) < 1
      || Number(flowPreflight.phase_bytes) > MAX_AUTHENTICATED_SESSION_AUTHORITY_PHASE_BYTES
      || Number(flowPreflight.input_bytes) !== 64
      || Number(flowPreflight.owner_bytes) < 1
      || Number(flowPreflight.owner_bytes) > MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES
      || Number(flowPreflight.public_bytes) < 1
      || Number(flowPreflight.public_bytes) > MAX_DETAIL_BYTES
      || Number(flowPreflight.aggregate_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        Number(flowPreflight.public_bytes) > MAX_DETAIL_BYTES
          ? 'authenticated_session_authority_public_state_invalid'
          : 'authenticated_session_authority_flow_invalid',
        'authenticated-session authority flow exceeds its exact row or scan bound',
      );
    }
    const flow = this.database.prepare(`
      SELECT flow_id, phase, input_sha256, owner_generation, public_json
      FROM auth_flows WHERE flow_id = ?
    `).get(flowId);
    if (!SHA256_HEX.test(flow.input_sha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_flow_invalid',
        'authenticated-session authority flow input digest is invalid',
      );
    }
    const flowPublic = authenticatedSessionAuthorityParsedPublicJson(
      flow.public_json,
      'authenticated-session authority flow public state',
    );
    if (flowPublic.parsed?.schema !== 'uwc-auth-flow-status.v1'
      || flowPublic.parsed.flowId !== flowId
      || flowPublic.parsed.sessionHandle !== flowId
      || flowPublic.parsed.status !== flow.phase
      || !Number.isSafeInteger(flowPublic.parsed?.sessionGeneration)
      || flowPublic.parsed.sessionGeneration < 1) {
      throw new AttemptJournalError(
        'authenticated_session_authority_flow_invalid',
        'authenticated-session authority flow status or session generation is invalid',
      );
    }
    const flowEventPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
        coalesce(max(length(CAST(detail_json AS BLOB))), 0) AS detail_bytes,
        total(
          length(CAST(phase AS BLOB)) + length(CAST(detail_json AS BLOB))
        ) AS aggregate_bytes,
        coalesce(min(
          typeof(ordinal) = 'integer'
          AND ordinal BETWEEN 0
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS - 1}
        ), 1) AS integers_valid
      FROM (
        SELECT ordinal, phase, detail_json
        FROM auth_flow_events WHERE flow_id = ?
        LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS + 1}
      )
    `).get(flowId);
    if (Number(flowEventPreflight.row_count)
      > MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_event_count_invalid',
        'authenticated-session flow event prefix exceeds its fixed J1 scan bound',
      );
    }
    if (Number(flowEventPreflight.integers_valid) !== 1) {
      throw new AttemptJournalError(
        'authenticated_session_authority_event_order_invalid',
        'authenticated-session flow event ordinals exceed their exact integer bound',
      );
    }
    if (Number(flowEventPreflight.phase_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_PHASE_BYTES
      || Number(flowEventPreflight.detail_bytes) > MAX_DETAIL_BYTES
      || Number(flowEventPreflight.aggregate_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_public_state_invalid',
        'authenticated-session flow event prefix exceeds its exact row or aggregate byte bound',
      );
    }
    const flowEventRows = this.database.prepare(`
      SELECT ordinal, phase, detail_json FROM auth_flow_events
      WHERE flow_id = ? ORDER BY ordinal LIMIT ?
    `).all(flowId, MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS + 1);
    if (flowEventRows.length > MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_event_count_invalid',
        'authenticated-session flow event prefix exceeds its fixed J1 scan bound',
      );
    }
    const flowEvents = flowEventRows.map((event, index) => {
      const ordinal = Number(event.ordinal);
      if (ordinal !== index) {
        throw new AttemptJournalError(
          'authenticated_session_authority_event_order_invalid',
          'authenticated-session flow event ordinals are not adjacent',
        );
      }
      const detail = authenticatedSessionAuthorityParsedPublicJson(
        event.detail_json,
        `authenticated-session authority flow event ${index}`,
      );
      if (detail.parsed?.schema !== 'uwc-auth-flow-status.v1'
        || detail.parsed.flowId !== flowId
        || detail.parsed.sessionHandle !== flowId
        || detail.parsed.status !== event.phase
        || !Number.isSafeInteger(detail.parsed.sessionGeneration)
        || detail.parsed.sessionGeneration < 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_flow_invalid',
          'authenticated-session flow event public state is detached from its identity',
        );
      }
      return {
        ordinal,
        phase: event.phase,
        sessionGeneration: detail.parsed.sessionGeneration,
        detailSha256: sha256(detail.canonical),
        detailCanonical: detail.canonical,
      };
    });
    const lastFlowEvent = flowEvents.at(-1);
    if (!lastFlowEvent || flowEvents[0].phase !== 'authenticating'
      || lastFlowEvent.phase !== flow.phase
      || lastFlowEvent.sessionGeneration !== flowPublic.parsed.sessionGeneration
      || lastFlowEvent.detailCanonical !== flowPublic.canonical) {
      throw new AttemptJournalError(
        'authenticated_session_authority_flow_invalid',
        'authenticated-session flow row is detached from its raw event prefix',
      );
    }
    for (let index = 1; index < flowEvents.length; index += 1) {
      const priorPhase = flowEvents[index - 1].phase;
      const nextPhase = flowEvents[index].phase;
      const priorGeneration = flowEvents[index - 1].sessionGeneration;
      const nextGeneration = flowEvents[index].sessionGeneration;
      if (nextGeneration < priorGeneration
        || nextGeneration > priorGeneration + 1
        || nextGeneration === priorGeneration
          && nextPhase !== priorPhase
          && !AUTH_FLOW_TRANSITIONS.get(priorPhase)?.has(nextPhase)
        || nextGeneration === priorGeneration + 1
          && (nextPhase !== 'authenticating'
            || !AUTH_FLOW_RESTART_PHASES.has(priorPhase))) {
        throw new AttemptJournalError(
          'authenticated_session_authority_flow_invalid',
          'authenticated-session flow event prefix is not one legal phase/restart chain',
        );
      }
    }
    const redactedFlowEvents = flowEvents.map(({
      detailCanonical: _detail,
      sessionGeneration: _sessionGeneration,
      ...event
    }) => event);

    const checkpointPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(sum(capsule_json IS NOT NULL), 0) AS retained_count,
        coalesce(max(length(CAST(capsule_json AS BLOB))), 0) AS capsule_json_bytes,
        coalesce(max(length(CAST(sealed_owner_generation AS BLOB))), 0)
          AS sealed_owner_bytes,
        coalesce(max(length(CAST(claim_owner_generation AS BLOB))), 0)
          AS claim_owner_bytes,
        total(
          length(CAST(flow_id AS BLOB))
          + length(CAST(phase AS BLOB))
          + length(CAST(capsule_sha256 AS BLOB))
          + coalesce(length(CAST(previous_checkpoint_sha256 AS BLOB)), 0)
          + coalesce(length(CAST(capsule_json AS BLOB)), 0)
          + length(CAST(key_id AS BLOB))
          + length(CAST(transport_kind AS BLOB))
          + length(CAST(account_binding_sha256 AS BLOB))
          + length(CAST(transport_capability_digest AS BLOB))
          + length(CAST(transport_profile_digest AS BLOB))
          + length(CAST(cookie_transport_policy_sha256 AS BLOB))
          + length(CAST(presence_plan_digest AS BLOB))
          + length(CAST(origin_authority_binding_sha256 AS BLOB))
          + length(CAST(custody_class AS BLOB))
          + length(CAST(sealed_owner_generation AS BLOB))
          + coalesce(length(CAST(claim_owner_generation AS BLOB)), 0)
          + coalesce(length(CAST(claim_token_sha256 AS BLOB)), 0)
          + coalesce(length(CAST(presence_evidence_sha256 AS BLOB)), 0)
        ) AS aggregate_bytes,
        coalesce(min(
          typeof(checkpoint_epoch) = 'integer'
          AND checkpoint_epoch BETWEEN 1
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS}
          AND typeof(session_generation) = 'integer'
          AND session_generation BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(capsule_bytes) = 'integer'
          AND capsule_bytes BETWEEN 1
            AND ${AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES}
          AND typeof(custody_security_epoch) = 'integer'
          AND custody_security_epoch BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(expires_at_ms) = 'integer'
          AND expires_at_ms BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(captured_at_ms) = 'integer'
          AND captured_at_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
          AND captured_at_ms < expires_at_ms
          AND typeof(restore_fence) = 'integer'
          AND restore_fence BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
          AND (claim_lease_expires_ms IS NULL
            OR (typeof(claim_lease_expires_ms) = 'integer'
              AND claim_lease_expires_ms BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}))
          AND (parent_restore_fence IS NULL
            OR (typeof(parent_restore_fence) = 'integer'
              AND parent_restore_fence BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}))
          AND typeof(readback_only) = 'integer' AND readback_only IN (0, 1)
          AND typeof(created_ms) = 'integer'
          AND created_ms BETWEEN captured_at_ms AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(updated_ms) = 'integer'
          AND updated_ms BETWEEN created_ms AND ${Number.MAX_SAFE_INTEGER}
        ), 1) AS integers_valid
      FROM (
        SELECT * FROM authenticated_session_checkpoints WHERE flow_id = ?
        LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS + 1}
      )
    `).get(flowId);
    if (Number(checkpointPreflight.row_count)
      > MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_count_invalid',
        'authenticated-session checkpoint prefix exceeds its fixed J1 scan bound',
      );
    }
    if (Number(checkpointPreflight.retained_count) > 2) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_frontier_invalid',
        'authenticated-session checkpoint prefix retains more than the exact custody frontier',
      );
    }
    if (Number(checkpointPreflight.capsule_json_bytes)
      > AUTHENTICATED_SESSION_TRANSPORT_CAPSULE_MAX_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_capsule_invalid',
        'authenticated-session checkpoint capsule exceeds its exact durable byte bound',
      );
    }
    if (Number(checkpointPreflight.sealed_owner_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES
      || Number(checkpointPreflight.claim_owner_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES
      || Number(checkpointPreflight.integers_valid) !== 1
      || Number(checkpointPreflight.aggregate_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_count_invalid',
        'authenticated-session checkpoint prefix exceeds its aggregate scan budget',
      );
    }
    const checkpointRows = this.database.prepare(`
      SELECT * FROM authenticated_session_checkpoints
      WHERE flow_id = ? ORDER BY checkpoint_epoch LIMIT ?
    `).all(flowId, MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS + 1);
    if (checkpointRows.length > MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_count_invalid',
        'authenticated-session checkpoint prefix exceeds its fixed J1 scan bound',
      );
    }
    if (checkpointRows.length === 0) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_missing',
        'authenticated-session authority cannot exist without a checkpoint',
      );
    }
    const checkpoints = checkpointRows.map(authenticatedSessionCheckpointFromRow);
    let predecessorCheckpoint = null;
    for (const [index, checkpoint] of checkpoints.entries()) {
      const generationContinuous = predecessorCheckpoint === null
        || checkpoint.sessionGeneration >= predecessorCheckpoint.sessionGeneration;
      const fenceContinuous = predecessorCheckpoint === null
        || checkpoint.restoreFence === predecessorCheckpoint.restoreFence
        || Number.isSafeInteger(predecessorCheckpoint.restoreFence + 1)
          && checkpoint.restoreFence === predecessorCheckpoint.restoreFence + 1;
      const readbackMonotonic = predecessorCheckpoint === null
        || checkpoint.sessionGeneration !== predecessorCheckpoint.sessionGeneration
        || predecessorCheckpoint.readbackOnly !== true
        || checkpoint.readbackOnly === true;
      const captureMonotonic = predecessorCheckpoint === null
        || checkpoint.capturedAtMs >= predecessorCheckpoint.capturedAtMs;
      if (checkpoint.checkpointEpoch !== index + 1
        || !generationContinuous
        || !fenceContinuous
        || !readbackMonotonic
        || !captureMonotonic
        || predecessorCheckpoint !== null
          && checkpoint.previousCheckpointSha256 !== predecessorCheckpoint.capsuleSha256) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_predecessor_invalid',
          'authenticated session checkpoint predecessor chain is missing or substituted',
        );
      }
      predecessorCheckpoint = checkpoint;
    }
    const latest = checkpoints.at(-1);
    const predecessor = checkpoints.at(-2) ?? null;
    const terminalPair = ['revoked', 'expired'].includes(latest.phase)
      && predecessor !== null
      && predecessor.phase === latest.phase
      && predecessor.sessionGeneration === latest.sessionGeneration
      && latest.previousCheckpointSha256 === predecessor.capsuleSha256;
    let current = latest;
    let staged = null;
    if (latest.phase === 'restore_staged' || terminalPair) {
      if (!predecessor) {
        throw new AttemptJournalError(
          'authenticated_session_authority_checkpoint_invalid',
          'staged authenticated-session authority has no exact parent',
        );
      }
      current = predecessor;
      staged = latest;
    }
    const custodyCheckpoint = staged ?? current;
    const terminalCustody = ['revoked', 'expired'].includes(custodyCheckpoint.phase);
    const retainedCheckpoints = checkpoints.filter(checkpoint =>
      AUTHENTICATED_SESSION_CHECKPOINT_SEALED_PHASES.has(checkpoint.phase));
    const selectedRetainedCheckpoints = terminalCustody
      ? []
      : [current, ...(staged === null ? [] : [staged])];
    if (!terminalCustody && selectedRetainedCheckpoints.some(checkpoint =>
      !AUTHENTICATED_SESSION_CHECKPOINT_SEALED_PHASES.has(checkpoint.phase))
      || retainedCheckpoints.length !== selectedRetainedCheckpoints.length
      || retainedCheckpoints.some((checkpoint, index) =>
        checkpoint !== selectedRetainedCheckpoints[index])) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_frontier_invalid',
        'authenticated-session retained ciphertext lies outside the exact custody frontier',
      );
    }
    const currentAuthority = authenticatedSessionAuthorityCheckpointProjection(current);
    const stagedAuthority = staged === null
      ? null : authenticatedSessionAuthorityCheckpointProjection(staged);
    const custodyAuthority = stagedAuthority ?? currentAuthority;

    const operationPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(max(length(CAST(public_json AS BLOB))), 0) AS public_bytes,
        coalesce(max(length(CAST(owner_generation AS BLOB))), 0) AS owner_bytes,
        total(
          length(CAST(flow_id AS BLOB))
          + length(CAST(operation_id AS BLOB))
          + length(CAST(owner_generation AS BLOB))
          + length(CAST(input_sha256 AS BLOB))
          + length(CAST(phase AS BLOB))
          + coalesce(length(CAST(public_json AS BLOB)), 0)
          + length(CAST(state_sha256 AS BLOB))
          + coalesce(length(CAST(result_sha256 AS BLOB)), 0)
        ) AS aggregate_bytes,
        coalesce(min(
          typeof(session_generation) = 'integer'
          AND session_generation BETWEEN 1 AND ${Number.MAX_SAFE_INTEGER}
          AND (acknowledged_ms IS NULL
            OR (typeof(acknowledged_ms) = 'integer'
              AND acknowledged_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}))
          AND typeof(created_ms) = 'integer'
          AND created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(updated_ms) = 'integer'
          AND updated_ms BETWEEN created_ms AND ${Number.MAX_SAFE_INTEGER}
        ), 1) AS integers_valid
      FROM (
        SELECT * FROM authenticated_session_operations WHERE flow_id = ?
        LIMIT ${AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS + 1}
      )
    `).get(flowId);
    if (Number(operationPreflight.row_count)
      > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation frontier exceeds its fixed J1 scan bound',
      );
    }
    if (Number(operationPreflight.public_bytes) > MAX_AUTHENTICATED_SESSION_OPERATION_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_operation_state_invalid',
        'authenticated session operation public state exceeds its exact durable byte bound',
      );
    }
    if (Number(operationPreflight.owner_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES
      || Number(operationPreflight.integers_valid) !== 1
      || Number(operationPreflight.aggregate_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation frontier exceeds its aggregate scan budget',
      );
    }
    const operationEventPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
        coalesce(max(length(CAST(state_sha256 AS BLOB))), 0) AS state_bytes,
        total(
          length(CAST(flow_id AS BLOB))
          + length(CAST(operation_id AS BLOB))
          + length(CAST(phase AS BLOB))
          + length(CAST(state_sha256 AS BLOB))
        ) AS aggregate_bytes,
        coalesce(min(
          typeof(ordinal) = 'integer'
          AND ordinal BETWEEN 0 AND ${MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS - 1}
        ), 1) AS integers_valid
      FROM (
        SELECT flow_id, operation_id, ordinal, phase, state_sha256
        FROM authenticated_session_operation_events WHERE flow_id = ?
        LIMIT ${(AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS
          * MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS) + 1}
      )
    `).get(flowId);
    if (Number(operationEventPreflight.row_count)
        > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS
          * MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS
      || Number(operationEventPreflight.phase_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_PHASE_BYTES
      || Number(operationEventPreflight.state_bytes) > 64
      || Number(operationEventPreflight.integers_valid) !== 1
      || Number(operationEventPreflight.aggregate_bytes)
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_SCAN_BYTES) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation events exceed their exact aggregate scan bound',
      );
    }
    const operationRows = this.database.prepare(`
      SELECT * FROM authenticated_session_operations
      WHERE flow_id = ? ORDER BY operation_id LIMIT ?
    `).all(flowId, AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS + 1);
    if (operationRows.length > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation frontier exceeds its fixed J1 scan bound',
      );
    }
    const normalizedOperations = operationRows.map(authenticatedSessionOperationFromRow);
    let sourceActions;
    try {
      sourceActions = projectSourceSessionActionAuthority(this.database, {
        flowId, operations: normalizedOperations,
      });
    } catch (error) {
      throw new AttemptJournalError(error?.code ?? 'source_session_action_authority_frontier_invalid',
        `source-session child authority projection failed: ${error.message}`);
    }
    let projectedOperationEventCount = 0;
    const operationFrontier = normalizedOperations.map(operation => {
      if (!UUID.test(operation.operationId ?? '')
        || !Number.isSafeInteger(operation.sessionGeneration)
        || operation.sessionGeneration < 1
        || operation.sessionGeneration > flowPublic.parsed.sessionGeneration
        || !SHA256_HEX.test(operation.inputSha256 ?? '')
        || !SHA256_HEX.test(operation.stateSha256 ?? '')
        || operation.resultSha256 !== null
          && !SHA256_HEX.test(operation.resultSha256)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_operation_invalid',
          'authenticated-session authority operation row is invalid',
        );
      }
      const eventRows = this.database.prepare(`
        SELECT ordinal, phase, state_sha256
        FROM authenticated_session_operation_events
        WHERE flow_id = ? AND operation_id = ? ORDER BY ordinal LIMIT ?
      `).all(
        flowId,
        operation.operationId,
        MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS + 1,
      );
      if (eventRows.length > MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS) {
        throw new AttemptJournalError(
          'authenticated_session_authority_operation_invalid',
          'authenticated-session operation event prefix exceeds its fixed J1 scan bound',
        );
      }
      projectedOperationEventCount += eventRows.length;
      const events = eventRows.map((event, index) => {
        if (Number(event.ordinal) !== index) {
          throw new AttemptJournalError(
            'authenticated_session_authority_event_order_invalid',
            'authenticated-session operation event ordinals are not adjacent',
          );
        }
        return {
          ordinal: index,
          phase: event.phase,
          stateSha256: event.state_sha256,
        };
      });
      const settlement = operation.phase === 'acknowledged' ? events[1] : events.at(-1);
      const acknowledged = operation.phase === 'acknowledged';
      if (!acknowledged && (operation.publicState?.schema
          !== 'apc-authenticated-session-operation.v1'
        || operation.publicState.operationId !== operation.operationId
        || operation.publicState.sessionHandle !== flowId
        || operation.publicState.sessionGeneration !== operation.sessionGeneration
        || operation.publicState.status !== operation.phase)
        || events[0]?.phase !== 'in_progress'
        || settlement?.phase !== (acknowledged ? events[1]?.phase : operation.phase)
        || acknowledged
          && !AUTHENTICATED_SESSION_OPERATION_SETTLEMENT_PHASES.has(settlement?.phase)
        || acknowledged && (events.length !== 3 || events[2]?.phase !== 'acknowledged')
        || operation.stateSha256 !== settlement?.stateSha256
        || (settlement?.phase === 'complete') !== (operation.resultSha256 !== null)
        || (operation.publicState !== null) !== !acknowledged) {
        throw new AttemptJournalError(
          'authenticated_session_authority_operation_invalid',
          'authenticated-session operation row is detached from its raw event prefix',
        );
      }
      let eventChainSha256;
      try {
        eventChainSha256 = authenticatedSessionOperationEventChainSha256(events);
      } catch (error) {
        throw new AttemptJournalError(
          error?.code ?? 'authenticated_session_authority_operation_invalid',
          `authenticated-session operation event projection failed: ${error.message}`,
        );
      }
      return {
        operationId: operation.operationId,
        sessionGeneration: operation.sessionGeneration,
        ownerGenerationSha256:
          authenticatedSessionAuthorityOwnerSha256(operation.ownerGeneration),
        inputSha256: operation.inputSha256,
        phase: operation.phase,
        publicStateRetained: operation.publicState !== null,
        stateSha256: operation.stateSha256,
        resultSha256: operation.resultSha256,
        eventCount: events.length,
        eventChainSha256,
        ...(sourceActions.get(operation.operationId)?.sourceAction
          ? { sourceAction: sourceActions.get(operation.operationId).sourceAction } : {}),
      };
    });
    if (projectedOperationEventCount !== Number(operationEventPreflight.row_count)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation event rows are detached from the projected frontier',
      );
    }
    if (enforceCapacity) {
      const inProgressOperations = operationFrontier.filter(
        operation => operation.phase === 'in_progress',
      ).length;
      const settledUnacknowledgedOperations = operationFrontier.filter(
        operation => operation.phase !== 'in_progress' && operation.phase !== 'acknowledged',
      ).length;
      const terminalEnrollment = terminalCustody
        && flowPublic.parsed.sessionGeneration > custodyAuthority.sessionGeneration;
      const lifecycleReserve = terminalEnrollment ? 2 : terminalCustody ? 0 : 1;
      // Reserve every remaining mandatory child cut as well as outer result,
      // ACK and lifecycle cleanup. An unprepared structured claim already owns
      // this obligation; waiting until its child exists would admit too much.
      const remainingChildCuts = {
        compiling: 5, approval_required: 4, approved: 3,
        dispatch_intent_durable: 2, dispatching: 2, verifying: 1,
      };
      const sourceActionReserve = normalizedOperations.reduce((total, operation) => {
        if (operation.phase !== 'in_progress') return total;
        const linked = sourceActions.get(operation.operationId);
        return total + (linked ? remainingChildCuts[linked.childPhase] ?? 0
          : operation.publicState?.structuredAction ? 5 : 0);
      }, 0);
      const reservedRevisions = lifecycleReserve
        + (2 * inProgressOperations)
        + settledUnacknowledgedOperations + sourceActionReserve;
      if (authorityRevision + reservedRevisions
        > this.#authenticatedSessionAuthorityCapacity) {
        throw new AttemptJournalError(
          'authenticated_session_authority_history_invalid',
          'authenticated-session authority mutation would consume reserved cleanup revisions',
        );
      }
      if (redactedFlowEvents.length + lifecycleReserve
        > this.#authenticatedSessionAuthorityCapacity) {
        throw new AttemptJournalError(
          'authenticated_session_authority_event_count_invalid',
          'authenticated-session authority mutation would consume its terminal event reserve',
        );
      }
    }
    let eventChainSha256;
    let operationFrontierSha256;
    try {
      eventChainSha256 = authenticatedSessionFlowEventChainSha256(redactedFlowEvents);
      operationFrontierSha256 = authenticatedSessionOperationFrontierSha256(operationFrontier);
    } catch (error) {
      throw new AttemptJournalError(
        error?.code ?? 'authenticated_session_authority_projection_invalid',
        `authenticated-session authority projection failed: ${error.message}`,
      );
    }
    const candidate = {
      schema: AUTHENTICATED_SESSION_RESTORE_AUTHORITY_SCHEMA,
      scope: flowId,
      authorityRevision,
      previousRestoreAuthoritySha256,
      terminal: terminalCustody,
      flow: {
        phase: flow.phase,
        inputSha256: flow.input_sha256,
        ownerGenerationSha256:
          authenticatedSessionAuthorityOwnerSha256(flow.owner_generation),
        publicStateSha256: sha256(flowPublic.canonical),
        sessionGeneration: flowPublic.parsed.sessionGeneration,
        eventCount: redactedFlowEvents.length,
        lastEventOrdinal: lastFlowEvent.ordinal,
        lastEventPhase: lastFlowEvent.phase,
        lastEventDetailSha256: lastFlowEvent.detailSha256,
        eventChainSha256,
      },
      custodyHead: {
        role: stagedAuthority === null ? 'current' : 'staged',
        sessionGeneration: custodyAuthority.sessionGeneration,
        checkpointEpoch: custodyAuthority.checkpointEpoch,
        capsuleSha256: custodyAuthority.capsuleSha256,
      },
      current: currentAuthority,
      staged: stagedAuthority,
      operations: {
        count: operationFrontier.length,
        frontierSha256: operationFrontierSha256,
      },
    };
    try {
      return validateAuthenticatedSessionRestoreAuthority(candidate);
    } catch (error) {
      throw new AttemptJournalError(
        error?.code ?? 'authenticated_session_authority_projection_invalid',
        `authenticated-session authority projection is invalid: ${error.message}`,
      );
    }
  }

  #verifiedAuthenticatedSessionAuthorityInTransaction(flowId, {
    verifyProjection = true,
    allowUnheadedOperationState = false,
  } = {}) {
    const headPreflight = this.database.prepare(`
      SELECT
        length(CAST(restore_authority_sha256 AS BLOB)) AS restore_sha256_bytes,
        length(CAST(authority_head_sha256 AS BLOB)) AS head_sha256_bytes,
        externalization_status,
        length(CAST(externalization_status AS BLOB)) AS externalization_status_bytes,
        length(CAST(external_authority_head_sha256 AS BLOB)) AS external_head_bytes,
        length(CAST(external_authority_anchor_sha256 AS BLOB)) AS external_anchor_bytes,
        CAST(authority_revision AS TEXT) AS authority_revision,
        CAST(external_authority_revision AS TEXT) AS external_authority_revision,
        CAST(externalized_ms AS TEXT) AS externalized_ms,
        CAST(created_ms AS TEXT) AS created_ms,
        CAST(updated_ms AS TEXT) AS updated_ms
      FROM authenticated_session_authority_heads WHERE flow_id = ?
    `).get(flowId);
    if (!headPreflight) {
      const absentState = this.database.prepare(`
        SELECT
          EXISTS(SELECT 1 FROM auth_flows
            WHERE flow_id = ? LIMIT 1) AS has_flow,
          EXISTS(SELECT 1 FROM auth_flow_events
            WHERE flow_id = ? LIMIT 1) AS has_flow_event,
          EXISTS(SELECT 1 FROM authenticated_session_authority_history
            WHERE flow_id = ? LIMIT 1) AS has_history,
          EXISTS(SELECT 1 FROM authenticated_session_checkpoints
            WHERE flow_id = ? LIMIT 1) AS has_checkpoint,
          EXISTS(SELECT 1 FROM authenticated_session_operations
            WHERE flow_id = ? LIMIT 1) AS has_operation,
          EXISTS(SELECT 1 FROM authenticated_session_operation_events
            WHERE flow_id = ? LIMIT 1) AS has_operation_event
      `).get(flowId, flowId, flowId, flowId, flowId, flowId);
      if (Number(absentState.has_history) === 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_head_missing',
          'authenticated-session immutable history has no mutable authority head',
        );
      }
      if (Number(absentState.has_checkpoint) === 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_legacy_unenrolled',
          'pre-existing authenticated-session checkpoints have no authority head',
        );
      }
      if (!allowUnheadedOperationState
        && (Number(absentState.has_operation) === 1
          || Number(absentState.has_operation_event) === 1)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_enrollment_contaminated',
          'unheaded authenticated-session operation state has no authority anchor',
        );
      }
      if (Number(absentState.has_flow) !== Number(absentState.has_flow_event)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_identity_contaminated',
          'authentication flow identity has a detached raw flow or event row',
        );
      }
      return null;
    }
    const headRevision = authenticatedSessionAuthoritySafeInteger(
      headPreflight.authority_revision,
      'authenticated-session authority head revision',
      {
        code: 'authenticated_session_authority_head_invalid',
        minimum: 1,
        maximum: MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY,
      },
    );
    const externalAuthorityRevision = authenticatedSessionAuthoritySafeInteger(
      headPreflight.external_authority_revision,
      'authenticated-session external authority revision',
      {
        code: 'authenticated_session_authority_head_invalid',
        minimum: 1,
        maximum: MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY,
        nullable: true,
      },
    );
    const externalizedMs = authenticatedSessionAuthoritySafeInteger(
      headPreflight.externalized_ms,
      'authenticated-session authority externalization timestamp',
      { code: 'authenticated_session_authority_head_invalid', nullable: true },
    );
    const createdMs = authenticatedSessionAuthoritySafeInteger(
      headPreflight.created_ms,
      'authenticated-session authority head creation timestamp',
      { code: 'authenticated_session_authority_head_invalid' },
    );
    const updatedMs = authenticatedSessionAuthoritySafeInteger(
      headPreflight.updated_ms,
      'authenticated-session authority head update timestamp',
      { code: 'authenticated_session_authority_head_invalid' },
    );
    if (Number(headPreflight.restore_sha256_bytes) !== 64
      || Number(headPreflight.head_sha256_bytes) !== 64
      || Number(headPreflight.externalization_status_bytes) < 1
      || Number(headPreflight.externalization_status_bytes) > 12
      || !AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUSES.has(
        headPreflight.externalization_status,
      )
      || headPreflight.external_head_bytes !== null
        && Number(headPreflight.external_head_bytes) !== 64
      || headPreflight.external_anchor_bytes !== null
        && Number(headPreflight.external_anchor_bytes) !== 64
      || updatedMs < createdMs
      || externalizedMs !== null
        && (externalizedMs < createdMs || updatedMs < externalizedMs)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_head_invalid',
        'authenticated-session shadow head exceeds its exact structural or chronology bound',
      );
    }
    const headRow = this.database.prepare(`
      SELECT flow_id, CAST(authority_revision AS TEXT) AS authority_revision,
        restore_authority_sha256, authority_head_sha256, externalization_status,
        external_authority_head_sha256, external_authority_anchor_sha256,
        CAST(external_authority_revision AS TEXT) AS external_authority_revision,
        CAST(externalized_ms AS TEXT) AS externalized_ms,
        CAST(created_ms AS TEXT) AS created_ms,
        CAST(updated_ms AS TEXT) AS updated_ms
      FROM authenticated_session_authority_heads WHERE flow_id = ?
    `).get(flowId);
    const historyPreflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(min(length(CAST(restore_authority_json AS BLOB))), 0)
          AS minimum_restore_json_bytes,
        coalesce(max(length(CAST(restore_authority_json AS BLOB))), 0)
          AS maximum_restore_json_bytes,
        coalesce(max(length(CAST(previous_restore_authority_sha256 AS BLOB))), 0)
          AS previous_sha256_bytes,
        coalesce(max(length(CAST(restore_authority_sha256 AS BLOB))), 0)
          AS restore_sha256_bytes,
        coalesce(max(length(CAST(authority_head_sha256 AS BLOB))), 0)
          AS head_sha256_bytes,
        coalesce(max(length(CAST(externalization_status AS BLOB))), 0)
          AS externalization_status_bytes,
        coalesce(max(length(CAST(external_authority_head_sha256 AS BLOB))), 0)
          AS external_head_bytes,
        coalesce(min(
          authority_revision BETWEEN 1 AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY}
          AND created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
          AND (external_authority_revision IS NULL
            OR external_authority_revision BETWEEN 1
              AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY})
          AND (externalized_ms IS NULL
            OR externalized_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER})
        ), 1) AS integers_valid,
        total(
          length(CAST(flow_id AS BLOB))
          + coalesce(length(CAST(previous_restore_authority_sha256 AS BLOB)), 0)
          + length(CAST(restore_authority_sha256 AS BLOB))
          + length(CAST(authority_head_sha256 AS BLOB))
          + length(CAST(restore_authority_json AS BLOB))
          + length(CAST(externalization_status AS BLOB))
          + coalesce(length(CAST(external_authority_head_sha256 AS BLOB)), 0)
        ) AS aggregate_bytes
      FROM (
        SELECT * FROM authenticated_session_authority_history WHERE flow_id = ?
        LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY + 1}
      )
    `).get(flowId);
    if (Number(historyPreflight.row_count)
      > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority history exceeds its fixed J1 scan bound',
      );
    }
    if (Number(historyPreflight.row_count) > 0
      && (Number(historyPreflight.minimum_restore_json_bytes) < 1
        || Number(historyPreflight.maximum_restore_json_bytes)
          > MAX_AUTHENTICATED_SESSION_RESTORE_AUTHORITY_BYTES
        || Number(historyPreflight.previous_sha256_bytes) > 64
        || Number(historyPreflight.restore_sha256_bytes) !== 64
        || Number(historyPreflight.head_sha256_bytes) !== 64
        || Number(historyPreflight.externalization_status_bytes) > 11
        || Number(historyPreflight.external_head_bytes) > 64
        || Number(historyPreflight.integers_valid) !== 1
        || Number(historyPreflight.aggregate_bytes)
          > this.#authenticatedSessionAuthorityHistoryCapacityBytes)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority history exceeds its exact row or aggregate bound',
      );
    }
    const historyRows = this.database.prepare(`
      SELECT flow_id, CAST(authority_revision AS TEXT) AS authority_revision,
        previous_restore_authority_sha256, restore_authority_sha256,
        authority_head_sha256, restore_authority_json, externalization_status,
        external_authority_head_sha256,
        CAST(external_authority_revision AS TEXT) AS external_authority_revision,
        CAST(externalized_ms AS TEXT) AS externalized_ms,
        CAST(created_ms AS TEXT) AS created_ms
      FROM authenticated_session_authority_history AS history
      WHERE flow_id = ? ORDER BY history.authority_revision LIMIT ?
    `).all(flowId, MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY + 1);
    if (historyRows.length > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority history exceeds its fixed J1 scan bound',
      );
    }
    if (historyRows.length === 0) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority head has no immutable history',
      );
    }
    const history = historyRows.map(authenticatedSessionAuthorityHistoryEntry);
    for (let index = 0; index < history.length; index += 1) {
      const entry = history[index];
      if (entry.authorityRevision !== index + 1
        || index > 0 && entry.previousRestoreAuthoritySha256
          !== history[index - 1].restoreAuthoritySha256) {
        throw new AttemptJournalError(
          'authenticated_session_authority_history_invalid',
          'authenticated-session authority history is not one adjacent predecessor chain',
        );
      }
      try {
        assertAuthenticatedSessionRestoreAuthorityTransition(
          index === 0 ? null : history[index - 1].restoreAuthority,
          entry.restoreAuthority,
        );
      } catch (error) {
        throw new AttemptJournalError(
          error?.code ?? 'authenticated_session_authority_history_invalid',
          `authenticated-session authority history transition is invalid: ${error.message}`,
        );
      }
    }
    const latest = history.at(-1);
    const externalizationStatus = headRow.externalization_status;
    const externalizationUnqualified = externalizationStatus === 'unqualified'
      && headRow.external_authority_head_sha256 === null
      && headRow.external_authority_anchor_sha256 === null
      && externalAuthorityRevision === null
      && externalizedMs === null;
    const externalizationPending = externalizationStatus === 'pending'
      && headRow.external_authority_head_sha256 === latest.authorityHeadSha256
      && SHA256_HEX.test(headRow.external_authority_anchor_sha256 ?? '')
      && externalAuthorityRevision === latest.authorityRevision
      && externalizedMs === null;
    const externalizationSettled = externalizationStatus === 'externalized'
      && headRow.external_authority_head_sha256 === latest.authorityHeadSha256
      && SHA256_HEX.test(headRow.external_authority_anchor_sha256 ?? '')
      && externalAuthorityRevision === latest.authorityRevision
      && externalizedMs !== null;
    if (headRevision !== latest.authorityRevision
      || headRow.restore_authority_sha256 !== latest.restoreAuthoritySha256
      || headRow.authority_head_sha256 !== latest.authorityHeadSha256
      || !externalizationUnqualified
        && !externalizationPending
        && !externalizationSettled) {
      throw new AttemptJournalError(
        'authenticated_session_authority_head_invalid',
        'authenticated-session shadow head is detached from immutable history',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired
      && externalizationStatus !== AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_head_invalid',
        'legacy authenticated-session authority mode accepts only an unqualified head',
      );
    }
    if (this.#authenticatedSessionAuthorityExternalizationRequired
      && externalizationStatus === AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_STATUS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_migration_refused',
        'an existing unqualified authenticated-session authority chain cannot be migrated',
      );
    }
    if (verifyProjection) {
      const projected = this.#projectAuthenticatedSessionRestoreAuthority(flowId, {
        authorityRevision: latest.authorityRevision,
        previousRestoreAuthoritySha256: latest.previousRestoreAuthoritySha256,
      });
      if (canonicalJson(projected) !== canonicalJson(latest.restoreAuthority)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_projection_mismatch',
          'authenticated-session journal state differs from its shadow authority head',
        );
      }
    }
    return {
      headRow: {
        ...headRow,
        authority_revision: headRevision,
        external_authority_revision: externalAuthorityRevision,
        externalized_ms: externalizedMs,
        created_ms: createdMs,
        updated_ms: updatedMs,
      },
      history,
      latest,
    };
  }

  #prepareAuthenticatedSessionAuthorityMutation(flowId) {
    const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId, {
      allowUnheadedOperationState: true,
    });
    if (verified) return { flowId, verified };
    const checkpointExists = this.database.prepare(`
      SELECT 1 FROM authenticated_session_checkpoints WHERE flow_id = ? LIMIT 1
    `).get(flowId);
    if (checkpointExists) {
      throw new AttemptJournalError(
        'authenticated_session_authority_legacy_unenrolled',
        'pre-existing authenticated-session checkpoints require explicit authority enrollment',
      );
    }
    return { flowId, verified: null };
  }

  #assertAuthenticatedSessionAuthorityFlowMaterializationInTransaction(flowId) {
    const preflight = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(max(length(CAST(phase AS BLOB))), 0) AS phase_bytes,
        coalesce(max(length(CAST(input_sha256 AS BLOB))), 0) AS input_bytes,
        coalesce(max(length(CAST(owner_generation AS BLOB))), 0) AS owner_bytes,
        coalesce(max(length(CAST(public_json AS BLOB))), 0) AS public_bytes,
        coalesce(min(
          typeof(created_ms) = 'integer'
          AND created_ms BETWEEN 0 AND ${Number.MAX_SAFE_INTEGER}
          AND typeof(updated_ms) = 'integer'
          AND updated_ms BETWEEN created_ms AND ${Number.MAX_SAFE_INTEGER}
        ), 1) AS integers_valid
      FROM (
        SELECT phase, input_sha256, owner_generation, public_json,
          created_ms, updated_ms
        FROM auth_flows WHERE flow_id = ? LIMIT 2
      )
    `).get(flowId);
    if (Number(preflight.row_count) === 0) {
      throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
    }
    if (Number(preflight.row_count) !== 1
      || Number(preflight.phase_bytes) < 1
      || Number(preflight.phase_bytes) > MAX_AUTHENTICATED_SESSION_AUTHORITY_PHASE_BYTES
      || Number(preflight.input_bytes) !== 64
      || Number(preflight.owner_bytes) < 1
      || Number(preflight.owner_bytes) > MAX_AUTHENTICATED_SESSION_AUTHORITY_OWNER_BYTES
      || Number(preflight.public_bytes) < 1
      || Number(preflight.public_bytes) > MAX_DETAIL_BYTES
      || Number(preflight.integers_valid) !== 1) {
      throw new AttemptJournalError(
        Number(preflight.public_bytes) > MAX_DETAIL_BYTES
          ? 'authenticated_session_authority_public_state_invalid'
          : 'authenticated_session_authority_flow_invalid',
        'authentication flow exceeds its exact authority materialization bound',
      );
    }
  }

  #assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId) {
    const capacity = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(min(
          typeof(ordinal) = 'integer'
          AND ordinal BETWEEN 0
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS - 1}
        ), 1) AS ordinals_valid
      FROM (
        SELECT ordinal FROM auth_flow_events WHERE flow_id = ?
        LIMIT ?
      )
    `).get(flowId, this.#authenticatedSessionAuthorityCapacity);
    if (Number(capacity.ordinals_valid) !== 1
      || Number(capacity.row_count) >= this.#authenticatedSessionAuthorityCapacity) {
      throw new AttemptJournalError(
        'authenticated_session_authority_event_count_invalid',
        'authentication flow event append exceeds its fixed J1 capacity',
      );
    }
  }

  #assertAuthenticatedSessionAuthorityCheckpointCapacityInTransaction(flowId) {
    const capacity = this.database.prepare(`
      SELECT count(*) AS row_count,
        coalesce(min(
          typeof(checkpoint_epoch) = 'integer'
          AND checkpoint_epoch BETWEEN 1
            AND ${MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS}
        ), 1) AS epochs_valid
      FROM (
        SELECT checkpoint_epoch FROM authenticated_session_checkpoints WHERE flow_id = ?
        LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS}
      )
    `).get(flowId);
    if (Number(capacity.epochs_valid) !== 1
      || Number(capacity.row_count) >= MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_checkpoint_count_invalid',
        'authenticated-session checkpoint append exceeds its fixed J1 capacity',
      );
    }
  }

  #assertAuthenticatedSessionAuthorityOperationCapacityInTransaction(flowId) {
    const capacity = this.database.prepare(`
      SELECT count(*) AS row_count FROM (
        SELECT 1 FROM authenticated_session_operations WHERE flow_id = ?
        LIMIT ${AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS}
      )
    `).get(flowId);
    if (Number(capacity.row_count) >= AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) {
      throw new AttemptJournalError(
        'authenticated_session_authority_operation_invalid',
        'authenticated-session operation claim exceeds its fixed J1 capacity',
      );
    }
  }

  #authenticatedSessionAuthorityOwnerGenerationLedger(history, candidate = null) {
    const ledger = [];
    const seen = new Set();
    const restoreAuthorities = history.map(entry => entry.restoreAuthority);
    if (candidate !== null) restoreAuthorities.push(candidate);
    for (const restoreAuthority of restoreAuthorities) {
      const ownerGenerationSha256 = restoreAuthority.flow.ownerGenerationSha256;
      if (ledger.at(-1) === ownerGenerationSha256) continue;
      if (seen.has(ownerGenerationSha256)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_owner_generation_reuse',
          'authenticated-session authority cannot reactivate a retired owner generation',
        );
      }
      if (ledger.length >= AUTHENTICATED_SESSION_AUTHORITY_MAX_OWNER_GENERATIONS) {
        throw new AttemptJournalError(
          'authenticated_session_authority_owner_generation_capacity',
          'authenticated-session authority owner-generation ledger is exhausted',
        );
      }
      ledger.push(ownerGenerationSha256);
      seen.add(ownerGenerationSha256);
    }
    return ledger;
  }

  #persistAuthenticatedSessionAuthorityInTransaction(previous, candidate, nowMs, {
    externalizationStatus,
    expectedHeadRow = null,
    authorityHistory = [],
  }) {
    if (!['unqualified', 'pending'].includes(externalizationStatus)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_state_invalid',
        'new authenticated-session authority must be unqualified or pending',
      );
    }
    let checked;
    try {
      checked = assertAuthenticatedSessionRestoreAuthorityTransition(
        previous?.restoreAuthority ?? null,
        candidate,
      );
    } catch (error) {
      throw new AttemptJournalError(
        error?.code ?? 'authenticated_session_authority_transition_invalid',
        `authenticated-session authority transition failed: ${error.message}`,
      );
    }
    const restoreAuthorityJson = canonicalJson(checked);
    const restoreAuthoritySha256 = authenticatedSessionRestoreAuthoritySha256(checked);
    const authorityHead = authenticatedSessionAuthorityHeadFromRestoreAuthority(checked);
    const authorityHeadSha256 = authenticatedSessionAuthorityHeadSha256(authorityHead);
    let externalAuthorityAnchorSha256 = null;
    if (externalizationStatus === 'pending') {
      const ownerGenerationLedger =
        this.#authenticatedSessionAuthorityOwnerGenerationLedger(authorityHistory, checked);
      const previousAuthorityAnchorSha256 = previous === null
        ? null : expectedHeadRow?.external_authority_anchor_sha256 ?? null;
      let authorityAnchor;
      try {
        authorityAnchor = validateAuthenticatedSessionAuthorityAnchor({
          schema: AUTHENTICATED_SESSION_AUTHORITY_ANCHOR_SCHEMA,
          previousAuthorityAnchorSha256,
          ownerGenerationLedger,
          restoreAuthority: checked,
        });
        externalAuthorityAnchorSha256 =
          authenticatedSessionAuthorityAnchorSha256(authorityAnchor);
      } catch (error) {
        throw new AttemptJournalError(
          error?.code ?? 'authenticated_session_authority_anchor_invalid',
          `pending authenticated-session authority anchor is invalid: ${error.message}`,
        );
      }
    }
    const durableNow = Math.max(
      checkedCheckpointNowMs(nowMs),
      Number(previous?.createdMs ?? 0),
      Number(expectedHeadRow?.updated_ms ?? 0),
    );
    const externalAuthorityHeadSha256 = externalizationStatus === 'pending'
      ? authorityHeadSha256 : null;
    const externalAuthorityRevision = externalizationStatus === 'pending'
      ? checked.authorityRevision : null;
    this.database.prepare(`
      INSERT INTO authenticated_session_authority_history(
        flow_id, authority_revision, previous_restore_authority_sha256,
        restore_authority_sha256, authority_head_sha256, restore_authority_json,
        externalization_status, external_authority_head_sha256,
        external_authority_revision, externalized_ms, created_ms
      ) VALUES (?, ?, ?, ?, ?, ?, 'unqualified', NULL, NULL, NULL, ?)
    `).run(
      checked.scope,
      checked.authorityRevision,
      checked.previousRestoreAuthoritySha256,
      restoreAuthoritySha256,
      authorityHeadSha256,
      restoreAuthorityJson,
      durableNow,
    );
    this.#assertAuthenticatedSessionAuthorityHistoryAggregateInTransaction(checked.scope);
    if (previous === null) {
      this.database.prepare(`
        INSERT INTO authenticated_session_authority_heads(
          flow_id, authority_revision, restore_authority_sha256, authority_head_sha256,
          externalization_status, external_authority_head_sha256,
          external_authority_anchor_sha256,
          external_authority_revision, externalized_ms, created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
      `).run(
        checked.scope,
        checked.authorityRevision,
        restoreAuthoritySha256,
        authorityHeadSha256,
        externalizationStatus,
        externalAuthorityHeadSha256,
        externalAuthorityAnchorSha256,
        externalAuthorityRevision,
        durableNow,
        durableNow,
      );
    } else {
      if (!expectedHeadRow) {
        throw new AttemptJournalError(
          'authenticated_session_authority_cas_race',
          'authenticated-session shadow authority predecessor is missing',
        );
      }
      const changed = this.database.prepare(`
        UPDATE authenticated_session_authority_heads
        SET authority_revision = ?, restore_authority_sha256 = ?,
          authority_head_sha256 = ?, externalization_status = ?,
          external_authority_head_sha256 = ?, external_authority_anchor_sha256 = ?,
          external_authority_revision = ?,
          externalized_ms = NULL, updated_ms = ?
        WHERE flow_id = ? AND authority_revision = ?
          AND restore_authority_sha256 = ? AND authority_head_sha256 = ?
          AND externalization_status = ?
          AND external_authority_head_sha256 IS ?
          AND external_authority_anchor_sha256 IS ?
          AND external_authority_revision IS ? AND externalized_ms IS ?
      `).run(
        checked.authorityRevision,
        restoreAuthoritySha256,
        authorityHeadSha256,
        externalizationStatus,
        externalAuthorityHeadSha256,
        externalAuthorityAnchorSha256,
        externalAuthorityRevision,
        durableNow,
        checked.scope,
        previous.authorityRevision,
        previous.restoreAuthoritySha256,
        previous.authorityHeadSha256,
        expectedHeadRow.externalization_status,
        expectedHeadRow.external_authority_head_sha256,
        expectedHeadRow.external_authority_anchor_sha256,
        expectedHeadRow.external_authority_revision,
        expectedHeadRow.externalized_ms,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_cas_race',
          'authenticated-session shadow authority changed before commit',
        );
      }
    }
    if (externalizationStatus === 'pending') {
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(
        checked.scope,
      );
    }
    return authenticatedSessionAuthorityHistoryEntry(this.database.prepare(`
      SELECT * FROM authenticated_session_authority_history
      WHERE flow_id = ? AND authority_revision = ?
    `).get(checked.scope, checked.authorityRevision));
  }

  #assertAuthenticatedSessionAuthorityHistoryAggregateInTransaction(flowId) {
    const aggregate = this.database.prepare(`
      SELECT count(*) AS row_count,
        total(
          length(CAST(flow_id AS BLOB))
          + coalesce(length(CAST(previous_restore_authority_sha256 AS BLOB)), 0)
          + length(CAST(restore_authority_sha256 AS BLOB))
          + length(CAST(authority_head_sha256 AS BLOB))
          + length(CAST(restore_authority_json AS BLOB))
          + length(CAST(externalization_status AS BLOB))
          + coalesce(length(CAST(external_authority_head_sha256 AS BLOB)), 0)
        ) AS aggregate_bytes
      FROM (
        SELECT flow_id, previous_restore_authority_sha256,
          restore_authority_sha256, authority_head_sha256,
          restore_authority_json, externalization_status,
          external_authority_head_sha256
        FROM authenticated_session_authority_history WHERE flow_id = ?
        LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY + 1}
      )
    `).get(flowId);
    if (Number(aggregate.row_count) > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY
      || Number(aggregate.aggregate_bytes)
        > this.#authenticatedSessionAuthorityHistoryCapacityBytes) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority history append exceeds its bounded aggregate',
      );
    }
  }

  #finalizeAuthenticatedSessionAuthorityMutation(prepared, {
    allowFirstCheckpointEnrollment = false,
    nowMs = Date.now(),
  } = {}) {
    if (prepared.verified === null) {
      const checkpointExists = this.database.prepare(`
        SELECT 1 FROM authenticated_session_checkpoints WHERE flow_id = ? LIMIT 1
      `).get(prepared.flowId);
      if (!checkpointExists) return null;
      if (!allowFirstCheckpointEnrollment) {
        throw new AttemptJournalError(
          'authenticated_session_authority_legacy_unenrolled',
          'authenticated-session authority may enroll only with its first checkpoint',
        );
      }
      const contamination = this.database.prepare(`
        SELECT 1 FROM authenticated_session_operations WHERE flow_id = ?
        UNION ALL
        SELECT 1 FROM authenticated_session_operation_events WHERE flow_id = ?
        LIMIT 1
      `).get(prepared.flowId, prepared.flowId);
      if (contamination) {
        throw new AttemptJournalError(
          'authenticated_session_authority_enrollment_contaminated',
          'first checkpoint authority enrollment requires an empty operation frontier',
        );
      }
      const candidate = this.#projectAuthenticatedSessionRestoreAuthority(prepared.flowId, {
        authorityRevision: 1,
        previousRestoreAuthoritySha256: null,
        enforceCapacity: true,
      });
      return this.#persistAuthenticatedSessionAuthorityInTransaction(
        null,
        candidate,
        nowMs,
        {
          externalizationStatus:
            this.#authenticatedSessionAuthorityExternalizationRequired
              ? 'pending' : 'unqualified',
          authorityHistory: [],
        },
      );
    }
    const previous = prepared.verified.latest;
    const previousHead = prepared.verified.headRow;
    if (this.#authenticatedSessionAuthorityExternalizationRequired) {
      this.#assertNoUnacknowledgedAuthenticatedSessionAuthorityStoreIntentInTransaction(
        prepared.flowId,
      );
    }
    if (previousHead.externalization_status === 'pending') {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_pending',
        'pending authenticated-session authority must be externally settled before mutation',
      );
    }
    if (this.#authenticatedSessionAuthorityExternalizationRequired
      && previousHead.externalization_status === 'unqualified') {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_migration_refused',
        'an existing unqualified authenticated-session authority chain cannot be migrated',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired
      && previousHead.externalization_status !== 'unqualified') {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_mode_mismatch',
        'externalized authenticated-session authority requires the opt-in journal mode',
      );
    }
    if (previous.authorityRevision >= this.#authenticatedSessionAuthorityCapacity) {
      throw new AttemptJournalError(
        'authenticated_session_authority_history_invalid',
        'authenticated-session authority history reached its fixed J1 revision bound',
      );
    }
    const candidate = this.#projectAuthenticatedSessionRestoreAuthority(prepared.flowId, {
      authorityRevision: previous.authorityRevision + 1,
      previousRestoreAuthoritySha256: previous.restoreAuthoritySha256,
      enforceCapacity: true,
    });
    return this.#persistAuthenticatedSessionAuthorityInTransaction(
      previous,
      candidate,
      nowMs,
      {
        externalizationStatus:
          this.#authenticatedSessionAuthorityExternalizationRequired
            ? 'pending' : 'unqualified',
        expectedHeadRow: previousHead,
        authorityHistory: prepared.verified.history,
      },
    );
  }

  #assertPristineAuthenticatedSessionAuthorityIdentityInTransaction(flowId) {
    if (this.database.prepare(`
      SELECT 1 FROM auth_flows WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM auth_flow_events WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_authority_heads WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_authority_history WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_checkpoints WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_operations WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_operation_events WHERE flow_id = ?
      LIMIT 1
    `).get(flowId, flowId, flowId, flowId, flowId, flowId, flowId)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_identity_contaminated',
        'authentication flow identity already has durable projected or authority state',
      );
    }
  }

  #assertNoAuthenticatedSessionAuthorityHeadInTransaction(flowId) {
    if (this.database.prepare(`
      SELECT 1 FROM authenticated_session_authority_heads WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_authority_history WHERE flow_id = ?
      UNION ALL
      SELECT 1 FROM authenticated_session_checkpoints WHERE flow_id = ?
      LIMIT 1
    `).get(flowId, flowId, flowId)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_adapter_unqualified',
        'adapter flow mutation is not qualified for authenticated-session authority J1',
      );
    }
    this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
  }

  #authenticatedSessionAuthorityHeadResult(verified) {
    const latest = verified.latest;
    const headRow = verified.headRow;
    return {
      schema: AUTHENTICATED_SESSION_AUTHORITY_JOURNAL_HEAD_SCHEMA,
      flowId: latest.flowId,
      authorityRevision: latest.authorityRevision,
      restoreAuthoritySha256: latest.restoreAuthoritySha256,
      authorityHeadSha256: latest.authorityHeadSha256,
      restoreAuthority: latest.restoreAuthority,
      authorityHead: latest.authorityHead,
      externalization: {
        status: headRow.externalization_status,
        externalAuthorityHeadSha256: headRow.external_authority_head_sha256,
        externalAuthorityRevision: headRow.external_authority_revision,
        externalizedMs: headRow.externalized_ms,
      },
      createdMs: Number(headRow.created_ms),
      updatedMs: Number(headRow.updated_ms),
    };
  }

  #authenticatedSessionAuthorityPendingExternalizationResult(verified) {
    if (verified.headRow.externalization_status !== 'pending'
      || !SHA256_HEX.test(
        verified.headRow.external_authority_anchor_sha256 ?? '',
      )) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_state_invalid',
        'authenticated-session authority is not one exact pending externalization',
      );
    }
    return {
      schema: AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PENDING_SCHEMA,
      head: this.#authenticatedSessionAuthorityHeadResult(verified),
      targetAuthorityAnchorSha256:
        verified.headRow.external_authority_anchor_sha256,
    };
  }

  #authenticatedSessionAuthorityExternalizationInputBytesInTransaction(flowId) {
    const row = this.database.prepare(`
      SELECT total(input_bytes) AS input_bytes FROM (
        SELECT coalesce(sum(
          512
          + length(CAST(flow_id AS BLOB))
          + length(CAST(phase AS BLOB))
          + length(CAST(input_sha256 AS BLOB))
          + length(CAST(owner_generation AS BLOB))
          + length(CAST(public_json AS BLOB))
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, phase, input_sha256, owner_generation, public_json
          FROM auth_flows WHERE flow_id = ? LIMIT 2
        )
        UNION ALL
        SELECT coalesce(sum(
          512
          + length(CAST(flow_id AS BLOB))
          + length(CAST(phase AS BLOB))
          + length(CAST(detail_json AS BLOB))
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, phase, detail_json FROM auth_flow_events
          WHERE flow_id = ? LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_FLOW_EVENTS + 1}
        )
        UNION ALL
        SELECT coalesce(sum(
          2048
          + length(CAST(flow_id AS BLOB))
          + length(CAST(capsule_sha256 AS BLOB))
          + coalesce(length(CAST(previous_checkpoint_sha256 AS BLOB)), 0)
          + coalesce(length(CAST(capsule_json AS BLOB)), 0)
          + length(CAST(key_id AS BLOB))
          + length(CAST(transport_kind AS BLOB))
          + length(CAST(sealed_owner_generation AS BLOB))
          + coalesce(length(CAST(claim_owner_generation AS BLOB)), 0)
          + coalesce(length(CAST(claim_token_sha256 AS BLOB)), 0)
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, capsule_sha256, previous_checkpoint_sha256,
            capsule_json, key_id, transport_kind, sealed_owner_generation,
            claim_owner_generation, claim_token_sha256
          FROM authenticated_session_checkpoints WHERE flow_id = ?
          LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_CHECKPOINTS + 1}
        )
        UNION ALL
        SELECT coalesce(sum(
          1024
          + length(CAST(flow_id AS BLOB))
          + length(CAST(operation_id AS BLOB))
          + length(CAST(owner_generation AS BLOB))
          + length(CAST(input_sha256 AS BLOB))
          + length(CAST(phase AS BLOB))
          + coalesce(length(CAST(public_json AS BLOB)), 0)
          + coalesce(length(CAST(result_sha256 AS BLOB)), 0)
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, operation_id, owner_generation, input_sha256,
            phase, public_json, result_sha256
          FROM authenticated_session_operations WHERE flow_id = ?
          LIMIT ${AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS + 1}
        )
        UNION ALL
        SELECT coalesce(sum(
          512
          + length(CAST(flow_id AS BLOB))
          + length(CAST(operation_id AS BLOB))
          + length(CAST(phase AS BLOB))
          + length(CAST(state_sha256 AS BLOB))
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, operation_id, phase, state_sha256
          FROM authenticated_session_operation_events WHERE flow_id = ?
          LIMIT ${(AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS
            * MAX_AUTHENTICATED_SESSION_OPERATION_EVENTS) + 1}
        )
        UNION ALL
        SELECT coalesce(sum(
          512
          + length(CAST(flow_id AS BLOB))
          + coalesce(length(CAST(previous_restore_authority_sha256 AS BLOB)), 0)
          + length(CAST(restore_authority_sha256 AS BLOB))
          + length(CAST(authority_head_sha256 AS BLOB))
          + length(CAST(restore_authority_json AS BLOB))
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, previous_restore_authority_sha256,
            restore_authority_sha256, authority_head_sha256, restore_authority_json
          FROM authenticated_session_authority_history WHERE flow_id = ?
          LIMIT ${MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY + 1}
        )
        UNION ALL
        SELECT coalesce(sum(
          1024
          + length(CAST(flow_id AS BLOB))
          + length(CAST(restore_authority_sha256 AS BLOB))
          + length(CAST(authority_head_sha256 AS BLOB))
          + length(CAST(externalization_status AS BLOB))
          + coalesce(length(CAST(external_authority_head_sha256 AS BLOB)), 0)
          + coalesce(length(CAST(external_authority_anchor_sha256 AS BLOB)), 0)
        ), 0) AS input_bytes
        FROM (
          SELECT flow_id, restore_authority_sha256, authority_head_sha256,
            externalization_status, external_authority_head_sha256,
            external_authority_anchor_sha256
          FROM authenticated_session_authority_heads WHERE flow_id = ? LIMIT 2
        )
      )
    `).get(flowId, flowId, flowId, flowId, flowId, flowId, flowId);
    const inputBytes = Number(row.input_bytes);
    if (!Number.isSafeInteger(inputBytes) || inputBytes < 0
      || inputBytes
        > this.#authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_page_too_large',
        'pending authenticated-session authority exceeds its bounded recovery input',
      );
    }
    const intentBytes = this.#authenticatedSessionAuthorityStoreIntentAggregateInTransaction(
      flowId,
    );
    if (intentBytes
      > this.#authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes - inputBytes) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_page_too_large',
        'authenticated-session authority store intents exceed bounded recovery input',
      );
    }
    return inputBytes + intentBytes;
  }

  #authenticatedSessionAuthorityStoreIntentAggregateInTransaction(flowId) {
    const row = this.database.prepare(`
      SELECT count(*) AS row_count, coalesce(sum(
        512 + length(CAST(flow_id AS BLOB)) + length(CAST(operation AS BLOB))
        + length(CAST(actor_context_sha256 AS BLOB))
        + length(CAST(mutation_id AS BLOB)) + length(CAST(target_authority_anchor_sha256 AS BLOB))
        + length(CAST(payload_json AS BLOB)) + length(CAST(input_sha256 AS BLOB))
        + CASE WHEN phase = 'prepared'
          THEN ${MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_RECEIPT_BYTES}
          ELSE coalesce(length(CAST(receipt_json AS BLOB)), 0)
          END
      ), 0) AS aggregate_bytes
      FROM authenticated_session_authority_store_intents WHERE flow_id = ?
    `).get(flowId);
    const count = Number(row?.row_count);
    const bytes = Number(row?.aggregate_bytes);
    if (!Number.isSafeInteger(count) || count < 0
      || count > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY
        * MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENTS_PER_REVISION
      || !Number.isSafeInteger(bytes) || bytes < 0
      || bytes > this.#authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authenticated-session authority store intent retention exceeds its bounded aggregate',
      );
    }
    return bytes;
  }

  #authenticatedSessionAuthorityStoreIntentActorInTransaction(flowId, actorContextSha256 = null) {
    const rows = this.database.prepare(`
      SELECT actor_context_sha256
      FROM authenticated_session_authority_store_intents
      WHERE flow_id = ?
      GROUP BY actor_context_sha256
      LIMIT 2
    `).all(flowId);
    if (rows.length > 1 || rows.length === 1
      && !SHA256_HEX.test(rows[0]?.actor_context_sha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_actor_invalid',
        'authority store intents do not retain one exact actor context',
      );
    }
    const persisted = rows.length === 1 ? rows[0].actor_context_sha256 : null;
    if (actorContextSha256 !== null && persisted !== null
      && actorContextSha256 !== persisted) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_actor_changed',
        'authority store intent actor differs from the retained flow actor',
      );
    }
    return persisted;
  }

  #authenticatedSessionAuthorityStoreIntentContextInTransaction(
    flowId,
    authorityRevision,
    targetAuthorityAnchorSha256,
    { requirePending = false } = {},
  ) {
    const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
    if (!verified || verified.latest.authorityRevision !== authorityRevision
      || !['pending', 'externalized'].includes(verified.headRow.externalization_status)
      || verified.headRow.external_authority_anchor_sha256 !== targetAuthorityAnchorSha256
      || verified.headRow.external_authority_revision !== authorityRevision) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_detached',
        'authority store intent is detached from the exact journal authority head',
      );
    }
    if (requirePending && verified.headRow.externalization_status !== 'pending') {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_pending_required',
        'new authority store intent requires one pending local J2 head',
      );
    }
    let previousAuthorityAnchor = null;
    let targetAuthorityAnchor = null;
    try {
      for (const history of verified.history) {
        previousAuthorityAnchor = targetAuthorityAnchor;
        targetAuthorityAnchor = authenticatedSessionAuthorityAnchorFromRestoreAuthority(
          targetAuthorityAnchor,
          history.restoreAuthority,
        );
      }
    } catch (error) {
      throw new AttemptJournalError(
        error?.code ?? 'authenticated_session_authority_store_intent_detached',
        'journal authority history cannot derive the store intent target',
      );
    }
    if (authenticatedSessionAuthorityAnchorSha256(targetAuthorityAnchor)
      !== targetAuthorityAnchorSha256
      || targetAuthorityAnchor.restoreAuthority.authorityRevision !== authorityRevision) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_detached',
        'authority store intent target differs from the exact local J2 head',
      );
    }
    return {
      verified,
      targetAuthorityAnchor,
      previousAuthorityAnchor,
    };
  }

  #assertAuthenticatedSessionAuthorityStoreIntentPayload(
    operation,
    payload,
    context,
  ) {
    const target = context.targetAuthorityAnchor;
    if (payload.scope !== target.restoreAuthority.scope) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent scope differs from the pending J2 authority scope',
      );
    }
    if (operation === 'scope.enroll' || operation === 'scope.advance') {
      if (authenticatedSessionAuthorityAnchorSha256(payload.anchor)
          !== authenticatedSessionAuthorityAnchorSha256(target)
        || payload.anchor.restoreAuthority.authorityRevision
          !== target.restoreAuthority.authorityRevision) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_invalid',
          'authority store intent does not carry the exact pending J2 target anchor',
        );
      }
      if (operation === 'scope.enroll'
        && (target.restoreAuthority.authorityRevision !== 1
          || payload.expectedSelectorSha256 !== null)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_invalid',
          'authority store enrollment is not one exact initial authority target',
        );
      }
      if (operation === 'scope.advance'
        && (target.restoreAuthority.authorityRevision < 2
          || payload.expectedSelectorSha256 === null)) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_invalid',
          'authority store advance is not one exact adjacent authority target',
        );
      }
      return;
    }
    const previous = context.previousAuthorityAnchor;
    const nextOwner = target.restoreAuthority.flow.ownerGenerationSha256;
    if (previous === null
      || target.restoreAuthority.authorityRevision < 2
      || payload.ownerGenerationSha256 !== nextOwner
      || previous.restoreAuthority.flow.ownerGenerationSha256 === nextOwner
      || payload.expectedSelectorSha256 === null) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store owner allocation is not bound to one changed pending J2 owner',
      );
    }
  }

  #authenticatedSessionAuthorityStoreIntentFromRow(row, context) {
    if (!row || typeof row.flow_id !== 'string' || !UUID.test(row.flow_id)
      || !SHA256_HEX.test(row.actor_context_sha256 ?? '')
      || !Number.isSafeInteger(Number(row.authority_revision))
      || Number(row.authority_revision) !== context.targetAuthorityAnchor.restoreAuthority.authorityRevision
      || !SHA256_HEX.test(row.target_authority_anchor_sha256 ?? '')
      || row.target_authority_anchor_sha256
        !== authenticatedSessionAuthorityAnchorSha256(context.targetAuthorityAnchor)
      || !AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_OPERATION_SET.has(row.operation)
      || !UUID.test(row.mutation_id ?? '')
      || !SHA256_HEX.test(row.input_sha256 ?? '')
      || !AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_PHASES.has(row.phase)
      || !Number.isSafeInteger(Number(row.created_ms)) || Number(row.created_ms) < 0
      || row.payload_json === null || typeof row.payload_json !== 'string') {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent row is malformed',
      );
    }
    let payload;
    try {
      payload = JSON.parse(row.payload_json);
    } catch {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent payload is not canonical JSON',
      );
    }
    const checkedPayload = checkedAuthenticatedSessionAuthorityStoreIntentPayload(
      row.operation,
      payload,
    );
    this.#assertAuthenticatedSessionAuthorityStoreIntentPayload(
      row.operation,
      checkedPayload.payload,
      context,
    );
    if (checkedPayload.payloadJson !== row.payload_json
      || checkedPayload.inputSha256 !== row.input_sha256) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent payload or digest is detached',
      );
    }
    const createdMs = Number(row.created_ms);
    const appliedMs = row.applied_ms === null ? null : Number(row.applied_ms);
    const acknowledgedMs = row.acknowledged_ms === null ? null : Number(row.acknowledged_ms);
    if (appliedMs !== null && (!Number.isSafeInteger(appliedMs) || appliedMs < createdMs)
      || acknowledgedMs !== null && (!Number.isSafeInteger(acknowledgedMs)
        || appliedMs === null || acknowledgedMs < appliedMs)) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent timestamps are invalid',
      );
    }
    let receipt = null;
    if (row.receipt_json !== null) {
      if (typeof row.receipt_json !== 'string') {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt row is invalid',
        );
      }
      let parsed;
      try {
        parsed = JSON.parse(row.receipt_json);
      } catch {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt is not canonical JSON',
        );
      }
      const checkedReceipt = checkedAuthenticatedSessionAuthorityStoreIntentReceipt(parsed);
      if (checkedReceipt.receiptJson !== row.receipt_json) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt is not canonical',
        );
      }
      receipt = checkedReceipt.receipt;
      if (receipt.mutationId !== row.mutation_id
        || receipt.operation !== row.operation
        || receipt.inputSha256 !== row.input_sha256
        || receipt.scope !== row.flow_id
        || receipt.scopeSha256 !== computeDeviceAuthorityCustodyScopeSha256(
          row.actor_context_sha256,
          row.flow_id,
        )
        || receipt.previousRecordSelectorSha256
          !== checkedPayload.payload.expectedSelectorSha256) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt does not bind the exact persisted mutation',
        );
      }
      if (row.operation === 'owner.allocate') {
        const previous = context.previousAuthorityAnchor;
        if (previous === null
          || receipt.innerAnchorSha256 !== authenticatedSessionAuthorityAnchorSha256(previous)
          || receipt.innerAuthorityRevision
            !== context.targetAuthorityAnchor.restoreAuthority.authorityRevision - 1) {
          throw new AttemptJournalError(
            'authenticated_session_authority_store_receipt_invalid',
            'authority store owner allocation receipt is detached from the prior J2 anchor',
          );
        }
      } else if (receipt.innerAnchorSha256
          !== authenticatedSessionAuthorityAnchorSha256(context.targetAuthorityAnchor)
        || receipt.innerAuthorityRevision
          !== context.targetAuthorityAnchor.restoreAuthority.authorityRevision) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt is detached from the intended J2 target',
        );
      }
    }
    const expectedPhase = receipt === null ? 'prepared'
      : acknowledgedMs === null ? 'applied' : 'acknowledged';
    if (row.phase !== expectedPhase
      || receipt === null && (appliedMs !== null || acknowledgedMs !== null)
      || receipt !== null && appliedMs === null) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent phase does not match its retained receipt',
      );
    }
    return Object.freeze({
      schema: AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENT_SCHEMA,
      flowId: row.flow_id,
      actorContextSha256: row.actor_context_sha256,
      authorityRevision: Number(row.authority_revision),
      targetAuthorityAnchorSha256: row.target_authority_anchor_sha256,
      operation: row.operation,
      mutationId: row.mutation_id,
      payload: checkedPayload.payload,
      inputSha256: row.input_sha256,
      phase: row.phase,
      receipt,
    });
  }

  #assertNoUnacknowledgedAuthenticatedSessionAuthorityStoreIntentInTransaction(flowId) {
    const row = this.database.prepare(`
      SELECT operation FROM authenticated_session_authority_store_intents
      WHERE flow_id = ? AND phase != 'acknowledged' LIMIT 1
    `).get(flowId);
    if (row) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_pending',
        'an earlier authority store mutation intent must be acknowledged before a headed mutation',
      );
    }
  }

  #assertAuthenticatedSessionAuthorityStoreFinalIntentForAcknowledgementInTransaction(
    flowId,
    context,
  ) {
    const any = this.database.prepare(`
      SELECT 1 AS present FROM authenticated_session_authority_store_intents
      WHERE flow_id = ? LIMIT 1
    `).get(flowId);
    if (!any) return;
    this.#authenticatedSessionAuthorityStoreIntentActorInTransaction(flowId);
    const expectedOperation = context.targetAuthorityAnchor.restoreAuthority.authorityRevision === 1
      ? 'scope.enroll' : 'scope.advance';
    const row = this.database.prepare(`
      SELECT * FROM authenticated_session_authority_store_intents
      WHERE flow_id = ? AND authority_revision = ? AND operation = ?
      LIMIT 2
    `).get(
      flowId,
      context.targetAuthorityAnchor.restoreAuthority.authorityRevision,
      expectedOperation,
    );
    if (!row) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_pending',
        'local J2 acknowledgement requires its exact persisted final store intent',
      );
    }
    const intent = this.#authenticatedSessionAuthorityStoreIntentFromRow(row, context);
    if (!['applied', 'acknowledged'].includes(intent.phase) || intent.receipt === null
      || intent.targetAuthorityAnchorSha256
        !== context.verified.headRow.external_authority_anchor_sha256) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_pending',
        'local J2 acknowledgement requires one applied exact final store receipt',
      );
    }
  }

  readAuthenticatedSessionAuthorityHead(flowId) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_identity_invalid',
        'authenticated-session authority flow identity is invalid',
      );
    }
    this.database.exec('BEGIN');
    try {
      const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
      this.database.exec('COMMIT');
      if (!verified) return null;
      return this.#authenticatedSessionAuthorityHeadResult(verified);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSessionAuthorityHistory(flowId) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_identity_invalid',
        'authenticated-session authority flow identity is invalid',
      );
    }
    this.database.exec('BEGIN');
    try {
      const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
      this.database.exec('COMMIT');
      return verified?.history ?? [];
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readPendingAuthenticatedSessionAuthorityExternalization(flowId) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_identity_invalid',
        'pending authority flow identity is invalid',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_mode_mismatch',
        'pending authority read requires the opt-in externalization mode',
      );
    }
    this.database.exec('BEGIN');
    try {
      const statusRow = this.database.prepare(`
        SELECT externalization_status FROM authenticated_session_authority_heads
        WHERE flow_id = ? LIMIT 2
      `).get(flowId);
      if (!statusRow || statusRow.externalization_status === 'externalized') {
        this.database.exec('COMMIT');
        return null;
      }
      if (statusRow.externalization_status === 'unqualified') {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_migration_refused',
          'an existing unqualified authenticated-session authority chain cannot be migrated',
        );
      }
      if (statusRow.externalization_status !== 'pending') {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_state_invalid',
          'authenticated-session authority externalization status is invalid',
        );
      }
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(flowId);
      const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
      if (!verified || verified.headRow.externalization_status !== 'pending') {
        this.database.exec('COMMIT');
        return null;
      }
      const pending =
        this.#authenticatedSessionAuthorityPendingExternalizationResult(verified);
      this.database.exec('COMMIT');
      return pending;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  listPendingAuthenticatedSessionAuthorityExternalizations({
    afterFlowId = null,
    limit = DEFAULT_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE,
  } = {}) {
    if (afterFlowId !== null && !UUID.test(afterFlowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_cursor_invalid',
        'pending authenticated-session authority cursor is invalid',
      );
    }
    if (!Number.isSafeInteger(limit) || limit < 1
      || limit > MAX_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_page_invalid',
        'pending authenticated-session authority page size must be between 1 and 256',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_mode_mismatch',
        'pending authority inventory requires the opt-in externalization mode',
      );
    }
    this.database.exec('BEGIN');
    try {
      const rows = this.database.prepare(`
        SELECT flow_id FROM authenticated_session_authority_heads
        WHERE externalization_status = 'pending'
          AND (? IS NULL OR flow_id > ?)
        ORDER BY flow_id
        LIMIT ?
      `).all(afterFlowId, afterFlowId, limit + 1);
      const selectedRows = rows.slice(0, limit);
      let cumulativeInputBytes = 0;
      let hasMore = rows.length > limit;
      const items = [];
      for (const row of selectedRows) {
        if (!UUID.test(row.flow_id ?? '')) {
          throw new AttemptJournalError(
            'authenticated_session_authority_externalization_identity_invalid',
            'pending authority inventory contains an invalid flow identity',
          );
        }
        const inputBytes =
          this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(
            row.flow_id,
          );
        if (inputBytes
          > this.#authenticatedSessionAuthorityExternalizationRecoveryCapacityBytes
            - cumulativeInputBytes) {
          if (items.length === 0) {
            throw new AttemptJournalError(
              'authenticated_session_authority_externalization_page_too_large',
              'one pending authenticated-session authority exceeds its recovery input bound',
            );
          }
          hasMore = true;
          break;
        }
        cumulativeInputBytes += inputBytes;
        const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(row.flow_id);
        if (!verified || verified.headRow.externalization_status !== 'pending') {
          throw new AttemptJournalError(
            'authenticated_session_authority_externalization_inventory_race',
            'pending authenticated-session authority changed during inventory',
          );
        }
        items.push(
          this.#authenticatedSessionAuthorityPendingExternalizationResult(verified),
        );
      }
      const nextAfterFlowId = hasMore
        ? items.at(-1).head.flowId : null;
      this.database.exec('COMMIT');
      return {
        schema: AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SCHEMA,
        items,
        nextAfterFlowId,
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  listAuthenticatedSessionAuthorityExternalizationScopes({
    afterFlowId = null,
    limit = DEFAULT_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE,
  } = {}) {
    if (afterFlowId !== null && !UUID.test(afterFlowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_cursor_invalid',
        'authenticated-session authority scope cursor is invalid',
      );
    }
    if (!Number.isSafeInteger(limit) || limit < 1
      || limit > MAX_AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_PAGE_SIZE) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_page_invalid',
        'authenticated-session authority scope page size must be between 1 and 256',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_mode_mismatch',
        'authority scope inventory requires the opt-in externalization mode',
      );
    }
    const rows = this.database.prepare(`
      SELECT flow_id FROM authenticated_session_authority_heads
      WHERE (? IS NULL OR flow_id > ?)
      ORDER BY flow_id LIMIT ?
    `).all(afterFlowId, afterFlowId, limit + 1);
    const flowIds = rows.slice(0, limit).map(row => {
      if (!UUID.test(row.flow_id ?? '')) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_identity_invalid',
          'authority scope inventory contains an invalid flow identity',
        );
      }
      return row.flow_id;
    });
    return {
      schema: AUTHENTICATED_SESSION_AUTHORITY_EXTERNALIZATION_SCOPE_PAGE_SCHEMA,
      flowIds,
      nextAfterFlowId: rows.length > limit ? flowIds.at(-1) : null,
    };
  }

  acknowledgeAuthenticatedSessionAuthorityExternalization({
    flowId,
    observedAuthorityAnchor,
    nowMs = Date.now(),
  } = {}) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_identity_invalid',
        'authority acknowledgement flow identity is invalid',
      );
    }
    let observed;
    try {
      observed = validateAuthenticatedSessionAuthorityAnchor(observedAuthorityAnchor);
    } catch (error) {
      throw new AttemptJournalError(
        error?.code ?? 'authenticated_session_authority_anchor_invalid',
        `observed authenticated-session authority anchor is invalid: ${error.message}`,
      );
    }
    if (observed.restoreAuthority.scope !== flowId) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_identity_invalid',
        'observed authority anchor differs from the acknowledged flow identity',
      );
    }
    if (!this.#authenticatedSessionAuthorityExternalizationRequired) {
      throw new AttemptJournalError(
        'authenticated_session_authority_externalization_mode_mismatch',
        'authority acknowledgement requires the opt-in externalization mode',
      );
    }
    const now = checkedCheckpointNowMs(nowMs);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(flowId);
      const verified = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
      if (!verified) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_not_found',
          'observed authenticated-session authority has no local journal head',
        );
      }
      const latest = verified.latest;
      const observedRevision = observed.restoreAuthority.authorityRevision;
      if (observedRevision < latest.authorityRevision) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_behind',
          'observed authenticated-session authority is behind the pending journal head',
        );
      }
      if (observedRevision > latest.authorityRevision + 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_gap',
          'observed authenticated-session authority skips the pending journal head',
        );
      }
      if (observedRevision > latest.authorityRevision) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_ahead',
          'observed authenticated-session authority is ahead of the pending journal head',
        );
      }
      const expectedLedger =
        this.#authenticatedSessionAuthorityOwnerGenerationLedger(verified.history);
      const observedHead = authenticatedSessionAuthorityHeadFromRestoreAuthority(
        observed.restoreAuthority,
      );
      const observedHeadSha256 = authenticatedSessionAuthorityHeadSha256(observedHead);
      if (canonicalJson(observed.restoreAuthority)
          !== canonicalJson(latest.restoreAuthority)
        || canonicalJson(observed.ownerGenerationLedger)
          !== canonicalJson(expectedLedger)
        || observedHeadSha256 !== latest.authorityHeadSha256
        || observedHead.restoreAuthoritySha256 !== latest.restoreAuthoritySha256
        || observedHead.scope !== flowId
        || observedHead.authorityRevision !== latest.authorityRevision) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_sibling',
          'observed authenticated-session authority is not the exact pending journal sibling',
        );
      }
      const authorityAnchorSha256 = authenticatedSessionAuthorityAnchorSha256(observed);
      if (authorityAnchorSha256
        !== verified.headRow.external_authority_anchor_sha256) {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_sibling',
          'observed authenticated-session authority predecessor is not the exact pending anchor',
        );
      }
      const storeIntentContext =
        this.#authenticatedSessionAuthorityStoreIntentContextInTransaction(
          flowId,
          latest.authorityRevision,
          verified.headRow.external_authority_anchor_sha256,
        );
      this.#assertAuthenticatedSessionAuthorityStoreFinalIntentForAcknowledgementInTransaction(
        flowId,
        storeIntentContext,
      );
      if (verified.headRow.externalization_status === 'externalized') {
        const head = this.#authenticatedSessionAuthorityHeadResult(verified);
        this.database.exec('COMMIT');
        return { acknowledged: false, head };
      }
      if (verified.headRow.externalization_status !== 'pending') {
        throw new AttemptJournalError(
          'authenticated_session_authority_externalization_state_invalid',
          'authenticated-session authority is not pending external acknowledgement',
        );
      }
      const durableNow = Math.max(
        now,
        verified.headRow.created_ms,
        verified.headRow.updated_ms,
      );
      const changed = this.database.prepare(`
        UPDATE authenticated_session_authority_heads
        SET externalization_status = 'externalized', externalized_ms = ?, updated_ms = ?
        WHERE flow_id = ? AND authority_revision = ?
          AND restore_authority_sha256 = ? AND authority_head_sha256 = ?
          AND externalization_status = 'pending'
          AND external_authority_head_sha256 = ?
          AND external_authority_anchor_sha256 = ?
          AND external_authority_revision = ? AND externalized_ms IS NULL
      `).run(
        durableNow,
        durableNow,
        flowId,
        latest.authorityRevision,
        latest.restoreAuthoritySha256,
        latest.authorityHeadSha256,
        latest.authorityHeadSha256,
        authorityAnchorSha256,
        latest.authorityRevision,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_cas_race',
          'authenticated-session authority changed before acknowledgement',
        );
      }
      const settled = this.#verifiedAuthenticatedSessionAuthorityInTransaction(flowId);
      const head = this.#authenticatedSessionAuthorityHeadResult(settled);
      this.database.exec('COMMIT');
      return { acknowledged: true, head };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  prepareAuthenticatedSessionAuthorityStoreIntent({
    flowId,
    actorContextSha256,
    authorityRevision,
    targetAuthorityAnchorSha256,
    operation,
    payload,
  } = {}) {
    if (!UUID.test(flowId ?? '') || !SHA256_HEX.test(actorContextSha256 ?? '')
      || !Number.isSafeInteger(authorityRevision) || authorityRevision < 1
      || authorityRevision > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY
      || !SHA256_HEX.test(targetAuthorityAnchorSha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent identity is invalid',
      );
    }
    const checkedPayload = checkedAuthenticatedSessionAuthorityStoreIntentPayload(
      operation,
      payload,
    );
    const createdMs = checkedCheckpointNowMs(Date.now());
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = this.#authenticatedSessionAuthorityStoreIntentContextInTransaction(
        flowId,
        authorityRevision,
        targetAuthorityAnchorSha256,
        { requirePending: true },
      );
      this.#assertAuthenticatedSessionAuthorityStoreIntentPayload(
        operation,
        checkedPayload.payload,
        context,
      );
      this.#authenticatedSessionAuthorityStoreIntentActorInTransaction(
        flowId,
        actorContextSha256,
      );
      const existing = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents
        WHERE flow_id = ? AND authority_revision = ? AND operation = ?
      `).get(flowId, authorityRevision, operation);
      if (existing) {
        const intent = this.#authenticatedSessionAuthorityStoreIntentFromRow(existing, context);
        if (intent.targetAuthorityAnchorSha256 !== targetAuthorityAnchorSha256
          || intent.actorContextSha256 !== actorContextSha256
          || intent.inputSha256 !== checkedPayload.inputSha256
          || canonicalJson(intent.payload) !== checkedPayload.payloadJson) {
          throw new AttemptJournalError(
            'authenticated_session_authority_store_intent_conflict',
            'authority store intent operation was already prepared with a different exact payload',
          );
        }
        this.database.exec('COMMIT');
        return intent;
      }
      this.#assertNoUnacknowledgedAuthenticatedSessionAuthorityStoreIntentInTransaction(
        flowId,
      );
      const countRow = this.database.prepare(`
        SELECT count(*) AS row_count FROM authenticated_session_authority_store_intents
        WHERE flow_id = ? AND authority_revision = ?
      `).get(flowId, authorityRevision);
      if (!Number.isSafeInteger(Number(countRow?.row_count))
        || Number(countRow.row_count)
          >= MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENTS_PER_REVISION) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_capacity',
          'authority store intent revision reached its fixed mutation capacity',
        );
      }
      const mutationId = randomUUID();
      this.database.prepare(`
        INSERT INTO authenticated_session_authority_store_intents(
          flow_id, actor_context_sha256, authority_revision, target_authority_anchor_sha256, operation,
          mutation_id, payload_json, input_sha256, phase, receipt_json,
          created_ms, applied_ms, acknowledged_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', NULL, ?, NULL, NULL)
      `).run(
        flowId,
        actorContextSha256,
        authorityRevision,
        targetAuthorityAnchorSha256,
        operation,
        mutationId,
        checkedPayload.payloadJson,
        checkedPayload.inputSha256,
        createdMs,
      );
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(flowId);
      const row = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents WHERE mutation_id = ?
      `).get(mutationId);
      const intent = this.#authenticatedSessionAuthorityStoreIntentFromRow(row, context);
      this.database.exec('COMMIT');
      return intent;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSessionAuthorityStoreIntents(flowId, authorityRevision) {
    if (!UUID.test(flowId ?? '')
      || !Number.isSafeInteger(authorityRevision) || authorityRevision < 1
      || authorityRevision > MAX_AUTHENTICATED_SESSION_AUTHORITY_HISTORY) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_intent_invalid',
        'authority store intent read identity is invalid',
      );
    }
    this.database.exec('BEGIN');
    try {
      const head = this.database.prepare(`
        SELECT external_authority_anchor_sha256 FROM authenticated_session_authority_heads
        WHERE flow_id = ? AND authority_revision = ?
      `).get(flowId, authorityRevision);
      if (!head || !SHA256_HEX.test(head.external_authority_anchor_sha256 ?? '')) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_detached',
          'authority store intent read has no exact externalized or pending J2 head',
        );
      }
      const context = this.#authenticatedSessionAuthorityStoreIntentContextInTransaction(
        flowId,
        authorityRevision,
        head.external_authority_anchor_sha256,
      );
      this.#authenticatedSessionAuthorityStoreIntentActorInTransaction(flowId);
      const rows = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents
        WHERE flow_id = ? AND authority_revision = ?
        ORDER BY CASE operation
          WHEN 'scope.enroll' THEN 1
          WHEN 'owner.allocate' THEN 2
          WHEN 'scope.advance' THEN 3
          ELSE 4
        END
      `).all(flowId, authorityRevision);
      if (rows.length > MAX_AUTHENTICATED_SESSION_AUTHORITY_STORE_INTENTS_PER_REVISION) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_intent_capacity',
          'authority store intent read exceeds its fixed revision capacity',
        );
      }
      const intents = Object.freeze(rows.map(row =>
        this.#authenticatedSessionAuthorityStoreIntentFromRow(row, context)));
      this.#authenticatedSessionAuthorityStoreIntentAggregateInTransaction(flowId);
      this.database.exec('COMMIT');
      return intents;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  recordAuthenticatedSessionAuthorityStoreReceipt({ mutationId, receipt } = {}) {
    if (!UUID.test(mutationId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_receipt_invalid',
        'authority store receipt mutation identity is invalid',
      );
    }
    const checkedReceipt = checkedAuthenticatedSessionAuthorityStoreIntentReceipt(receipt);
    const appliedMs = checkedCheckpointNowMs(Date.now());
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const row = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents WHERE mutation_id = ?
      `).get(mutationId);
      if (!row) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_not_found',
          'authority store receipt has no prepared journal intent',
        );
      }
      const context = this.#authenticatedSessionAuthorityStoreIntentContextInTransaction(
        row.flow_id,
        Number(row.authority_revision),
        row.target_authority_anchor_sha256,
      );
      this.#authenticatedSessionAuthorityStoreIntentActorInTransaction(row.flow_id);
      const intent = this.#authenticatedSessionAuthorityStoreIntentFromRow(row, context);
      if (checkedReceipt.receipt.mutationId !== intent.mutationId
        || checkedReceipt.receipt.operation !== intent.operation
        || checkedReceipt.receipt.inputSha256 !== intent.inputSha256) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_invalid',
          'authority store receipt identity is detached from its prepared intent',
        );
      }
      if (intent.receipt !== null) {
        if (canonicalJson(intent.receipt) !== checkedReceipt.receiptJson) {
          throw new AttemptJournalError(
            'authenticated_session_authority_store_receipt_conflict',
            'authority store intent already retains a different receipt',
          );
        }
        this.database.exec('COMMIT');
        return intent;
      }
      const changed = this.database.prepare(`
        UPDATE authenticated_session_authority_store_intents
        SET phase = 'applied', receipt_json = ?, applied_ms = ?
        WHERE mutation_id = ? AND phase = 'prepared' AND receipt_json IS NULL
      `).run(checkedReceipt.receiptJson, appliedMs, mutationId);
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_race',
          'authority store intent changed before receipt recording',
        );
      }
      const recorded = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents WHERE mutation_id = ?
      `).get(mutationId);
      const output = this.#authenticatedSessionAuthorityStoreIntentFromRow(recorded, context);
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(row.flow_id);
      this.database.exec('COMMIT');
      return output;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  acknowledgeAuthenticatedSessionAuthorityStoreReceipt({ mutationId } = {}) {
    if (!UUID.test(mutationId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_authority_store_receipt_invalid',
        'authority store receipt acknowledgement identity is invalid',
      );
    }
    const acknowledgedMs = checkedCheckpointNowMs(Date.now());
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const row = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents WHERE mutation_id = ?
      `).get(mutationId);
      if (!row) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_not_found',
          'authority store receipt acknowledgement has no journal intent',
        );
      }
      const context = this.#authenticatedSessionAuthorityStoreIntentContextInTransaction(
        row.flow_id,
        Number(row.authority_revision),
        row.target_authority_anchor_sha256,
      );
      this.#authenticatedSessionAuthorityStoreIntentActorInTransaction(row.flow_id);
      const intent = this.#authenticatedSessionAuthorityStoreIntentFromRow(row, context);
      if (intent.phase === 'prepared') {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_pending',
          'authority store receipt must be recorded before acknowledgement',
        );
      }
      if (intent.operation !== 'owner.allocate'
        && context.verified.headRow.externalization_status !== 'externalized') {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_pending',
          'enroll or advance receipt cannot be acknowledged before local J2 acknowledgement',
        );
      }
      if (intent.phase === 'acknowledged') {
        this.database.exec('COMMIT');
        return intent;
      }
      const changed = this.database.prepare(`
        UPDATE authenticated_session_authority_store_intents
        SET phase = 'acknowledged', acknowledged_ms = ?
        WHERE mutation_id = ? AND phase = 'applied'
      `).run(acknowledgedMs, mutationId);
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_authority_store_receipt_race',
          'authority store receipt changed before acknowledgement',
        );
      }
      const acknowledged = this.database.prepare(`
        SELECT * FROM authenticated_session_authority_store_intents WHERE mutation_id = ?
      `).get(mutationId);
      const output = this.#authenticatedSessionAuthorityStoreIntentFromRow(
        acknowledged,
        context,
      );
      this.#authenticatedSessionAuthorityExternalizationInputBytesInTransaction(row.flow_id);
      this.database.exec('COMMIT');
      return output;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  start(kind, initialPhase, inputSha256, initialDetail = {}) {
    const graph = kind === 'compile' ? COMPILE_TRANSITIONS
      : kind === 'settlement' ? SETTLEMENT_TRANSITIONS
        : kind === 'read' ? READ_TRANSITIONS
          : kind === 'interaction' ? INTERACTION_TRANSITIONS : null;
    if (!graph?.has(initialPhase)) throw new AttemptJournalError('initial_phase_invalid', `invalid ${kind} initial phase`);
    if (!/^[a-f0-9]{64}$/u.test(inputSha256)) throw new AttemptJournalError('input_hash_invalid', 'attempt input hash must be SHA-256 hex');
    const initialDetailJson = boundedPublicJson(initialDetail, 'initial attempt detail');
    const attemptId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare('INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?)')
        .run(attemptId, kind, initialPhase, inputSha256, now, now);
      this.database.prepare('INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(attemptId, 0, initialPhase, initialDetailJson, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return attemptId;
  }

  transition(attemptId, nextPhase, detail = {}) {
    const now = Date.now();
    const detailJson = boundedPublicJson(detail, 'attempt detail');
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const sourceJob = this.database.prepare(
        'SELECT job_id FROM settlement_bindings WHERE attempt_id = ?',
      ).get(attemptId);
      if (sourceJob) this.#assertGenericSourceActionMutationAllowed(sourceJob.job_id);
      const current = this.database.prepare('SELECT kind, phase FROM attempts WHERE attempt_id = ?').get(attemptId);
      if (!current) throw new AttemptJournalError('attempt_not_found', 'attempt does not exist');
      const r3Claim = this.database.prepare(`
        SELECT 1 AS present FROM r3_read_dispatch_claims WHERE attempt_id = ?
      `).get(attemptId);
      if (r3Claim) {
        throw new AttemptJournalError(
          'r3_read_dispatch_dedicated_transition_required',
          'R3 read dispatch claims may transition only through their dedicated lifecycle API',
        );
      }
      validateTransition(current.kind, current.phase, nextPhase);
      const ordinal = Number(this.database.prepare('SELECT coalesce(max(ordinal), -1) + 1 AS value FROM attempt_events WHERE attempt_id = ?').get(attemptId).value);
      this.database.prepare('INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(attemptId, ordinal, nextPhase, detailJson, now);
      if (nextPhase === 'dispatch_intent_durable') {
        appendChronologyEvent(this.database, {
          eventKind: 'mutation_intent_durable',
          referenceType: 'attempt',
          referenceId: attemptId,
          detailSha256: sha256(detailJson),
          createdMs: now,
        });
      }
      this.database.prepare('UPDATE attempts SET phase = ?, updated_ms = ? WHERE attempt_id = ?')
        .run(nextPhase, now, attemptId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  transitionApplicationSecurityDispatchIntent(attemptId, {
    jobId,
    detail,
    phaseIntent,
    brokerOperationValueFlowAttestation = null,
  } = {}) {
    const detailJson = boundedPublicJson(
      detail,
      'application security dispatch-intent detail',
    );
    const phaseIntentJson = boundedPhaseEvidenceJson(
      phaseIntent,
      'application security phase intent',
    );
    const phaseIntentSha256 = phaseIntent?.phaseIntentSha256;
    const brokerValueFlowSha256 =
      brokerOperationValueFlowAttestation?.attestationSha256 ?? null;
    const brokerValueFlowJson = brokerOperationValueFlowAttestation === null
      ? null : boundedPhaseEvidenceJson(
        brokerOperationValueFlowAttestation,
        'application broker operation value-flow attestation',
      );
    if (!SHA256_HEX.test(phaseIntentSha256 ?? '')
      || !new Set([
        'apc-application-security-phase-intent.v1',
        'apc-application-security-phase-intent.v2',
      ]).has(phaseIntent?.schema)
      || phaseIntent.status !== 'durable_pre_dispatch_security_bound'
      || phaseIntent.authorityValuesPresent !== false
      || phaseIntent.dispatchAuthority !== false
      || detail?.jobId !== jobId
      || detail?.applicationSecurityPhaseIntentSha256 !== phaseIntentSha256
      || (brokerOperationValueFlowAttestation === null
        ? Object.hasOwn(detail ?? {},
          'applicationBrokerOperationValueFlowAttestationSha256')
        : phaseIntent.schema !== 'apc-application-security-phase-intent.v1'
          || brokerOperationValueFlowAttestation.schema
            !== 'apc-application-broker-operation-value-flow-attestation.v1'
          || brokerOperationValueFlowAttestation.status
            !== 'signed_broker_erased_typed_operation_value_flow'
          || !SHA256_HEX.test(brokerValueFlowSha256 ?? '')
          || brokerOperationValueFlowAttestation.targetRequests !== 0
          || brokerOperationValueFlowAttestation.authority?.dispatchAuthority !== false
          || detail.applicationBrokerOperationValueFlowAttestationSha256
            !== brokerValueFlowSha256)) {
      throw new AttemptJournalError(
        'application_security_phase_evidence_invalid',
        'application security phase intent is malformed or detached from its attempt event',
      );
    }
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertGenericSourceActionMutationAllowed(jobId);
      const attempt = this.database.prepare(
        'SELECT kind, phase, input_sha256 FROM attempts WHERE attempt_id = ?',
      ).get(attemptId);
      const job = this.database.prepare(
        'SELECT phase FROM jobs WHERE job_id = ?',
      ).get(jobId);
      const binding = this.database.prepare(
        'SELECT * FROM settlement_bindings WHERE attempt_id = ?',
      ).get(attemptId);
      if (!attempt || attempt.kind !== 'settlement' || attempt.phase !== 'approved'
        || !job || job.phase !== 'approved' || !binding
        || binding.job_id !== jobId
        || binding.resolved_request_sha256 !== attempt.input_sha256
        || detail.effectKey !== binding.effect_key
        || detail.requestSha256 !== binding.resolved_request_sha256) {
        throw new AttemptJournalError(
          'application_security_phase_evidence_binding_invalid',
          'application security phase intent differs from its approved job and settlement binding',
        );
      }
      validateTransition('settlement', attempt.phase, 'dispatch_intent_durable');
      const ordinal = Number(this.database.prepare(
        'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM attempt_events WHERE attempt_id = ?',
      ).get(attemptId).value);
      this.database.prepare(`
        INSERT INTO application_security_phase_evidence(
          job_id, attempt_id, request_sha256, phase_intent_sha256,
          phase_intent_json, phase_settlement_sha256, phase_settlement_json,
          created_ms, settled_ms
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, NULL)
      `).run(
        jobId,
        attemptId,
        binding.resolved_request_sha256,
        phaseIntentSha256,
        phaseIntentJson,
        now,
      );
      if (brokerOperationValueFlowAttestation !== null) {
        this.database.prepare(`
          INSERT INTO application_broker_operation_value_flow_evidence(
            job_id, attempt_id, phase_intent_sha256, attestation_sha256,
            attestation_json, created_ms
          ) VALUES (?, ?, ?, ?, ?, ?)
        `).run(
          jobId,
          attemptId,
          phaseIntentSha256,
          brokerValueFlowSha256,
          brokerValueFlowJson,
          now,
        );
      }
      this.database.prepare(`
        INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'dispatch_intent_durable', ?, ?)
      `).run(attemptId, ordinal, detailJson, now);
      appendChronologyEvent(this.database, {
        eventKind: 'mutation_intent_durable',
        referenceType: 'attempt',
        referenceId: attemptId,
        detailSha256: sha256(detailJson),
        createdMs: now,
      });
      this.database.prepare(`
        UPDATE attempts SET phase = 'dispatch_intent_durable', updated_ms = ?
        WHERE attempt_id = ?
      `).run(now, attemptId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  startJob({ capabilityId, sessionScopeId, inputSha256, ownerGeneration, publicState = {} }) {
    if (!CAPABILITY_ID.test(capabilityId ?? '')) throw new AttemptJournalError('job_capability_invalid', 'job capability ID is invalid');
    if (!SHA256_HEX.test(inputSha256 ?? '')) throw new AttemptJournalError('input_hash_invalid', 'job input hash must be SHA-256 hex');
    for (const [field, value] of Object.entries({ sessionScopeId, ownerGeneration })) {
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 256) {
        throw new AttemptJournalError('job_identity_invalid', `${field} is invalid`);
      }
    }
    const publicJson = boundedPublicJson(publicState, 'job public state');
    const jobId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare('INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(jobId, 'compiling', capabilityId, sessionScopeId, inputSha256, ownerGeneration, publicJson, now, now);
      this.database.prepare('INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(jobId, 0, 'compiling', publicJson, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return jobId;
  }

  transitionJob(jobId, nextPhase, publicState = {}) {
    const publicJson = boundedPublicJson(publicState, 'job public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertGenericSourceActionMutationAllowed(jobId);
      const current = this.database.prepare('SELECT phase FROM jobs WHERE job_id = ?').get(jobId);
      if (!current) throw new AttemptJournalError('job_not_found', 'job does not exist');
      validateTransition('job', current.phase, nextPhase);
      const ordinal = Number(this.database.prepare('SELECT coalesce(max(ordinal), -1) + 1 AS value FROM job_events WHERE job_id = ?').get(jobId).value);
      this.database.prepare('INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(jobId, ordinal, nextPhase, publicJson, now);
      this.database.prepare('UPDATE jobs SET phase = ?, public_json = ?, updated_ms = ? WHERE job_id = ?')
        .run(nextPhase, publicJson, now, jobId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  bindSourceActionJob(jobId, binding) {
    if (!UUID.test(jobId ?? '')) {
      throw new AttemptJournalError('source_action_binding_invalid', 'source-action job ID is invalid');
    }
    const checked = checkedSourceActionBinding(binding);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertGenericSourceActionMutationAllowed(jobId);
      const job = this.database.prepare(
        'SELECT capability_id, input_sha256 FROM jobs WHERE job_id = ?',
      ).get(jobId);
      if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
      if (job.capability_id !== checked.capabilityId || job.input_sha256 !== checked.admissionSha256) {
        throw new AttemptJournalError('source_action_binding_invalid',
          'source-action binding differs from the exact durable job identity');
      }
      this.database.prepare(`
        INSERT INTO source_action_jobs(
          job_id, admission_sha256, capability_id, accepted_read_statuses_sha256, write_request_sha256,
          read_request_sha256, predicate_program_sha256, write_arguments_sha256,
          read_arguments_sha256, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        jobId, checked.admissionSha256, checked.capabilityId, checked.acceptedReadStatusesSha256,
        checked.writeRequestSha256,
        checked.readRequestSha256, checked.predicateProgramSha256, checked.writeArgumentsSha256,
        checked.readArgumentsSha256, Date.now(),
      );
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError('source_action_binding_reused',
          'source-action job binding is immutable and cannot be rebound');
      }
      throw error;
    }
    return this.readSourceActionJob(jobId);
  }

  readSourceActionJob(jobId) {
    if (!UUID.test(jobId ?? '')) {
      throw new AttemptJournalError('source_action_binding_invalid', 'source-action job ID is invalid');
    }
    const row = this.database.prepare('SELECT * FROM source_action_jobs WHERE job_id = ?').get(jobId);
    if (!row) return null;
    return {
      jobId: row.job_id,
      admissionSha256: row.admission_sha256,
      capabilityId: row.capability_id,
      acceptedReadStatusesSha256: row.accepted_read_statuses_sha256,
      writeRequestSha256: row.write_request_sha256,
      readRequestSha256: row.read_request_sha256,
      predicateProgramSha256: row.predicate_program_sha256,
      writeArgumentsSha256: row.write_arguments_sha256,
      readArgumentsSha256: row.read_arguments_sha256,
      createdMs: Number(row.created_ms),
    };
  }

  /** Control-only recovery. A process lease proves predecessor termination;
   * it grants no transport, credential, approval, or source-action authority. */
  recoverSourceSessionActionControl(lease) {
    const ownership = assertCoordinatorProcessLease(lease, this);
    const predecessors = new Set(ownership.recoverablePredecessorGenerations);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      assertCoordinatorProcessLease(lease, this);
      const candidates = this.database.prepare(`
        SELECT DISTINCT f.flow_id, f.phase, f.owner_generation, f.public_json
        FROM auth_flows f JOIN authenticated_session_operations o USING(flow_id)
        WHERE o.phase = 'in_progress'
          AND json_extract(o.public_json, '$.structuredAction.schema')
            = 'apc-structured-source-action-selection.v1'
        ORDER BY f.flow_id LIMIT 1025
      `).all();
      if (candidates.length > 1024) throw new AttemptJournalError(
        'source_session_action_recovery_limit', 'source-action recovery exceeds its bounded flow inventory',
      );
      const recovered = [];
      const nowMs = Date.now();
      for (const flow of candidates) {
        // Unregistered legacy owners and a currently owned flow are never
        // inferred dead from a socket, a timestamp, or a new manager object.
        if (!predecessors.has(flow.owner_generation)) continue;
        // A process lease is not capsule custody or an external authority
        // anchor. Even terminal checkpoint history stays on that protocol.
        if (this.database.prepare(`SELECT 1 FROM authenticated_session_checkpoints
          WHERE flow_id = ? LIMIT 1`).get(flow.flow_id)
          || this.database.prepare(`SELECT 1 FROM authenticated_session_authority_heads
            WHERE flow_id = ? LIMIT 1`).get(flow.flow_id)) continue;
        if (!new Set(['authenticated_warm', 'reauth_required', 'expired',
          'session_closed', 'failed', 'unsupported']).has(flow.phase)) continue;
        const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flow.flow_id);
        if (authorityMutation.verified) throw new AttemptJournalError(
          'source_session_action_recovery_custody_required', 'headed session recovery requires checkpoint custody',
        );
        const pending = this.database.prepare(`SELECT * FROM authenticated_session_operations
          WHERE flow_id = ? AND phase = 'in_progress'
            AND json_extract(public_json, '$.structuredAction.schema')
              = 'apc-structured-source-action-selection.v1'
          ORDER BY operation_id LIMIT 1025`).all(flow.flow_id);
        if (pending.length > 1024) throw new AttemptJournalError(
          'source_session_action_recovery_limit', 'source-action recovery exceeds its bounded operation inventory',
        );
        for (const row of pending) {
          const operation = authenticatedSessionOperationFromRow(row);
          const link = sourceSessionActionLinkFromRow(this.database.prepare(`
            SELECT * FROM authenticated_session_source_action_links
            WHERE flow_id = ? AND operation_id = ?`).get(flow.flow_id, operation.operationId));
          // A previous recovery can already have changed the flow's control
          // owner while the immutable operation keeps its original owner. Both
          // must be registered predecessors, and the original link must join.
          if (!predecessors.has(operation.ownerGeneration)
            || !UUID.test(operation.publicState?.sourceActionJobId ?? '')
            || link && (link.ownerGeneration !== operation.ownerGeneration
              || link.sessionGeneration !== operation.sessionGeneration
              || link.inputSha256 !== operation.inputSha256
              || link.jobId !== operation.publicState.sourceActionJobId)) {
            throw new AttemptJournalError('source_session_action_recovery_detached',
              'source-action recovery is detached from its registered original owner or reserved child');
          }
        }
        const previous = JSON.parse(flow.public_json);
        const nextPhase = flow.phase === 'authenticated_warm' ? 'reauth_required' : flow.phase;
        const publicState = {
          ...previous, status: nextPhase, reusable: false,
          ...(flow.phase === 'authenticated_warm' ? {
            reasonCode: 'auth_session_owner_lost', dispatched: false,
          } : {}),
          controlRecovery: 'coordinator_predecessor_terminated',
        };
        const publicJson = boundedPublicJson(publicState, 'source-action recovery flow state');
        this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flow.flow_id);
        const ordinal = Number(this.database.prepare(`SELECT coalesce(max(ordinal), -1) + 1 AS value
          FROM auth_flow_events WHERE flow_id = ?`).get(flow.flow_id).value);
        this.database.prepare(`INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
          VALUES (?, ?, ?, ?, ?)`).run(flow.flow_id, ordinal, nextPhase, publicJson, nowMs);
        const changed = this.database.prepare(`UPDATE auth_flows SET phase = ?, owner_generation = ?,
          public_json = ?, updated_ms = ? WHERE flow_id = ? AND phase = ? AND owner_generation = ?`)
          .run(nextPhase, ownership.ownerGeneration, publicJson, nowMs,
            flow.flow_id, flow.phase, flow.owner_generation);
        if (changed.changes !== 1) throw new AttemptJournalError(
          'source_session_action_recovery_race', 'source-action recovery flow changed before control takeover',
        );
        this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs });
        recovered.push(Object.freeze({ flowId: flow.flow_id, phase: nextPhase,
          previousOwnerGeneration: flow.owner_generation, ownerGeneration: ownership.ownerGeneration }));
      }
      assertCoordinatorProcessLease(lease, this);
      this.database.exec('COMMIT');
      return Object.freeze(recovered);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  listPendingSourceSessionActionControls(flowId) {
    if (!UUID.test(flowId ?? '')) throw new AttemptJournalError(
      'source_session_action_link_identity_invalid', 'source-session flow identity is invalid',
    );
    // Only identifiers are materialized here. The native source context and
    // typed recovery cut subsequently validate the complete immutable join.
    const rows = this.database.prepare(`
      SELECT link.operation_id FROM authenticated_session_source_action_links AS link
      JOIN authenticated_session_operations AS operation
        ON operation.flow_id = link.flow_id AND operation.operation_id = link.operation_id
      WHERE link.flow_id = ? AND operation.phase = 'in_progress'
      ORDER BY link.operation_id LIMIT ${AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS + 1}
    `).all(flowId);
    if (rows.length > AUTHENTICATED_SESSION_AUTHORITY_MAX_OPERATIONS) throw new AttemptJournalError(
      'source_session_action_recovery_limit', 'source-action control inventory exceeds its fixed bound',
    );
    return Object.freeze(rows.map(row => {
      if (!UUID.test(row.operation_id ?? '')) throw new AttemptJournalError(
        'source_session_action_recovery_detached', 'source-action control has an invalid operation identity',
      );
      return row.operation_id;
    }));
  }

  readSourceSessionActionLink(flowId, operationId) {
    if (!UUID.test(flowId ?? '') || !UUID.test(operationId ?? '')) {
      throw new AttemptJournalError('source_session_action_link_identity_invalid',
        'source-session action link identity is invalid');
    }
    return sourceSessionActionLinkFromRow(this.database.prepare(`
      SELECT * FROM authenticated_session_source_action_links
      WHERE flow_id = ? AND operation_id = ?
    `).get(flowId, operationId));
  }

  readSourceSessionActionLinkForJob(jobId) {
    if (!UUID.test(jobId ?? '')) {
      throw new AttemptJournalError('source_session_action_link_identity_invalid',
        'source-session action job ID is invalid');
    }
    return sourceSessionActionLinkFromRow(this.database.prepare(`
      SELECT * FROM authenticated_session_source_action_links WHERE job_id = ?
    `).get(jobId));
  }

  #assertGenericSourceActionMutationAllowed(jobId) {
    if (this.database.prepare(`
      SELECT 1 FROM authenticated_session_source_action_links AS link
      JOIN authenticated_session_authority_heads AS head ON head.flow_id = link.flow_id
      WHERE link.job_id = ? LIMIT 1
    `).get(jobId)) {
      throw new AttemptJournalError('source_session_action_dedicated_mutation_required',
        'headed source-session children require a typed atomic authority mutation');
    }
  }

  #assertSourceSessionChildTerminalInTransaction(flowId, operationId) {
    const child = this.database.prepare(`
      SELECT job.phase FROM authenticated_session_source_action_links AS link
      LEFT JOIN jobs AS job ON job.job_id = link.job_id
      WHERE link.flow_id = ? AND link.operation_id = ?
    `).get(flowId, operationId);
    if (child && !['postcondition_observed', 'unknown_outcome', 'expired',
      'reauth_required', 'failed', 'unsupported'].includes(child.phase)) {
      throw new AttemptJournalError('source_session_action_child_in_progress',
        'source-session parent cannot settle or erase its claim before its child is terminal');
    }
  }

  #sourceSessionActionMutationInTransaction(jobId, ownerGeneration, { control = false } = {}) {
    if (!UUID.test(jobId ?? '') || typeof ownerGeneration !== 'string'
      || ownerGeneration.length === 0 || Buffer.byteLength(ownerGeneration, 'utf8') > 256) {
      throw new AttemptJournalError('source_session_action_mutation_invalid',
        'source-session action mutation identity is invalid');
    }
    const link = this.database.prepare(
      'SELECT * FROM authenticated_session_source_action_links WHERE job_id = ?',
    ).get(jobId);
    if (!link) throw new AttemptJournalError('source_session_action_link_missing',
      'source-session action requires its exact durable link');
    const prepared = this.#prepareAuthenticatedSessionAuthorityMutation(link.flow_id);
    const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?').get(link.flow_id);
    const operation = this.database.prepare(`
      SELECT * FROM authenticated_session_operations WHERE flow_id = ? AND operation_id = ?
    `).get(link.flow_id, link.operation_id);
    const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(jobId);
    const source = this.database.prepare('SELECT * FROM source_action_jobs WHERE job_id = ?').get(jobId);
    if (!flow || !operation || !job || !source || operation.phase !== 'in_progress'
      || flow.owner_generation !== ownerGeneration
      || operation.owner_generation !== link.owner_generation
      || operation.session_generation !== link.session_generation
      || operation.input_sha256 !== link.input_sha256
      || job.owner_generation !== link.owner_generation
      || job.session_scope_id !== link.session_scope_id
      || job.capability_id !== link.capability_id || source.capability_id !== link.capability_id
      || job.input_sha256 !== link.admission_sha256 || source.admission_sha256 !== link.admission_sha256
      || (!control && (flow.phase !== 'authenticated_warm' || link.owner_generation !== ownerGeneration))) {
      throw new AttemptJournalError('source_session_action_mutation_conflict',
        'source-session action mutation differs from its current owner and immutable link');
    }
    const publicFlow = JSON.parse(flow.public_json);
    const publicOperation = authenticatedSessionOperationFromRow(operation).publicState;
    if (publicOperation?.sourceActionJobId !== jobId
      || (!control && (publicFlow.sessionGeneration !== link.session_generation
        || publicFlow.reusable !== true || publicFlow.readbackOnly === true))) {
      throw new AttemptJournalError('source_session_action_mutation_conflict',
        'source-session action mutation is detached from its reserved child or warm generation');
    }
    return { prepared, link, job, source: sourceActionBindingFromRow(source) };
  }

  #appendSourceActionJobInTransaction(jobId, phase, publicState, now) {
    const json = boundedPublicJson(publicState, 'source-session action job state');
    const job = this.database.prepare('SELECT phase FROM jobs WHERE job_id = ?').get(jobId);
    if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
    validateTransition('job', job.phase, phase);
    const ordinal = Number(this.database.prepare(
      'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM job_events WHERE job_id = ?',
    ).get(jobId).value);
    this.database.prepare(`INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms)
      VALUES (?, ?, ?, ?, ?)`).run(jobId, ordinal, phase, json, now);
    this.database.prepare('UPDATE jobs SET phase = ?, public_json = ?, updated_ms = ? WHERE job_id = ?')
      .run(phase, json, now, jobId);
    return JSON.parse(json);
  }

  #appendSourceActionAttemptInTransaction(attemptId, phase, detail, now) {
    const json = boundedPublicJson(detail, 'source-session action attempt detail');
    const attempt = this.database.prepare('SELECT kind, phase FROM attempts WHERE attempt_id = ?').get(attemptId);
    if (!attempt || attempt.kind !== 'settlement') throw new AttemptJournalError(
      'source_action_settlement_binding_invalid', 'source action attempt is not a settlement');
    validateTransition('settlement', attempt.phase, phase);
    const ordinal = Number(this.database.prepare(
      'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM attempt_events WHERE attempt_id = ?',
    ).get(attemptId).value);
    this.database.prepare(`INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms)
      VALUES (?, ?, ?, ?, ?)`).run(attemptId, ordinal, phase, json, now);
    this.database.prepare('UPDATE attempts SET phase = ?, updated_ms = ? WHERE attempt_id = ?')
      .run(phase, now, attemptId);
  }

  #sourceSessionApprovalInTransaction(context) {
    const rows = this.database.prepare(`SELECT detail_json FROM job_events
      WHERE job_id = ? AND phase = 'approval_required' ORDER BY ordinal LIMIT 2`).all(context.link.job_id);
    if (rows.length !== 1) throw new AttemptJournalError('source_session_action_approval_invalid',
      'source-session action requires exactly one original approval boundary');
    return checkedSourceSessionApproval(JSON.parse(rows[0].detail_json), context.source, context.link.job_id);
  }

  approveSourceSessionActionJob(input = {}) {
    const top = sourceActionSnapshot(input, 'source-session action approval').value;
    if (!exactSourceActionKeys(top, ['jobId', 'expectedOwnerGeneration', 'expectedApprovalChallengeSha256'])
      || !SHA256_HEX.test(top.expectedApprovalChallengeSha256 ?? '')) {
      throw new AttemptJournalError('source_session_action_approval_invalid', 'source-session action approval is invalid');
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = this.#sourceSessionActionMutationInTransaction(top.jobId, top.expectedOwnerGeneration);
      const approval = this.#sourceSessionApprovalInTransaction(context);
      const now = Date.now();
      if (context.job.phase !== 'approval_required'
        || approval.approval.challenge !== top.expectedApprovalChallengeSha256
        || now >= approval.approval.expiresMs) throw new AttemptJournalError(
        'source_session_action_approval_conflict', 'source-session approval is expired or differs from its durable challenge');
      const result = this.#appendSourceActionJobInTransaction(top.jobId, 'approved',
        sourceSessionActionStatus(context.job, 'approved', {
          approvalChallenge: top.expectedApprovalChallengeSha256, dispatched: false,
        }), now);
      this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared, { nowMs: now });
      this.database.exec('COMMIT');
      return result;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  expireSourceSessionActionJob(input = {}) {
    const top = sourceActionSnapshot(input, 'source-session action expiry').value;
    if (!exactSourceActionKeys(top, ['jobId', 'expectedOwnerGeneration', 'expectedExpiresMs'])
      || !Number.isSafeInteger(top.expectedExpiresMs)) throw new AttemptJournalError(
      'source_session_action_expiry_invalid', 'source-session expiry is invalid');
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = this.#sourceSessionActionMutationInTransaction(top.jobId, top.expectedOwnerGeneration);
      const approval = this.#sourceSessionApprovalInTransaction(context);
      const now = Date.now();
      if (!['approval_required', 'approved'].includes(context.job.phase)
        || approval.approval.expiresMs !== top.expectedExpiresMs || now < top.expectedExpiresMs) {
        throw new AttemptJournalError('source_session_action_expiry_conflict',
          'source-session expiry differs from its durable deadline or phase');
      }
      if (context.job.phase === 'approved') this.#appendSourceActionJobInTransaction(top.jobId,
        'approval_required', sourceSessionActionStatus(context.job, 'approval_required', { dispatched: false }), now);
      const result = this.#appendSourceActionJobInTransaction(top.jobId, 'expired',
        sourceSessionActionStatus(context.job, 'expired', { dispatched: false }), now);
      this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared, { nowMs: now });
      this.database.exec('COMMIT');
      return result;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  beginSourceSessionActionVerification(input = {}) {
    const top = sourceActionSnapshot(input, 'source-session action verification').value;
    const mutation = top.mutation;
    if (!exactSourceActionKeys(top, ['jobId', 'attemptId', 'expectedOwnerGeneration', 'mutation'])
      || !UUID.test(top.attemptId ?? '')
      || !exactSourceActionKeys(mutation, ['transport', 'status', 'responseSha256', 'responseBytes', 'redirected'])
      || (mutation.transport === 'unknown'
        ? mutation.status !== null || mutation.responseSha256 !== null
          || mutation.responseBytes !== null || mutation.redirected !== null
        : mutation.transport !== 'response_received' || !Number.isInteger(mutation.status)
          || mutation.status < 100 || mutation.status > 599 || !SHA256_HEX.test(mutation.responseSha256 ?? '')
          || !Number.isSafeInteger(mutation.responseBytes) || mutation.responseBytes < 0
          || typeof mutation.redirected !== 'boolean')) {
      throw new AttemptJournalError('source_session_action_verification_invalid',
        'source-session action verification metadata is invalid');
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = this.#sourceSessionActionMutationInTransaction(top.jobId, top.expectedOwnerGeneration);
      const binding = this.database.prepare('SELECT * FROM settlement_bindings WHERE attempt_id = ?').get(top.attemptId);
      const attempt = this.database.prepare('SELECT phase FROM attempts WHERE attempt_id = ?').get(top.attemptId);
      if (context.job.phase !== 'dispatching' || attempt?.phase !== 'dispatching'
        || binding?.job_id !== top.jobId || binding.resolved_request_sha256 !== context.source.writeRequestSha256) {
        throw new AttemptJournalError('source_session_action_verification_conflict',
          'source-session verification requires its exact dispatching job and attempt');
      }
      const now = Date.now();
      this.#appendSourceActionAttemptInTransaction(top.attemptId, 'verifying', { jobId: top.jobId, mutation }, now);
      const result = this.#appendSourceActionJobInTransaction(top.jobId, 'verifying',
        sourceSessionActionStatus(context.job, 'verifying', { attemptId: top.attemptId, dispatched: true, mutation }), now);
      this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared, { nowMs: now });
      this.database.exec('COMMIT');
      return result;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  prepareSourceSessionActionJob(input = {}) {
    return this.#prepareSourceSessionActionJob(input, false);
  }

  prepareSourceSessionActionApproval(input = {}) {
    return this.#prepareSourceSessionActionJob(input, true);
  }

  #prepareSourceSessionActionJob(input, withApproval) {
    const top = sourceActionSnapshot(input, 'source-session action preparation').value;
    const keys = [
      'capabilityId', 'flowId', 'inputSha256', 'operationId', 'ownerGeneration',
      withApproval ? 'approvalState' : 'publicState', 'sessionGeneration', 'sessionScopeId', 'sourceBinding',
    ];
    if (!exactSourceActionKeys(top, keys)
      || !UUID.test(top.flowId ?? '') || !UUID.test(top.operationId ?? '')
      || !Number.isSafeInteger(top.sessionGeneration) || top.sessionGeneration < 1
      || !CAPABILITY_ID.test(top.capabilityId ?? '') || !SHA256_HEX.test(top.inputSha256 ?? '')
      || ![top.ownerGeneration, top.sessionScopeId].every(value => typeof value === 'string'
        && value.length > 0 && Buffer.byteLength(value, 'utf8') <= 256)
      || !withApproval && (!exactSourceActionKeys(top.publicState, ['kind', 'status'])
        || top.publicState.kind !== 'source_action' || top.publicState.status !== 'compiling')) {
      throw new AttemptJournalError('source_session_action_prepare_invalid',
        'source-session action preparation is invalid');
    }
    const source = checkedSourceActionBinding(top.sourceBinding, {
      code: 'source_session_action_prepare_invalid', field: 'source-session source binding',
    });
    if (source.capabilityId !== top.capabilityId) {
      throw new AttemptJournalError('source_session_action_prepare_invalid',
        'source-session source binding capability differs from its job capability');
    }
    const jobPublicJson = boundedPublicJson(withApproval ? { kind: 'source_action', status: 'compiling' }
      : top.publicState, 'source-session action job public state');
    let output;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(top.flowId);
      if (!withApproval && authorityMutation.verified !== null) {
        throw new AttemptJournalError('source_session_action_dedicated_mutation_required',
          'headed source-session preparation must atomically include its approval boundary');
      }
      const operation = this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(top.flowId, top.operationId);
      const flow = this.database.prepare(`
        SELECT phase, owner_generation, public_json FROM auth_flows WHERE flow_id = ?
      `).get(top.flowId);
      if (!operation || !flow || operation.phase !== 'in_progress'
        || Number(operation.session_generation) !== top.sessionGeneration
        || operation.owner_generation !== top.ownerGeneration
        || operation.input_sha256 !== top.inputSha256
        || flow.phase !== 'authenticated_warm' || flow.owner_generation !== top.ownerGeneration) {
        throw new AttemptJournalError('source_session_action_prepare_conflict',
          'source-session action differs from its current durable warm operation');
      }
      let operationPublic;
      let flowPublic;
      try {
        operationPublic = authenticatedSessionOperationFromRow(operation).publicState;
        flowPublic = JSON.parse(flow.public_json);
      } catch {
        throw new AttemptJournalError('source_session_action_prepare_conflict',
          'source-session action durable public state is invalid');
      }
      let structuredAction;
      try {
        structuredAction = validateStructuredSourceActionSelectionBinding(
          operationPublic.structuredAction,
        );
      } catch {
        throw new AttemptJournalError('source_session_action_prepare_conflict',
          'source-session action has no exact durable structured-action binding');
      }
      const reservedJobId = operationPublic.sourceActionJobId;
      if (withApproval) {
        checkedSourceSessionApproval(top.approvalState, source, reservedJobId);
        if (Date.now() >= top.approvalState.approval.expiresMs) throw new AttemptJournalError(
          'source_session_action_approval_conflict', 'source-session preparation approval already expired');
      }
      if (!UUID.test(reservedJobId ?? '')
        || operationPublic.sessionGeneration !== top.sessionGeneration
        || flowPublic?.sessionGeneration !== top.sessionGeneration
        || flowPublic?.reusable !== true || flowPublic?.readbackOnly === true) {
        throw new AttemptJournalError('source_session_action_prepare_conflict',
          'source-session action is not bound to the current reusable warm generation');
      }
      if (structuredAction.writeArgumentsSha256 !== source.writeArgumentsSha256
        || structuredAction.readArgumentsSha256 !== source.readArgumentsSha256
        || sha256(canonicalJson(structuredAction.acceptedReadStatuses))
          !== source.acceptedReadStatusesSha256) {
        throw new AttemptJournalError('source_session_action_prepare_conflict',
          'source-session action selection differs from its exact durable source binding');
      }
      const existing = this.database.prepare(`
        SELECT * FROM authenticated_session_source_action_links
        WHERE flow_id = ? AND operation_id = ?
      `).get(top.flowId, top.operationId);
      if (existing) {
        const link = sourceSessionActionLinkFromRow(existing);
        const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(link.jobId);
        const existingSource = this.database.prepare(
          'SELECT * FROM source_action_jobs WHERE job_id = ?',
        ).get(link.jobId);
        if (!job || !existingSource || link.jobId !== reservedJobId
          || link.sessionGeneration !== top.sessionGeneration
          || link.ownerGeneration !== top.ownerGeneration
          || link.inputSha256 !== top.inputSha256
          || link.sessionScopeId !== top.sessionScopeId
          || link.capabilityId !== top.capabilityId
          || link.admissionSha256 !== source.admissionSha256
          || job.capability_id !== top.capabilityId
          || job.session_scope_id !== top.sessionScopeId
          || job.owner_generation !== top.ownerGeneration
          || job.input_sha256 !== source.admissionSha256
          || canonicalJson(sourceActionBindingFromRow(existingSource)) !== canonicalJson(source)) {
          throw new AttemptJournalError('source_session_action_link_mismatch',
            'existing source-session action link differs from its exact durable source job');
        }
        this.database.exec('COMMIT');
        return {
          created: false,
          link,
          job: this.readJob(link.jobId),
        };
      }
      const preexistingJob = this.database.prepare('SELECT job_id FROM jobs WHERE job_id = ?')
        .get(reservedJobId);
      if (preexistingJob) {
        throw new AttemptJournalError('source_session_action_link_mismatch',
          'source-session action reserved job identity is already in use');
      }
      const now = Date.now();
      this.database.prepare('INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(reservedJobId, 'compiling', top.capabilityId, top.sessionScopeId,
          source.admissionSha256, top.ownerGeneration, jobPublicJson, now, now);
      this.database.prepare(`
        INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, 0, 'compiling', ?, ?)
      `).run(reservedJobId, jobPublicJson, now);
      this.database.prepare(`
        INSERT INTO source_action_jobs(
          job_id, admission_sha256, capability_id, accepted_read_statuses_sha256,
          write_request_sha256, read_request_sha256, predicate_program_sha256,
          write_arguments_sha256, read_arguments_sha256, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        reservedJobId, source.admissionSha256, source.capabilityId,
        source.acceptedReadStatusesSha256, source.writeRequestSha256,
        source.readRequestSha256, source.predicateProgramSha256,
        source.writeArgumentsSha256, source.readArgumentsSha256, now,
      );
      this.database.prepare(`
        INSERT INTO authenticated_session_source_action_links(
          flow_id, operation_id, session_generation, owner_generation, input_sha256,
          session_scope_id, job_id, capability_id, admission_sha256, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        top.flowId, top.operationId, top.sessionGeneration, top.ownerGeneration,
        top.inputSha256, top.sessionScopeId, reservedJobId, top.capabilityId,
        source.admissionSha256, now,
      );
      if (withApproval) this.#appendSourceActionJobInTransaction(
        reservedJobId, 'approval_required', top.approvalState, now,
      );
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      output = {
        created: true,
        link: this.readSourceSessionActionLink(top.flowId, top.operationId),
        job: this.readJob(reservedJobId),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return output;
  }

  reserveSourceActionDispatch(input = {}) {
    return this.#reserveSourceActionDispatch(input, false);
  }

  reserveSourceSessionActionDispatch(input = {}) {
    return this.#reserveSourceActionDispatch(input, true);
  }

  #reserveSourceActionDispatch(input, sourceSession) {
    const top = sourceActionSnapshot(input, 'source-action dispatch reservation').value;
    const keys = [
      'admissionSha256', 'approvalSha256', 'capabilityId', 'effectKey',
      'expectedApprovalChallengeSha256', 'expectedOwnerGeneration', 'jobId',
      'operationId', 'requestSha256', 'sessionScopeId',
    ];
    if (!exactSourceActionKeys(top, keys) || !UUID.test(top.jobId ?? '')
      || !CAPABILITY_ID.test(top.capabilityId ?? '')
      || ![top.admissionSha256, top.approvalSha256, top.expectedApprovalChallengeSha256,
        top.requestSha256].every(value => SHA256_HEX.test(value ?? ''))
      || ![top.expectedOwnerGeneration, top.sessionScopeId, top.operationId, top.effectKey]
        .every(value => typeof value === 'string' && value.length > 0
          && Buffer.byteLength(value, 'utf8') <= 256)) {
      throw new AttemptJournalError('source_action_dispatch_reservation_invalid',
        'source-action dispatch reservation is invalid');
    }
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = sourceSession
        ? this.#sourceSessionActionMutationInTransaction(top.jobId, top.expectedOwnerGeneration) : null;
      if (!sourceSession) this.#assertGenericSourceActionMutationAllowed(top.jobId);
      if (context) {
        const approval = this.#sourceSessionApprovalInTransaction(context);
        if (approval.approval.challenge !== top.expectedApprovalChallengeSha256
          || now >= approval.approval.expiresMs) throw new AttemptJournalError(
          'source_session_action_approval_conflict', 'source-session dispatch approval is expired or detached');
      }
      const job = this.database.prepare(`
        SELECT phase, capability_id, input_sha256, owner_generation, session_scope_id, public_json
        FROM jobs WHERE job_id = ?
      `).get(top.jobId);
      const source = this.database.prepare(
        'SELECT * FROM source_action_jobs WHERE job_id = ?',
      ).get(top.jobId);
      const existing = this.database.prepare(
        'SELECT attempt_id FROM settlement_bindings WHERE job_id = ? LIMIT 1',
      ).get(top.jobId);
      if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
      let publicState;
      try { publicState = JSON.parse(job.public_json); } catch {
        throw new AttemptJournalError('source_action_dispatch_reservation_invalid',
          'source-action approved job public state is invalid');
      }
      const approvedKeys = [
        'approvalChallenge', 'automaticRedispatch', 'capabilityId', 'dispatched',
        'jobId', 'kind', 'schema', 'status',
      ];
      if (job.phase !== 'approved' || job.capability_id !== top.capabilityId
        || job.input_sha256 !== top.admissionSha256
        || job.owner_generation !== top.expectedOwnerGeneration
        || job.session_scope_id !== top.sessionScopeId
        || !source || source.admission_sha256 !== top.admissionSha256
        || source.capability_id !== top.capabilityId
        || source.write_request_sha256 !== top.requestSha256
        || existing
        || !exactSourceActionKeys(publicState, approvedKeys)
        || publicState.schema !== 'apc-source-action-status.v1'
        || publicState.kind !== 'source_action'
        || publicState.jobId !== top.jobId
        || publicState.capabilityId !== top.capabilityId
        || publicState.status !== 'approved'
        || publicState.dispatched !== false
        || publicState.automaticRedispatch !== false
        || publicState.approvalChallenge !== top.expectedApprovalChallengeSha256) {
        throw new AttemptJournalError('source_action_dispatch_reservation_conflict',
          'source-action dispatch differs from its exact approved durable state');
      }
      const attemptId = randomUUID();
      const detail = {
        schema: 'apc-source-action-dispatch-reservation.v1', jobId: top.jobId,
        capabilityId: top.capabilityId, admissionSha256: top.admissionSha256,
        requestSha256: top.requestSha256, approvalSha256: top.approvalSha256,
        sessionScopeId: top.sessionScopeId, operationId: top.operationId,
        effectKey: top.effectKey, automaticRedispatch: false,
      };
      const detailJson = boundedPublicJson(detail, 'source-action dispatch reservation');
      this.database.prepare('INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?)')
        .run(attemptId, 'settlement', 'planned', top.requestSha256, now, now);
      this.database.prepare(`
        INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, 0, 'planned', ?, ?)
      `).run(attemptId, detailJson, now);
      this.database.prepare(`
        INSERT INTO settlement_bindings(
          attempt_id, job_id, capability_id, operation_id, effect_key,
          resolved_request_sha256, approval_sha256, session_scope_id, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        attemptId, top.jobId, top.capabilityId, top.operationId, top.effectKey,
        top.requestSha256, top.approvalSha256, top.sessionScopeId, now,
      );
      for (const [ordinal, phase] of [[1, 'approved'], [2, 'dispatch_intent_durable']]) {
        validateTransition('settlement', ordinal === 1 ? 'planned' : 'approved', phase);
        this.database.prepare(`
          INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms)
          VALUES (?, ?, ?, ?, ?)
        `).run(attemptId, ordinal, phase, detailJson, now);
      }
      this.database.prepare(`
        UPDATE attempts SET phase = 'dispatch_intent_durable', updated_ms = ?
        WHERE attempt_id = ? AND phase = 'planned'
      `).run(now, attemptId);
      validateTransition('job', 'approved', 'dispatch_intent_durable');
      const jobDetail = boundedPublicJson({
        schema: 'apc-source-action-status.v1', kind: 'source_action', jobId: top.jobId,
        capabilityId: top.capabilityId, status: 'dispatch_intent_durable', attemptId,
        admissionSha256: top.admissionSha256, dispatched: false, automaticRedispatch: false,
      }, 'source-action dispatch intent');
      const jobOrdinal = Number(this.database.prepare(
        'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM job_events WHERE job_id = ?',
      ).get(top.jobId).value);
      this.database.prepare(`
        INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'dispatch_intent_durable', ?, ?)
      `).run(top.jobId, jobOrdinal, jobDetail, now);
      const updated = this.database.prepare(`
        UPDATE jobs SET phase = 'dispatch_intent_durable', public_json = ?, updated_ms = ?
        WHERE job_id = ? AND phase = 'approved' AND owner_generation = ?
      `).run(jobDetail, now, top.jobId, top.expectedOwnerGeneration);
      if (updated.changes !== 1) {
        throw new AttemptJournalError('source_action_dispatch_reservation_conflict',
          'source-action job changed before durable dispatch intent');
      }
      if (context) {
        this.#appendSourceActionAttemptInTransaction(attemptId, 'dispatching', { jobId: top.jobId }, now);
        this.#appendSourceActionJobInTransaction(top.jobId, 'dispatching', sourceSessionActionStatus({
          job_id: top.jobId, capability_id: top.capabilityId,
        }, 'dispatching', { attemptId, dispatched: true }), now);
        this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared, { nowMs: now });
      }
      this.database.exec('COMMIT');
      return attemptId;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  commitSourceActionSettlement(input = {}) {
    const top = sourceActionSnapshot(input, 'source-action settlement input').value;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertGenericSourceActionMutationAllowed(top.jobId);
      const receipt = this.#commitSourceActionSettlementInTransaction(top);
      this.database.exec('COMMIT');
      return receipt;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  commitSourceSessionActionSettlement(input = {}) {
    const inputValue = sourceActionSnapshot(input, 'source-session action settlement input').value;
    if (!exactSourceActionKeys(inputValue, ['attemptId', 'jobId', 'postconditionObserved', 'receipt',
      'controlOwnerGeneration'])) throw new AttemptJournalError('source_action_settlement_invalid',
      'source-session action settlement input is invalid');
    const { controlOwnerGeneration, ...top } = inputValue;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const context = this.#sourceSessionActionMutationInTransaction(top.jobId, controlOwnerGeneration);
      const receipt = this.#commitSourceActionSettlementInTransaction(top);
      this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared);
      this.database.exec('COMMIT');
      return receipt;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  recoverSourceSessionActionJob(input = {}) {
    const top = sourceActionSnapshot(input, 'source-session action recovery').value;
    if (!exactSourceActionKeys(top, ['jobId', 'controlOwnerGeneration', 'receipt'])) {
      throw new AttemptJournalError('source_session_action_recovery_invalid',
        'source-session action recovery input is invalid');
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      // Control ownership may move after a process is lost. The child owner and
      // original outer link remain immutable; recovery grants no transport.
      const context = this.#sourceSessionActionMutationInTransaction(top.jobId,
        top.controlOwnerGeneration, { control: true });
      const bindings = this.database.prepare(
        'SELECT * FROM settlement_bindings WHERE job_id = ? LIMIT 2',
      ).all(top.jobId);
      const now = Date.now();
      let result;
      if (['compiling', 'approval_required', 'approved'].includes(context.job.phase)) {
        if (bindings.length !== 0 || top.receipt !== null) throw new AttemptJournalError(
          'source_session_action_recovery_invalid', 'pre-intent recovery must not carry a settlement or dispatch claim');
        result = this.#appendSourceActionJobInTransaction(top.jobId, 'reauth_required',
          sourceSessionActionStatus(context.job, 'reauth_required', {
            reasonCode: 'source_owner_lost', dispatched: false,
          }), now);
      } else {
        if (!['dispatch_intent_durable', 'dispatching', 'verifying'].includes(context.job.phase)
          || bindings.length !== 1 || top.receipt?.reasonCode !== 'source_owner_lost'
          || top.receipt?.status !== 'unknown_outcome' || top.receipt?.beforeRead !== null
          || top.receipt?.afterRead !== null || top.receipt?.mutation?.transport !== 'unknown') {
          throw new AttemptJournalError('source_session_action_recovery_invalid',
            'post-intent recovery requires exactly one uncertain owner-loss settlement');
        }
        const attemptId = bindings[0].attempt_id;
        const attempt = this.database.prepare('SELECT kind, phase FROM attempts WHERE attempt_id = ?').get(attemptId);
        if (!attempt || attempt.kind !== 'settlement' || attempt.phase !== context.job.phase) {
          throw new AttemptJournalError('source_session_action_recovery_invalid',
            'source-session recovery job and attempt are detached');
        }
        if (attempt.phase !== 'verifying') this.#appendSourceActionAttemptInTransaction(attemptId,
          'verifying', { jobId: top.jobId, reasonCode: 'source_owner_lost' }, now);
        if (context.job.phase !== 'verifying') this.#appendSourceActionJobInTransaction(top.jobId,
          'verifying', sourceSessionActionStatus(context.job, 'verifying', {
            dispatched: true, reasonCode: 'source_owner_lost',
          }), now);
        result = this.#commitSourceActionSettlementInTransaction({
          jobId: top.jobId, attemptId, receipt: top.receipt, postconditionObserved: false,
        });
      }
      this.#finalizeAuthenticatedSessionAuthorityMutation(context.prepared);
      this.database.exec('COMMIT');
      return result;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  #commitSourceActionSettlementInTransaction(input) {
    const top = sourceActionSnapshot(input, 'source-action settlement input').value;
    if (!exactSourceActionKeys(top, ['attemptId', 'jobId', 'postconditionObserved', 'receipt'])
      || !UUID.test(top.jobId ?? '') || !UUID.test(top.attemptId ?? '')
      || typeof top.postconditionObserved !== 'boolean') {
      throw new AttemptJournalError('source_action_settlement_invalid',
        'source-action settlement input is invalid');
    }
    const sourceRow = this.database.prepare('SELECT * FROM source_action_jobs WHERE job_id = ?').get(top.jobId);
    const source = sourceRow ? sourceActionBindingFromRow(sourceRow) : null;
    if (!source) throw new AttemptJournalError('source_action_binding_not_found',
      'source-action settlement requires its exact durable source binding');
    const { receipt, receiptJson } = checkedSourceActionReceipt(top.receipt, source, top);
    if (top.postconditionObserved !== (receipt.status === 'postcondition_observed')) {
      throw new AttemptJournalError('source_action_settlement_invalid',
        'source-action terminal selector differs from its receipt');
    }
    const terminal = top.postconditionObserved
      ? { attemptOutcome: 'observed_postcondition', attemptTerminal: 'settled_postcondition', job: 'postcondition_observed' }
      : { attemptOutcome: 'uncertain', attemptTerminal: 'settled_uncertain', job: 'unknown_outcome' };
    const now = Date.now();
      const job = this.database.prepare(
        'SELECT phase, capability_id, input_sha256, session_scope_id FROM jobs WHERE job_id = ?',
      ).get(top.jobId);
      const attempt = this.database.prepare(
        'SELECT kind, phase, created_ms FROM attempts WHERE attempt_id = ?',
      ).get(top.attemptId);
      const settlement = this.database.prepare(
        'SELECT * FROM settlement_bindings WHERE attempt_id = ?',
      ).get(top.attemptId);
      if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
      if (!attempt) throw new AttemptJournalError('attempt_not_found', 'attempt does not exist');
      if (job.phase !== 'verifying' || attempt.kind !== 'settlement' || attempt.phase !== 'verifying'
        || !settlement || settlement.job_id !== top.jobId
        || settlement.capability_id !== source.capabilityId
        || settlement.resolved_request_sha256 !== source.writeRequestSha256
        || job.capability_id !== source.capabilityId
        || job.input_sha256 !== source.admissionSha256
        || settlement.session_scope_id !== job.session_scope_id) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action settlement differs from its exact durable job and write binding');
      }
      const intent = this.database.prepare(`
        SELECT created_ms FROM attempt_events
        WHERE attempt_id = ? AND phase = 'dispatch_intent_durable'
      `).all(top.attemptId);
      if (intent.length !== 1) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action settlement lacks one exact durable write intent event');
      }
      const verifying = this.database.prepare(`
        SELECT created_ms FROM attempt_events
        WHERE attempt_id = ? AND phase = 'verifying'
      `).all(top.attemptId);
      if (verifying.length !== 1) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action settlement lacks one exact durable verifying event');
      }
      const dispatching = this.database.prepare(`
        SELECT event_id FROM attempt_events
        WHERE attempt_id = ? AND phase = 'dispatching'
      `).all(top.attemptId);
      if (dispatching.length > 1
        || (receipt.mutation.transport === 'response_received'
          ? dispatching.length !== 1 || receipt.dispatchEvidence !== 'acknowledged'
          : receipt.dispatchEvidence !== (dispatching.length === 1 ? 'unacknowledged' : 'intent_only'))) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action dispatch evidence differs from the durable attempt history');
      }
      const checkRead = (candidate, field) => {
        if (candidate === null) return;
        const readAttempt = this.database.prepare(
          'SELECT kind, phase, created_ms FROM attempts WHERE attempt_id = ?',
        ).get(candidate.journalAttemptId);
        const readBinding = this.database.prepare(
          'SELECT * FROM read_bindings WHERE attempt_id = ?',
        ).get(candidate.journalAttemptId);
        const responseEvents = this.database.prepare(`
          SELECT detail_json, created_ms FROM attempt_events
          WHERE attempt_id = ? AND phase = 'response_recorded'
          ORDER BY ordinal
        `).all(candidate.journalAttemptId);
        if (!readAttempt || readAttempt.kind !== 'read' || readAttempt.phase !== 'verified'
          || !readBinding || readBinding.capability_id !== candidate.capabilityId
          || readBinding.resolved_request_sha256 !== source.readRequestSha256
          || readBinding.session_scope_id !== job.session_scope_id
          || candidate.requestDigest !== source.readRequestSha256
          || responseEvents.length !== 1) {
          throw new AttemptJournalError('source_action_settlement_binding_invalid',
            `${field} source-predicate read differs from its exact durable read binding`);
        }
        const response = JSON.parse(responseEvents[0].detail_json);
        if (response.status !== candidate.responseStatus
          || response.bodySha256 !== candidate.responseSha256
          || response.decodedBytes !== candidate.responseBytes) {
          throw new AttemptJournalError('source_action_settlement_binding_invalid',
            `${field} source-predicate receipt differs from its durable response event`);
        }
        return {
          attemptId: candidate.journalAttemptId,
          createdMs: Number(readAttempt.created_ms),
          responseRecordedMs: Number(responseEvents[0].created_ms),
        };
      };
      const beforeRead = checkRead(receipt.beforeRead, 'before');
      const afterRead = checkRead(receipt.afterRead, 'after');
      if (beforeRead && afterRead && beforeRead.attemptId === afterRead.attemptId) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action before and after reads must be distinct durable attempts');
      }
      if (beforeRead && beforeRead.responseRecordedMs > Number(attempt.created_ms)
        || afterRead && afterRead.createdMs < Number(verifying[0].created_ms)) {
        throw new AttemptJournalError('source_action_settlement_binding_invalid',
          'source-action read chronology differs from its durable verification boundary');
      }
      const appendAttempt = phase => {
        const current = this.database.prepare('SELECT phase FROM attempts WHERE attempt_id = ?').get(top.attemptId);
        validateTransition('settlement', current.phase, phase);
        const ordinal = Number(this.database.prepare(
          'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM attempt_events WHERE attempt_id = ?',
        ).get(top.attemptId).value);
        this.database.prepare(
          'INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)',
        ).run(top.attemptId, ordinal, phase, receiptJson, now);
        this.database.prepare('UPDATE attempts SET phase = ?, updated_ms = ? WHERE attempt_id = ?')
          .run(phase, now, top.attemptId);
      };
      appendAttempt(terminal.attemptOutcome);
      appendAttempt(terminal.attemptTerminal);
      validateTransition('job', job.phase, terminal.job);
      const jobOrdinal = Number(this.database.prepare(
        'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM job_events WHERE job_id = ?',
      ).get(top.jobId).value);
      this.database.prepare(
        'INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)',
      ).run(top.jobId, jobOrdinal, terminal.job, receiptJson, now);
      this.database.prepare('UPDATE jobs SET phase = ?, public_json = ?, updated_ms = ? WHERE job_id = ?')
        .run(terminal.job, receiptJson, now, top.jobId);
    return JSON.parse(receiptJson);
  }

  commitGraphSettlement({
    jobId,
    attemptId,
    outcomePhase,
    outcomeDetail,
    settlementPhase,
    settlementDetail,
    terminalPhase,
    receipt,
    evidenceLoop,
    applicationSecurityPhaseSettlement = null,
  } = {}) {
    const allowed = new Map([
      ['verified_effect', {
        settlementPhase: 'settled_success',
        terminalPhase: 'verified',
      }],
      ['uncertain', {
        settlementPhase: 'settled_uncertain',
        terminalPhase: 'unknown_outcome',
      }],
    ]);
    const expected = allowed.get(outcomePhase);
    if (!expected || expected.settlementPhase !== settlementPhase
      || expected.terminalPhase !== terminalPhase) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement phases do not form a supported terminal path',
      );
    }
    if (!evidenceLoop || evidenceLoop.schema !== 'apc-action-evidence-loop.v1'
      || !SHA256_HEX.test(evidenceLoop.rootDigest ?? '')
      || !SHA256_HEX.test(evidenceLoop.manifestDigest ?? '')
      || !DECISION_ID.test(evidenceLoop.decisionId ?? '')) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement evidence-loop identity is invalid',
      );
    }
    try {
      validateActionEvidenceLoop(evidenceLoop);
    } catch {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement evidence-loop digest chain is invalid',
      );
    }
    const outcomeJson = boundedPublicJson(outcomeDetail, 'graph outcome detail');
    const settlementJson = boundedPublicJson(settlementDetail, 'graph settlement detail');
    const receiptJson = boundedPublicJson(receipt, 'graph settlement receipt');
    const loopJson = boundedPublicJson(evidenceLoop, 'graph settlement evidence loop');
    if (outcomeDetail?.schema !== 'apc-graph-readback-outcome.v1'
      || outcomeDetail.jobId !== jobId
      || outcomeDetail.effectKey !== settlementDetail?.effectKey
      || outcomeDetail.evidenceLoopRootDigest !== evidenceLoop.rootDigest
      || settlementDetail?.schema !== 'apc-graph-readback-settlement.v1'
      || settlementDetail.jobId !== jobId
      || settlementDetail.evidenceLoopRootDigest !== evidenceLoop.rootDigest
      || receipt?.schema !== 'uwc-job-status.v1'
      || receipt.jobId !== jobId
      || receipt.status !== terminalPhase
      || receipt.attemptId !== attemptId
      || receipt.effectKey !== settlementDetail.effectKey
      || receipt.evidenceLoop?.rootDigest !== evidenceLoop.rootDigest
      || canonicalJson(receipt.evidenceLoop) !== canonicalJson(evidenceLoop)) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement records do not share one exact identity',
      );
    }
    const applicationSecurityJoinValues = [
      outcomeDetail.applicationSecurityJoinSha256,
      settlementDetail.applicationSecurityJoinSha256,
      receipt.applicationSecurityJoinSha256,
      evidenceLoop.events?.[1]?.payload?.approval?.applicationSecurityJoinSha256,
    ];
    const presentApplicationSecurityJoins = applicationSecurityJoinValues
      .filter(value => value !== undefined);
    if (presentApplicationSecurityJoins.length !== 0
      && (presentApplicationSecurityJoins.length !== applicationSecurityJoinValues.length
        || !SHA256_HEX.test(presentApplicationSecurityJoins[0] ?? '')
        || presentApplicationSecurityJoins.some(value =>
          value !== presentApplicationSecurityJoins[0]))) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement records disagree on their aggregate application-security join',
      );
    }
    const brokerOperationValueFlowValues = [
      outcomeDetail.applicationBrokerOperationValueFlowAttestationSha256,
      settlementDetail.applicationBrokerOperationValueFlowAttestationSha256,
      receipt.applicationBrokerOperationValueFlowAttestationSha256,
      evidenceLoop.events?.[1]?.payload?.approval
        ?.applicationBrokerOperationValueFlowAttestationSha256,
    ];
    const presentBrokerOperationValueFlows = brokerOperationValueFlowValues
      .filter(value => value !== undefined);
    if (presentBrokerOperationValueFlows.length !== 0
      && (presentBrokerOperationValueFlows.length
          !== brokerOperationValueFlowValues.length
        || !SHA256_HEX.test(presentBrokerOperationValueFlows[0] ?? '')
        || presentBrokerOperationValueFlows.some(value =>
          value !== presentBrokerOperationValueFlows[0]))) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement records disagree on broker-erased operation value flow',
      );
    }
    const applicationSecurityPhaseIntentValues = [
      outcomeDetail.applicationSecurityPhaseIntentSha256,
      settlementDetail.applicationSecurityPhaseIntentSha256,
      receipt.applicationSecurityPhaseIntentSha256,
      evidenceLoop.events?.[1]?.payload?.approval
        ?.applicationSecurityPhaseIntentSha256,
    ];
    const presentApplicationSecurityPhaseIntents =
      applicationSecurityPhaseIntentValues.filter(value => value !== undefined);
    const applicationSecurityPhaseSettlementValues = [
      outcomeDetail.applicationSecurityPhaseSettlementSha256,
      settlementDetail.applicationSecurityPhaseSettlementSha256,
      receipt.applicationSecurityPhaseSettlementSha256,
    ];
    const presentApplicationSecurityPhaseSettlements =
      applicationSecurityPhaseSettlementValues.filter(value => value !== undefined);
    let phaseSettlementJson = null;
    if (applicationSecurityPhaseSettlement !== null) {
      phaseSettlementJson = boundedPhaseEvidenceJson(
        applicationSecurityPhaseSettlement,
        'application security phase settlement',
      );
    }
    const phaseIntentSetInvalid = presentApplicationSecurityPhaseIntents.length !== 0
      && (presentApplicationSecurityPhaseIntents.length
          !== applicationSecurityPhaseIntentValues.length
        || !SHA256_HEX.test(presentApplicationSecurityPhaseIntents[0] ?? '')
        || presentApplicationSecurityPhaseIntents.some(value =>
          value !== presentApplicationSecurityPhaseIntents[0]));
    const phaseSettlementSetInvalid =
      presentApplicationSecurityPhaseSettlements.length !== 0
      && (presentApplicationSecurityPhaseSettlements.length
          !== applicationSecurityPhaseSettlementValues.length
        || !SHA256_HEX.test(presentApplicationSecurityPhaseSettlements[0] ?? '')
        || presentApplicationSecurityPhaseSettlements.some(value =>
          value !== presentApplicationSecurityPhaseSettlements[0]));
    const phaseArtifactInvalid = applicationSecurityPhaseSettlement === null
      ? presentApplicationSecurityPhaseIntents.length !== 0
        || presentApplicationSecurityPhaseSettlements.length !== 0
      : !new Set([
        'apc-application-security-phase-settlement.v1',
        'apc-application-security-phase-settlement.v2',
      ]).has(applicationSecurityPhaseSettlement?.schema)
        || applicationSecurityPhaseSettlement.status
          !== 'durable_phase_security_settled'
        || applicationSecurityPhaseSettlement.authorityValuesPresent !== false
        || applicationSecurityPhaseSettlement.dispatchAuthority !== false
        || applicationSecurityPhaseSettlement.phaseSettlementSha256
          !== presentApplicationSecurityPhaseSettlements[0];
    if (phaseIntentSetInvalid || phaseSettlementSetInvalid || phaseArtifactInvalid) {
      throw new AttemptJournalError(
        'graph_settlement_invalid',
        'graph settlement records disagree on durable application-security phase evidence',
      );
    }
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertGenericSourceActionMutationAllowed(jobId);
      const job = this.database.prepare(
        'SELECT phase, capability_id, session_scope_id, public_json FROM jobs WHERE job_id = ?',
      ).get(jobId);
      const attempt = this.database.prepare(
        'SELECT kind, phase FROM attempts WHERE attempt_id = ?',
      ).get(attemptId);
      const binding = this.database.prepare(
        'SELECT * FROM settlement_bindings WHERE attempt_id = ?',
      ).get(attemptId);
      if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
      if (!attempt) throw new AttemptJournalError('attempt_not_found', 'attempt does not exist');
      if (attempt.kind !== 'settlement' || !binding
        || binding.job_id !== jobId
        || binding.capability_id !== job.capability_id
        || binding.session_scope_id !== job.session_scope_id
        || binding.effect_key !== settlementDetail.effectKey
        || binding.resolved_request_sha256 !== receipt.requestDigest
        || receipt.capabilityId !== job.capability_id
        || evidenceLoop.capabilityId !== job.capability_id
        || evidenceLoop.operationId !== binding.operation_id
        || evidenceLoop.continuationCursor?.jobId !== jobId
        || evidenceLoop.continuationCursor?.attemptId !== attemptId
        || evidenceLoop.continuationCursor?.phase !== settlementPhase
        || evidenceLoop.events?.[1]?.kind !== 'authorized_request'
        || evidenceLoop.events[1].payload?.requestDigest
          !== binding.resolved_request_sha256
        || evidenceLoop.events[1].payload?.approval?.permitDigest
          !== binding.approval_sha256
        || evidenceLoop.events?.at(-1)?.kind !== 'settlement'
        || evidenceLoop.events.at(-1).payload?.status !== terminalPhase
        || evidenceLoop.events.at(-1).payload?.automaticRedispatch !== false) {
        throw new AttemptJournalError(
          'graph_settlement_binding_invalid',
          'graph settlement differs from its exact durable attempt binding',
        );
      }
      const durableJobPublic = JSON.parse(job.public_json);
      const durableApplicationSecurityJoin =
        durableJobPublic.applicationSecurityJoinSha256;
      if (durableApplicationSecurityJoin === undefined
        ? presentApplicationSecurityJoins.length !== 0
        : (!SHA256_HEX.test(durableApplicationSecurityJoin)
          || presentApplicationSecurityJoins.length
            !== applicationSecurityJoinValues.length
          || presentApplicationSecurityJoins.some(value =>
            value !== durableApplicationSecurityJoin))) {
        throw new AttemptJournalError(
          'graph_settlement_binding_invalid',
          'graph settlement aggregate security join differs from its verifying job',
        );
      }
      const durablePhaseEvidence = this.database.prepare(`
        SELECT * FROM application_security_phase_evidence WHERE job_id = ?
      `).get(jobId);
      const durableBrokerOperationValueFlow = this.database.prepare(`
        SELECT * FROM application_broker_operation_value_flow_evidence
        WHERE job_id = ?
      `).get(jobId);
      const durablePhaseIntentSchema = durablePhaseEvidence === undefined
        ? null : JSON.parse(durablePhaseEvidence.phase_intent_json).schema;
      const expectedPhaseSettlementSchema = durablePhaseIntentSchema === null
        ? null : durablePhaseIntentSchema === 'apc-application-security-phase-intent.v2'
          ? 'apc-application-security-phase-settlement.v2'
          : durablePhaseIntentSchema === 'apc-application-security-phase-intent.v1'
            ? 'apc-application-security-phase-settlement.v1' : 'unsupported';
      if (durablePhaseEvidence === undefined
        ? applicationSecurityPhaseSettlement !== null
          || presentApplicationSecurityPhaseIntents.length !== 0
          || presentApplicationSecurityPhaseSettlements.length !== 0
        : (applicationSecurityPhaseSettlement === null
          || durablePhaseEvidence.attempt_id !== attemptId
          || durablePhaseEvidence.request_sha256 !== binding.resolved_request_sha256
          || durablePhaseEvidence.phase_intent_sha256
            !== presentApplicationSecurityPhaseIntents[0]
          || durableJobPublic.applicationSecurityPhaseIntentSha256
            !== durablePhaseEvidence.phase_intent_sha256
          || applicationSecurityPhaseSettlement?.schema
            !== expectedPhaseSettlementSchema)) {
        throw new AttemptJournalError(
          'graph_settlement_binding_invalid',
          'graph settlement application-security phase evidence differs from its durable intent',
        );
      }
      const durableBrokerAttestation = durableBrokerOperationValueFlow === undefined
        ? null : JSON.parse(durableBrokerOperationValueFlow.attestation_json);
      if (durableBrokerOperationValueFlow === undefined
        ? presentBrokerOperationValueFlows.length !== 0
          || Object.hasOwn(
            durableJobPublic,
            'applicationBrokerOperationValueFlowAttestationSha256',
          )
        : (presentBrokerOperationValueFlows.length
            !== brokerOperationValueFlowValues.length
          || durablePhaseEvidence === undefined
          || durablePhaseIntentSchema
            !== 'apc-application-security-phase-intent.v1'
          || durableBrokerOperationValueFlow.job_id !== jobId
          || durableBrokerOperationValueFlow.attempt_id !== attemptId
          || durableBrokerOperationValueFlow.phase_intent_sha256
            !== durablePhaseEvidence.phase_intent_sha256
          || durableBrokerOperationValueFlow.attestation_sha256
            !== presentBrokerOperationValueFlows[0]
          || durableJobPublic
            .applicationBrokerOperationValueFlowAttestationSha256
              !== durableBrokerOperationValueFlow.attestation_sha256
          || durableBrokerAttestation?.schema
            !== 'apc-application-broker-operation-value-flow-attestation.v1'
          || durableBrokerAttestation?.status
            !== 'signed_broker_erased_typed_operation_value_flow'
          || durableBrokerAttestation?.attestationSha256
            !== durableBrokerOperationValueFlow.attestation_sha256
          || durableBrokerAttestation?.targetRequests !== 0
          || durableBrokerAttestation?.authority?.dispatchAuthority !== false)) {
        throw new AttemptJournalError(
          'graph_settlement_binding_invalid',
          'graph settlement broker value-flow evidence differs from its durable intent',
        );
      }
      const currentJobEvents = this.database.prepare(`
        SELECT detail_json FROM job_events
        WHERE job_id = ? AND phase = ? ORDER BY ordinal
      `).all(jobId, job.phase);
      if (currentJobEvents.length !== 1
        || canonicalJson(JSON.parse(currentJobEvents[0].detail_json))
          !== canonicalJson(durableJobPublic)) {
        throw new AttemptJournalError(
          'graph_settlement_conflict',
          'graph settlement job differs from its exact current-phase event',
        );
      }

      const existingEvent = (phase, expectedJson, field) => {
        const rows = this.database.prepare(`
          SELECT detail_json FROM attempt_events
          WHERE attempt_id = ? AND phase = ?
          ORDER BY ordinal
        `).all(attemptId, phase);
        if (rows.length !== 1
          || canonicalJson(JSON.parse(rows[0].detail_json))
            !== canonicalJson(JSON.parse(expectedJson))) {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            `durable graph ${field} differs from its reconstructed settlement`,
          );
        }
      };
      const appendAttemptEvent = (nextPhase, detailJson) => {
        const current = this.database.prepare(
          'SELECT phase FROM attempts WHERE attempt_id = ?',
        ).get(attemptId);
        validateTransition('settlement', current.phase, nextPhase);
        const ordinal = Number(this.database.prepare(
          'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM attempt_events WHERE attempt_id = ?',
        ).get(attemptId).value);
        this.database.prepare(
          'INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)',
        ).run(attemptId, ordinal, nextPhase, detailJson, now);
        this.database.prepare(
          'UPDATE attempts SET phase = ?, updated_ms = ? WHERE attempt_id = ?',
        ).run(nextPhase, now, attemptId);
      };
      const advancedAttemptEvents = this.database.prepare(`
        SELECT phase FROM attempt_events
        WHERE attempt_id = ? AND phase IN (
          'verified_effect', 'uncertain', 'settled_success', 'settled_uncertain'
        )
        ORDER BY ordinal
      `).all(attemptId).map(row => row.phase);
      const expectedAdvancedAttemptEvents = attempt.phase === 'verifying'
        ? []
        : attempt.phase === outcomePhase
          ? [outcomePhase]
          : attempt.phase === settlementPhase
            ? [outcomePhase, settlementPhase]
            : null;
      if (expectedAdvancedAttemptEvents === null
        || canonicalJson(advancedAttemptEvents)
          !== canonicalJson(expectedAdvancedAttemptEvents)) {
        throw new AttemptJournalError(
          'graph_settlement_conflict',
          'graph settlement attempt has a contradictory advanced event history',
        );
      }

      const terminalJob = job.phase === terminalPhase;
      if (terminalJob) {
        if (canonicalJson(JSON.parse(job.public_json)) !== canonicalJson(receipt)) {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            'terminal graph job differs from its reconstructed receipt',
          );
        }
        if (attempt.phase !== settlementPhase) {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            'terminal graph job is ahead of its exact settled attempt',
          );
        }
      } else if (job.phase !== 'verifying') {
        throw new AttemptJournalError(
          'graph_settlement_phase_invalid',
          'graph settlement job is outside its verifying phase',
        );
      }

      if (attempt.phase === 'verifying') {
        appendAttemptEvent(outcomePhase, outcomeJson);
        appendAttemptEvent(settlementPhase, settlementJson);
      } else if (attempt.phase === outcomePhase) {
        existingEvent(outcomePhase, outcomeJson, 'readback outcome');
        appendAttemptEvent(settlementPhase, settlementJson);
      } else if (attempt.phase === settlementPhase) {
        existingEvent(outcomePhase, outcomeJson, 'readback outcome');
        existingEvent(settlementPhase, settlementJson, 'settlement');
      } else {
        throw new AttemptJournalError(
          'graph_settlement_phase_invalid',
          'graph settlement attempt is outside its recoverable outcome path',
        );
      }

      const existingLoops = this.database.prepare(`
        SELECT * FROM evidence_loops WHERE attempt_id = ? ORDER BY root_digest
      `).all(attemptId);
      if (existingLoops.length > 1) {
        throw new AttemptJournalError(
          'graph_settlement_conflict',
          'graph settlement attempt has multiple durable evidence loops',
        );
      }
      if (existingLoops.length === 1) {
        if (attempt.phase === 'verifying') {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            'verifying graph attempt cannot precede an already-durable evidence loop',
          );
        }
        const existing = existingLoops[0];
        if (existing.root_digest !== evidenceLoop.rootDigest
          || existing.kind !== 'dev_action'
          || existing.job_id !== jobId
          || existing.manifest_digest !== evidenceLoop.manifestDigest
          || existing.decision_id !== evidenceLoop.decisionId
          || canonicalJson(JSON.parse(existing.loop_json)) !== canonicalJson(evidenceLoop)) {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            'durable graph evidence loop differs from its reconstructed outcome',
          );
        }
      } else if (attempt.phase === settlementPhase) {
        throw new AttemptJournalError(
          'graph_settlement_conflict',
          'settled graph attempt is missing its durable evidence loop',
        );
      } else {
        this.database.prepare('INSERT INTO evidence_loops VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
          evidenceLoop.rootDigest,
          'dev_action',
          attemptId,
          jobId,
          evidenceLoop.manifestDigest,
          evidenceLoop.decisionId,
          loopJson,
          now,
        );
      }

      if (durablePhaseEvidence !== undefined) {
        const phaseSettlementSha256 =
          applicationSecurityPhaseSettlement.phaseSettlementSha256;
        if (durablePhaseEvidence.phase_settlement_sha256 === null) {
          this.database.prepare(`
            UPDATE application_security_phase_evidence
            SET phase_settlement_sha256 = ?, phase_settlement_json = ?, settled_ms = ?
            WHERE job_id = ? AND attempt_id = ? AND phase_settlement_sha256 IS NULL
          `).run(
            phaseSettlementSha256,
            phaseSettlementJson,
            now,
            jobId,
            attemptId,
          );
        } else if (durablePhaseEvidence.phase_settlement_sha256
            !== phaseSettlementSha256
          || canonicalJson(JSON.parse(durablePhaseEvidence.phase_settlement_json))
            !== canonicalJson(applicationSecurityPhaseSettlement)) {
          throw new AttemptJournalError(
            'graph_settlement_conflict',
            'durable application-security phase settlement differs from its reconstruction',
          );
        }
      }

      if (job.phase === 'verifying') {
        validateTransition('job', job.phase, terminalPhase);
        const ordinal = Number(this.database.prepare(
          'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM job_events WHERE job_id = ?',
        ).get(jobId).value);
        this.database.prepare(
          'INSERT INTO job_events(job_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)',
        ).run(jobId, ordinal, terminalPhase, receiptJson, now);
        this.database.prepare(
          'UPDATE jobs SET phase = ?, public_json = ?, updated_ms = ? WHERE job_id = ?',
        ).run(terminalPhase, receiptJson, now, jobId);
      }
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return JSON.parse(receiptJson);
  }

  readJob(jobId) {
    const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(jobId);
    if (!job) return null;
    const events = this.database.prepare('SELECT ordinal, phase, detail_json, created_ms FROM job_events WHERE job_id = ? ORDER BY ordinal').all(jobId)
      .map(event => ({
        ordinal: Number(event.ordinal),
        phase: event.phase,
        detail: JSON.parse(event.detail_json),
        createdMs: Number(event.created_ms),
      }));
    return {
      jobId: job.job_id,
      phase: job.phase,
      capabilityId: job.capability_id,
      sessionScopeId: job.session_scope_id,
      inputSha256: job.input_sha256,
      ownerGeneration: job.owner_generation,
      publicState: JSON.parse(job.public_json),
      createdMs: Number(job.created_ms),
      updatedMs: Number(job.updated_ms),
      events,
    };
  }

  saveGraphJobRecovery(jobId, payload) {
    const job = this.database.prepare('SELECT phase FROM jobs WHERE job_id = ?').get(jobId);
    if (!job) throw new AttemptJournalError('job_not_found', 'job does not exist');
    if (job.phase !== 'compiling') {
      throw new AttemptJournalError('graph_recovery_phase_invalid', 'graph recovery payload must be frozen before approval');
    }
    const payloadJson = boundedPublicJson(payload, 'graph recovery payload', MAX_GRAPH_RECOVERY_BYTES);
    const payloadSha256 = createHash('sha256').update(payloadJson).digest('hex');
    this.database.prepare('INSERT INTO graph_job_recovery VALUES (?, ?, ?, ?)')
      .run(jobId, payloadJson, payloadSha256, Date.now());
    return payloadSha256;
  }

  readGraphJobRecovery(jobId) {
    const row = this.database.prepare('SELECT * FROM graph_job_recovery WHERE job_id = ?').get(jobId);
    if (!row) return null;
    const actual = createHash('sha256').update(row.payload_json).digest('hex');
    if (actual !== row.payload_sha256) {
      throw new AttemptJournalError('graph_recovery_digest_mismatch', 'graph recovery payload failed its durable digest check');
    }
    return {
      jobId: row.job_id,
      payload: JSON.parse(row.payload_json),
      payloadSha256: row.payload_sha256,
      createdMs: Number(row.created_ms),
    };
  }

  startLifecycleRun({
    graphDigest,
    lifecycleDigest,
    sessionScopeId,
    accountBindingSha256,
    inputSha256,
    ownerGeneration,
    payload,
    publicState,
  } = {}) {
    for (const [field, value] of Object.entries({ graphDigest, lifecycleDigest, accountBindingSha256, inputSha256 })) {
      if (!SHA256_HEX.test(value ?? '')) {
        throw new AttemptJournalError('lifecycle_run_identity_invalid', `${field} must be SHA-256 hex`);
      }
    }
    for (const [field, value] of Object.entries({ sessionScopeId, ownerGeneration })) {
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 256) {
        throw new AttemptJournalError('lifecycle_run_identity_invalid', `${field} is invalid`);
      }
    }
    const payloadJson = boundedPublicJson(payload, 'lifecycle run payload', MAX_LIFECYCLE_RUN_BYTES);
    const publicJson = boundedPublicJson(publicState, 'lifecycle run public state');
    const runId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare('INSERT INTO lifecycle_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(
          runId,
          'ready',
          graphDigest,
          lifecycleDigest,
          sessionScopeId,
          accountBindingSha256,
          inputSha256,
          ownerGeneration,
          payloadJson,
          publicJson,
          now,
          now,
        );
      this.database.prepare('INSERT INTO lifecycle_run_events(run_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(runId, 0, 'ready', publicJson, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return runId;
  }

  transitionLifecycleRun(runId, nextPhase, { payload, publicState } = {}) {
    const payloadJson = boundedPublicJson(payload, 'lifecycle run payload', MAX_LIFECYCLE_RUN_BYTES);
    const publicJson = boundedPublicJson(publicState, 'lifecycle run public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const current = this.database.prepare(
        'SELECT phase FROM lifecycle_runs WHERE run_id = ?',
      ).get(runId);
      if (!current) {
        throw new AttemptJournalError('lifecycle_run_not_found', 'lifecycle run does not exist');
      }
      const allowed = LIFECYCLE_RUN_TRANSITIONS.get(current.phase);
      if (!allowed?.has(nextPhase)) {
        throw new AttemptJournalError(
          'lifecycle_run_transition_invalid',
          `forbidden lifecycle run transition: ${current.phase} -> ${nextPhase}`,
        );
      }
      if (nextPhase === 'complete') {
        const finalEdge = payload?.settledEdges?.at(-1);
        if (publicState?.lifecycleComplete !== true
          || publicState?.cleanupAbsenceProved !== true
          || finalEdge?.effectRole !== 'cleanup') {
          throw new AttemptJournalError(
            'lifecycle_run_cleanup_absence_unproved',
            'durable lifecycle completion requires an independently proved cleanup edge',
          );
        }
      }
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM lifecycle_run_events WHERE run_id = ?
      `).get(runId).value);
      this.database.prepare('INSERT INTO lifecycle_run_events(run_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(runId, ordinal, nextPhase, publicJson, now);
      if (nextPhase === 'complete') {
        appendChronologyEvent(this.database, {
          eventKind: 'lifecycle_cleanup_absence_durable',
          referenceType: 'lifecycle_run',
          referenceId: runId,
          detailSha256: sha256(canonicalJson({
            payloadSha256: sha256(payloadJson),
            publicStateSha256: sha256(publicJson),
          })),
          createdMs: now,
        });
      }
      this.database.prepare('UPDATE lifecycle_runs SET phase = ?, payload_json = ?, public_json = ?, updated_ms = ? WHERE run_id = ?')
        .run(nextPhase, payloadJson, publicJson, now, runId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  recordApplicationBrokerLifecycleValueFlowEvidence({
    runId,
    attestation,
  } = {}) {
    const attestationSha256 = attestation?.attestationSha256;
    const proofSha256 = attestation?.proofSha256;
    if (!SHA256_HEX.test(attestationSha256 ?? '')
      || !SHA256_HEX.test(proofSha256 ?? '')
      || attestation?.schema
        !== 'apc-application-broker-lifecycle-value-flow-attestation.v1'
      || attestation.status
        !== 'signed_broker_materialized_lifecycle_value_flow'
      || attestation.targetRequests !== 0
      || attestation.authority?.dispatchAuthority !== false) {
      throw new AttemptJournalError(
        'application_broker_lifecycle_value_flow_invalid',
        'broker lifecycle value-flow attestation is malformed or authoritative',
      );
    }
    const attestationJson = boundedPhaseEvidenceJson(
      attestation,
      'application broker lifecycle value-flow attestation',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const run = this.database.prepare(`
        SELECT phase, graph_digest, lifecycle_digest, payload_json, public_json
        FROM lifecycle_runs WHERE run_id = ?
      `).get(runId);
      const existing = this.database.prepare(`
        SELECT 1 FROM application_broker_lifecycle_value_flow_evidence
        WHERE run_id = ?
      `).get(runId);
      const payload = run ? JSON.parse(run.payload_json) : null;
      const publicState = run ? JSON.parse(run.public_json) : null;
      if (!run || run.phase !== 'complete'
        || existing
        || payload?.settledEdges?.length !== payload?.lifecycle?.phases?.length
        || payload?.settledEdges?.at(-1)?.effectRole !== 'cleanup'
        || publicState?.lifecycleComplete !== true
        || publicState?.cleanupAbsenceProved !== true
        || attestation.graphDigest !== run.graph_digest
        || attestation.lifecycleDigest !== run.lifecycle_digest) {
        throw new AttemptJournalError(
          'application_broker_lifecycle_value_flow_binding_invalid',
          'broker lifecycle value-flow evidence requires one exact completed lifecycle',
        );
      }
      const chronology = appendChronologyEvent(this.database, {
        eventKind: 'broker_lifecycle_value_flow_attested',
        referenceType: 'lifecycle_run',
        referenceId: runId,
        detailSha256: sha256(canonicalJson({
          runId,
          attestationSha256,
          proofSha256,
          graphDigest: run.graph_digest,
          lifecycleDigest: run.lifecycle_digest,
        })),
        createdMs: now,
      });
      this.database.prepare(`
        INSERT INTO application_broker_lifecycle_value_flow_evidence(
          run_id, attestation_sha256, proof_sha256, attestation_json,
          chronology_order_id, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        runId,
        attestationSha256,
        proofSha256,
        attestationJson,
        chronology.ordinal,
        now,
      );
      this.database.exec('COMMIT');
      return {
        runId,
        attestationSha256,
        proofSha256,
        chronologyOrderId: chronology.ordinal,
        createdMs: now,
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  updateReadyLifecycleRun(runId, {
    previousOwnerGeneration,
    ownerGeneration,
    payload,
    publicState,
  } = {}) {
    if ([previousOwnerGeneration, ownerGeneration].some(value => (
      typeof value !== 'string' || value.length === 0
    ))) {
      throw new AttemptJournalError(
        'lifecycle_run_identity_invalid',
        'ready lifecycle update requires its exact owner generation',
      );
    }
    const payloadJson = boundedPublicJson(payload, 'lifecycle run payload', MAX_LIFECYCLE_RUN_BYTES);
    const publicJson = boundedPublicJson(publicState, 'lifecycle run public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const current = this.database.prepare(`
        SELECT phase, owner_generation FROM lifecycle_runs WHERE run_id = ?
      `).get(runId);
      if (!current || current.phase !== 'ready'
        || current.owner_generation !== previousOwnerGeneration) {
        throw new AttemptJournalError(
          'lifecycle_run_phase_authority_invalid',
          'lifecycle run is not a ready boundary owned by this coordinator',
        );
      }
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM lifecycle_run_events WHERE run_id = ?
      `).get(runId).value);
      this.database.prepare(`
        INSERT INTO lifecycle_run_events(run_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(runId, ordinal, 'ready', publicJson, now);
      this.database.prepare(`
        UPDATE lifecycle_runs
        SET owner_generation = ?, payload_json = ?, public_json = ?, updated_ms = ?
        WHERE run_id = ?
      `).run(ownerGeneration, payloadJson, publicJson, now, runId);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readLifecycleRun(runId) {
    const row = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?').get(runId);
    if (!row) return null;
    const events = this.database.prepare('SELECT ordinal, phase, detail_json, created_ms FROM lifecycle_run_events WHERE run_id = ? ORDER BY ordinal').all(runId)
      .map(event => ({
        ordinal: Number(event.ordinal),
        phase: event.phase,
        detail: JSON.parse(event.detail_json),
        createdMs: Number(event.created_ms),
      }));
    return {
      runId: row.run_id,
      phase: row.phase,
      graphDigest: row.graph_digest,
      lifecycleDigest: row.lifecycle_digest,
      sessionScopeId: row.session_scope_id,
      accountBindingSha256: row.account_binding_sha256,
      inputSha256: row.input_sha256,
      ownerGeneration: row.owner_generation,
      payload: JSON.parse(row.payload_json),
      publicState: JSON.parse(row.public_json),
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  beginAuthenticatedSourceSandwich({
    runId,
    preEvidence,
    witness,
    revalidationReceipt,
  } = {}) {
    const brokerPre = preEvidence?.schema
      === 'apc-authenticated-source-sandwich-pre.v2';
    if (!(
      preEvidence?.schema === 'apc-authenticated-source-sandwich-pre.v1'
      || brokerPre
    )
      || preEvidence.status !== (brokerPre
        ? 'broker_pre_source_registered' : 'pre_source_registered')
      || preEvidence.runId !== runId
      || !SHA256_HEX.test(preEvidence.preEvidenceSha256 ?? '')
      || preEvidence.witnessSha256 !== witness?.witnessSha256
      || preEvidence.revalidationReceiptSha256 !== revalidationReceipt?.receiptSha256
      || !SHA256_HEX.test(witness?.witnessSha256 ?? '')
      || !SHA256_HEX.test(revalidationReceipt?.receiptSha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_invalid',
        'authenticated source pre-evidence is malformed or detached',
      );
    }
    const preEvidenceJson = boundedSourceSandwichJson(
      preEvidence,
      'authenticated source pre-evidence',
    );
    const witnessJson = boundedSourceSandwichJson(
      witness,
      'authenticated source pre-witness',
    );
    const revalidationJson = boundedSourceSandwichJson(
      revalidationReceipt,
      'authenticated source pre-revalidation',
    );
    const sandwichId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const run = this.database.prepare(
        'SELECT phase, payload_json FROM lifecycle_runs WHERE run_id = ?',
      ).get(runId);
      if (!run) {
        throw new AttemptJournalError(
          'lifecycle_run_not_found',
          'lifecycle run does not exist',
        );
      }
      const payload = JSON.parse(run.payload_json);
      if (run.phase !== 'ready' || payload.nextPhaseIndex !== 0
        || payload.activeChild !== null || payload.settledEdges?.length !== 0) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_pre_too_late',
          'source pre-evidence must be registered at the untouched lifecycle boundary',
        );
      }
      const referencedChildJobIds = this.database.prepare(`
        SELECT detail_json FROM lifecycle_run_events WHERE run_id = ?
      `).all(runId).map(row => JSON.parse(row.detail_json)?.childJobId)
        .filter(value => typeof value === 'string');
      for (const childJobId of new Set(referencedChildJobIds)) {
        const reachedIntent = this.database.prepare(`
          SELECT 1
          FROM settlement_bindings AS binding
          JOIN attempt_events AS event ON event.attempt_id = binding.attempt_id
          WHERE binding.job_id = ? AND event.phase = 'dispatch_intent_durable'
          LIMIT 1
        `).get(childJobId);
        if (reachedIntent) {
          throw new AttemptJournalError(
            'authenticated_source_sandwich_pre_too_late',
            'source pre-evidence follows a durable lifecycle mutation intent',
          );
        }
      }
      const chronology = appendChronologyEvent(this.database, {
        eventKind: 'authenticated_source_pre_registered',
        referenceType: 'source_sandwich',
        referenceId: sandwichId,
        detailSha256: sha256(canonicalJson({
          runId,
          preEvidenceSha256: preEvidence.preEvidenceSha256,
          witnessSha256: witness.witnessSha256,
          revalidationReceiptSha256: revalidationReceipt.receiptSha256,
        })),
        createdMs: now,
      });
      this.database.prepare(`
        INSERT INTO authenticated_source_sandwiches(
          sandwich_id, run_id, phase, pre_evidence_sha256, pre_evidence_json,
          pre_witness_sha256, pre_witness_json, pre_revalidation_sha256,
          pre_revalidation_json, pre_order_id, post_witness_sha256,
          post_witness_json, post_revalidation_sha256, post_revalidation_json,
          closure_sha256, closure_json, post_order_id, created_ms, closed_ms
        ) VALUES (?, ?, 'pre_registered', ?, ?, ?, ?, ?, ?, ?, NULL, NULL,
          NULL, NULL, NULL, NULL, NULL, ?, NULL)
      `).run(
        sandwichId,
        runId,
        preEvidence.preEvidenceSha256,
        preEvidenceJson,
        witness.witnessSha256,
        witnessJson,
        revalidationReceipt.receiptSha256,
        revalidationJson,
        chronology.ordinal,
        now,
      );
      this.database.exec('COMMIT');
      return {
        sandwichId,
        runId,
        phase: 'pre_registered',
        preOrder: chronology,
        createdMs: now,
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  authenticatedSourceSandwichClosureContext(runId) {
    const source = this.readAuthenticatedSourceSandwich(runId);
    const run = this.readLifecycleRun(runId);
    if (!source || !new Set(['pre_registered', 'closed']).has(source.phase) || !run
      || run.phase !== 'complete' || run.publicState.lifecycleComplete !== true
      || run.publicState.cleanupAbsenceProved !== true
      || run.payload?.settledEdges?.at(-1)?.effectRole !== 'cleanup') {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_cleanup_incomplete',
        'source closure requires durable independently proved cleanup absence',
      );
    }
    const chronology = this.readJournalChronology();
    const preEvent = chronology.find(event => (
      event.eventKind === 'authenticated_source_pre_registered'
      && event.referenceType === 'source_sandwich'
      && event.referenceId === source.sandwichId
    ));
    const completionEvent = chronology.find(event => (
      event.eventKind === 'lifecycle_cleanup_absence_durable'
      && event.referenceType === 'lifecycle_run'
      && event.referenceId === runId
    ));
    const expectedPreDetailSha256 = sha256(canonicalJson({
      runId,
      preEvidenceSha256: source.preEvidence.preEvidenceSha256,
      witnessSha256: source.preWitness.witnessSha256,
      revalidationReceiptSha256: source.preRevalidationReceipt.receiptSha256,
    }));
    const rawRun = this.database.prepare(`
      SELECT payload_json, public_json FROM lifecycle_runs WHERE run_id = ?
    `).get(runId);
    const expectedCompletionDetailSha256 = rawRun ? sha256(canonicalJson({
      payloadSha256: sha256(rawRun.payload_json),
      publicStateSha256: sha256(rawRun.public_json),
    })) : null;
    if (!preEvent || preEvent.ordinal !== source.preOrderId
      || preEvent.detailSha256 !== expectedPreDetailSha256
      || !completionEvent
      || completionEvent.detailSha256 !== expectedCompletionDetailSha256) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_chronology_invalid',
        'source sandwich chronology is missing its pre or cleanup boundary',
      );
    }
    const mutationEvents = [];
    const childAttempts = [];
    for (const edge of run.payload.settledEdges) {
      const attempts = this.database.prepare(`
        SELECT binding.attempt_id
        FROM settlement_bindings AS binding
        JOIN attempt_events AS event ON event.attempt_id = binding.attempt_id
        WHERE binding.job_id = ? AND event.phase = 'dispatch_intent_durable'
        ORDER BY binding.created_ms, binding.attempt_id
      `).all(edge.childJobId).map(row => row.attempt_id);
      if (attempts.length < 1) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_child_intent_missing',
          'a settled lifecycle child lacks a durable mutation intent',
        );
      }
      for (const attemptId of attempts) {
        const event = chronology.find(item => (
          item.eventKind === 'mutation_intent_durable'
          && item.referenceType === 'attempt'
          && item.referenceId === attemptId
        ));
        const attemptIntentDetails = this.database.prepare(`
          SELECT detail_json FROM attempt_events
          WHERE attempt_id = ? AND phase = 'dispatch_intent_durable'
          ORDER BY ordinal
        `).all(attemptId);
        if (!event || attemptIntentDetails.length !== 1
          || event.detailSha256 !== sha256(attemptIntentDetails[0].detail_json)) {
          throw new AttemptJournalError(
            'authenticated_source_sandwich_child_intent_missing',
            'a settled lifecycle child lacks its global mutation chronology event',
          );
        }
        mutationEvents.push(event);
        childAttempts.push({ childJobId: edge.childJobId, attemptId });
      }
    }
    mutationEvents.sort((left, right) => left.ordinal - right.ordinal);
    if (mutationEvents.some(event => (
      event.ordinal <= preEvent.ordinal || event.ordinal >= completionEvent.ordinal
    )) || completionEvent.ordinal <= preEvent.ordinal) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_order_invalid',
        'source, mutation, and cleanup chronology is out of order',
      );
    }
    const context = {
      schema: 'apc-authenticated-source-sandwich-chronology.v1',
      runId,
      preEvent,
      mutationEvents,
      childAttempts,
      completionEvent,
      settledEdges: run.payload.settledEdges,
    };
    return {
      ...context,
      chronologyContextSha256: sha256(canonicalJson(context)),
    };
  }

  closeAuthenticatedSourceSandwich({
    runId,
    postWitness,
    postRevalidationReceipt,
    closure,
  } = {}) {
    const brokerClosure = closure?.schema
      === 'apc-authenticated-source-sandwich-closure.v2';
    if (!(
      closure?.schema === 'apc-authenticated-source-sandwich-closure.v1'
      || brokerClosure
    )
      || closure.status !== (brokerClosure
        ? 'broker_source_protocol_sandwich_closed'
        : 'source_protocol_sandwich_closed')
      || closure.runId !== runId
      || !SHA256_HEX.test(closure.closureSha256 ?? '')
      || closure.postWitnessSha256 !== postWitness?.witnessSha256
      || closure.postRevalidationReceiptSha256
        !== postRevalidationReceipt?.receiptSha256) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_invalid',
        'authenticated source closure is malformed or detached',
      );
    }
    const postWitnessJson = boundedSourceSandwichJson(
      postWitness,
      'authenticated source post-witness',
    );
    const postRevalidationJson = boundedSourceSandwichJson(
      postRevalidationReceipt,
      'authenticated source post-revalidation',
    );
    const closureJson = boundedSourceSandwichJson(
      closure,
      'authenticated source closure',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const source = this.database.prepare(`
        SELECT * FROM authenticated_source_sandwiches WHERE run_id = ?
      `).get(runId);
      if (!source || source.phase !== 'pre_registered'
        || closure.sandwichId !== source.sandwich_id
        || closure.preEvidenceSha256 !== source.pre_evidence_sha256) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_phase_invalid',
          'authenticated source sandwich is absent, closed, or substituted',
        );
      }
      const duplicateSource = this.database.prepare(`
        SELECT 1 FROM authenticated_source_sandwiches
        WHERE pre_witness_sha256 IN (?, ?) OR pre_revalidation_sha256 IN (?, ?)
          OR post_witness_sha256 IN (?, ?) OR post_revalidation_sha256 IN (?, ?)
        LIMIT 1
      `).get(
        postWitness.witnessSha256,
        postRevalidationReceipt.receiptSha256,
        postWitness.witnessSha256,
        postRevalidationReceipt.receiptSha256,
        postWitness.witnessSha256,
        postRevalidationReceipt.receiptSha256,
        postWitness.witnessSha256,
        postRevalidationReceipt.receiptSha256,
      );
      if (duplicateSource) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_replay',
          'authenticated source post evidence reuses an earlier source record',
        );
      }
      const context = this.authenticatedSourceSandwichClosureContext(runId);
      if (closure.chronologyContextSha256 !== context.chronologyContextSha256) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_chronology_invalid',
          'authenticated source closure differs from the durable chronology',
        );
      }
      const chronology = appendChronologyEvent(this.database, {
        eventKind: 'authenticated_source_post_closed',
        referenceType: 'source_sandwich',
        referenceId: source.sandwich_id,
        detailSha256: sha256(canonicalJson({
          runId,
          closureSha256: closure.closureSha256,
          postWitnessSha256: postWitness.witnessSha256,
          postRevalidationReceiptSha256: postRevalidationReceipt.receiptSha256,
          chronologyContextSha256: context.chronologyContextSha256,
        })),
        createdMs: now,
      });
      if (chronology.ordinal <= context.completionEvent.ordinal) {
        throw new AttemptJournalError(
          'authenticated_source_sandwich_order_invalid',
          'source post closure was not durably ordered after cleanup absence',
        );
      }
      this.database.prepare(`
        UPDATE authenticated_source_sandwiches
        SET phase = 'closed', post_witness_sha256 = ?, post_witness_json = ?,
          post_revalidation_sha256 = ?, post_revalidation_json = ?,
          closure_sha256 = ?, closure_json = ?, post_order_id = ?, closed_ms = ?
        WHERE run_id = ? AND phase = 'pre_registered'
      `).run(
        postWitness.witnessSha256,
        postWitnessJson,
        postRevalidationReceipt.receiptSha256,
        postRevalidationJson,
        closure.closureSha256,
        closureJson,
        chronology.ordinal,
        now,
        runId,
      );
      this.database.exec('COMMIT');
      return this.readAuthenticatedSourceSandwich(runId);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSourceSandwich(runId) {
    const row = this.database.prepare(`
      SELECT * FROM authenticated_source_sandwiches WHERE run_id = ?
    `).get(runId);
    if (!row) return null;
    const preEvidence = JSON.parse(row.pre_evidence_json);
    const preWitness = JSON.parse(row.pre_witness_json);
    const preRevalidationReceipt = JSON.parse(row.pre_revalidation_json);
    const postWitness = row.post_witness_json === null
      ? null : JSON.parse(row.post_witness_json);
    const postRevalidationReceipt = row.post_revalidation_json === null
      ? null : JSON.parse(row.post_revalidation_json);
    const closure = row.closure_json === null ? null : JSON.parse(row.closure_json);
    if (preEvidence.preEvidenceSha256 !== row.pre_evidence_sha256
      || preWitness.witnessSha256 !== row.pre_witness_sha256
      || preRevalidationReceipt.receiptSha256 !== row.pre_revalidation_sha256
      || (row.phase === 'closed' && (
        postWitness?.witnessSha256 !== row.post_witness_sha256
        || postRevalidationReceipt?.receiptSha256 !== row.post_revalidation_sha256
        || closure?.closureSha256 !== row.closure_sha256
      ))) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_digest_invalid',
        'authenticated source sandwich record failed its durable digest join',
      );
    }
    const chronology = this.readJournalChronology();
    const preEvent = chronology.find(event => (
      event.eventKind === 'authenticated_source_pre_registered'
      && event.referenceType === 'source_sandwich'
      && event.referenceId === row.sandwich_id
    ));
    const expectedPreDetailSha256 = sha256(canonicalJson({
      runId: row.run_id,
      preEvidenceSha256: preEvidence.preEvidenceSha256,
      witnessSha256: preWitness.witnessSha256,
      revalidationReceiptSha256: preRevalidationReceipt.receiptSha256,
    }));
    const postEvent = row.phase === 'closed' ? chronology.find(event => (
      event.eventKind === 'authenticated_source_post_closed'
      && event.referenceType === 'source_sandwich'
      && event.referenceId === row.sandwich_id
    )) : null;
    const expectedPostDetailSha256 = row.phase === 'closed' ? sha256(canonicalJson({
      runId: row.run_id,
      closureSha256: closure.closureSha256,
      postWitnessSha256: postWitness.witnessSha256,
      postRevalidationReceiptSha256: postRevalidationReceipt.receiptSha256,
      chronologyContextSha256: closure.chronologyContextSha256,
    })) : null;
    if (!preEvent || preEvent.ordinal !== Number(row.pre_order_id)
      || preEvent.detailSha256 !== expectedPreDetailSha256
      || (row.phase === 'closed' && (
        !postEvent || postEvent.ordinal !== Number(row.post_order_id)
        || postEvent.detailSha256 !== expectedPostDetailSha256
        || postEvent.ordinal <= preEvent.ordinal
      ))) {
      throw new AttemptJournalError(
        'authenticated_source_sandwich_chronology_invalid',
        'authenticated source sandwich differs from its durable chronology records',
      );
    }
    return {
      sandwichId: row.sandwich_id,
      runId: row.run_id,
      phase: row.phase,
      preEvidence,
      preWitness,
      preRevalidationReceipt,
      preOrderId: Number(row.pre_order_id),
      postWitness,
      postRevalidationReceipt,
      closure,
      postOrderId: row.post_order_id === null ? null : Number(row.post_order_id),
      createdMs: Number(row.created_ms),
      closedMs: row.closed_ms === null ? null : Number(row.closed_ms),
    };
  }

  closeAuthenticatedSourceSecurityClosure({ runId, closure } = {}) {
    const publicClosure = closure?.schema
      === 'apc-authenticated-source-security-closure.v1';
    const brokerClosure = closure?.schema
      === 'apc-authenticated-source-security-closure.v2';
    if (!(publicClosure || brokerClosure)
      || closure.status !== (brokerClosure
        ? 'broker_source_security_value_flow_sandwich_closed'
        : 'source_security_value_flow_sandwich_closed')
      || closure.runId !== runId
      || !SHA256_HEX.test(closure.d3aClosureSha256 ?? '')
      || !SHA256_HEX.test(closure.closureSha256 ?? '')
      || closure.targetRequests !== 0
      || closure.boundary?.sourceProtocolSandwichComplete !== true
      || closure.boundary?.securityProjectionSandwichComplete !== true
      || closure.boundary?.valueFlowProjectionSandwichComplete !== true
      || (brokerClosure
        ? closure.boundary?.brokerMaterializedLifecycleComplete !== true
        : closure.boundary?.brokerMaterializedLifecycleComplete !== undefined)
      || closure.boundary?.installedFreshCaptureComplete !== false
      || closure.boundary?.completeD3 !== false
      || closure.boundary?.realOriginQualified !== false) {
      throw new AttemptJournalError(
        'authenticated_source_security_closure_invalid',
        'D3b closure is malformed, detached, or overclaims its boundary',
      );
    }
    const closureJson = boundedSourceSandwichJson(
      closure,
      'authenticated source security closure',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const run = this.database.prepare(`
        SELECT phase, payload_json, public_json FROM lifecycle_runs WHERE run_id = ?
      `).get(runId);
      const source = this.database.prepare(`
        SELECT phase, closure_sha256, post_order_id
        FROM authenticated_source_sandwiches WHERE run_id = ?
      `).get(runId);
      const existing = this.database.prepare(`
        SELECT 1 FROM authenticated_source_security_closures WHERE run_id = ?
      `).get(runId);
      const brokerLifecycle = brokerClosure ? this.database.prepare(`
        SELECT attestation_sha256, chronology_order_id
        FROM application_broker_lifecycle_value_flow_evidence WHERE run_id = ?
      `).get(runId) : null;
      const payload = run ? JSON.parse(run.payload_json) : null;
      if (!run || run.phase !== 'complete'
        || JSON.parse(run.public_json)?.lifecycleComplete !== true
        || payload?.settledEdges?.at(-1)?.effectRole !== 'cleanup'
        || source?.phase !== 'closed'
        || source.closure_sha256 !== closure.d3aClosureSha256
        || existing) {
        throw new AttemptJournalError(
          existing
            ? 'authenticated_source_security_closure_replay'
            : 'authenticated_source_security_closure_phase_invalid',
          'D3b closure requires one complete lifecycle and one unconsumed closed D3a record',
        );
      }
      const phaseRows = payload.settledEdges.map(edge => this.database.prepare(`
        SELECT phase.phase_intent_sha256, phase.phase_intent_json,
          phase.phase_settlement_json,
          operation.phase_intent_sha256 AS operation_phase_intent_sha256,
          operation.attestation_sha256 AS operation_attestation_sha256
        FROM application_security_phase_evidence AS phase
        LEFT JOIN application_broker_operation_value_flow_evidence AS operation
          ON operation.job_id = phase.job_id
        WHERE phase.job_id = ?
      `).get(edge.childJobId));
      const expectedIntentSchema = brokerClosure
        ? 'apc-application-security-phase-intent.v1'
        : 'apc-application-security-phase-intent.v2';
      const expectedSettlementSchema = brokerClosure
        ? 'apc-application-security-phase-settlement.v1'
        : 'apc-application-security-phase-settlement.v2';
      if (phaseRows.length !== payload.lifecycle.phases.length
        || phaseRows.some(row => !row
          || JSON.parse(row.phase_intent_json).schema
            !== expectedIntentSchema
          || JSON.parse(row.phase_settlement_json ?? 'null')?.schema
            !== expectedSettlementSchema
          || brokerClosure && (
            row.operation_phase_intent_sha256 !== row.phase_intent_sha256
            || !SHA256_HEX.test(row.operation_attestation_sha256 ?? '')
          ))) {
        throw new AttemptJournalError(
          'authenticated_source_security_phase_missing',
          `D3b durable close lacks one settled ${brokerClosure
            ? 'D2-v1 broker record and operation proof'
            : 'D2-v2 public record'} for every lifecycle phase`,
        );
      }
      if (brokerClosure && (!brokerLifecycle
        || brokerLifecycle.attestation_sha256
          !== closure.valueFlowAttestationSha256)) {
        throw new AttemptJournalError(
          'authenticated_source_security_value_flow_missing',
          'broker D3b durable close lacks its exact lifecycle value-flow evidence',
        );
      }
      const chronology = appendChronologyEvent(this.database, {
        eventKind: 'authenticated_source_security_closed',
        referenceType: 'lifecycle_run',
        referenceId: runId,
        detailSha256: sha256(canonicalJson({
          runId,
          d3aClosureSha256: closure.d3aClosureSha256,
          closureSha256: closure.closureSha256,
          valueFlowAttestationSha256: closure.valueFlowAttestationSha256,
          phaseCount: closure.phaseCount,
        })),
        createdMs: now,
      });
      if (chronology.ordinal <= Number(source.post_order_id)
        || brokerClosure
          && chronology.ordinal <= Number(brokerLifecycle.chronology_order_id)) {
        throw new AttemptJournalError(
          'authenticated_source_security_closure_order_invalid',
          'D3b closure was not durably ordered after the D3a post-source record',
        );
      }
      this.database.prepare(`
        INSERT INTO authenticated_source_security_closures(
          run_id, source_closure_sha256, closure_sha256, closure_json,
          close_order_id, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        runId,
        closure.d3aClosureSha256,
        closure.closureSha256,
        closureJson,
        chronology.ordinal,
        now,
      );
      this.database.exec('COMMIT');
      return this.readAuthenticatedSourceSecurityClosure(runId);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSourceSecurityClosure(runId) {
    const row = this.database.prepare(`
      SELECT * FROM authenticated_source_security_closures WHERE run_id = ?
    `).get(runId);
    if (!row) return null;
    const closure = JSON.parse(row.closure_json);
    const event = this.readJournalChronologyEvent(
      'authenticated_source_security_closed',
      'lifecycle_run',
      runId,
    );
    const expectedDetailSha256 = sha256(canonicalJson({
      runId,
      d3aClosureSha256: closure.d3aClosureSha256,
      closureSha256: closure.closureSha256,
      valueFlowAttestationSha256: closure.valueFlowAttestationSha256,
      phaseCount: closure.phaseCount,
    }));
    if (closure.runId !== row.run_id
      || closure.d3aClosureSha256 !== row.source_closure_sha256
      || closure.closureSha256 !== row.closure_sha256
      || !event || event.ordinal !== Number(row.close_order_id)
      || event.detailSha256 !== expectedDetailSha256) {
      throw new AttemptJournalError(
        'authenticated_source_security_closure_digest_invalid',
        'D3b durable record failed its closure or chronology digest join',
      );
    }
    return {
      runId: row.run_id,
      sourceClosureSha256: row.source_closure_sha256,
      closureSha256: row.closure_sha256,
      closure,
      closeOrderId: Number(row.close_order_id),
      createdMs: Number(row.created_ms),
    };
  }

  closeAuthenticatedFreshCapture({
    runId,
    preCapture,
    postCapture,
    closure,
  } = {}) {
    // New writes require the structured-selection family. Historical v1/v2
    // closures remain readable below but are never upgraded or re-admitted.
    const brokerClosure = closure?.schema
      === 'apc-authenticated-fresh-capture-closure.v4';
    if (preCapture?.schema !== 'apc-authenticated-fresh-capture-summary.v3'
      || preCapture.phase !== 'pre'
      || postCapture?.schema !== 'apc-authenticated-fresh-capture-summary.v3'
      || postCapture.phase !== 'post'
      || !SHA256_HEX.test(preCapture.captureSha256 ?? '')
      || !SHA256_HEX.test(postCapture.captureSha256 ?? '')
      || !(
        closure?.schema === 'apc-authenticated-fresh-capture-closure.v3'
        || brokerClosure
      )
      || closure.status !== (brokerClosure
        ? 'installed_broker_fresh_capture_closed'
        : 'installed_fresh_capture_closed')
      || closure.runId !== runId
      || closure.preCaptureSha256 !== preCapture.captureSha256
      || closure.postCaptureSha256 !== postCapture.captureSha256
      || !SHA256_HEX.test(closure.closureSha256 ?? '')
      || closure.targetRequests !== 0
      || closure.boundary?.sourceProtocolSandwichComplete !== true
      || closure.boundary?.securityProjectionSandwichComplete !== true
      || closure.boundary?.valueFlowProjectionSandwichComplete !== true
      || (brokerClosure
        ? closure.boundary?.brokerMaterializedLifecycleComplete !== true
        : closure.boundary?.brokerMaterializedLifecycleComplete !== undefined)
      || closure.boundary?.installedFreshCaptureComplete !== true
      || closure.boundary?.completeD3 !== true
      || closure.boundary?.realOriginQualified !== false) {
      throw new AttemptJournalError(
        'authenticated_fresh_capture_closure_invalid',
        'D3c closure is malformed, detached, or overclaims real-origin qualification',
      );
    }
    const preJson = boundedSourceSandwichJson(preCapture, 'D3c pre-capture summary');
    const postJson = boundedSourceSandwichJson(postCapture, 'D3c post-capture summary');
    const closureJson = boundedSourceSandwichJson(closure, 'D3c closure');
    assertStructuredFreshCaptureCommitments(
      JSON.parse(preJson), JSON.parse(postJson), JSON.parse(closureJson),
      'authenticated_fresh_capture_closure_invalid',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const run = this.database.prepare(`
        SELECT phase, session_scope_id, account_binding_sha256
        FROM lifecycle_runs WHERE run_id = ?
      `).get(runId);
      const source = this.database.prepare(`
        SELECT phase, pre_witness_sha256, pre_revalidation_sha256,
          post_witness_sha256, post_revalidation_sha256
        FROM authenticated_source_sandwiches WHERE run_id = ?
      `).get(runId);
      const security = this.database.prepare(`
        SELECT closure_sha256, close_order_id
        FROM authenticated_source_security_closures WHERE run_id = ?
      `).get(runId);
      const existing = this.database.prepare(`
        SELECT 1 FROM authenticated_fresh_capture_closures WHERE run_id = ?
      `).get(runId);
      const capturesMatch = source
        && source.pre_witness_sha256 === preCapture.witnessSha256
        && source.pre_revalidation_sha256 === preCapture.revalidationReceiptSha256
        && source.post_witness_sha256 === postCapture.witnessSha256
        && source.post_revalidation_sha256 === postCapture.revalidationReceiptSha256;
      if (!run || run.phase !== 'complete' || source?.phase !== 'closed'
        || !security || security.closure_sha256 !== closure.d3bClosureSha256
        || run.session_scope_id !== preCapture.sessionScopeId
        || run.session_scope_id !== postCapture.sessionScopeId
        || run.account_binding_sha256 !== preCapture.accountBindingSha256
        || run.account_binding_sha256 !== postCapture.accountBindingSha256
        || !capturesMatch || existing) {
        throw new AttemptJournalError(
          existing
            ? 'authenticated_fresh_capture_closure_replay'
            : 'authenticated_fresh_capture_closure_phase_invalid',
          'D3c closure requires exact fresh captures over one complete D3b run',
        );
      }
      const chronology = appendChronologyEvent(this.database, {
        eventKind: 'authenticated_fresh_capture_closed',
        referenceType: 'lifecycle_run',
        referenceId: runId,
        detailSha256: sha256(canonicalJson({
          runId,
          d3bClosureSha256: closure.d3bClosureSha256,
          preCaptureSha256: preCapture.captureSha256,
          postCaptureSha256: postCapture.captureSha256,
          closureSha256: closure.closureSha256,
        })),
        createdMs: now,
      });
      if (chronology.ordinal <= Number(security.close_order_id)) {
        throw new AttemptJournalError(
          'authenticated_fresh_capture_closure_order_invalid',
          'D3c closure was not durably ordered after D3b',
        );
      }
      this.database.prepare(`
        INSERT INTO authenticated_fresh_capture_closures(
          run_id, source_security_closure_sha256,
          pre_capture_sha256, pre_capture_json,
          post_capture_sha256, post_capture_json,
          closure_sha256, closure_json, close_order_id, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        runId,
        closure.d3bClosureSha256,
        preCapture.captureSha256,
        preJson,
        postCapture.captureSha256,
        postJson,
        closure.closureSha256,
        closureJson,
        chronology.ordinal,
        now,
      );
      this.database.exec('COMMIT');
      return this.readAuthenticatedFreshCaptureClosure(runId);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedFreshCaptureClosure(runId) {
    const row = this.database.prepare(`
      SELECT * FROM authenticated_fresh_capture_closures WHERE run_id = ?
    `).get(runId);
    if (!row) return null;
    const preCapture = JSON.parse(row.pre_capture_json);
    const postCapture = JSON.parse(row.post_capture_json);
    const closure = JSON.parse(row.closure_json);
    if (preCapture.schema === 'apc-authenticated-fresh-capture-summary.v3'
      || postCapture.schema === 'apc-authenticated-fresh-capture-summary.v3') {
      assertStructuredFreshCaptureCommitments(preCapture, postCapture, closure,
        'authenticated_fresh_capture_closure_digest_invalid');
    } else if (preCapture.schema !== 'apc-authenticated-fresh-capture-summary.v2'
      || postCapture.schema !== 'apc-authenticated-fresh-capture-summary.v2'
      || ![
        'apc-authenticated-fresh-capture-closure.v1',
        'apc-authenticated-fresh-capture-closure.v2',
      ].includes(closure.schema)) {
      throw new AttemptJournalError(
        'authenticated_fresh_capture_closure_digest_invalid',
        'D3c durable record has no recognized historical or structured schema family',
      );
    }
    const event = this.readJournalChronologyEvent(
      'authenticated_fresh_capture_closed',
      'lifecycle_run',
      runId,
    );
    const expectedDetailSha256 = sha256(canonicalJson({
      runId,
      d3bClosureSha256: closure.d3bClosureSha256,
      preCaptureSha256: preCapture.captureSha256,
      postCaptureSha256: postCapture.captureSha256,
      closureSha256: closure.closureSha256,
    }));
    if (preCapture.captureSha256 !== row.pre_capture_sha256
      || postCapture.captureSha256 !== row.post_capture_sha256
      || closure.runId !== row.run_id
      || closure.d3bClosureSha256 !== row.source_security_closure_sha256
      || closure.preCaptureSha256 !== row.pre_capture_sha256
      || closure.postCaptureSha256 !== row.post_capture_sha256
      || closure.closureSha256 !== row.closure_sha256
      || !event || event.ordinal !== Number(row.close_order_id)
      || event.detailSha256 !== expectedDetailSha256) {
      throw new AttemptJournalError(
        'authenticated_fresh_capture_closure_digest_invalid',
        'D3c durable record failed its capture, closure, or chronology digest join',
      );
    }
    return {
      runId: row.run_id,
      sourceSecurityClosureSha256: row.source_security_closure_sha256,
      preCapture,
      postCapture,
      closure,
      closeOrderId: Number(row.close_order_id),
      createdMs: Number(row.created_ms),
    };
  }

  startAuthFlow({ flowId = randomUUID(), inputSha256, ownerGeneration, publicState = {} }) {
    if (typeof flowId !== 'string' || !/^[0-9a-f-]{36}$/iu.test(flowId)) {
      throw new AttemptJournalError('auth_flow_identity_invalid', 'auth flow ID is invalid');
    }
    if (!SHA256_HEX.test(inputSha256 ?? '')) throw new AttemptJournalError('input_hash_invalid', 'auth flow input hash must be SHA-256 hex');
    if (typeof ownerGeneration !== 'string' || ownerGeneration.length === 0 || Buffer.byteLength(ownerGeneration, 'utf8') > 256) {
      throw new AttemptJournalError('auth_flow_identity_invalid', 'auth flow owner generation is invalid');
    }
    const publicJson = boundedPublicJson(publicState, 'auth flow public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertPristineAuthenticatedSessionAuthorityIdentityInTransaction(flowId);
      this.database.prepare('INSERT INTO auth_flows VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(flowId, 'authenticating', inputSha256, ownerGeneration, publicJson, now, now);
      this.database.prepare('INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(flowId, 0, 'authenticating', publicJson, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return flowId;
  }

  restartAuthFlow({
    flowId,
    inputSha256,
    ownerGeneration,
    expectedOwnerGeneration,
    expectedPhase,
    publicState = {},
  } = {}) {
    if (typeof flowId !== 'string' || !UUID.test(flowId)
      || !SHA256_HEX.test(inputSha256 ?? '')
      || typeof ownerGeneration !== 'string' || ownerGeneration.length === 0
      || Buffer.byteLength(ownerGeneration, 'utf8') > 256
      || typeof expectedOwnerGeneration !== 'string'
      || expectedOwnerGeneration.length === 0
      || Buffer.byteLength(expectedOwnerGeneration, 'utf8') > 256
      || typeof expectedPhase !== 'string') {
      throw new AttemptJournalError(
        'auth_flow_identity_invalid',
        'reauthenticated flow identity is invalid',
      );
    }
    if (!AUTH_FLOW_RESTART_PHASES.has(expectedPhase)) {
      throw new AttemptJournalError(
        'auth_flow_reauthentication_phase_invalid',
        'authentication flow is not eligible for a replacement generation',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'auth flow public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const current = this.database.prepare(
        'SELECT phase, input_sha256, owner_generation FROM auth_flows WHERE flow_id = ?',
      ).get(flowId);
      if (!current) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (current.phase !== expectedPhase
        || current.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_reauthentication_race',
          'authentication flow changed before replacement ownership was acquired',
        );
      }
      if (current.input_sha256 !== inputSha256) {
        throw new AttemptJournalError(
          'authenticated_session_binding_mismatch',
          'replacement authentication differs from the stable session binding',
        );
      }
      const currentCheckpoint = this.database.prepare(`
        SELECT checkpoint_epoch FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND phase IN ('active', 'restore_claimed')
        LIMIT 1
      `).get(flowId);
      if (currentCheckpoint) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_restore_required',
          'a durable authenticated session must be restored or closed before reauthentication',
        );
      }
      if (authorityMutation.verified) {
        const priorAuthority = authorityMutation.verified.latest.restoreAuthority;
        const replacementState = JSON.parse(publicJson);
        if (!priorAuthority.terminal
          || ownerGeneration === expectedOwnerGeneration
          || replacementState?.sessionGeneration
            !== priorAuthority.flow.sessionGeneration + 1) {
          throw new AttemptJournalError(
            'authenticated_session_authority_reauthentication_enrollment_invalid',
            'headed reauthentication requires one terminal owner and flow-generation enrollment',
          );
        }
      }
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      const ordinal = Number(this.database.prepare(
        'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM auth_flow_events WHERE flow_id = ?',
      ).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'authenticating', ?, ?)
      `).run(flowId, ordinal, publicJson, now);
      const changed = this.database.prepare(`
        UPDATE auth_flows
        SET phase = 'authenticating', owner_generation = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = ? AND owner_generation = ?
      `).run(
        ownerGeneration,
        publicJson,
        now,
        flowId,
        expectedPhase,
        expectedOwnerGeneration,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'auth_flow_reauthentication_race',
          'authentication flow changed before replacement ownership was acquired',
        );
      }
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return flowId;
  }

  transitionAuthFlow(flowId, nextPhase, publicState = {}, {
    expectedOwnerGeneration,
    expectedPhase = null,
    replacementOwnerGeneration = null,
  } = {}) {
    if (typeof expectedOwnerGeneration !== 'string'
      || expectedOwnerGeneration.length === 0
      || Buffer.byteLength(expectedOwnerGeneration, 'utf8') > 256
      || replacementOwnerGeneration !== null
        && (typeof replacementOwnerGeneration !== 'string'
          || replacementOwnerGeneration.length === 0
          || Buffer.byteLength(replacementOwnerGeneration, 'utf8') > 256)
      || expectedPhase !== null && typeof expectedPhase !== 'string') {
      throw new AttemptJournalError(
        'auth_flow_owner_generation_invalid',
        'auth flow transition requires an exact owner generation',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'auth flow public state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const current = this.database.prepare(
        'SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?',
      ).get(flowId);
      if (!current) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (current.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'auth flow owner generation changed before transition',
        );
      }
      if (expectedPhase !== null && current.phase !== expectedPhase) {
        throw new AttemptJournalError(
          'auth_flow_transition_race',
          'auth flow phase changed before transition',
        );
      }
      validateTransition('auth_flow', current.phase, nextPhase);
      if (authorityMutation.verified
        && (!authorityMutation.verified.latest.restoreAuthority.terminal
          || nextPhase === 'authenticated_warm')) {
        throw new AttemptJournalError(
          nextPhase === 'authenticated_warm'
            ? 'authenticated_session_authority_checkpoint_activation_required'
            : 'authenticated_session_authority_terminalization_required',
          nextPhase === 'authenticated_warm'
            ? 'headed authenticated-warm transition requires atomic checkpoint activation'
            : 'headed live flow terminalization requires the checkpoint protocol',
        );
      }
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      const ordinal = Number(this.database.prepare(
        'SELECT coalesce(max(ordinal), -1) + 1 AS value FROM auth_flow_events WHERE flow_id = ?',
      ).get(flowId).value);
      this.database.prepare('INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(flowId, ordinal, nextPhase, publicJson, now);
      const changed = this.database.prepare(`
        UPDATE auth_flows
        SET phase = ?, owner_generation = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = ? AND owner_generation = ?
      `).run(
        nextPhase,
        replacementOwnerGeneration ?? expectedOwnerGeneration,
        publicJson,
        now,
        flowId,
        current.phase,
        expectedOwnerGeneration,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'auth_flow_transition_race',
          'auth flow changed before transition could commit',
        );
      }
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthFlow(flowId) {
    const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?').get(flowId);
    if (!flow) return null;
    const events = this.database.prepare('SELECT ordinal, phase, detail_json, created_ms FROM auth_flow_events WHERE flow_id = ? ORDER BY ordinal').all(flowId)
      .map(event => ({
        ordinal: Number(event.ordinal),
        phase: event.phase,
        detail: JSON.parse(event.detail_json),
        createdMs: Number(event.created_ms),
      }));
    return {
      flowId: flow.flow_id,
      phase: flow.phase,
      inputSha256: flow.input_sha256,
      ownerGeneration: flow.owner_generation,
      publicState: JSON.parse(flow.public_json),
      createdMs: Number(flow.created_ms),
      updatedMs: Number(flow.updated_ms),
      events,
    };
  }

  recordAuthenticatedSessionCheckpoint({
    capsule,
    expectedOwnerGeneration,
    activatePublicState = null,
    capturedAtMs = null,
    nowMs = Date.now(),
  } = {}) {
    const now = checkedCheckpointNowMs(nowMs);
    const captured = capturedAtMs === null ? now : checkedCheckpointNowMs(capturedAtMs);
    checkedCheckpointOwnerGeneration(expectedOwnerGeneration, 'expected owner generation');
    if (captured > now) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_time_invalid',
        'authenticated session checkpoint capture time is in the future',
      );
    }
    const durable = validatedAuthenticatedSessionCheckpointCapsule(capsule, { nowMs: now });
    let activationJson = null;
    if (activatePublicState !== null) {
      if (activatePublicState?.schema !== 'uwc-auth-flow-status.v1'
        || activatePublicState.flowId !== durable.context.flowId
        || activatePublicState.status !== 'authenticated_warm'
        || activatePublicState.sessionHandle !== durable.context.flowId
        || activatePublicState.sessionGeneration !== durable.context.sessionGeneration
        || activatePublicState.absoluteExpiresAtMs !== durable.context.expiresAtMs
        || activatePublicState.presencePlanDigest !== durable.context.presencePlanDigest
        || activatePublicState.reusable !== true
        || activatePublicState.dispatched !== false) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_activation_invalid',
          'checkpoint activation state is not one exact reusable warm session',
        );
      }
      activationJson = boundedPublicJson(
        activatePublicState,
        'authenticated session checkpoint activation state',
      );
    }
    checkedCheckpointIdentity(
      durable.context.flowId,
      durable.context.checkpointEpoch,
      durable.capsuleSha256,
    );
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(
        durable.context.flowId,
      );
      if (authorityMutation.verified === null) {
        this.#assertAuthenticatedSessionAuthorityFlowMaterializationInTransaction(
          durable.context.flowId,
        );
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation, public_json FROM auth_flows WHERE flow_id = ?
      `).get(durable.context.flowId);
      if (!flow) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (!['authenticating', 'authenticated_warm'].includes(flow.phase)) {
        throw new AttemptJournalError(
          'authenticated_session_phase_invalid',
          'authenticated session checkpoint requires an authenticating or warm session',
        );
      }
      if (flow.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'auth flow owner generation changed before checkpoint recording',
        );
      }
      if (flow.phase === 'authenticating' && activationJson === null) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_activation_invalid',
          'checkpoint activation must be atomic only for an authenticating flow',
        );
      }
      const flowPublicState = authenticatedSessionAuthorityParsedPublicJson(
        flow.public_json,
        'authenticated-session checkpoint flow public state',
      ).parsed;
      if (flowPublicState?.sessionGeneration !== durable.context.sessionGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_generation_mismatch',
          'checkpoint session generation differs from the warm flow',
        );
      }
      const existingRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND checkpoint_epoch = ?
      `).get(durable.context.flowId, durable.context.checkpointEpoch);
      if (existingRow) {
        const existing = authenticatedSessionCheckpointFromDatabaseRow(
          this.database,
          existingRow,
        );
        if (existing.phase === 'active'
          && existing.capsuleSha256 === durable.capsuleSha256
          && existing.capturedAtMs === captured
          && existing.sealedOwnerGeneration === expectedOwnerGeneration
          && (activationJson === null
            || flow.phase === 'authenticated_warm'
              && canonicalJson(JSON.parse(flow.public_json))
                === canonicalJson(JSON.parse(activationJson)))) {
          this.database.exec('COMMIT');
          return {
            recorded: false,
            checkpoint: authenticatedSessionCheckpointResult(existing),
          };
        }
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_conflict',
          'checkpoint epoch already has different durable state',
        );
      }
      if (flow.phase === 'authenticated_warm' && activationJson !== null) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_activation_invalid',
          'warm flow cannot atomically activate a new checkpoint',
        );
      }
      const latestRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? ORDER BY checkpoint_epoch DESC LIMIT 1
      `).get(durable.context.flowId);
      const latest = authenticatedSessionCheckpointFromDatabaseRow(this.database, latestRow);
      const expectedEpoch = latest ? latest.checkpointEpoch + 1 : 1;
      const expectedPredecessor = latest?.capsuleSha256 ?? null;
      const sessionGenerationContinuous = latest === null
        || (flow.phase === 'authenticating'
          ? durable.context.sessionGeneration > latest.sessionGeneration
          : durable.context.sessionGeneration === latest.sessionGeneration);
      if (!Number.isSafeInteger(expectedEpoch)
        || !sessionGenerationContinuous
        || durable.context.checkpointEpoch !== expectedEpoch
        || durable.context.previousCheckpointSha256 !== expectedPredecessor
        || latest !== null && captured < latest.capturedAtMs
        || latest?.sessionGeneration === durable.context.sessionGeneration
          && !sameAuthenticatedSessionCheckpointBindings(latest, durable.context)) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_predecessor_invalid',
          'checkpoint does not extend the exact durable predecessor',
        );
      }
      const currentRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND phase IN ('active', 'restore_claimed')
      `).get(durable.context.flowId);
      const current = authenticatedSessionCheckpointFromDatabaseRow(this.database, currentRow);
      if (flow.phase === 'authenticating' && current !== null) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_phase_invalid',
          'authenticating flow may record only a new-generation checkpoint with no reusable head',
        );
      }
      if (current && current.phase !== 'active') {
        throw new AttemptJournalError(
          'authenticated_session_restore_claimed',
          'a live checkpoint cannot replace an outstanding restore claim',
        );
      }
      if (current && current.sealedOwnerGeneration !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_owner_mismatch',
          'live checkpoint source owner differs from the warm flow',
        );
      }
      this.#assertAuthenticatedSessionAuthorityCheckpointCapacityInTransaction(
        durable.context.flowId,
      );
      if (activationJson !== null) {
        this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(
          durable.context.flowId,
        );
      }
      if (current) {
        const changed = this.database.prepare(`
          UPDATE authenticated_session_checkpoints
          SET phase = 'superseded', capsule_json = NULL, updated_ms = ?
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'active'
            AND capsule_sha256 = ? AND restore_fence = ?
            AND sealed_owner_generation = ? AND session_generation = ?
            AND expires_at_ms = ? AND readback_only = ?
        `).run(
          now,
          current.flowId,
          current.checkpointEpoch,
          current.capsuleSha256,
          current.restoreFence,
          current.sealedOwnerGeneration,
          current.sessionGeneration,
          current.expiresAtMs,
          current.readbackOnly ? 1 : 0,
        );
        if (changed.changes !== 1) {
          throw new AttemptJournalError(
            'authenticated_session_checkpoint_race',
            'checkpoint head changed before live rotation',
          );
        }
        appendAuthenticatedSessionCheckpointChronology(this.database, {
          eventKind: 'authenticated_session_checkpoint_superseded',
          referenceId: `${current.flowId}:${current.checkpointEpoch}:record:${expectedEpoch}`,
          checkpoint: { ...current, phase: 'superseded' },
          createdMs: now,
          detail: { successorCapsuleSha256: durable.capsuleSha256 },
        });
      }
      insertAuthenticatedSessionCheckpoint(this.database, {
        durable,
        phase: 'active',
        capturedAtMs: captured,
        sealedOwnerGeneration: expectedOwnerGeneration,
        restoreFence: latest?.restoreFence ?? 0,
        readbackOnly: latest?.sessionGeneration === durable.context.sessionGeneration
          ? latest.readbackOnly : false,
        createdMs: now,
      });
      const checkpoint = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(durable.context.flowId, durable.context.checkpointEpoch),
      );
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_checkpoint_recorded',
        referenceId: `${checkpoint.flowId}:${checkpoint.checkpointEpoch}`,
        checkpoint,
        createdMs: now,
        detail: {
          capturedAtMs: checkpoint.capturedAtMs,
          expiresAtMs: checkpoint.expiresAtMs,
          sealedOwnerGenerationSha256: sha256(checkpoint.sealedOwnerGeneration),
        },
      });
      if (activationJson !== null) {
        validateTransition('auth_flow', flow.phase, 'authenticated_warm');
        const ordinal = Number(this.database.prepare(`
          SELECT coalesce(max(ordinal), -1) + 1 AS value
          FROM auth_flow_events WHERE flow_id = ?
        `).get(checkpoint.flowId).value);
        this.database.prepare(`
          INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
          VALUES (?, ?, 'authenticated_warm', ?, ?)
        `).run(checkpoint.flowId, ordinal, activationJson, now);
        const activated = this.database.prepare(`
          UPDATE auth_flows
          SET phase = 'authenticated_warm', public_json = ?, updated_ms = ?
          WHERE flow_id = ? AND phase = 'authenticating'
            AND owner_generation = ?
        `).run(
          activationJson,
          now,
          checkpoint.flowId,
          expectedOwnerGeneration,
        );
        if (activated.changes !== 1) {
          throw new AttemptJournalError(
            'authenticated_session_checkpoint_activation_race',
            'auth flow changed before checkpoint activation',
          );
        }
      }
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, {
        allowFirstCheckpointEnrollment: true,
        nowMs: now,
      });
      this.database.exec('COMMIT');
      return {
        recorded: true,
        activated: activationJson !== null,
        checkpoint: authenticatedSessionCheckpointResult(checkpoint),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSessionCheckpoint(flowId, checkpointEpoch) {
    checkedCheckpointIdentity(flowId, checkpointEpoch);
    return authenticatedSessionCheckpointResult(
      authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(flowId, checkpointEpoch),
      ),
    );
  }

  readCurrentAuthenticatedSessionCheckpoint(flowId) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_identity_invalid',
        'authenticated session checkpoint flow identity is invalid',
      );
    }
    return authenticatedSessionCheckpointResult(
      authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND phase IN ('active', 'restore_claimed')
        `).get(flowId),
      ),
    );
  }

  readLatestAuthenticatedSessionCheckpoint(flowId) {
    if (!UUID.test(flowId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_identity_invalid',
        'authenticated session checkpoint flow identity is invalid',
      );
    }
    return authenticatedSessionCheckpointResult(
      authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? ORDER BY checkpoint_epoch DESC LIMIT 1
        `).get(flowId),
      ),
    );
  }

  listRestorableAuthenticatedSessionCheckpoints({ nowMs = Date.now() } = {}) {
    const now = checkedCheckpointNowMs(nowMs);
    return this.database.prepare(`
      SELECT checkpoint.* FROM authenticated_session_checkpoints AS checkpoint
      JOIN auth_flows AS flow ON flow.flow_id = checkpoint.flow_id
      WHERE flow.phase = 'authenticated_warm' AND checkpoint.expires_at_ms > ?
        AND (
          checkpoint.phase = 'active'
          OR checkpoint.phase = 'restore_claimed'
            AND checkpoint.claim_lease_expires_ms <= ?
        )
      ORDER BY checkpoint.flow_id
    `).all(now, now).map(row => {
      const checkpoint = authenticatedSessionCheckpointFromDatabaseRow(this.database, row);
      const stagedRow = checkpoint.phase === 'restore_claimed'
        ? this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND phase = 'restore_staged'
            AND previous_checkpoint_sha256 = ? AND parent_restore_fence = ?
        `).get(
          checkpoint.flowId,
          checkpoint.capsuleSha256,
          checkpoint.restoreFence,
        )
        : null;
      const stagedSuccessor = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        stagedRow,
      );
      return {
        checkpoint: authenticatedSessionCheckpointResult(checkpoint),
        stagedSuccessor: authenticatedSessionCheckpointResult(stagedSuccessor),
        recoveryMode: stagedSuccessor
          ? 'reclaim_staged_successor'
          : checkpoint.phase === 'restore_claimed'
            ? 'reclaim_expired_claim'
            : 'claim_active',
      };
    });
  }

  listPendingAuthenticatedSessionRestoreClaims({ nowMs = Date.now() } = {}) {
    const now = checkedCheckpointNowMs(nowMs);
    return this.database.prepare(`
      SELECT checkpoint.* FROM authenticated_session_checkpoints AS checkpoint
      JOIN auth_flows AS flow ON flow.flow_id = checkpoint.flow_id
      WHERE flow.phase = 'authenticated_warm'
        AND checkpoint.phase = 'restore_claimed'
        AND checkpoint.expires_at_ms > ?
        AND checkpoint.claim_lease_expires_ms > ?
      ORDER BY checkpoint.flow_id
    `).all(now, now).map(row => {
      const checkpoint = authenticatedSessionCheckpointFromDatabaseRow(this.database, row);
      const stagedRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND phase = 'restore_staged'
          AND previous_checkpoint_sha256 = ? AND parent_restore_fence = ?
      `).get(
        checkpoint.flowId,
        checkpoint.capsuleSha256,
        checkpoint.restoreFence,
      );
      const stagedSuccessor = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        stagedRow,
      );
      return {
        checkpoint: authenticatedSessionCheckpointResult(checkpoint),
        stagedSuccessor: authenticatedSessionCheckpointResult(stagedSuccessor),
        recoveryMode: 'wait_for_claim_lease',
        retryAtMs: checkpoint.claimLeaseExpiresMs,
      };
    });
  }

  listExpiredAuthenticatedSessionCheckpoints({ nowMs = Date.now() } = {}) {
    const now = checkedCheckpointNowMs(nowMs);
    return this.database.prepare(`
      SELECT checkpoint.* FROM authenticated_session_checkpoints AS checkpoint
      JOIN auth_flows AS flow ON flow.flow_id = checkpoint.flow_id
      WHERE flow.phase = 'authenticated_warm'
        AND checkpoint.phase IN ('active', 'restore_claimed')
        AND checkpoint.expires_at_ms <= ?
      ORDER BY checkpoint.flow_id
    `).all(now).map(row => {
      const checkpoint = authenticatedSessionCheckpointFromDatabaseRow(this.database, row);
      const stagedRow = checkpoint.phase === 'restore_claimed'
        ? this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND phase = 'restore_staged'
            AND previous_checkpoint_sha256 = ? AND parent_restore_fence = ?
        `).get(
          checkpoint.flowId,
          checkpoint.capsuleSha256,
          checkpoint.restoreFence,
        )
        : null;
      const stagedSuccessor = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        stagedRow,
      );
      return {
        checkpoint: authenticatedSessionCheckpointResult(checkpoint),
        stagedSuccessor: authenticatedSessionCheckpointResult(stagedSuccessor),
        cleanupMode: stagedSuccessor
          ? 'expire_claimed_and_staged'
          : checkpoint.phase === 'restore_claimed'
            ? 'expire_claimed'
            : 'expire_active',
      };
    });
  }

  claimAuthenticatedSessionRestore({
    flowId,
    checkpointEpoch,
    capsuleSha256,
    expectedOwnerGeneration,
    ownerGeneration,
    leaseDurationMs,
    nowMs = Date.now(),
  } = {}) {
    checkedCheckpointIdentity(flowId, checkpointEpoch, capsuleSha256);
    checkedCheckpointOwnerGeneration(expectedOwnerGeneration, 'expected owner generation');
    checkedCheckpointClaim({ ownerGeneration, leaseDurationMs });
    if (ownerGeneration === expectedOwnerGeneration) {
      throw new AttemptJournalError(
        'authenticated_session_restore_owner_reuse',
        'restore claim must fence the prior owner with a distinct generation',
      );
    }
    const now = checkedCheckpointNowMs(nowMs);
    const requestedLeaseExpiresMs = now + leaseDurationMs;
    if (!Number.isSafeInteger(requestedLeaseExpiresMs)) {
      throw new AttemptJournalError(
        'authenticated_session_restore_claim_invalid',
        'authenticated session restore lease exceeds the integer range',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const currentRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND phase IN ('active', 'restore_claimed')
      `).get(flowId);
      const current = authenticatedSessionCheckpointFromDatabaseRow(this.database, currentRow);
      if (!current || current.checkpointEpoch !== checkpointEpoch
        || current.capsuleSha256 !== capsuleSha256) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_mismatch',
          'restore claim does not name the exact current checkpoint',
        );
      }
      if (current.expiresAtMs <= now) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_expired',
          'authenticated session checkpoint expired before restore claim',
        );
      }
      if (current.phase === 'restore_claimed'
        && current.claimLeaseExpiresMs > now) {
        this.database.exec('COMMIT');
        return {
          claimed: false,
          reason: 'busy',
          checkpoint: authenticatedSessionCheckpointResult(current),
        };
      }
      if (current.phase === 'restore_claimed') {
        const staged = this.database.prepare(`
          SELECT 1 FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND phase = 'restore_staged'
            AND previous_checkpoint_sha256 = ? AND parent_restore_fence = ?
        `).get(flowId, current.capsuleSha256, current.restoreFence);
        if (staged) {
          throw new AttemptJournalError(
            'authenticated_session_restore_staged_recovery_required',
            'expired restore claim has a non-adoptable staged successor',
          );
        }
      }
      const leaseExpiresMs = Math.min(requestedLeaseExpiresMs, current.expiresAtMs);
      const flow = this.database.prepare(`
        SELECT * FROM auth_flows WHERE flow_id = ?
      `).get(flowId);
      if (!flow) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (flow.phase !== 'authenticated_warm') {
        throw new AttemptJournalError(
          'authenticated_session_phase_invalid',
          'authenticated session is not warm enough to restore',
        );
      }
      if (flow.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'auth flow owner generation changed before restore claim',
        );
      }
      const flowPublicState = JSON.parse(flow.public_json);
      if (flowPublicState?.sessionGeneration !== current.sessionGeneration
        || current.phase === 'active'
          && current.sealedOwnerGeneration !== expectedOwnerGeneration
        || current.phase === 'restore_claimed'
          && current.claimOwnerGeneration !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_owner_mismatch',
          'checkpoint generation or source owner differs from the warm flow',
        );
      }
      const unknownOperation = Number(this.database.prepare(`
        SELECT EXISTS(
          SELECT 1 FROM authenticated_session_operations
          WHERE flow_id = ? AND session_generation = ? AND phase = 'in_progress'
        ) AS value
      `).get(flowId, current.sessionGeneration).value) === 1;
      const readbackOnly = current.readbackOnly || unknownOperation;
      const restoreFence = current.restoreFence + 1;
      if (!Number.isSafeInteger(restoreFence)) {
        throw new AttemptJournalError(
          'authenticated_session_restore_fence_exhausted',
          'authenticated session restore fence cannot advance safely',
        );
      }
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      const { claimToken, claimTokenSha256 } = newCheckpointClaimToken();
      const changed = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = 'restore_claimed', restore_fence = ?,
          claim_owner_generation = ?, claim_token_sha256 = ?,
          claim_lease_expires_ms = ?, readback_only = ?, updated_ms = ?
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = ?
          AND capsule_sha256 = ? AND restore_fence = ?
          ${current.phase === 'restore_claimed'
            ? `AND claim_owner_generation = ? AND claim_token_sha256 = ?
              AND claim_lease_expires_ms = ? AND claim_lease_expires_ms <= ?`
            : 'AND sealed_owner_generation = ?'}
      `).run(
        restoreFence,
        ownerGeneration,
        claimTokenSha256,
        leaseExpiresMs,
        readbackOnly ? 1 : 0,
        now,
        flowId,
        checkpointEpoch,
        current.phase,
        capsuleSha256,
        current.restoreFence,
        ...(current.phase === 'restore_claimed'
          ? [
            current.claimOwnerGeneration,
            current.claimTokenSha256,
            current.claimLeaseExpiresMs,
            now,
          ]
          : [expectedOwnerGeneration]),
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_race',
          'checkpoint changed before restore claim could commit',
        );
      }
      const publicJson = authenticatedSessionCheckpointFlowPublicJson(flow, {
        status: 'authenticated_warm',
        reusable: false,
        restoreStatus: 'presence_pending',
        readbackOnly,
        checkpointEpoch,
        checkpointSha256: capsuleSha256,
        dispatched: false,
      });
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'authenticated_warm', ?, ?)
      `).run(flowId, ordinal, publicJson, now);
      const flowChange = this.database.prepare(`
        UPDATE auth_flows
        SET owner_generation = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = 'authenticated_warm'
          AND owner_generation = ?
      `).run(ownerGeneration, publicJson, now, flowId, expectedOwnerGeneration);
      if (flowChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_race',
          'auth flow changed before restore ownership transfer',
        );
      }
      const claimed = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(flowId, checkpointEpoch),
      );
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_restore_claimed',
        referenceId: `${flowId}:${checkpointEpoch}:${restoreFence}`,
        checkpoint: claimed,
        createdMs: now,
        detail: {
          ownerGenerationSha256: sha256(ownerGeneration),
          claimLeaseExpiresMs: leaseExpiresMs,
          unknownOperation,
        },
      });
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return {
        claimed: true,
        claimToken,
        checkpoint: authenticatedSessionCheckpointResult(claimed),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  stageAuthenticatedSessionRestore({
    capsule,
    parentCheckpointEpoch,
    parentCapsuleSha256,
    ownerGeneration,
    claimToken,
    restoreFence,
    capturedAtMs = null,
    nowMs = Date.now(),
  } = {}) {
    const now = checkedCheckpointNowMs(nowMs);
    const captured = capturedAtMs === null ? now : checkedCheckpointNowMs(capturedAtMs);
    const durable = validatedAuthenticatedSessionCheckpointCapsule(capsule, { nowMs: now });
    checkedCheckpointIdentity(
      durable.context.flowId,
      parentCheckpointEpoch,
      parentCapsuleSha256,
    );
    checkedCheckpointClaim({ ownerGeneration, claimToken, restoreFence });
    const claimTokenSha256 = checkpointClaimTokenSha256(claimToken);
    if (captured > now || captured >= durable.context.expiresAtMs) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_time_invalid',
        'staged checkpoint capture time is invalid',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(
        durable.context.flowId,
      );
      const parentRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_claimed'
      `).get(durable.context.flowId, parentCheckpointEpoch);
      const parent = authenticatedSessionCheckpointFromDatabaseRow(this.database, parentRow);
      if (!parent || parent.capsuleSha256 !== parentCapsuleSha256
        || parent.claimOwnerGeneration !== ownerGeneration
        || parent.claimTokenSha256 !== claimTokenSha256
        || parent.restoreFence !== restoreFence
        || parent.claimLeaseExpiresMs <= now
        || parent.expiresAtMs <= now) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_mismatch',
          'staged checkpoint does not match a live exact restore claim',
        );
      }
      if (durable.context.checkpointEpoch !== parent.checkpointEpoch + 1
        || durable.context.previousCheckpointSha256 !== parent.capsuleSha256
        || captured < parent.capturedAtMs
        || !sameAuthenticatedSessionCheckpointBindings(parent, durable.context)) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_predecessor_invalid',
          'staged checkpoint does not exactly extend its claimed parent',
        );
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?
      `).get(parent.flowId);
      if (!flow || flow.phase !== 'authenticated_warm'
        || flow.owner_generation !== ownerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'restore owner changed before checkpoint staging',
        );
      }
      const existingRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND checkpoint_epoch = ?
      `).get(parent.flowId, durable.context.checkpointEpoch);
      if (existingRow) {
        const existing = authenticatedSessionCheckpointFromDatabaseRow(
          this.database,
          existingRow,
        );
        if (existing.phase === 'restore_staged'
          && existing.capsuleSha256 === durable.capsuleSha256
          && existing.previousCheckpointSha256 === parent.capsuleSha256
          && existing.parentRestoreFence === restoreFence
          && existing.claimOwnerGeneration === ownerGeneration
          && existing.claimTokenSha256 === claimTokenSha256
          && existing.claimLeaseExpiresMs === parent.claimLeaseExpiresMs
          && existing.capturedAtMs === captured
          && existing.sealedOwnerGeneration === ownerGeneration) {
          this.database.exec('COMMIT');
          return {
            staged: false,
            checkpoint: authenticatedSessionCheckpointResult(existing),
          };
        }
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_conflict',
          'staged checkpoint epoch already has different durable state',
        );
      }
      this.#assertAuthenticatedSessionAuthorityCheckpointCapacityInTransaction(parent.flowId);
      const latestEpoch = Number(this.database.prepare(`
        SELECT coalesce(max(checkpoint_epoch), 0) AS value
        FROM authenticated_session_checkpoints WHERE flow_id = ?
      `).get(parent.flowId).value);
      if (latestEpoch !== parent.checkpointEpoch) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_predecessor_invalid',
          'staged checkpoint parent is not the latest durable epoch',
        );
      }
      insertAuthenticatedSessionCheckpoint(this.database, {
        durable,
        phase: 'restore_staged',
        capturedAtMs: captured,
        sealedOwnerGeneration: ownerGeneration,
        restoreFence,
        claimOwnerGeneration: ownerGeneration,
        claimTokenSha256,
        claimLeaseExpiresMs: parent.claimLeaseExpiresMs,
        parentRestoreFence: restoreFence,
        readbackOnly: parent.readbackOnly,
        createdMs: now,
      });
      const staged = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(parent.flowId, durable.context.checkpointEpoch),
      );
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_restore_staged',
        referenceId: `${staged.flowId}:${staged.checkpointEpoch}:${restoreFence}`,
        checkpoint: staged,
        createdMs: now,
        detail: {
          parentCheckpointEpoch,
          parentCapsuleSha256,
          capturedAtMs: staged.capturedAtMs,
        },
      });
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return {
        staged: true,
        checkpoint: authenticatedSessionCheckpointResult(staged),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  claimStagedAuthenticatedSessionRestore({
    flowId,
    parentCheckpointEpoch,
    parentCapsuleSha256,
    stagedCheckpointEpoch,
    stagedCapsuleSha256,
    expectedOwnerGeneration,
    ownerGeneration,
    leaseDurationMs,
    retryClaimToken = null,
    retryRestoreFence = null,
    nowMs = Date.now(),
  } = {}) {
    checkedCheckpointIdentity(flowId, parentCheckpointEpoch, parentCapsuleSha256);
    checkedCheckpointIdentity(flowId, stagedCheckpointEpoch, stagedCapsuleSha256);
    checkedCheckpointOwnerGeneration(expectedOwnerGeneration, 'expected owner generation');
    checkedCheckpointClaim({ ownerGeneration, leaseDurationMs });
    if ((retryClaimToken === null) !== (retryRestoreFence === null)) {
      throw new AttemptJournalError(
        'authenticated_session_restore_claim_invalid',
        'staged retry authority is incomplete',
      );
    }
    const retrying = retryClaimToken !== null;
    if (!retrying && ownerGeneration === expectedOwnerGeneration) {
      throw new AttemptJournalError(
        'authenticated_session_restore_owner_reuse',
        'staged recovery claim must fence the prior owner with a distinct generation',
      );
    }
    let retryClaimTokenSha256 = null;
    if (retrying) {
      checkedCheckpointClaim({
        ownerGeneration: expectedOwnerGeneration,
        claimToken: retryClaimToken,
        restoreFence: retryRestoreFence,
      });
      if (ownerGeneration !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_invalid',
          'same-claim staged retry cannot transfer to a different owner',
        );
      }
      retryClaimTokenSha256 = checkpointClaimTokenSha256(retryClaimToken);
    }
    const now = checkedCheckpointNowMs(nowMs);
    const requestedLeaseExpiresMs = now + leaseDurationMs;
    if (!Number.isSafeInteger(requestedLeaseExpiresMs)) {
      throw new AttemptJournalError(
        'authenticated_session_restore_claim_invalid',
        'authenticated session restore lease exceeds the integer range',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const parent = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_claimed'
        `).get(flowId, parentCheckpointEpoch),
      );
      const staged = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_staged'
        `).get(flowId, stagedCheckpointEpoch),
      );
      const eligibleLease = parent && (retrying
        ? parent.claimLeaseExpiresMs > now
        : parent.claimLeaseExpiresMs <= now);
      if (!parent || !staged
        || parent.capsuleSha256 !== parentCapsuleSha256
        || staged.capsuleSha256 !== stagedCapsuleSha256
        || !eligibleLease
        || parent.expiresAtMs <= now || staged.expiresAtMs <= now
        || parent.claimOwnerGeneration !== expectedOwnerGeneration
        || retrying && (parent.claimTokenSha256 !== retryClaimTokenSha256
          || parent.restoreFence !== retryRestoreFence)
        || staged.previousCheckpointSha256 !== parent.capsuleSha256
        || staged.parentRestoreFence !== parent.restoreFence
        || staged.restoreFence !== parent.restoreFence
        || staged.sealedOwnerGeneration !== parent.claimOwnerGeneration
        || staged.claimOwnerGeneration !== parent.claimOwnerGeneration
        || staged.claimTokenSha256 !== parent.claimTokenSha256
        || staged.claimLeaseExpiresMs !== parent.claimLeaseExpiresMs
        || !sameAuthenticatedSessionCheckpointBindings(parent, staged.capsule.context)) {
        throw new AttemptJournalError(
          'authenticated_session_restore_staged_mismatch',
          'staged recovery does not match one exact eligible parent claim',
        );
      }
      const leaseExpiresMs = Math.min(requestedLeaseExpiresMs, staged.expiresAtMs);
      const flow = this.database.prepare(`
        SELECT * FROM auth_flows WHERE flow_id = ?
      `).get(flowId);
      if (!flow || flow.phase !== 'authenticated_warm'
        || flow.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'auth flow owner changed before staged recovery claim',
        );
      }
      const flowPublicState = JSON.parse(flow.public_json);
      if (flowPublicState?.sessionGeneration !== staged.sessionGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_generation_mismatch',
          'staged checkpoint generation differs from the warm flow',
        );
      }
      const unknownOperation = Number(this.database.prepare(`
        SELECT EXISTS(
          SELECT 1 FROM authenticated_session_operations
          WHERE flow_id = ? AND session_generation = ? AND phase = 'in_progress'
        ) AS value
      `).get(flowId, staged.sessionGeneration).value) === 1;
      const readbackOnly = parent.readbackOnly || staged.readbackOnly || unknownOperation;
      const restoreFence = parent.restoreFence + 1;
      if (!Number.isSafeInteger(restoreFence)) {
        throw new AttemptJournalError(
          'authenticated_session_restore_fence_exhausted',
          'authenticated session restore fence cannot advance safely',
        );
      }
      const { claimToken, claimTokenSha256 } = newCheckpointClaimToken();
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      const parentChange = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = 'superseded', capsule_json = NULL,
          claim_owner_generation = NULL, claim_token_sha256 = NULL,
          claim_lease_expires_ms = NULL, parent_restore_fence = NULL,
          updated_ms = ?
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_claimed'
          AND capsule_sha256 = ? AND restore_fence = ?
          AND claim_owner_generation = ? AND claim_token_sha256 = ?
          AND claim_lease_expires_ms = ?
          AND claim_lease_expires_ms ${retrying ? '>' : '<='} ?
      `).run(
        now,
        flowId,
        parentCheckpointEpoch,
        parentCapsuleSha256,
        parent.restoreFence,
        parent.claimOwnerGeneration,
        parent.claimTokenSha256,
        parent.claimLeaseExpiresMs,
        now,
      );
      if (parentChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_race',
          'expired parent changed before staged recovery claim',
        );
      }
      const stagedChange = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = 'restore_claimed', restore_fence = ?,
          claim_owner_generation = ?, claim_token_sha256 = ?,
          claim_lease_expires_ms = ?, parent_restore_fence = NULL,
          readback_only = ?, updated_ms = ?
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_staged'
          AND capsule_sha256 = ? AND previous_checkpoint_sha256 = ?
          AND parent_restore_fence = ?
          AND restore_fence = ? AND claim_owner_generation = ?
          AND claim_token_sha256 = ? AND claim_lease_expires_ms = ?
          AND sealed_owner_generation = ? AND session_generation = ?
          AND expires_at_ms = ? AND readback_only = ?
      `).run(
        restoreFence,
        ownerGeneration,
        claimTokenSha256,
        leaseExpiresMs,
        readbackOnly ? 1 : 0,
        now,
        flowId,
        stagedCheckpointEpoch,
        stagedCapsuleSha256,
        parentCapsuleSha256,
        parent.restoreFence,
        parent.restoreFence,
        parent.claimOwnerGeneration,
        parent.claimTokenSha256,
        parent.claimLeaseExpiresMs,
        staged.sealedOwnerGeneration,
        staged.sessionGeneration,
        staged.expiresAtMs,
        staged.readbackOnly ? 1 : 0,
      );
      if (stagedChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_race',
          'staged successor changed before recovery claim',
        );
      }
      const publicJson = authenticatedSessionCheckpointFlowPublicJson(flow, {
        status: 'authenticated_warm',
        reusable: false,
        restoreStatus: 'presence_pending',
        readbackOnly,
        checkpointEpoch: stagedCheckpointEpoch,
        checkpointSha256: stagedCapsuleSha256,
        dispatched: false,
      });
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'authenticated_warm', ?, ?)
      `).run(flowId, ordinal, publicJson, now);
      const flowChange = this.database.prepare(`
        UPDATE auth_flows
        SET owner_generation = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = 'authenticated_warm'
          AND owner_generation = ?
      `).run(ownerGeneration, publicJson, now, flowId, expectedOwnerGeneration);
      if (flowChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_race',
          'auth flow changed before staged recovery ownership transfer',
        );
      }
      const claimed = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(flowId, stagedCheckpointEpoch),
      );
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_checkpoint_superseded',
        referenceId: `${flowId}:${parentCheckpointEpoch}:reclaim:${restoreFence}`,
        checkpoint: { ...parent, phase: 'superseded' },
        createdMs: now,
        detail: { successorCapsuleSha256: stagedCapsuleSha256 },
      });
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: retrying
          ? 'authenticated_session_restore_staged_retried'
          : 'authenticated_session_restore_staged_reclaimed',
        referenceId: `${flowId}:${stagedCheckpointEpoch}:${restoreFence}`,
        checkpoint: claimed,
        createdMs: now,
        detail: {
          ownerGenerationSha256: sha256(ownerGeneration),
          claimLeaseExpiresMs: leaseExpiresMs,
          unknownOperation,
        },
      });
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return {
        claimed: true,
        recoveredStaged: true,
        retriedStaged: retrying,
        claimToken,
        checkpoint: authenticatedSessionCheckpointResult(claimed),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  retryStagedAuthenticatedSessionRestore({
    flowId,
    parentCheckpointEpoch,
    parentCapsuleSha256,
    stagedCheckpointEpoch,
    stagedCapsuleSha256,
    ownerGeneration,
    claimToken,
    restoreFence,
    leaseDurationMs,
    nowMs = Date.now(),
  } = {}) {
    return this.claimStagedAuthenticatedSessionRestore({
      flowId,
      parentCheckpointEpoch,
      parentCapsuleSha256,
      stagedCheckpointEpoch,
      stagedCapsuleSha256,
      expectedOwnerGeneration: ownerGeneration,
      ownerGeneration,
      leaseDurationMs,
      retryClaimToken: claimToken,
      retryRestoreFence: restoreFence,
      nowMs,
    });
  }

  adoptAuthenticatedSessionRestore({
    flowId,
    parentCheckpointEpoch,
    parentCapsuleSha256,
    stagedCheckpointEpoch,
    stagedCapsuleSha256,
    ownerGeneration,
    claimToken,
    restoreFence,
    presenceEvidenceSha256,
    nowMs = Date.now(),
  } = {}) {
    checkedCheckpointIdentity(flowId, parentCheckpointEpoch, parentCapsuleSha256);
    checkedCheckpointIdentity(flowId, stagedCheckpointEpoch, stagedCapsuleSha256);
    checkedCheckpointClaim({ ownerGeneration, claimToken, restoreFence });
    if (!SHA256_HEX.test(presenceEvidenceSha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_restore_presence_invalid',
        'restore adoption requires exact verified-presence evidence',
      );
    }
    const claimTokenSha256 = checkpointClaimTokenSha256(claimToken);
    const now = checkedCheckpointNowMs(nowMs);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const parent = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_claimed'
        `).get(flowId, parentCheckpointEpoch),
      );
      const staged = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_staged'
        `).get(flowId, stagedCheckpointEpoch),
      );
      if (!parent || !staged
        || parent.capsuleSha256 !== parentCapsuleSha256
        || staged.capsuleSha256 !== stagedCapsuleSha256
        || parent.claimOwnerGeneration !== ownerGeneration
        || parent.claimTokenSha256 !== claimTokenSha256
        || parent.restoreFence !== restoreFence
        || parent.claimLeaseExpiresMs <= now
        || parent.expiresAtMs <= now || staged.expiresAtMs <= now
        || staged.claimOwnerGeneration !== ownerGeneration
        || staged.claimTokenSha256 !== claimTokenSha256
        || staged.sealedOwnerGeneration !== parent.claimOwnerGeneration
        || staged.restoreFence !== restoreFence
        || staged.claimLeaseExpiresMs !== parent.claimLeaseExpiresMs
        || staged.parentRestoreFence !== restoreFence
        || staged.previousCheckpointSha256 !== parentCapsuleSha256
        || !sameAuthenticatedSessionCheckpointBindings(parent, staged.capsule.context)) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_mismatch',
          'restore adoption does not match a live exact claim and staged successor',
        );
      }
      const flow = this.database.prepare(`
        SELECT * FROM auth_flows WHERE flow_id = ?
      `).get(flowId);
      if (!flow || flow.phase !== 'authenticated_warm'
        || flow.owner_generation !== ownerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'restore owner changed before verified adoption',
        );
      }
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      const parentChange = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = 'superseded', capsule_json = NULL,
          claim_owner_generation = NULL, claim_token_sha256 = NULL,
          claim_lease_expires_ms = NULL, parent_restore_fence = NULL,
          updated_ms = ?
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_claimed'
          AND capsule_sha256 = ? AND claim_owner_generation = ?
          AND claim_token_sha256 = ? AND restore_fence = ?
          AND claim_lease_expires_ms > ?
      `).run(
        now,
        flowId,
        parentCheckpointEpoch,
        parentCapsuleSha256,
        ownerGeneration,
        claimTokenSha256,
        restoreFence,
        now,
      );
      if (parentChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_adoption_race',
          'restore parent changed before verified adoption',
        );
      }
      const stagedChange = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = 'active', claim_owner_generation = NULL,
          claim_token_sha256 = NULL, claim_lease_expires_ms = NULL,
          parent_restore_fence = NULL, presence_evidence_sha256 = ?,
          updated_ms = ?
        WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_staged'
          AND capsule_sha256 = ? AND previous_checkpoint_sha256 = ?
          AND claim_owner_generation = ? AND claim_token_sha256 = ?
          AND restore_fence = ? AND claim_lease_expires_ms = ?
          AND parent_restore_fence = ?
          AND sealed_owner_generation = ? AND session_generation = ?
          AND expires_at_ms = ? AND readback_only = ?
      `).run(
        presenceEvidenceSha256,
        now,
        flowId,
        stagedCheckpointEpoch,
        stagedCapsuleSha256,
        parentCapsuleSha256,
        ownerGeneration,
        claimTokenSha256,
        restoreFence,
        parent.claimLeaseExpiresMs,
        restoreFence,
        staged.sealedOwnerGeneration,
        staged.sessionGeneration,
        staged.expiresAtMs,
        staged.readbackOnly ? 1 : 0,
      );
      if (stagedChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_adoption_race',
          'staged successor changed before verified adoption',
        );
      }
      const publicJson = authenticatedSessionCheckpointFlowPublicJson(flow, {
        status: 'authenticated_warm',
        reusable: !staged.readbackOnly,
        restoreStatus: staged.readbackOnly ? 'readback_only' : 'adopted',
        readbackOnly: staged.readbackOnly,
        checkpointEpoch: stagedCheckpointEpoch,
        checkpointSha256: stagedCapsuleSha256,
        dispatched: false,
      });
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, 'authenticated_warm', ?, ?)
      `).run(flowId, ordinal, publicJson, now);
      const flowChange = this.database.prepare(`
        UPDATE auth_flows SET public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = 'authenticated_warm'
          AND owner_generation = ?
      `).run(publicJson, now, flowId, ownerGeneration);
      if (flowChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_restore_adoption_race',
          'auth flow changed before verified adoption',
        );
      }
      const adopted = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(flowId, stagedCheckpointEpoch),
      );
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_checkpoint_superseded',
        referenceId: `${flowId}:${parentCheckpointEpoch}:adopt:${restoreFence}`,
        checkpoint: { ...parent, phase: 'superseded' },
        createdMs: now,
        detail: { successorCapsuleSha256: stagedCapsuleSha256 },
      });
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_restore_adopted',
        referenceId: `${flowId}:${stagedCheckpointEpoch}:${restoreFence}`,
        checkpoint: adopted,
        createdMs: now,
        detail: { presenceEvidenceSha256 },
      });
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return {
        adopted: true,
        checkpoint: authenticatedSessionCheckpointResult(adopted),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  revokeAuthenticatedSessionCheckpoint({
    flowId,
    checkpointEpoch,
    capsuleSha256,
    expectedOwnerGeneration,
    claimToken = null,
    restoreFence = null,
    authPhase,
    reasonCode,
    nowMs = Date.now(),
  } = {}) {
    checkedCheckpointIdentity(flowId, checkpointEpoch, capsuleSha256);
    checkedCheckpointOwnerGeneration(expectedOwnerGeneration, 'expected owner generation');
    if (!['reauth_required', 'session_closed', 'expired'].includes(authPhase)
      || typeof reasonCode !== 'string'
      || !/^[a-z][a-z0-9_.-]{0,63}$/u.test(reasonCode)) {
      throw new AttemptJournalError(
        'authenticated_session_checkpoint_revocation_invalid',
        'checkpoint revocation phase or reason is invalid',
      );
    }
    if ((claimToken === null) !== (restoreFence === null)) {
      throw new AttemptJournalError(
        'authenticated_session_restore_claim_invalid',
        'checkpoint revocation claim authority is incomplete',
      );
    }
    let claimTokenSha256 = null;
    if (claimToken !== null) {
      checkedCheckpointClaim({
        ownerGeneration: expectedOwnerGeneration,
        claimToken,
        restoreFence,
      });
      claimTokenSha256 = checkpointClaimTokenSha256(claimToken);
    }
    const now = checkedCheckpointNowMs(nowMs);
    const checkpointPhase = authPhase === 'expired' ? 'expired' : 'revoked';
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const currentRow = this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND checkpoint_epoch = ?
      `).get(flowId, checkpointEpoch);
      const current = authenticatedSessionCheckpointFromDatabaseRow(this.database, currentRow);
      if (!current || current.capsuleSha256 !== capsuleSha256) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_mismatch',
          'checkpoint revocation does not name the exact durable checkpoint',
        );
      }
      const flow = this.database.prepare(`
        SELECT * FROM auth_flows WHERE flow_id = ?
      `).get(flowId);
      if (!flow) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (current.phase === checkpointPhase && flow.phase === authPhase) {
        this.database.exec('COMMIT');
        return {
          revoked: false,
          checkpoint: authenticatedSessionCheckpointResult(current),
          stagedSuccessor: null,
        };
      }
      if (!['active', 'restore_claimed'].includes(current.phase)
        || flow.phase !== 'authenticated_warm'
        || flow.owner_generation !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_revocation_race',
          'checkpoint or flow changed before revocation',
        );
      }
      const expirySweep = current.phase === 'restore_claimed'
        && authPhase === 'expired'
        && current.expiresAtMs <= now
        && claimToken === null;
      if (current.phase === 'active' && claimToken !== null
        || current.phase === 'active'
          && current.sealedOwnerGeneration !== expectedOwnerGeneration
        || current.phase === 'restore_claimed'
          && !expirySweep
          && (claimTokenSha256 === null
            || current.claimOwnerGeneration !== expectedOwnerGeneration
            || current.claimTokenSha256 !== claimTokenSha256
            || current.restoreFence !== restoreFence
            || current.claimLeaseExpiresMs <= now)
        || expirySweep && current.claimOwnerGeneration !== expectedOwnerGeneration) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_mismatch',
          'checkpoint revocation lacks the exact current restore claim',
        );
      }
      validateTransition('auth_flow', flow.phase, authPhase);
      const stagedRow = current.phase === 'restore_claimed'
        ? this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND phase = 'restore_staged'
            AND previous_checkpoint_sha256 = ? AND parent_restore_fence = ?
        `).get(flowId, current.capsuleSha256, current.restoreFence)
        : null;
      const staged = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        stagedRow,
      );
      if (staged && (staged.claimOwnerGeneration !== current.claimOwnerGeneration
        || staged.claimTokenSha256 !== current.claimTokenSha256
        || staged.claimLeaseExpiresMs !== current.claimLeaseExpiresMs
        || staged.restoreFence !== current.restoreFence
        || staged.sealedOwnerGeneration !== current.claimOwnerGeneration)) {
        throw new AttemptJournalError(
          'authenticated_session_restore_claim_mismatch',
          'staged checkpoint differs from the exact revoking restore claim',
        );
      }
      this.#assertAuthenticatedSessionAuthorityFlowEventCapacityInTransaction(flowId);
      if (staged) {
        const stagedChange = this.database.prepare(`
          UPDATE authenticated_session_checkpoints
          SET phase = ?, capsule_json = NULL,
            claim_owner_generation = NULL, claim_token_sha256 = NULL,
            claim_lease_expires_ms = NULL, parent_restore_fence = NULL,
            updated_ms = ?
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = 'restore_staged'
            AND capsule_sha256 = ? AND previous_checkpoint_sha256 = ?
            AND parent_restore_fence = ? AND restore_fence = ?
            AND claim_owner_generation = ? AND claim_token_sha256 = ?
            AND claim_lease_expires_ms = ?
            AND sealed_owner_generation = ? AND session_generation = ?
            AND expires_at_ms = ? AND readback_only = ?
        `).run(
          checkpointPhase,
          now,
          flowId,
          staged.checkpointEpoch,
          staged.capsuleSha256,
          current.capsuleSha256,
          current.restoreFence,
          current.restoreFence,
          current.claimOwnerGeneration,
          current.claimTokenSha256,
          current.claimLeaseExpiresMs,
          staged.sealedOwnerGeneration,
          staged.sessionGeneration,
          staged.expiresAtMs,
          staged.readbackOnly ? 1 : 0,
        );
        if (stagedChange.changes !== 1) {
          throw new AttemptJournalError(
            'authenticated_session_checkpoint_revocation_race',
            'staged checkpoint changed before ciphertext revocation',
          );
        }
      }
      const currentChange = this.database.prepare(`
        UPDATE authenticated_session_checkpoints
        SET phase = ?, capsule_json = NULL,
          claim_owner_generation = NULL, claim_token_sha256 = NULL,
          claim_lease_expires_ms = NULL, parent_restore_fence = NULL,
          updated_ms = ?
          WHERE flow_id = ? AND checkpoint_epoch = ? AND phase = ?
          AND capsule_sha256 = ? AND restore_fence = ?
          AND session_generation = ? AND expires_at_ms = ? AND readback_only = ?
          ${current.phase === 'restore_claimed'
            ? `AND claim_owner_generation = ? AND claim_token_sha256 = ?
              AND claim_lease_expires_ms = ?
              AND ${expirySweep ? 'expires_at_ms <=' : 'claim_lease_expires_ms >'} ?`
            : 'AND sealed_owner_generation = ?'}
      `).run(
        checkpointPhase,
        now,
        flowId,
        checkpointEpoch,
        current.phase,
        capsuleSha256,
        current.restoreFence,
        current.sessionGeneration,
        current.expiresAtMs,
        current.readbackOnly ? 1 : 0,
        ...(current.phase === 'restore_claimed'
          ? [
            current.claimOwnerGeneration,
            current.claimTokenSha256,
            current.claimLeaseExpiresMs,
            now,
          ]
          : [expectedOwnerGeneration]),
      );
      if (currentChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_revocation_race',
          'checkpoint changed before ciphertext revocation',
        );
      }
      const publicJson = authenticatedSessionCheckpointFlowPublicJson(flow, {
        status: authPhase,
        reusable: false,
        restoreStatus: checkpointPhase,
        readbackOnly: current.readbackOnly,
        checkpointEpoch,
        checkpointSha256: capsuleSha256,
        reasonCode,
        dispatched: false,
      });
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(flowId, ordinal, authPhase, publicJson, now);
      const flowChange = this.database.prepare(`
        UPDATE auth_flows
        SET phase = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ? AND phase = 'authenticated_warm'
          AND owner_generation = ?
      `).run(authPhase, publicJson, now, flowId, expectedOwnerGeneration);
      if (flowChange.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_checkpoint_revocation_race',
          'auth flow changed before checkpoint revocation',
        );
      }
      const revoked = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
          SELECT * FROM authenticated_session_checkpoints
          WHERE flow_id = ? AND checkpoint_epoch = ?
        `).get(flowId, checkpointEpoch),
      );
      const revokedStaged = staged
        ? authenticatedSessionCheckpointFromDatabaseRow(
          this.database,
          this.database.prepare(`
            SELECT * FROM authenticated_session_checkpoints
            WHERE flow_id = ? AND checkpoint_epoch = ?
          `).get(flowId, staged.checkpointEpoch),
        )
        : null;
      if (revokedStaged) {
        appendAuthenticatedSessionCheckpointChronology(this.database, {
          eventKind: 'authenticated_session_checkpoint_revoked',
          referenceId: `${flowId}:${revokedStaged.checkpointEpoch}:${checkpointPhase}`,
          checkpoint: revokedStaged,
          createdMs: now,
          detail: { authPhase, reasonCode, staged: true },
        });
      }
      appendAuthenticatedSessionCheckpointChronology(this.database, {
        eventKind: 'authenticated_session_checkpoint_revoked',
        referenceId: `${flowId}:${checkpointEpoch}:${checkpointPhase}`,
        checkpoint: revoked,
        createdMs: now,
        detail: { authPhase, reasonCode, staged: false },
      });
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return {
        revoked: true,
        checkpoint: authenticatedSessionCheckpointResult(revoked),
        stagedSuccessor: authenticatedSessionCheckpointResult(revokedStaged),
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  expireAuthenticatedSessionCheckpoint(options = {}) {
    return this.revokeAuthenticatedSessionCheckpoint({
      ...options,
      authPhase: 'expired',
    });
  }

  claimAuthenticatedSessionOperation({
    flowId,
    operationId,
    sessionGeneration,
    ownerGeneration,
    inputSha256,
    publicState,
  } = {}) {
    if (!UUID.test(flowId ?? '') || !UUID.test(operationId ?? '')
      || !Number.isSafeInteger(sessionGeneration) || sessionGeneration < 1
      || typeof ownerGeneration !== 'string' || ownerGeneration.length === 0
      || Buffer.byteLength(ownerGeneration, 'utf8') > 256
      || !SHA256_HEX.test(inputSha256 ?? '')
      || publicState?.schema !== 'apc-authenticated-session-operation.v1'
      || publicState.operationId !== operationId
      || publicState.sessionHandle !== flowId
      || publicState.sessionGeneration !== sessionGeneration
      || publicState.status !== 'in_progress') {
      throw new AttemptJournalError(
        'authenticated_session_operation_identity_invalid',
        'authenticated session operation identity is invalid',
      );
    }
    const publicJson = boundedAuthenticatedSessionOperationJson(
      publicState,
      'authenticated session operation state',
    );
    const stateSha256 = sha256(publicJson);
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const existing = this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(flowId, operationId);
      if (existing) {
        const operation = authenticatedSessionOperationFromRow(existing);
        this.database.exec('COMMIT');
        return { claimed: false, operation };
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation, public_json FROM auth_flows WHERE flow_id = ?
      `).get(flowId);
      if (!flow) {
        throw new AttemptJournalError('auth_flow_not_found', 'auth flow does not exist');
      }
      if (flow.owner_generation !== ownerGeneration) {
        throw new AttemptJournalError(
          'auth_flow_owner_generation_mismatch',
          'auth flow owner generation changed before the operation claim',
        );
      }
      if (flow.phase !== 'authenticated_warm') {
        throw new AttemptJournalError(
          'authenticated_session_phase_invalid',
          'authenticated session is not warm and reusable',
        );
      }
      const checkpointBound = authenticatedSessionCheckpointFromDatabaseRow(
        this.database,
        this.database.prepare(`
        SELECT * FROM authenticated_session_checkpoints
        WHERE flow_id = ? AND phase IN ('active', 'restore_claimed')
        `).get(flowId),
      );
      if (checkpointBound) {
        const flowPublicState = JSON.parse(flow.public_json);
        if (checkpointBound.phase !== 'active'
          || checkpointBound.sessionGeneration !== sessionGeneration
          || checkpointBound.sealedOwnerGeneration !== ownerGeneration
          || checkpointBound.readbackOnly === true
          || flowPublicState?.sessionGeneration !== sessionGeneration
          || flowPublicState.reusable !== true
          || ['presence_pending', 'readback_only'].includes(flowPublicState.restoreStatus)
          || flowPublicState.readbackOnly === true) {
          throw new AttemptJournalError(
            'authenticated_session_not_reusable',
            'checkpoint-bound session permits reconciliation but no fresh operation claim',
          );
        }
      }
      this.#assertAuthenticatedSessionAuthorityOperationCapacityInTransaction(flowId);
      this.database.prepare(`
        INSERT INTO authenticated_session_operations(
          flow_id, operation_id, session_generation, owner_generation,
          input_sha256, phase, public_json, state_sha256, result_sha256,
          acknowledged_ms, created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, 'in_progress', ?, ?, NULL, NULL, ?, ?)
      `).run(
        flowId,
        operationId,
        sessionGeneration,
        ownerGeneration,
        inputSha256,
        publicJson,
        stateSha256,
        now,
        now,
      );
      this.database.prepare(`
        INSERT INTO authenticated_session_operation_events(
          flow_id, operation_id, ordinal, phase, state_sha256, created_ms
        ) VALUES (?, ?, 0, 'in_progress', ?, ?)
      `).run(flowId, operationId, stateSha256, now);
      const operation = authenticatedSessionOperationFromRow(this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(flowId, operationId));
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return { claimed: true, operation };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAuthenticatedSessionOperation(flowId, operationId) {
    if (!UUID.test(flowId ?? '') || !UUID.test(operationId ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_operation_identity_invalid',
        'authenticated session operation identity is invalid',
      );
    }
    return authenticatedSessionOperationFromRow(this.database.prepare(`
      SELECT * FROM authenticated_session_operations
      WHERE flow_id = ? AND operation_id = ?
    `).get(flowId, operationId));
  }

  settleAuthenticatedSessionOperation({
    flowId,
    operationId,
    sessionGeneration,
    ownerGeneration,
    inputSha256,
    publicState,
  } = {}) {
    const phase = publicState?.status;
    let durablePublicState = publicState;
    if (phase === 'complete') {
      if (Object.hasOwn(publicState ?? {}, 'result')
        || Object.keys(publicState ?? {}).some(
          key => !AUTHENTICATED_SESSION_COMPLETE_STATE_KEYS.has(key),
        )) {
        throw new AttemptJournalError(
          'authenticated_session_operation_state_invalid',
          'completed authenticated session operation may persist only a result receipt and its selection commitment',
        );
      }
      durablePublicState = {
        schema: publicState.schema,
        operationId: publicState.operationId,
        sessionHandle: publicState.sessionHandle,
        sessionGeneration: publicState.sessionGeneration,
        status: publicState.status,
        resultReceipt: normalizedAuthenticatedSessionResultReceipt(
          publicState.resultReceipt,
        ),
        ...(Object.hasOwn(publicState, 'structuredAction')
          ? { structuredAction: validateStructuredSourceActionSelectionBinding(
            publicState.structuredAction,
          ) } : {}),
        ...(Object.hasOwn(publicState, 'sourceActionJobId')
          ? { sourceActionJobId: publicState.sourceActionJobId } : {}),
        ...(Object.hasOwn(publicState, 'structuredSelection')
          ? { structuredSelection: validateStructuredOperationSelectionBinding(publicState.structuredSelection) } : {}),
      };
    }
    if (!UUID.test(flowId ?? '') || !UUID.test(operationId ?? '')
      || !Number.isSafeInteger(sessionGeneration) || sessionGeneration < 1
      || typeof ownerGeneration !== 'string' || ownerGeneration.length === 0
      || Buffer.byteLength(ownerGeneration, 'utf8') > 256
      || !SHA256_HEX.test(inputSha256 ?? '')
      || !AUTHENTICATED_SESSION_OPERATION_SETTLEMENT_PHASES.has(phase)
      || publicState?.schema !== 'apc-authenticated-session-operation.v1'
      || publicState.operationId !== operationId
      || publicState.sessionHandle !== flowId
      || publicState.sessionGeneration !== sessionGeneration
      || phase === 'complete' && publicState.resultReceipt === undefined) {
      throw new AttemptJournalError(
        'authenticated_session_operation_state_invalid',
        'authenticated session operation settlement state is invalid',
      );
    }
    const suppliedPublicJson = boundedAuthenticatedSessionOperationJson(
      durablePublicState,
      'authenticated session operation settlement',
    );
    durablePublicState = JSON.parse(suppliedPublicJson);
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const current = this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(flowId, operationId);
      if (!current) {
        throw new AttemptJournalError(
          'authenticated_session_operation_not_found',
          'authenticated session operation does not exist',
        );
      }
      if (current.session_generation !== sessionGeneration
        || current.owner_generation !== ownerGeneration
        || current.input_sha256 !== inputSha256) {
        throw new AttemptJournalError(
          'authenticated_session_operation_generation_mismatch',
          'authenticated session operation settlement differs from its durable claim',
        );
      }
      // The immutable claim owns selection metadata. Recovery may omit that
      // public commitment, but cannot replace it or add one to a legacy claim.
      // Copy only the validated digest/token/mode, never reconstruct arguments.
      const priorClaim = JSON.parse(current.public_json);
      const priorSelection = priorClaim.structuredSelection;
      const suppliedSelection = durablePublicState.structuredSelection;
      if (priorSelection !== undefined) {
        const binding = validateStructuredOperationSelectionBinding(priorSelection);
        if (suppliedSelection !== undefined && canonicalJson(suppliedSelection) !== canonicalJson(binding)) {
          throw new AttemptJournalError('authenticated_session_operation_selection_mismatch',
            'authenticated session settlement cannot replace its claimed selection');
        }
        durablePublicState.structuredSelection = binding;
      } else if (suppliedSelection !== undefined) {
        throw new AttemptJournalError('authenticated_session_operation_selection_mismatch',
          'authenticated session settlement cannot add an unclaimed selection');
      }
      const priorAction = priorClaim.structuredAction;
      const priorJobId = priorClaim.sourceActionJobId;
      const suppliedAction = durablePublicState.structuredAction;
      const suppliedJobId = durablePublicState.sourceActionJobId;
      if (priorAction !== undefined || priorJobId !== undefined) {
        let binding;
        try {
          binding = validateStructuredSourceActionSelectionBinding(priorAction);
        } catch {
          throw new AttemptJournalError('authenticated_session_operation_selection_mismatch',
            'authenticated session settlement claim has no valid source-action selection');
        }
        if (!UUID.test(priorJobId ?? '')
          || suppliedAction !== undefined
            && canonicalJson(suppliedAction) !== canonicalJson(binding)
          || suppliedJobId !== undefined && suppliedJobId !== priorJobId) {
          throw new AttemptJournalError('authenticated_session_operation_selection_mismatch',
            'authenticated session settlement cannot replace its claimed source-action selection');
        }
        durablePublicState.structuredAction = binding;
        durablePublicState.sourceActionJobId = priorJobId;
      } else if (suppliedAction !== undefined || suppliedJobId !== undefined) {
        throw new AttemptJournalError('authenticated_session_operation_selection_mismatch',
          'authenticated session settlement cannot add an unclaimed source-action selection');
      }
      const publicJson = boundedAuthenticatedSessionOperationJson(
        durablePublicState, 'authenticated session operation settlement',
      );
      const stateSha256 = sha256(publicJson);
      const resultSha256 = phase === 'complete' ? durablePublicState.resultReceipt.resultSha256 : null;
      if (current.phase !== 'in_progress') {
        if (current.phase === phase && current.state_sha256 === stateSha256
          && current.result_sha256 === resultSha256) {
          const operation = authenticatedSessionOperationFromRow(current);
          this.database.exec('COMMIT');
          return operation;
        }
        throw new AttemptJournalError(
          'authenticated_session_operation_already_settled',
          'authenticated session operation already has a different durable settlement',
        );
      }
      this.#assertSourceSessionChildTerminalInTransaction(flowId, operationId);
      const changed = this.database.prepare(`
        UPDATE authenticated_session_operations
        SET phase = ?, public_json = ?, state_sha256 = ?, result_sha256 = ?,
            updated_ms = ?
        WHERE flow_id = ? AND operation_id = ? AND phase = 'in_progress'
          AND session_generation = ? AND owner_generation = ? AND input_sha256 = ?
      `).run(
        phase,
        publicJson,
        stateSha256,
        resultSha256,
        now,
        flowId,
        operationId,
        sessionGeneration,
        ownerGeneration,
        inputSha256,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_operation_settlement_race',
          'authenticated session operation changed before settlement',
        );
      }
      this.database.prepare(`
        INSERT INTO authenticated_session_operation_events(
          flow_id, operation_id, ordinal, phase, state_sha256, created_ms
        ) VALUES (?, ?, 1, ?, ?, ?)
      `).run(flowId, operationId, phase, stateSha256, now);
      const operation = authenticatedSessionOperationFromRow(this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(flowId, operationId));
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return operation;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  acknowledgeAuthenticatedSessionOperation({
    flowId,
    operationId,
    operationStateSha256,
  } = {}) {
    if (!UUID.test(flowId ?? '') || !UUID.test(operationId ?? '')
      || !SHA256_HEX.test(operationStateSha256 ?? '')) {
      throw new AttemptJournalError(
        'authenticated_session_operation_ack_invalid',
        'authenticated session operation acknowledgement is invalid',
      );
    }
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const authorityMutation = this.#prepareAuthenticatedSessionAuthorityMutation(flowId);
      const current = this.database.prepare(`
        SELECT * FROM authenticated_session_operations
        WHERE flow_id = ? AND operation_id = ?
      `).get(flowId, operationId);
      if (!current) {
        throw new AttemptJournalError(
          'authenticated_session_operation_not_found',
          'authenticated session operation does not exist',
        );
      }
      if (current.phase === 'acknowledged') {
        if (current.state_sha256 !== operationStateSha256) {
          throw new AttemptJournalError(
            'authenticated_session_operation_ack_mismatch',
            'authenticated session operation acknowledgement digest does not match',
          );
        }
        this.database.exec('COMMIT');
        return {
          schema: 'apc-authenticated-session-operation-ack.v1',
          operationId,
          sessionHandle: flowId,
          sessionGeneration: Number(current.session_generation),
          status: 'already_acknowledged',
        };
      }
      if (current.phase === 'in_progress') {
        throw new AttemptJournalError(
          'authenticated_session_operation_in_progress',
          'authenticated session operation cannot be acknowledged before completion',
        );
      }
      if (current.state_sha256 !== operationStateSha256) {
        throw new AttemptJournalError(
          'authenticated_session_operation_ack_mismatch',
          'authenticated session operation acknowledgement digest does not match',
        );
      }
      this.#assertSourceSessionChildTerminalInTransaction(flowId, operationId);
      const acknowledgement = {
        schema: 'apc-authenticated-session-operation-ack.v1',
        operationId,
        sessionHandle: flowId,
        sessionGeneration: Number(current.session_generation),
        status: 'acknowledged',
      };
      const acknowledgementSha256 = sha256(canonicalJson(acknowledgement));
      const changed = this.database.prepare(`
        UPDATE authenticated_session_operations
        SET phase = 'acknowledged', public_json = NULL, acknowledged_ms = ?, updated_ms = ?
        WHERE flow_id = ? AND operation_id = ? AND phase = ? AND state_sha256 = ?
      `).run(
        now,
        now,
        flowId,
        operationId,
        current.phase,
        operationStateSha256,
      );
      if (changed.changes !== 1) {
        throw new AttemptJournalError(
          'authenticated_session_operation_ack_race',
          'authenticated session operation changed before acknowledgement',
        );
      }
      this.database.prepare(`
        INSERT INTO authenticated_session_operation_events(
          flow_id, operation_id, ordinal, phase, state_sha256, created_ms
        ) VALUES (?, ?, 2, 'acknowledged', ?, ?)
      `).run(flowId, operationId, acknowledgementSha256, now);
      this.#finalizeAuthenticatedSessionAuthorityMutation(authorityMutation, { nowMs: now });
      this.database.exec('COMMIT');
      return acknowledgement;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  recordAdapterSessionValidation(validation) {
    const declared = validation?.schema === 'apc-authenticated-declared-adapter-validation.v1';
    const action = validation?.schema === 'apc-authenticated-action-adapter-validation.v1';
    if (!validation || ![
      'apc-authenticated-adapter-validation.v1',
      'apc-authenticated-declared-adapter-validation.v1',
      'apc-authenticated-action-adapter-validation.v1',
    ].includes(validation.schema)
      || validation.status !== 'adapter_validation_ready'
      || validation.verifierVersion !== (action
        ? 'r43f32-action-authenticated-adapter-continuation-v1'
        : declared
          ? 'r43f7-declared-authenticated-adapter-continuation-v1'
          : 'r40-authenticated-adapter-continuation-v1')
      || !ADAPTER_SESSION_VALIDATION_ID.test(validation.validationId ?? '')
      || !ADAPTER_PROMOTION_ID.test(validation.promotion?.promotionId ?? '')
      || !UUID.test(validation.binding?.authFlowId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_validation_invalid',
        'durable authenticated adapter validation identity is invalid',
      );
    }
    const exactTopLevelKeys = [
      'binding', 'continuation', 'currentEvidence', 'decision', 'evidence', 'invocation',
      'promotion', 'schema', 'status', 'validationId', 'verifierVersion',
      ...(action ? ['providerIdempotency'] : []),
    ].sort();
    const authorityBoundary = {
      currentEvidenceMatched: true,
      accountBindingMatched: true,
      sessionScopeMatched: true,
      typedArgumentsMatched: true,
      firstFrontierMaterialized: true,
      mayProceedToCapabilityGate: true,
      mayIssueCapability: false,
      mayStartLifecycle: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
      ...(action ? {
        providerIdempotencyRequalificationRequired: true,
        completeEffectRequestMaterialized: false,
      } : {}),
    };
    const evidenceBoundary = {
      binderTargetRequests: 0,
      binderMutationRequests: 0,
      rawTypedValuesIncluded: false,
      materializedBodyIncluded: false,
      opaqueTransportIncluded: false,
      authenticationMaterialIncluded: false,
      ...(action ? {
        providerIdempotencyProofIncluded: false,
        idempotencyIdentityIncluded: false,
        materializedEffectRequestIncluded: false,
      } : {}),
    };
    const continuationBoundary = {
      phase: 'awaiting_capability_gate',
      initialPhaseIndex: 0,
      ...(declared ? {
        lifecycleModel: 'declared_natural_phases',
        naturalPhaseCount: validation.continuation?.naturalPhaseCount,
      } : action ? {
        lifecycleModel: 'single_action_program',
        actionPhaseCount: 1,
      } : {}),
      cursorDigest: validation.continuation?.cursorDigest,
      ownerLossOutcome: 'reauth_required',
      automaticAdvance: false,
      automaticRedispatch: false,
    };
    const actionIdempotencyBindingDigest = action ? createHash('sha256').update(Buffer.concat([
      ADAPTER_ACTION_IDEMPOTENCY_BINDING_DOMAIN,
      Buffer.from(canonicalJson({
        schema: 'apc-authenticated-action-idempotency-requalification-binding.v1',
        promotionId: validation.promotion?.promotionId,
        currentGraphDigest: validation.currentEvidence?.currentGraphDigest,
        currentLifecycleDigest: validation.currentEvidence?.currentLifecycleDigest,
        actionTopologyDigest: validation.promotion?.actionTopologyDigest,
        originDigest: validation.binding?.originDigest,
        accountBindingDigest: validation.binding?.accountBindingDigest,
        argumentDigest: validation.invocation?.argumentDigest,
        baseEffectRequestDigest: validation.invocation?.firstEffectBase?.requestDigest,
      }), 'utf8'),
    ])).digest('hex') : null;
    const actionIdempotencyBoundary = action ? {
      status: 'requalification_required',
      required: true,
      admissionGate: 'fresh_provider_idempotency_requalification',
      proofBasis: 'signed_provider_idempotency_contract',
      proofMustBeCurrentAtAdmission: true,
      identityDerivationRequiresCapabilityId: true,
      bindingDigest: actionIdempotencyBindingDigest,
      proofIncluded: false,
      identityIncluded: false,
      fullEffectRequestIncluded: false,
    } : null;
    if (canonicalJson(Object.keys(validation).sort()) !== canonicalJson(exactTopLevelKeys)
      || canonicalJson(validation.decision) !== canonicalJson(authorityBoundary)
      || canonicalJson(validation.evidence) !== canonicalJson(evidenceBoundary)
      || canonicalJson(validation.continuation) !== canonicalJson(continuationBoundary)
      || (action && canonicalJson(validation.providerIdempotency)
        !== canonicalJson(actionIdempotencyBoundary))
      || validation.binding?.authenticationClass !== 'broker_owned_rendererless'
      || validation.binding?.liveOwnerRequired !== true
      || (declared && (
        validation.promotion?.promotionVerifierVersion
          !== 'r43f6-declared-cartesian-promotion-v1'
        || validation.promotion?.lifecycleShadowVerifierVersion
          !== 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
        || !Number.isInteger(validation.continuation?.naturalPhaseCount)
        || validation.continuation.naturalPhaseCount < 2
        || validation.continuation.naturalPhaseCount > 6
        || validation.invocation?.firstGuard?.kind !== 'precondition_status'
        || ![404, 410].includes(validation.invocation?.firstGuard?.expectedStatus)
        || validation.invocation?.firstEffect?.role !== 'provision'
      ))
      || (action && (
        validation.promotion?.promotionVerifierVersion
          !== 'r43f31-action-cartesian-promotion-v1'
        || validation.promotion?.actionShadowVerifierVersion
          !== 'r43f30-action-shadow-trial-v1'
        || validation.continuation?.actionPhaseCount !== 1
        || validation.invocation?.firstGuard?.kind
          !== 'fresh_absence_readback_status'
        || ![404, 410].includes(validation.invocation?.firstGuard?.expectedStatus)
        || validation.invocation?.firstGuard?.method !== 'GET'
        || validation.invocation?.firstEffectBase?.role !== 'provision'
        || !['POST', 'PATCH'].includes(validation.invocation?.firstEffectBase?.method)
        || validation.invocation?.firstEffectBase?.requestComplete !== false
        || validation.invocation?.firstEffectBase?.providerIdempotencyIncluded !== false
        || validation.providerIdempotency?.status !== 'requalification_required'
        || validation.providerIdempotency?.required !== true
        || validation.providerIdempotency?.proofIncluded !== false
        || validation.providerIdempotency?.identityIncluded !== false
        || validation.providerIdempotency?.fullEffectRequestIncluded !== false
      ))) {
      throw new AttemptJournalError(
        'adapter_session_validation_authority_invalid',
        'durable authenticated adapter validation exceeds its fixed authority boundary',
      );
    }
    for (const value of [
      validation.currentEvidence?.currentGraphDigest,
      validation.currentEvidence?.currentLifecycleDigest,
      validation.promotion?.portableProgramDigest,
      validation.binding?.accountBindingDigest,
      validation.binding?.sessionScopeDigest,
      validation.binding?.ownerGenerationDigest,
      validation.invocation?.argumentDigest,
      ...(declared ? [
        validation.promotion?.lifecycleTopologyDigest,
        validation.invocation?.invocationContractDigest,
        validation.invocation?.firstGuard?.requestDigest,
        validation.invocation?.firstEffect?.requestDigest,
      ] : action ? [
        validation.promotion?.actionTopologyDigest,
        validation.invocation?.firstGuard?.requestDigest,
        validation.invocation?.firstEffectBase?.requestDigest,
        validation.providerIdempotency?.bindingDigest,
      ] : []),
    ]) {
      if (!SHA256_HEX.test(value ?? '')) {
        throw new AttemptJournalError(
          'adapter_session_validation_invalid',
          'durable authenticated adapter validation contains an invalid digest',
        );
      }
    }
    const promotionRow = this.database.prepare(
      'SELECT envelope_json FROM adapter_promotions WHERE promotion_id = ?',
    ).get(validation.promotion.promotionId);
    if ((declared || action) && !promotionRow) {
      throw new AttemptJournalError(
        'adapter_session_validation_promotion_not_durable',
        'typed authenticated validation requires its durable signed promotion',
      );
    }
    if (promotionRow) {
      const durablePromotion = JSON.parse(promotionRow.envelope_json);
      const durableDeclared = durablePromotion.body?.verifierVersion
        === 'r43f6-declared-cartesian-promotion-v1';
      const durableAction = durablePromotion.body?.verifierVersion
        === 'r43f31-action-cartesian-promotion-v1';
      if (durableDeclared !== declared || durableAction !== action
        || (declared && (
          durablePromotion.body?.subject?.lifecycleTopologyDigest
            !== validation.promotion.lifecycleTopologyDigest
          || durablePromotion.body?.subject?.lifecycleShadowVerifierVersion
            !== validation.promotion.lifecycleShadowVerifierVersion
          || durablePromotion.body?.portableProgram?.portableProgramDigest
            !== validation.promotion.portableProgramDigest
        ))
        || (action && (
          durablePromotion.body?.subject?.actionTopologyDigest
            !== validation.promotion.actionTopologyDigest
          || durablePromotion.body?.subject?.actionShadowVerifierVersion
            !== validation.promotion.actionShadowVerifierVersion
          || durablePromotion.body?.portableProgram?.portableProgramDigest
            !== validation.promotion.portableProgramDigest
        ))) {
        throw new AttemptJournalError(
          'adapter_session_validation_proof_model_mismatch',
          'authenticated validation proof model is detached from its durable promotion',
        );
      }
    }
    const body = JSON.parse(canonicalJson(validation));
    delete body.validationId;
    const expectedId = `apc_adapter_validation_sha256:${createHash('sha256')
      .update(Buffer.concat([
        action
          ? ADAPTER_ACTION_SESSION_VALIDATION_ID_DOMAIN
          : declared
            ? ADAPTER_DECLARED_SESSION_VALIDATION_ID_DOMAIN
            : ADAPTER_SESSION_VALIDATION_ID_DOMAIN,
        Buffer.from(canonicalJson(body), 'utf8'),
      ]))
      .digest('hex')}`;
    if (validation.validationId !== expectedId) {
      throw new AttemptJournalError(
        'adapter_session_validation_invalid',
        'durable authenticated adapter validation digest is stale',
      );
    }
    const validationJson = canonicalJson(validation);
    boundedPublicJson(
      validation,
      'durable authenticated adapter validation',
      MAX_ADAPTER_SESSION_VALIDATION_BYTES,
    );
    if (Buffer.byteLength(validationJson, 'utf8') > MAX_ADAPTER_SESSION_VALIDATION_BYTES) {
      throw new AttemptJournalError(
        'adapter_session_validation_too_large',
        'durable authenticated adapter validation exceeds its byte budget',
      );
    }

    this.database.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.database.prepare(`
        SELECT validation_json FROM adapter_session_validations WHERE validation_id = ?
      `).get(validation.validationId);
      if (existing) {
        if (existing.validation_json !== validationJson) {
          throw new AttemptJournalError(
            'adapter_session_validation_replay_mismatch',
            'durable authenticated adapter validation replay changed its body',
          );
        }
        this.database.exec('COMMIT');
        return {
          recorded: true,
          replayed: true,
          validation: JSON.parse(existing.validation_json),
        };
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?
      `).get(validation.binding.authFlowId);
      if (!flow || flow.phase !== 'authenticating'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== validation.binding.ownerGenerationDigest) {
        throw new AttemptJournalError(
          'adapter_session_validation_owner_mismatch',
          'authenticated adapter validation is detached from its live auth-flow owner',
        );
      }
      this.database.prepare(`
        INSERT INTO adapter_session_validations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        validation.validationId,
        validation.promotion.promotionId,
        validation.binding.authFlowId,
        validation.currentEvidence.currentGraphDigest,
        validation.currentEvidence.currentLifecycleDigest,
        validation.promotion.portableProgramDigest,
        validation.binding.accountBindingDigest,
        validation.binding.sessionScopeDigest,
        validation.binding.ownerGenerationDigest,
        validation.invocation.argumentDigest,
        validationJson,
        Date.now(),
      );
      this.database.exec('COMMIT');
      return { recorded: true, replayed: false, validation };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_session_validation_conflict',
          'this promoted adapter/session/input binding already has a different validation',
        );
      }
      throw error;
    }
  }

  readAdapterSessionValidation(validationId) {
    if (!ADAPTER_SESSION_VALIDATION_ID.test(validationId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_validation_identity_invalid',
        'durable authenticated adapter validation ID is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM adapter_session_validations WHERE validation_id = ?
    `).get(validationId);
    if (!row) return null;
    return {
      validationId: row.validation_id,
      promotionId: row.promotion_id,
      authFlowId: row.auth_flow_id,
      currentGraphDigest: row.current_graph_digest,
      currentLifecycleDigest: row.current_lifecycle_digest,
      portableProgramDigest: row.portable_program_digest,
      accountBindingDigest: row.account_binding_digest,
      sessionScopeDigest: row.session_scope_digest,
      ownerGenerationDigest: row.owner_generation_digest,
      inputDigest: row.input_digest,
      validation: JSON.parse(row.validation_json),
      createdMs: Number(row.created_ms),
    };
  }

  claimAdapterSessionValidation({ claim, symbolicManifestDigest, publicState } = {}) {
    const declared = claim?.schema
      === 'apc-authenticated-declared-adapter-admission-claim.v1';
    const action = claim?.schema
      === 'apc-authenticated-action-adapter-admission-claim.v1';
    const claimKeys = [
      'accountBindingDigest', 'admissionId', 'argumentDigest', 'authFlowId',
      'boundGraphDigest', 'boundLifecycleDigest', 'boundManifestDigest',
      'currentGraphDigest', 'currentLifecycleDigest',
      'ownerGenerationDigest', 'promotionId', 'schema', 'sessionScopeDigest', 'validationId',
      ...(declared ? [
        'firstEffectRequestDigest', 'firstGuardExpectedStatus', 'firstGuardNodeId',
        'firstGuardRequestDigest', 'invocationContractDigest',
        'lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest',
        'promotionVerifierVersion', 'validationVerifierVersion',
      ] : []),
      ...(action ? [
        'actionManifestTemplateDigest', 'actionShadowVerifierVersion',
        'actionTopologyDigest', 'firstEffectBaseRequestDigest', 'firstEffectMethod',
        'firstEffectNodeId', 'firstGuardExpectedStatus', 'firstGuardNodeId',
        'firstGuardRequestDigest', 'intentDigest', 'promotionVerifierVersion',
        'providerContractDigest', 'providerObligationBindingDigest',
        'providerProofExpiresMs', 'providerProofId', 'providerProofSha256',
        'providerProofSignerKeyId', 'resourceClass', 'validationVerifierVersion',
      ] : []),
    ].sort();
    if (!claim || ![
      'apc-authenticated-adapter-admission-claim.v1',
      'apc-authenticated-declared-adapter-admission-claim.v1',
      'apc-authenticated-action-adapter-admission-claim.v1',
    ].includes(claim.schema)
      || canonicalJson(Object.keys(claim).sort()) !== canonicalJson(claimKeys)
      || !UUID.test(claim.admissionId ?? '') || !UUID.test(claim.authFlowId ?? '')
      || !ADAPTER_SESSION_VALIDATION_ID.test(claim.validationId ?? '')
      || !ADAPTER_PROMOTION_ID.test(claim.promotionId ?? '')
      || [
        claim.accountBindingDigest, claim.argumentDigest, claim.boundGraphDigest,
        claim.boundLifecycleDigest, claim.boundManifestDigest,
        claim.currentGraphDigest, claim.currentLifecycleDigest, claim.ownerGenerationDigest,
        claim.sessionScopeDigest, symbolicManifestDigest,
        ...(declared ? [
          claim.firstEffectRequestDigest,
          claim.firstGuardRequestDigest,
          claim.invocationContractDigest,
          claim.lifecycleTopologyDigest,
        ] : []),
        ...(action ? [
          claim.actionManifestTemplateDigest,
          claim.actionTopologyDigest,
          claim.firstEffectBaseRequestDigest,
          claim.firstGuardRequestDigest,
          claim.intentDigest,
          claim.providerContractDigest,
          claim.providerObligationBindingDigest,
          claim.providerProofSha256,
        ] : []),
      ].some(value => !SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError(
        'adapter_session_admission_claim_invalid',
        'authenticated adapter admission claim is invalid',
      );
    }
    if (action) {
      try {
        validateAuthenticatedAdapterAdmissionClaim(claim);
      } catch (error) {
        throw new AttemptJournalError(
          'adapter_session_admission_claim_invalid',
          error.message,
        );
      }
      if (symbolicManifestDigest !== claim.actionManifestTemplateDigest) {
        throw new AttemptJournalError(
          'adapter_session_admission_claim_invalid',
          'action manifest template digest is detached from the admission claim',
        );
      }
    }
    const publicJson = boundedPublicJson(publicState, 'adapter admission preparing state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(claim.authFlowId);
      if (this.database.prepare(`
        SELECT admission_id FROM adapter_session_admissions WHERE validation_id = ?
      `).get(claim.validationId)) {
        throw new AttemptJournalError(
          'adapter_session_validation_consumed',
          'authenticated adapter validation already has an admission claim',
        );
      }
      const validation = this.database.prepare(`
        SELECT * FROM adapter_session_validations WHERE validation_id = ?
      `).get(claim.validationId);
      const validationArtifact = validation ? JSON.parse(validation.validation_json) : null;
      const flow = this.database.prepare(`
        SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?
      `).get(claim.authFlowId);
      if (validation && (now < Number(validation.created_ms)
        || now - Number(validation.created_ms) > MAX_ADAPTER_SESSION_VALIDATION_AGE_MS)) {
        throw new AttemptJournalError(
          'adapter_session_validation_expired',
          'authenticated adapter validation is outside its admission lifetime',
        );
      }
      if (!validation || validation.promotion_id !== claim.promotionId
        || validation.auth_flow_id !== claim.authFlowId
        || validation.current_graph_digest !== claim.currentGraphDigest
        || validation.current_lifecycle_digest !== claim.currentLifecycleDigest
        || validation.account_binding_digest !== claim.accountBindingDigest
        || validation.session_scope_digest !== claim.sessionScopeDigest
        || validation.owner_generation_digest !== claim.ownerGenerationDigest
        || validation.input_digest !== claim.argumentDigest
        || (declared ? (
          validationArtifact?.schema !== 'apc-authenticated-declared-adapter-validation.v1'
          || validationArtifact.verifierVersion !== claim.validationVerifierVersion
          || validationArtifact.promotion?.promotionVerifierVersion
            !== claim.promotionVerifierVersion
          || validationArtifact.promotion?.lifecycleShadowVerifierVersion
            !== claim.lifecycleShadowVerifierVersion
          || validationArtifact.promotion?.lifecycleTopologyDigest
            !== claim.lifecycleTopologyDigest
          || validationArtifact.invocation?.invocationContractDigest
            !== claim.invocationContractDigest
          || validationArtifact.invocation?.firstGuard?.nodeId !== claim.firstGuardNodeId
          || validationArtifact.invocation?.firstGuard?.expectedStatus
            !== claim.firstGuardExpectedStatus
          || validationArtifact.invocation?.firstGuard?.requestDigest
            !== claim.firstGuardRequestDigest
          || validationArtifact.invocation?.firstEffect?.requestDigest
            !== claim.firstEffectRequestDigest
        ) : action ? (
          validationArtifact?.schema !== 'apc-authenticated-action-adapter-validation.v1'
          || validationArtifact.verifierVersion !== claim.validationVerifierVersion
          || validationArtifact.promotion?.promotionVerifierVersion
            !== claim.promotionVerifierVersion
          || validationArtifact.promotion?.actionShadowVerifierVersion
            !== claim.actionShadowVerifierVersion
          || validationArtifact.promotion?.actionTopologyDigest
            !== claim.actionTopologyDigest
          || validationArtifact.invocation?.firstGuard?.nodeId !== claim.firstGuardNodeId
          || validationArtifact.invocation?.firstGuard?.expectedStatus
            !== claim.firstGuardExpectedStatus
          || validationArtifact.invocation?.firstGuard?.requestDigest
            !== claim.firstGuardRequestDigest
          || validationArtifact.invocation?.firstEffectBase?.nodeId
            !== claim.firstEffectNodeId
          || validationArtifact.invocation?.firstEffectBase?.method
            !== claim.firstEffectMethod
          || validationArtifact.invocation?.firstEffectBase?.requestDigest
            !== claim.firstEffectBaseRequestDigest
          || validationArtifact.providerIdempotency?.bindingDigest
            !== claim.providerObligationBindingDigest
        ) : validationArtifact?.schema !== 'apc-authenticated-adapter-validation.v1')
        || !flow || flow.phase !== 'adapter_validation_ready'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== claim.ownerGenerationDigest) {
        throw new AttemptJournalError(
          'adapter_session_admission_owner_mismatch',
          'authenticated adapter admission is detached from its live validation owner',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_admission_preparing');
      this.database.prepare(`
        INSERT INTO adapter_session_admissions(
          admission_id, validation_id, auth_flow_id, phase,
          owner_generation_digest, session_scope_digest,
          symbolic_manifest_digest, bound_manifest_digest,
          run_id, child_job_id, capability_id, policy_decision_id,
          approval_challenge, receipt_json, created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        claim.admissionId,
        claim.validationId,
        claim.authFlowId,
        'preparing',
        claim.ownerGenerationDigest,
        claim.sessionScopeDigest,
        symbolicManifestDigest,
        claim.boundManifestDigest,
        null,
        null,
        null,
        null,
        null,
        null,
        now,
        now,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(claim.admissionId, 0, 'preparing', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(claim.authFlowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(claim.authFlowId, authOrdinal, 'adapter_admission_preparing', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_admission_preparing', publicJson, now, claim.authFlowId);
      this.database.exec('COMMIT');
      return { admissionId: claim.admissionId, claimed: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_session_validation_consumed',
          'authenticated adapter validation was consumed concurrently',
        );
      }
      throw error;
    }
  }

  completeAdapterSessionAdmission({ admissionId, runId, receipt, publicState } = {}) {
    validateAuthenticatedAdapterCapabilityAdmission(receipt);
    if (!UUID.test(admissionId ?? '') || !UUID.test(runId ?? '')
      || receipt.binding.admissionId !== admissionId || receipt.lifecycleRunId !== runId) {
      throw new AttemptJournalError(
        'adapter_session_admission_identity_invalid',
        'authenticated adapter admission completion identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated adapter capability admission',
      MAX_ADAPTER_SESSION_ADMISSION_BYTES,
    );
    const publicJson = boundedPublicJson(publicState, 'adapter capability ready state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE admission_id = ?
      `).get(admissionId);
      if (!admission) {
        throw new AttemptJournalError(
          'adapter_session_admission_not_found',
          'authenticated adapter admission claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(admission.auth_flow_id);
      if (admission.phase === 'capability_ready') {
        if (admission.run_id !== runId || admission.receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_session_admission_replay_mismatch',
            'authenticated adapter admission replay changed its durable result',
          );
        }
        this.database.exec('COMMIT');
        return { admission: JSON.parse(admission.receipt_json), recorded: true, replayed: true };
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?
      `).get(admission.auth_flow_id);
      const validationRow = this.database.prepare(`
        SELECT validation_json FROM adapter_session_validations WHERE validation_id = ?
      `).get(admission.validation_id);
      const validationArtifact = validationRow ? JSON.parse(validationRow.validation_json) : null;
      const declaredReceipt = receipt.schema
        === 'apc-authenticated-declared-adapter-capability-admission.v1';
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?').get(runId);
      const runPayload = run ? JSON.parse(run.payload_json) : null;
      const active = runPayload?.activeChild;
      const job = active?.jobId
        ? this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(active.jobId) : null;
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const recovery = job ? this.database.prepare(`
        SELECT payload_json, payload_sha256 FROM graph_job_recovery WHERE job_id = ?
      `).get(job.job_id) : null;
      const recoveryPayload = recovery ? JSON.parse(recovery.payload_json) : null;
      const capability = recoveryPayload?.capability;
      const capabilityAdmission = capability?.body?.adapterAdmission;
      const decision = recoveryPayload?.devDecision;
      if (admission.phase !== 'preparing'
        || !flow || flow.phase !== 'adapter_admission_preparing'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== admission.owner_generation_digest
        || !run || run.phase !== 'edge_approval_required'
        || run.owner_generation !== flow.owner_generation
        || createHash('sha256').update(run.session_scope_id).digest('hex')
          !== admission.session_scope_digest
        || runPayload?.adapterAdmissionClaim?.admissionId !== admissionId
        || runPayload.adapterAdmissionClaim.validationId !== admission.validation_id
        || runPayload.adapterAdmissionClaim.boundGraphDigest !== run.graph_digest
        || runPayload.adapterAdmissionClaim.boundLifecycleDigest !== run.lifecycle_digest
        || !active || !job || job.phase !== 'approval_required'
        || job.owner_generation !== flow.owner_generation
        || job.capability_id !== capability?.capabilityId
        || capabilityAdmission?.admissionId !== admissionId
        || capabilityAdmission.validationId !== admission.validation_id
        || capabilityAdmission.boundManifestDigest !== admission.bound_manifest_digest
        || decision?.manifestDigest !== admission.bound_manifest_digest
        || decision?.decisionId !== receipt.policy.decisionId
        || jobPublic?.approval?.challenge !== receipt.approval.challenge
        || receipt.capability.capabilityId !== capability.capabilityId
        || receipt.binding.symbolicManifestDigest !== admission.symbolic_manifest_digest
        || receipt.binding.boundManifestDigest !== admission.bound_manifest_digest
        || receipt.binding.boundGraphDigest !== run.graph_digest
        || receipt.binding.boundLifecycleDigest !== run.lifecycle_digest
        || receipt.binding.ownerGenerationDigest !== admission.owner_generation_digest
        || receipt.binding.sessionScopeDigest !== admission.session_scope_digest
        || (declaredReceipt ? (
          validationArtifact?.schema !== 'apc-authenticated-declared-adapter-validation.v1'
          || receipt.binding.validationVerifierVersion !== validationArtifact.verifierVersion
          || receipt.binding.promotionVerifierVersion
            !== validationArtifact.promotion?.promotionVerifierVersion
          || receipt.binding.lifecycleShadowVerifierVersion
            !== validationArtifact.promotion?.lifecycleShadowVerifierVersion
          || receipt.binding.lifecycleTopologyDigest
            !== validationArtifact.promotion?.lifecycleTopologyDigest
          || receipt.binding.invocationContractDigest
            !== validationArtifact.invocation?.invocationContractDigest
          || receipt.binding.firstGuardNodeId
            !== validationArtifact.invocation?.firstGuard?.nodeId
          || receipt.binding.firstGuardExpectedStatus
            !== validationArtifact.invocation?.firstGuard?.expectedStatus
          || receipt.binding.firstGuardRequestDigest
            !== validationArtifact.invocation?.firstGuard?.requestDigest
          || receipt.binding.firstEffectRequestDigest
            !== validationArtifact.invocation?.firstEffect?.requestDigest
        ) : validationArtifact?.schema !== 'apc-authenticated-adapter-validation.v1')
        || !DECISION_ID.test(decision?.decisionId ?? '')
        || !SHA256_HEX.test(recovery?.payload_sha256 ?? '')
        || createHash('sha256').update(recovery.payload_json).digest('hex')
          !== recovery.payload_sha256) {
        throw new AttemptJournalError(
          'adapter_session_admission_durable_link_invalid',
          'authenticated adapter admission is detached from its prepared capability',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_capability_ready');
      this.database.prepare(`
        UPDATE adapter_session_admissions
        SET phase = ?, run_id = ?, child_job_id = ?, capability_id = ?,
            policy_decision_id = ?, approval_challenge = ?, receipt_json = ?, updated_ms = ?
        WHERE admission_id = ?
      `).run(
        'capability_ready',
        runId,
        job.job_id,
        capability.capabilityId,
        decision.decisionId,
        jobPublic.approval.challenge,
        receiptJson,
        now,
        admissionId,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(admissionId, 1, 'capability_ready', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(admission.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(admission.auth_flow_id, authOrdinal, 'adapter_capability_ready', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_capability_ready', publicJson, now, admission.auth_flow_id);
      this.database.exec('COMMIT');
      return { admission: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  completeAdapterSessionActionAdmission({ admissionId, jobId, receipt, publicState } = {}) {
    validateAuthenticatedAdapterCapabilityAdmission(receipt);
    if (receipt.schema !== 'apc-authenticated-action-adapter-capability-admission.v1'
      || !UUID.test(admissionId ?? '') || !UUID.test(jobId ?? '')
      || receipt.binding.admissionId !== admissionId || receipt.jobId !== jobId) {
      throw new AttemptJournalError(
        'adapter_session_admission_identity_invalid',
        'authenticated action admission completion identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated action capability admission',
      MAX_ADAPTER_SESSION_ADMISSION_BYTES,
    );
    const publicJson = boundedPublicJson(publicState, 'action capability ready state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE admission_id = ?
      `).get(admissionId);
      if (!admission) {
        throw new AttemptJournalError(
          'adapter_session_admission_not_found',
          'authenticated action admission claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(admission.auth_flow_id);
      if (admission.phase === 'capability_ready') {
        if (admission.child_job_id !== jobId || admission.receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_session_admission_replay_mismatch',
            'authenticated action admission replay changed its durable result',
          );
        }
        this.database.exec('COMMIT');
        return { admission: JSON.parse(admission.receipt_json), recorded: true, replayed: true };
      }
      const flow = this.database.prepare(`
        SELECT phase, owner_generation FROM auth_flows WHERE flow_id = ?
      `).get(admission.auth_flow_id);
      const validationRow = this.database.prepare(`
        SELECT validation_json FROM adapter_session_validations WHERE validation_id = ?
      `).get(admission.validation_id);
      const validation = validationRow ? JSON.parse(validationRow.validation_json) : null;
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(jobId);
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const recovery = job ? this.database.prepare(`
        SELECT payload_json, payload_sha256 FROM graph_job_recovery WHERE job_id = ?
      `).get(jobId) : null;
      const payload = recovery ? JSON.parse(recovery.payload_json) : null;
      const capability = payload?.capability;
      const binding = payload?.authenticatedAdapterAdmission;
      const decision = payload?.devDecision;
      if (admission.phase !== 'preparing'
        || !flow || flow.phase !== 'adapter_admission_preparing'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== admission.owner_generation_digest
        || !job || job.phase !== 'approval_required'
        || job.owner_generation !== flow.owner_generation
        || !(job.session_scope_id
          === `apc-session-sha256:${admission.session_scope_digest}`
          || createHash('sha256').update(job.session_scope_id).digest('hex')
            === admission.session_scope_digest)
        || job.capability_id !== capability?.capabilityId
        || canonicalJson(binding) !== canonicalJson(receipt.binding)
        || binding?.schema !== 'apc-authenticated-action-adapter-capability-binding.v1'
        || binding.admissionId !== admissionId
        || binding.validationId !== admission.validation_id
        || binding.actionManifestTemplateDigest !== admission.symbolic_manifest_digest
        || binding.boundManifestDigest !== admission.bound_manifest_digest
        || binding.providerProofExpiresMs <= now
        || decision?.manifestDigest !== admission.bound_manifest_digest
        || decision?.decisionId !== receipt.policy.decisionId
        || decision?.tier !== 'D2'
        || jobPublic?.approval?.challenge !== receipt.approval.challenge
        || receipt.capability.capabilityId !== capability.capabilityId
        || validation?.schema !== 'apc-authenticated-action-adapter-validation.v1'
        || validation.validationId !== admission.validation_id
        || validation.promotion?.promotionId !== binding.promotionId
        || validation.promotion?.actionTopologyDigest !== binding.actionTopologyDigest
        || validation.invocation?.firstGuard?.requestDigest
          !== binding.firstGuardRequestDigest
        || validation.invocation?.firstEffectBase?.requestDigest
          !== binding.firstEffectBaseRequestDigest
        || validation.providerIdempotency?.bindingDigest
          !== binding.providerObligationBindingDigest
        || !DECISION_ID.test(decision?.decisionId ?? '')
        || !SHA256_HEX.test(recovery?.payload_sha256 ?? '')
        || createHash('sha256').update(recovery.payload_json).digest('hex')
          !== recovery.payload_sha256) {
        throw new AttemptJournalError(
          'adapter_session_admission_durable_link_invalid',
          'authenticated action admission is detached from its prepared capability',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_capability_ready');
      this.database.prepare(`
        UPDATE adapter_session_admissions
        SET phase = ?, run_id = ?, child_job_id = ?, capability_id = ?,
            policy_decision_id = ?, approval_challenge = ?, receipt_json = ?, updated_ms = ?
        WHERE admission_id = ?
      `).run(
        'capability_ready',
        null,
        jobId,
        capability.capabilityId,
        decision.decisionId,
        jobPublic.approval.challenge,
        receiptJson,
        now,
        admissionId,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(admissionId, 1, 'capability_ready', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(admission.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(admission.auth_flow_id, authOrdinal, 'adapter_capability_ready', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_capability_ready', publicJson, now, admission.auth_flow_id);
      this.database.exec('COMMIT');
      return { admission: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  failAdapterSessionAdmission(admissionId, publicState) {
    if (!UUID.test(admissionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_admission_identity_invalid',
        'authenticated adapter admission identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter admission failure state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const admission = this.database.prepare(`
        SELECT phase, auth_flow_id FROM adapter_session_admissions WHERE admission_id = ?
      `).get(admissionId);
      if (admission) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(admission.auth_flow_id);
      }
      if (!admission || admission.phase !== 'preparing') {
        throw new AttemptJournalError(
          'adapter_session_admission_phase_invalid',
          'authenticated adapter admission is not preparing',
        );
      }
      const flow = this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(admission.auth_flow_id);
      if (!flow || flow.phase !== 'adapter_admission_preparing') {
        throw new AttemptJournalError(
          'adapter_session_admission_phase_invalid',
          'authenticated adapter auth flow is not preparing',
        );
      }
      validateTransition('auth_flow', flow.phase, 'failed');
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('failed', now, admissionId);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(admissionId, 1, 'failed', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(admission.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(admission.auth_flow_id, authOrdinal, 'failed', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('failed', publicJson, now, admission.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAdapterSessionAdmission(admissionId) {
    if (!UUID.test(admissionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_admission_identity_invalid',
        'authenticated adapter admission identity is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM adapter_session_admissions WHERE admission_id = ?
    `).get(admissionId);
    if (!row) return null;
    const events = this.database.prepare(`
      SELECT ordinal, phase, detail_json, created_ms
      FROM adapter_session_admission_events WHERE admission_id = ? ORDER BY ordinal
    `).all(admissionId).map(event => ({
      ordinal: Number(event.ordinal),
      phase: event.phase,
      detail: JSON.parse(event.detail_json),
      createdMs: Number(event.created_ms),
    }));
    return {
      admissionId: row.admission_id,
      validationId: row.validation_id,
      authFlowId: row.auth_flow_id,
      phase: row.phase,
      ownerGenerationDigest: row.owner_generation_digest,
      sessionScopeDigest: row.session_scope_digest,
      symbolicManifestDigest: row.symbolic_manifest_digest,
      boundManifestDigest: row.bound_manifest_digest,
      runId: row.run_id,
      childJobId: row.child_job_id,
      capabilityId: row.capability_id,
      policyDecisionId: row.policy_decision_id,
      approvalChallenge: row.approval_challenge,
      receipt: row.receipt_json ? JSON.parse(row.receipt_json) : null,
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  claimAdapterSessionActionExecution({ flowId, challenge, publicState } = {}) {
    if (!UUID.test(flowId ?? '') || !SHA256_HEX.test(challenge ?? '')) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'action effect authorization state');
    const executionId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(flowId);
      const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?').get(flowId);
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE auth_flow_id = ?
      `).get(flowId);
      const receipt = admission?.receipt_json ? JSON.parse(admission.receipt_json) : null;
      if (!flow || flow.phase !== 'adapter_capability_ready'
        || !admission || admission.phase !== 'capability_ready'
        || admission.run_id !== null
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== admission.owner_generation_digest
        || !receipt) {
        throw new AttemptJournalError(
          'adapter_action_execution_phase_invalid',
          'authenticated action flow is not holding one live R43F-33 approval',
        );
      }
      validateAuthenticatedAdapterCapabilityAdmission(receipt);
      if (receipt.schema !== 'apc-authenticated-action-adapter-capability-admission.v1') {
        throw new AttemptJournalError(
          'adapter_action_execution_admission_invalid',
          'action execution requires the exact R43F-33 admission model',
        );
      }
      if (admission.approval_challenge !== challenge
        || receipt.approval.challenge !== challenge) {
        throw new AttemptJournalError(
          'approval_challenge_mismatch',
          'approval challenge does not match the admitted action',
        );
      }
      if (now > receipt.approval.expiresMs
        || now >= receipt.binding.providerProofExpiresMs) {
        throw new AttemptJournalError(
          'approval_expired',
          'authenticated action approval or provider proof expired before authorization',
        );
      }
      if (this.database.prepare(`
        SELECT execution_id FROM adapter_action_executions WHERE admission_id = ?
      `).get(admission.admission_id)
        || this.database.prepare(`
          SELECT execution_id FROM adapter_session_executions WHERE admission_id = ?
        `).get(admission.admission_id)) {
        throw new AttemptJournalError(
          'adapter_action_execution_consumed',
          'authenticated action admission already has an execution claim',
        );
      }
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?')
        .get(admission.child_job_id);
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const recovery = job ? this.database.prepare(`
        SELECT payload_json, payload_sha256 FROM graph_job_recovery WHERE job_id = ?
      `).get(job.job_id) : null;
      const payload = recovery ? JSON.parse(recovery.payload_json) : null;
      if (!job || job.phase !== 'approval_required'
        || job.owner_generation !== flow.owner_generation
        || job.capability_id !== admission.capability_id
        || job.capability_id !== receipt.capability.capabilityId
        || jobPublic?.approval?.challenge !== challenge
        || receipt.jobId !== job.job_id
        || receipt.policy.decisionId !== admission.policy_decision_id
        || payload?.schema !== 'apc-operation-graph-action-recovery.v1'
        || payload.typedArguments !== null
        || payload.capability?.capabilityId !== job.capability_id
        || payload.devDecision?.decisionId !== admission.policy_decision_id
        || payload.devDecision?.manifestDigest !== admission.bound_manifest_digest
        || canonicalJson(payload.authenticatedAdapterAdmission)
          !== canonicalJson(receipt.binding)
        || !SHA256_HEX.test(recovery?.payload_sha256 ?? '')
        || createHash('sha256').update(recovery.payload_json).digest('hex')
          !== recovery.payload_sha256) {
        throw new AttemptJournalError(
          'adapter_action_execution_durable_link_invalid',
          'authenticated action execution is detached from its R43F-33 durable chain',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_action_authorized');
      this.database.prepare(`
        INSERT INTO adapter_action_executions(
          execution_id, admission_id, auth_flow_id, job_id, capability_id,
          approval_challenge, phase, receipt_json, created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        executionId,
        admission.admission_id,
        flowId,
        job.job_id,
        job.capability_id,
        challenge,
        'authorized',
        null,
        now,
        now,
      );
      this.database.prepare(`
        INSERT INTO adapter_action_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, 0, 'authorized', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('action_authorized', now, admission.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(admission.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(admission.admission_id, admissionOrdinal, 'action_authorized', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(flowId, authOrdinal, 'adapter_action_authorized', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_action_authorized', publicJson, now, flowId);
      this.database.exec('COMMIT');
      return {
        executionId,
        admissionId: admission.admission_id,
        authFlowId: flowId,
        jobId: job.job_id,
        capabilityId: job.capability_id,
        approvalChallenge: challenge,
        phase: 'authorized',
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_action_execution_consumed',
          'authenticated action admission was consumed concurrently',
        );
      }
      throw error;
    }
  }

  readAdapterSessionActionExecution(executionId) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution identity is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM adapter_action_executions WHERE execution_id = ?
    `).get(executionId);
    if (!row) return null;
    const events = this.database.prepare(`
      SELECT ordinal, phase, detail_json, created_ms
      FROM adapter_action_execution_events WHERE execution_id = ? ORDER BY ordinal
    `).all(executionId).map(event => ({
      ordinal: Number(event.ordinal),
      phase: event.phase,
      detail: JSON.parse(event.detail_json),
      createdMs: Number(event.created_ms),
    }));
    return {
      executionId: row.execution_id,
      admissionId: row.admission_id,
      authFlowId: row.auth_flow_id,
      jobId: row.job_id,
      childJobId: row.job_id,
      capabilityId: row.capability_id,
      approvalChallenge: row.approval_challenge,
      phase: row.phase,
      receipt: row.receipt_json ? JSON.parse(row.receipt_json) : null,
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  recordAdapterSessionActionExecutionProgress(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(
      publicState,
      'authenticated action reconciliation state',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_action_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const flow = execution ? this.database.prepare(
        'SELECT phase FROM auth_flows WHERE flow_id = ?',
      ).get(execution.auth_flow_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || !new Set([
          'adapter_action_authorized', 'adapter_action_reconciliation_required',
        ]).has(flow?.phase)) {
        throw new AttemptJournalError(
          'adapter_action_execution_phase_invalid',
          'authenticated action execution is not awaiting reconciliation',
        );
      }
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_action_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_action_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'reconciliation_required', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      validateTransition(
        'auth_flow',
        flow.phase,
        'adapter_action_reconciliation_required',
      );
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        execution.auth_flow_id,
        authOrdinal,
        'adapter_action_reconciliation_required',
        publicJson,
        now,
      );
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run(
        'adapter_action_reconciliation_required',
        publicJson,
        now,
        execution.auth_flow_id,
      );
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  abandonAdapterSessionActionExecution(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(
      publicState,
      'authenticated action reauthentication state',
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_action_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const admission = execution ? this.database.prepare(`
        SELECT phase FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id) : null;
      const flow = execution ? this.database.prepare(
        'SELECT phase FROM auth_flows WHERE flow_id = ?',
      ).get(execution.auth_flow_id) : null;
      const job = execution ? this.database.prepare(
        'SELECT phase FROM jobs WHERE job_id = ?',
      ).get(execution.job_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || admission?.phase !== 'action_authorized'
        || flow?.phase !== 'adapter_action_authorized'
        || !new Set(['approval_required', 'approved']).has(job?.phase)) {
        throw new AttemptJournalError(
          'adapter_action_execution_phase_invalid',
          'authenticated action execution cannot be abandoned from this phase',
        );
      }
      validateTransition('auth_flow', flow.phase, 'reauth_required');
      this.database.prepare(`
        UPDATE adapter_action_executions SET phase = ?, updated_ms = ? WHERE execution_id = ?
      `).run('reauth_required', now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_action_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_action_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'reauth_required', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('reauth_required', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'reauth_required', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'reauth_required', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('reauth_required', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  haltAdapterSessionActionExecution(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'authenticated action halted state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_action_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const admission = execution ? this.database.prepare(`
        SELECT phase FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id) : null;
      const flow = execution ? this.database.prepare(
        'SELECT phase FROM auth_flows WHERE flow_id = ?',
      ).get(execution.auth_flow_id) : null;
      const job = execution ? this.database.prepare(
        'SELECT phase FROM jobs WHERE job_id = ?',
      ).get(execution.job_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || admission?.phase !== 'action_authorized'
        || !new Set([
          'adapter_action_authorized', 'adapter_action_reconciliation_required',
        ]).has(flow?.phase)
        || !new Set([
          'verified_no_effect', 'unknown_outcome', 'unsupported', 'failed', 'expired',
          'reauth_required',
        ]).has(job?.phase)) {
        throw new AttemptJournalError(
          'adapter_action_execution_phase_invalid',
          'authenticated action execution cannot halt before a non-success terminal job',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_action_halted');
      this.database.prepare(`
        UPDATE adapter_action_executions SET phase = ?, updated_ms = ? WHERE execution_id = ?
      `).run('halted', now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_action_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_action_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'halted', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('action_halted', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'action_halted', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'adapter_action_halted', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_action_halted', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  completeAdapterSessionActionExecution({ executionId, receipt, candidate, publicState } = {}) {
    validateAuthenticatedAdapterActionExecution(receipt);
    validateAdapterCandidate(candidate);
    if (!UUID.test(executionId ?? '')
      || receipt.executionPermit.executionId !== executionId
      || candidate.candidateDigest !== receipt.byproduct.candidateDigest
      || candidate.adapterDigest !== receipt.byproduct.adapterDigest) {
      throw new AttemptJournalError(
        'adapter_action_execution_identity_invalid',
        'authenticated action execution completion identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated action execution',
      MAX_ADAPTER_SESSION_EXECUTION_BYTES,
    );
    const publicJson = boundedPublicJson(
      publicState,
      'authenticated action settled state',
      MAX_ADAPTER_ACTION_SETTLED_STATE_BYTES,
    );
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_action_executions WHERE execution_id = ?
      `).get(executionId);
      if (!execution) {
        throw new AttemptJournalError(
          'adapter_action_execution_not_found',
          'authenticated action execution claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      if (execution.phase === 'settled') {
        if (execution.receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_action_execution_replay_mismatch',
            'authenticated action execution replay changed its durable result',
          );
        }
        this.database.exec('COMMIT');
        return { execution: JSON.parse(execution.receipt_json), recorded: true, replayed: true };
      }
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id);
      const admissionReceipt = admission?.receipt_json
        ? JSON.parse(admission.receipt_json) : null;
      if (admissionReceipt) validateAuthenticatedAdapterCapabilityAdmission(admissionReceipt);
      const flow = this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(execution.auth_flow_id);
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?')
        .get(execution.job_id);
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const binding = this.database.prepare(`
        SELECT * FROM settlement_bindings WHERE job_id = ?
      `).get(execution.job_id);
      const attempt = binding
        ? this.database.prepare('SELECT * FROM attempts WHERE attempt_id = ?').get(binding.attempt_id)
        : null;
      const evidence = jobPublic?.evidenceLoop?.rootDigest
        ? this.database.prepare('SELECT * FROM evidence_loops WHERE root_digest = ?')
          .get(jobPublic.evidenceLoop.rootDigest)
        : null;
      if (execution.phase !== 'authorized'
        || !admission || admission.phase !== 'action_authorized'
        || !admissionReceipt
        || admissionReceipt.schema
          !== 'apc-authenticated-action-adapter-capability-admission.v1'
        || !flow || !new Set([
          'adapter_action_authorized', 'adapter_action_reconciliation_required',
        ]).has(flow.phase)
        || !job || job.phase !== 'verified'
        || jobPublic?.status !== 'verified' || jobPublic.verified !== true
        || jobPublic.dispatchCount !== 1 || jobPublic.mutationDispatchCount !== 1
        || jobPublic.automaticRedispatch !== false
        || !binding || !attempt || attempt.phase !== 'settled_success'
        || binding.attempt_id !== receipt.effect.attemptId
        || binding.effect_key !== receipt.effect.effectKey
        || binding.resolved_request_sha256 !== receipt.effect.requestDigest
        || !evidence || evidence.root_digest !== receipt.settlement.evidenceLoopRootDigest
        || receipt.binding.admissionId !== execution.admission_id
        || receipt.binding.authFlowId !== execution.auth_flow_id
        || receipt.binding.jobId !== execution.job_id
        || receipt.binding.capabilityId !== execution.capability_id
        || receipt.executionPermit.approvalChallenge !== execution.approval_challenge
        || admissionReceipt.receiptDigest !== receipt.binding.actionAdmissionReceiptDigest
        || admissionReceipt.capability.capabilityId !== receipt.binding.capabilityId
        || admissionReceipt.policy.decisionId !== receipt.binding.policyDecisionId
        || admissionReceipt.binding.completeEffectRequestDigest
          !== receipt.binding.completeEffectRequestDigest
        || candidate.source?.runId !== execution.job_id
        || candidate.source.evidence?.[0]?.evidenceLoopRootDigest
          !== evidence.root_digest) {
        throw new AttemptJournalError(
          'adapter_action_execution_durable_link_invalid',
          'authenticated action execution completion is detached from durable settlement',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_action_settled');
      this.database.prepare(`
        UPDATE adapter_action_executions
        SET phase = ?, receipt_json = ?, updated_ms = ? WHERE execution_id = ?
      `).run('settled', receiptJson, now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_action_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_action_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'settled', receiptJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('action_settled', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'action_settled', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'adapter_action_settled', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_action_settled', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return { execution: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  claimAdapterSessionExecution({ flowId, challenge, publicState } = {}) {
    if (!UUID.test(flowId ?? '') || !SHA256_HEX.test(challenge ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter effect authorization state');
    const executionId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(flowId);
      const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?').get(flowId);
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE auth_flow_id = ?
      `).get(flowId);
      const admissionReceipt = admission?.receipt_json ? JSON.parse(admission.receipt_json) : null;
      if (!flow || flow.phase !== 'adapter_capability_ready'
        || !admission || admission.phase !== 'capability_ready'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== admission.owner_generation_digest
        || !admissionReceipt) {
        throw new AttemptJournalError(
          'adapter_session_execution_phase_invalid',
          'authenticated adapter flow is not holding one live R41 approval',
        );
      }
      validateAuthenticatedAdapterCapabilityAdmission(admissionReceipt);
      if (admissionReceipt.schema
        === 'apc-authenticated-action-adapter-capability-admission.v1') {
        throw new AttemptJournalError(
          'authenticated_action_execution_not_enabled',
          'R43F-33 admits the action capability and approval but not effect dispatch',
        );
      }
      const declaredAdmission = admissionReceipt.schema
        === 'apc-authenticated-declared-adapter-capability-admission.v1';
      if (admission.approval_challenge !== challenge
        || admissionReceipt.approval.challenge !== challenge) {
        throw new AttemptJournalError(
          'approval_challenge_mismatch',
          'approval challenge does not match the admitted authenticated edge',
        );
      }
      if (now > admissionReceipt.approval.expiresMs) {
        throw new AttemptJournalError(
          'approval_expired',
          'authenticated adapter approval expired before effect authorization',
        );
      }
      if (this.database.prepare(`
        SELECT execution_id FROM adapter_session_executions WHERE admission_id = ?
      `).get(admission.admission_id)) {
        throw new AttemptJournalError(
          'adapter_session_execution_consumed',
          'authenticated adapter admission already has an execution claim',
        );
      }
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?')
        .get(admission.run_id);
      const runPayload = run ? JSON.parse(run.payload_json) : null;
      const active = runPayload?.activeChild;
      const job = active?.jobId
        ? this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(active.jobId) : null;
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const declaredLifecycle = runPayload?.lifecycle;
      const declaredFirstPhase = declaredLifecycle?.phases?.[0];
      if (!run || run.phase !== 'edge_approval_required'
        || run.owner_generation !== flow.owner_generation
        || runPayload?.adapterAdmissionClaim?.admissionId !== admission.admission_id
        || runPayload.nextPhaseIndex !== 0
        || active?.jobId !== admission.child_job_id
        || active?.approvalChallenge !== challenge
        || !job || job.phase !== 'approval_required'
        || job.owner_generation !== flow.owner_generation
        || job.capability_id !== admission.capability_id
        || jobPublic?.approval?.challenge !== challenge
        || admissionReceipt.lifecycleRunId !== run.run_id
        || admissionReceipt.capability.capabilityId !== job.capability_id
        || admissionReceipt.policy.decisionId !== admission.policy_decision_id
        || (declaredAdmission && (
          runPayload?.adapterAdmissionClaim?.schema
            !== 'apc-authenticated-declared-adapter-admission-claim.v1'
          || declaredLifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
          || runPayload.machineVersion !== 'declared-phase-parent-v1'
          || declaredFirstPhase?.role !== 'provision'
          || declaredFirstPhase?.effectNodeId !== active.effectNodeId
          || admissionReceipt.capability.firstEffectNodeId !== active.effectNodeId
          || admissionReceipt.binding.lifecycleTopologyDigest
            !== operationGraphLifecycleTopologyDigest(declaredLifecycle)
          || admissionReceipt.binding.invocationContractDigest
            !== declaredLifecycle.invocationContract?.contractDigest
          || admissionReceipt.binding.firstEffectRequestDigest
            !== runPayload.adapterAdmissionClaim.firstEffectRequestDigest
          || admissionReceipt.binding.lifecycleTopologyDigest
            !== runPayload.adapterAdmissionClaim.lifecycleTopologyDigest
          || admissionReceipt.binding.invocationContractDigest
            !== runPayload.adapterAdmissionClaim.invocationContractDigest
        ))) {
        throw new AttemptJournalError(
          'adapter_session_execution_durable_link_invalid',
          'authenticated adapter execution is detached from its R41 durable chain',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_effect_authorized');
      this.database.prepare(`
        INSERT INTO adapter_session_executions(
          execution_id, admission_id, auth_flow_id, run_id, child_job_id,
          capability_id, approval_challenge, phase, receipt_json, created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        executionId,
        admission.admission_id,
        flowId,
        run.run_id,
        job.job_id,
        job.capability_id,
        challenge,
        'authorized',
        null,
        now,
        now,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, 0, 'authorized', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('effect_authorized', now, admission.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(admission.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(admission.admission_id, admissionOrdinal, 'effect_authorized', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(flowId, authOrdinal, 'adapter_effect_authorized', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_effect_authorized', publicJson, now, flowId);
      this.database.exec('COMMIT');
      return {
        executionId,
        admissionId: admission.admission_id,
        flowId,
        runId: run.run_id,
        childJobId: job.job_id,
        capabilityId: job.capability_id,
        approvalChallenge: challenge,
        phase: 'authorized',
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_session_execution_consumed',
          'authenticated adapter admission was consumed concurrently',
        );
      }
      throw error;
    }
  }

  readAdapterSessionExecution(executionId) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution identity is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM adapter_session_executions WHERE execution_id = ?
    `).get(executionId);
    if (!row) return null;
    const events = this.database.prepare(`
      SELECT ordinal, phase, detail_json, created_ms
      FROM adapter_session_execution_events WHERE execution_id = ? ORDER BY ordinal
    `).all(executionId).map(event => ({
      ordinal: Number(event.ordinal),
      phase: event.phase,
      detail: JSON.parse(event.detail_json),
      createdMs: Number(event.created_ms),
    }));
    return {
      executionId: row.execution_id,
      admissionId: row.admission_id,
      authFlowId: row.auth_flow_id,
      runId: row.run_id,
      childJobId: row.child_job_id,
      capabilityId: row.capability_id,
      approvalChallenge: row.approval_challenge,
      phase: row.phase,
      receipt: row.receipt_json ? JSON.parse(row.receipt_json) : null,
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  recordAdapterSessionExecutionProgress(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter execution reconciliation state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_session_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const flow = execution ? this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(execution.auth_flow_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || flow?.phase !== 'adapter_effect_authorized') {
        throw new AttemptJournalError(
          'adapter_session_execution_phase_invalid',
          'authenticated adapter execution is not awaiting reconciliation',
        );
      }
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'reconciliation_required', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'adapter_effect_authorized', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run(publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  abandonAdapterSessionExecution(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter execution reauthentication state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_session_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const admission = execution ? this.database.prepare(`
        SELECT phase FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id) : null;
      const flow = execution ? this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(execution.auth_flow_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || admission?.phase !== 'effect_authorized'
        || flow?.phase !== 'adapter_effect_authorized') {
        throw new AttemptJournalError(
          'adapter_session_execution_phase_invalid',
          'authenticated adapter execution cannot be abandoned from this phase',
        );
      }
      validateTransition('auth_flow', flow.phase, 'reauth_required');
      this.database.prepare(`
        UPDATE adapter_session_executions SET phase = ?, updated_ms = ? WHERE execution_id = ?
      `).run('reauth_required', now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'reauth_required', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('reauth_required', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'reauth_required', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'reauth_required', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('reauth_required', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  completeAdapterSessionExecution({ executionId, receipt, publicState } = {}) {
    validateAuthenticatedAdapterFirstEdgeExecution(receipt);
    if (!UUID.test(executionId ?? '') || receipt.executionPermit.executionId !== executionId) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution completion identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated adapter first-edge execution',
      MAX_ADAPTER_SESSION_EXECUTION_BYTES,
    );
    const publicJson = boundedPublicJson(publicState, 'adapter first-edge settled state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_session_executions WHERE execution_id = ?
      `).get(executionId);
      if (!execution) {
        throw new AttemptJournalError(
          'adapter_session_execution_not_found',
          'authenticated adapter execution claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      if (execution.phase === 'settled') {
        if (execution.receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_session_execution_replay_mismatch',
            'authenticated adapter execution replay changed its durable result',
          );
        }
        this.database.exec('COMMIT');
        return { execution: JSON.parse(execution.receipt_json), recorded: true, replayed: true };
      }
      const admission = this.database.prepare(`
        SELECT * FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id);
      const admissionReceipt = admission?.receipt_json
        ? JSON.parse(admission.receipt_json) : null;
      if (admissionReceipt) validateAuthenticatedAdapterCapabilityAdmission(admissionReceipt);
      const declaredExecution = receipt.schema
        === 'apc-authenticated-declared-adapter-first-edge-execution.v1';
      const flow = this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(execution.auth_flow_id);
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?')
        .get(execution.run_id);
      const runPayload = run ? JSON.parse(run.payload_json) : null;
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?')
        .get(execution.child_job_id);
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const binding = this.database.prepare(`
        SELECT * FROM settlement_bindings WHERE job_id = ?
      `).get(execution.child_job_id);
      const attempt = binding
        ? this.database.prepare('SELECT * FROM attempts WHERE attempt_id = ?').get(binding.attempt_id)
        : null;
      const evidence = jobPublic?.evidenceLoop?.rootDigest
        ? this.database.prepare('SELECT * FROM evidence_loops WHERE root_digest = ?')
          .get(jobPublic.evidenceLoop.rootDigest)
        : null;
      const declaredLifecycle = runPayload?.lifecycle;
      const declaredNextPhase = declaredLifecycle?.phases?.[1];
      if (execution.phase !== 'authorized'
        || !admission || admission.phase !== 'effect_authorized'
        || !admissionReceipt
        || !flow || flow.phase !== 'adapter_effect_authorized'
        || !run || run.phase !== 'ready' || runPayload?.nextPhaseIndex !== 1
        || runPayload.settledEdges?.length !== 1 || runPayload.activeChild !== null
        || !job || job.phase !== 'verified' || jobPublic?.dispatchCount !== 1
        || !binding || !attempt || attempt.phase !== 'settled_success'
        || binding.attempt_id !== receipt.effect.attemptId
        || binding.effect_key !== receipt.effect.effectKey
        || binding.resolved_request_sha256 !== receipt.effect.requestDigest
        || jobPublic?.requestDigest !== receipt.effect.requestDigest
        || !evidence || evidence.root_digest !== receipt.settlement.evidenceLoopRootDigest
        || receipt.binding.admissionId !== execution.admission_id
        || receipt.binding.authFlowId !== execution.auth_flow_id
        || receipt.binding.lifecycleRunId !== execution.run_id
        || receipt.binding.childJobId !== execution.child_job_id
        || receipt.binding.capabilityId !== execution.capability_id
        || receipt.executionPermit.approvalChallenge !== execution.approval_challenge
        || admissionReceipt.binding.admissionId !== receipt.binding.admissionId
        || admissionReceipt.lifecycleRunId !== receipt.binding.lifecycleRunId
        || admissionReceipt.capability.capabilityId !== receipt.binding.capabilityId
        || admissionReceipt.policy.decisionId !== receipt.binding.policyDecisionId
        || (declaredExecution && (
          admissionReceipt.schema
            !== 'apc-authenticated-declared-adapter-capability-admission.v1'
          || runPayload?.adapterAdmissionClaim?.schema
            !== 'apc-authenticated-declared-adapter-admission-claim.v1'
          || declaredLifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1'
          || runPayload.machineVersion !== 'declared-phase-parent-v1'
          || declaredLifecycle.phases?.length !== receipt.continuation.naturalPhaseCount
          || operationGraphLifecycleTopologyDigest(declaredLifecycle)
            !== receipt.binding.lifecycleTopologyDigest
          || declaredLifecycle.invocationContract?.contractDigest
            !== receipt.binding.invocationContractDigest
          || declaredNextPhase?.effectNodeId !== receipt.continuation.nextEffectNodeId
          || declaredNextPhase?.role !== receipt.continuation.nextEffectRole
          || declaredNextPhase?.guard?.kind !== receipt.continuation.nextGuardKind
          || declaredNextPhase?.guard?.nodeId !== receipt.continuation.nextGuardNodeId
          || admissionReceipt.verifierVersion !== receipt.binding.admissionVerifierVersion
          || admissionReceipt.binding.validationVerifierVersion
            !== receipt.binding.validationVerifierVersion
          || admissionReceipt.binding.promotionVerifierVersion
            !== receipt.binding.promotionVerifierVersion
          || admissionReceipt.binding.lifecycleShadowVerifierVersion
            !== receipt.binding.lifecycleShadowVerifierVersion
          || admissionReceipt.binding.lifecycleTopologyDigest
            !== receipt.binding.lifecycleTopologyDigest
          || admissionReceipt.binding.invocationContractDigest
            !== receipt.binding.invocationContractDigest
          || admissionReceipt.binding.firstEffectRequestDigest
            !== receipt.binding.firstEffectRequestDigest
        ))) {
        throw new AttemptJournalError(
          'adapter_session_execution_durable_link_invalid',
          'authenticated adapter execution completion is detached from durable settlement',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_first_edge_settled');
      this.database.prepare(`
        UPDATE adapter_session_executions
        SET phase = ?, receipt_json = ?, updated_ms = ? WHERE execution_id = ?
      `).run('settled', receiptJson, now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'settled', receiptJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('first_edge_settled', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'first_edge_settled', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'adapter_first_edge_settled', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_first_edge_settled', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return { execution: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  haltAdapterSessionExecution(executionId, publicState) {
    if (!UUID.test(executionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_execution_identity_invalid',
        'authenticated adapter execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter first-edge halted state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const execution = this.database.prepare(`
        SELECT * FROM adapter_session_executions WHERE execution_id = ?
      `).get(executionId);
      if (execution) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(execution.auth_flow_id);
      }
      const admission = execution ? this.database.prepare(`
        SELECT phase FROM adapter_session_admissions WHERE admission_id = ?
      `).get(execution.admission_id) : null;
      const flow = execution ? this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(execution.auth_flow_id) : null;
      if (!execution || execution.phase !== 'authorized'
        || admission?.phase !== 'effect_authorized'
        || flow?.phase !== 'adapter_effect_authorized') {
        throw new AttemptJournalError(
          'adapter_session_execution_phase_invalid',
          'authenticated adapter execution is not active',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_first_edge_halted');
      this.database.prepare(`
        UPDATE adapter_session_executions SET phase = ?, updated_ms = ? WHERE execution_id = ?
      `).run('halted', now, executionId);
      const executionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_execution_events WHERE execution_id = ?
      `).get(executionId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_execution_events(
          execution_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(executionId, executionOrdinal, 'halted', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('first_edge_halted', now, execution.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(execution.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(execution.admission_id, admissionOrdinal, 'first_edge_halted', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(execution.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(execution.auth_flow_id, authOrdinal, 'adapter_first_edge_halted', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_first_edge_halted', publicJson, now, execution.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  claimAdapterSessionContinuation({
    claim,
    symbolicManifestDigest,
    ownerGeneration,
    publicState,
  } = {}) {
    validateAuthenticatedAdapterContinuationClaim(claim);
    if (!SHA256_HEX.test(symbolicManifestDigest ?? '')
      || typeof ownerGeneration !== 'string' || ownerGeneration.length === 0
      || createHash('sha256').update(ownerGeneration).digest('hex')
        !== claim.ownerGenerationDigest) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter continuation preparing state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(claim.authFlowId);
      const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?')
        .get(claim.authFlowId);
      const execution = this.database.prepare(`
        SELECT * FROM adapter_session_executions WHERE execution_id = ?
      `).get(claim.firstExecutionId);
      const executionReceipt = execution?.receipt_json ? JSON.parse(execution.receipt_json) : null;
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?')
        .get(claim.lifecycleRunId);
      const payload = run ? JSON.parse(run.payload_json) : null;
      const phase = payload?.lifecycle?.phases?.[claim.phaseIndex];
      const prior = payload?.settledEdges?.[claim.phaseIndex - 1];
      if (!flow || flow.phase !== 'adapter_first_edge_settled'
        || !execution || execution.phase !== 'settled' || !executionReceipt
        || execution.admission_id !== claim.admissionId
        || execution.auth_flow_id !== claim.authFlowId
        || execution.run_id !== claim.lifecycleRunId
        || executionReceipt.receiptDigest !== claim.firstExecutionReceiptDigest
        || !run || run.phase !== 'ready' || payload?.nextPhaseIndex !== claim.phaseIndex
        || payload?.activeChild !== null
        || payload?.adapterAdmissionClaim?.admissionId !== claim.admissionId
        || phase?.effectNodeId !== claim.effectNodeId || phase?.role !== claim.effectRole
        || phase?.guard?.nodeId !== claim.guardNodeId
        || phase?.readbackNodeId !== claim.readbackNodeId
        || phase?.settlementDigest !== claim.settlementDigest
        || prior?.evidenceLoopRootDigest !== claim.priorEvidenceLoopRootDigest
        || payload?.privateContinuationContext?.projectionReferenceDigest
          !== claim.projectionReferenceDigest
        || run.graph_digest !== claim.boundGraphDigest
        || run.lifecycle_digest !== claim.boundLifecycleDigest
        || createHash('sha256').update(run.session_scope_id).digest('hex')
          !== claim.sessionScopeDigest) {
        throw new AttemptJournalError(
          'adapter_session_continuation_durable_link_invalid',
          'authenticated adapter continuation is detached from the settled durable run',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_continuation_preparing');
      this.database.prepare(`
        INSERT INTO adapter_session_continuations(
          continuation_id, first_execution_id, admission_id, auth_flow_id, run_id,
          phase_index, phase, owner_generation_digest, session_scope_digest,
          symbolic_manifest_digest, bound_manifest_digest, child_job_id, capability_id,
          policy_decision_id, approval_challenge, receipt_json, execution_receipt_json,
          created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        claim.continuationId,
        claim.firstExecutionId,
        claim.admissionId,
        claim.authFlowId,
        claim.lifecycleRunId,
        claim.phaseIndex,
        'preparing',
        claim.ownerGenerationDigest,
        claim.sessionScopeDigest,
        symbolicManifestDigest,
        claim.boundManifestDigest,
        null,
        null,
        null,
        null,
        null,
        null,
        now,
        now,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(claim.continuationId, 0, 'preparing', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(claim.authFlowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(claim.authFlowId, authOrdinal, 'adapter_continuation_preparing', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows
        SET phase = ?, owner_generation = ?, public_json = ?, updated_ms = ?
        WHERE flow_id = ?
      `).run(
        'adapter_continuation_preparing',
        ownerGeneration,
        publicJson,
        now,
        claim.authFlowId,
      );
      this.database.exec('COMMIT');
      return { continuationId: claim.continuationId, claimed: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_session_continuation_consumed',
          'authenticated adapter lifecycle phase was consumed concurrently',
        );
      }
      throw error;
    }
  }

  completeAdapterSessionContinuationAdmission({ continuationId, receipt, publicState } = {}) {
    validateAuthenticatedAdapterContinuationAdmission(receipt);
    if (!UUID.test(continuationId ?? '')
      || receipt.binding.continuationId !== continuationId) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation completion identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated adapter continuation admission',
      MAX_ADAPTER_SESSION_CONTINUATION_BYTES,
    );
    const publicJson = boundedPublicJson(publicState, 'adapter continuation ready state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const continuation = this.database.prepare(`
        SELECT * FROM adapter_session_continuations WHERE continuation_id = ?
      `).get(continuationId);
      if (!continuation) {
        throw new AttemptJournalError(
          'adapter_session_continuation_not_found',
          'authenticated adapter continuation claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(continuation.auth_flow_id);
      if (continuation.phase === 'capability_ready') {
        if (continuation.receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_session_continuation_replay_mismatch',
            'authenticated adapter continuation replay changed its result',
          );
        }
        this.database.exec('COMMIT');
        return { continuation: JSON.parse(receiptJson), recorded: true, replayed: true };
      }
      const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?')
        .get(continuation.auth_flow_id);
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?')
        .get(continuation.run_id);
      const payload = run ? JSON.parse(run.payload_json) : null;
      const active = payload?.activeChild;
      const job = active?.jobId
        ? this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(active.jobId) : null;
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const recovery = job ? this.database.prepare(`
        SELECT payload_json, payload_sha256 FROM graph_job_recovery WHERE job_id = ?
      `).get(job.job_id) : null;
      const recoveryPayload = recovery ? JSON.parse(recovery.payload_json) : null;
      const binding = recoveryPayload?.authenticatedAdapterAdmission;
      const decision = recoveryPayload?.devDecision;
      if (continuation.phase !== 'preparing'
        || !flow || flow.phase !== 'adapter_continuation_preparing'
        || createHash('sha256').update(flow.owner_generation).digest('hex')
          !== continuation.owner_generation_digest
        || !run || run.phase !== 'edge_approval_required'
        || run.owner_generation !== flow.owner_generation
        || payload?.adapterPhaseClaim?.continuationId !== continuationId
        || payload?.nextPhaseIndex !== continuation.phase_index
        || active?.jobId !== job?.job_id || !job || job.phase !== 'approval_required'
        || job.owner_generation !== flow.owner_generation
        || binding?.continuationId !== continuationId
        || binding?.boundManifestDigest !== continuation.bound_manifest_digest
        || decision?.manifestDigest !== continuation.bound_manifest_digest
        || decision?.decisionId !== receipt.policy.decisionId
        || jobPublic?.approval?.challenge !== receipt.approval.challenge
        || receipt.capability.capabilityId !== job.capability_id
        || receipt.binding.symbolicManifestDigest !== continuation.symbolic_manifest_digest
        || !SHA256_HEX.test(recovery?.payload_sha256 ?? '')
        || createHash('sha256').update(recovery.payload_json).digest('hex')
          !== recovery.payload_sha256) {
        throw new AttemptJournalError(
          'adapter_session_continuation_durable_link_invalid',
          'authenticated adapter continuation is detached from its prepared capability',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_continuation_ready');
      this.database.prepare(`
        UPDATE adapter_session_continuations
        SET phase = ?, child_job_id = ?, capability_id = ?, policy_decision_id = ?,
            approval_challenge = ?, receipt_json = ?, updated_ms = ?
        WHERE continuation_id = ?
      `).run(
        'capability_ready',
        job.job_id,
        job.capability_id,
        decision.decisionId,
        jobPublic.approval.challenge,
        receiptJson,
        now,
        continuationId,
      );
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuationId, 1, 'capability_ready', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(continuation.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(continuation.auth_flow_id, authOrdinal, 'adapter_continuation_ready', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_continuation_ready', publicJson, now, continuation.auth_flow_id);
      this.database.exec('COMMIT');
      return { continuation: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  claimAdapterSessionContinuationExecution({ flowId, challenge, publicState } = {}) {
    if (!UUID.test(flowId ?? '') || !SHA256_HEX.test(challenge ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation execution identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter continuation execution state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(flowId);
      const flow = this.database.prepare('SELECT * FROM auth_flows WHERE flow_id = ?').get(flowId);
      const continuation = this.database.prepare(`
        SELECT * FROM adapter_session_continuations WHERE auth_flow_id = ?
        ORDER BY phase_index DESC LIMIT 1
      `).get(flowId);
      const receipt = continuation?.receipt_json ? JSON.parse(continuation.receipt_json) : null;
      const run = continuation ? this.database.prepare(`
        SELECT * FROM lifecycle_runs WHERE run_id = ?
      `).get(continuation.run_id) : null;
      const payload = run ? JSON.parse(run.payload_json) : null;
      const active = payload?.activeChild;
      const job = active?.jobId
        ? this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(active.jobId) : null;
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      if (!flow || flow.phase !== 'adapter_continuation_ready'
        || !continuation || continuation.phase !== 'capability_ready' || !receipt
        || continuation.approval_challenge !== challenge
        || receipt.approval.challenge !== challenge || now > receipt.approval.expiresMs
        || !run || run.phase !== 'edge_approval_required'
        || run.owner_generation !== flow.owner_generation
        || payload?.adapterPhaseClaim?.continuationId !== continuation.continuation_id
        || payload?.nextPhaseIndex !== continuation.phase_index
        || active?.jobId !== continuation.child_job_id
        || active?.approvalChallenge !== challenge
        || !job || job.phase !== 'approval_required'
        || job.capability_id !== continuation.capability_id
        || jobPublic?.approval?.challenge !== challenge) {
        throw new AttemptJournalError(
          'adapter_session_continuation_execution_phase_invalid',
          'authenticated adapter continuation is not holding one live approval',
        );
      }
      validateAuthenticatedAdapterContinuationAdmission(receipt);
      validateTransition('auth_flow', flow.phase, 'adapter_continuation_authorized');
      this.database.prepare(`
        UPDATE adapter_session_continuations SET phase = ?, updated_ms = ?
        WHERE continuation_id = ?
      `).run('authorized', now, continuation.continuation_id);
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_continuation_events WHERE continuation_id = ?
      `).get(continuation.continuation_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuation.continuation_id, ordinal, 'authorized', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(flowId).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(flowId, authOrdinal, 'adapter_continuation_authorized', publicJson, now);
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_continuation_authorized', publicJson, now, flowId);
      this.database.exec('COMMIT');
      return {
        continuationId: continuation.continuation_id,
        admissionId: continuation.admission_id,
        authFlowId: flowId,
        runId: continuation.run_id,
        childJobId: continuation.child_job_id,
        capabilityId: continuation.capability_id,
        approvalChallenge: challenge,
        phaseIndex: Number(continuation.phase_index),
        phase: 'authorized',
      };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  recordAdapterSessionContinuationProgress(continuationId, publicState) {
    if (!UUID.test(continuationId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter continuation reconciliation state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const continuation = this.database.prepare(`
        SELECT * FROM adapter_session_continuations WHERE continuation_id = ?
      `).get(continuationId);
      if (continuation) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(continuation.auth_flow_id);
      }
      const flow = continuation ? this.database.prepare(`
        SELECT phase FROM auth_flows WHERE flow_id = ?
      `).get(continuation.auth_flow_id) : null;
      if (!continuation || continuation.phase !== 'authorized'
        || flow?.phase !== 'adapter_continuation_authorized') {
        throw new AttemptJournalError(
          'adapter_session_continuation_execution_phase_invalid',
          'authenticated adapter continuation is not awaiting reconciliation',
        );
      }
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_continuation_events WHERE continuation_id = ?
      `).get(continuationId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuationId, ordinal, 'reconciliation_required', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(continuation.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        continuation.auth_flow_id,
        authOrdinal,
        'adapter_continuation_authorized',
        publicJson,
        now,
      );
      this.database.prepare(`
        UPDATE auth_flows SET public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run(publicJson, now, continuation.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  haltAdapterSessionContinuation(continuationId, publicState) {
    if (!UUID.test(continuationId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation identity is invalid',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'adapter lifecycle halted state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const continuation = this.database.prepare(`
        SELECT * FROM adapter_session_continuations WHERE continuation_id = ?
      `).get(continuationId);
      if (continuation) {
        this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(continuation.auth_flow_id);
      }
      const flow = continuation ? this.database.prepare(`
        SELECT phase FROM auth_flows WHERE flow_id = ?
      `).get(continuation.auth_flow_id) : null;
      if (!continuation || continuation.phase !== 'authorized'
        || flow?.phase !== 'adapter_continuation_authorized') {
        throw new AttemptJournalError(
          'adapter_session_continuation_execution_phase_invalid',
          'authenticated adapter continuation is not active',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_lifecycle_halted');
      this.database.prepare(`
        UPDATE adapter_session_continuations SET phase = ?, updated_ms = ?
        WHERE continuation_id = ?
      `).run('halted', now, continuationId);
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_continuation_events WHERE continuation_id = ?
      `).get(continuationId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuationId, ordinal, 'halted', publicJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('lifecycle_halted', now, continuation.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(continuation.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuation.admission_id, admissionOrdinal, 'lifecycle_halted', publicJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(continuation.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        continuation.auth_flow_id,
        authOrdinal,
        'adapter_lifecycle_halted',
        publicJson,
        now,
      );
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_lifecycle_halted', publicJson, now, continuation.auth_flow_id);
      this.database.exec('COMMIT');
      return true;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  completeAdapterSessionContinuationExecution({ continuationId, receipt, publicState } = {}) {
    validateAuthenticatedAdapterContinuationExecution(receipt);
    if (!UUID.test(continuationId ?? '')
      || receipt.executionPermit.continuationId !== continuationId) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation execution identity is invalid',
      );
    }
    const receiptJson = boundedPublicJson(
      receipt,
      'authenticated adapter continuation execution',
      MAX_ADAPTER_SESSION_CONTINUATION_BYTES,
    );
    const publicJson = boundedPublicJson(publicState, 'adapter lifecycle settled state');
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const continuation = this.database.prepare(`
        SELECT * FROM adapter_session_continuations WHERE continuation_id = ?
      `).get(continuationId);
      if (!continuation) {
        throw new AttemptJournalError(
          'adapter_session_continuation_not_found',
          'authenticated adapter continuation claim does not exist',
        );
      }
      this.#assertNoAuthenticatedSessionAuthorityHeadInTransaction(continuation.auth_flow_id);
      if (continuation.phase === 'settled') {
        if (continuation.execution_receipt_json !== receiptJson) {
          throw new AttemptJournalError(
            'adapter_session_continuation_replay_mismatch',
            'authenticated adapter continuation replay changed its durable result',
          );
        }
        this.database.exec('COMMIT');
        return {
          execution: JSON.parse(receiptJson),
          recorded: true,
          replayed: true,
        };
      }
      const admissionReceipt = continuation.receipt_json
        ? JSON.parse(continuation.receipt_json) : null;
      if (admissionReceipt) validateAuthenticatedAdapterContinuationAdmission(admissionReceipt);
      const flow = this.database.prepare('SELECT phase FROM auth_flows WHERE flow_id = ?')
        .get(continuation.auth_flow_id);
      const run = this.database.prepare('SELECT * FROM lifecycle_runs WHERE run_id = ?')
        .get(continuation.run_id);
      const payload = run ? JSON.parse(run.payload_json) : null;
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?')
        .get(continuation.child_job_id);
      const jobPublic = job ? JSON.parse(job.public_json) : null;
      const settlementBinding = this.database.prepare(`
        SELECT * FROM settlement_bindings WHERE job_id = ?
      `).get(continuation.child_job_id);
      const attempt = settlementBinding
        ? this.database.prepare('SELECT * FROM attempts WHERE attempt_id = ?')
          .get(settlementBinding.attempt_id)
        : null;
      const evidence = jobPublic?.evidenceLoop?.rootDigest
        ? this.database.prepare('SELECT * FROM evidence_loops WHERE root_digest = ?')
          .get(jobPublic.evidenceLoop.rootDigest)
        : null;
      const settled = payload?.settledEdges?.[continuation.phase_index];
      if (continuation.phase !== 'authorized'
        || !admissionReceipt
        || !flow || flow.phase !== 'adapter_continuation_authorized'
        || !run || run.phase !== 'complete'
        || payload?.nextPhaseIndex !== continuation.phase_index + 1
        || payload?.settledEdges?.length !== continuation.phase_index + 1
        || payload?.activeChild !== null
        || payload?.adapterPhaseClaim?.continuationId !== continuationId
        || !job || job.phase !== 'verified' || jobPublic?.dispatchCount !== 1
        || !settlementBinding || !attempt || attempt.phase !== 'settled_success'
        || settlementBinding.attempt_id !== receipt.effect.attemptId
        || settlementBinding.effect_key !== receipt.effect.effectKey
        || settlementBinding.resolved_request_sha256 !== receipt.effect.requestDigest
        || jobPublic?.requestDigest !== receipt.effect.requestDigest
        || !evidence || evidence.root_digest !== receipt.settlement.evidenceLoopRootDigest
        || settled?.childJobId !== continuation.child_job_id
        || settled?.capabilityId !== continuation.capability_id
        || settled?.evidenceLoopRootDigest !== receipt.settlement.evidenceLoopRootDigest
        || receipt.binding.continuationId !== continuationId
        || receipt.binding.firstExecutionId !== continuation.first_execution_id
        || receipt.binding.admissionId !== continuation.admission_id
        || receipt.binding.authFlowId !== continuation.auth_flow_id
        || receipt.binding.lifecycleRunId !== continuation.run_id
        || receipt.binding.childJobId !== continuation.child_job_id
        || receipt.binding.capabilityId !== continuation.capability_id
        || receipt.binding.policyDecisionId !== continuation.policy_decision_id
        || receipt.binding.phaseIndex !== continuation.phase_index
        || receipt.binding.boundManifestDigest !== continuation.bound_manifest_digest
        || receipt.executionPermit.approvalChallenge !== continuation.approval_challenge
        || receipt.binding.continuationAdmissionReceiptDigest
          !== admissionReceipt.receiptDigest
        || receipt.effect.requestDigest !== admissionReceipt.capability.effectRequestDigest
        || receipt.settlement.readbackStatus !== jobPublic?.readback?.status
        || receipt.lifecycle.cleanupAbsenceProved !== true) {
        throw new AttemptJournalError(
          'adapter_session_continuation_execution_durable_link_invalid',
          'authenticated adapter continuation completion is detached from durable settlement',
        );
      }
      validateTransition('auth_flow', flow.phase, 'adapter_lifecycle_settled');
      this.database.prepare(`
        UPDATE adapter_session_continuations
        SET phase = ?, execution_receipt_json = ?, updated_ms = ?
        WHERE continuation_id = ?
      `).run('settled', receiptJson, now, continuationId);
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_continuation_events WHERE continuation_id = ?
      `).get(continuationId).value);
      this.database.prepare(`
        INSERT INTO adapter_session_continuation_events(
          continuation_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuationId, ordinal, 'settled', receiptJson, now);
      this.database.prepare(`
        UPDATE adapter_session_admissions SET phase = ?, updated_ms = ? WHERE admission_id = ?
      `).run('lifecycle_settled', now, continuation.admission_id);
      const admissionOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM adapter_session_admission_events WHERE admission_id = ?
      `).get(continuation.admission_id).value);
      this.database.prepare(`
        INSERT INTO adapter_session_admission_events(
          admission_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(continuation.admission_id, admissionOrdinal, 'lifecycle_settled', receiptJson, now);
      const authOrdinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM auth_flow_events WHERE flow_id = ?
      `).get(continuation.auth_flow_id).value);
      this.database.prepare(`
        INSERT INTO auth_flow_events(flow_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        continuation.auth_flow_id,
        authOrdinal,
        'adapter_lifecycle_settled',
        publicJson,
        now,
      );
      this.database.prepare(`
        UPDATE auth_flows SET phase = ?, public_json = ?, updated_ms = ? WHERE flow_id = ?
      `).run('adapter_lifecycle_settled', publicJson, now, continuation.auth_flow_id);
      this.database.exec('COMMIT');
      return { execution: receipt, recorded: true, replayed: false };
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  readAdapterSessionContinuation(continuationId) {
    if (!UUID.test(continuationId ?? '')) {
      throw new AttemptJournalError(
        'adapter_session_continuation_identity_invalid',
        'authenticated adapter continuation identity is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM adapter_session_continuations WHERE continuation_id = ?
    `).get(continuationId);
    if (!row) return null;
    const events = this.database.prepare(`
      SELECT ordinal, phase, detail_json, created_ms
      FROM adapter_session_continuation_events WHERE continuation_id = ? ORDER BY ordinal
    `).all(continuationId).map(event => ({
      ordinal: Number(event.ordinal),
      phase: event.phase,
      detail: JSON.parse(event.detail_json),
      createdMs: Number(event.created_ms),
    }));
    return {
      continuationId: row.continuation_id,
      firstExecutionId: row.first_execution_id,
      admissionId: row.admission_id,
      authFlowId: row.auth_flow_id,
      runId: row.run_id,
      phaseIndex: Number(row.phase_index),
      phase: row.phase,
      ownerGenerationDigest: row.owner_generation_digest,
      sessionScopeDigest: row.session_scope_digest,
      symbolicManifestDigest: row.symbolic_manifest_digest,
      boundManifestDigest: row.bound_manifest_digest,
      childJobId: row.child_job_id,
      capabilityId: row.capability_id,
      policyDecisionId: row.policy_decision_id,
      approvalChallenge: row.approval_challenge,
      receipt: row.receipt_json ? JSON.parse(row.receipt_json) : null,
      executionReceipt: row.execution_receipt_json
        ? JSON.parse(row.execution_receipt_json) : null,
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  readAdapterSessionDispatchAuthorization(id) {
    const action = this.readAdapterSessionActionExecution(id);
    if (action) return { kind: 'action', authorizationId: id, ...action };
    const first = this.readAdapterSessionExecution(id);
    if (first) return { kind: 'first_edge', authorizationId: id, ...first };
    const continuation = this.readAdapterSessionContinuation(id);
    return continuation
      ? { kind: 'continuation', authorizationId: id, ...continuation }
      : null;
  }

  startIdempotencyCertification({ inputSha256, sessionScopeId, publicState = {} } = {}) {
    if (!SHA256_HEX.test(inputSha256 ?? '')) {
      throw new AttemptJournalError('input_hash_invalid', 'certification input hash must be SHA-256 hex');
    }
    if (typeof sessionScopeId !== 'string' || sessionScopeId.length === 0
      || Buffer.byteLength(sessionScopeId, 'utf8') > 256) {
      throw new AttemptJournalError('certification_identity_invalid', 'certification session scope is invalid');
    }
    if (this.database.prepare('SELECT 1 FROM idempotency_certifications WHERE input_sha256 = ?').get(inputSha256)) {
      throw new AttemptJournalError(
        'certification_input_reused',
        'this exact certification manifest already has a durable run; it cannot be dispatched again',
      );
    }
    const publicJson = boundedPublicJson(publicState, 'certification public state');
    const certificationId = randomUUID();
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare('INSERT INTO idempotency_certifications VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(certificationId, 'planned', inputSha256, sessionScopeId, publicJson, now, now);
      this.database.prepare('INSERT INTO idempotency_certification_events(certification_id, ordinal, event_type, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(certificationId, 0, 'planned', publicJson, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return certificationId;
  }

  transitionIdempotencyCertification(certificationId, nextPhase, publicState = {}) {
    const current = this.database.prepare('SELECT phase FROM idempotency_certifications WHERE certification_id = ?').get(certificationId);
    if (!current) throw new AttemptJournalError('certification_not_found', 'idempotency certification does not exist');
    validateTransition('idempotency_certification', current.phase, nextPhase);
    const publicJson = boundedPublicJson(publicState, 'certification public state');
    const ordinal = Number(this.database.prepare('SELECT coalesce(max(ordinal), -1) + 1 AS value FROM idempotency_certification_events WHERE certification_id = ?').get(certificationId).value);
    const now = Date.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare('INSERT INTO idempotency_certification_events(certification_id, ordinal, event_type, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
        .run(certificationId, ordinal, nextPhase, publicJson, now);
      this.database.prepare('UPDATE idempotency_certifications SET phase = ?, public_json = ?, updated_ms = ? WHERE certification_id = ?')
        .run(nextPhase, publicJson, now, certificationId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }

  recordIdempotencyCertificationEvent(certificationId, eventType, detail = {}) {
    const current = this.database.prepare('SELECT phase FROM idempotency_certifications WHERE certification_id = ?').get(certificationId);
    if (!current) throw new AttemptJournalError('certification_not_found', 'idempotency certification does not exist');
    if (current.phase !== 'running') {
      throw new AttemptJournalError('certification_not_running', 'certification evidence can be appended only while running');
    }
    if (typeof eventType !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/u.test(eventType)) {
      throw new AttemptJournalError('certification_event_invalid', 'certification event type is invalid');
    }
    const detailJson = boundedPublicJson(detail, 'certification event detail');
    const ordinal = Number(this.database.prepare('SELECT coalesce(max(ordinal), -1) + 1 AS value FROM idempotency_certification_events WHERE certification_id = ?').get(certificationId).value);
    this.database.prepare('INSERT INTO idempotency_certification_events(certification_id, ordinal, event_type, detail_json, created_ms) VALUES (?, ?, ?, ?, ?)')
      .run(certificationId, ordinal, eventType, detailJson, Date.now());
    return ordinal;
  }

  readIdempotencyCertification(certificationId) {
    const row = this.database.prepare('SELECT * FROM idempotency_certifications WHERE certification_id = ?').get(certificationId);
    if (!row) return null;
    const events = this.database.prepare('SELECT ordinal, event_type, detail_json, created_ms FROM idempotency_certification_events WHERE certification_id = ? ORDER BY ordinal').all(certificationId)
      .map(event => ({
        ordinal: Number(event.ordinal),
        eventType: event.event_type,
        detail: JSON.parse(event.detail_json),
        createdMs: Number(event.created_ms),
      }));
    return {
      certificationId: row.certification_id,
      phase: row.phase,
      inputSha256: row.input_sha256,
      sessionScopeId: row.session_scope_id,
      publicState: JSON.parse(row.public_json),
      createdMs: Number(row.created_ms),
      updatedMs: Number(row.updated_ms),
      events,
    };
  }

  readIdempotencyCertificationForInput(inputSha256) {
    if (!SHA256_HEX.test(inputSha256 ?? '')) {
      throw new AttemptJournalError('input_hash_invalid', 'certification input hash must be SHA-256 hex');
    }
    const row = this.database.prepare('SELECT certification_id FROM idempotency_certifications WHERE input_sha256 = ?').get(inputSha256);
    return row ? this.readIdempotencyCertification(row.certification_id) : null;
  }

  bindSettlement(attemptId, {
    jobId,
    capabilityId,
    operationId,
    effectKey,
    resolvedRequestSha256,
    approvalSha256,
    sessionScopeId,
  }) {
    this.#assertGenericSourceActionMutationAllowed(jobId);
    const attempt = this.database.prepare('SELECT kind FROM attempts WHERE attempt_id = ?').get(attemptId);
    if (!attempt || attempt.kind !== 'settlement') throw new AttemptJournalError('settlement_attempt_invalid', 'settlement attempt is invalid');
    if (!this.database.prepare('SELECT 1 FROM jobs WHERE job_id = ?').get(jobId)) throw new AttemptJournalError('job_not_found', 'job does not exist');
    if (!CAPABILITY_ID.test(capabilityId ?? '') || ![resolvedRequestSha256, approvalSha256].every(value => SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError('settlement_binding_invalid', 'settlement binding hashes are invalid');
    }
    for (const [field, value] of Object.entries({ operationId, effectKey, sessionScopeId })) {
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 256) {
        throw new AttemptJournalError('settlement_binding_invalid', `${field} is invalid`);
      }
    }
    this.database.prepare('INSERT INTO settlement_bindings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(attemptId, jobId, capabilityId, operationId, effectKey, resolvedRequestSha256, approvalSha256, sessionScopeId, Date.now());
  }

  readSettlementBinding(attemptId) {
    const row = this.database.prepare('SELECT * FROM settlement_bindings WHERE attempt_id = ?').get(attemptId);
    if (!row) return null;
    return {
      attemptId: row.attempt_id,
      jobId: row.job_id,
      capabilityId: row.capability_id,
      operationId: row.operation_id,
      effectKey: row.effect_key,
      resolvedRequestSha256: row.resolved_request_sha256,
      approvalSha256: row.approval_sha256,
      sessionScopeId: row.session_scope_id,
      createdMs: Number(row.created_ms),
    };
  }

  readSettlementBindingForJob(jobId) {
    const row = this.database.prepare('SELECT attempt_id FROM settlement_bindings WHERE job_id = ? ORDER BY created_ms DESC LIMIT 1').get(jobId);
    return row ? this.readSettlementBinding(row.attempt_id) : null;
  }

  readSettlementBindingsForJob(jobId) {
    return this.database.prepare(`
      SELECT attempt_id FROM settlement_bindings
      WHERE job_id = ?
      ORDER BY created_ms, attempt_id
    `).all(jobId).map(row => this.readSettlementBinding(row.attempt_id));
  }

  readApplicationSecurityPhaseEvidence(jobId) {
    const row = this.database.prepare(`
      SELECT * FROM application_security_phase_evidence WHERE job_id = ?
    `).get(jobId);
    if (!row) return null;
    return {
      jobId: row.job_id,
      attemptId: row.attempt_id,
      requestSha256: row.request_sha256,
      phaseIntentSha256: row.phase_intent_sha256,
      phaseIntent: JSON.parse(row.phase_intent_json),
      phaseSettlementSha256: row.phase_settlement_sha256 ?? null,
      phaseSettlement: row.phase_settlement_json === null
        ? null : JSON.parse(row.phase_settlement_json),
      createdMs: Number(row.created_ms),
      settledMs: row.settled_ms === null ? null : Number(row.settled_ms),
    };
  }

  readApplicationBrokerOperationValueFlowEvidence(jobId) {
    const row = this.database.prepare(`
      SELECT * FROM application_broker_operation_value_flow_evidence
      WHERE job_id = ?
    `).get(jobId);
    if (!row) return null;
    return {
      jobId: row.job_id,
      attemptId: row.attempt_id,
      phaseIntentSha256: row.phase_intent_sha256,
      attestationSha256: row.attestation_sha256,
      attestation: JSON.parse(row.attestation_json),
      createdMs: Number(row.created_ms),
    };
  }

  readApplicationBrokerLifecycleValueFlowEvidence(runId) {
    const row = this.database.prepare(`
      SELECT evidence.*, run.phase AS run_phase,
        run.graph_digest, run.lifecycle_digest
      FROM application_broker_lifecycle_value_flow_evidence AS evidence
      JOIN lifecycle_runs AS run ON run.run_id = evidence.run_id
      WHERE evidence.run_id = ?
    `).get(runId);
    if (!row) return null;
    const attestation = JSON.parse(row.attestation_json);
    const chronology = this.database.prepare(`
      SELECT * FROM journal_chronology_events WHERE event_id = ?
    `).get(row.chronology_order_id);
    const expectedDetailSha256 = sha256(canonicalJson({
      runId: row.run_id,
      attestationSha256: row.attestation_sha256,
      proofSha256: row.proof_sha256,
      graphDigest: row.graph_digest,
      lifecycleDigest: row.lifecycle_digest,
    }));
    if (row.run_phase !== 'complete'
      || attestation.schema
        !== 'apc-application-broker-lifecycle-value-flow-attestation.v1'
      || attestation.status
        !== 'signed_broker_materialized_lifecycle_value_flow'
      || attestation.attestationSha256 !== row.attestation_sha256
      || attestation.proofSha256 !== row.proof_sha256
      || attestation.graphDigest !== row.graph_digest
      || attestation.lifecycleDigest !== row.lifecycle_digest
      || attestation.targetRequests !== 0
      || attestation.authority?.dispatchAuthority !== false
      || chronology?.event_kind !== 'broker_lifecycle_value_flow_attested'
      || chronology?.reference_type !== 'lifecycle_run'
      || chronology?.reference_id !== row.run_id
      || chronology?.detail_sha256 !== expectedDetailSha256) {
      throw new AttemptJournalError(
        'application_broker_lifecycle_value_flow_digest_invalid',
        'durable broker lifecycle value-flow evidence failed its identity join',
      );
    }
    return {
      runId: row.run_id,
      attestationSha256: row.attestation_sha256,
      proofSha256: row.proof_sha256,
      attestation,
      chronologyOrderId: Number(row.chronology_order_id),
      createdMs: Number(row.created_ms),
    };
  }

  claimR3SourceOwnedReadDispatch({
    actionAdapterSha256,
    precondition,
    runtimeSourceWitnessSha256,
    sourceOwnerCapability,
    sourceOwnership,
    nowMs = Date.now(),
  } = {}) {
    const journalBinding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
    if (!Number.isSafeInteger(nowMs) || nowMs < 0
      || !SHA256_HEX.test(actionAdapterSha256 ?? '')
      || !SHA256_HEX.test(runtimeSourceWitnessSha256 ?? '')
      || !journalBinding
      || journalBinding.ownerCapability !== sourceOwnerCapability) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_input_invalid',
        'R3 source-owned claim requires bounded time and exact adapter/source digests',
      );
    }
    const checked = checkedR3ReadDispatchPrecondition(precondition, nowMs);
    const ownership = checkedR3SourceOwnership(sourceOwnership, checked);
    const claimRootSha256 = r3ReadDispatchClaimRoot({
      actionAdapterSha256,
      precondition: checked,
      runtimeSourceWitnessSha256,
    });
    const attemptId = randomUUID();
    const detail = {
      schema: R3_READ_DISPATCH_CLAIM_SCHEMA,
      actionAdapterSha256,
      automaticRedispatch: false,
      captureEvidenceSha256: checked.captureEvidenceSha256,
      claimRootSha256,
      dispatchCount: 0,
      durableIntentSha256: checked.durableIntentSha256,
      preconditionSha256: checked.preconditionSha256,
      runtimeBindingSha256: checked.runtimeBindingSha256,
      runtimeSourceWitnessSha256,
    };
    const detailJson = boundedPublicJson(detail, 'R3 source-owned claim detail');
    const state = {
      attemptId,
      claimRootSha256,
      runtimeBindingSha256: ownership.runtimeBindingSha256,
      runtimeSourceSha256: ownership.runtimeSourceSha256,
      ownerNonceSha256: ownership.ownerNonceSha256,
      ownerGeneration: ownership.ownerGeneration,
      expiresAtMs: ownership.expiresAtMs,
      lastCaptureSha256: ownership.lastCaptureSha256,
      closureStatus: 'required',
      teardownSha256: null,
      verificationReceiptSha256: null,
      createdMs: nowMs,
      updatedMs: nowMs,
    };
    this.database.exec('BEGIN IMMEDIATE');
    try {
      assertR3ChronologyAppendTime(this.database, nowMs);
      this.database.prepare(`
        INSERT INTO attempts(
          attempt_id, kind, phase, input_sha256, created_ms, updated_ms
        ) VALUES (?, 'read', 'permit_durable', ?, ?, ?)
      `).run(attemptId, checked.preconditionSha256, nowMs, nowMs);
      this.database.prepare(`
        INSERT INTO attempt_events(
          attempt_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, 0, 'permit_durable', ?, ?)
      `).run(attemptId, detailJson, nowMs);
      this.database.prepare(`
        INSERT INTO r3_read_dispatch_claims(
          claim_root_sha256, attempt_id, precondition_sha256,
          runtime_binding_sha256, session_nonce_sha256, goal_contract_digest,
          pin_set_sha256, pre_dispatch_capture_sha256, capture_evidence_sha256,
          action_adapter_sha256, action_proposal_sha256, durable_intent_sha256,
          runtime_source_witness_sha256, expires_at_ms, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        claimRootSha256, attemptId, checked.preconditionSha256,
        checked.runtimeBindingSha256, checked.sessionNonceSha256,
        checked.goalContractDigest, checked.pinSetSha256,
        checked.preDispatchCaptureSha256, checked.captureEvidenceSha256,
        actionAdapterSha256, checked.actionProposalSha256,
        checked.durableIntentSha256, runtimeSourceWitnessSha256,
        checked.expiresAtMs, nowMs,
      );
      this.database.prepare(`
        INSERT INTO r3_source_owned_read_runs(
          attempt_id, claim_root_sha256, runtime_binding_sha256,
          runtime_source_sha256, owner_nonce_sha256, owner_generation,
          expires_at_ms, last_capture_sha256, closure_status,
          teardown_admission_json, teardown_sha256, verification_receipt_json,
          verification_receipt_sha256, state_sha256,
          created_ms, updated_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'required', NULL, NULL, NULL, NULL, ?, ?, ?)
      `).run(
        attemptId, claimRootSha256, ownership.runtimeBindingSha256,
        ownership.runtimeSourceSha256, ownership.ownerNonceSha256,
        ownership.ownerGeneration, ownership.expiresAtMs,
        ownership.lastCaptureSha256, r3SourceOwnedStateDigest(state), nowMs, nowMs,
      );
      appendChronologyEvent(this.database, {
        eventKind: 'r3_read_dispatch_claimed',
        referenceType: 'attempt',
        referenceId: attemptId,
        detailSha256: sha256(detailJson),
        createdMs: nowMs,
      });
      appendChronologyEvent(this.database, {
        eventKind: 'r3_source_owned_claimed',
        referenceType: 'attempt',
        referenceId: attemptId,
        detailSha256: r3SourceOwnedStateDigest(state),
        createdMs: nowMs,
      });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'r3_source_owned_claim_reused',
          'R3 source-owned precondition, root, or runtime was already claimed',
        );
      }
      throw error;
    }
    r3ReadDispatchOwnedAttempts(this).add(attemptId);
    r3SourceOwnedCapabilities(this).set(attemptId, sourceOwnerCapability);
    return R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.sourceRead.call(this, attemptId);
  }

  claimR3ReadDispatch({
    actionAdapterSha256,
    precondition,
    runtimeSourceWitnessSha256,
    nowMs = Date.now(),
  } = {}) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0
      || !SHA256_HEX.test(actionAdapterSha256 ?? '')
      || !SHA256_HEX.test(runtimeSourceWitnessSha256 ?? '')) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_input_invalid',
        'R3 read dispatch claim requires bounded time and exact adapter/source digests',
      );
    }
    const checked = checkedR3ReadDispatchPrecondition(precondition, nowMs);
    const claimRootSha256 = r3ReadDispatchClaimRoot({
      actionAdapterSha256,
      precondition: checked,
      runtimeSourceWitnessSha256,
    });
    const attemptId = randomUUID();
    const detail = {
      schema: R3_READ_DISPATCH_CLAIM_SCHEMA,
      actionAdapterSha256,
      automaticRedispatch: false,
      captureEvidenceSha256: checked.captureEvidenceSha256,
      claimRootSha256,
      dispatchCount: 0,
      durableIntentSha256: checked.durableIntentSha256,
      preconditionSha256: checked.preconditionSha256,
      runtimeBindingSha256: checked.runtimeBindingSha256,
      runtimeSourceWitnessSha256,
    };
    const detailJson = boundedPublicJson(detail, 'R3 read dispatch claim detail');
    this.database.exec('BEGIN IMMEDIATE');
    try {
      assertR3ChronologyAppendTime(this.database, nowMs);
      this.database.prepare(`
        INSERT INTO attempts(
          attempt_id, kind, phase, input_sha256, created_ms, updated_ms
        ) VALUES (?, 'read', 'permit_durable', ?, ?, ?)
      `).run(attemptId, checked.preconditionSha256, nowMs, nowMs);
      this.database.prepare(`
        INSERT INTO attempt_events(
          attempt_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, 0, 'permit_durable', ?, ?)
      `).run(attemptId, detailJson, nowMs);
      this.database.prepare(`
        INSERT INTO r3_read_dispatch_claims(
          claim_root_sha256, attempt_id, precondition_sha256,
          runtime_binding_sha256, session_nonce_sha256, goal_contract_digest,
          pin_set_sha256, pre_dispatch_capture_sha256, capture_evidence_sha256,
          action_adapter_sha256, action_proposal_sha256, durable_intent_sha256,
          runtime_source_witness_sha256, expires_at_ms, created_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        claimRootSha256,
        attemptId,
        checked.preconditionSha256,
        checked.runtimeBindingSha256,
        checked.sessionNonceSha256,
        checked.goalContractDigest,
        checked.pinSetSha256,
        checked.preDispatchCaptureSha256,
        checked.captureEvidenceSha256,
        actionAdapterSha256,
        checked.actionProposalSha256,
        checked.durableIntentSha256,
        runtimeSourceWitnessSha256,
        checked.expiresAtMs,
        nowMs,
      );
      appendChronologyEvent(this.database, {
        eventKind: 'r3_read_dispatch_claimed',
        referenceType: 'attempt',
        referenceId: attemptId,
        detailSha256: sha256(detailJson),
        createdMs: nowMs,
      });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'r3_read_dispatch_claim_reused',
          'R3 read dispatch precondition or root scope was already durably claimed',
        );
      }
      throw error;
    }
    r3ReadDispatchOwnedAttempts(this).add(attemptId);
    return this.readR3ReadDispatchClaim(attemptId);
  }

  readR3ReadDispatchClaim(attemptId) {
    if (!UUID.test(attemptId ?? '')) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_identity_invalid',
        'R3 read dispatch claim lookup requires an exact attempt UUID',
      );
    }
    const row = this.database.prepare(`
      SELECT claims.*, attempts.kind, attempts.phase, attempts.input_sha256,
             attempts.created_ms AS attempt_created_ms
      FROM r3_read_dispatch_claims claims
      JOIN attempts ON attempts.attempt_id = claims.attempt_id
      WHERE claims.attempt_id = ?
    `).get(attemptId);
    if (!row) return null;
    const expectedClaimRootSha256 = r3ReadDispatchClaimRootFromCommitments({
      actionAdapterSha256: row.action_adapter_sha256,
      actionProposalSha256: row.action_proposal_sha256,
      captureEvidenceSha256: row.capture_evidence_sha256,
      durableIntentSha256: row.durable_intent_sha256,
      expiresAtMs: Number(row.expires_at_ms),
      goalContractDigest: row.goal_contract_digest,
      pinSetSha256: row.pin_set_sha256,
      preDispatchCaptureSha256: row.pre_dispatch_capture_sha256,
      preconditionSha256: row.precondition_sha256,
      runtimeBindingSha256: row.runtime_binding_sha256,
      runtimeSourceWitnessSha256: row.runtime_source_witness_sha256,
      sessionNonceSha256: row.session_nonce_sha256,
    });
    if (row.kind !== 'read'
      || row.input_sha256 !== row.precondition_sha256
      || Number(row.attempt_created_ms) !== Number(row.created_ms)
      || row.claim_root_sha256 !== expectedClaimRootSha256) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch claim is detached from its durable attempt',
      );
    }
    const eventCount = Number(this.database.prepare(`
      SELECT count(*) AS count FROM attempt_events WHERE attempt_id = ?
    `).get(attemptId).count);
    if (eventCount < 1 || eventCount > 4) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch attempt history is missing or exceeds its event bound',
      );
    }
    let attempt;
    try {
      attempt = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.readAttempt.call(this, attemptId);
    } catch (error) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        `R3 read dispatch attempt history is not readable: ${error.message}`,
      );
    }
    if (attempt.events.length < 1 || attempt.events.length > 4
      || attempt.events[0].ordinal !== 0
      || attempt.events[0].createdMs !== Number(row.created_ms)
      || attempt.events[0].phase !== 'permit_durable'
      || attempt.events.at(-1).phase !== row.phase) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch attempt history is missing, oversized, or phase-detached',
      );
    }
    const initialDetail = attempt.events[0].detail;
    const sourceOwnedAttempt = this.database.prepare(`
      SELECT 1 AS present FROM r3_source_owned_read_runs WHERE attempt_id = ?
    `).get(attemptId) !== undefined;
    const initialKeys = [
      'actionAdapterSha256', 'automaticRedispatch', 'captureEvidenceSha256',
      'claimRootSha256', 'dispatchCount', 'durableIntentSha256',
      'preconditionSha256', 'runtimeBindingSha256', 'runtimeSourceWitnessSha256',
      'schema',
    ];
    if (!initialDetail || typeof initialDetail !== 'object' || Array.isArray(initialDetail)
      || canonicalJson(Object.keys(initialDetail).sort())
        !== canonicalJson(initialKeys.sort())
      || initialDetail.schema !== R3_READ_DISPATCH_CLAIM_SCHEMA
      || initialDetail.actionAdapterSha256 !== row.action_adapter_sha256
      || initialDetail.captureEvidenceSha256 !== row.capture_evidence_sha256
      || initialDetail.claimRootSha256 !== row.claim_root_sha256
      || initialDetail.dispatchCount !== 0
      || initialDetail.durableIntentSha256 !== row.durable_intent_sha256
      || initialDetail.preconditionSha256 !== row.precondition_sha256
      || initialDetail.runtimeBindingSha256 !== row.runtime_binding_sha256
      || initialDetail.runtimeSourceWitnessSha256 !== row.runtime_source_witness_sha256
      || initialDetail.automaticRedispatch !== false) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch initial event is detached from its claim commitments',
      );
    }
    for (let index = 1; index < attempt.events.length; index += 1) {
      const prior = attempt.events[index - 1];
      const event = attempt.events[index];
      try {
        validateTransition('read', prior.phase, event.phase);
      } catch {
        throw new AttemptJournalError(
          'r3_read_dispatch_claim_corrupt',
          'R3 read dispatch attempt history contains an invalid transition',
        );
      }
      const evidenceKey = event.phase === 'dispatching' ? 'dispatchWitnessSha256'
        : event.phase === 'response_recorded' ? 'responseWitnessSha256'
          : event.phase === 'verified' ? 'outcomeReceiptSha256' : null;
      const expectedKeys = evidenceKey === null
        ? ['automaticRedispatch', 'claimRootSha256', 'failureClass',
          'failureWitnessSha256', 'schema']
        : event.phase === 'verified' && sourceOwnedAttempt
          ? ['automaticRedispatch', 'claimRootSha256', evidenceKey, 'schema',
            'verificationReceiptSha256']
          : ['automaticRedispatch', 'claimRootSha256', evidenceKey, 'schema'];
      if (event.ordinal !== index || event.createdMs < prior.createdMs
        || !event.detail || typeof event.detail !== 'object'
        || Array.isArray(event.detail)
        || canonicalJson(Object.keys(event.detail).sort())
          !== canonicalJson(expectedKeys.sort())
        || event.detail.schema !== 'apc-no-auth-read-r3-durable-dispatch-event.v1'
        || event.detail.claimRootSha256 !== row.claim_root_sha256
        || event.detail.automaticRedispatch !== false
        || (evidenceKey === null
          ? !R3_READ_DISPATCH_FAILURE_CLASSES.has(event.detail.failureClass)
            || !SHA256_HEX.test(event.detail.failureWitnessSha256 ?? '')
          : !SHA256_HEX.test(event.detail[evidenceKey] ?? ''))) {
        throw new AttemptJournalError(
          'r3_read_dispatch_claim_corrupt',
          'R3 read dispatch event history is malformed or commitment-detached',
        );
      }
    }
    let globalChronology;
    try {
      globalChronology = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.readChronology.call(this);
    } catch (error) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        `R3 read dispatch global chronology is not readable: ${error.message}`,
      );
    }
    if (globalChronology.some((event, index) => (
      index > 0 && event.createdMs < globalChronology[index - 1].createdMs
    ))) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch global chronology contains a time rollback',
      );
    }
    const chronologyRows = globalChronology.filter(event => (
      event.referenceType === 'attempt' && event.referenceId === attemptId
        && event.eventKind.startsWith('r3_read_')
    ));
    if (chronologyRows.length !== attempt.events.length
      || chronologyRows.some((chronology, index) => {
        const event = attempt.events[index];
        const expectedKind = index === 0
          ? 'r3_read_dispatch_claimed' : `r3_read_${event.phase}`;
        return chronology.eventKind !== expectedKind
          || chronology.detailSha256 !== sha256(JSON.stringify(event.detail))
          || chronology.createdMs !== event.createdMs;
      })) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch chronology is missing or detached from attempt events',
      );
    }
    const dispatchCount = attempt.events.filter(event => event.phase === 'dispatching').length;
    if (dispatchCount > 1) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_corrupt',
        'R3 read dispatch claim records more than one dispatch',
      );
    }
    return {
      schema: R3_READ_DISPATCH_CLAIM_SCHEMA,
      attemptId,
      claimRootSha256: row.claim_root_sha256,
      preconditionSha256: row.precondition_sha256,
      runtimeBindingSha256: row.runtime_binding_sha256,
      sessionNonceSha256: row.session_nonce_sha256,
      goalContractDigest: row.goal_contract_digest,
      pinSetSha256: row.pin_set_sha256,
      preDispatchCaptureSha256: row.pre_dispatch_capture_sha256,
      captureEvidenceSha256: row.capture_evidence_sha256,
      actionAdapterSha256: row.action_adapter_sha256,
      actionProposalSha256: row.action_proposal_sha256,
      durableIntentSha256: row.durable_intent_sha256,
      runtimeSourceWitnessSha256: row.runtime_source_witness_sha256,
      expiresAtMs: Number(row.expires_at_ms),
      phase: row.phase,
      dispatchCount,
      claimDurable: true,
      singleUseProven: true,
      automaticRedispatch: false,
      runtimeSourceAuthorityProven: false,
      candidateOnly: true,
      mayDispatch: false,
      grantsAuthority: false,
      browserAuthority: false,
      events: attempt.events,
    };
  }

  readR3SourceOwnedReadDispatch(attemptId) {
    const claim = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.readClaim.call(this, attemptId);
    if (!claim) return null;
    const row = this.database.prepare(`
      SELECT * FROM r3_source_owned_read_runs WHERE attempt_id = ?
    `).get(attemptId);
    if (!row) return null;
    const state = r3SourceOwnedStateFromRow(row);
    const teardown = row.teardown_admission_json === null
      ? null : checkedR3SourceOwnedTeardown(JSON.parse(row.teardown_admission_json), row);
    let verificationReceipt = null;
    if (row.verification_receipt_json !== null) {
      try {
        verificationReceipt = validateNoAuthReadR3IndependentVerificationReceipt(
          JSON.parse(row.verification_receipt_json), { requireIssued: false },
        );
      } catch {
        throw new AttemptJournalError(
          'r3_source_owned_state_corrupt',
          'R3 source-owned independent verification receipt is unreadable or invalid',
        );
      }
    }
    const terminal = new Set(['verified', 'failed', 'unknown_outcome']).has(claim.phase);
    const terminalEvent = terminal ? claim.events.at(-1) : null;
    if (teardown?.schema === R3_NATIVE_TEARDOWN_SCHEMA) {
      const native = teardown.nativeReceipt;
      const responseWitnessSha256 = r3NativeEventDetail(
        claim.events, 'response_recorded', 'responseWitnessSha256',
      );
      const dispatchSha256 = r3NativeEventDetail(
        claim.events, 'dispatching', 'dispatchWitnessSha256',
      );
      const expectedOutcome = sha256(
        `APC-NO-AUTH-READ-R3-SOURCE-OWNED-OUTCOME-V1\0${canonicalJson({
          claimRootSha256: claim.claimRootSha256, responseWitnessSha256,
          postActionCaptureSha256: state.lastCaptureSha256,
          verificationReceiptSha256: verificationReceipt?.verificationReceiptSha256 ?? null,
          teardownSha256: teardown.teardownSha256,
        })}`,
      );
      if (claim.phase !== 'verified' || native.dispatchSha256 !== dispatchSha256
        || native.responseWitnessSha256 !== responseWitnessSha256
        || native.preCaptureSha256 !== claim.preDispatchCaptureSha256
        || teardown.sessionNonceSha256 !== claim.sessionNonceSha256
        || teardown.closedAtMs > state.updatedMs
        || verificationReceipt?.claimRootSha256 !== claim.claimRootSha256
        || verificationReceipt?.runtimeBindingSha256 !== claim.runtimeBindingSha256
        || verificationReceipt?.actionProposalSha256 !== claim.actionProposalSha256
        || verificationReceipt?.beforeCaptureSha256 !== claim.preDispatchCaptureSha256
        || verificationReceipt?.afterCaptureSha256 !== state.lastCaptureSha256
        || verificationReceipt?.responseWitnessSha256 !== responseWitnessSha256
        || terminalEvent?.detail?.outcomeReceiptSha256 !== expectedOutcome) {
        throw new AttemptJournalError('r3_source_owned_state_corrupt',
          'native verified readback is detached from its canonical evidence');
      }
    }
    const expectedStateSha256 = r3SourceOwnedStateDigest(state);
    const sourceChronology = this.database.prepare(`
      SELECT event_kind, detail_sha256, created_ms
      FROM journal_chronology_events
      WHERE reference_type = 'attempt' AND reference_id = ?
        AND event_kind LIKE 'r3_source_owned_%'
      ORDER BY event_id
    `).all(attemptId);
    if (state.claimRootSha256 !== claim.claimRootSha256
      || state.runtimeBindingSha256 !== claim.runtimeBindingSha256
      || state.expiresAtMs !== claim.expiresAtMs
      || row.state_sha256 !== expectedStateSha256
      || !R3_SOURCE_OWNED_STATUS.has(state.closureStatus)
      || sourceChronology.length < 1 || sourceChronology.length > 4
      || sourceChronology[0].event_kind !== 'r3_source_owned_claimed'
      || sourceChronology.at(-1).detail_sha256 !== expectedStateSha256
      || (terminal && state.closureStatus === 'required')
      || (!terminal && state.closureStatus !== 'required')
      || (claim.phase === 'verified' && state.closureStatus !== 'admitted')
      || (claim.phase === 'verified'
        && (state.lastCaptureSha256 === claim.preDispatchCaptureSha256
          || verificationReceipt === null
          || state.verificationReceiptSha256 !== verificationReceipt.verificationReceiptSha256
          || terminalEvent?.detail?.verificationReceiptSha256
            !== verificationReceipt.verificationReceiptSha256))
      || (claim.phase !== 'verified'
        && (verificationReceipt !== null || state.verificationReceiptSha256 !== null))
      || (state.closureStatus === 'admitted' && teardown === null)
      || (state.closureStatus !== 'admitted' && teardown !== null)
      || (teardown !== null && teardown.teardownSha256 !== state.teardownSha256)) {
      throw new AttemptJournalError(
        'r3_source_owned_state_corrupt',
        'R3 source-owned run is detached from its claim, chronology, or closure',
      );
    }
    return {
      schema: 'apc-no-auth-read-r3-source-owned-run.v1',
      ...state,
      phase: claim.phase,
      dispatchCount: claim.dispatchCount,
      teardownAdmission: teardown,
      automaticRedispatch: false,
      candidateOnly: true,
      grantsAuthority: false,
      browserAuthority: false,
    };
  }

  recordR3SourceOwnedCapture(attemptId, {
    lastCaptureSha256, nowMs = Date.now(), sourceOwnerCapability,
  } = {}) {
    const journalBinding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
    if (!SHA256_HEX.test(lastCaptureSha256 ?? '')
      || !Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new AttemptJournalError(
        'r3_source_owned_capture_input_invalid',
        'R3 source-owned capture requires one digest and bounded time',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      assertR3ChronologyAppendTime(this.database, nowMs);
      const row = this.database.prepare(`
        SELECT runs.*, attempts.phase
        FROM r3_source_owned_read_runs runs
        JOIN attempts ON attempts.attempt_id = runs.attempt_id
        WHERE runs.attempt_id = ?
      `).get(attemptId);
      if (!row || row.phase !== 'response_recorded' || row.closure_status !== 'required'
        || !r3ReadDispatchOwnedAttempts(this).has(attemptId)
        || !journalBinding
        || journalBinding.ownerCapability !== sourceOwnerCapability
        || r3SourceOwnedCapabilities(this).get(attemptId) !== sourceOwnerCapability
        || nowMs >= Number(row.expires_at_ms) || nowMs < Number(row.updated_ms)) {
        throw new AttemptJournalError(
          'r3_source_owned_capture_invalid',
          'R3 source-owned capture is stale, unowned, or outside response phase',
        );
      }
      const state = {
        ...r3SourceOwnedStateFromRow(row), lastCaptureSha256, updatedMs: nowMs,
      };
      const stateSha256 = r3SourceOwnedStateDigest(state);
      const updated = this.database.prepare(`
        UPDATE r3_source_owned_read_runs
        SET last_capture_sha256 = ?, state_sha256 = ?, updated_ms = ?
        WHERE attempt_id = ? AND closure_status = 'required' AND updated_ms = ?
      `).run(lastCaptureSha256, stateSha256, nowMs, attemptId, Number(row.updated_ms));
      if (updated.changes !== 1) {
        throw new AttemptJournalError(
          'r3_source_owned_capture_race', 'R3 capture frontier changed before commit',
        );
      }
      appendChronologyEvent(this.database, {
        eventKind: 'r3_source_owned_capture_recorded',
        referenceType: 'attempt', referenceId: attemptId,
        detailSha256: stateSha256, createdMs: nowMs,
      });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.sourceRead.call(this, attemptId);
  }

  terminalizeR3SourceOwnedRead(attemptId, {
    evidence, nextPhase, nowMs = Date.now(), sourceOwnerCapability,
    teardownAdmission = null, nativeFinalization = null,
  } = {}) {
    const journalBinding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
    if (!Number.isSafeInteger(nowMs) || nowMs < 0
      || !new Set(['verified', 'failed', 'unknown_outcome']).has(nextPhase)) {
      throw new AttemptJournalError(
        'r3_source_owned_terminal_input_invalid',
        'R3 source-owned terminalization requires a bounded terminal phase',
      );
    }
    const evidenceKey = nextPhase === 'verified' ? 'outcomeReceiptSha256' : null;
    const evidenceKeys = evidenceKey
      ? ['outcomeReceiptSha256', 'verificationReceipt']
      : ['failureClass', 'failureWitnessSha256'];
    if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)
      || canonicalJson(Object.keys(evidence).sort()) !== canonicalJson(evidenceKeys.sort())
      || (evidenceKey && nativeFinalization === null
        && !SHA256_HEX.test(evidence.outcomeReceiptSha256 ?? ''))
      || (!evidenceKey && (!R3_READ_DISPATCH_FAILURE_CLASSES.has(evidence.failureClass)
        || !SHA256_HEX.test(evidence.failureWitnessSha256 ?? '')))) {
      throw new AttemptJournalError(
        'r3_source_owned_terminal_evidence_invalid',
        'R3 source-owned terminalization requires exact value-free evidence',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      assertR3ChronologyAppendTime(this.database, nowMs);
      const row = this.database.prepare(`
        SELECT runs.*, attempts.kind, attempts.phase, attempts.updated_ms AS attempt_updated_ms,
               claims.session_nonce_sha256, claims.pre_dispatch_capture_sha256,
               claims.action_proposal_sha256
        FROM r3_source_owned_read_runs runs
        JOIN attempts ON attempts.attempt_id = runs.attempt_id
        JOIN r3_read_dispatch_claims claims ON claims.attempt_id = runs.attempt_id
        WHERE runs.attempt_id = ?
      `).get(attemptId);
      const recovery = sourceOwnerCapability === R3_SOURCE_OWNED_RECOVERY;
      if (!row || row.kind !== 'read' || row.closure_status !== 'required'
        || nowMs < Number(row.updated_ms) || nowMs < Number(row.attempt_updated_ms)) {
        throw new AttemptJournalError(
          'r3_source_owned_terminal_state_invalid',
          'R3 source-owned run is missing, closed, or time-regressed',
        );
      }
      if ((!recovery
        && (!journalBinding
          || journalBinding.ownerCapability !== sourceOwnerCapability
          || r3SourceOwnedCapabilities(this).get(attemptId) !== sourceOwnerCapability))
        || (recovery && (nextPhase === 'verified' || teardownAdmission !== null))) {
        throw new AttemptJournalError(
          'r3_source_owned_capability_invalid',
          'R3 source-owned transition lacks its exact owner capability',
        );
      }
      validateTransition('read', row.phase, nextPhase);
      if (nextPhase === 'verified' && nowMs >= Number(row.expires_at_ms)) {
        throw new AttemptJournalError(
          'r3_source_owned_terminal_expired',
          'R3 source-owned verification cannot publish after expiry',
        );
      }
      let admittedTeardown = teardownAdmission;
      if (nativeFinalization !== null) {
        if (nextPhase !== 'verified' || teardownAdmission !== null || recovery) {
          throw new AttemptJournalError('r3_source_owned_native_finalization_invalid',
            'native finalization requires the exact live verified terminal path');
        }
        // Inside the same write transaction, read the exact owner association
        // and canonical history. No caller receipt or callback can supply it.
        const nativeOwner = R3_NATIVE_FINALIZATIONS.get(nativeFinalization);
        if (!nativeOwner || nativeOwner.api !== journalBinding.api) {
          throw new AttemptJournalError('r3_source_owned_native_finalization_invalid',
            'native finalization lacks its private source owner association');
        }
        const finalization = nativeOwner.read(nativeOwner.owner, journalBinding.api);
        const snapshot = readR3SourceOwnedNativeSnapshot(journalBinding.api, attemptId);
        const native = finalization.receipt;
        if (nowMs >= finalization.expiresAtMs || snapshot.phase !== 'response_recorded'
          || snapshot.dispatchCount !== 1 || snapshot.updatedMs > nowMs
          || native.dispatchSha256 !== snapshot.dispatchSha256
          || native.responseWitnessSha256 !== snapshot.responseWitnessSha256
          || native.preCaptureSha256 !== row.pre_dispatch_capture_sha256
          || native.postCaptureSha256 !== snapshot.lastCaptureSha256) {
          throw new AttemptJournalError('r3_source_owned_native_finalization_detached',
            'native closure is detached from the current canonical response');
        }
        const core = {
          schema: R3_NATIVE_TEARDOWN_SCHEMA,
          runtimeBindingSha256: native.runtimeBindingSha256,
          sessionNonceSha256: finalization.sessionNonceSha256,
          lastCaptureSha256: native.postCaptureSha256,
          closedAtMs: finalization.closedAtMs, terminalClass: 'clean_native_teardown',
          candidateOnly: true, grantsAuthority: false, browserAuthority: false,
          nativeReceipt: native,
        };
        admittedTeardown = { ...core, teardownSha256: sha256(
          `APC-NO-AUTH-READ-R3-NATIVE-TEARDOWN-ADMISSION-V1\0${canonicalJson(core)}`,
        ) };
      } else if (teardownAdmission?.schema === R3_NATIVE_TEARDOWN_SCHEMA) {
        throw new AttemptJournalError('r3_source_owned_native_finalization_invalid',
          'persisted native closure is readback data, not live terminal authority');
      }
      const teardown = admittedTeardown === null
        ? null : checkedR3SourceOwnedTeardown(admittedTeardown, row);
      if (teardown !== null && (teardown.sessionNonceSha256 !== row.session_nonce_sha256
        || teardown.closedAtMs > nowMs)) {
        throw new AttemptJournalError(
          'r3_source_owned_teardown_invalid',
          'R3 teardown admission is detached from the claim session or terminal time',
        );
      }
      if (nextPhase === 'verified' && teardown === null) {
        throw new AttemptJournalError(
          'r3_source_owned_teardown_required',
          'verified R3 source-owned completion requires exact clean teardown',
        );
      }
      const verificationReceipt = nextPhase === 'verified'
        ? validateNoAuthReadR3IndependentVerificationReceipt(
          evidence.verificationReceipt, { requireIssued: true },
        )
        : null;
      let outcomeReceiptSha256 = evidence.outcomeReceiptSha256;
      if (verificationReceipt !== null) {
        const responseEvent = this.database.prepare(`
          SELECT detail_json FROM attempt_events
          WHERE attempt_id = ? AND phase = 'response_recorded'
          ORDER BY ordinal DESC LIMIT 1
        `).get(attemptId);
        const responseWitnessSha256 = responseEvent === undefined
          ? null : JSON.parse(responseEvent.detail_json).responseWitnessSha256;
        const expectedOutcomeReceiptSha256 = sha256(
          `APC-NO-AUTH-READ-R3-SOURCE-OWNED-OUTCOME-V1\0${canonicalJson({
            claimRootSha256: row.claim_root_sha256,
            responseWitnessSha256,
            postActionCaptureSha256: row.last_capture_sha256,
            verificationReceiptSha256: verificationReceipt.verificationReceiptSha256,
            teardownSha256: teardown.teardownSha256,
          })}`,
        );
        if (verificationReceipt.claimRootSha256 !== row.claim_root_sha256
          || verificationReceipt.runtimeBindingSha256 !== row.runtime_binding_sha256
          || verificationReceipt.actionProposalSha256 !== row.action_proposal_sha256
          || verificationReceipt.beforeCaptureSha256 !== row.pre_dispatch_capture_sha256
          || verificationReceipt.afterCaptureSha256 !== row.last_capture_sha256
          || verificationReceipt.responseWitnessSha256 !== responseWitnessSha256
          || (nativeFinalization === null
            && outcomeReceiptSha256 !== expectedOutcomeReceiptSha256)) {
          throw new AttemptJournalError(
            'r3_source_owned_verification_detached',
            'R3 source-owned verification is detached from its exact claim and action evidence',
          );
        }
        outcomeReceiptSha256 = expectedOutcomeReceiptSha256;
      }
      const verificationReceiptJson = verificationReceipt === null
        ? null : canonicalJson(verificationReceipt);
      const verificationReceiptSha256 = verificationReceipt?.verificationReceiptSha256 ?? null;
      const closureStatus = teardown === null ? 'quarantined' : 'admitted';
      const teardownSha256 = teardown?.teardownSha256 ?? null;
      const state = {
        ...r3SourceOwnedStateFromRow(row), closureStatus, teardownSha256,
        verificationReceiptSha256,
        updatedMs: nowMs,
      };
      const stateSha256 = r3SourceOwnedStateDigest(state);
      const eventDetail = {
        schema: 'apc-no-auth-read-r3-durable-dispatch-event.v1',
        automaticRedispatch: false,
        claimRootSha256: row.claim_root_sha256,
        ...(nextPhase === 'verified' ? {
          outcomeReceiptSha256,
          verificationReceiptSha256,
        } : evidence),
      };
      const detailJson = boundedPublicJson(eventDetail, 'R3 source-owned terminal detail');
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM attempt_events WHERE attempt_id = ?
      `).get(attemptId).value);
      this.database.prepare(`
        INSERT INTO attempt_events(attempt_id, ordinal, phase, detail_json, created_ms)
        VALUES (?, ?, ?, ?, ?)
      `).run(attemptId, ordinal, nextPhase, detailJson, nowMs);
      const attemptUpdate = this.database.prepare(`
        UPDATE attempts SET phase = ?, updated_ms = ?
        WHERE attempt_id = ? AND phase = ?
      `).run(nextPhase, nowMs, attemptId, row.phase);
      const sourceUpdate = this.database.prepare(`
        UPDATE r3_source_owned_read_runs
        SET closure_status = ?, teardown_admission_json = ?, teardown_sha256 = ?,
            verification_receipt_json = ?, verification_receipt_sha256 = ?,
            state_sha256 = ?, updated_ms = ?
        WHERE attempt_id = ? AND closure_status = 'required' AND updated_ms = ?
      `).run(
        closureStatus, teardown === null ? null : canonicalJson(teardown),
        teardownSha256, verificationReceiptJson, verificationReceiptSha256,
        stateSha256, nowMs, attemptId, Number(row.updated_ms),
      );
      if (attemptUpdate.changes !== 1 || sourceUpdate.changes !== 1) {
        throw new AttemptJournalError(
          'r3_source_owned_terminal_race',
          'R3 source-owned claim or closure changed before terminal commit',
        );
      }
      appendChronologyEvent(this.database, {
        eventKind: `r3_read_${nextPhase}`,
        referenceType: 'attempt', referenceId: attemptId,
        detailSha256: sha256(detailJson), createdMs: nowMs,
      });
      appendChronologyEvent(this.database, {
        eventKind: 'r3_source_owned_terminalized',
        referenceType: 'attempt', referenceId: attemptId,
        detailSha256: stateSha256, createdMs: nowMs,
      });
      if (nativeFinalization !== null) {
        const nativeOwner = R3_NATIVE_FINALIZATIONS.get(nativeFinalization);
        const finalization = nativeOwner.read(nativeOwner.owner, journalBinding.api);
        const commitAtMs = R3_NATIVE_TERMINAL_CLOCK();
        if (commitAtMs < nowMs || commitAtMs >= Number(row.expires_at_ms)
          || commitAtMs >= finalization.expiresAtMs) {
          throw new AttemptJournalError('r3_source_owned_terminal_expired',
            'native verification expired or time regressed before the terminal commit');
        }
      }
      this.database.exec('COMMIT');
      if (nativeFinalization !== null) {
        R3_NATIVE_FINALIZATIONS.get(nativeFinalization).committed = true;
      }
      r3SourceOwnedCapabilities(this).delete(attemptId);
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.sourceRead.call(this, attemptId);
  }

  recoverR3SourceOwnedReadFailure(attemptId, {
    evidence, nextPhase, nowMs = Date.now(), sourceOwnerCapability,
  } = {}) {
    const journalBinding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
    if (!journalBinding
      || journalBinding.ownerCapability !== sourceOwnerCapability) {
      throw new AttemptJournalError(
        'r3_source_owned_capability_invalid',
        'R3 source-owned recovery requires its exact source owner capability',
      );
    }
    if (!new Set(['failed', 'unknown_outcome']).has(nextPhase)) {
      throw new AttemptJournalError(
        'r3_source_owned_recovery_invalid',
        'R3 source-owned recovery may only quarantine a fail-closed terminal phase',
      );
    }
    return R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.terminal.call(this, attemptId, {
      evidence, nextPhase, nowMs, teardownAdmission: null,
      sourceOwnerCapability: R3_SOURCE_OWNED_RECOVERY,
    });
  }

  recordR3ReadDispatchPhase(attemptId, nextPhase, evidence = {}, nowMs = Date.now(),
    ownerLossAuthority = undefined, sourceOwnerCapability = undefined) {
    const journalBinding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new AttemptJournalError(
        'r3_read_dispatch_time_invalid',
        'R3 read dispatch phase time must be a bounded integer',
      );
    }
    const evidenceShape = nextPhase === 'dispatching'
      ? ['dispatchWitnessSha256']
      : nextPhase === 'response_recorded'
        ? ['responseWitnessSha256']
        : nextPhase === 'verified'
          ? ['outcomeReceiptSha256']
          : ['failureClass', 'failureWitnessSha256'];
    if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)
      || canonicalJson(Object.keys(evidence).sort())
        !== canonicalJson([...evidenceShape].sort())
      || (nextPhase === 'dispatching'
        && !SHA256_HEX.test(evidence.dispatchWitnessSha256 ?? ''))
      || (nextPhase === 'response_recorded'
        && !SHA256_HEX.test(evidence.responseWitnessSha256 ?? ''))
      || (nextPhase === 'verified'
        && !SHA256_HEX.test(evidence.outcomeReceiptSha256 ?? ''))
      || (nextPhase === 'failed' || nextPhase === 'unknown_outcome')
        && (!R3_READ_DISPATCH_FAILURE_CLASSES.has(evidence.failureClass)
          || !SHA256_HEX.test(evidence.failureWitnessSha256 ?? ''))
      || !new Set([
        'dispatching', 'response_recorded', 'verified', 'failed', 'unknown_outcome',
      ]).has(nextPhase)) {
      throw new AttemptJournalError(
        'r3_read_dispatch_phase_evidence_invalid',
        'R3 read dispatch phase requires one exact value-free evidence shape',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const row = this.database.prepare(`
        SELECT claims.claim_root_sha256, claims.expires_at_ms, attempts.kind,
               attempts.phase, attempts.updated_ms
        FROM r3_read_dispatch_claims claims
        JOIN attempts ON attempts.attempt_id = claims.attempt_id
        WHERE claims.attempt_id = ?
      `).get(attemptId);
      if (!row || row.kind !== 'read') {
        throw new AttemptJournalError(
          'r3_read_dispatch_claim_not_found',
          'R3 read dispatch phase requires its exact durable claim',
        );
      }
      const sourceOwned = this.database.prepare(`
        SELECT 1 AS present FROM r3_source_owned_read_runs WHERE attempt_id = ?
      `).get(attemptId);
      if (sourceOwned && new Set(['verified', 'failed', 'unknown_outcome']).has(nextPhase)) {
        throw new AttemptJournalError(
          'r3_source_owned_terminal_transition_required',
          'R3 source-owned terminal state must atomically join its teardown closure',
        );
      }
      if (sourceOwned
        && (!journalBinding
          || journalBinding.ownerCapability !== sourceOwnerCapability
          || r3SourceOwnedCapabilities(this).get(attemptId) !== sourceOwnerCapability)) {
        throw new AttemptJournalError(
          'r3_source_owned_capability_invalid',
          'R3 source-owned phase transition lacks its exact owner capability',
        );
      }
      const ownerLoss = ownerLossAuthority === R3_READ_DISPATCH_OWNER_LOSS;
      if (!ownerLoss && !r3ReadDispatchOwnedAttempts(this).has(attemptId)) {
        throw new AttemptJournalError(
          'r3_read_dispatch_owner_lost',
          'R3 read dispatch phase cannot resume under a different journal owner',
        );
      }
      if (ownerLoss && !new Set(['failed', 'unknown_outcome']).has(nextPhase)) {
        throw new AttemptJournalError(
          'r3_read_dispatch_owner_loss_transition_invalid',
          'R3 owner-loss authority may only record a fail-closed terminal phase',
        );
      }
      if (nextPhase === 'dispatching' && nowMs >= Number(row.expires_at_ms)) {
        throw new AttemptJournalError(
          'r3_read_dispatch_precondition_expired',
          'R3 read dispatch cannot begin after its precondition expires',
        );
      }
      if (nowMs < Number(row.updated_ms)) {
        throw new AttemptJournalError(
          'r3_read_dispatch_time_invalid',
          'R3 read dispatch phase time may not precede durable journal state',
        );
      }
      assertR3ChronologyAppendTime(this.database, nowMs);
      validateTransition('read', row.phase, nextPhase);
      const ordinal = Number(this.database.prepare(`
        SELECT coalesce(max(ordinal), -1) + 1 AS value
        FROM attempt_events WHERE attempt_id = ?
      `).get(attemptId).value);
      const detail = {
        schema: 'apc-no-auth-read-r3-durable-dispatch-event.v1',
        automaticRedispatch: false,
        claimRootSha256: row.claim_root_sha256,
        ...evidence,
      };
      const detailJson = boundedPublicJson(detail, 'R3 read dispatch phase detail');
      this.database.prepare(`
        INSERT INTO attempt_events(
          attempt_id, ordinal, phase, detail_json, created_ms
        ) VALUES (?, ?, ?, ?, ?)
      `).run(attemptId, ordinal, nextPhase, detailJson, nowMs);
      const updated = this.database.prepare(`
        UPDATE attempts SET phase = ?, updated_ms = ?
        WHERE attempt_id = ? AND phase = ?
      `).run(nextPhase, nowMs, attemptId, row.phase);
      if (updated.changes !== 1) {
        throw new AttemptJournalError(
          'r3_read_dispatch_claim_race',
          'R3 read dispatch claim changed before its phase transition',
        );
      }
      appendChronologyEvent(this.database, {
        eventKind: `r3_read_${nextPhase}`,
        referenceType: 'attempt',
        referenceId: attemptId,
        detailSha256: sha256(detailJson),
        createdMs: nowMs,
      });
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.readClaim.call(this, attemptId);
  }

  reconcileR3ReadDispatchAfterOwnerLoss(attemptId, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)
      || Object.keys(options).some(key => !['failureWitnessSha256', 'nowMs'].includes(key))) {
      throw new AttemptJournalError(
        'r3_read_dispatch_owner_loss_input_invalid',
        'R3 owner-loss reconciliation accepts only a witness digest and bounded time',
      );
    }
    const { failureWitnessSha256, nowMs = Date.now() } = options;
    const current = this.readR3ReadDispatchClaim(attemptId);
    if (!current) {
      throw new AttemptJournalError(
        'r3_read_dispatch_claim_not_found',
        'R3 read dispatch reconciliation requires its exact durable claim',
      );
    }
    if (new Set(['failed', 'unknown_outcome', 'verified']).has(current.phase)) {
      return current;
    }
    const nextPhase = current.phase === 'dispatching' ? 'unknown_outcome' : 'failed';
    const failureClass = current.phase === 'dispatching' ? 'lost_ipc'
      : current.phase === 'response_recorded' ? 'publication_failure'
        : nowMs >= current.expiresAtMs ? 'dispatch_precondition_expired' : 'owner_lost';
    return this.recordR3ReadDispatchPhase(attemptId, nextPhase, {
      failureClass,
      failureWitnessSha256,
    }, nowMs, R3_READ_DISPATCH_OWNER_LOSS);
  }

  bindRead(attemptId, {
    capabilityId,
    operationId,
    effectKey,
    resolvedRequestSha256,
    permitSha256,
    sessionScopeId,
  }) {
    const attempt = this.database.prepare('SELECT kind FROM attempts WHERE attempt_id = ?').get(attemptId);
    if (!attempt || attempt.kind !== 'read') throw new AttemptJournalError('read_attempt_invalid', 'read attempt is invalid');
    if (this.database.prepare(`
      SELECT 1 AS present FROM r3_read_dispatch_claims WHERE attempt_id = ?
    `).get(attemptId)) {
      throw new AttemptJournalError(
        'r3_read_dispatch_binding_isolated',
        'R3 read dispatch claims cannot be rebound as signed-protocol read attempts',
      );
    }
    if (!CAPABILITY_ID.test(capabilityId ?? '') || ![resolvedRequestSha256, permitSha256].every(value => SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError('read_binding_invalid', 'read binding hashes are invalid');
    }
    for (const [field, value] of Object.entries({ operationId, effectKey, sessionScopeId })) {
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 256) {
        throw new AttemptJournalError('read_binding_invalid', `${field} is invalid`);
      }
    }
    this.database.prepare('INSERT INTO read_bindings VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(attemptId, capabilityId, operationId, effectKey, resolvedRequestSha256, permitSha256, sessionScopeId, Date.now());
  }

  readReadBinding(attemptId) {
    const row = this.database.prepare('SELECT * FROM read_bindings WHERE attempt_id = ?').get(attemptId);
    if (!row) return null;
    return {
      attemptId: row.attempt_id,
      capabilityId: row.capability_id,
      operationId: row.operation_id,
      effectKey: row.effect_key,
      resolvedRequestSha256: row.resolved_request_sha256,
      permitSha256: row.permit_sha256,
      sessionScopeId: row.session_scope_id,
      createdMs: Number(row.created_ms),
    };
  }

  reserveOneShotReadAuthorization(attemptId) {
    const binding = this.database.prepare(`
      SELECT a.kind, a.phase, b.capability_id, b.operation_id,
             b.resolved_request_sha256, b.session_scope_id
      FROM attempts a
      JOIN read_bindings b ON b.attempt_id = a.attempt_id
      WHERE a.attempt_id = ?
    `).get(attemptId);
    if (!binding || binding.kind !== 'read' || binding.phase !== 'planned') {
      throw new AttemptJournalError(
        'one_shot_read_authorization_invalid',
        'one-shot read authorization requires a planned, durably bound read attempt',
      );
    }
    try {
      this.database.prepare('INSERT INTO one_shot_read_authorizations VALUES (?, ?, ?, ?, ?, ?)').run(
        binding.capability_id,
        attemptId,
        binding.operation_id,
        binding.resolved_request_sha256,
        binding.session_scope_id,
        Date.now(),
      );
    } catch (error) {
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'one_shot_read_authorization_reused',
          'signed one-shot read capability was already consumed or attempted',
        );
      }
      throw error;
    }
    return true;
  }

  readOneShotReadAuthorization(capabilityId) {
    if (!CAPABILITY_ID.test(capabilityId ?? '')) {
      throw new AttemptJournalError(
        'one_shot_read_authorization_invalid',
        'one-shot read capability ID is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM one_shot_read_authorizations WHERE capability_id = ?
    `).get(capabilityId);
    if (!row) return null;
    return {
      capabilityId: row.capability_id,
      attemptId: row.attempt_id,
      operationId: row.operation_id,
      resolvedRequestSha256: row.resolved_request_sha256,
      sessionScopeId: row.session_scope_id,
      createdMs: Number(row.created_ms),
    };
  }

  bindPublicQuery(attemptId, {
    capabilityId,
    operationId,
    resolvedRequestSha256,
    approvalSha256,
    publicScopeId,
  }) {
    const attempt = this.database.prepare('SELECT kind FROM attempts WHERE attempt_id = ?').get(attemptId);
    if (!attempt || attempt.kind !== 'interaction') {
      throw new AttemptJournalError('public_query_attempt_invalid', 'public-query attempt is invalid');
    }
    if (!CAPABILITY_ID.test(capabilityId ?? '')
      || ![resolvedRequestSha256, approvalSha256].every(value => SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError('public_query_binding_invalid', 'public-query binding hashes are invalid');
    }
    for (const [field, value] of Object.entries({ operationId, publicScopeId })) {
      if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > 256) {
        throw new AttemptJournalError('public_query_binding_invalid', `${field} is invalid`);
      }
    }
    this.database.prepare('INSERT INTO public_query_bindings VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(
        attemptId,
        capabilityId,
        operationId,
        resolvedRequestSha256,
        approvalSha256,
        publicScopeId,
        Date.now(),
      );
  }

  readPublicQueryBinding(attemptId) {
    const row = this.database.prepare('SELECT * FROM public_query_bindings WHERE attempt_id = ?').get(attemptId);
    if (!row) return null;
    return {
      attemptId: row.attempt_id,
      capabilityId: row.capability_id,
      operationId: row.operation_id,
      resolvedRequestSha256: row.resolved_request_sha256,
      approvalSha256: row.approval_sha256,
      publicScopeId: row.public_scope_id,
      createdMs: Number(row.created_ms),
    };
  }

  reserveOneShotPublicQueryAuthorization(attemptId) {
    const binding = this.database.prepare(`
      SELECT a.kind, a.phase, b.capability_id, b.operation_id,
             b.resolved_request_sha256, b.public_scope_id
      FROM attempts a
      JOIN public_query_bindings b ON b.attempt_id = a.attempt_id
      WHERE a.attempt_id = ?
    `).get(attemptId);
    if (!binding || binding.kind !== 'interaction' || binding.phase !== 'planned') {
      throw new AttemptJournalError(
        'one_shot_public_query_authorization_invalid',
        'one-shot public-query authorization requires a planned, durably bound interaction',
      );
    }
    try {
      this.database.prepare('INSERT INTO one_shot_public_query_authorizations VALUES (?, ?, ?, ?, ?, ?)')
        .run(
          binding.capability_id,
          attemptId,
          binding.operation_id,
          binding.resolved_request_sha256,
          binding.public_scope_id,
          Date.now(),
        );
    } catch (error) {
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'one_shot_public_query_authorization_reused',
          'signed one-shot public-query capability was already consumed or attempted',
        );
      }
      throw error;
    }
    return true;
  }

  readOneShotPublicQueryAuthorization(capabilityId) {
    if (!CAPABILITY_ID.test(capabilityId ?? '')) {
      throw new AttemptJournalError(
        'one_shot_public_query_authorization_invalid',
        'one-shot public-query capability ID is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM one_shot_public_query_authorizations WHERE capability_id = ?
    `).get(capabilityId);
    if (!row) return null;
    return {
      capabilityId: row.capability_id,
      attemptId: row.attempt_id,
      operationId: row.operation_id,
      resolvedRequestSha256: row.resolved_request_sha256,
      publicScopeId: row.public_scope_id,
      createdMs: Number(row.created_ms),
    };
  }

  appendAdapterLiveShadowReceipt({
    runId,
    phaseIndex,
    effectNodeId,
    readbackNodeId,
    childJobId,
    sourceCapabilityId,
    currentEvidenceCheckDigest,
    portableProgramDigest,
    receiptDigest,
    receipt,
  } = {}) {
    if (!UUID.test(runId ?? '') || !Number.isInteger(phaseIndex)
      || phaseIndex < 0 || phaseIndex >= 4 || !NAME.test(effectNodeId ?? '')
      || !NAME.test(readbackNodeId ?? '') || !UUID.test(childJobId ?? '')
      || !CAPABILITY_ID.test(sourceCapabilityId ?? '')
      || [currentEvidenceCheckDigest, portableProgramDigest, receiptDigest]
        .some(value => !SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError(
        'adapter_shadow_receipt_identity_invalid',
        'durable adapter shadow receipt identity is invalid',
      );
    }
    if (!receipt || receipt.schema !== 'apc-adapter-live-shadow-edge.v1'
      || receipt.liveShadowReceiptDigest !== receiptDigest
      || receipt.effectNodeId !== effectNodeId || receipt.readbackNodeId !== readbackNodeId
      || receipt.sourceCapabilityId !== sourceCapabilityId
      || receipt.currentEvidenceCheckDigest !== currentEvidenceCheckDigest
      || receipt.portableProgramDigest !== portableProgramDigest
      || receipt.rawObservedValuesIncluded !== false
      || receipt.materializedRequestIncluded !== false
      || receipt.sessionReferenceIncluded !== false) {
      throw new AttemptJournalError(
        'adapter_shadow_receipt_artifact_invalid',
        'durable adapter shadow receipt does not match its append identity',
      );
    }
    const receiptCore = JSON.parse(canonicalJson(receipt));
    delete receiptCore.liveShadowReceiptDigest;
    if (createHash('sha256').update(canonicalJson(receiptCore)).digest('hex') !== receiptDigest) {
      throw new AttemptJournalError(
        'adapter_shadow_receipt_artifact_invalid',
        'durable adapter shadow receipt digest is invalid',
      );
    }
    const receiptJson = canonicalJson(receipt);
    if (Buffer.byteLength(receiptJson, 'utf8') > MAX_ADAPTER_SHADOW_RECEIPT_BYTES) {
      throw new AttemptJournalError(
        'adapter_shadow_receipt_too_large',
        'durable adapter shadow receipt exceeds its byte budget',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const parent = this.database.prepare(
        'SELECT payload_json FROM lifecycle_runs WHERE run_id = ?',
      ).get(runId);
      const payload = parent ? JSON.parse(parent.payload_json) : null;
      const edge = payload?.settledEdges?.[phaseIndex];
      if (!edge || edge.phaseIndex !== phaseIndex || edge.effectNodeId !== effectNodeId
        || edge.projectionNodeId !== readbackNodeId || edge.childJobId !== childJobId
        || edge.capabilityId !== sourceCapabilityId) {
        throw new AttemptJournalError(
          'adapter_shadow_receipt_parent_mismatch',
          'durable adapter shadow receipt is detached from its settled parent edge',
        );
      }
      this.database.prepare(`
        INSERT INTO adapter_live_shadow_receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        runId,
        phaseIndex,
        effectNodeId,
        readbackNodeId,
        childJobId,
        sourceCapabilityId,
        currentEvidenceCheckDigest,
        portableProgramDigest,
        receiptDigest,
        receiptJson,
        Date.now(),
      );
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_shadow_receipt_duplicate',
          'a durable adapter shadow receipt already exists for this phase or artifact',
        );
      }
      throw error;
    }
    return true;
  }

  readAdapterLiveShadowReceipts(runId) {
    if (!UUID.test(runId ?? '')) {
      throw new AttemptJournalError(
        'adapter_shadow_receipt_identity_invalid',
        'durable adapter shadow run ID is invalid',
      );
    }
    return this.database.prepare(`
      SELECT * FROM adapter_live_shadow_receipts
      WHERE run_id = ?
      ORDER BY phase_index
    `).all(runId).map(row => ({
      runId: row.run_id,
      phaseIndex: Number(row.phase_index),
      effectNodeId: row.effect_node_id,
      readbackNodeId: row.readback_node_id,
      childJobId: row.child_job_id,
      sourceCapabilityId: row.source_capability_id,
      currentEvidenceCheckDigest: row.current_evidence_check_digest,
      portableProgramDigest: row.portable_program_digest,
      receiptDigest: row.receipt_digest,
      receipt: JSON.parse(row.receipt_json),
      createdMs: Number(row.created_ms),
    }));
  }

  appendApplicationActionLiveShadowReceipt({
    jobId,
    sourceCapabilityId,
    currentEvidenceCheckDigest,
    portableProgramDigest,
    receiptDigest,
    receipt,
  } = {}) {
    if (!UUID.test(jobId ?? '') || !CAPABILITY_ID.test(sourceCapabilityId ?? '')
      || [currentEvidenceCheckDigest, portableProgramDigest, receiptDigest]
        .some(value => !SHA256_HEX.test(value ?? ''))) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_identity_invalid',
        'durable application-action shadow receipt identity is invalid',
      );
    }
    if (!receipt || receipt.schema !== 'apc-adapter-live-shadow-edge.v1'
      || receipt.verifierVersion !== 'r43f29-action-live-shadow-v1'
      || receipt.status !== 'live_shadow_matched_edge'
      || receipt.liveShadowReceiptDigest !== receiptDigest
      || receipt.sourceCapabilityId !== sourceCapabilityId
      || receipt.currentEvidenceCheckDigest !== currentEvidenceCheckDigest
      || receipt.portableProgramDigest !== portableProgramDigest
      || receipt.targetRequests !== 1 || receipt.mutationRequests !== 0
      || receipt.decision?.primaryResultAuthority !== true
      || receipt.decision?.mayAccumulatePromotionEvidence !== true
      || receipt.rawObservedValuesIncluded !== false
      || receipt.materializedRequestIncluded !== false
      || receipt.sessionReferenceIncluded !== false) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_artifact_invalid',
        'durable application-action shadow receipt does not match its append identity',
      );
    }
    const receiptCore = JSON.parse(canonicalJson(receipt));
    delete receiptCore.liveShadowReceiptDigest;
    if (createHash('sha256').update(canonicalJson(receiptCore)).digest('hex') !== receiptDigest) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_artifact_invalid',
        'durable application-action shadow receipt digest is invalid',
      );
    }
    const receiptJson = canonicalJson(receipt);
    if (Buffer.byteLength(receiptJson, 'utf8') > MAX_ADAPTER_SHADOW_RECEIPT_BYTES) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_too_large',
        'durable application-action shadow receipt exceeds its byte budget',
      );
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const job = this.database.prepare('SELECT * FROM jobs WHERE job_id = ?').get(jobId);
      const publicState = job ? JSON.parse(job.public_json) : null;
      const recoveryRow = job ? this.database.prepare(`
        SELECT payload_json FROM graph_job_recovery WHERE job_id = ?
      `).get(jobId) : null;
      const recovery = recoveryRow ? JSON.parse(recoveryRow.payload_json) : null;
      const graph = recovery?.capability?.body?.operationGraph;
      const settlement = recovery?.capability?.body?.settlementPlan;
      const projection = publicState?.verifiedResponseProjection;
      const attempt = this.database.prepare(`
        SELECT * FROM attempts WHERE attempt_id = ?
      `).get(receipt.candidate?.journalAttemptId);
      const binding = attempt ? this.database.prepare(`
        SELECT * FROM read_bindings WHERE attempt_id = ?
      `).get(attempt.attempt_id) : null;
      const authorization = this.database.prepare(`
        SELECT * FROM one_shot_read_authorizations WHERE capability_id = ?
      `).get(receipt.shadowCapabilityId);
      if (!job || job.phase !== 'verified' || publicState?.status !== 'verified'
        || publicState?.verified !== true || publicState?.dispatchCount !== 1
        || recovery?.schema !== 'apc-operation-graph-action-recovery.v1'
        || recovery?.capability?.capabilityId !== sourceCapabilityId
        || job.capability_id !== sourceCapabilityId
        || receipt.currentGraphDigest !== graph?.graphDigest
        || receipt.effectNodeId !== settlement?.effectNodeId
        || receipt.readbackNodeId !== settlement?.readbackNodeId
        || receipt.control.requestDigest !== projection?.requestDigest
        || receipt.control.responseSha256 !== projection?.responseSha256
        || receipt.control.projectionDigest
          !== createHash('sha256').update(canonicalJson(projection?.projection)).digest('hex')
        || !attempt || attempt.kind !== 'read' || attempt.phase !== 'verified'
        || attempt.input_sha256 !== receipt.candidate.requestDigest
        || binding?.capability_id !== receipt.shadowCapabilityId
        || binding?.operation_id !== receipt.readbackNodeId
        || binding?.resolved_request_sha256 !== receipt.candidate.requestDigest
        || binding?.session_scope_id !== job.session_scope_id
        || authorization?.attempt_id !== receipt.candidate.journalAttemptId
        || authorization?.operation_id !== receipt.readbackNodeId
        || authorization?.resolved_request_sha256 !== receipt.candidate.requestDigest
        || authorization?.session_scope_id !== job.session_scope_id) {
        throw new AttemptJournalError(
          'application_action_shadow_receipt_parent_mismatch',
          'durable application-action shadow receipt is detached from its verified job or one-shot read',
        );
      }
      this.database.prepare(`
        INSERT INTO application_action_live_shadow_receipts VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        jobId,
        sourceCapabilityId,
        currentEvidenceCheckDigest,
        portableProgramDigest,
        receiptDigest,
        receiptJson,
        Date.now(),
      );
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'application_action_shadow_receipt_duplicate',
          'a durable application-action shadow receipt already exists for this job or artifact',
        );
      }
      throw error;
    }
    return true;
  }

  readApplicationActionLiveShadowReceipt(jobId) {
    if (!UUID.test(jobId ?? '')) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_identity_invalid',
        'durable application-action shadow job ID is invalid',
      );
    }
    const row = this.database.prepare(`
      SELECT * FROM application_action_live_shadow_receipts WHERE job_id = ?
    `).get(jobId);
    if (!row) return null;
    const receipt = JSON.parse(row.receipt_json);
    const core = JSON.parse(canonicalJson(receipt));
    delete core.liveShadowReceiptDigest;
    const actual = createHash('sha256').update(canonicalJson(core)).digest('hex');
    if (actual !== row.receipt_digest || receipt.liveShadowReceiptDigest !== row.receipt_digest) {
      throw new AttemptJournalError(
        'application_action_shadow_receipt_digest_mismatch',
        'durable application-action shadow receipt failed its digest check',
      );
    }
    return {
      jobId: row.job_id,
      sourceCapabilityId: row.source_capability_id,
      currentEvidenceCheckDigest: row.current_evidence_check_digest,
      portableProgramDigest: row.portable_program_digest,
      receiptDigest: row.receipt_digest,
      receipt,
      createdMs: Number(row.created_ms),
    };
  }

  recordAdapterPromotion(promotion) {
    const body = promotion?.body;
    if (promotion?.schema !== 'apc-promoted-adapter.v1'
      || !ADAPTER_PROMOTION_ID.test(promotion.promotionId ?? '')
      || body?.schema !== 'apc-promoted-adapter-body.v1'
      || !SHA256_HEX.test(body.subject?.adapterDigest ?? '')
      || !SHA256_HEX.test(body.subject?.currentOriginDigest ?? '')
      || !Number.isInteger(body.promotionGeneration) || body.promotionGeneration < 1
      || !(body.previousPromotionId === null || ADAPTER_PROMOTION_ID.test(body.previousPromotionId))
      || promotion.signature?.algorithm !== 'Ed25519'
      || !ADAPTER_PROMOTION_KEY_ID.test(promotion.signature?.keyId ?? '')
      || body.policy?.promotionSignerKeyId !== promotion.signature.keyId
      || !Array.isArray(body.grid?.deployments) || body.grid.deployments.length !== 3) {
      throw new AttemptJournalError(
        'adapter_promotion_invalid',
        'durable adapter promotion identity is invalid',
      );
    }
    const envelopeJson = canonicalJson(promotion);
    if (Buffer.byteLength(envelopeJson, 'utf8') > MAX_ADAPTER_PROMOTION_BYTES) {
      throw new AttemptJournalError(
        'adapter_promotion_too_large',
        'durable adapter promotion exceeds its byte budget',
      );
    }
    try {
      const bodyJson = canonicalJson(body);
      const expectedPromotionId = `apc_adapter_promotion_sha256:${createHash('sha256')
        .update(Buffer.concat([
          ADAPTER_PROMOTION_ID_DOMAIN,
          Buffer.from(bodyJson, 'utf8'),
        ])).digest('hex')}`;
      const publicDer = Buffer.from(promotion.signature.publicKeySpki, 'base64');
      const signature = Buffer.from(promotion.signature.value, 'base64');
      if (publicDer.length === 0 || publicDer.toString('base64') !== promotion.signature.publicKeySpki
        || signature.length !== 64 || signature.toString('base64') !== promotion.signature.value) {
        throw new Error('non-canonical promotion cryptographic material');
      }
      const publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
      const canonicalDer = publicKey.export({ format: 'der', type: 'spki' });
      const expectedKeyId = `apc_promotion_key_sha256:${createHash('sha256')
        .update(canonicalDer).digest('hex')}`;
      if (publicKey.asymmetricKeyType !== 'ed25519' || !canonicalDer.equals(publicDer)
        || promotion.promotionId !== expectedPromotionId
        || promotion.signature.keyId !== expectedKeyId
        || !verify(null, Buffer.concat([
          ADAPTER_PROMOTION_SIGNING_DOMAIN,
          Buffer.from(bodyJson, 'utf8'),
        ]), publicKey, signature)) {
        throw new Error('promotion cryptographic binding mismatch');
      }
    } catch {
      throw new AttemptJournalError(
        'adapter_promotion_signature_invalid',
        'durable adapter promotion identity or signature is invalid',
      );
    }
    const deployments = body.grid.deployments;
    for (const deployment of deployments) {
      if (!SHA256_HEX.test(deployment.deploymentIdentityDigest ?? '')
        || !/^apc_deployment_issuer_sha256:[a-f0-9]{64}$/u.test(deployment.deploymentIssuerId ?? '')
        || !/^apc_deployment_witness_sha256:[a-f0-9]{64}$/u.test(deployment.deploymentWitnessId ?? '')
        || !Number.isInteger(deployment.deploymentGeneration)
        || deployment.deploymentGeneration < 1) {
        throw new AttemptJournalError(
          'adapter_promotion_deployment_invalid',
          'durable adapter promotion deployment summary is invalid',
        );
      }
    }

    this.database.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.database.prepare(
        'SELECT envelope_json FROM adapter_promotions WHERE promotion_id = ?',
      ).get(promotion.promotionId);
      if (existing) {
        if (existing.envelope_json !== envelopeJson) {
          throw new AttemptJournalError(
            'adapter_promotion_replay_mismatch',
            'durable adapter promotion replay changed its envelope',
          );
        }
        this.database.exec('COMMIT');
        return { recorded: true, replayed: true, promotion: JSON.parse(existing.envelope_json) };
      }

      const latest = this.database.prepare(`
        SELECT promotion_id, promotion_generation FROM adapter_promotions
        WHERE adapter_digest = ? AND origin_digest = ?
        ORDER BY promotion_generation DESC LIMIT 1
      `).get(body.subject.adapterDigest, body.subject.currentOriginDigest);
      const expectedGeneration = latest ? Number(latest.promotion_generation) + 1 : 1;
      const expectedPrevious = latest?.promotion_id ?? null;
      if (body.promotionGeneration !== expectedGeneration
        || body.previousPromotionId !== expectedPrevious) {
        throw new AttemptJournalError(
          'adapter_promotion_generation_invalid',
          'adapter promotion generation or previous-promotion link is not the durable successor',
        );
      }

      for (const deployment of deployments) {
        const watermark = this.database.prepare(`
          SELECT highest_generation, witness_id FROM adapter_deployment_watermarks
          WHERE issuer_id = ? AND deployment_identity_digest = ? AND origin_digest = ?
        `).get(
          deployment.deploymentIssuerId,
          deployment.deploymentIdentityDigest,
          body.subject.currentOriginDigest,
        );
        if (watermark && deployment.deploymentGeneration < Number(watermark.highest_generation)) {
          throw new AttemptJournalError(
            'adapter_promotion_deployment_rollback',
            'deployment witness generation is below its durable high-water mark',
          );
        }
        if (watermark && deployment.deploymentGeneration === Number(watermark.highest_generation)
          && deployment.deploymentWitnessId !== watermark.witness_id) {
          throw new AttemptJournalError(
            'adapter_promotion_deployment_equivocation',
            'deployment witness changed at an already trusted generation',
          );
        }
      }

      this.database.prepare(`
        INSERT INTO adapter_promotions VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        promotion.promotionId,
        body.subject.adapterDigest,
        body.subject.currentOriginDigest,
        body.promotionGeneration,
        body.previousPromotionId,
        promotion.signature.keyId,
        envelopeJson,
        Date.now(),
      );
      const upsert = this.database.prepare(`
        INSERT INTO adapter_deployment_watermarks VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(issuer_id, deployment_identity_digest, origin_digest) DO UPDATE SET
          highest_generation = excluded.highest_generation,
          witness_id = excluded.witness_id,
          updated_ms = excluded.updated_ms
        WHERE excluded.highest_generation > adapter_deployment_watermarks.highest_generation
      `);
      for (const deployment of deployments) {
        upsert.run(
          deployment.deploymentIssuerId,
          deployment.deploymentIdentityDigest,
          body.subject.currentOriginDigest,
          deployment.deploymentGeneration,
          deployment.deploymentWitnessId,
          Date.now(),
        );
      }
      this.database.exec('COMMIT');
      return { recorded: true, replayed: false, promotion };
    } catch (error) {
      this.database.exec('ROLLBACK');
      if (String(error?.message ?? '').includes('UNIQUE constraint failed')) {
        throw new AttemptJournalError(
          'adapter_promotion_generation_occupied',
          'another durable adapter promotion already occupies this generation',
        );
      }
      throw error;
    }
  }

  readAdapterPromotion(promotionId) {
    if (!ADAPTER_PROMOTION_ID.test(promotionId ?? '')) {
      throw new AttemptJournalError(
        'adapter_promotion_identity_invalid',
        'durable adapter promotion ID is invalid',
      );
    }
    const row = this.database.prepare(
      'SELECT * FROM adapter_promotions WHERE promotion_id = ?',
    ).get(promotionId);
    if (!row) return null;
    return {
      promotionId: row.promotion_id,
      adapterDigest: row.adapter_digest,
      originDigest: row.origin_digest,
      promotionGeneration: Number(row.promotion_generation),
      previousPromotionId: row.previous_promotion_id,
      signerKeyId: row.signer_key_id,
      promotion: JSON.parse(row.envelope_json),
      createdMs: Number(row.created_ms),
    };
  }

  readAdapterDeploymentWatermarks(originDigest) {
    if (!SHA256_HEX.test(originDigest ?? '')) {
      throw new AttemptJournalError(
        'adapter_promotion_origin_invalid',
        'adapter promotion origin digest is invalid',
      );
    }
    return this.database.prepare(`
      SELECT * FROM adapter_deployment_watermarks
      WHERE origin_digest = ?
      ORDER BY issuer_id, deployment_identity_digest
    `).all(originDigest).map(row => ({
      deploymentIssuerId: row.issuer_id,
      deploymentIdentityDigest: row.deployment_identity_digest,
      currentOriginDigest: row.origin_digest,
      highestGeneration: Number(row.highest_generation),
      deploymentWitnessId: row.witness_id,
      updatedMs: Number(row.updated_ms),
    }));
  }

  recordEvidenceLoop({ loop, kind, attemptId = null, jobId = null } = {}) {
    if (!loop || loop.schema !== 'apc-action-evidence-loop.v1'
      || !SHA256_HEX.test(loop.rootDigest ?? '') || !SHA256_HEX.test(loop.manifestDigest ?? '')
      || typeof loop.decisionId !== 'string' || !/^decision_sha256:[a-f0-9]{64}$/u.test(loop.decisionId)
      || !['dev_read', 'dev_action'].includes(kind)) {
      throw new AttemptJournalError('evidence_loop_invalid', 'evidence loop identity is invalid');
    }
    try {
      validateActionEvidenceLoop(loop);
    } catch {
      throw new AttemptJournalError('evidence_loop_invalid', 'evidence loop digest chain is invalid');
    }
    if (attemptId !== null && !this.database.prepare('SELECT 1 FROM attempts WHERE attempt_id = ?').get(attemptId)) {
      throw new AttemptJournalError('attempt_not_found', 'evidence loop attempt does not exist');
    }
    if (jobId !== null && !this.database.prepare('SELECT 1 FROM jobs WHERE job_id = ?').get(jobId)) {
      throw new AttemptJournalError('job_not_found', 'evidence loop job does not exist');
    }
    const loopJson = boundedPublicJson(loop, 'evidence loop');
    this.database.prepare('INSERT INTO evidence_loops VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
      loop.rootDigest,
      kind,
      attemptId,
      jobId,
      loop.manifestDigest,
      loop.decisionId,
      loopJson,
      Date.now(),
    );
    return loop.rootDigest;
  }

  readEvidenceLoop(rootDigest) {
    const row = this.database.prepare('SELECT * FROM evidence_loops WHERE root_digest = ?').get(rootDigest);
    if (!row) return null;
    return {
      rootDigest: row.root_digest,
      kind: row.kind,
      attemptId: row.attempt_id,
      jobId: row.job_id,
      manifestDigest: row.manifest_digest,
      decisionId: row.decision_id,
      loop: JSON.parse(row.loop_json),
      createdMs: Number(row.created_ms),
    };
  }

  listUnsettledJobs() {
    const terminals = ['verified', 'verified_no_effect', 'postcondition_observed', 'unknown_outcome', 'unsupported', 'failed', 'expired', 'reauth_required'];
    const placeholders = terminals.map(() => '?').join(', ');
    return this.database.prepare(`SELECT job_id FROM jobs WHERE phase NOT IN (${placeholders}) ORDER BY created_ms`).all(...terminals)
      .map(row => this.readJob(row.job_id));
  }

  findJobs({ capabilityId, sessionScopeId } = {}) {
    if (!CAPABILITY_ID.test(capabilityId ?? '')
      || typeof sessionScopeId !== 'string' || sessionScopeId.length === 0
      || Buffer.byteLength(sessionScopeId, 'utf8') > 256) {
      throw new AttemptJournalError(
        'job_identity_invalid',
        'job lookup requires an exact capability and session scope',
      );
    }
    return this.database.prepare(`
      SELECT job_id FROM jobs
      WHERE capability_id = ? AND session_scope_id = ?
      ORDER BY created_ms, job_id
    `).all(capabilityId, sessionScopeId).map(row => this.readJob(row.job_id));
  }

  read(attemptId) {
    return readAttemptFromDatabase(this.database, attemptId);
  }

  listBrowserKernelInteractionAttemptsForRecovery(leaseId) {
    if (!UUID.test(leaseId ?? '')) {
      throw new AttemptJournalError(
        'browser_kernel_lease_invalid',
        'browser-kernel attempt lookup requires an exact lease UUID',
      );
    }
    const rows = capturedDatabaseAll(this.database, `
      SELECT attempts.attempt_id, min(attempts.created_ms) AS created_ms
      FROM attempts
      JOIN attempt_events ON attempt_events.attempt_id = attempts.attempt_id
      WHERE attempts.kind = 'interaction'
        AND json_extract(attempt_events.detail_json, '$.browserKernelLeaseId') = ?
      GROUP BY attempts.attempt_id
      ORDER BY created_ms, attempts.attempt_id
      LIMIT 257
    `, [leaseId]);
    if (rows.length > 256) {
      throw new AttemptJournalError(
        'browser_kernel_attempt_bound_exceeded',
        'browser-kernel lease has too many durable interaction attempts',
      );
    }
    // Browser Kernel recovery is an authority boundary. Do not redispatch
    // through a mutable instance property after the lease-constrained query.
    return rows.map(row => readAttemptFromDatabase(this.database, row.attempt_id));
  }

  // Compatibility lookup only: a pre-initial-detail row can be discovered so
  // owner-loss recovery can terminalize it. It is never an authorization
  // source; callers admitting protected Browser Kernel traffic must use the
  // ordinal-zero lookup below.
  listBrowserKernelInteractionAttempts(leaseId) {
    return this.listBrowserKernelInteractionAttemptsForRecovery(leaseId);
  }

  listBrowserKernelAuthorizedInteractionAttempts(leaseId) {
    if (!UUID.test(leaseId ?? '')) {
      throw new AttemptJournalError(
        'browser_kernel_lease_invalid',
        'browser-kernel attempt lookup requires an exact lease UUID',
      );
    }
    const rows = capturedDatabaseAll(this.database, `
      SELECT attempts.attempt_id, attempts.created_ms
      FROM attempts
      JOIN attempt_events AS planned ON planned.attempt_id = attempts.attempt_id
      WHERE attempts.kind = 'interaction'
        AND planned.ordinal = 0
        AND planned.phase = 'planned'
        AND json_extract(planned.detail_json, '$.browserKernelLeaseId') = ?
      ORDER BY attempts.created_ms, attempts.attempt_id
      LIMIT 257
    `, [leaseId]);
    if (rows.length > 256) {
      throw new AttemptJournalError(
        'browser_kernel_attempt_bound_exceeded',
        'browser-kernel lease has too many durable interaction attempts',
      );
    }
    // The ordinal-zero lease query is the authorization source. Materialize
    // its rows lexically so an own `read` property cannot replace durable
    // history after the SQL predicate has already selected it.
    return rows.map(row => readAttemptFromDatabase(this.database, row.attempt_id));
  }

  readJournalChronology() {
    const rows = capturedDatabaseAll(this.database, `
      SELECT * FROM journal_chronology_events ORDER BY event_id
    `, []);
    let previousEventSha256 = null;
    return rows.map((row, index) => {
      const event = chronologyEventFromRow(row);
      const core = chronologyEventCore({
        ordinal: event.ordinal,
        eventKind: event.eventKind,
        referenceType: event.referenceType,
        referenceId: event.referenceId,
        detailSha256: event.detailSha256,
        previousEventSha256: event.previousEventSha256,
        createdMs: event.createdMs,
      });
      if (event.ordinal !== index + 1
        || !SHA256_HEX.test(event.detailSha256 ?? '')
        || event.previousEventSha256 !== previousEventSha256
        || event.eventSha256 !== chronologyEventDigest(core)) {
        throw new AttemptJournalError(
          'journal_chronology_invalid',
          'journal chronology is missing, reordered, or digest-tampered',
        );
      }
      previousEventSha256 = event.eventSha256;
      return event;
    });
  }

  readJournalChronologyEvent(eventKind, referenceType, referenceId) {
    const matches = this.readJournalChronology().filter(event => (
      event.eventKind === eventKind
      && event.referenceType === referenceType
      && event.referenceId === referenceId
    ));
    if (matches.length > 1) {
      throw new AttemptJournalError(
        'journal_chronology_ambiguous',
        'journal chronology contains duplicate reference events',
      );
    }
    return matches[0] ?? null;
  }

  /**
   * Records the sole durable Guardian context-admission evidence for both the
   * original lease and supervisor slot.  Duplicate attempts are refusals even
   * if their cores compare equal: an ambiguous commit is never refundable.
   */
  recordBrowserKernelGuardianContextBinding(value) {
    if (arguments.length !== 1) {
      throw new AttemptJournalError(
        'browser_kernel_guardian_context_binding_invalid',
        'guardian context binding requires one exact record',
      );
    }
    const core = checkedBrowserKernelGuardianContextBinding(value);
    const recordSha256 = browserKernelGuardianContextBindingDigest(core);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const prior = this.database.prepare(`
        SELECT lease_id, slot_id FROM browser_kernel_guardian_context_bindings
        WHERE lease_id = ? OR slot_id = ?
        LIMIT 1
      `).get(core.leaseId, core.slotId);
      if (prior) {
        throw new AttemptJournalError(
          'browser_kernel_guardian_context_binding_replayed',
          'guardian context binding lease or slot is already durably recorded',
        );
      }
      this.database.prepare(`
        INSERT INTO browser_kernel_guardian_context_bindings(
          lease_id, slot_id, flow_id, target_id,
          flow_grant_sha256, authority_sha256, context_binding_sha256, guardian_phase_sha256,
          command_sequence, issued_at_ms, expires_at_ms, record_sha256
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        core.leaseId, core.slotId, core.flowId, core.targetId,
        core.flowGrantSha256, core.authoritySha256, core.contextBindingSha256,
        core.guardianPhaseSha256, core.commandSequence, core.issuedAtMs,
        core.expiresAtMs, recordSha256,
      );
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return Object.freeze({ ...core, recordSha256 });
  }

  readBrowserKernelGuardianContextBinding(leaseId) {
    if (arguments.length !== 1 || typeof leaseId !== 'string' || !UUID.test(leaseId)) {
      throw new AttemptJournalError(
        'browser_kernel_guardian_context_binding_invalid',
        'guardian context binding lookup requires an exact lease UUID',
      );
    }
    const row = this.database.prepare(`
      SELECT lease_id, slot_id, flow_id, target_id,
        flow_grant_sha256, authority_sha256, context_binding_sha256, guardian_phase_sha256,
        command_sequence, issued_at_ms, expires_at_ms, record_sha256
      FROM browser_kernel_guardian_context_bindings
      WHERE lease_id = ?
    `).get(leaseId);
    if (!row) return null;
    const core = checkedBrowserKernelGuardianContextBinding({
      schema: BROWSER_KERNEL_GUARDIAN_CONTEXT_BINDING_SCHEMA,
      slotId: row.slot_id,
      leaseId: row.lease_id,
      flowId: row.flow_id,
      targetId: row.target_id,
      flowGrantSha256: row.flow_grant_sha256,
      authoritySha256: row.authority_sha256,
      contextBindingSha256: row.context_binding_sha256,
      guardianPhaseSha256: row.guardian_phase_sha256,
      commandSequence: Number(row.command_sequence),
      issuedAtMs: Number(row.issued_at_ms),
      expiresAtMs: Number(row.expires_at_ms),
    });
    if (!SHA256_HEX.test(row.record_sha256 ?? '')
      || row.record_sha256 !== browserKernelGuardianContextBindingDigest(core)) {
      throw new AttemptJournalError(
        'browser_kernel_guardian_context_binding_invalid',
        'guardian context binding row is malformed or digest-tampered',
      );
    }
    return Object.freeze({ ...core, recordSha256: row.record_sha256 });
  }

  integrityCheck() {
    return this.database.prepare('PRAGMA integrity_check').get().integrity_check;
  }

  close() {
    try {
      this.database.close();
    } finally {
      // A close error does not leave a still-callable capability branded as a
      // live source-owned journal. The caller may retain the close error, but
      // cannot reuse this instance through any APC ownership boundary.
      const binding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(this);
      if (binding) binding.identity.live = false;
      ATTEMPT_JOURNALS.delete(this);
      CONSTRUCTED_COORDINATOR_PROCESS_LEASES.delete(this);
      R3_SOURCE_OWNED_JOURNAL_BINDINGS.delete(this);
      R3_SOURCE_OWNED_JOURNALS.delete(this);
      R3_SOURCE_OWNED_CAPABILITIES.delete(this);
      R3_READ_DISPATCH_OWNED_ATTEMPTS.delete(this);
    }
  }
}

// One-time private handoff from journal construction to its coordinator. A
// caller-supplied object cannot mint or substitute the native process lease.
export function takeAttemptJournalCoordinatorProcessLease(journal) {
  const lease = CONSTRUCTED_COORDINATOR_PROCESS_LEASES.get(journal);
  if (!lease || !ATTEMPT_JOURNALS.has(journal)) {
    throw new AttemptJournalError(
      'coordinator_process_lease_missing',
      'journal has no unclaimed constructor-acquired coordinator process lease',
    );
  }
  CONSTRUCTED_COORDINATOR_PROCESS_LEASES.delete(journal);
  return lease;
}

// Read execution captures these source-native methods after AttemptJournal's
// declaration, avoiding an import-cycle TDZ without consulting mutable caller
// overrides at execution-port construction time.
const EXACT_READ_NATIVE_METHODS = Object.freeze({
  start: AttemptJournal.prototype.start,
  bindRead: AttemptJournal.prototype.bindRead,
  reserveOneShotReadAuthorization: AttemptJournal.prototype.reserveOneShotReadAuthorization,
  transition: AttemptJournal.prototype.transition,
  readOneShotReadAuthorization: AttemptJournal.prototype.readOneShotReadAuthorization,
  readReadBinding: AttemptJournal.prototype.readReadBinding,
  read: AttemptJournal.prototype.read,
});

export function capturedAttemptJournalReadMethods() {
  return EXACT_READ_NATIVE_METHODS;
}

const SOURCE_ACTION_NATIVE_METHODS = Object.freeze({
  readAuthFlow: AttemptJournal.prototype.readAuthFlow,
  readPendingAuthenticatedSessionAuthorityExternalization:
    AttemptJournal.prototype.readPendingAuthenticatedSessionAuthorityExternalization,
  listPendingSourceSessionActionControls: AttemptJournal.prototype.listPendingSourceSessionActionControls,
  recoverSourceSessionActionControl: AttemptJournal.prototype.recoverSourceSessionActionControl,
  startJob: AttemptJournal.prototype.startJob,
  readJob: AttemptJournal.prototype.readJob,
  transitionJob: AttemptJournal.prototype.transitionJob,
  read: AttemptJournal.prototype.read,
  transition: AttemptJournal.prototype.transition,
  readSettlementBinding: AttemptJournal.prototype.readSettlementBinding,
  readSettlementBindingForJob: AttemptJournal.prototype.readSettlementBindingForJob,
  readSettlementBindingsForJob: AttemptJournal.prototype.readSettlementBindingsForJob,
  bindSourceActionJob: AttemptJournal.prototype.bindSourceActionJob,
  readSourceActionJob: AttemptJournal.prototype.readSourceActionJob,
  prepareSourceSessionActionJob: AttemptJournal.prototype.prepareSourceSessionActionJob,
  prepareSourceSessionActionApproval: AttemptJournal.prototype.prepareSourceSessionActionApproval,
  approveSourceSessionActionJob: AttemptJournal.prototype.approveSourceSessionActionJob,
  expireSourceSessionActionJob: AttemptJournal.prototype.expireSourceSessionActionJob,
  reserveSourceSessionActionDispatch: AttemptJournal.prototype.reserveSourceSessionActionDispatch,
  beginSourceSessionActionVerification: AttemptJournal.prototype.beginSourceSessionActionVerification,
  commitSourceSessionActionSettlement: AttemptJournal.prototype.commitSourceSessionActionSettlement,
  recoverSourceSessionActionJob: AttemptJournal.prototype.recoverSourceSessionActionJob,
  readSourceSessionActionLink: AttemptJournal.prototype.readSourceSessionActionLink,
  readSourceSessionActionLinkForJob: AttemptJournal.prototype.readSourceSessionActionLinkForJob,
  reserveSourceActionDispatch: AttemptJournal.prototype.reserveSourceActionDispatch,
  commitSourceActionSettlement: AttemptJournal.prototype.commitSourceActionSettlement,
});

export function capturedAttemptJournalSourceActionMethods() {
  return SOURCE_ACTION_NATIVE_METHODS;
}

const R3_SOURCE_OWNED_PROTECTED_METHOD_NAMES = Object.freeze([
  'claimR3SourceOwnedReadDispatch',
  'recordR3ReadDispatchPhase',
  'recordR3SourceOwnedCapture',
  'terminalizeR3SourceOwnedRead',
  'recoverR3SourceOwnedReadFailure',
  'readR3SourceOwnedReadDispatch',
]);
for (const name of R3_SOURCE_OWNED_PROTECTED_METHOD_NAMES) {
    const descriptor = Object.getOwnPropertyDescriptor(AttemptJournal.prototype, name);
    Object.defineProperty(AttemptJournal.prototype, name, {
      ...descriptor, writable: false, configurable: false,
    });
}

const R3_SOURCE_OWNED_JOURNAL_METHODS = Object.freeze({
  claim: AttemptJournal.prototype.claimR3SourceOwnedReadDispatch,
  phase: AttemptJournal.prototype.recordR3ReadDispatchPhase,
  capture: AttemptJournal.prototype.recordR3SourceOwnedCapture,
  terminal: AttemptJournal.prototype.terminalizeR3SourceOwnedRead,
  recover: AttemptJournal.prototype.recoverR3SourceOwnedReadFailure,
  read: AttemptJournal.prototype.readR3SourceOwnedReadDispatch,
  close: AttemptJournal.prototype.close,
});
const R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS = Object.freeze({
  terminal: AttemptJournal.prototype.terminalizeR3SourceOwnedRead,
  sourceRead: AttemptJournal.prototype.readR3SourceOwnedReadDispatch,
  readClaim: AttemptJournal.prototype.readR3ReadDispatchClaim,
  readChronology: AttemptJournal.prototype.readJournalChronology,
  readAttempt: AttemptJournal.prototype.read,
});

function requireLiveR3SourceOwnedJournalApi(api) {
  const identity = R3_SOURCE_OWNED_JOURNAL_API_IDENTITIES.get(api);
  if (!identity) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_api_invalid',
      'native snapshot projection requires the exact source-owned journal API',
    );
  }
  if (!identity.live) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_api_revoked',
      'native snapshot projection is unavailable after its source-owned journal closes',
    );
  }
  const binding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(identity.journal);
  if (!binding || binding.api !== api || binding.identity !== identity
    || !ATTEMPT_JOURNALS.has(identity.journal)
    || !R3_SOURCE_OWNED_JOURNALS.has(identity.journal)) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_api_invalid',
      'native snapshot projection is detached from its live source-owned journal',
    );
  }
  return identity.journal;
}

/**
 * Pre-claim fixed-task projection through the same live journal identity. A
 * generic source-owner journal returns null; its later caller-derived claim
 * cannot upgrade it. Closing the journal revokes this route. No row, approval,
 * source-owner capability, reservation or execution permit is issued here.
 */
export function readR3SourceOwnedPinnedGoal(api) {
  if (arguments.length !== 1) {
    throw new AttemptJournalError('r3_source_owned_pinned_goal_api_invalid',
      'pinned goal projection requires exactly one live source-owned journal API');
  }
  const journal = requireLiveR3SourceOwnedJournalApi(api);
  const binding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(journal);
  return readNoAuthReadR3PinnedSourceGoal(binding.ownerCapability);
}

/** Finalization only: never allocates, dispatches, tears down, or seals again. */
export async function finalizeR3SourceOwnedNativeRead(api, nativeLifecycleOwner, verificationReceipt) {
  if (arguments.length !== 3) {
    throw new AttemptJournalError('r3_source_owned_native_finalization_invalid',
      'native finalization requires the exact journal, owner, and issued verifier receipt');
  }
  requireLiveR3SourceOwnedJournalApi(api);
  // Defer the native source graph until explicit finalization. In particular,
  // ordinary journal import must not initialize native session transactions.
  const { readBrowserKernelFirecrackerR3LifecycleFinalization: read } = await import(
    './browser-kernel-firecracker-r3-lifecycle-owner.mjs'
  );
  const journal = requireLiveR3SourceOwnedJournalApi(api);
  const binding = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(journal);
  const finalization = read(nativeLifecycleOwner, api);
  const token = Object.freeze(Object.create(null));
  // This source function comes from the fixed module, never a caller callback.
  const transaction = { api, owner: nativeLifecycleOwner, read, committed: false };
  R3_NATIVE_FINALIZATIONS.set(token, transaction);
  try {
    return R3_SOURCE_OWNED_JOURNAL_METHODS.terminal.call(journal, finalization.receipt.attemptId, {
      nextPhase: 'verified', nowMs: R3_NATIVE_TERMINAL_CLOCK(),
      evidence: { outcomeReceiptSha256: null, verificationReceipt },
      sourceOwnerCapability: binding.ownerCapability, nativeFinalization: token,
    });
  } catch (error) {
    if (!transaction.committed) throw error;
    // COMMIT was acknowledged, but its following projection failed. Reconcile
    // only by reading once; never rerun terminalization, sealing, or dispatch.
    try {
      const run = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.sourceRead.call(
        journal, finalization.receipt.attemptId,
      );
      if (run?.phase === 'verified' && run.closureStatus === 'admitted'
        && run.teardownAdmission?.schema === R3_NATIVE_TEARDOWN_SCHEMA
        && run.teardownAdmission.nativeReceipt.selfDigestSha256 === finalization.receipt.selfDigestSha256
        && run.verificationReceiptSha256 === verificationReceipt.verificationReceiptSha256) {
        return run;
      }
    } catch { /* A persisted outcome is not inferred from an unreadable journal. */ }
    throw new AttemptJournalError('r3_source_owned_native_readback_required',
      'native terminal commit was acknowledged; canonical readback is required, never redispatch');
  } finally { R3_NATIVE_FINALIZATIONS.delete(token); }
}

function readR3SourceOwnedNativeSnapshotInputs(api, attemptId) {
  if (typeof attemptId !== 'string' || !UUID.test(attemptId)) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_identity_invalid',
      'native snapshot projection requires an exact attempt UUID',
    );
  }
  const journal = requireLiveR3SourceOwnedJournalApi(api);
  // Call only captured journal methods. An API object cannot replace read(),
  // supply JSON, or inject a clock into this projection.
  const run = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.sourceRead.call(journal, attemptId);
  const claim = R3_SOURCE_OWNED_JOURNAL_INTERNAL_METHODS.readClaim.call(journal, attemptId);
  if (!run || !claim || run.attemptId !== attemptId
    || run.claimRootSha256 !== claim.claimRootSha256
    || run.runtimeBindingSha256 !== claim.runtimeBindingSha256
    || run.expiresAtMs !== claim.expiresAtMs) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_invalid',
      'native snapshot projection is detached from its canonical source-owned read',
    );
  }
  return { run, claim };
}

function r3NativeEventDetail(events, phase, field) {
  const matching = events.filter(event => event?.phase === phase);
  if (matching.length !== 1 || !matching[0].detail
    || typeof matching[0].detail !== 'object' || Array.isArray(matching[0].detail)
    || !SHA256_HEX.test(matching[0].detail[field] ?? '')) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_invalid',
      'native snapshot projection has no unique canonical phase witness',
    );
  }
  return matching[0].detail[field];
}

/**
 * Candidate-only native-admission projection from one exact live source-owned
 * journal API. The existing v1 source read and its durable history remain
 * unchanged; this is a canonical v2-shaped private-native view.
 */
export function readR3SourceOwnedNativeSnapshot(api, attemptId) {
  if (arguments.length !== 2) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_identity_invalid',
      'R3 source-owned native snapshot requires exactly an API and attempt id',
    );
  }
  const { run, claim } = readR3SourceOwnedNativeSnapshotInputs(api, attemptId);
  const permitClaimRootSha256 = r3NativeEventDetail(
    claim.events, 'permit_durable', 'claimRootSha256',
  );
  const latestEvent = claim.events.at(-1);
  if (permitClaimRootSha256 !== run.claimRootSha256
    || !['permit_durable', 'dispatching', 'response_recorded'].includes(run.phase)
    || !Number.isSafeInteger(run.createdMs) || run.createdMs < 1
    || !Number.isSafeInteger(run.updatedMs) || run.updatedMs < run.createdMs
    || !Number.isSafeInteger(run.ownerGeneration) || run.ownerGeneration < 1
    || !Number.isSafeInteger(run.expiresAtMs) || run.expiresAtMs < 1
    || !Number.isSafeInteger(latestEvent?.createdMs) || latestEvent.createdMs < run.createdMs
    || run.closureStatus !== 'required' || run.automaticRedispatch !== false
    || run.candidateOnly !== true || run.grantsAuthority !== false
    || run.browserAuthority !== false
    || !SHA256_HEX.test(run.runtimeSourceSha256 ?? '')
    || !SHA256_HEX.test(run.ownerNonceSha256 ?? '')
    || !SHA256_HEX.test(run.lastCaptureSha256 ?? '')) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_invalid',
      'native snapshot projection contains widened or incomplete source-owned state',
    );
  }
  const dispatched = run.phase !== 'permit_durable';
  const responded = run.phase === 'response_recorded';
  if (run.dispatchCount !== (dispatched ? 1 : 0)) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_invalid',
      'native snapshot projection has an invalid dispatch count',
    );
  }
  const dispatchSha256 = dispatched
    ? r3NativeEventDetail(claim.events, 'dispatching', 'dispatchWitnessSha256') : null;
  const responseWitnessSha256 = responded
    ? r3NativeEventDetail(claim.events, 'response_recorded', 'responseWitnessSha256') : null;
  const updatedMs = Math.max(run.updatedMs, latestEvent.createdMs);
  return Object.freeze({
    schema: 'apc-no-auth-read-r3-source-owned-run.v2',
    attemptId: run.attemptId,
    claimRootSha256: run.claimRootSha256,
    runtimeBindingSha256: run.runtimeBindingSha256,
    runtimeSourceSha256: run.runtimeSourceSha256,
    ownerNonceSha256: run.ownerNonceSha256,
    ownerGeneration: run.ownerGeneration,
    expiresAtMs: run.expiresAtMs,
    createdMs: run.createdMs,
    updatedMs,
    phase: run.phase,
    dispatchCount: run.dispatchCount,
    lastCaptureSha256: run.lastCaptureSha256,
    dispatchSha256,
    responseWitnessSha256,
    closureStatus: 'required',
    automaticRedispatch: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function readR3SourceOwnedNativeClaimBinding(api, attemptId) {
  if (arguments.length !== 2) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_identity_invalid',
      'R3 source-owned native claim binding requires exactly an API and attempt id',
    );
  }
  const { run, claim } = readR3SourceOwnedNativeSnapshotInputs(api, attemptId);
  if (!SHA256_HEX.test(claim.sessionNonceSha256 ?? '')
    || !SHA256_HEX.test(claim.runtimeBindingSha256 ?? '')
    || !SHA256_HEX.test(claim.goalContractDigest ?? '')
    || claim.runtimeBindingSha256 !== run.runtimeBindingSha256
    || !Number.isSafeInteger(claim.expiresAtMs) || claim.expiresAtMs < 1
    || claim.expiresAtMs !== run.expiresAtMs) {
    throw new AttemptJournalError(
      'r3_source_owned_native_snapshot_invalid',
      'native claim binding is detached from its canonical source-owned read',
    );
  }
  return Object.freeze({
    sessionNonceSha256: claim.sessionNonceSha256,
    runtimeBindingSha256: claim.runtimeBindingSha256,
    goalContractDigest: claim.goalContractDigest,
    expiresAtMs: claim.expiresAtMs,
  });
}

export function isR3SourceOwnedJournalApi(api) {
  try {
    requireLiveR3SourceOwnedJournalApi(api);
    return true;
  } catch {
    return false;
  }
}

function checkedR3SourceOwnedJournalOptions(value, allowedKeys, label) {
  if (value === undefined) return Object.freeze({});
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || utilTypes.isProxy(value)
    || (Object.getPrototypeOf(value) !== Object.prototype
      && Object.getPrototypeOf(value) !== null)) {
    throw new AttemptJournalError(
      'r3_source_owned_journal_api_input_invalid',
      `${label} requires one inert plain-data options object`,
    );
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.some(key => typeof key !== 'string' || !allowedKeys.has(key))
    || Object.values(descriptors).some(descriptor => !Object.hasOwn(descriptor, 'value'))) {
    throw new AttemptJournalError(
      'r3_source_owned_journal_api_input_invalid',
      `${label} contains an accessor, symbol, or unsupported field`,
    );
  }
  return Object.freeze(Object.fromEntries(
    keys.map(key => [key, descriptors[key].value]),
  ));
}

function assertR3SourceOwnedJournalArgumentCount(args, maximum, label) {
  if (args.length > maximum) {
    throw new AttemptJournalError(
      'r3_source_owned_journal_api_input_invalid',
      `${label} received an unsupported authority argument`,
    );
  }
}

export const bindR3SourceOwnedJournalApi = (journal, sourceOwnerCapability) => {
  if (!R3_SOURCE_OWNED_JOURNALS.has(journal)
    || Object.getPrototypeOf(journal) !== AttemptJournal.prototype
    || !isNoAuthReadR3SourceOwnerCapability(sourceOwnerCapability)) {
    throw new AttemptJournalError(
      'r3_source_owned_journal_invalid',
      'R3 source ownership requires one concrete journal and source-issued capability',
    );
  }
  const existing = R3_SOURCE_OWNED_JOURNAL_BINDINGS.get(journal);
  if (existing) {
    if (existing.ownerCapability !== sourceOwnerCapability) {
      throw new AttemptJournalError(
        'r3_source_owned_journal_invalid',
        'R3 journal is already bound to a different source owner',
      );
    }
    return existing.api;
  }
  const ownerCapability = sourceOwnerCapability;
  const identity = { journal, live: true };
  const api = Object.freeze({
    claim(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 1, 'R3 source-owned claim');
      const options = checkedR3SourceOwnedJournalOptions(args[0], new Set([
        'actionAdapterSha256', 'precondition', 'runtimeSourceWitnessSha256',
        'sourceOwnership', 'nowMs',
      ]), 'R3 source-owned claim');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.claim.call(journal, {
        ...options, sourceOwnerCapability: ownerCapability,
      });
    },
    phase(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 4, 'R3 source-owned phase');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.phase.call(
        journal, args[0], args[1], args[2], args[3], undefined, ownerCapability,
      );
    },
    capture(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 2, 'R3 source-owned capture');
      const options = checkedR3SourceOwnedJournalOptions(args[1], new Set([
        'lastCaptureSha256', 'nowMs',
      ]), 'R3 source-owned capture');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.capture.call(journal, args[0], {
        ...options, sourceOwnerCapability: ownerCapability,
      });
    },
    terminal(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 2, 'R3 source-owned terminal');
      const options = checkedR3SourceOwnedJournalOptions(args[1], new Set([
        'evidence', 'nextPhase', 'nowMs', 'teardownAdmission',
      ]), 'R3 source-owned terminal');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.terminal.call(journal, args[0], {
        ...options, sourceOwnerCapability: ownerCapability,
      });
    },
    recover(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 2, 'R3 source-owned recovery');
      const options = checkedR3SourceOwnedJournalOptions(args[1], new Set([
        'evidence', 'nextPhase', 'nowMs',
      ]), 'R3 source-owned recovery');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.recover.call(journal, args[0], {
        ...options, sourceOwnerCapability: ownerCapability,
      });
    },
    read(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 1, 'R3 source-owned read');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.read.call(journal, args[0]);
    },
    close(...args) {
      assertR3SourceOwnedJournalArgumentCount(args, 0, 'R3 source-owned close');
      return R3_SOURCE_OWNED_JOURNAL_METHODS.close.call(journal);
    },
  });
  R3_SOURCE_OWNED_JOURNAL_API_IDENTITIES.set(api, identity);
  R3_SOURCE_OWNED_JOURNAL_BINDINGS.set(journal, Object.freeze({
    api, ownerCapability, identity,
  }));
  return api;
};

export function isAttemptJournal(value) {
  return Boolean(value && typeof value === 'object' && ATTEMPT_JOURNALS.has(value));
}

export function isRequiredAuthenticatedSessionAuthorityJournal(value) {
  return isAttemptJournal(value) && REQUIRED_AUTHORITY_JOURNALS.has(value);
}

// Capture native methods in the defining module after class initialization.
// ColdFlow and the driver participate in a module cycle; consumers must not
// dereference AttemptJournal.prototype during their own module evaluation.
const ASYNC_AUTHORITY_JOURNAL_METHODS = Object.freeze(Object.fromEntries([
  'readPendingAuthenticatedSessionAuthorityExternalization',
  'readAuthenticatedSessionAuthorityHead',
  'acknowledgeAuthenticatedSessionAuthorityExternalization',
  'listPendingAuthenticatedSessionAuthorityExternalizations',
  'listAuthenticatedSessionAuthorityExternalizationScopes',
  'prepareAuthenticatedSessionAuthorityStoreIntent',
  'readAuthenticatedSessionAuthorityStoreIntents',
  'recordAuthenticatedSessionAuthorityStoreReceipt',
  'acknowledgeAuthenticatedSessionAuthorityStoreReceipt',
].map(name => [name, AttemptJournal.prototype[name]])));

export function capturedAttemptJournalAsyncAuthorityMethods() {
  return ASYNC_AUTHORITY_JOURNAL_METHODS;
}
