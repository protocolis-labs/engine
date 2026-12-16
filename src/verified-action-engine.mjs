import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { AttemptJournal, capturedAttemptJournalSourceActionMethods } from './attempt-journal.mjs';
import { consumeRequestApprovalGrant } from './request-approval-gate.mjs';
import { requiresRequestHumanApproval } from './request-operation-scope.mjs';
import { requestApprovalDisplay } from './request-approval-display.mjs';
import { SourceActionRuntime } from './source-action-runtime.mjs';
import { createRequestPairingStore } from './apc-request-pairing-store.mjs';
import {
  validateApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import {
  compileApplicationBrokerLifecycleJobAttestation,
} from './application-broker-lifecycle-security.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowApplicationPreflightLineageProjection,
} from './client-flow-evidence-bridge.mjs';
import { compileUrl } from './compile.mjs';
import { signCanonicalJsonDsse, verifyCanonicalJsonDsse } from './dsse-ed25519.mjs';
import { validateDeclaredInvocationArguments } from './declared-invocation-contract.mjs';
import {
  bindDevManifestInvocation,
  createActionEvidenceLoop,
  decideDevAction,
  validateDevActionManifest,
} from './dev-action-manifest.mjs';
import { bindIdempotencyProof } from './idempotency-contract.mjs';
import { validateApplicationSecurityMaterializationCommitment } from './application-security-lease.mjs';
import {
  compileApplicationPublicSecurityPhaseIntent,
  compileApplicationSecurityPhaseIntent,
  compileApplicationSecurityPhaseSettlement,
  validateApplicationSecurityPhaseIntent,
  validateApplicationSecurityPhaseSettlement,
} from './application-security-phase-evidence.mjs';
import {
  validateApplicationPublicPhaseSecurityLineage,
} from './application-public-phase-security.mjs';
import { compileApplicationSecurityErasedRequestProfile } from './application-security-request-profile.mjs';
import {
  completeAuthenticatedAdapterCapabilityBinding,
  lowerOperationGraphDeclaredLifecycleEffectCapability,
  lowerOperationGraphLifecycleEffectCapability,
  lowerOperationGraphEffectCapability,
  materializeOperationGraphActionRequest,
  validateAuthenticatedAdapterPhaseClaim,
  validateOperationGraphDeclaredLifecycleEffectCapability,
  validateOperationGraphLifecycleEffectCapability,
  validateOperationGraphEffectCapability,
} from './operation-graph-action-lowering.mjs';
import {
  evaluateDeclaredPhaseGuard,
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import {
  compileOperationGraphResponseProjection,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';
import {
  evaluateOperationGraphActionPrecondition,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import { evaluateOperationGraphSettlement } from './operation-graph-settlement.mjs';
import { evaluateOperationGraphCorrelationSettlement } from './operation-graph-correlation-settlement.mjs';
import { evaluateOperationGraphStatusSettlement } from './operation-graph-status-settlement.mjs';
import {
  openPrivateContinuationCapsule,
  sealPrivateContinuationCapsule,
  validatePrivateContinuationCapsule,
} from './private-continuation-capsule.mjs';
import {
  evaluateVerifier,
  lowerVerifiedCapability,
  materializeOperation,
  positionalArguments,
  validateCapabilityForExecution,
} from './verified-capability.mjs';

const APPROVAL_LIFETIME_MS = 120_000;
const TERMINAL_PHASES = new Set(['verified', 'verified_no_effect', 'postcondition_observed', 'unknown_outcome', 'unsupported', 'failed', 'expired', 'reauth_required']);
const GRAPH_POST_INTENT_PHASES = new Set([
  'dispatch_intent_durable', 'dispatching', 'verifying',
]);
const GRAPH_DURABLE_OUTCOME_PHASES = new Set([
  'verified_effect', 'uncertain',
]);
const GRAPH_DURABLE_SETTLEMENT_PHASES = new Set([
  'settled_success', 'settled_uncertain',
]);
const GRAPH_RECOVERY_ATTEMPT_PHASES = new Set([
  ...GRAPH_POST_INTENT_PHASES,
  ...GRAPH_DURABLE_OUTCOME_PHASES,
  ...GRAPH_DURABLE_SETTLEMENT_PHASES,
]);
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const APPLICATION_SECURITY_JOB_ATTESTATION_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-job-attestation.v1+json';
const APPLICATION_SECURITY_D1B_JOB_ATTESTATION_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-job-attestation.v2+json';
const APPLICATION_SECURITY_COMPILER_LINEAGE_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-compiler-lineage.v1+json';
const APPLICATION_SECURITY_D1B_COMPILER_LINEAGE_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-compiler-lineage.v2+json';

export class VerifiedActionEngineError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VerifiedActionEngineError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function freezeOwnedJson(value) {
  const owned = JSON.parse(canonicalJson(value));
  const visit = (current) => {
    if (current && typeof current === 'object' && !Object.isFrozen(current)) {
      for (const child of Object.values(current)) visit(child);
      Object.freeze(current);
    }
    return current;
  };
  return visit(owned);
}

function cloneOwnedJson(value) {
  return JSON.parse(canonicalJson(value));
}

function exactRecoveryEvent(events, phase, field) {
  const matches = Array.isArray(events)
    ? events.filter(event => event?.phase === phase) : [];
  if (matches.length !== 1) {
    throw new VerifiedActionEngineError(
      'graph_recovery_binding_invalid',
      `durable graph recovery requires exactly one ${field} event`,
    );
  }
  return matches[0];
}

function readGraphRecoveryAttempt(journal, durable) {
  const bindings = typeof journal.readSettlementBindingsForJob === 'function'
    ? journal.readSettlementBindingsForJob(durable.jobId)
    : [journal.readSettlementBindingForJob(durable.jobId)].filter(Boolean);
  const candidates = bindings.map(binding => ({
    binding,
    attempt: journal.read(binding.attemptId),
  })).filter(candidate => GRAPH_RECOVERY_ATTEMPT_PHASES.has(candidate.attempt?.phase));
  if (candidates.length > 1) {
    throw new VerifiedActionEngineError(
      'graph_recovery_ambiguous',
      'multiple post-intent settlement attempts exist for one durable graph job',
    );
  }
  if (candidates.length === 0) return null;
  const { binding, attempt } = candidates[0];
  if (!attempt || attempt.kind !== 'settlement'
    || binding.jobId !== durable.jobId
    || binding.capabilityId !== durable.capabilityId
    || binding.sessionScopeId !== durable.sessionScopeId) {
    throw new VerifiedActionEngineError(
      'graph_recovery_binding_invalid',
      'durable graph recovery attempt binding is missing or stale',
    );
  }
  return { binding, attempt };
}

function isGraphRecoveryWindow(durable, recoveryAttempt) {
  return GRAPH_POST_INTENT_PHASES.has(durable.phase)
    || durable.phase === 'approved'
      && recoveryAttempt?.attempt.phase === 'dispatch_intent_durable';
}

function checkedDurableApplicationSecurityRecoveryJoin({
  durable,
  attempt,
  required,
  requireJobIntent = true,
} = {}) {
  const jobApproved = exactRecoveryEvent(
    durable.events,
    'approved',
    'job approval',
  );
  const attemptApproved = exactRecoveryEvent(
    attempt.events,
    'approved',
    'attempt approval',
  );
  const attemptIntent = exactRecoveryEvent(
    attempt.events,
    'dispatch_intent_durable',
    'attempt dispatch intent',
  );
  const sources = [
    ['current job state', durable.publicState?.applicationSecurityJoinSha256],
    ['job approval', jobApproved.detail?.applicationSecurityJoinSha256],
    ['attempt approval', attemptApproved.detail?.applicationSecurityJoinSha256],
    ['attempt dispatch intent', attemptIntent.detail?.applicationSecurityJoinSha256],
  ];
  if (requireJobIntent) {
    const jobIntent = exactRecoveryEvent(
      durable.events,
      'dispatch_intent_durable',
      'job dispatch intent',
    );
    sources.push([
      'job dispatch intent',
      jobIntent.detail?.applicationSecurityJoinSha256,
    ]);
    for (const [phase, name] of [
      ['dispatching', 'job dispatching'],
      ['verifying', 'job verifying'],
    ]) {
      const events = durable.events.filter(event => event.phase === phase);
      if (events.length > 1) {
        throw new VerifiedActionEngineError(
          'graph_recovery_binding_invalid',
          `durable graph recovery requires at most one ${name} event`,
        );
      }
      if (events.length === 1) {
        sources.push([name, events[0].detail?.applicationSecurityJoinSha256]);
      }
    }
  }
  for (const [phase, name] of [
    ['verified_effect', 'attempt verified outcome'],
    ['uncertain', 'attempt uncertain outcome'],
    ['settled_success', 'attempt successful settlement'],
    ['settled_uncertain', 'attempt uncertain settlement'],
  ]) {
    const events = attempt.events.filter(event => event.phase === phase);
    if (events.length > 1) {
      throw new VerifiedActionEngineError(
        'graph_recovery_binding_invalid',
        `durable graph recovery requires at most one ${name} event`,
      );
    }
    if (events.length === 1) {
      sources.push([name, events[0].detail?.applicationSecurityJoinSha256]);
    }
  }
  const present = sources.filter(([, value]) => value !== undefined);
  if (required !== true) {
    if (present.length !== 0) {
      throw new VerifiedActionEngineError(
        'job_application_security_split_join_mismatch',
        'non-D1b durable recovery contains an unexpected aggregate security join',
      );
    }
    return null;
  }
  const expected = present[0]?.[1];
  if (present.length !== sources.length || !SHA256_HEX.test(expected ?? '')
    || present.some(([, value]) => value !== expected)) {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_mismatch',
      `durable D1b recovery join is missing, invalid, or inconsistent across ${sources.map(([name]) => name).join(', ')}`,
    );
  }
  return expected;
}

function checkedDurableApplicationSecurityPhaseEvidence({
  journal,
  durable,
  attempt,
  binding,
  required,
  signer,
  requireJobIntent = true,
} = {}) {
  const row = journal.readApplicationSecurityPhaseEvidence(durable.jobId);
  if (required !== true) {
    if (row !== null) {
      throw new VerifiedActionEngineError(
        'application_security_phase_evidence_unexpected',
        'legacy recovery contains an unexpected D2 phase-evidence record',
      );
    }
    return null;
  }
  if (!row || row.attemptId !== binding.attemptId
    || row.requestSha256 !== binding.resolvedRequestSha256) {
    throw new VerifiedActionEngineError(
      'application_security_phase_evidence_missing',
      'D2-required recovery lacks its exact durable phase-intent record',
    );
  }
  let validated;
  try {
    validated = validateApplicationSecurityPhaseIntent(row.phaseIntent, {
      trustedKeyIds: [signer.keyId],
      nowMs: Number.MAX_SAFE_INTEGER,
      allowExpired: true,
    });
  } catch (error) {
    throw new VerifiedActionEngineError(
      error.code ?? 'application_security_phase_evidence_invalid',
      `D2 durable recovery phase intent is invalid: ${error.message}`,
    );
  }
  const digest = validated.artifact.phaseIntentSha256;
  const identity = validated.identity;
  if (row.phaseIntentSha256 !== digest
    || identity.jobId !== durable.jobId
    || identity.attemptId !== binding.attemptId
    || identity.capabilityId !== durable.capabilityId
    || identity.sessionScopeId !== durable.sessionScopeId
    || identity.effectKey !== binding.effectKey
    || identity.requestDigest !== binding.resolvedRequestSha256
    || identity.approvalSha256 !== binding.approvalSha256) {
    throw new VerifiedActionEngineError(
      'application_security_phase_evidence_binding_invalid',
      'D2 durable phase intent differs from its job, attempt, or settlement binding',
    );
  }
  const sources = [];
  for (const [phase, label] of [
    ['approved', 'attempt approval'],
    ['dispatch_intent_durable', 'attempt dispatch intent'],
    ['dispatching', 'attempt dispatching'],
    ['verifying', 'attempt verifying'],
    ['verified_effect', 'attempt verified outcome'],
    ['uncertain', 'attempt uncertain outcome'],
    ['settled_success', 'attempt successful settlement'],
    ['settled_uncertain', 'attempt uncertain settlement'],
  ]) {
    const events = attempt.events.filter(event => event.phase === phase);
    if (events.length > 1) {
      throw new VerifiedActionEngineError(
        'application_security_phase_evidence_ambiguous',
        `D2 recovery contains multiple ${label} records`,
      );
    }
    if (events.length === 1) {
      sources.push([label, events[0].detail?.applicationSecurityPhaseIntentSha256]);
    }
  }
  for (const [phase, label] of [
    ['dispatch_intent_durable', 'job dispatch intent'],
    ['dispatching', 'job dispatching'],
    ['verifying', 'job verifying'],
    ['verified', 'terminal verified job'],
    ['unknown_outcome', 'terminal unknown job'],
  ]) {
    const events = durable.events.filter(event => event.phase === phase);
    if (events.length > 1) {
      throw new VerifiedActionEngineError(
        'application_security_phase_evidence_ambiguous',
        `D2 recovery contains multiple ${label} records`,
      );
    }
    if (events.length === 1) {
      sources.push([label, events[0].detail?.applicationSecurityPhaseIntentSha256]);
    }
  }
  if (!requireJobIntent) {
    const index = sources.findIndex(([label]) => label === 'job dispatch intent');
    if (index !== -1) sources.splice(index, 1);
  }
  if (sources.length < 2 || sources.some(([, value]) => value !== digest)) {
    throw new VerifiedActionEngineError(
      'application_security_phase_evidence_binding_invalid',
      `D2 phase-intent digest is missing or inconsistent across ${sources.map(([name]) => name).join(', ')}`,
    );
  }
  if (row.phaseSettlement !== null) {
    let settled;
    try {
      settled = validateApplicationSecurityPhaseSettlement(row.phaseSettlement, {
        phaseIntent: row.phaseIntent,
        trustedKeyIds: [signer.keyId],
      });
    } catch (error) {
      throw new VerifiedActionEngineError(
        error.code ?? 'application_security_phase_settlement_invalid',
        `D2 durable recovery settlement is invalid: ${error.message}`,
      );
    }
    if (row.phaseSettlementSha256 !== settled.artifact.phaseSettlementSha256) {
      throw new VerifiedActionEngineError(
        'application_security_phase_settlement_invalid',
        'D2 durable recovery settlement digest differs from its signed record',
      );
    }
  }
  return { row, validated };
}

function checkedPublicPhaseRecoveryBinding(phaseEvidence, lineageSha256) {
  const publicIntent = phaseEvidence?.validated?.artifact?.schema
    === 'apc-application-security-phase-intent.v2';
  if (lineageSha256 === null) {
    if (publicIntent) {
      throw new VerifiedActionEngineError(
        'application_public_phase_security_recovery_unexpected',
        'public D2-v2 phase evidence lacks its approval-bound recovery lineage digest',
      );
    }
    return;
  }
  if (!publicIntent
    || phaseEvidence.validated.publicLineage?.lineageSha256 !== lineageSha256) {
    throw new VerifiedActionEngineError(
      'application_public_phase_security_recovery_mismatch',
      'public D2-v2 phase evidence differs from its approval-bound C3 lineage',
    );
  }
}

function checkedDurableApplicationBrokerOperationValueFlowEvidence({
  journal,
  durable,
  binding,
  phaseEvidence,
  required,
  attestationSha256,
  signer,
} = {}) {
  const row = journal.readApplicationBrokerOperationValueFlowEvidence(
    durable.jobId,
  );
  if (required !== true) {
    if (row !== null || attestationSha256 !== null) {
      throw new VerifiedActionEngineError(
        'application_broker_operation_value_flow_unexpected',
        'recovery contains unexpected broker-erased typed operation evidence',
      );
    }
    return null;
  }
  if (!row || !phaseEvidence
    || phaseEvidence.validated.artifact.schema
      !== 'apc-application-security-phase-intent.v1'
    || !SHA256_HEX.test(attestationSha256 ?? '')
    || row.jobId !== durable.jobId
    || row.attemptId !== binding.attemptId
    || row.phaseIntentSha256 !== phaseEvidence.row.phaseIntentSha256
    || row.attestationSha256 !== attestationSha256) {
    throw new VerifiedActionEngineError(
      'application_broker_operation_value_flow_missing',
      'D3B2-required recovery lacks its exact durable broker value-flow evidence',
    );
  }
  let validated;
  try {
    validated = validateApplicationBrokerOperationValueFlowAttestation(
      row.attestation,
      {
        trustedKeyIds: [signer.keyId],
        nowMs: Number.MAX_SAFE_INTEGER,
        allowExpired: true,
        compilerLineageSha256:
          phaseEvidence.validated.job.attestation.compilerLineageSha256,
        graphDigest: phaseEvidence.validated.identity.graphDigest,
        graphNodeId: phaseEvidence.validated.identity.effectNodeId,
      },
    );
  } catch (error) {
    throw new VerifiedActionEngineError(
      error.code ?? 'application_broker_operation_value_flow_invalid',
      `durable broker-erased typed operation evidence is invalid: ${error.message}`,
    );
  }
  if (validated.artifact.attestationSha256 !== row.attestationSha256
    || validated.proof.erasureProofSha256
      !== phaseEvidence.validated.job.attestation.erasureProofSha256
    || validated.signerKeyId !== phaseEvidence.validated.signerKeyId) {
    throw new VerifiedActionEngineError(
      'application_broker_operation_value_flow_binding_invalid',
      'durable broker value-flow evidence differs from D1/D2 phase lineage',
    );
  }
  const digestSources = [];
  for (const [phase, label] of [
    ['approved', 'attempt approval'],
    ['dispatch_intent_durable', 'attempt dispatch intent'],
    ['dispatching', 'attempt dispatching'],
    ['verifying', 'attempt verifying'],
    ['verified_effect', 'attempt verified outcome'],
    ['uncertain', 'attempt uncertain outcome'],
    ['settled_success', 'attempt success settlement'],
    ['settled_uncertain', 'attempt uncertain settlement'],
  ]) {
    const events = binding
      ? journal.read(binding.attemptId)?.events.filter(event => event.phase === phase) ?? []
      : [];
    if (events.length > 1) {
      throw new VerifiedActionEngineError(
        'application_broker_operation_value_flow_ambiguous',
        `broker value-flow recovery contains multiple ${label} records`,
      );
    }
    if (events.length === 1) {
      digestSources.push([
        label,
        events[0].detail?.applicationBrokerOperationValueFlowAttestationSha256,
      ]);
    }
  }
  for (const [phase, label] of [
    ['dispatch_intent_durable', 'job dispatch intent'],
    ['dispatching', 'job dispatching'],
    ['verifying', 'job verifying'],
    ['verified', 'terminal verified job'],
    ['unknown_outcome', 'terminal unknown job'],
  ]) {
    const events = durable.events.filter(event => event.phase === phase);
    if (events.length > 1) {
      throw new VerifiedActionEngineError(
        'application_broker_operation_value_flow_ambiguous',
        `broker value-flow recovery contains multiple ${label} records`,
      );
    }
    if (events.length === 1) {
      digestSources.push([
        label,
        events[0].detail?.applicationBrokerOperationValueFlowAttestationSha256,
      ]);
    }
  }
  if (digestSources.length < 2
    || digestSources.some(([, digest]) => digest !== row.attestationSha256)) {
    throw new VerifiedActionEngineError(
      'application_broker_operation_value_flow_binding_invalid',
      `broker value-flow digest is missing or inconsistent across ${digestSources
        .map(([label]) => label).join(', ')}`,
    );
  }
  return { row, validated };
}

function requiresApplicationSecuritySplitJoin(state) {
  return state.applicationSecurityCompilerBinding?.erasureProof?.schema
    === 'apc-application-security-erasure-proof.v2';
}

function checkedApplicationSecuritySplitJoinBinding(state, {
  nowMs,
  action,
  allowConsumed = false,
  durableJoinSha256 = null,
} = {}) {
  if (!requiresApplicationSecuritySplitJoin(state)) return null;
  const joinState = state.applicationSecurityJoinState;
  if (joinState === 'pending') {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_pending',
      `${action} cannot overtake a pending D1b aggregate security join`,
    );
  }
  if (joinState === 'consumed_failed') {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_consumed',
      `${action} cannot follow a failed D1b aggregate security join`,
    );
  }
  const binding = state.applicationSecurityJoinBinding;
  const postIntentConsumed = allowConsumed && joinState === 'consumed'
    && durableJoinSha256 === binding?.joinSha256;
  if (joinState === 'consumed'
    && !postIntentConsumed) {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_consumed',
      `${action} cannot reuse a consumed D1b aggregate security join`,
    );
  }
  const held = joinState === 'bound'
    || postIntentConsumed;
  if (!held || !binding) {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_required',
      `${action} requires the exact signed D1b aggregate security join`,
    );
  }
  if (binding.schema !== 'apc-application-security-split-join-binding.v1'
    || binding.status !== 'bound'
    || binding.jobId !== state.jobId
    || !SHA256_HEX.test(binding.joinSha256 ?? '')
    || !Number.isSafeInteger(binding.expiresAtMs)
    || !Number.isSafeInteger(nowMs)
    || (!postIntentConsumed && nowMs > binding.expiresAtMs)) {
    throw new VerifiedActionEngineError(
      'job_application_security_split_join_not_current',
      `${action} aggregate security join is invalid, detached, or expired`,
    );
  }
  return binding;
}

function applicationSecurityApprovalEvidence(state) {
  const binding = state.applicationSecurityPhaseBinding;
  if (!binding) return null;
  const joinSha256 = state.applicationSecurityJoinBinding?.joinSha256
    ?? state.applicationBrokerLifecyclePhaseBinding?.artifact?.attestationSha256
    ?? null;
  return freezeOwnedJson({
    schema: 'apc-application-security-phase-approval-evidence.v1',
    jobAttestationSha256: binding.jobAttestationSha256,
    bindingReceiptSha256: binding.bindingReceiptSha256,
    recipeSetSha256: binding.recipeSetSha256,
    materializationCommitmentSha256: binding.materializationCommitmentSha256,
    applicationSecurityJoinSha256: joinSha256,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  });
}

function checkedApplicationSecurityCompilerLineage(input, {
  signer,
  graph,
  settlement,
  arguments: typedArguments,
  url,
  intent,
} = {}) {
  if (input === null) return null;
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || canonicalJson(Object.keys(input).sort()) !== canonicalJson([
      'artifact', 'erasureProof',
    ].sort())) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage input has an invalid fixed shape',
    );
  }
  const artifact = input.artifact;
  if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)
    || canonicalJson(Object.keys(artifact).sort()) !== canonicalJson([
      'compilerLineageSha256', 'dispatchAuthority', 'envelope', 'schema', 'status',
      'targetRequests',
    ].sort())) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage artifact has an invalid fixed shape',
    );
  }
  const d1a = artifact.schema
    === 'apc-application-security-compiler-lineage-envelope.v1';
  const d1b = artifact.schema
    === 'apc-application-security-compiler-lineage-envelope.v2';
  if (!(d1a || d1b)) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage version is unsupported',
    );
  }
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: artifact.envelope,
      payloadType: d1b
        ? APPLICATION_SECURITY_D1B_COMPILER_LINEAGE_PAYLOAD_TYPE
        : APPLICATION_SECURITY_COMPILER_LINEAGE_PAYLOAD_TYPE,
      trustedKeyIds: [signer.keyId],
      maximumPayloadBytes: 4 * 1024 * 1024,
    });
  } catch (error) {
    throw new VerifiedActionEngineError(
      error.code ?? 'application_security_compiler_lineage_signature_invalid',
      `D1 compiler lineage signature is invalid: ${error.message}`,
    );
  }
  const core = verified.value;
  if (!core || typeof core !== 'object' || Array.isArray(core)
    || canonicalJson(Object.keys(core).sort()) !== canonicalJson([
      'dispatchAuthority', 'erasureProofSha256', 'fullColdOracleEquivalent',
      'lineageProjection', 'rawPrivateValuesIncluded', 'rawSourceIncluded',
      'replayedBeforeBrokerPreflight', 'schema', 'status', 'targetRequests',
      ...(d1b ? [
        'ambientTransportProofSha256', 'credentialsMode', 'fetchContractSha256',
        'securityTransportMode',
      ] : []),
    ].sort())) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage payload has an invalid fixed shape',
    );
  }
  let projection;
  try {
    projection = validateClientFlowApplicationPreflightLineageProjection(
      core.lineageProjection,
    );
  } catch (error) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      `D1 compiler lineage projection is invalid: ${error.message}`,
    );
  }
  const application = projection?.application;
  const invocation = projection?.invocation;
  const cold = projection?.cold;
  const erased = input.erasureProof;
  const effectMapping = projection?.mappings?.find(mapping => mapping?.role === 'effect');
  const { erasureProofSha256, ...erasureCore } = erased ?? {};
  const requiredDigests = [
    artifact.compilerLineageSha256,
    projection?.lineageProjectionSha256,
    cold?.candidateSha256,
    cold?.adapterSha256,
    cold?.sourceSha256,
    cold?.artifactSetSha256,
    cold?.coldResultSha256,
    cold?.queryRootSha256,
    cold?.replayContractSha256,
    application?.packageDigest,
    application?.hypothesisSetSha256,
    application?.effectHypothesisSha256,
    application?.readbackHypothesisSha256,
    application?.effectPolicySha256,
    application?.loweringSha256,
    application?.graphDigest,
    application?.settlementDigest,
    invocation?.argumentDigest,
    invocation?.entryUrlSha256,
    invocation?.intentSha256,
    erasureProofSha256,
    ...(d1b ? [core.ambientTransportProofSha256, core.fetchContractSha256] : []),
  ];
  if (artifact.status !== 'cold_oracle_package_bound'
    || artifact.compilerLineageSha256 !== verified.payloadSha256
    || artifact.targetRequests !== 0 || artifact.dispatchAuthority !== false
    || core?.schema !== (d1b
      ? 'apc-application-security-compiler-lineage.v2'
      : 'apc-application-security-compiler-lineage.v1')
    || core.status !== 'cold_oracle_package_bound'
    || core.fullColdOracleEquivalent !== true
    || core.replayedBeforeBrokerPreflight !== true
    || core.rawSourceIncluded !== false || core.rawPrivateValuesIncluded !== false
    || core.targetRequests !== 0 || core.dispatchAuthority !== false
    || core.erasureProofSha256 !== erasureProofSha256
    || erased?.schema !== (d1b
      ? 'apc-application-security-erasure-proof.v2'
      : 'apc-application-security-erasure-proof.v1')
    || d1a && erased?.authorityHeaderNames?.includes('cookie')
    || d1b && (core.securityTransportMode !== 'ambient_cookie'
      || erased?.securityTransportMode !== core.securityTransportMode
      || !SHA256_HEX.test(core.ambientTransportProofSha256 ?? '')
      || erased?.ambientTransportProofSha256
        !== core.ambientTransportProofSha256
      || !['same-origin', 'include'].includes(core.credentialsMode)
      || erased?.credentialsMode !== core.credentialsMode
      || erased?.fetchContractSha256 !== core.fetchContractSha256
      || !erased?.authorityHeaderNames?.includes('cookie'))
    || requiredDigests.some(digest => !SHA256_HEX.test(digest ?? ''))
    || sha256(canonicalJson(erasureCore)) !== erasureProofSha256
    || application.graphDigest !== graph.graphDigest
    || application.settlementDigest !== settlement.settlementDigest
    || application.effectNodeId !== settlement.effectNodeId
    || application.readbackNodeId !== settlement.readbackNodeId
    || invocation.argumentDigest !== sha256(canonicalJson(typedArguments))
    || invocation.entryUrlSha256 !== sha256(url)
    || invocation.intentSha256 !== sha256(intent)
    || erased.graphDigest !== graph.graphDigest
    || erased.settlementDigest !== settlement.settlementDigest
    || erased.nodeId !== settlement.effectNodeId
    || erased.invocationArgumentsSha256 !== invocation.argumentDigest
    || erased.coldCandidateSha256 !== cold.candidateSha256
    || erased.coldArtifactSetSha256 !== cold.artifactSetSha256
    || !effectMapping
    || effectMapping.graphNodeId !== erased.nodeId
    || effectMapping.hypothesisCandidateId !== erased.candidateId
    || effectMapping.hypothesisSha256 !== erased.hypothesisSha256
    || effectMapping.operationId !== erased.operationId
    || effectMapping.operationProjectionSha256 !== erased.operationProjectionSha256
    || effectMapping.programSha256 !== erased.protocolProgramSha256
    || d1b && (effectMapping.credentialsMode !== erased.credentialsMode
      || effectMapping.fetchContractSha256 !== erased.fetchContractSha256)) {
    throw new VerifiedActionEngineError(
      'application_security_compiler_lineage_invalid',
      'D1 compiler lineage is detached from its cold replay, package, graph, or invocation',
    );
  }
  return {
    artifact: JSON.parse(canonicalJson(artifact)),
    core: JSON.parse(canonicalJson(core)),
    erasureProof: JSON.parse(canonicalJson(erased)),
    compilerLineageSha256: artifact.compilerLineageSha256,
  };
}

function checkedApplicationBrokerLifecyclePhase(input, {
  signer,
  graph,
  lifecycle,
  effectNodeId,
  arguments: typedArguments,
  nowMs,
} = {}) {
  if (input === null) return null;
  if (lifecycle?.schema !== 'apc-operation-graph-declared-lifecycle.v1') {
    throw new VerifiedActionEngineError(
      'application_broker_lifecycle_phase_mode_invalid',
      'direct broker lifecycle security requires one declared phase lifecycle',
    );
  }
  let checked;
  try {
    checked = validateApplicationBrokerOperationValueFlowAttestation(input, {
      trustedKeyIds: [signer.keyId],
      nowMs,
      graphDigest: graph.graphDigest,
      graphNodeId: effectNodeId,
    });
  } catch (error) {
    throw new VerifiedActionEngineError(
      error.code ?? 'application_broker_lifecycle_phase_invalid',
      `direct broker lifecycle phase validation failed: ${error.message}`,
    );
  }
  const reconciliation = checked.proof.reconciliation;
  const phase = lifecycle.phases.find(item => item.effectNodeId === effectNodeId);
  if (reconciliation?.schema
      !== 'apc-application-broker-operation-erasure-reconciliation.v2'
    || !phase
    || reconciliation.graphDigest !== graph.graphDigest
    || reconciliation.lifecycleDigest !== lifecycle.lifecycleDigest
    || reconciliation.phaseIndex !== phase.index
    || reconciliation.phaseRole !== phase.role
    || reconciliation.graphNodeId !== phase.effectNodeId
    || reconciliation.erasureProof?.invocationArgumentsSha256
      !== sha256(canonicalJson(typedArguments))
    || checked.signerKeyId !== signer.keyId) {
    throw new VerifiedActionEngineError(
      'application_broker_lifecycle_phase_binding_invalid',
      'direct broker lifecycle evidence is detached from the current phase and arguments',
    );
  }
  return freezeOwnedJson({
    artifact: checked.artifact,
    proof: checked.proof,
    reconciliation,
    erasureProof: reconciliation.erasureProof,
    signerKeyId: checked.signerKeyId,
  });
}

function parseJsonResponse(response, operationId, successStatuses = null) {
  if (successStatuses ? !successStatuses.includes(response.status) : response.status < 200 || response.status >= 300) {
    throw new VerifiedActionEngineError('operation_status_failed', `${operationId} returned HTTP ${response.status}`);
  }
  try {
    return JSON.parse(response.body.toString('utf8'));
  } catch {
    throw new VerifiedActionEngineError('operation_response_invalid', `${operationId} did not return bounded JSON`);
  }
}

function declaredLifecycleMode(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

function actionProgramMode(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function lifecyclePhases(lifecycle) {
  return declaredLifecycleMode(lifecycle) || actionProgramMode(lifecycle)
    ? lifecycle.phases : lifecycle.phaseContracts;
}

function validateLifecycle(graph, lifecycle) {
  return actionProgramMode(lifecycle)
    ? validateOperationGraphActionProgram(graph, lifecycle)
    : declaredLifecycleMode(lifecycle)
    ? validateDeclaredPhaseLifecycle(graph, lifecycle)
    : validateOperationGraphLifecycle(graph, lifecycle);
}

function privateProjectionReference(item) {
  return {
    schema: 'apc-private-response-projection-reference.v1',
    nodeId: item.projection.nodeId,
    projectionDigest: sha256(canonicalJson(item)),
    responseSha256: item.responseSha256,
    requestDigest: item.requestDigest,
    verified: true,
  };
}

function graphPrivateContinuationContext({
  jobId,
  capabilityBody,
  accountBinding,
  argumentDigest,
  projectionReferences,
}) {
  return {
    schema: 'apc-private-continuation-context.v1',
    scopeId: jobId,
    graphDigest: capabilityBody.operationGraph.graphDigest,
    lifecycleDigest: capabilityBody.lifecyclePlan.lifecycleDigest,
    accountBindingDigest: sha256(canonicalJson(accountBinding)),
    argumentDigest,
    projectionReferenceDigest: sha256(canonicalJson(projectionReferences)),
    phaseIndex: capabilityBody.lifecyclePhase.index,
  };
}

function openGraphPrivateContinuation({
  payload,
  capabilityBody,
  accountBinding,
  argumentDigest,
  jobId,
  signer,
}) {
  const references = payload.verifiedResponseProjections;
  if (!Array.isArray(references)) {
    throw new VerifiedActionEngineError(
      'graph_recovery_invalid',
      'authenticated lifecycle recovery projection references are invalid',
    );
  }
  if (references.length === 0) {
    if (payload.privateContinuationContext !== undefined
      || payload.privateContinuationCapsule !== undefined) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'empty authenticated lifecycle recovery unexpectedly contains private state',
      );
    }
    return [];
  }
  const context = graphPrivateContinuationContext({
    jobId,
    capabilityBody,
    accountBinding,
    argumentDigest,
    projectionReferences: references,
  });
  if (canonicalJson(payload.privateContinuationContext ?? null) !== canonicalJson(context)) {
    throw new VerifiedActionEngineError(
      'graph_recovery_invalid',
      'authenticated lifecycle recovery private context is stale',
    );
  }
  validatePrivateContinuationCapsule(payload.privateContinuationCapsule, { context });
  const state = openPrivateContinuationCapsule({
    capsule: payload.privateContinuationCapsule,
    context,
    signer,
  });
  if (state.responseProjections.length !== references.length
    || state.responseProjections.some((item, index) => (
      canonicalJson(privateProjectionReference(item)) !== canonicalJson(references[index])
    ))) {
    throw new VerifiedActionEngineError(
      'graph_recovery_invalid',
      'authenticated lifecycle recovery projections are detached from public references',
    );
  }
  return state.responseProjections;
}

function projectedResponseBody(response, node) {
  if (node.response.outputs.length === 0
    && !node.response.correlation && !node.response.objectWitness) return {};
  if (node.response.representation !== 'json') {
    throw new VerifiedActionEngineError(
      'operation_response_invalid',
      `${node.id} cannot project outputs from a non-JSON response`,
    );
  }
  return parseJsonResponse(response, node.id, node.response.successStatuses);
}

function compilationCandidate(compilation) {
  if (compilation.status !== 'partial' || compilation.selection?.status !== 'selected_static_candidate') {
    throw new VerifiedActionEngineError('compilation_no_verified_candidate', 'compilation did not select one static candidate');
  }
  const analysis = compilation.analyses.find(item => item.artifactIndex === compilation.selection.artifactIndex);
  const candidate = analysis?.report?.semanticDelta?.candidates?.find(item => item.id === compilation.selection.candidateId);
  const artifact = compilation.acquisition.artifacts.find(item => item.index === compilation.selection.artifactIndex);
  if (!candidate || !artifact?.bodySha256) {
    throw new VerifiedActionEngineError('compilation_candidate_missing', 'selected compiler candidate is unavailable');
  }
  return { candidate, artifactDigest: artifact.bodySha256 };
}

function publicStatus(jobId, capabilityId, status, detail = {}) {
  return {
    schema: 'uwc-job-status.v1',
    jobId,
    capabilityId,
    status,
    ...detail,
  };
}

export class VerifiedActionEngine {
  #sourceActions = null;
  #sourceActionContext;
  constructor({
    journal = null,
    journalPath = null,
    signer,
    ownerGeneration = randomUUID(),
    approvalLifetimeMs = APPROVAL_LIFETIME_MS,
    now = () => Date.now(),
    graphFaultInjector = null,
    allowAuthenticatedAdapterDispatch = false,
    trustedIdempotencyKeyIds = null,
  } = {}) {
    if (!signer) throw new VerifiedActionEngineError('signer_required', 'verified-action engine requires a capability signer');
    if (!Number.isInteger(approvalLifetimeMs) || approvalLifetimeMs <= 0) {
      throw new VerifiedActionEngineError('approval_lifetime_invalid', 'approval lifetime must be positive');
    }
    if (typeof allowAuthenticatedAdapterDispatch !== 'boolean') {
      throw new VerifiedActionEngineError(
        'engine_configuration_invalid',
        'authenticated adapter dispatch gate must be boolean',
      );
    }
    if (trustedIdempotencyKeyIds !== null
      && (!Array.isArray(trustedIdempotencyKeyIds)
        || trustedIdempotencyKeyIds.length < 1
        || trustedIdempotencyKeyIds.some(keyId => typeof keyId !== 'string'))) {
      throw new VerifiedActionEngineError(
        'engine_configuration_invalid',
        'trusted idempotency proof keys must be a nonempty key-id list',
      );
    }
    this.journal = journal ?? new AttemptJournal(journalPath ?? undefined);
    this.ownsJournal = journal === null;
    this.signer = signer;
    this.ownerGeneration = ownerGeneration;
    this.approvalLifetimeMs = approvalLifetimeMs;
    this.now = now;
    this.graphFaultInjector = graphFaultInjector;
    this.allowAuthenticatedAdapterDispatch = allowAuthenticatedAdapterDispatch;
    this.trustedIdempotencyKeyIds = trustedIdempotencyKeyIds ?? [signer.keyId];
    this.sessions = new Map();
    this.jobs = new Map();
    this.privateRecoveryArguments = new Map();
    this.privateVerifiedResponseProjections = new Map();
    const pairingStore = createRequestPairingStore();
    this.requestPairingStore = pairingStore;
    this.#sourceActionContext = Object.freeze({ journal:this.journal,signer,ownerGeneration,
      approvalLifetimeMs,sessions:this.sessions,onRequestSettled:outcome => pairingStore.record(outcome) });
  }

  #sourceRuntime() {
    this.#sourceActions ??= new SourceActionRuntime(this.#sourceActionContext);
    return this.#sourceActions;
  }

  #isSourceJob(jobId) {
    const methods=capturedAttemptJournalSourceActionMethods(),journal=this.#sourceActionContext.journal;
    return methods.readSourceSessionActionLinkForJob.call(journal,jobId)!==null
      || methods.readSourceActionJob.call(journal,jobId)!==null
      || methods.readJob.call(journal,jobId)?.publicState?.kind==='source_action';
  }

  /** The calling agent explicitly selects both operations and arguments. No
   * natural-language planner, caller URL template or lifecycle graph is used. */
  async startSourceJob(input = {}) {
    return this.#sourceRuntime().start(input);
  }

  /** Internal native session-owner port; IPC exposes only session/attempt
   * identifiers, never this owner or its current-authority fence. */
  pendingRequestApprovals() {
    const rows = [...this.#sourceRuntime().pendingRequestApprovals()];
    for (const [jobId, state] of this.jobs) {
      const durable = this.journal.readJob(jobId);
      if (durable?.phase !== 'approval_required' || durable.ownerGeneration !== this.ownerGeneration
        || state.approval.used || state.approval.permit || this.now() >= state.approval.expiresMs
        || !requiresRequestHumanApproval(state)) continue;
      rows.push({ jobId, flowId: null, operationId: null, display: this.#legacyRequestDisplay(state) });
    }
    return rows;
  }

  #legacyRequestDisplay(state) {
    return requestApprovalDisplay({ request: state.mutationRequest, expiresMs: state.approval.expiresMs,
      transportKind: ['uwc_authenticated_mediated_session', 'apc_authenticated_adapter_capability_session', 'apc_application_action_broker_session', 'apc_broker_bearer_mediated_session'].includes(state.session.providerName) ? 'rendererless'
        : state.session.providerName === 'apc_pinned_public_omit_mediated_session' ? 'public' : 'loopback',
      ...(state.session.authenticatedTransportCapability?.transportKind === 'broker_bearer'
        || state.session.providerName === 'apc_broker_bearer_mediated_session' ? { credentials: 'broker_bearer' } : {}),
      binding: { jobId: state.jobId, challenge: state.approval.challenge, ownerGeneration: this.ownerGeneration } });
  }

  authorizeRequestJob({jobId, humanGrant, displaySha256} = {}) {
    const pending = this.pendingRequestApprovals().find(row => row.jobId === jobId && row.flowId === null);
    const state = this.jobs.get(jobId);
    if (!pending || pending.display.displaySha256 !== displaySha256 || !state?.authenticatedAdapterCapabilityBinding) {
      throw new VerifiedActionEngineError('request_human_approval_required', 'this write needs a current Relay grant');
    }
    // The adapter's durable execution authorization must be checked before this grant is consumed.
    state.approval.relayAdapterGrant = { humanGrant, displaySha256 };
    return state.approval.challenge;
  }

  approveRequestJob({jobId, humanGrant, displaySha256} = {}) {
    if (this.#isSourceJob(jobId)) return this.#sourceRuntime().approve({jobId,humanGrant});
    const state = this.jobs.get(jobId);
    return this.approveJob({jobId,challenge:state?.approval?.challenge,yes:true,humanGrant,displaySha256});
  }

  async bindSourceSessionAction(manager, identity) {
    return await this.#sourceRuntime().bindSessionAction(manager, identity);
  }

  registerSession(session) {
    if (!session || typeof session.sessionScopeId !== 'string' || typeof session.sessionRef !== 'string'
      || typeof session.origin !== 'string' || typeof session.dispatch !== 'function' || typeof session.acquire !== 'function') {
      throw new VerifiedActionEngineError('session_invalid', 'mediated session is invalid');
    }
    if (this.sessions.has(session.sessionScopeId)) throw new VerifiedActionEngineError('session_duplicate', 'session scope is already registered');
    this.sessions.set(session.sessionScopeId, session);
    return { sessionScopeId: session.sessionScopeId, origin: session.origin };
  }

  async startJob({ url, sessionScopeId, intent, arguments: typedArguments = {}, devManifest = null } = {}) {
    const session = this.sessions.get(sessionScopeId);
    if (!session) throw new VerifiedActionEngineError('session_not_found', 'opaque session scope is not registered');
    if (new URL(url).origin !== session.origin) throw new VerifiedActionEngineError('session_origin_mismatch', 'job URL is outside its session origin');
    const validatedDevManifest = devManifest === null ? null : validateDevActionManifest(devManifest, {
      nowMs: this.now(),
      trustedKeyIds: this.trustedIdempotencyKeyIds,
    });
    if (validatedDevManifest) {
      bindDevManifestInvocation(validatedDevManifest, { url, intent, arguments: typedArguments, session });
      if (!['D1', 'D2'].includes(validatedDevManifest.body.action.tier)) {
        throw new VerifiedActionEngineError('dev_action_engine_tier_invalid', 'verified-action engine accepts D1 and proof-gated D2 dev manifests');
      }
    }
    const compilation = await compileUrl(url, {
      sessionRef: session.sessionRef,
      provider: session,
      intent,
      arguments: typedArguments,
      journal: this.journal,
    });
    const { candidate, artifactDigest } = compilationCandidate(compilation);
    const capability = lowerVerifiedCapability({
      candidate,
      origin: session.origin,
      sessionScopeId,
      artifactDigest,
      signer: this.signer,
    });
    const capabilityBody = validateCapabilityForExecution(capability, {
      trustedKeyIds: [this.signer.keyId],
      origin: session.origin,
      sessionScopeId,
    });
    const args = positionalArguments(capabilityBody.argumentContract, typedArguments);
    const responses = new Map();
    const transcript = [];
    const mutationIndex = capabilityBody.operationGraph.operations.findIndex(operation => operation.role === 'mutation');
    for (const operation of capabilityBody.operationGraph.operations.slice(0, mutationIndex)) {
      const request = materializeOperation(operation, capabilityBody, args, responses);
      const response = await session.dispatch(request);
      if (response.redirect) throw new VerifiedActionEngineError('read_redirect_refused', 'prerequisite read attempted a redirect');
      responses.set(operation.id, parseJsonResponse(response, operation.id));
      transcript.push({ operationId: operation.id, requestDigest: request.requestDigest, status: response.status, responseSha256: response.bodySha256 });
    }
    const mutationOperation = capabilityBody.operationGraph.operations[mutationIndex];
    let mutationRequest = materializeOperation(mutationOperation, capabilityBody, args, responses);
    let idempotencyIdentity = null;
    if (validatedDevManifest?.body.action.tier === 'D2') {
      const bound = bindIdempotencyProof({
        verifiedProof: validatedDevManifest.idempotencyProof,
        manifestDigest: validatedDevManifest.manifestDigest,
        capabilityId: capability.capabilityId,
        operationId: mutationOperation.id,
        resourceClass: validatedDevManifest.body.action.resource.class,
        request: mutationRequest,
        accountBinding: session.accountBinding,
      });
      mutationRequest = bound.request;
      idempotencyIdentity = bound.identity;
    }
    const devDecision = validatedDevManifest ? decideDevAction({
      validatedManifest: validatedDevManifest,
      capabilityId: capability.capabilityId,
      capabilityBody,
      mutationOperation,
      mutationRequest,
      session,
      idempotencyIdentity,
      nowMs: this.now(),
    }) : null;
    let beforeReadback = null;
    if (devDecision) {
      const readbackOperation = capabilityBody.operationGraph.operations.find(operation => operation.role === 'independent_readback');
      const beforeRequest = materializeOperation(readbackOperation, capabilityBody, args, responses);
      const beforeResponse = await session.dispatch(beforeRequest);
      if (beforeResponse.redirect) {
        throw new VerifiedActionEngineError('readback_redirect_refused', 'D1 before-state readback attempted a redirect');
      }
      const beforeResponses = new Map(responses);
      beforeResponses.set(readbackOperation.id, parseJsonResponse(beforeResponse, readbackOperation.id));
      const beforeVerifier = evaluateVerifier(capabilityBody, args, beforeResponses);
      beforeReadback = {
        operationId: readbackOperation.id,
        requestDigest: beforeRequest.requestDigest,
        status: beforeResponse.status,
        responseSha256: beforeResponse.bodySha256,
        identityComplete: beforeVerifier.identityComplete,
        stateSatisfied: beforeVerifier.stateSatisfied,
        predicate: beforeVerifier.predicate,
      };
      transcript.push({
        operationId: readbackOperation.id,
        role: 'before_state_readback',
        requestDigest: beforeRequest.requestDigest,
        status: beforeResponse.status,
        responseSha256: beforeResponse.bodySha256,
      });
    }
    const expiresMs = Math.min(
      this.now() + this.approvalLifetimeMs,
      validatedDevManifest?.body.expiresMs ?? Number.MAX_SAFE_INTEGER,
    );
    const argumentDigest = sha256(canonicalJson(typedArguments));
    const approvalBinding = {
      schema: 'uwc-approval-binding.v1',
      capabilityId: capability.capabilityId,
      operationId: mutationOperation.id,
      method: mutationRequest.method,
      url: mutationRequest.url,
      headersDigest: sha256(canonicalJson(mutationRequest.headers)),
      bodyDigest: mutationRequest.bodySha256,
      effect: capabilityBody.effectModel.classification,
      sessionScopeId,
      argumentDigest,
      expiresMs,
      ...(devDecision ? {
        devManifestDigest: devDecision.manifestDigest,
        devPolicyDecisionId: devDecision.decisionId,
        devRiskTier: devDecision.tier,
        devIdempotencyIdentityId: idempotencyIdentity?.identityId ?? null,
      } : {}),
    };
    const approvalChallenge = sha256(canonicalJson(approvalBinding));
    const inputSha256 = sha256(canonicalJson({
      capabilityId: capability.capabilityId,
      argumentDigest,
      sessionScopeId,
      devManifestDigest: devDecision?.manifestDigest ?? null,
      devIdempotencyIdentityId: idempotencyIdentity?.identityId ?? null,
    }));
    const initial = { status: 'compiling', compilerAttemptId: compilation.attemptId };
    const jobId = this.journal.startJob({
      capabilityId: capability.capabilityId,
      sessionScopeId,
      inputSha256,
      ownerGeneration: this.ownerGeneration,
      publicState: initial,
    });
    const status = publicStatus(jobId, capability.capabilityId, 'approval_required', {
      approval: {
        challenge: approvalChallenge,
        expiresMs,
        effect: capabilityBody.effectModel.classification,
        method: mutationRequest.method,
        destinationOrigin: new URL(mutationRequest.url).origin,
        destinationPath: new URL(mutationRequest.url).pathname,
        bodySha256: mutationRequest.bodySha256,
      },
      safePrerequisiteRequests: transcript.length,
      ...(devDecision ? {
        dev: {
          manifestDigest: devDecision.manifestDigest,
          decisionId: devDecision.decisionId,
          decision: devDecision.decision,
          tier: devDecision.tier,
          beforeReadbackSha256: beforeReadback.responseSha256,
          ...(idempotencyIdentity ? { idempotency: idempotencyIdentity } : {}),
          evidencePrelude: {
            operationId: mutationOperation.id,
            intention: {
              tier: devDecision.tier,
              intentSha256: sha256(validatedDevManifest.body.action.intent),
              argumentDigest,
              account: validatedDevManifest.body.target.account,
              resource: validatedDevManifest.body.action.resource,
            },
            request: {
              method: mutationRequest.method,
              url: mutationRequest.url,
              headersDigest: sha256(canonicalJson(mutationRequest.headers)),
              bodySha256: mutationRequest.bodySha256,
              requestDigest: mutationRequest.requestDigest,
              ...(idempotencyIdentity ? { idempotency: idempotencyIdentity } : {}),
            },
            before: beforeReadback,
          },
        },
      } : {}),
      dispatched: false,
    });
    this.journal.transitionJob(jobId, 'approval_required', status);
    this.jobs.set(jobId, {
      jobId,
      capability,
      capabilityBody,
      session,
      typedArguments,
      args,
      responses,
      transcript,
      mutationOperation,
      mutationRequest,
      validatedDevManifest,
      devDecision,
      idempotencyIdentity,
      beforeReadback,
      argumentDigest,
      approvalBinding,
      approval: { challenge: approvalChallenge, expiresMs, permit: null, permitDigest: null, used: false },
    });
    return status;
  }

  async startGraphJob({
    graph,
    settlement,
    lifecycle = null,
    effectNodeId = null,
    url,
    sessionScopeId,
    intent,
    arguments: typedArguments = {},
    devManifest,
    verifiedResponseProjections = [],
    adapterAdmissionClaim = null,
    applicationSecurityCompilerLineage = null,
    applicationBrokerOperationValueFlowAttestation = null,
    applicationPublicSecurityLineage = null,
  } = {}) {
    const session = this.sessions.get(sessionScopeId);
    if (!session) throw new VerifiedActionEngineError('session_not_found', 'opaque session scope is not registered');
    if (new URL(url).origin !== session.origin) throw new VerifiedActionEngineError('session_origin_mismatch', 'graph job URL is outside its session origin');
    const validatedDevManifest = validateDevActionManifest(devManifest, {
      nowMs: this.now(),
      trustedKeyIds: this.trustedIdempotencyKeyIds,
    });
    const authenticatedActionMode = actionProgramMode(lifecycle);
    const lifecycleMode = lifecycle !== null && !authenticatedActionMode;
    const declaredMode = declaredLifecycleMode(lifecycle);
    if (adapterAdmissionClaim !== null && !lifecycleMode && !authenticatedActionMode) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_capability_mode_invalid',
        'authenticated adapter admission requires a lifecycle or native action program',
      );
    }
    if (authenticatedActionMode && adapterAdmissionClaim?.schema
      !== 'apc-authenticated-action-adapter-admission-claim.v1') {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_capability_mode_invalid',
        'native action admission requires its exact R43F-33 claim',
      );
    }
    const requiredTier = lifecycleMode ? 'D3' : 'D2';
    if (validatedDevManifest.body.action.tier !== requiredTier) {
      throw new VerifiedActionEngineError(
        'graph_action_tier_invalid',
        lifecycleMode
          ? 'R29B lifecycle effects require a lifecycle-bound D3 development manifest'
          : 'R28B effect graphs require a proof-gated D2 development manifest',
      );
    }
    bindDevManifestInvocation(validatedDevManifest, { url, intent, arguments: typedArguments, session });
    if (authenticatedActionMode) {
      validateOperationGraphActionProgram(graph, lifecycle);
      const phase = lifecycle.phases[0];
      if (effectNodeId !== null && effectNodeId !== phase.effectNodeId) {
        throw new VerifiedActionEngineError(
          'authenticated_adapter_capability_phase_invalid',
          'native action admission is detached from its only effect',
        );
      }
      effectNodeId = phase.effectNodeId;
      settlement = lifecycle.settlements[0];
    } else if (lifecycleMode) {
      validateLifecycle(graph, lifecycle);
      if (declaredMode) {
        validateDeclaredInvocationArguments(graph, lifecycle.invocationContract, typedArguments);
      }
      const phase = lifecyclePhases(lifecycle).find(item => item.effectNodeId === effectNodeId);
      if (!phase) {
        throw new VerifiedActionEngineError(
          'graph_lifecycle_effect_not_enabled',
          'effect is outside the compiled lifecycle',
        );
      }
      settlement = lifecycle.settlements.find(item => item.effectNodeId === effectNodeId);
    }
    const argumentDigest = sha256(canonicalJson(typedArguments));
    const applicationSecurityCompilerBinding =
      checkedApplicationSecurityCompilerLineage(applicationSecurityCompilerLineage, {
        signer: this.signer,
        graph,
        settlement,
        arguments: typedArguments,
        url,
        intent,
      });
    const brokerValueFlowRequired = applicationSecurityCompilerBinding?.artifact?.schema
      === 'apc-application-security-compiler-lineage-envelope.v2';
    const applicationBrokerLifecyclePhaseBinding =
      applicationSecurityCompilerBinding === null
        && applicationBrokerOperationValueFlowAttestation !== null
        ? checkedApplicationBrokerLifecyclePhase(
          applicationBrokerOperationValueFlowAttestation,
          {
            signer: this.signer,
            graph,
            lifecycle,
            effectNodeId,
            arguments: typedArguments,
            nowMs: this.now(),
          },
        ) : null;
    let applicationBrokerOperationValueFlowBinding = null;
    if (brokerValueFlowRequired
      ? applicationBrokerOperationValueFlowAttestation === null
      : applicationBrokerOperationValueFlowAttestation !== null
        && applicationBrokerLifecyclePhaseBinding === null) {
      throw new VerifiedActionEngineError(
        'application_broker_operation_value_flow_required',
        brokerValueFlowRequired
          ? 'ambient-cookie D1b action requires one signed broker-erased typed operation proof'
          : 'broker-erased typed operation proof requires exact package or declared lifecycle lineage',
      );
    }
    if (brokerValueFlowRequired) {
      let checkedBrokerValueFlow;
      try {
        checkedBrokerValueFlow =
          validateApplicationBrokerOperationValueFlowAttestation(
            applicationBrokerOperationValueFlowAttestation,
            {
              trustedKeyIds: [this.signer.keyId],
              nowMs: this.now(),
              compilerLineageSha256:
                applicationSecurityCompilerBinding.compilerLineageSha256,
              graphDigest: graph.graphDigest,
              graphNodeId: settlement.effectNodeId,
            },
          );
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'application_broker_operation_value_flow_invalid',
          `broker-erased typed operation proof validation failed: ${error.message}`,
        );
      }
      if (checkedBrokerValueFlow.proof.erasureProofSha256
          !== applicationSecurityCompilerBinding.erasureProof.erasureProofSha256
        || checkedBrokerValueFlow.proof.operationId
          !== applicationSecurityCompilerBinding.erasureProof.operationId
        || checkedBrokerValueFlow.signerKeyId !== this.signer.keyId) {
        throw new VerifiedActionEngineError(
          'application_broker_operation_value_flow_detached',
          'broker-erased typed operation proof differs from the current D1b action',
        );
      }
      applicationBrokerOperationValueFlowBinding = freezeOwnedJson(
        checkedBrokerValueFlow.artifact,
      );
    } else if (applicationBrokerLifecyclePhaseBinding) {
      applicationBrokerOperationValueFlowBinding =
        applicationBrokerLifecyclePhaseBinding.artifact;
    }
    let applicationPublicSecurityBinding = null;
    if (applicationPublicSecurityLineage !== null) {
      if (!declaredMode || applicationSecurityCompilerBinding !== null
        || applicationBrokerLifecyclePhaseBinding !== null) {
        throw new VerifiedActionEngineError(
          'application_public_phase_security_mode_invalid',
          'public C3 phase security requires one declared lifecycle and cannot coexist with broker materialization lineage',
        );
      }
      let checkedPublicLineage;
      try {
        checkedPublicLineage = validateApplicationPublicPhaseSecurityLineage(
          applicationPublicSecurityLineage,
          { trustedKeyIds: [this.signer.keyId], nowMs: this.now() },
        );
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'application_public_phase_security_invalid',
          `public C3 phase security validation failed: ${error.message}`,
        );
      }
      const publicPhase = lifecycle.phases.find(item => item.effectNodeId === effectNodeId);
      if (!publicPhase
        || checkedPublicLineage.core.graphDigest !== graph.graphDigest
        || checkedPublicLineage.core.lifecycleDigest !== lifecycle.lifecycleDigest
        || checkedPublicLineage.core.phaseIndex !== publicPhase.index
        || checkedPublicLineage.core.phaseRole !== publicPhase.role
        || checkedPublicLineage.core.phaseProjection.effectNodeId !== effectNodeId
        || checkedPublicLineage.core.phaseProjection.guardNodeId
          !== publicPhase.guard.nodeId
        || checkedPublicLineage.core.phaseProjection.readbackNodeId
          !== publicPhase.readbackNodeId
        || checkedPublicLineage.envelope.signatures?.[0]?.keyid !== this.signer.keyId) {
        throw new VerifiedActionEngineError(
          'application_public_phase_security_binding_invalid',
          'public C3 phase security is detached from the exact current lifecycle phase',
        );
      }
      applicationPublicSecurityBinding = freezeOwnedJson(checkedPublicLineage);
    }
    let capability = null;
    let capabilityBody = null;
    if (!lifecycleMode) {
      capability = lowerOperationGraphEffectCapability({
        graph, settlement, sessionScopeId, signer: this.signer,
      });
      capabilityBody = validateOperationGraphEffectCapability(capability, {
        trustedKeyIds: [this.signer.keyId],
        origin: session.origin,
        sessionScopeId,
        accountBinding: session.accountBinding,
      });
    }
    const mutationOperation = {
      id: settlement.effectNodeId,
      role: 'mutation',
      method: graph.nodes.find(node => node.id === settlement.effectNodeId).method,
    };
    const maximumInputProjections = declaredMode ? 6 : 4;
    if (!Array.isArray(verifiedResponseProjections)
      || verifiedResponseProjections.length > maximumInputProjections) {
      throw new VerifiedActionEngineError(
        'graph_lifecycle_projection_invalid',
        `lifecycle execution accepts at most ${maximumInputProjections} verified response projections`,
      );
    }
    const graphResponses = new Map();
    const graphResponseEvidence = new Map();
    for (const item of verifiedResponseProjections) {
      if (!item || item.verified !== true || !SHA256_HEX.test(item.responseSha256 ?? '')
        || !SHA256_HEX.test(item.requestDigest ?? '')) {
        throw new VerifiedActionEngineError(
          'graph_lifecycle_projection_invalid',
          'lifecycle response projection lacks exact verified evidence',
        );
      }
      try {
        validateOperationGraphResponseProjection(graph, item.projection);
      } catch (error) {
        throw new VerifiedActionEngineError('graph_lifecycle_projection_invalid', error.message);
      }
      if (graphResponses.has(item.projection.nodeId)) {
        throw new VerifiedActionEngineError('graph_lifecycle_projection_invalid', 'lifecycle response projections must be unique by node');
      }
      graphResponses.set(item.projection.nodeId, item.projection);
      graphResponseEvidence.set(item.projection.nodeId, {
        body: item.projection,
        bodySha256: item.responseSha256,
        requestDigest: item.requestDigest,
        verified: true,
      });
    }
    let authenticatedProjectionReferenceDigest = null;
    if (adapterAdmissionClaim !== null) {
      const phase = lifecyclePhases(lifecycle).find(item => item.effectNodeId === effectNodeId);
      const continuation = adapterAdmissionClaim.schema
        === 'apc-authenticated-declared-adapter-continuation-claim.v1';
      if (!phase || (continuation
        ? phase.index !== adapterAdmissionClaim.phaseIndex
          || phase.role !== adapterAdmissionClaim.effectRole
        : phase.index !== 0 || phase.role !== 'provision')) {
        throw new VerifiedActionEngineError(
          'authenticated_adapter_capability_phase_invalid',
          continuation
            ? 'authenticated adapter continuation is not bound to this exact lifecycle phase'
            : 'authenticated adapter admission can issue only the first provision capability',
        );
      }
      authenticatedProjectionReferenceDigest = continuation
        ? sha256(canonicalJson(verifiedResponseProjections.map(privateProjectionReference)))
        : null;
      validateAuthenticatedAdapterPhaseClaim(adapterAdmissionClaim, {
        graph,
        lifecycle,
        sessionScopeId,
        accountBinding: session.accountBinding,
        argumentDigest,
        boundManifestDigest: validatedDevManifest.manifestDigest,
        ...(continuation ? {
          phaseIndex: phase.index,
          projectionReferenceDigest: authenticatedProjectionReferenceDigest,
        } : {}),
      });
      if (authenticatedActionMode) {
        const proof = validatedDevManifest.idempotencyProof;
        if (adapterAdmissionClaim.providerProofId !== proof?.proofId
          || adapterAdmissionClaim.providerContractDigest !== proof?.contractDigest
          || adapterAdmissionClaim.providerProofSha256
            !== sha256(canonicalJson(validatedDevManifest.body.idempotencyProof))
          || adapterAdmissionClaim.providerProofSignerKeyId
            !== proof?.envelope?.signature?.keyId
          || adapterAdmissionClaim.providerProofExpiresMs !== proof?.body?.expiresMs
          || adapterAdmissionClaim.intentDigest
            !== sha256(validatedDevManifest.body.action.intent)
          || adapterAdmissionClaim.resourceClass
            !== validatedDevManifest.body.action.resource.class) {
          throw new VerifiedActionEngineError(
            'authenticated_action_provider_proof_substituted',
            'current action manifest proof, intent, or resource changed after admission claim consumption',
          );
        }
      }
    }
    let beforeReadback;
    if (declaredMode) {
      const phase = lifecycle.phases.find(item => item.effectNodeId === effectNodeId);
      const guardNode = graph.nodes.find(node => node.id === phase.guard.nodeId);
      const guardRequest = materializeOperationGraphActionRequest(graph, {
        nodeId: guardNode.id,
        arguments: typedArguments,
        responses: graphResponses,
      });
      const guardResponse = await session.dispatch(guardRequest);
      if (guardResponse.redirect) {
        throw new VerifiedActionEngineError(
          'readback_redirect_refused',
          'declared lifecycle guard attempted a redirect',
        );
      }
      if (phase.guard.kind === 'precondition_status') {
        const baselineGuard = guardNode.evidence.some(item =>
          item?.role === 'authenticated-live-baseline');
        const guardEvaluation = evaluateDeclaredPhaseGuard({
          graph,
          lifecycle,
          phaseIndex: phase.index,
          arguments: typedArguments,
          response: {
            nodeId: guardNode.id,
            requestDigest: guardRequest.requestDigest,
            status: guardResponse.status,
            responseSha256: guardResponse.bodySha256,
            verified: true,
            ...(baselineGuard ? {
              body: guardResponse.body,
              headers: guardResponse.headers ?? {},
            } : {}),
          },
        });
        beforeReadback = {
          operationId: guardNode.id,
          requestDigest: guardRequest.requestDigest,
          status: guardResponse.status,
          responseSha256: guardResponse.bodySha256,
          guardEvaluationDigest: guardEvaluation.evaluationDigest,
          generationValueSha256: null,
          absenceProved: guardEvaluation.outcome === 'satisfied'
            && (baselineGuard || [404, 410].includes(guardResponse.status)),
        };
        if (!beforeReadback.absenceProved) {
          if (guardResponse.status === 401) {
            throw new VerifiedActionEngineError(
              'graph_action_precondition_credential_rejected',
              'declared lifecycle provision absence guard rejected the broker credential with HTTP 401',
            );
          }
          if (guardResponse.status === 403) {
            throw new VerifiedActionEngineError(
              'graph_action_precondition_scope_missing',
              'declared lifecycle provision absence guard returned HTTP 403; its declared read scope is not available to this credential',
            );
          }
          throw new VerifiedActionEngineError(
            'graph_action_precondition_unproved',
            baselineGuard
              ? `declared lifecycle provision baseline changed before approval (HTTP ${guardResponse.status})`
              : `declared lifecycle provision absence guard returned HTTP ${guardResponse.status}; expected the compiled absent status before approval`,
          );
        }
      } else {
        if (!guardNode.response.successStatuses.includes(guardResponse.status)) {
          throw new VerifiedActionEngineError(
            'graph_declared_lifecycle_guard_unproved',
            `declared lifecycle guard returned undeclared HTTP ${guardResponse.status}`,
          );
        }
        const decoded = projectedResponseBody(guardResponse, guardNode);
        const projection = compileOperationGraphResponseProjection(graph, {
          nodeId: guardNode.id,
          responseBody: decoded,
          arguments: typedArguments,
        });
        graphResponses.set(guardNode.id, projection);
        graphResponseEvidence.set(guardNode.id, {
          body: projection,
          bodySha256: guardResponse.bodySha256,
          requestDigest: guardRequest.requestDigest,
          verified: true,
        });
        const guardProjections = new Map([...graphResponseEvidence].map(([nodeId, evidence]) => [
          nodeId,
          {
            projection: evidence.body,
            responseSha256: evidence.bodySha256,
            requestDigest: evidence.requestDigest,
            verified: true,
          },
        ]));
        const guardEvaluation = evaluateDeclaredPhaseGuard({
          graph,
          lifecycle,
          phaseIndex: phase.index,
          arguments: typedArguments,
          projections: guardProjections,
        });
        beforeReadback = {
          operationId: guardNode.id,
          requestDigest: guardRequest.requestDigest,
          status: guardResponse.status,
          responseSha256: guardResponse.bodySha256,
          evaluationDigest: guardEvaluation.evaluationDigest,
          outcome: guardEvaluation.outcome,
          identityComplete: phase.guard.kind === 'precondition_correlation_absence'
            ? false : guardEvaluation.assertions
              .filter(assertion => assertion.kind === 'identity').every(assertion => assertion.passed),
          stateSatisfied: phase.guard.kind === 'precondition_correlation_absence'
            ? false : guardEvaluation.assertions
              .filter(assertion => assertion.kind === 'state').every(assertion => assertion.passed),
          generationValueSha256: null,
          absenceProved: phase.guard.kind === 'precondition_correlation_absence'
            && guardEvaluation.outcome === 'satisfied',
        };
        if (guardEvaluation.outcome !== 'satisfied') {
          throw new VerifiedActionEngineError(
            'graph_declared_lifecycle_guard_unproved',
            phase.guard.kind === 'precondition_correlation_absence'
              ? 'declared lifecycle provision requires its exact-zero complete-page absence guard'
              : 'declared lifecycle effect requires its independently verified fresh owned-state guard',
          );
        }
      }
    } else if (lifecycleMode) {
      const phase = lifecycle.phaseContracts.find(item => item.effectNodeId === effectNodeId);
      if (phase.index === 0) {
        const readbackRequest = materializeOperationGraphActionRequest(graph, {
          nodeId: settlement.readbackNodeId,
          arguments: typedArguments,
          responses: graphResponses,
        });
        const beforeResponse = await session.dispatch(readbackRequest);
        if (beforeResponse.redirect) {
          throw new VerifiedActionEngineError('readback_redirect_refused', 'lifecycle provision precondition attempted a redirect');
        }
        beforeReadback = {
          operationId: settlement.readbackNodeId,
          requestDigest: readbackRequest.requestDigest,
          status: beforeResponse.status,
          responseSha256: beforeResponse.bodySha256,
          generationValueSha256: null,
          absenceProved: beforeResponse.status === 404,
        };
        if (!beforeReadback.absenceProved) {
          throw new VerifiedActionEngineError(
            'graph_action_precondition_unproved',
            'lifecycle provision requires an independent HTTP 404 absence observation before approval',
          );
        }
      } else {
        const predecessor = lifecycle.phaseContracts[phase.index - 1];
        const predecessorSettlement = lifecycle.settlements.find(item => item.effectNodeId === predecessor.effectNodeId);
        const beforeRequest = materializeOperationGraphActionRequest(graph, {
          nodeId: predecessor.readbackNodeId,
          arguments: typedArguments,
          responses: graphResponses,
        });
        const beforeResponse = await session.dispatch(beforeRequest);
        if (beforeResponse.redirect) {
          throw new VerifiedActionEngineError('readback_redirect_refused', 'lifecycle before-state readback attempted a redirect');
        }
        const beforeNode = graph.nodes.find(node => node.id === predecessor.readbackNodeId);
        if (!beforeNode.response.successStatuses.includes(beforeResponse.status)) {
          throw new VerifiedActionEngineError(
            'graph_lifecycle_predecessor_unproved',
            `lifecycle predecessor readback returned undeclared HTTP ${beforeResponse.status}`,
          );
        }
        const decoded = parseJsonResponse(beforeResponse, predecessor.readbackNodeId, beforeNode.response.successStatuses);
        const projection = compileOperationGraphResponseProjection(graph, {
          nodeId: predecessor.readbackNodeId,
          responseBody: decoded,
          arguments: typedArguments,
        });
        graphResponses.set(predecessor.readbackNodeId, projection);
        graphResponseEvidence.set(predecessor.readbackNodeId, {
          body: projection,
          bodySha256: beforeResponse.bodySha256,
          requestDigest: beforeRequest.requestDigest,
          verified: true,
        });
        const predecessorEvaluation = evaluateOperationGraphSettlement({
          graph,
          settlement: predecessorSettlement,
          arguments: typedArguments,
          responses: graphResponseEvidence,
        });
        if (predecessorEvaluation.outcome !== 'effect') {
          throw new VerifiedActionEngineError(
            'graph_lifecycle_predecessor_unproved',
            'lifecycle edge requires an independently settled predecessor state',
          );
        }
        beforeReadback = {
          operationId: predecessor.readbackNodeId,
          requestDigest: beforeRequest.requestDigest,
          status: beforeResponse.status,
          responseSha256: beforeResponse.bodySha256,
          evaluationDigest: predecessorEvaluation.evaluationDigest,
          outcome: predecessorEvaluation.outcome,
          identityComplete: predecessorEvaluation.identityComplete,
          stateSatisfied: predecessorEvaluation.stateSatisfied,
          generationValueSha256: null,
          absenceProved: false,
        };
      }
    }
    let authenticatedAdapterCapabilityBinding = null;
    if (lifecycleMode) {
      const continuationEffectRequest = adapterAdmissionClaim?.schema
        === 'apc-authenticated-declared-adapter-continuation-claim.v1'
        ? materializeOperationGraphActionRequest(graph, {
          nodeId: effectNodeId,
          arguments: typedArguments,
          responses: graphResponses,
        }) : null;
      authenticatedAdapterCapabilityBinding = adapterAdmissionClaim === null ? null
        : completeAuthenticatedAdapterCapabilityBinding({
          claim: adapterAdmissionClaim,
          graph,
          lifecycle,
          effectNodeId,
          sessionScopeId,
          accountBinding: session.accountBinding,
          argumentDigest,
          boundManifestDigest: validatedDevManifest.manifestDigest,
          beforeReadback,
          effectRequestDigest: continuationEffectRequest?.requestDigest ?? null,
          phaseIndex: capabilityBody?.lifecyclePhase?.index
            ?? lifecyclePhases(lifecycle).find(item => item.effectNodeId === effectNodeId)?.index,
          projectionReferenceDigest: authenticatedProjectionReferenceDigest,
        });
      if (declaredMode) {
        capability = lowerOperationGraphDeclaredLifecycleEffectCapability({
          graph,
          lifecycle,
          effectNodeId,
          sessionScopeId,
          signer: this.signer,
          adapterAdmission: authenticatedAdapterCapabilityBinding,
        });
        capabilityBody = validateOperationGraphDeclaredLifecycleEffectCapability(capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: session.origin,
          sessionScopeId,
          accountBinding: session.accountBinding,
        });
      } else {
        capability = lowerOperationGraphLifecycleEffectCapability({
          graph,
          lifecycle,
          effectNodeId,
          sessionScopeId,
          signer: this.signer,
          adapterAdmission: authenticatedAdapterCapabilityBinding,
        });
        capabilityBody = validateOperationGraphLifecycleEffectCapability(capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: session.origin,
          sessionScopeId,
          accountBinding: session.accountBinding,
        });
      }
    }
    let mutationRequest = materializeOperationGraphActionRequest(graph, {
      nodeId: settlement.effectNodeId,
      arguments: typedArguments,
      responses: graphResponses,
    });
    const baseMutationRequest = mutationRequest;
    if (declaredMode && authenticatedAdapterCapabilityBinding
      && mutationRequest.requestDigest !== (
        authenticatedAdapterCapabilityBinding.schema
          === 'apc-authenticated-declared-adapter-continuation-binding.v1'
          ? authenticatedAdapterCapabilityBinding.effectRequestDigest
          : authenticatedAdapterCapabilityBinding.firstEffectRequestDigest
      )) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_capability_effect_request_stale',
        'declared authenticated capability effect request changed after phase authorization',
      );
    }
    let idempotencyIdentity = null;
    if (!lifecycleMode) {
      if (authenticatedActionMode
        && mutationRequest.requestDigest !== adapterAdmissionClaim.firstEffectBaseRequestDigest) {
        throw new VerifiedActionEngineError(
          'authenticated_adapter_capability_effect_request_stale',
          'authenticated action base request changed after R43F-32 validation',
        );
      }
      const bound = bindIdempotencyProof({
        verifiedProof: validatedDevManifest.idempotencyProof,
        manifestDigest: validatedDevManifest.manifestDigest,
        capabilityId: capability.capabilityId,
        operationId: mutationOperation.id,
        resourceClass: settlement.resourceClass,
        request: mutationRequest,
        accountBinding: session.accountBinding,
      });
      mutationRequest = bound.request;
      idempotencyIdentity = bound.identity;
    } else if (!declaredMode && capabilityBody.lifecyclePhase.index > 0) {
      const generation = mutationRequest.headers['if-match'];
      if (typeof generation !== 'string' || generation.length === 0) {
        throw new VerifiedActionEngineError(
          'graph_lifecycle_generation_unproved',
          'generation-guarded lifecycle edge did not materialize its fresh If-Match generation',
        );
      }
      beforeReadback.generationValueSha256 = sha256(generation);
    }
    if (applicationBrokerLifecyclePhaseBinding) {
      const erased = applicationBrokerLifecyclePhaseBinding.erasureProof;
      let profile;
      try {
        profile = compileApplicationSecurityErasedRequestProfile({
          method: mutationRequest.method,
          url: mutationRequest.url,
          headers: mutationRequest.headers,
          bodySha256: mutationRequest.bodySha256,
          bodyBytes: mutationRequest.bodyBytes,
          authoritySlots: erased.authoritySlots,
          publicHeaderProofs: [],
          mode: 'public',
        });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'application_broker_lifecycle_request_invalid',
          `direct broker lifecycle request profile is invalid: ${error.message}`,
        );
      }
      if (mutationRequest.operationId !== erased.graphNodeId
        || mutationRequest.method !== erased.method
        || profile.targetUrlSha256 !== erased.targetUrlSha256
        || profile.publicHeadersSha256 !== erased.publicHeadersSha256
        || mutationRequest.bodySha256 !== erased.bodySha256
        || mutationRequest.bodyBytes !== erased.bodyBytes
        || mutationRequest.requestDigest !== erased.requestDigest
        || profile.erasedRequestSha256 !== erased.erasedRequestSha256) {
        throw new VerifiedActionEngineError(
          'application_broker_lifecycle_request_detached',
          'current lifecycle effect request differs from its signed direct D1 erasure',
        );
      }
    }

    if (!lifecycleMode) {
      const actionPhase = authenticatedActionMode ? lifecycle.phases[0] : null;
      const readbackRequest = materializeOperationGraphActionRequest(graph, {
        nodeId: actionPhase?.guard.nodeId ?? settlement.readbackNodeId,
        arguments: typedArguments,
      });
      if (authenticatedActionMode
        && readbackRequest.requestDigest !== adapterAdmissionClaim.firstGuardRequestDigest) {
        throw new VerifiedActionEngineError(
          'authenticated_adapter_capability_guard_request_stale',
          'authenticated action guard request changed after R43F-32 validation',
        );
      }
      const beforeResponse = await session.dispatch(readbackRequest);
      if (beforeResponse.redirect) {
        throw new VerifiedActionEngineError('readback_redirect_refused', 'graph before-state readback attempted a redirect');
      }
      if (authenticatedActionMode) {
        const evaluation = evaluateOperationGraphActionPrecondition({
          graph,
          program: lifecycle,
          typedArguments,
          response: {
            nodeId: actionPhase.guard.nodeId,
            requestDigest: readbackRequest.requestDigest,
            status: beforeResponse.status,
            responseSha256: beforeResponse.bodySha256,
            verified: true,
            absenceProved: [404, 410].includes(beforeResponse.status),
          },
        });
        beforeReadback = {
          operationId: actionPhase.guard.nodeId,
          requestDigest: readbackRequest.requestDigest,
          expectedStatus: actionPhase.guard.expectedStatus,
          status: beforeResponse.status,
          responseSha256: beforeResponse.bodySha256,
          evaluationDigest: evaluation.evaluationDigest,
          absenceProved: evaluation.outcome === 'satisfied',
        };
      } else {
        beforeReadback = {
          operationId: settlement.readbackNodeId,
          requestDigest: readbackRequest.requestDigest,
          status: beforeResponse.status,
          responseSha256: beforeResponse.bodySha256,
          absenceProved: beforeResponse.status === 404,
        };
      }
      if (!beforeReadback.absenceProved) {
        if (authenticatedActionMode && beforeResponse.status === 401) {
          throw new VerifiedActionEngineError(
            'graph_action_precondition_credential_rejected',
            'authenticated action absence guard rejected the broker credential with HTTP 401',
          );
        }
        if (authenticatedActionMode && beforeResponse.status === 403) {
          throw new VerifiedActionEngineError(
            'graph_action_precondition_scope_missing',
            'authenticated action absence guard returned HTTP 403 for the live account',
          );
        }
        throw new VerifiedActionEngineError(
          'graph_action_precondition_unproved',
          authenticatedActionMode
            ? `authenticated action guard returned HTTP ${beforeResponse.status}; expected ${actionPhase.guard.expectedStatus}`
            : 'R28B provision execution requires an independent HTTP 404 absence observation before approval',
        );
      }
    }

    if (authenticatedActionMode) {
      authenticatedAdapterCapabilityBinding = completeAuthenticatedAdapterCapabilityBinding({
        claim: adapterAdmissionClaim,
        graph,
        lifecycle,
        effectNodeId,
        sessionScopeId,
        accountBinding: session.accountBinding,
        argumentDigest,
        boundManifestDigest: validatedDevManifest.manifestDigest,
        beforeReadback,
        effectRequestDigest: mutationRequest.requestDigest,
        idempotencyIdentity,
        proofRequalifiedAtMs: this.now(),
      });
    }
    const securityMaterialization = typeof session.bindApplicationSecurityMaterialization === 'function'
      ? await session.bindApplicationSecurityMaterialization(mutationRequest)
      : null;
    if (securityMaterialization !== null) {
      const checkedMaterialization = validateApplicationSecurityMaterializationCommitment(
        securityMaterialization,
      );
      if (checkedMaterialization.sessionScopeId !== sessionScopeId
        || checkedMaterialization.method !== mutationRequest.method
        || checkedMaterialization.targetUrlSha256 !== sha256(mutationRequest.url)
        || checkedMaterialization.headersDigest !== sha256(canonicalJson(mutationRequest.headers))
        || checkedMaterialization.bodySha256 !== mutationRequest.bodySha256
        || checkedMaterialization.requestDigest !== mutationRequest.requestDigest) {
        throw new VerifiedActionEngineError(
          'graph_action_security_materialization_mismatch',
          'broker security materialization differs from the exact effect request',
        );
      }
    }
    if (applicationPublicSecurityBinding && securityMaterialization !== null) {
      throw new VerifiedActionEngineError(
        'application_public_phase_security_materialization_conflict',
        'public authority-absence evidence cannot coexist with security materialization',
      );
    }
    const devDecision = decideDevAction({
      validatedManifest: validatedDevManifest,
      capabilityId: capability.capabilityId,
      capabilityBody,
      mutationOperation,
      mutationRequest,
      session,
      idempotencyIdentity,
      authenticatedAdapterAdmission: authenticatedAdapterCapabilityBinding,
      nowMs: this.now(),
    });
    const authenticatedAdapterAdmissionDigest = authenticatedAdapterCapabilityBinding
      ? sha256(canonicalJson(authenticatedAdapterCapabilityBinding)) : null;

    const expiresMs = Math.min(this.now() + this.approvalLifetimeMs, validatedDevManifest.body.expiresMs);
    const inputSha256 = sha256(canonicalJson({
      capabilityId: capability.capabilityId,
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      argumentDigest,
      sessionScopeId,
      devManifestDigest: devDecision.manifestDigest,
      devIdempotencyIdentityId: idempotencyIdentity?.identityId ?? null,
      lifecycleDigest: lifecycle?.lifecycleDigest ?? null,
      lifecycleEffectNodeId: effectNodeId,
      ...(authenticatedAdapterAdmissionDigest ? { authenticatedAdapterAdmissionDigest } : {}),
      ...(securityMaterialization ? {
        securityMaterializationCommitment:
          securityMaterialization.materializationCommitment,
      } : {}),
      ...(applicationSecurityCompilerBinding ? {
        applicationSecurityCompilerLineageSha256:
          applicationSecurityCompilerBinding.compilerLineageSha256,
        applicationSecurityErasureProofSha256:
          applicationSecurityCompilerBinding.erasureProof.erasureProofSha256,
      } : {}),
      ...(applicationBrokerLifecyclePhaseBinding ? {
        applicationBrokerLifecyclePhaseAttestationSha256:
          applicationBrokerLifecyclePhaseBinding.artifact.attestationSha256,
        applicationBrokerLifecyclePhaseErasureProofSha256:
          applicationBrokerLifecyclePhaseBinding.erasureProof.erasureProofSha256,
      } : {}),
      ...(applicationPublicSecurityBinding ? {
        applicationPublicSecurityLineageSha256:
          applicationPublicSecurityBinding.lineageSha256,
      } : {}),
    }));
    const initial = {
      status: 'compiling',
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
    };
    const jobId = this.journal.startJob({
      capabilityId: capability.capabilityId,
      sessionScopeId,
      inputSha256,
      ownerGeneration: this.ownerGeneration,
      publicState: initial,
    });
    const durableMutationUrl = authenticatedAdapterCapabilityBinding
      ? graph.nodes.find(node => node.id === mutationOperation.id).urlTemplate
      : mutationRequest.url;
    const requestEvidence = {
      method: mutationRequest.method,
      url: durableMutationUrl,
      headersDigest: sha256(canonicalJson(mutationRequest.headers)),
      bodySha256: mutationRequest.bodySha256,
      requestDigest: mutationRequest.requestDigest,
      ...(securityMaterialization ? { securityMaterialization } : {}),
      ...(idempotencyIdentity ? { idempotency: idempotencyIdentity } : {}),
    };
    const intention = {
      tier: devDecision.tier,
      intentSha256: sha256(validatedDevManifest.body.action.intent),
      argumentDigest,
      account: validatedDevManifest.body.target.account,
      resource: validatedDevManifest.body.action.resource,
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      ...(lifecycleMode ? {
        lifecycleDigest: lifecycle.lifecycleDigest,
        lifecycleEffectRole: capabilityBody.effectModel.lifecycleEffectRole,
      } : {}),
      ...(authenticatedAdapterCapabilityBinding ? {
        adapterAdmissionId: authenticatedAdapterCapabilityBinding.admissionId,
        adapterValidationId: authenticatedAdapterCapabilityBinding.validationId,
        adapterAdmissionDigest: authenticatedAdapterAdmissionDigest,
      } : {}),
    };
    const recoveryProjectionRecords = lifecycleMode
      ? [...graphResponseEvidence].map(([, evidence]) => ({
        projection: evidence.body,
        responseSha256: evidence.bodySha256,
        requestDigest: evidence.requestDigest,
        verified: true,
      })) : [];
    const recoveryProjectionReferences = authenticatedAdapterCapabilityBinding
      ? recoveryProjectionRecords.map(privateProjectionReference) : null;
    const privateContinuationContext = authenticatedAdapterCapabilityBinding
      && recoveryProjectionRecords.length > 0
      ? graphPrivateContinuationContext({
        jobId,
        capabilityBody,
        accountBinding: session.accountBinding,
        argumentDigest,
        projectionReferences: recoveryProjectionReferences,
      }) : null;
    const privateContinuationCapsule = privateContinuationContext
      ? sealPrivateContinuationCapsule({
        state: {
          schema: 'apc-private-continuation-state.v1',
          responseProjections: recoveryProjectionRecords,
        },
        context: privateContinuationContext,
        signer: this.signer,
      }) : null;
    const recoveryPayload = {
      schema: lifecycleMode
        ? 'apc-operation-graph-lifecycle-action-recovery.v1'
        : 'apc-operation-graph-action-recovery.v1',
      capability,
      typedArguments: authenticatedAdapterCapabilityBinding
        ? null : JSON.parse(canonicalJson(typedArguments)),
      ...(authenticatedAdapterCapabilityBinding ? { argumentDigest } : {}),
      devDecision,
      intention,
      requestEvidence,
      beforeReadback,
      ...(idempotencyIdentity ? { idempotencyIdentity } : {}),
      ...(lifecycleMode ? {
        verifiedResponseProjections: authenticatedAdapterCapabilityBinding
          ? recoveryProjectionReferences : recoveryProjectionRecords,
      } : {}),
      ...(privateContinuationContext ? {
        privateContinuationContext,
        privateContinuationCapsule,
      } : {}),
      ...(authenticatedAdapterCapabilityBinding ? {
        authenticatedAdapterAdmission: authenticatedAdapterCapabilityBinding,
      } : {}),
      ...(requiresApplicationSecuritySplitJoin({
        applicationSecurityCompilerBinding,
      }) ? { applicationSecuritySplitJoinRequired: true } : {}),
      ...(applicationSecurityCompilerBinding || applicationBrokerLifecyclePhaseBinding ? {
        applicationSecurityPhaseEvidenceRequired: true,
      } : {}),
      ...(applicationBrokerOperationValueFlowBinding ? {
        applicationBrokerOperationValueFlowEvidenceRequired: true,
        applicationBrokerOperationValueFlowAttestationSha256:
          applicationBrokerOperationValueFlowBinding.attestationSha256,
      } : {}),
      ...(applicationPublicSecurityBinding ? {
        applicationSecurityPhaseEvidenceRequired: true,
        applicationPublicSecurityLineageSha256:
          applicationPublicSecurityBinding.lineageSha256,
      } : {}),
    };
    const recoveryPayloadSha256 = this.journal.saveGraphJobRecovery(jobId, recoveryPayload);
    const approvalBinding = {
      schema: 'uwc-approval-binding.v1',
      capabilityId: capability.capabilityId,
      operationId: mutationOperation.id,
      method: mutationRequest.method,
      url: mutationRequest.url,
      headersDigest: requestEvidence.headersDigest,
      bodyDigest: mutationRequest.bodySha256,
      effect: capabilityBody.effectModel.classification,
      sessionScopeId,
      argumentDigest,
      expiresMs,
      devManifestDigest: devDecision.manifestDigest,
      devPolicyDecisionId: devDecision.decisionId,
      devRiskTier: devDecision.tier,
      devIdempotencyIdentityId: idempotencyIdentity?.identityId ?? null,
      graphDigest: graph.graphDigest,
      settlementDigest: settlement.settlementDigest,
      lifecycleDigest: lifecycle?.lifecycleDigest ?? null,
      lifecycleEffectNodeId: effectNodeId,
      recoveryPayloadSha256,
      ...(applicationSecurityCompilerBinding ? {
        applicationSecurityCompilerLineageSha256:
          applicationSecurityCompilerBinding.compilerLineageSha256,
        applicationSecurityErasureProofSha256:
          applicationSecurityCompilerBinding.erasureProof.erasureProofSha256,
      } : {}),
      ...(applicationBrokerOperationValueFlowBinding ? {
        applicationBrokerOperationValueFlowAttestationSha256:
          applicationBrokerOperationValueFlowBinding.attestationSha256,
      } : {}),
      ...(applicationPublicSecurityBinding ? {
        applicationPublicSecurityLineageSha256:
          applicationPublicSecurityBinding.lineageSha256,
      } : {}),
      ...(securityMaterialization ? {
        securityMaterialEpochDigest: securityMaterialization.materialEpochDigest,
        securityMaterializationCommitment:
          securityMaterialization.materializationCommitment,
      } : {}),
      ...(authenticatedAdapterCapabilityBinding ? {
        adapterAdmissionId: authenticatedAdapterCapabilityBinding.admissionId,
        adapterValidationId: authenticatedAdapterCapabilityBinding.validationId,
        adapterAdmissionDigest: authenticatedAdapterAdmissionDigest,
        adapterOwnerGenerationDigest:
          authenticatedAdapterCapabilityBinding.ownerGenerationDigest,
        adapterSessionScopeDigest:
          authenticatedAdapterCapabilityBinding.sessionScopeDigest,
      } : {}),
    };
    const approvalChallenge = sha256(canonicalJson(approvalBinding));
    const status = publicStatus(jobId, capability.capabilityId, 'approval_required', {
      approval: {
        challenge: approvalChallenge,
        expiresMs,
        effect: capabilityBody.effectModel.classification,
        method: mutationRequest.method,
        destinationOrigin: new URL(mutationRequest.url).origin,
        destinationPath: new URL(durableMutationUrl).pathname,
        bodySha256: mutationRequest.bodySha256,
        ...(securityMaterialization ? {
          securityMaterialEpochDigest: securityMaterialization.materialEpochDigest,
          securityMaterializationCommitment:
            securityMaterialization.materializationCommitment,
        } : {}),
      },
      graph: {
        graphDigest: graph.graphDigest,
        settlementDigest: settlement.settlementDigest,
        effectNodeId: settlement.effectNodeId,
        readbackNodeId: settlement.readbackNodeId,
        ...(lifecycleMode ? {
          lifecycleDigest: lifecycle.lifecycleDigest,
          lifecycleEffectRole: capabilityBody.effectModel.lifecycleEffectRole,
          lifecyclePhaseIndex: capabilityBody.lifecyclePhase.index,
        } : {}),
        recoveryPayloadSha256,
      },
      safePrerequisiteRequests: 1 + (session.preflightNetworkRequests ?? 0),
      dev: {
        manifestDigest: devDecision.manifestDigest,
        decisionId: devDecision.decisionId,
        decision: devDecision.decision,
        tier: devDecision.tier,
        beforeReadbackSha256: beforeReadback.responseSha256,
        ...(idempotencyIdentity ? { idempotency: idempotencyIdentity } : {}),
        ...(lifecycleMode ? {
          ...(declaredMode
            ? { freshStateGuardEvaluationDigest: beforeReadback.guardEvaluationDigest
              ?? beforeReadback.evaluationDigest }
            : { generationGuardSha256: beforeReadback.generationValueSha256 }),
          automaticAdvance: false,
        } : {}),
        ...(authenticatedAdapterCapabilityBinding ? {
          authenticatedAdapterAdmission: {
            admissionId: authenticatedAdapterCapabilityBinding.admissionId,
            validationId: authenticatedAdapterCapabilityBinding.validationId,
            bindingDigest: authenticatedAdapterAdmissionDigest,
            preconditionRequestDigest:
              authenticatedAdapterCapabilityBinding.precondition.requestDigest,
            preconditionResponseSha256:
              authenticatedAdapterCapabilityBinding.precondition.responseSha256,
          },
        } : {}),
      },
      dispatched: false,
      ...(applicationBrokerOperationValueFlowBinding ? {
        applicationBrokerOperationValueFlow: {
          attestationSha256:
            applicationBrokerOperationValueFlowBinding.attestationSha256,
          proofSha256: applicationBrokerOperationValueFlowBinding.proofSha256,
          targetRequests: 0,
          dispatchAuthority: false,
        },
      } : {}),
    });
    this.journal.transitionJob(jobId, 'approval_required', status);
    const applicationSecurityActionPreflightExpectation = applicationSecurityCompilerBinding
      ? freezeOwnedJson({
        packageDigest:
          applicationSecurityCompilerBinding.core.lineageProjection.application.packageDigest,
        sessionRef: session.sessionRef,
        sessionScopeId,
        accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
        action: {
          capabilityId: status.capabilityId,
          effect: status.approval.effect,
          method: status.approval.method,
          destinationOrigin: status.approval.destinationOrigin,
          destinationPath: status.approval.destinationPath,
          bodySha256: status.approval.bodySha256,
          securityMaterialEpochDigest:
            status.approval.securityMaterialEpochDigest ?? null,
          securityMaterializationCommitment:
            status.approval.securityMaterializationCommitment ?? null,
          graphDigest: status.graph.graphDigest,
          settlementDigest: status.graph.settlementDigest,
          effectNodeId: status.graph.effectNodeId,
          readbackNodeId: status.graph.readbackNodeId,
          manifestDigest: status.dev.manifestDigest,
          decisionId: status.dev.decisionId,
          tier: status.dev.tier,
          idempotencyIdentityId: status.dev.idempotency?.identityId ?? null,
        },
        approval: {
          challenge: status.approval.challenge,
          expiresMs: status.approval.expiresMs,
        },
        preflightJobId: jobId,
        safePrerequisiteRequests: status.safePrerequisiteRequests,
      }) : null;
    this.jobs.set(jobId, {
      kind: 'graph_effect',
      jobId,
      capability,
      capabilityBody,
      session,
      typedArguments,
      mutationOperation,
      baseMutationRequest,
      mutationRequest,
      validatedDevManifest,
      devDecision,
      idempotencyIdentity,
      graphResponses,
      graphResponseEvidence,
      beforeReadback,
      requestEvidence,
      securityMaterialization,
      intention,
      recoveryPayloadSha256,
      argumentDigest,
      approvalBinding,
      authenticatedAdapterCapabilityBinding,
      authenticatedAdapterAdmissionDigest,
      applicationSecurityCompilerBinding,
      applicationBrokerLifecyclePhaseBinding,
      applicationBrokerOperationValueFlowBinding,
      applicationPublicSecurityBinding,
      applicationSecurityActionPreflightExpectation,
      applicationSecurityJobAttestation: null,
      applicationSecurityPhaseBinding: null,
      applicationSecurityPhaseIntent: null,
      applicationSecurityAttestationState:
        applicationSecurityCompilerBinding || applicationBrokerLifecyclePhaseBinding
          ? 'available' : 'unavailable',
      applicationSecurityJoinState: requiresApplicationSecuritySplitJoin({
        applicationSecurityCompilerBinding,
      }) ? 'awaiting_attestation' : 'unavailable',
      applicationSecurityJoinBinding: null,
      approval: { challenge: approvalChallenge, expiresMs, permit: null, permitDigest: null, used: false },
    });
    return status;
  }

  async attestJobApplicationLifecycleSecurity({ jobId } = {}) {
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    const state = this.jobs.get(jobId);
    if (!state || durable.ownerGeneration !== this.ownerGeneration) {
      throw new VerifiedActionEngineError(
        'job_owner_stale',
        'lifecycle D1 security attestation requires the current in-memory job owner',
      );
    }
    const binding = state.applicationBrokerLifecyclePhaseBinding;
    if (durable.phase !== 'approval_required' || state.kind !== 'graph_effect'
      || !binding || state.applicationSecurityCompilerBinding !== null
      || state.approval.permit !== null || state.approval.used !== false
      || !state.mutationRequest
      || typeof state.session.attestApplicationSecurityMaterializationEvidence
        !== 'function') {
      throw new VerifiedActionEngineError(
        'job_application_lifecycle_security_phase_invalid',
        'lifecycle D1 attestation requires one unapproved direct broker phase job',
      );
    }
    if (state.applicationSecurityAttestationState !== 'available') {
      throw new VerifiedActionEngineError(
        state.applicationSecurityAttestationState === 'pending'
          ? 'job_application_security_attestation_pending'
          : state.applicationSecurityAttestationState === 'attested'
            ? 'job_application_security_attestation_replay_refused'
            : 'job_application_security_attestation_consumed',
        'lifecycle D1 security attestation is pending or its one-shot slot is consumed',
      );
    }
    state.applicationSecurityAttestationState = 'pending';
    try {
      let brokerEvidence;
      try {
        brokerEvidence = await state.session
          .attestApplicationSecurityMaterializationEvidence({
            ...state.mutationRequest,
            erasedRequestSha256: binding.erasureProof.erasedRequestSha256,
            publicHeaderProofs: [],
          });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'job_application_lifecycle_security_broker_attestation_failed',
          `lifecycle D1 live broker attestation failed: ${error.message}`,
        );
      }
      const currentDurable = this.journal.readJob(jobId);
      if (this.jobs.get(jobId) !== state
        || currentDurable?.ownerGeneration !== this.ownerGeneration
        || currentDurable.phase !== 'approval_required'
        || state.approval.permit !== null || state.approval.used !== false
        || state.applicationSecurityAttestationState !== 'pending'
        || this.now() > state.approval.expiresMs) {
        throw new VerifiedActionEngineError(
          'job_application_security_state_changed',
          'lifecycle D1 job ownership, phase, approval, or lifetime changed during attestation',
        );
      }
      let artifact;
      try {
        artifact = compileApplicationBrokerLifecycleJobAttestation({
          jobId,
          sessionScopeId: state.session.sessionScopeId,
          accountBinding: state.session.accountBinding,
          operationValueFlowAttestation: binding.artifact,
          brokerEvidence,
          request: state.mutationRequest,
          signer: this.signer,
          nowMs: this.now(),
        });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'job_application_lifecycle_security_attestation_invalid',
          `lifecycle D1 job attestation compilation failed: ${error.message}`,
        );
      }
      state.applicationSecurityJobAttestation = freezeOwnedJson(artifact);
      state.applicationSecurityPhaseBinding = freezeOwnedJson({
        schema: 'apc-application-security-phase-binding-reference.v1',
        jobAttestationSha256: artifact.jobAttestationSha256,
        bindingReceiptSha256: brokerEvidence.bindingReceipt.bindingReceiptSha256,
        recipeSetSha256: sha256(canonicalJson(brokerEvidence.bindingReceipt.recipes)),
        materializationCommitmentSha256: null,
      });
      state.applicationSecurityAttestationState = 'attested';
      return cloneOwnedJson(state.applicationSecurityJobAttestation);
    } catch (error) {
      if (state.applicationSecurityAttestationState === 'pending') {
        state.applicationSecurityAttestationState = 'consumed_failed';
      }
      throw error;
    }
  }

  async attestJobApplicationSecurity({ jobId, erasureProof } = {}) {
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    const state = this.jobs.get(jobId);
    if (!state || durable.ownerGeneration !== this.ownerGeneration) {
      throw new VerifiedActionEngineError(
        'job_owner_stale',
        'D1 application security attestation requires the current in-memory job owner',
      );
    }
    if (state.kind === 'graph_effect' && !state.applicationSecurityCompilerBinding) {
      throw new VerifiedActionEngineError(
        'job_application_security_compiler_lineage_unavailable',
        'D1 application security attestation requires preflight-replayed compiler lineage',
      );
    }
    if (durable.phase !== 'approval_required' || state.kind !== 'graph_effect'
      || state.approval.permit !== null || state.approval.used !== false
      || !state.baseMutationRequest || !state.mutationRequest
      || !state.idempotencyIdentity
      || typeof state.session.attestApplicationSecurityMaterializationEvidence !== 'function') {
      throw new VerifiedActionEngineError(
        'job_application_security_phase_invalid',
        'D1 application security attestation requires one unapproved provider action job',
      );
    }
    const erased = state.applicationSecurityCompilerBinding.erasureProof;
    if (erasureProof !== undefined && erasureProof !== null
      && canonicalJson(erasureProof) !== canonicalJson(erased)) {
      throw new VerifiedActionEngineError(
        'job_application_security_erasure_substitution_refused',
        'D1 engine accepts only its immutable preflight-replayed erasure proof',
      );
    }
    const { erasureProofSha256, ...erasureCore } = erased ?? {};
    const d1a = erased?.schema === 'apc-application-security-erasure-proof.v1';
    const d1b = erased?.schema === 'apc-application-security-erasure-proof.v2';
    if (!(d1a || d1b)
      || erased.status !== 'authority_erasure_reconciled'
      || !SHA256_HEX.test(erasureProofSha256 ?? '')
      || sha256(canonicalJson(erasureCore)) !== erasureProofSha256
      || !Array.isArray(erased.authoritySlots) || erased.authoritySlots.length < 1
      || d1a && erased.authorityHeaderNames?.includes('cookie')
      || d1b && (erased.securityTransportMode !== 'ambient_cookie'
        || !SHA256_HEX.test(erased.ambientTransportProofSha256 ?? '')
        || !erased.authorityHeaderNames?.includes('cookie'))
      || erased.invocationArgumentsSha256 !== state.argumentDigest) {
      throw new VerifiedActionEngineError(
        'job_application_security_erasure_invalid',
        'D1 erasure proof envelope or digest is invalid',
      );
    }
    const base = state.baseMutationRequest;
    const execution = state.mutationRequest;
    const augmentation = state.idempotencyIdentity;
    const headerName = augmentation.fieldName;
    const headerValue = execution.headers?.[headerName];
    const expectedHeaders = { ...base.headers, [headerName]: headerValue };
    if (augmentation.mechanism !== 'provider_key' || augmentation.placement !== 'header'
      || headerName !== 'idempotency-key' || typeof headerValue !== 'string'
      || !SHA256_HEX.test(augmentation.keyDigest ?? '')
      || sha256(headerValue) !== augmentation.keyDigest
      || canonicalJson(execution.headers) !== canonicalJson(expectedHeaders)
      || execution.method !== base.method || execution.url !== base.url
      || execution.bodySha256 !== base.bodySha256 || execution.bodyBytes !== base.bodyBytes
      || execution.operationId !== base.operationId) {
      throw new VerifiedActionEngineError(
        'job_application_security_augmentation_mismatch',
        'D1 execution request is not the exact proved provider-idempotency augmentation',
      );
    }
    const publicHeaderProofs = [{
      kind: 'provider_idempotency_header',
      headerName,
      valueSha256: augmentation.keyDigest,
    }];
    let baseProfile;
    let executionProfile;
    try {
      baseProfile = compileApplicationSecurityErasedRequestProfile({
        method: base.method,
        url: base.url,
        headers: base.headers,
        bodySha256: base.bodySha256,
        bodyBytes: base.bodyBytes,
        authoritySlots: erased.authoritySlots,
        mode: 'public',
      });
      executionProfile = compileApplicationSecurityErasedRequestProfile({
        method: execution.method,
        url: execution.url,
        headers: execution.headers,
        bodySha256: execution.bodySha256,
        bodyBytes: execution.bodyBytes,
        authoritySlots: erased.authoritySlots,
        publicHeaderProofs,
        mode: 'public',
      });
    } catch (error) {
      throw new VerifiedActionEngineError(
        error.code ?? 'job_application_security_request_invalid',
        `D1 engine request profile is invalid: ${error.message}`,
      );
    }
    if (erased.nodeId !== base.operationId || erased.method !== base.method
      || erased.targetUrlSha256 !== baseProfile.targetUrlSha256
      || erased.publicHeadersSha256 !== baseProfile.publicHeadersSha256
      || erased.bodySha256 !== base.bodySha256 || erased.bodyBytes !== base.bodyBytes
      || erased.requestDigest !== base.requestDigest
      || erased.erasedRequestSha256 !== baseProfile.erasedRequestSha256) {
      throw new VerifiedActionEngineError(
        'job_application_security_base_request_mismatch',
        'D1 erasure proof differs from the engine-held pre-augmentation graph request',
      );
    }
    if (state.applicationSecurityAttestationState !== 'available') {
      throw new VerifiedActionEngineError(
        state.applicationSecurityAttestationState === 'unavailable'
          ? 'job_application_security_compiler_lineage_unavailable'
          : state.applicationSecurityAttestationState === 'pending'
          ? 'job_application_security_attestation_pending'
          : state.applicationSecurityAttestationState === 'attested'
            ? 'job_application_security_attestation_replay_refused'
            : 'job_application_security_attestation_consumed',
        'D1 application security attestation is pending or its one-shot slot is consumed',
      );
    }
    state.applicationSecurityAttestationState = 'pending';
    try {
      let brokerEvidence;
      try {
        brokerEvidence = await state.session.attestApplicationSecurityMaterializationEvidence({
          ...execution,
          erasedRequestSha256: executionProfile.erasedRequestSha256,
          publicHeaderProofs,
        });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'job_application_security_broker_attestation_failed',
          `D1 live broker attestation failed: ${error.message}`,
        );
      }
      const currentDurable = this.journal.readJob(jobId);
      if (this.jobs.get(jobId) !== state
        || currentDurable?.ownerGeneration !== this.ownerGeneration
        || currentDurable.phase !== 'approval_required'
        || state.approval.permit !== null || state.approval.used !== false
        || state.applicationSecurityAttestationState !== 'pending'
        || this.now() > state.approval.expiresMs) {
        throw new VerifiedActionEngineError(
          'job_application_security_state_changed',
          'D1 job ownership, phase, approval, or lifetime changed during private attestation',
        );
      }
      const expectedBrokerEvidenceSchema = d1b
        ? 'apc-application-security-bound-materialization-evidence.v2'
        : 'apc-application-security-bound-materialization-evidence.v1';
      if (brokerEvidence?.schema !== expectedBrokerEvidenceSchema
        || canonicalJson(Object.keys(brokerEvidence ?? {}).sort()) !== canonicalJson([
          'authorityValuesPresent', 'bindingReceipt', 'candidateId',
          'destinationTransportWitness', 'dispatchAuthority',
          'materializationAttestation', 'mutationDispatches', 'nodeId', 'schema',
          'securityPreflight', 'targetRequests',
          ...(d1b ? ['ambientTransportProofSha256', 'securityTransportMode'] : []),
        ].sort())
        || brokerEvidence.nodeId !== base.operationId
        || brokerEvidence.candidateId !== erased.candidateId
        || brokerEvidence.bindingReceipt?.schema !== (d1b
          ? 'apc-application-security-binding-receipt.v2'
          : 'apc-application-security-binding-receipt.v1')
        || brokerEvidence.securityPreflight?.schema !== (d1b
          ? 'apc-application-security-preflight.v2'
          : 'apc-application-security-preflight.v1')
        || d1b && (brokerEvidence.securityTransportMode !== 'ambient_cookie'
          || brokerEvidence.ambientTransportProofSha256
            !== erased.ambientTransportProofSha256
          || brokerEvidence.bindingReceipt.ambientTransportProofSha256
            !== erased.ambientTransportProofSha256
          || brokerEvidence.securityPreflight.ambientTransportProofSha256
            !== erased.ambientTransportProofSha256)
        || brokerEvidence.targetRequests !== 0 || brokerEvidence.mutationDispatches !== 0
        || brokerEvidence.authorityValuesPresent !== false
        || brokerEvidence.dispatchAuthority !== false) {
        throw new VerifiedActionEngineError(
          'job_application_security_broker_evidence_invalid',
          'D1 broker returned detached or authoritative materialization evidence',
        );
      }
      const executionTarget = new URL(execution.url);
      const core = {
        schema: d1b
          ? 'apc-application-security-job-attestation.v2'
          : 'apc-application-security-job-attestation.v1',
        status: 'approval_waiting_security_attested',
        ...(d1b ? {
          securityTransportMode: erased.securityTransportMode,
          ambientTransportProofSha256: erased.ambientTransportProofSha256,
        } : {}),
        jobId,
        sessionScopeId: state.session.sessionScopeId,
        accountBindingSha256: sha256(canonicalJson(state.session.accountBinding)),
        compilerLineageSha256:
          state.applicationSecurityCompilerBinding.compilerLineageSha256,
        erasureProofSha256,
        baseRequest: {
          nodeId: base.operationId,
          method: base.method,
          targetUrlSha256: baseProfile.targetUrlSha256,
          publicHeadersSha256: baseProfile.publicHeadersSha256,
          bodySha256: base.bodySha256,
          bodyBytes: base.bodyBytes,
          requestDigest: base.requestDigest,
          erasedRequestSha256: baseProfile.erasedRequestSha256,
        },
        executionRequest: {
          method: execution.method,
          targetOrigin: executionTarget.origin,
          targetPath: executionTarget.pathname,
          queryPresent: executionTarget.search !== '',
          targetUrlSha256: executionProfile.targetUrlSha256,
          publicHeadersSha256: executionProfile.publicHeadersSha256,
          bodySha256: execution.bodySha256,
          bodyBytes: execution.bodyBytes,
          requestDigest: execution.requestDigest,
          erasedRequestSha256: executionProfile.erasedRequestSha256,
        },
        publicAugmentation: {
          kind: 'provider_idempotency_header',
          headerName,
          headerValueSha256: augmentation.keyDigest,
          idempotencyIdentityId: augmentation.identityId,
        },
        bindingReceipt: brokerEvidence.bindingReceipt,
        securityPreflight: brokerEvidence.securityPreflight,
        materializationAttestation: brokerEvidence.materializationAttestation,
        destinationTransportWitness: brokerEvidence.destinationTransportWitness,
        brokerAttestationObtainedDirectly: true,
        securityMaterializationCompared: true,
        targetRequests: 0,
        mutationDispatches: 0,
        authorityValuesPresent: false,
        dispatchAuthority: false,
      };
      const artifact = {
        schema: d1b
          ? 'apc-application-security-job-attestation-envelope.v2'
          : 'apc-application-security-job-attestation-envelope.v1',
        status: 'approval_waiting_security_attested',
        envelope: signCanonicalJsonDsse({
          payloadType: d1b
            ? APPLICATION_SECURITY_D1B_JOB_ATTESTATION_PAYLOAD_TYPE
            : APPLICATION_SECURITY_JOB_ATTESTATION_PAYLOAD_TYPE,
          value: core,
          signer: this.signer,
        }),
        jobAttestationSha256: sha256(canonicalJson(core)),
        targetRequests: 0,
        mutationDispatches: 0,
        authorityValuesPresent: false,
        dispatchAuthority: false,
      };
      state.applicationSecurityJobAttestation = freezeOwnedJson(artifact);
      state.applicationSecurityPhaseBinding = freezeOwnedJson({
        schema: 'apc-application-security-phase-binding-reference.v1',
        jobAttestationSha256: artifact.jobAttestationSha256,
        bindingReceiptSha256: brokerEvidence.bindingReceipt.bindingReceiptSha256,
        recipeSetSha256: sha256(canonicalJson(brokerEvidence.bindingReceipt.recipes)),
        materializationCommitmentSha256: state.securityMaterialization
          ? sha256(canonicalJson(state.securityMaterialization)) : null,
      });
      state.applicationSecurityAttestationState = 'attested';
      if (requiresApplicationSecuritySplitJoin(state)) {
        state.applicationSecurityJoinState = 'awaiting_join';
      }
      return cloneOwnedJson(state.applicationSecurityJobAttestation);
    } catch (error) {
      if (state.applicationSecurityAttestationState === 'pending') {
        state.applicationSecurityAttestationState = 'consumed_failed';
        if (requiresApplicationSecuritySplitJoin(state)) {
          state.applicationSecurityJoinState = 'consumed_failed';
        }
      }
      throw error;
    }
  }

  async bindJobApplicationSecuritySplitJoin({ jobId, join } = {}) {
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    const state = this.jobs.get(jobId);
    if (!state || durable.ownerGeneration !== this.ownerGeneration) {
      throw new VerifiedActionEngineError(
        'job_owner_stale',
        'D1b aggregate security join requires the current in-memory job owner',
      );
    }
    if (!requiresApplicationSecuritySplitJoin(state)) {
      throw new VerifiedActionEngineError(
        'job_application_security_split_join_unavailable',
        'aggregate security join binding is available only for a D1b ambient-cookie job',
      );
    }
    if (durable.phase !== 'approval_required' || state.kind !== 'graph_effect'
      || state.approval.permit !== null || state.approval.used !== false
      || state.applicationSecurityAttestationState !== 'attested'
      || !state.applicationSecurityJobAttestation) {
      throw new VerifiedActionEngineError(
        'job_application_security_split_join_phase_invalid',
        'D1b aggregate security join requires one attested, unapproved provider action job',
      );
    }
    if (state.applicationSecurityJoinState !== 'awaiting_join') {
      throw new VerifiedActionEngineError(
        state.applicationSecurityJoinState === 'pending'
          ? 'job_application_security_split_join_pending'
          : state.applicationSecurityJoinState === 'bound'
            ? 'job_application_security_split_join_replay_refused'
            : 'job_application_security_split_join_consumed',
        'D1b aggregate security join is pending or its one-shot slot is consumed',
      );
    }
    state.applicationSecurityJoinState = 'pending';
    try {
      let validated;
      try {
        const { validateApplicationSecuritySplitMaterializationJoin } = await import(
          './application-security-split-join.mjs'
        );
        validated = validateApplicationSecuritySplitMaterializationJoin(join, {
          trustedKeyIds: [this.signer.keyId],
          trustedActionPreflightKeyIds: [this.signer.keyId],
          trustedJobAttestationKeyIds: [this.signer.keyId],
          trustedCompilerLineageKeyIds: [this.signer.keyId],
          nowMs: this.now(),
        });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'job_application_security_split_join_invalid',
          `D1b aggregate security join validation failed: ${error.message}`,
        );
      }
      const currentDurable = this.journal.readJob(jobId);
      if (this.jobs.get(jobId) !== state
        || currentDurable?.ownerGeneration !== this.ownerGeneration
        || currentDurable.phase !== 'approval_required'
        || state.approval.permit !== null || state.approval.used !== false
        || state.applicationSecurityAttestationState !== 'attested'
        || state.applicationSecurityJoinState !== 'pending'
        || this.now() > state.approval.expiresMs) {
        throw new VerifiedActionEngineError(
          'job_application_security_state_changed',
          'D1b job ownership, phase, approval, or lifetime changed during aggregate validation',
        );
      }
      const predicate = validated.predicate;
      const evidence = predicate?.evidence;
      const bindings = predicate?.bindings;
      const action = evidence?.actionPreflight;
      const sessionBinding = evidence?.sessionBinding;
      const expected = state.applicationSecurityActionPreflightExpectation;
      if (validated.schema !== 'apc-application-security-split-materialization-join.v2'
        || predicate.schema
          !== 'apc-application-security-split-materialization-predicate.v2'
        || validated.signerKeyId !== this.signer.keyId
        || evidence?.compilerLineage?.schema
          !== 'apc-application-security-compiler-lineage-envelope.v2'
        || evidence?.jobAttestation?.schema
          !== 'apc-application-security-job-attestation-envelope.v2'
        || canonicalJson(evidence.compilerLineage)
          !== canonicalJson(state.applicationSecurityCompilerBinding.artifact)
        || canonicalJson(evidence.erasureProof)
          !== canonicalJson(state.applicationSecurityCompilerBinding.erasureProof)
        || canonicalJson(evidence.jobAttestation)
          !== canonicalJson(state.applicationSecurityJobAttestation)
        || action?.packageDigest !== expected.packageDigest
        || action?.sessionRef !== expected.sessionRef
        || action?.sessionScopeId !== expected.sessionScopeId
        || action?.preflightJobId !== expected.preflightJobId
        || action?.safePrerequisiteRequests !== expected.safePrerequisiteRequests
        || canonicalJson(action?.action) !== canonicalJson(expected.action)
        || canonicalJson(action?.approval) !== canonicalJson(expected.approval)
        || canonicalJson(action?.sessionBinding) !== canonicalJson(sessionBinding)
        || sessionBinding?.sessionScopeId !== expected.sessionScopeId
        || sessionBinding?.accountBindingSha256 !== expected.accountBindingSha256
        || bindings?.packageDigest !== expected.packageDigest
        || bindings?.graphDigest !== state.capabilityBody.operationGraph.graphDigest
        || bindings?.settlementDigest !== state.capabilityBody.settlementPlan.settlementDigest
        || bindings?.compilerLineageSha256
          !== state.applicationSecurityCompilerBinding.compilerLineageSha256
        || bindings?.actionPreflightDigest !== action.preflightDigest
        || bindings?.jobAttestationSha256
          !== state.applicationSecurityJobAttestation.jobAttestationSha256
        || bindings?.sessionBindingDigest !== sessionBinding.bindingDigest
        || bindings?.requestDigest !== state.baseMutationRequest.requestDigest
        || bindings?.executionRequestDigest !== state.mutationRequest.requestDigest
        || bindings?.ambientTransportProofSha256
          !== state.applicationSecurityCompilerBinding.erasureProof
            .ambientTransportProofSha256) {
        throw new VerifiedActionEngineError(
          'job_application_security_split_join_mismatch',
          'D1b aggregate security join is detached from the exact live engine job state',
        );
      }
      const binding = freezeOwnedJson({
        schema: 'apc-application-security-split-join-binding.v1',
        status: 'bound',
        jobId,
        joinSha256: validated.joinSha256,
        signerKeyId: validated.signerKeyId,
        createdAtMs: predicate.createdAtMs,
        expiresAtMs: predicate.expiresAtMs,
        compilerLineageSha256: bindings.compilerLineageSha256,
        erasureProofSha256: evidence.erasureProof.erasureProofSha256,
        actionPreflightDigest: bindings.actionPreflightDigest,
        jobAttestationSha256: bindings.jobAttestationSha256,
        sessionBindingDigest: bindings.sessionBindingDigest,
        requestDigest: bindings.requestDigest,
        executionRequestDigest: bindings.executionRequestDigest,
        ambientTransportProofSha256: bindings.ambientTransportProofSha256,
      });
      state.applicationSecurityJoinBinding = binding;
      state.applicationSecurityJoinState = 'bound';
      return cloneOwnedJson(binding);
    } catch (error) {
      if (state.applicationSecurityJoinState === 'pending') {
        state.applicationSecurityJoinState = 'consumed_failed';
      }
      throw error;
    }
  }

  approveJob({
    jobId,
    challenge,
    yes = false,
    authenticatedAdapterExecutionId = null,
    humanGrant = null,
    displaySha256 = null,
  } = {}) {
    if (this.#isSourceJob(jobId)) return this.#sourceRuntime().approve({jobId,challenge,yes,humanGrant});
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    if (TERMINAL_PHASES.has(durable.phase)) return durable.publicState;
    const state = this.jobs.get(jobId);
    if (!state || durable.ownerGeneration !== this.ownerGeneration) return this.#settleLostOwner(durable);
    if (new Set(['pending', 'consumed_failed'])
      .has(state.applicationSecurityAttestationState)) {
      const pending = state.applicationSecurityAttestationState === 'pending';
      throw new VerifiedActionEngineError(
        pending
          ? 'job_application_security_attestation_pending'
          : 'job_application_security_attestation_consumed',
        pending
          ? 'approval cannot overtake a pending D1 private security attestation'
          : 'approval cannot follow a failed D1 private security attestation',
      );
    }
    if ((state.applicationSecurityCompilerBinding
      || state.applicationBrokerLifecyclePhaseBinding)
      && state.applicationSecurityAttestationState !== 'attested') {
      throw new VerifiedActionEngineError(
        'job_application_security_attestation_required',
        'application-security approval requires the exact live signed D1 job attestation first',
      );
    }
    const applicationSecurityJoinBinding = requiresApplicationSecuritySplitJoin(state)
      ? checkedApplicationSecuritySplitJoinBinding(state, {
        nowMs: this.now(),
        action: 'approval',
      }) : null;
    if (durable.phase !== 'approval_required') throw new VerifiedActionEngineError('job_phase_invalid', 'job is not waiting for approval');
    if (state.authenticatedAdapterCapabilityBinding && !this.allowAuthenticatedAdapterDispatch) {
      const dispatch = authenticatedAdapterExecutionId === null
        ? null : this.journal.readAdapterSessionDispatchAuthorization(
          authenticatedAdapterExecutionId,
        );
      const continuation = state.authenticatedAdapterCapabilityBinding.schema
        === 'apc-authenticated-declared-adapter-continuation-binding.v1';
      const action = state.authenticatedAdapterCapabilityBinding.schema
        === 'apc-authenticated-action-adapter-capability-binding.v1';
      const exactKind = continuation ? 'continuation' : action ? 'action' : 'first_edge';
      const exactIdentity = continuation
        ? dispatch?.continuationId
          === state.authenticatedAdapterCapabilityBinding.continuationId
        : dispatch?.admissionId
          === state.authenticatedAdapterCapabilityBinding.admissionId;
      if (!dispatch || dispatch.kind !== exactKind || dispatch.phase !== 'authorized'
        || !exactIdentity
        || dispatch.admissionId !== state.authenticatedAdapterCapabilityBinding.admissionId
        || dispatch.childJobId !== jobId
        || dispatch.capabilityId !== durable.capabilityId
        || dispatch.approvalChallenge !== challenge) {
        throw new VerifiedActionEngineError(
          'authenticated_adapter_dispatch_not_enabled',
          'authenticated adapter dispatch requires its exact durable one-use phase authorization',
        );
      }
    }
    if (yes !== true) throw new VerifiedActionEngineError('approval_confirmation_required', 'approval requires explicit confirmation');
    if (this.now() > state.approval.expiresMs) {
      const expired = publicStatus(jobId, state.capability.capabilityId, 'expired', { dispatched: false });
      this.journal.transitionJob(jobId, 'expired', expired);
      return expired;
    }
    if (challenge !== state.approval.challenge) throw new VerifiedActionEngineError('approval_challenge_mismatch', 'approval challenge does not match the materialized operation');
    if (requiresRequestHumanApproval(state)) {
      const adapterGrant = authenticatedAdapterExecutionId !== null ? state.approval.relayAdapterGrant : null;
      const selectedGrant = adapterGrant?.humanGrant ?? humanGrant;
      const selectedDigest = adapterGrant?.displaySha256 ?? displaySha256;
      const currentDigest = this.#legacyRequestDisplay(state).displaySha256;
      if (selectedDigest !== currentDigest || !consumeRequestApprovalGrant(selectedGrant, currentDigest)) {
        throw new VerifiedActionEngineError('request_human_approval_required', 'this write needs a current Relay grant');
      }
      delete state.approval.relayAdapterGrant;
      state.approval.displaySha256 = currentDigest;
    }
    state.approval.permit = randomBytes(32);
    state.approval.permitDigest = sha256(state.approval.permit);
    const phaseApprovalEvidence = applicationSecurityApprovalEvidence(state);
    const status = publicStatus(jobId, state.capability.capabilityId, 'approved', {
      approvalChallenge: challenge,
      ...(phaseApprovalEvidence ? {
        applicationSecurityPhaseApproval: phaseApprovalEvidence,
      } : {}),
      ...(phaseApprovalEvidence?.applicationSecurityJoinSha256 ? {
        applicationSecurityJoinSha256:
          phaseApprovalEvidence.applicationSecurityJoinSha256,
      } : {}),
      dispatched: false,
    });
    this.journal.transitionJob(jobId, 'approved', status);
    return status;
  }

  reattachAuthenticatedRecoveryArguments({ jobId, arguments: values } = {}) {
    const durable = this.journal.readJob(jobId);
    const recovery = durable ? this.journal.readGraphJobRecovery(jobId) : null;
    if (!durable || !recovery) {
      throw new VerifiedActionEngineError('job_not_found', 'authenticated recovery job does not exist');
    }
    if (!new Set(['dispatch_intent_durable', 'dispatching', 'verifying']).has(durable.phase)
      || recovery.payload?.typedArguments !== null
      || !recovery.payload?.authenticatedAdapterAdmission
      || !SHA256_HEX.test(recovery.payload?.argumentDigest ?? '')) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_recovery_not_allowed',
        'private arguments can be reattached only for authenticated post-intent readback recovery',
      );
    }
    let checked;
    try {
      checked = JSON.parse(canonicalJson(values, { maxBytes: 64 * 1024 }));
    } catch {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_recovery_arguments_invalid',
        'authenticated recovery arguments are invalid',
      );
    }
    if (!checked || typeof checked !== 'object' || Array.isArray(checked)
      || sha256(canonicalJson(checked)) !== recovery.payload.argumentDigest
      || recovery.payload.authenticatedAdapterAdmission.argumentDigest
        !== recovery.payload.argumentDigest) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_recovery_arguments_mismatch',
        'private recovery arguments do not match the signed authenticated admission',
      );
    }
    const unverifiedCapabilityBody = recovery.payload.capability?.body;
    if (unverifiedCapabilityBody?.lifecyclePlan
      && Array.isArray(recovery.payload.verifiedResponseProjections)
      && recovery.payload.verifiedResponseProjections.length > 0) {
      const declared = unverifiedCapabilityBody.lifecyclePlan.schema
        === 'apc-operation-graph-declared-lifecycle.v1';
      const capabilityBody = declared
        ? validateOperationGraphDeclaredLifecycleEffectCapability(recovery.payload.capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: this.sessions.get(durable.sessionScopeId)?.origin,
          sessionScopeId: durable.sessionScopeId,
          accountBinding: this.sessions.get(durable.sessionScopeId)?.accountBinding,
        })
        : validateOperationGraphLifecycleEffectCapability(recovery.payload.capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: this.sessions.get(durable.sessionScopeId)?.origin,
          sessionScopeId: durable.sessionScopeId,
          accountBinding: this.sessions.get(durable.sessionScopeId)?.accountBinding,
        });
      openGraphPrivateContinuation({
        payload: recovery.payload,
        capabilityBody,
        accountBinding: this.sessions.get(durable.sessionScopeId)?.accountBinding,
        argumentDigest: recovery.payload.argumentDigest,
        jobId,
        signer: this.signer,
      });
    }
    this.privateRecoveryArguments.set(jobId, checked);
    return {
      schema: 'apc-authenticated-adapter-recovery-attachment.v1',
      jobId,
      argumentDigest: recovery.payload.argumentDigest,
      authority: 'readback_only_after_durable_intent',
      dispatched: false,
    };
  }

  consumeAuthenticatedVerifiedResponseProjection(jobId) {
    const durable = this.journal.readJob(jobId);
    const projection = this.privateVerifiedResponseProjections.get(jobId);
    if (!durable || durable.phase !== 'verified' || !projection) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_projection_unavailable',
        'authenticated verified projection is unavailable from the live owner',
      );
    }
    const durableProjection = durable.publicState?.verifiedResponseProjection;
    if (durableProjection?.schema !== 'apc-private-response-projection-reference.v1'
      || durableProjection.projectionDigest !== sha256(canonicalJson(projection))) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_projection_mismatch',
        'authenticated private projection is detached from durable evidence',
      );
    }
    this.privateVerifiedResponseProjections.delete(jobId);
    return JSON.parse(canonicalJson(projection));
  }

  async resumeJob(jobId) {
    if (this.#isSourceJob(jobId)) return this.#sourceRuntime().resume(jobId);
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    if (TERMINAL_PHASES.has(durable.phase)) return durable.publicState;
    const state = this.jobs.get(jobId);
    const graphRecovery = this.journal.readGraphJobRecovery(jobId);
    const recoveryAttempt = graphRecovery
      ? readGraphRecoveryAttempt(this.journal, durable) : null;
    if (graphRecovery && isGraphRecoveryWindow(durable, recoveryAttempt)) {
      return this.#recoverGraphJob(durable, graphRecovery, state);
    }
    if (!state || durable.ownerGeneration !== this.ownerGeneration) return this.#settleLostOwner(durable);
    if (new Set(['pending', 'consumed_failed'])
      .has(state.applicationSecurityAttestationState)) {
      const pending = state.applicationSecurityAttestationState === 'pending';
      throw new VerifiedActionEngineError(
        pending
          ? 'job_application_security_attestation_pending'
          : 'job_application_security_attestation_consumed',
        pending
          ? 'dispatch cannot overtake a pending D1 private security attestation'
          : 'dispatch cannot follow a failed D1 private security attestation',
      );
    }
    if ((state.applicationSecurityCompilerBinding
      || state.applicationBrokerLifecyclePhaseBinding)
      && state.applicationSecurityAttestationState !== 'attested') {
      throw new VerifiedActionEngineError(
        'job_application_security_attestation_required',
        'application-security dispatch requires the exact live signed D1 job attestation first',
      );
    }
    const applicationSecurityJoinBinding = requiresApplicationSecuritySplitJoin(state)
      ? checkedApplicationSecuritySplitJoinBinding(state, {
        nowMs: this.now(),
        action: 'dispatch',
        allowConsumed: new Set(['dispatch_intent_durable', 'dispatching', 'verifying'])
          .has(durable.phase),
        durableJoinSha256: durable.publicState?.applicationSecurityJoinSha256 ?? null,
      }) : null;
    if (state.kind === 'graph_effect' && durable.phase === 'verifying') {
      const binding = this.journal.readSettlementBindingForJob(jobId);
      if (!binding) throw new VerifiedActionEngineError('graph_recovery_binding_missing', 'graph verification lacks its durable effect binding');
      return this.#settleGraphEffect({ durable, state, binding, mutationEvidence: durable.publicState.mutation });
    }
    if (durable.phase !== 'approved' || !state.approval.permit || state.approval.used) {
      throw new VerifiedActionEngineError('job_phase_invalid', 'job does not hold an unused approval permit');
    }
    if (this.now() > state.approval.expiresMs) {
      const expired = publicStatus(jobId, state.capability.capabilityId, 'expired', { dispatched: false });
      this.journal.transitionJob(jobId, 'expired', expired);
      return expired;
    }
    if (requiresRequestHumanApproval(state) && state.approval.displaySha256
      && state.approval.displaySha256 !== this.#legacyRequestDisplay(state).displaySha256) {
      throw new VerifiedActionEngineError('request_approval_changed', 'approved request bytes changed before dispatch');
    }
    if (state.kind === 'graph_effect') return this.#resumeGraphJob(durable, state);

    // Reject deterministic transport errors before consuming approval or recording
    // an attempted effect. Dispatch still revalidates; post-dispatch uncertainty
    // must continue through independent settlement without automatic replay.
    state.session.validateDispatchRequest?.(state.mutationRequest);

    const effectKey = sha256(canonicalJson({
      capabilityId: state.capability.capabilityId,
      operationId: state.mutationOperation.id,
      argumentDigest: state.argumentDigest,
      sessionScopeId: state.capabilityBody.sessionScopeId,
      devPolicyDecisionId: state.devDecision?.decisionId ?? null,
      devIdempotencyIdentityId: state.idempotencyIdentity?.identityId ?? null,
      ...(applicationSecurityJoinBinding ? {
        applicationSecurityJoinSha256: applicationSecurityJoinBinding.joinSha256,
      } : {}),
    }));
    const attemptId = this.journal.start('settlement', 'planned', state.mutationRequest.requestDigest);
    this.journal.transition(attemptId, 'approved', {
      jobId,
      approvalSha256: state.approval.permitDigest,
      ...(applicationSecurityJoinBinding ? {
        applicationSecurityJoinSha256: applicationSecurityJoinBinding.joinSha256,
      } : {}),
    });
    this.journal.bindSettlement(attemptId, {
      jobId,
      capabilityId: state.capability.capabilityId,
      operationId: state.mutationOperation.id,
      effectKey,
      resolvedRequestSha256: state.mutationRequest.requestDigest,
      approvalSha256: state.approval.permitDigest,
      sessionScopeId: state.capabilityBody.sessionScopeId,
    });
    this.journal.transition(attemptId, 'dispatch_intent_durable', {
      jobId,
      effectKey,
      requestSha256: state.mutationRequest.requestDigest,
      ...(applicationSecurityJoinBinding ? {
        applicationSecurityJoinSha256: applicationSecurityJoinBinding.joinSha256,
      } : {}),
    });
    this.journal.transitionJob(jobId, 'dispatch_intent_durable', publicStatus(jobId, state.capability.capabilityId, 'dispatch_intent_durable', {
      attemptId,
      effectKey,
      requestDigest: state.mutationRequest.requestDigest,
      ...(applicationSecurityJoinBinding ? {
        applicationSecurityJoinSha256: applicationSecurityJoinBinding.joinSha256,
      } : {}),
      dispatched: false,
    }));
    state.approval.used = true;
    state.approval.permit.fill(0);
    state.approval.permit = null;
    this.journal.transition(attemptId, 'dispatching', { jobId });
    this.journal.transitionJob(jobId, 'dispatching', publicStatus(jobId, state.capability.capabilityId, 'dispatching', {
      attemptId,
      effectKey,
      requestDigest: state.mutationRequest.requestDigest,
      dispatched: true,
    }));

    let mutationEvidence;
    try {
      const response = await state.session.dispatch(state.mutationRequest);
      mutationEvidence = {
        transport: 'response_received',
        status: response.status,
        responseSha256: response.bodySha256,
        responseBytes: response.decodedBytes,
        redirect: response.redirect !== null,
      };
      try {
        state.responses.set(state.mutationOperation.id, JSON.parse(response.body.toString('utf8')));
      } catch {}
    } catch (error) {
      mutationEvidence = {
        transport: 'ambiguous_error',
        reasonCode: error.code ?? 'transport_failed',
      };
    }
    this.journal.transition(attemptId, 'verifying', mutationEvidence);
    this.journal.transitionJob(jobId, 'verifying', publicStatus(jobId, state.capability.capabilityId, 'verifying', {
      attemptId,
      effectKey,
      requestDigest: state.mutationRequest.requestDigest,
      mutation: mutationEvidence,
      dispatched: true,
    }));

    let readbackEvidence;
    let verifier = { identityComplete: false, stateSatisfied: false, predicate: false, verified: false };
    try {
      const readbackOperation = state.capabilityBody.operationGraph.operations.find(operation => operation.role === 'independent_readback');
      const request = materializeOperation(readbackOperation, state.capabilityBody, state.args, state.responses);
      const response = await state.session.dispatch(request);
      if (response.redirect) throw new VerifiedActionEngineError('readback_redirect_refused', 'independent readback attempted a redirect');
      state.responses.set(readbackOperation.id, parseJsonResponse(response, readbackOperation.id));
      verifier = evaluateVerifier(state.capabilityBody, state.args, state.responses);
      readbackEvidence = {
        operationId: readbackOperation.id,
        requestDigest: request.requestDigest,
        status: response.status,
        responseSha256: response.bodySha256,
        identityComplete: verifier.identityComplete,
        stateSatisfied: verifier.stateSatisfied,
        predicate: verifier.predicate,
      };
    } catch (error) {
      readbackEvidence = { reasonCode: error.code ?? 'readback_failed' };
    }

    let status;
    let attemptPhase;
    let settlePhase;
    let stateChange = null;
    let reasonCode = null;
    if (state.devDecision?.tier === 'D1') {
      const comparable = state.beforeReadback?.identityComplete === true
        && readbackEvidence.identityComplete === true
        && Number.isInteger(state.beforeReadback?.status)
        && state.beforeReadback.status >= 200 && state.beforeReadback.status < 300
        && Number.isInteger(readbackEvidence.status)
        && readbackEvidence.status >= 200 && readbackEvidence.status < 300;
      const equal = comparable && state.beforeReadback.responseSha256 === readbackEvidence.responseSha256;
      stateChange = {
        classification: equal ? 'none' : comparable ? 'changed' : 'unknown',
        beforeSha256: state.beforeReadback?.responseSha256 ?? null,
        afterSha256: readbackEvidence.responseSha256 ?? null,
        identityComplete: comparable,
        exactRepresentationEquality: equal,
      };
      if (equal) {
        status = 'verified_no_effect';
        attemptPhase = 'verified_no_effect';
        settlePhase = 'settled_no_effect';
      } else {
        status = 'unknown_outcome';
        attemptPhase = 'uncertain';
        settlePhase = 'settled_uncertain';
        reasonCode = stateChange.classification === 'changed'
          ? 'dev_d1_unexpected_state_change' : 'dev_d1_state_equality_unproved';
      }
    } else if (state.devDecision?.tier === 'D2') {
      const comparable = state.beforeReadback?.identityComplete === true
        && readbackEvidence.identityComplete === true
        && Number.isInteger(state.beforeReadback?.status)
        && state.beforeReadback.status >= 200 && state.beforeReadback.status < 300
        && Number.isInteger(readbackEvidence.status)
        && readbackEvidence.status >= 200 && readbackEvidence.status < 300;
      const equal = comparable && state.beforeReadback.responseSha256 === readbackEvidence.responseSha256;
      stateChange = {
        classification: verifier.verified ? 'expected' : equal ? 'none' : comparable ? 'unverified_change' : 'unknown',
        beforeSha256: state.beforeReadback?.responseSha256 ?? null,
        afterSha256: readbackEvidence.responseSha256 ?? null,
        identityComplete: comparable,
        exactRepresentationEquality: equal,
      };
      if (verifier.verified) {
        status = 'verified';
        attemptPhase = 'verified_effect';
        settlePhase = 'settled_success';
      } else if (equal) {
        status = 'verified_no_effect';
        attemptPhase = 'verified_no_effect';
        settlePhase = 'settled_no_effect';
        reasonCode = 'dev_d2_no_effect_observed';
      } else {
        status = 'unknown_outcome';
        attemptPhase = 'uncertain';
        settlePhase = 'settled_uncertain';
        reasonCode = stateChange.classification === 'unverified_change'
          ? 'dev_d2_unverified_state_change' : 'dev_d2_readback_incomplete';
      }
    } else if (verifier.verified) {
      status = 'verified';
      attemptPhase = 'verified_effect';
      settlePhase = 'settled_success';
    } else if (verifier.identityComplete && readbackEvidence.status >= 200 && readbackEvidence.status < 300) {
      status = 'verified_no_effect';
      attemptPhase = 'verified_no_effect';
      settlePhase = 'settled_no_effect';
    } else {
      status = 'unknown_outcome';
      attemptPhase = 'uncertain';
      settlePhase = 'settled_uncertain';
    }
    this.journal.transition(attemptId, attemptPhase, {
      ...readbackEvidence,
      ...(stateChange ? { stateChange, reasonCode } : {}),
    });
    let evidenceLoop = null;
    if (state.devDecision) {
      evidenceLoop = createActionEvidenceLoop({
        decision: state.devDecision,
        capabilityId: state.capability.capabilityId,
        operationId: state.mutationOperation.id,
        intention: {
          tier: state.devDecision.tier,
          intentSha256: sha256(state.validatedDevManifest.body.action.intent),
          argumentDigest: state.argumentDigest,
          account: state.validatedDevManifest.body.target.account,
          resource: state.validatedDevManifest.body.action.resource,
        },
        request: {
          method: state.mutationRequest.method,
          url: state.mutationRequest.url,
          headersDigest: sha256(canonicalJson(state.mutationRequest.headers)),
          bodySha256: state.mutationRequest.bodySha256,
          requestDigest: state.mutationRequest.requestDigest,
          ...(state.idempotencyIdentity ? { idempotency: state.idempotencyIdentity } : {}),
        },
        approval: {
          challenge: state.approval.challenge,
          permitDigest: state.approval.permitDigest,
          expiresMs: state.approval.expiresMs,
        },
        before: state.beforeReadback,
        response: mutationEvidence,
        stateChange,
        readback: readbackEvidence,
        settlement: { status, reasonCode, dispatchCount: 1 },
        continuationCursor: { jobId, attemptId, phase: settlePhase },
      });
      this.journal.recordEvidenceLoop({ loop: evidenceLoop, kind: 'dev_action', attemptId, jobId });
    }
    this.journal.transition(attemptId, settlePhase, {
      jobId,
      effectKey,
      ...(evidenceLoop ? { evidenceLoopRootDigest: evidenceLoop.rootDigest } : {}),
    });
    const receipt = publicStatus(jobId, state.capability.capabilityId, status, {
      attemptId,
      effectKey,
      requestDigest: state.mutationRequest.requestDigest,
      mutation: mutationEvidence,
      readback: readbackEvidence,
      ...(state.beforeReadback ? { beforeReadback: state.beforeReadback } : {}),
      ...(stateChange ? { stateChange } : {}),
      ...(reasonCode ? { reasonCode } : {}),
      ...(evidenceLoop ? {
        dev: {
          manifestDigest: state.devDecision.manifestDigest,
          decisionId: state.devDecision.decisionId,
          tier: state.devDecision.tier,
          ...(state.idempotencyIdentity ? { idempotency: state.idempotencyIdentity } : {}),
        },
        evidenceLoop,
      } : {}),
      dispatched: true,
      dispatchCount: 1,
      verified: status === 'verified',
    });
    this.journal.transitionJob(jobId, status, receipt);
    return receipt;
  }

  async #resumeGraphJob(durable, state) {
    const { jobId } = durable;
    const requiresSplitJoin = requiresApplicationSecuritySplitJoin(state);
    const requiresAmbientCookieLease = requiresSplitJoin
      || Boolean(state.applicationBrokerLifecyclePhaseBinding);
    const requiresBrokerPhaseSecurityEvidence = Boolean(
      state.applicationSecurityCompilerBinding
        || state.applicationBrokerLifecyclePhaseBinding,
    );
    const requiresPublicPhaseSecurityEvidence = Boolean(
      state.applicationPublicSecurityBinding,
    );
    const requiresPhaseSecurityEvidence = requiresBrokerPhaseSecurityEvidence
      || requiresPublicPhaseSecurityEvidence;
    if (requiresBrokerPhaseSecurityEvidence && requiresPublicPhaseSecurityEvidence) {
      throw new VerifiedActionEngineError(
        'job_application_security_family_conflict',
        'one dispatch cannot carry both broker-materialized and public-authority-absent phase evidence',
      );
    }
    const applicationSecurityJoinBinding = requiresSplitJoin
      ? checkedApplicationSecuritySplitJoinBinding(state, {
        nowMs: this.now(),
        action: 'dispatch',
      }) : null;
    const applicationSecurityJoinSha256 = applicationSecurityJoinBinding?.joinSha256
      ?? state.applicationBrokerLifecyclePhaseBinding?.artifact?.attestationSha256
      ?? null;
    if ((requiresSplitJoin || state.applicationBrokerLifecyclePhaseBinding)
      && durable.publicState?.applicationSecurityJoinSha256
        !== applicationSecurityJoinSha256) {
      throw new VerifiedActionEngineError(
        'job_application_security_split_join_mismatch',
        'durable approval is detached from the exact D1b aggregate security join',
      );
    }
    let applicationSecurityLeaseReserved = false;
    let applicationSecurityFreshness = null;
    if (requiresBrokerPhaseSecurityEvidence
      && typeof state.session.revalidateApplicationSecurityMaterialization !== 'function') {
      throw new VerifiedActionEngineError(
        'job_application_security_freshness_unavailable',
        'D2 dispatch requires a live application-security freshness provider',
      );
    }
    if (typeof state.session.revalidateApplicationSecurityMaterialization === 'function') {
      try {
        const freshness = await state.session
          .revalidateApplicationSecurityMaterialization(state.mutationRequest);
        applicationSecurityFreshness = freshness;
        applicationSecurityLeaseReserved = freshness?.schema
          === 'apc-application-security-freshness.v2';
        if (requiresBrokerPhaseSecurityEvidence && freshness === null
          || requiresAmbientCookieLease && !applicationSecurityLeaseReserved
          || applicationSecurityLeaseReserved
            && (freshness.exactDispatchLeaseReserved !== true
              || freshness.materialSetReprojected !== true
              || freshness.targetRequests !== 0
              || freshness.dispatchAuthority !== false)) {
          throw new VerifiedActionEngineError(
            'job_application_security_freshness_invalid',
            'D1c broker returned an invalid exact-dispatch freshness receipt',
          );
        }
      } catch (error) {
        if (requiresAmbientCookieLease || applicationSecurityLeaseReserved) {
          state.session.cancelApplicationSecurityMaterialization?.(state.mutationRequest);
        }
        throw error;
      }
    }
    if (requiresPublicPhaseSecurityEvidence) {
      if (typeof state.session.revalidateApplicationPublicTransport !== 'function') {
        throw new VerifiedActionEngineError(
          'job_application_public_transport_freshness_unavailable',
          'public D2-v2 dispatch requires an exact credential-free transport freshness provider',
        );
      }
      try {
        applicationSecurityFreshness = await state.session
          .revalidateApplicationPublicTransport(state.mutationRequest, {
            lineageSha256: state.applicationPublicSecurityBinding.lineageSha256,
          });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'job_application_public_transport_freshness_invalid',
          `public transport freshness refused: ${error.message}`,
        );
      }
    }
    try {
      // This is transport preflight, not dispatch authority. In particular, a
      // public-header refusal must never be settled as an ambiguous mutation.
      state.session.validateDispatchRequest?.(state.mutationRequest);
      const currentDurable = this.journal.readJob(jobId);
      if ((requiresSplitJoin || state.applicationBrokerLifecyclePhaseBinding)
        && currentDurable?.publicState?.applicationSecurityJoinSha256
          !== applicationSecurityJoinSha256) {
        throw new VerifiedActionEngineError(
          'job_application_security_split_join_mismatch',
          'durable approval changed from the exact D1b aggregate security join during freshness',
        );
      }
      if (this.jobs.get(jobId) !== state
        || currentDurable?.ownerGeneration !== this.ownerGeneration
        || currentDurable.phase !== 'approved'
        || !state.approval.permit || state.approval.used !== false
        || requiresSplitJoin
          && (state.applicationSecurityJoinState !== 'bound'
            || state.applicationSecurityJoinBinding?.joinSha256
              !== applicationSecurityJoinSha256
            || this.now() > state.applicationSecurityJoinBinding.expiresAtMs)
        || requiresPublicPhaseSecurityEvidence
          && (state.applicationPublicSecurityBinding.lineageSha256
              !== state.approvalBinding.applicationPublicSecurityLineageSha256
            || this.now() > state.applicationPublicSecurityBinding.core.expiresAtMs)
        || this.now() > state.approval.expiresMs) {
        throw new VerifiedActionEngineError(
          'job_application_security_state_changed',
          'job ownership, approval, or lifetime changed during D1c fresh materialization',
        );
      }
      const brokerValueFlowAttestation =
        state.applicationBrokerOperationValueFlowBinding ?? null;
      const brokerValueFlowAttestationSha256 =
        brokerValueFlowAttestation?.attestationSha256 ?? null;
      const effectKey = sha256(canonicalJson({
        capabilityId: state.capability.capabilityId,
        graphDigest: state.capabilityBody.operationGraph.graphDigest,
        settlementDigest: state.capabilityBody.settlementPlan.settlementDigest,
        operationId: state.mutationOperation.id,
        argumentDigest: state.argumentDigest,
        sessionScopeId: state.capabilityBody.sessionScopeId,
        devPolicyDecisionId: state.devDecision.decisionId,
        devIdempotencyIdentityId: state.idempotencyIdentity?.identityId ?? null,
        lifecycleDigest: state.capabilityBody.lifecyclePlan?.lifecycleDigest ?? null,
        lifecycleEffectNodeId: state.capabilityBody.lifecyclePhase?.effectNodeId ?? null,
        recoveryPayloadSha256: state.recoveryPayloadSha256,
        ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
        ...(brokerValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            brokerValueFlowAttestationSha256,
        } : {}),
        ...(requiresPublicPhaseSecurityEvidence ? {
          applicationPublicSecurityLineageSha256:
            state.applicationPublicSecurityBinding.lineageSha256,
        } : {}),
      }));
      const attemptId = this.journal.start(
        'settlement',
        'planned',
        state.mutationRequest.requestDigest,
      );
      let applicationSecurityPhaseIntent = null;
      if (requiresPhaseSecurityEvidence) {
        try {
          const identity = {
              jobId,
              attemptId,
              capabilityId: state.capability.capabilityId,
              sessionScopeId: state.capabilityBody.sessionScopeId,
              accountBindingSha256: sha256(canonicalJson(state.session.accountBinding)),
              graphDigest: state.capabilityBody.operationGraph.graphDigest,
              settlementDigest: state.capabilityBody.settlementPlan.settlementDigest,
              lifecycleDigest: state.capabilityBody.lifecyclePlan?.lifecycleDigest ?? null,
              lifecyclePhaseIndex: state.capabilityBody.lifecyclePhase?.index ?? null,
              effectNodeId: state.capabilityBody.settlementPlan.effectNodeId,
              effectRole: state.capabilityBody.effectModel.lifecycleEffectRole ?? null,
              effectKey,
              requestDigest: state.mutationRequest.requestDigest,
              approvalSha256: state.approval.permitDigest,
          };
          applicationSecurityPhaseIntent = requiresPublicPhaseSecurityEvidence
            ? compileApplicationPublicSecurityPhaseIntent({
              identity,
              publicPhaseLineage: state.applicationPublicSecurityBinding,
              freshnessReceipt: applicationSecurityFreshness,
              signer: this.signer,
              createdAtMs: this.now(),
              expiresAtMs: Math.min(
                state.approval.expiresMs,
                state.applicationPublicSecurityBinding.core.expiresAtMs,
              ),
            })
            : compileApplicationSecurityPhaseIntent({
              identity,
              jobAttestation: state.applicationSecurityJobAttestation,
              applicationSecurityJoinSha256,
              materializationCommitment: state.securityMaterialization,
              freshnessReceipt: applicationSecurityFreshness,
              signer: this.signer,
              createdAtMs: this.now(),
              expiresAtMs: Math.min(
                state.approval.expiresMs,
                state.applicationSecurityJoinBinding?.expiresAtMs
                  ?? state.approval.expiresMs,
              ),
            });
        } catch (error) {
          throw new VerifiedActionEngineError(
            error.code ?? 'application_security_phase_evidence_invalid',
            `D2 durable phase intent refused: ${error.message}`,
          );
        }
        state.applicationSecurityPhaseIntent = freezeOwnedJson(
          applicationSecurityPhaseIntent,
        );
      }
      const phaseIntentSha256 =
        applicationSecurityPhaseIntent?.phaseIntentSha256 ?? null;
      this.journal.transition(attemptId, 'approved', {
        jobId,
        approvalSha256: state.approval.permitDigest,
        ...(phaseIntentSha256 ? {
          applicationSecurityPhaseIntentSha256: phaseIntentSha256,
        } : {}),
        ...(brokerValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            brokerValueFlowAttestationSha256,
        } : {}),
        ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
      });
      this.journal.bindSettlement(attemptId, {
        jobId,
        capabilityId: state.capability.capabilityId,
        operationId: state.mutationOperation.id,
        effectKey,
        resolvedRequestSha256: state.mutationRequest.requestDigest,
        approvalSha256: state.approval.permitDigest,
        sessionScopeId: state.capabilityBody.sessionScopeId,
      });
      const intentDetail = {
        jobId,
        effectKey,
        requestSha256: state.mutationRequest.requestDigest,
        graphDigest: state.capabilityBody.operationGraph.graphDigest,
        settlementDigest: state.capabilityBody.settlementPlan.settlementDigest,
        ...(phaseIntentSha256 ? {
          applicationSecurityPhaseIntentSha256: phaseIntentSha256,
        } : {}),
        ...(brokerValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            brokerValueFlowAttestationSha256,
        } : {}),
        ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
      };
      if (applicationSecurityPhaseIntent) {
        this.journal.transitionApplicationSecurityDispatchIntent(attemptId, {
          jobId,
          detail: intentDetail,
          phaseIntent: applicationSecurityPhaseIntent,
          brokerOperationValueFlowAttestation: brokerValueFlowAttestation,
        });
      } else {
        this.journal.transition(attemptId, 'dispatch_intent_durable', intentDetail);
      }
      if (requiresSplitJoin && applicationSecurityJoinSha256) {
        state.applicationSecurityJoinState = 'consumed';
      }
      this.journal.transitionJob(jobId, 'dispatch_intent_durable', publicStatus(
        jobId,
        state.capability.capabilityId,
        'dispatch_intent_durable',
        {
          attemptId,
          effectKey,
          requestDigest: state.mutationRequest.requestDigest,
          ...(phaseIntentSha256 ? {
            applicationSecurityPhaseIntentSha256: phaseIntentSha256,
          } : {}),
          ...(brokerValueFlowAttestationSha256 ? {
            applicationBrokerOperationValueFlowAttestationSha256:
              brokerValueFlowAttestationSha256,
          } : {}),
          ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
          dispatched: false,
        },
      ));
      state.approval.used = true;
      state.approval.permit.fill(0);
      state.approval.permit = null;
      await this.#injectGraphFault('after_dispatch_intent', { jobId, attemptId });

      this.journal.transition(attemptId, 'dispatching', {
        jobId,
        ...(phaseIntentSha256 ? {
          applicationSecurityPhaseIntentSha256: phaseIntentSha256,
        } : {}),
        ...(brokerValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            brokerValueFlowAttestationSha256,
        } : {}),
      });
      this.journal.transitionJob(jobId, 'dispatching', publicStatus(
        jobId,
        state.capability.capabilityId,
        'dispatching',
        {
          attemptId,
          effectKey,
          requestDigest: state.mutationRequest.requestDigest,
          ...(phaseIntentSha256 ? {
            applicationSecurityPhaseIntentSha256: phaseIntentSha256,
          } : {}),
          ...(brokerValueFlowAttestationSha256 ? {
            applicationBrokerOperationValueFlowAttestationSha256:
              brokerValueFlowAttestationSha256,
          } : {}),
          ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
          dispatched: true,
        },
      ));
      await this.#injectGraphFault('before_effect_dispatch', { jobId, attemptId });
      let mutationEvidence;
      try {
        const response = await state.session.dispatch(state.mutationRequest);
        mutationEvidence = {
          transport: 'response_received',
          status: response.status,
          responseSha256: response.bodySha256,
          responseBytes: response.decodedBytes,
          redirect: response.redirect !== null,
        };
      } catch (error) {
        mutationEvidence = {
          transport: 'ambiguous_error',
          reasonCode: error.code ?? 'transport_failed',
        };
      }
      await this.#injectGraphFault('after_effect_dispatch', { jobId, attemptId });
      this.journal.transition(attemptId, 'verifying', {
        ...mutationEvidence,
        ...(phaseIntentSha256 ? {
          applicationSecurityPhaseIntentSha256: phaseIntentSha256,
        } : {}),
        ...(brokerValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            brokerValueFlowAttestationSha256,
        } : {}),
      });
      this.journal.transitionJob(jobId, 'verifying', publicStatus(
        jobId,
        state.capability.capabilityId,
        'verifying',
        {
          attemptId,
          effectKey,
          requestDigest: state.mutationRequest.requestDigest,
          mutation: mutationEvidence,
          ...(phaseIntentSha256 ? {
            applicationSecurityPhaseIntentSha256: phaseIntentSha256,
          } : {}),
          ...(brokerValueFlowAttestationSha256 ? {
            applicationBrokerOperationValueFlowAttestationSha256:
              brokerValueFlowAttestationSha256,
          } : {}),
          ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
          readbackRetrySafe: true,
          dispatched: true,
        },
      ));
      await this.#injectGraphFault('after_effect_response_durable', { jobId, attemptId });
      return await this.#settleGraphEffect({
        durable: this.journal.readJob(jobId),
        state,
        binding: this.journal.readSettlementBinding(attemptId),
        mutationEvidence,
      });
    } finally {
      if (applicationSecurityLeaseReserved) {
        state.session.cancelApplicationSecurityMaterialization?.(state.mutationRequest);
      }
    }
  }

  async #recoverGraphJob(durable, recovery, liveState = null) {
    const payload = recovery.payload;
    const currentJobEvent = exactRecoveryEvent(
      durable.events,
      durable.phase,
      `current job ${durable.phase}`,
    );
    if (canonicalJson(currentJobEvent.detail) !== canonicalJson(durable.publicState)) {
      throw new VerifiedActionEngineError(
        'graph_recovery_binding_invalid',
        'durable graph job state differs from its exact current-phase event',
      );
    }
    const splitJoinMarkerPresent = Object.hasOwn(
      payload ?? {},
      'applicationSecuritySplitJoinRequired',
    );
    if (splitJoinMarkerPresent
      && payload.applicationSecuritySplitJoinRequired !== true) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'application security recovery marker has an invalid fixed value',
      );
    }
    const applicationSecuritySplitJoinRequired = splitJoinMarkerPresent;
    const phaseEvidenceMarkerPresent = Object.hasOwn(
      payload ?? {},
      'applicationSecurityPhaseEvidenceRequired',
    );
    if (phaseEvidenceMarkerPresent
      && payload.applicationSecurityPhaseEvidenceRequired !== true) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'application-security phase-evidence recovery marker has an invalid fixed value',
      );
    }
    const applicationSecurityPhaseEvidenceRequired = phaseEvidenceMarkerPresent;
    const brokerValueFlowMarkerPresent = Object.hasOwn(
      payload ?? {},
      'applicationBrokerOperationValueFlowEvidenceRequired',
    );
    if (brokerValueFlowMarkerPresent
      && payload.applicationBrokerOperationValueFlowEvidenceRequired !== true) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'broker operation value-flow recovery marker has an invalid fixed value',
      );
    }
    const applicationBrokerOperationValueFlowEvidenceRequired =
      brokerValueFlowMarkerPresent;
    const applicationBrokerOperationValueFlowAttestationSha256 =
      Object.hasOwn(
        payload ?? {},
        'applicationBrokerOperationValueFlowAttestationSha256',
      ) ? payload.applicationBrokerOperationValueFlowAttestationSha256 : null;
    if (applicationBrokerOperationValueFlowEvidenceRequired
      ? !applicationSecurityPhaseEvidenceRequired
        || !SHA256_HEX.test(
          applicationBrokerOperationValueFlowAttestationSha256 ?? '',
        )
      : applicationBrokerOperationValueFlowAttestationSha256 !== null) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'broker operation value-flow recovery digest is invalid or unaccompanied',
      );
    }
    const publicLineageMarkerPresent = Object.hasOwn(
      payload ?? {},
      'applicationPublicSecurityLineageSha256',
    );
    const applicationPublicSecurityLineageSha256 = publicLineageMarkerPresent
      ? payload.applicationPublicSecurityLineageSha256 : null;
    if (publicLineageMarkerPresent
      && (!applicationSecurityPhaseEvidenceRequired
        || !SHA256_HEX.test(applicationPublicSecurityLineageSha256 ?? ''))) {
      throw new VerifiedActionEngineError(
        'graph_recovery_invalid',
        'public phase-security recovery lineage marker is invalid or unaccompanied',
      );
    }
    let recoveryAttempt = readGraphRecoveryAttempt(this.journal, durable);
    if (!recoveryAttempt
      || !GRAPH_RECOVERY_ATTEMPT_PHASES.has(recoveryAttempt.attempt.phase)) {
      throw new VerifiedActionEngineError(
        'graph_recovery_phase_invalid',
        'durable graph recovery lacks its post-intent settlement attempt',
      );
    }
    if (durable.phase === 'approved') {
      if (recoveryAttempt.attempt.phase !== 'dispatch_intent_durable'
        || durable.events.some(event => event.phase === 'dispatch_intent_durable')) {
        throw new VerifiedActionEngineError(
          'graph_recovery_phase_invalid',
          'approved graph recovery is not the exact attempt-intent/job-intent crash split',
        );
      }
      const attemptApproved = exactRecoveryEvent(
        recoveryAttempt.attempt.events,
        'approved',
        'attempt approval',
      );
      const attemptIntent = exactRecoveryEvent(
        recoveryAttempt.attempt.events,
        'dispatch_intent_durable',
        'attempt dispatch intent',
      );
      if (attemptApproved.detail?.jobId !== durable.jobId
        || attemptApproved.detail?.approvalSha256
          !== recoveryAttempt.binding.approvalSha256
        || attemptIntent.detail?.jobId !== durable.jobId
        || attemptIntent.detail?.effectKey !== recoveryAttempt.binding.effectKey
        || attemptIntent.detail?.requestSha256
          !== recoveryAttempt.binding.resolvedRequestSha256) {
        throw new VerifiedActionEngineError(
          'graph_recovery_binding_invalid',
          'stranded graph attempt intent differs from its exact durable settlement binding',
        );
      }
      if (liveState?.jobId === durable.jobId && liveState.approval) {
        liveState.approval.used = true;
        liveState.approval.permit?.fill?.(0);
        liveState.approval.permit = null;
        if (applicationSecuritySplitJoinRequired) {
          liveState.applicationSecurityJoinState = 'consumed';
        }
      }
      const splitJoinSha256 = checkedDurableApplicationSecurityRecoveryJoin({
        durable,
        attempt: recoveryAttempt.attempt,
        required: applicationSecuritySplitJoinRequired,
        requireJobIntent: false,
      });
      const phaseEvidence = checkedDurableApplicationSecurityPhaseEvidence({
        journal: this.journal,
        durable,
        attempt: recoveryAttempt.attempt,
        binding: recoveryAttempt.binding,
        required: applicationSecurityPhaseEvidenceRequired,
        signer: this.signer,
        requireJobIntent: false,
      });
      checkedPublicPhaseRecoveryBinding(
        phaseEvidence,
        applicationPublicSecurityLineageSha256,
      );
      const brokerValueFlowEvidence =
        checkedDurableApplicationBrokerOperationValueFlowEvidence({
          journal: this.journal,
          durable,
          binding: recoveryAttempt.binding,
          phaseEvidence,
          required: applicationBrokerOperationValueFlowEvidenceRequired,
          attestationSha256:
            applicationBrokerOperationValueFlowAttestationSha256,
          signer: this.signer,
        });
      this.journal.transitionJob(durable.jobId, 'dispatch_intent_durable', publicStatus(
        durable.jobId,
        durable.capabilityId,
        'dispatch_intent_durable',
        {
          attemptId: recoveryAttempt.binding.attemptId,
          effectKey: recoveryAttempt.binding.effectKey,
          requestDigest: recoveryAttempt.binding.resolvedRequestSha256,
          ...(phaseEvidence ? {
            applicationSecurityPhaseIntentSha256:
              phaseEvidence.row.phaseIntentSha256,
          } : {}),
          ...(brokerValueFlowEvidence ? {
            applicationBrokerOperationValueFlowAttestationSha256:
              brokerValueFlowEvidence.row.attestationSha256,
          } : {}),
          ...(splitJoinSha256 ? {
            applicationSecurityJoinSha256: splitJoinSha256,
          } : {}),
          recovery: 'readback_only_after_durable_attempt_intent',
          dispatched: false,
        },
      ));
      durable = this.journal.readJob(durable.jobId);
      recoveryAttempt = readGraphRecoveryAttempt(this.journal, durable);
    }
    const { binding, attempt } = recoveryAttempt;
    const applicationSecurityJoinSha256 =
      checkedDurableApplicationSecurityRecoveryJoin({
        durable,
        attempt,
        required: applicationSecuritySplitJoinRequired,
      });
    const applicationSecurityPhaseEvidence =
      checkedDurableApplicationSecurityPhaseEvidence({
        journal: this.journal,
        durable,
        attempt,
        binding,
        required: applicationSecurityPhaseEvidenceRequired,
        signer: this.signer,
      });
    checkedPublicPhaseRecoveryBinding(
      applicationSecurityPhaseEvidence,
      applicationPublicSecurityLineageSha256,
    );
    const applicationBrokerOperationValueFlowEvidence =
      checkedDurableApplicationBrokerOperationValueFlowEvidence({
        journal: this.journal,
        durable,
        binding,
        phaseEvidence: applicationSecurityPhaseEvidence,
        required: applicationBrokerOperationValueFlowEvidenceRequired,
        attestationSha256:
          applicationBrokerOperationValueFlowAttestationSha256,
        signer: this.signer,
      });
    const session = this.sessions.get(durable.sessionScopeId);
    if (!session) return this.#settleLostOwner(durable);
    const lifecycleRecovery = payload?.schema === 'apc-operation-graph-lifecycle-action-recovery.v1';
    if (!new Set([
      'apc-operation-graph-action-recovery.v1',
      'apc-operation-graph-lifecycle-action-recovery.v1',
    ]).has(payload?.schema)
      || payload.capability?.capabilityId !== durable.capabilityId) {
      throw new VerifiedActionEngineError('graph_recovery_invalid', 'durable graph recovery payload is invalid');
    }
    const livePrivateArguments = liveState
      && durable.ownerGeneration === this.ownerGeneration
      ? liveState.typedArguments : null;
    const typedArguments = payload.authenticatedAdapterAdmission
      ? livePrivateArguments ?? this.privateRecoveryArguments.get(durable.jobId)
      : payload.typedArguments;
    if (!typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)
      || (payload.authenticatedAdapterAdmission
        && (sha256(canonicalJson(typedArguments)) !== payload.argumentDigest
          || payload.authenticatedAdapterAdmission.argumentDigest !== payload.argumentDigest))) {
      throw new VerifiedActionEngineError(
        'authenticated_adapter_recovery_arguments_missing',
        'authenticated post-intent recovery requires exact private argument reattachment',
      );
    }
    const unverifiedCapabilityBody = payload.capability?.body ?? null;
    const declaredRecovery = lifecycleRecovery
      && unverifiedCapabilityBody?.lifecyclePlan?.schema
        === 'apc-operation-graph-declared-lifecycle.v1';
    const capabilityBody = lifecycleRecovery
      ? declaredRecovery
        ? validateOperationGraphDeclaredLifecycleEffectCapability(payload.capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: session.origin,
          sessionScopeId: durable.sessionScopeId,
          accountBinding: session.accountBinding,
        })
        : validateOperationGraphLifecycleEffectCapability(payload.capability, {
          trustedKeyIds: [this.signer.keyId],
          origin: session.origin,
          sessionScopeId: durable.sessionScopeId,
          accountBinding: session.accountBinding,
        })
      : validateOperationGraphEffectCapability(payload.capability, {
        trustedKeyIds: [this.signer.keyId],
        origin: session.origin,
        sessionScopeId: durable.sessionScopeId,
        accountBinding: session.accountBinding,
      });
    if (applicationSecurityPhaseEvidence) {
      const identity = applicationSecurityPhaseEvidence.validated.identity;
      if (identity.accountBindingSha256
          !== sha256(canonicalJson(session.accountBinding))
        || identity.graphDigest !== capabilityBody.operationGraph.graphDigest
        || identity.settlementDigest !== capabilityBody.settlementPlan.settlementDigest
        || identity.effectNodeId !== capabilityBody.settlementPlan.effectNodeId
        || identity.lifecycleDigest
          !== (capabilityBody.lifecyclePlan?.lifecycleDigest ?? null)
        || identity.lifecyclePhaseIndex
          !== (capabilityBody.lifecyclePhase?.index ?? null)
        || identity.effectRole
          !== (capabilityBody.effectModel.lifecycleEffectRole ?? null)) {
        throw new VerifiedActionEngineError(
          'application_security_phase_evidence_binding_invalid',
          'D2 durable phase intent differs from the recovered capability and account',
        );
      }
    }
    if (declaredRecovery) {
      validateDeclaredInvocationArguments(
        capabilityBody.operationGraph,
        capabilityBody.lifecyclePlan.invocationContract,
        typedArguments,
      );
    }
    const graphResponses = new Map();
    const graphResponseEvidence = new Map();
    if (lifecycleRecovery) {
      const maximumRecoveryProjections = declaredRecovery ? 6 : 4;
      const recoveryProjections = payload.authenticatedAdapterAdmission
        ? openGraphPrivateContinuation({
          payload,
          capabilityBody,
          accountBinding: session.accountBinding,
          argumentDigest: payload.argumentDigest,
          jobId: durable.jobId,
          signer: this.signer,
        }) : payload.verifiedResponseProjections;
      if (!Array.isArray(recoveryProjections)
        || recoveryProjections.length > maximumRecoveryProjections) {
        throw new VerifiedActionEngineError(
          'graph_recovery_invalid',
          'lifecycle recovery projections exceed their bounded contract',
        );
      }
      for (const item of recoveryProjections) {
        if (!item || !item.projection || typeof item.projection !== 'object'
          || !SHA256_HEX.test(item.responseSha256 ?? '') || !SHA256_HEX.test(item.requestDigest ?? '')
          || item.verified !== true) {
          throw new VerifiedActionEngineError('graph_recovery_invalid', 'lifecycle recovery projection is invalid');
        }
        try {
          validateOperationGraphResponseProjection(capabilityBody.operationGraph, item.projection);
        } catch (error) {
          throw new VerifiedActionEngineError('graph_recovery_invalid', error.message);
        }
        if (graphResponses.has(item.projection.nodeId)) {
          throw new VerifiedActionEngineError('graph_recovery_invalid', 'lifecycle recovery projections duplicate a node');
        }
        graphResponses.set(item.projection.nodeId, item.projection);
        graphResponseEvidence.set(item.projection.nodeId, {
          body: item.projection,
          bodySha256: item.responseSha256,
          requestDigest: item.requestDigest,
          verified: true,
        });
      }
    }
    if (!binding || binding.capabilityId !== durable.capabilityId
      || binding.sessionScopeId !== durable.sessionScopeId) {
      throw new VerifiedActionEngineError('graph_recovery_binding_missing', 'durable graph recovery binding is missing or stale');
    }
    if (!attempt || !GRAPH_RECOVERY_ATTEMPT_PHASES.has(attempt.phase)) {
      throw new VerifiedActionEngineError('graph_recovery_phase_invalid', 'graph recovery is outside the post-intent verification window');
    }
    const attemptApproved = exactRecoveryEvent(
      attempt.events,
      'approved',
      'attempt approval',
    );
    const attemptIntent = exactRecoveryEvent(
      attempt.events,
      'dispatch_intent_durable',
      'attempt dispatch intent',
    );
    const jobIntent = exactRecoveryEvent(
      durable.events,
      'dispatch_intent_durable',
      'job dispatch intent',
    );
    if (attemptApproved.detail?.jobId !== durable.jobId
      || attemptApproved.detail?.approvalSha256 !== binding.approvalSha256
      || attemptIntent.detail?.jobId !== durable.jobId
      || attemptIntent.detail?.effectKey !== binding.effectKey
      || attemptIntent.detail?.requestSha256 !== binding.resolvedRequestSha256
      || jobIntent.detail?.attemptId !== binding.attemptId
      || jobIntent.detail?.effectKey !== binding.effectKey
      || jobIntent.detail?.requestDigest !== binding.resolvedRequestSha256
      || durable.publicState?.attemptId !== binding.attemptId
      || durable.publicState?.effectKey !== binding.effectKey
      || durable.publicState?.requestDigest !== binding.resolvedRequestSha256) {
      throw new VerifiedActionEngineError(
        'graph_recovery_binding_invalid',
        'durable graph recovery phases differ from their exact settlement binding',
      );
    }
    const approvalEvent = exactRecoveryEvent(
      durable.events,
      'approval_required',
      'job approval-required',
    );
    if (approvalEvent.detail?.graph?.recoveryPayloadSha256 !== recovery.payloadSha256) {
      throw new VerifiedActionEngineError(
        'graph_recovery_binding_invalid',
        'durable graph recovery payload differs from its approval checkpoint',
      );
    }
    const state = {
      kind: 'graph_effect',
      jobId: durable.jobId,
      capability: payload.capability,
      capabilityBody,
      session,
      typedArguments,
      mutationOperation: {
        id: capabilityBody.settlementPlan.effectNodeId,
        role: 'mutation',
        method: capabilityBody.operationGraph.nodes.find(node => node.id === capabilityBody.settlementPlan.effectNodeId).method,
      },
      devDecision: payload.devDecision,
      idempotencyIdentity: payload.idempotencyIdentity ?? null,
      graphResponses,
      graphResponseEvidence,
      beforeReadback: payload.beforeReadback,
      requestEvidence: payload.requestEvidence,
      intention: payload.intention,
      recoveryPayloadSha256: recovery.payloadSha256,
      argumentDigest: payload.argumentDigest ?? sha256(canonicalJson(typedArguments)),
      authenticatedAdapterCapabilityBinding: payload.authenticatedAdapterAdmission ?? null,
      approval: {
        challenge: approvalEvent?.detail?.approval?.challenge ?? null,
        expiresMs: approvalEvent?.detail?.approval?.expiresMs ?? null,
        permitDigest: binding.approvalSha256,
        permit: null,
        used: true,
      },
      applicationSecurityPhaseIntent:
        applicationSecurityPhaseEvidence?.row.phaseIntent ?? null,
      applicationBrokerOperationValueFlowBinding:
        applicationBrokerOperationValueFlowEvidence?.validated.artifact ?? null,
    };
    const durableOutcome = GRAPH_DURABLE_OUTCOME_PHASES.has(attempt.phase)
      || GRAPH_DURABLE_SETTLEMENT_PHASES.has(attempt.phase);
    if (durableOutcome && durable.phase !== 'verifying') {
      throw new VerifiedActionEngineError(
        'graph_recovery_phase_invalid',
        'durable graph readback outcome lacks its verifying job checkpoint',
      );
    }
    if (!durableOutcome && attempt.phase !== 'verifying') {
      this.journal.transition(binding.attemptId, 'verifying', {
        jobId: durable.jobId,
        recovery: 'readback_only_after_durable_intent',
        ...(applicationSecurityPhaseEvidence ? {
          applicationSecurityPhaseIntentSha256:
            applicationSecurityPhaseEvidence.row.phaseIntentSha256,
        } : {}),
        ...(applicationBrokerOperationValueFlowEvidence ? {
          applicationBrokerOperationValueFlowAttestationSha256:
            applicationBrokerOperationValueFlowEvidence.row.attestationSha256,
        } : {}),
      });
    }
    if (durable.phase !== 'verifying') {
      this.journal.transitionJob(durable.jobId, 'verifying', publicStatus(
        durable.jobId,
        durable.capabilityId,
        'verifying',
        {
          attemptId: binding.attemptId,
          effectKey: binding.effectKey,
          requestDigest: binding.resolvedRequestSha256,
          mutation: durable.publicState.mutation ?? { transport: 'unknown_after_restart' },
          ...(applicationSecurityPhaseEvidence ? {
            applicationSecurityPhaseIntentSha256:
              applicationSecurityPhaseEvidence.row.phaseIntentSha256,
          } : {}),
          ...(applicationBrokerOperationValueFlowEvidence ? {
            applicationBrokerOperationValueFlowAttestationSha256:
              applicationBrokerOperationValueFlowEvidence.row.attestationSha256,
          } : {}),
          ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
          recovery: 'readback_only_after_durable_intent',
          readbackRetrySafe: true,
          dispatched: true,
        },
      ));
    }
    this.jobs.set(durable.jobId, state);
    if (durableOutcome) {
      return this.#finalizeDurableGraphOutcome({
        durable,
        state,
        binding,
        attempt,
        mutationEvidence: durable.publicState.mutation ?? {
          transport: 'unknown_after_restart',
        },
        applicationSecurityJoinSha256,
      });
    }
    return this.#settleGraphEffect({
      durable: this.journal.readJob(durable.jobId),
      state,
      binding,
      mutationEvidence: durable.publicState.mutation ?? { transport: 'unknown_after_restart' },
    });
  }

  async #finalizeDurableGraphOutcome({
    durable,
    state,
    binding,
    attempt,
    mutationEvidence,
    applicationSecurityJoinSha256,
  }) {
    const successful = new Set(['verified_effect', 'settled_success']).has(attempt.phase);
    const expectedOutcomePhase = successful ? 'verified_effect' : 'uncertain';
    const expectedSettlementPhase = successful ? 'settled_success' : 'settled_uncertain';
    const outcomeEvents = attempt.events.filter(event =>
      GRAPH_DURABLE_OUTCOME_PHASES.has(event.phase));
    const settlementEvents = attempt.events.filter(event =>
      GRAPH_DURABLE_SETTLEMENT_PHASES.has(event.phase));
    const alreadySettled = GRAPH_DURABLE_SETTLEMENT_PHASES.has(attempt.phase);
    if (outcomeEvents.length !== 1
      || outcomeEvents[0].phase !== expectedOutcomePhase
      || settlementEvents.length !== (alreadySettled ? 1 : 0)
      || (alreadySettled && settlementEvents[0].phase !== expectedSettlementPhase)) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable graph readback outcome has an invalid or contradictory phase history',
      );
    }
    const attemptVerifying = exactRecoveryEvent(
      attempt.events,
      'verifying',
      'attempt verifying',
    );
    const durablePhaseEvidence = this.journal
      .readApplicationSecurityPhaseEvidence(durable.jobId);
    const phaseIntentSha256 = durablePhaseEvidence?.phaseIntentSha256 ?? null;
    const brokerValueFlowAttestationSha256 =
      state.applicationBrokerOperationValueFlowBinding?.attestationSha256 ?? null;
    const verifyingDetail = { ...attemptVerifying.detail };
    delete verifyingDetail.applicationSecurityPhaseIntentSha256;
    delete verifyingDetail.applicationBrokerOperationValueFlowAttestationSha256;
    if (canonicalJson(verifyingDetail) !== canonicalJson(mutationEvidence)
      || (phaseIntentSha256
        ? attemptVerifying.detail.applicationSecurityPhaseIntentSha256
          !== phaseIntentSha256
        : Object.hasOwn(
          attemptVerifying.detail,
          'applicationSecurityPhaseIntentSha256',
        ))
      || (brokerValueFlowAttestationSha256
        ? attemptVerifying.detail
          .applicationBrokerOperationValueFlowAttestationSha256
            !== brokerValueFlowAttestationSha256
        : Object.hasOwn(
          attemptVerifying.detail,
          'applicationBrokerOperationValueFlowAttestationSha256',
        ))) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable graph attempt mutation evidence differs from its job checkpoint',
      );
    }
    const outcome = outcomeEvents[0].detail;
    const expectedOutcomeKeys = [
      'schema',
      'jobId',
      'effectKey',
      'readback',
      'stateChange',
      'reasonCode',
      'evidenceLoopRootDigest',
      ...(applicationSecurityJoinSha256 ? ['applicationSecurityJoinSha256'] : []),
      ...(brokerValueFlowAttestationSha256
        ? ['applicationBrokerOperationValueFlowAttestationSha256'] : []),
      ...(phaseIntentSha256 ? [
        'applicationSecurityPhaseIntentSha256',
        'applicationSecurityPhaseSettlementSha256',
      ] : []),
    ].sort();
    if (!outcome || typeof outcome !== 'object' || Array.isArray(outcome)
      || canonicalJson(Object.keys(outcome).sort()) !== canonicalJson(expectedOutcomeKeys)
      || outcome.schema !== 'apc-graph-readback-outcome.v1'
      || outcome.jobId !== durable.jobId
      || outcome.effectKey !== binding.effectKey
      || !SHA256_HEX.test(outcome.evidenceLoopRootDigest ?? '')
      || (applicationSecurityJoinSha256
        ? outcome.applicationSecurityJoinSha256 !== applicationSecurityJoinSha256
        : Object.hasOwn(outcome, 'applicationSecurityJoinSha256'))
      || (brokerValueFlowAttestationSha256
        ? outcome.applicationBrokerOperationValueFlowAttestationSha256
          !== brokerValueFlowAttestationSha256
        : Object.hasOwn(
          outcome,
          'applicationBrokerOperationValueFlowAttestationSha256',
        ))
      || (phaseIntentSha256
        ? outcome.applicationSecurityPhaseIntentSha256 !== phaseIntentSha256
          || (durablePhaseEvidence.phaseSettlementSha256 === null
            ? !SHA256_HEX.test(
              outcome.applicationSecurityPhaseSettlementSha256 ?? '',
            )
            : outcome.applicationSecurityPhaseSettlementSha256
              !== durablePhaseEvidence.phaseSettlementSha256)
        : Object.hasOwn(outcome, 'applicationSecurityPhaseIntentSha256')
          || Object.hasOwn(outcome, 'applicationSecurityPhaseSettlementSha256'))) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable graph readback outcome has an invalid fixed identity',
      );
    }
    const readback = outcome.readback;
    const stateChange = outcome.stateChange;
    if (!readback || typeof readback !== 'object' || Array.isArray(readback)
      || !stateChange || typeof stateChange !== 'object' || Array.isArray(stateChange)) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable graph readback outcome lacks bounded evidence',
      );
    }
    let expectedReadback;
    try {
      expectedReadback = materializeOperationGraphActionRequest(
        state.capabilityBody.operationGraph,
        {
          nodeId: state.capabilityBody.settlementPlan.readbackNodeId,
          arguments: state.typedArguments,
          responses: state.graphResponses ?? new Map(),
        },
      );
    } catch (error) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        `durable graph readback request cannot be reconstructed: ${error.message}`,
      );
    }
    const readbackNode = state.capabilityBody.operationGraph.nodes.find(node =>
      node.id === state.capabilityBody.settlementPlan.readbackNodeId);
    const evaluatedReadback = Object.hasOwn(readback, 'outcome');
    const expectedReadbackKeys = (evaluatedReadback ? [
      'operationId',
      'requestDigest',
      'status',
      'responseSha256',
      'outcome',
      'identityComplete',
      'stateSatisfied',
      'evaluationDigest',
    ] : [
      'operationId',
      'requestDigest',
      'status',
      'responseSha256',
      'reasonCode',
      'diagnostic',
    ]).sort();
    const expectedStateChangeKeys = [
      'classification',
      'identityComplete',
      'stateSatisfied',
      'beforeAbsenceProved',
    ].sort();
    if (canonicalJson(Object.keys(readback).sort())
        !== canonicalJson(expectedReadbackKeys)
      || canonicalJson(Object.keys(stateChange).sort())
        !== canonicalJson(expectedStateChangeKeys)
      || readback.operationId !== state.capabilityBody.settlementPlan.readbackNodeId
      || readback.requestDigest !== expectedReadback.requestDigest
      || !Number.isInteger(readback.status)
      || !SHA256_HEX.test(readback.responseSha256 ?? '')
      || stateChange.beforeAbsenceProved !== state.beforeReadback.absenceProved) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable graph readback evidence differs from its exact request contract',
      );
    }
    if (successful) {
      if (outcome.reasonCode !== null
        || evaluatedReadback !== true
        || readback.outcome !== 'effect'
        || !readbackNode.response.successStatuses.includes(readback.status)
        || !SHA256_HEX.test(readback.evaluationDigest ?? '')
        || readback.identityComplete !== true
        || readback.stateSatisfied !== true
        || stateChange.classification !== 'expected'
        || stateChange.identityComplete !== readback.identityComplete
        || stateChange.stateSatisfied !== readback.stateSatisfied) {
        throw new VerifiedActionEngineError(
          'graph_recovery_outcome_invalid',
          'durable successful graph outcome does not prove its verified effect',
        );
      }
    } else if (typeof outcome.reasonCode !== 'string'
      || outcome.reasonCode.length === 0
      || readback.outcome === 'effect'
      || stateChange.classification !== 'unknown'
      || (evaluatedReadback
        ? (!readbackNode.response.successStatuses.includes(readback.status)
          || !SHA256_HEX.test(readback.evaluationDigest ?? '')
          || typeof readback.identityComplete !== 'boolean'
          || typeof readback.stateSatisfied !== 'boolean'
          || stateChange.identityComplete !== readback.identityComplete
          || stateChange.stateSatisfied !== readback.stateSatisfied
          || outcome.reasonCode !== 'graph_settlement_assertions_unproved')
        : (readback.reasonCode !== outcome.reasonCode
          || typeof readback.diagnostic !== 'string'
          || readback.diagnostic.length === 0
          || stateChange.identityComplete !== false
          || stateChange.stateSatisfied !== false))) {
      throw new VerifiedActionEngineError(
        'graph_recovery_outcome_invalid',
        'durable uncertain graph outcome has incompatible settlement evidence',
      );
    }
    if (alreadySettled) {
      const settlement = settlementEvents[0].detail;
      const expectedSettlementKeys = [
        'schema',
        'jobId',
        'effectKey',
        'evidenceLoopRootDigest',
        ...(applicationSecurityJoinSha256 ? ['applicationSecurityJoinSha256'] : []),
        ...(brokerValueFlowAttestationSha256
          ? ['applicationBrokerOperationValueFlowAttestationSha256'] : []),
        ...(phaseIntentSha256 ? [
          'applicationSecurityPhaseIntentSha256',
          'applicationSecurityPhaseSettlementSha256',
        ] : []),
      ].sort();
      if (!settlement || typeof settlement !== 'object' || Array.isArray(settlement)
        || canonicalJson(Object.keys(settlement).sort())
          !== canonicalJson(expectedSettlementKeys)
        || settlement.schema !== 'apc-graph-readback-settlement.v1'
        || settlement.jobId !== durable.jobId
        || settlement.effectKey !== binding.effectKey
        || settlement.evidenceLoopRootDigest !== outcome.evidenceLoopRootDigest
        || (applicationSecurityJoinSha256
          ? settlement.applicationSecurityJoinSha256 !== applicationSecurityJoinSha256
          : Object.hasOwn(settlement, 'applicationSecurityJoinSha256'))
        || (brokerValueFlowAttestationSha256
          ? settlement.applicationBrokerOperationValueFlowAttestationSha256
            !== brokerValueFlowAttestationSha256
          : Object.hasOwn(
            settlement,
            'applicationBrokerOperationValueFlowAttestationSha256',
          ))
        || (phaseIntentSha256
          ? settlement.applicationSecurityPhaseIntentSha256 !== phaseIntentSha256
            || (durablePhaseEvidence.phaseSettlementSha256 === null
              ? !SHA256_HEX.test(
                settlement.applicationSecurityPhaseSettlementSha256 ?? '',
              )
              : settlement.applicationSecurityPhaseSettlementSha256
                !== durablePhaseEvidence.phaseSettlementSha256)
          : Object.hasOwn(settlement, 'applicationSecurityPhaseIntentSha256')
            || Object.hasOwn(settlement, 'applicationSecurityPhaseSettlementSha256'))) {
        throw new VerifiedActionEngineError(
          'graph_recovery_outcome_invalid',
          'durable graph attempt settlement differs from its readback outcome',
        );
      }
    }
    return this.#commitGraphEffectSettlement({
      durable,
      state,
      binding,
      mutationEvidence,
      readbackEvidence: readback,
      stateChange,
      reasonCode: outcome.reasonCode,
      verified: successful,
      recoveredDurableOutcome: true,
    });
  }

  async #commitGraphEffectSettlement({
    durable,
    state,
    binding,
    mutationEvidence,
    readbackEvidence,
    stateChange,
    reasonCode,
    verified,
    verifiedResponseProjection = null,
    response = null,
    request = null,
    recoveredDurableOutcome = false,
  }) {
    const graph = state.capabilityBody.operationGraph;
    const settlement = state.capabilityBody.settlementPlan;
    const applicationSecurityJoinSha256 = state.applicationSecurityJoinBinding?.joinSha256
      ?? state.applicationBrokerLifecyclePhaseBinding?.artifact?.attestationSha256
      ?? (SHA256_HEX.test(durable.publicState?.applicationSecurityJoinSha256 ?? '')
        ? durable.publicState.applicationSecurityJoinSha256 : null);
    const status = verified ? 'verified' : 'unknown_outcome';
    const outcomePhase = verified ? 'verified_effect' : 'uncertain';
    const settlementPhase = verified ? 'settled_success' : 'settled_uncertain';
    const durablePhaseEvidence = this.journal
      .readApplicationSecurityPhaseEvidence(durable.jobId);
    let validatedPhaseIntent = null;
    if (durablePhaseEvidence) {
      try {
        validatedPhaseIntent = validateApplicationSecurityPhaseIntent(
          durablePhaseEvidence.phaseIntent,
          {
            trustedKeyIds: [this.signer.keyId],
            nowMs: this.now(),
            allowExpired: true,
          },
        );
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'application_security_phase_evidence_invalid',
          `D2 durable phase intent is invalid at settlement: ${error.message}`,
        );
      }
      const identity = validatedPhaseIntent.identity;
      if (durablePhaseEvidence.attemptId !== binding.attemptId
        || durablePhaseEvidence.requestSha256 !== binding.resolvedRequestSha256
        || durablePhaseEvidence.phaseIntentSha256
          !== validatedPhaseIntent.artifact.phaseIntentSha256
        || identity.jobId !== durable.jobId
        || identity.attemptId !== binding.attemptId
        || identity.capabilityId !== state.capability.capabilityId
        || identity.sessionScopeId !== state.capabilityBody.sessionScopeId
        || identity.effectKey !== binding.effectKey
        || identity.requestDigest !== binding.resolvedRequestSha256
        || identity.graphDigest !== graph.graphDigest
        || identity.settlementDigest !== settlement.settlementDigest
        || identity.effectNodeId !== settlement.effectNodeId) {
        throw new VerifiedActionEngineError(
          'application_security_phase_evidence_binding_invalid',
          'D2 durable phase intent differs from the settling graph attempt',
        );
      }
    }
    const applicationSecurityPhaseIntentSha256 =
      validatedPhaseIntent?.artifact.phaseIntentSha256 ?? null;
    const expectedBrokerValueFlowAttestationSha256 =
      state.applicationBrokerOperationValueFlowBinding?.attestationSha256 ?? null;
    const durableBrokerValueFlowEvidence =
      checkedDurableApplicationBrokerOperationValueFlowEvidence({
        journal: this.journal,
        durable,
        binding,
        phaseEvidence: validatedPhaseIntent ? {
          row: durablePhaseEvidence,
          validated: validatedPhaseIntent,
        } : null,
        required: expectedBrokerValueFlowAttestationSha256 !== null,
        attestationSha256: expectedBrokerValueFlowAttestationSha256,
        signer: this.signer,
      });
    const applicationBrokerOperationValueFlowAttestationSha256 =
      durableBrokerValueFlowEvidence?.row.attestationSha256 ?? null;
    const evidenceLoop = createActionEvidenceLoop({
      decision: state.devDecision,
      capabilityId: state.capability.capabilityId,
      operationId: settlement.effectNodeId,
      intention: state.intention,
      request: state.requestEvidence,
      approval: {
        challenge: state.approval.challenge,
        permitDigest: state.approval.permitDigest,
        expiresMs: state.approval.expiresMs,
        ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
        ...(applicationSecurityPhaseIntentSha256 ? {
          applicationSecurityPhaseIntentSha256,
        } : {}),
        ...(applicationBrokerOperationValueFlowAttestationSha256 ? {
          applicationBrokerOperationValueFlowAttestationSha256,
        } : {}),
      },
      before: state.beforeReadback,
      response: mutationEvidence,
      stateChange,
      readback: readbackEvidence,
      settlement: { status, reasonCode, dispatchCount: 1, automaticRedispatch: false },
      continuationCursor: {
        jobId: durable.jobId,
        attemptId: binding.attemptId,
        phase: settlementPhase,
      },
    });
    let applicationSecurityPhaseSettlement = null;
    if (validatedPhaseIntent) {
      try {
        applicationSecurityPhaseSettlement =
          compileApplicationSecurityPhaseSettlement({
            phaseIntent: validatedPhaseIntent.artifact,
            evidenceLoopRootDigest: evidenceLoop.rootDigest,
            terminalStatus: status,
            signer: this.signer,
            // The durable journal supplies the actual settlement time. Keeping
            // the signed logical timestamp at the phase-intent instant makes
            // reconstruction byte-identical after a crash between outcome and
            // the atomic closure import.
            createdAtMs: validatedPhaseIntent.predicate.createdAtMs,
          });
      } catch (error) {
        throw new VerifiedActionEngineError(
          error.code ?? 'application_security_phase_settlement_invalid',
          `D2 phase settlement refused: ${error.message}`,
        );
      }
    }
    const applicationSecurityPhaseSettlementSha256 =
      applicationSecurityPhaseSettlement?.phaseSettlementSha256 ?? null;
    const outcomeDetail = {
      schema: 'apc-graph-readback-outcome.v1',
      jobId: durable.jobId,
      effectKey: binding.effectKey,
      readback: readbackEvidence,
      stateChange,
      reasonCode,
      evidenceLoopRootDigest: evidenceLoop.rootDigest,
      ...(applicationSecurityPhaseIntentSha256 ? {
        applicationSecurityPhaseIntentSha256,
        applicationSecurityPhaseSettlementSha256,
      } : {}),
      ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
      ...(applicationBrokerOperationValueFlowAttestationSha256 ? {
        applicationBrokerOperationValueFlowAttestationSha256,
      } : {}),
    };
    const settlementDetail = {
      schema: 'apc-graph-readback-settlement.v1',
      jobId: durable.jobId,
      effectKey: binding.effectKey,
      evidenceLoopRootDigest: evidenceLoop.rootDigest,
      ...(applicationSecurityPhaseIntentSha256 ? {
        applicationSecurityPhaseIntentSha256,
        applicationSecurityPhaseSettlementSha256,
      } : {}),
      ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
      ...(applicationBrokerOperationValueFlowAttestationSha256 ? {
        applicationBrokerOperationValueFlowAttestationSha256,
      } : {}),
    };
    const projectionRecord = verified && verifiedResponseProjection && response && request ? {
      projection: verifiedResponseProjection,
      responseSha256: response.bodySha256,
      requestDigest: request.requestDigest,
      verified: true,
    } : null;
    const receipt = publicStatus(durable.jobId, state.capability.capabilityId, status, {
      attemptId: binding.attemptId,
      effectKey: binding.effectKey,
      requestDigest: binding.resolvedRequestSha256,
      ...(applicationSecurityPhaseIntentSha256 ? {
        applicationSecurityPhaseIntentSha256,
        applicationSecurityPhaseSettlementSha256,
      } : {}),
      ...(applicationSecurityJoinSha256 ? { applicationSecurityJoinSha256 } : {}),
      ...(applicationBrokerOperationValueFlowAttestationSha256 ? {
        applicationBrokerOperationValueFlowAttestationSha256,
      } : {}),
      graph: {
        graphDigest: graph.graphDigest,
        settlementDigest: settlement.settlementDigest,
        evaluationDigest: readbackEvidence.evaluationDigest ?? null,
        ...(recoveredDurableOutcome && verified && !projectionRecord ? {
          projectionRecovery: 'historical_settlement_only',
        } : {}),
      },
      mutation: mutationEvidence,
      beforeReadback: state.beforeReadback,
      readback: readbackEvidence,
      ...(projectionRecord ? {
        verifiedResponseProjection: state.authenticatedAdapterCapabilityBinding ? {
          schema: 'apc-private-response-projection-reference.v1',
          nodeId: verifiedResponseProjection.nodeId,
          projectionDigest: sha256(canonicalJson(projectionRecord)),
          responseSha256: response.bodySha256,
          requestDigest: request.requestDigest,
          verified: true,
        } : projectionRecord,
      } : {}),
      stateChange,
      ...(reasonCode ? { reasonCode } : {}),
      dev: {
        manifestDigest: state.devDecision.manifestDigest,
        decisionId: state.devDecision.decisionId,
        tier: state.devDecision.tier,
        ...(state.idempotencyIdentity ? { idempotency: state.idempotencyIdentity } : {}),
        ...(state.capabilityBody.lifecyclePlan ? {
          lifecycleDigest: state.capabilityBody.lifecyclePlan.lifecycleDigest,
          lifecycleEffectRole: state.capabilityBody.lifecyclePhase.role,
          automaticAdvance: false,
        } : {}),
      },
      evidenceLoop,
      dispatched: true,
      dispatchCount: 1,
      mutationDispatchCount: 1,
      automaticRedispatch: false,
      verified,
    });
    await this.#injectGraphFault('before_graph_settlement_commit', {
      jobId: durable.jobId,
      attemptId: binding.attemptId,
      outcomePhase,
      settlementPhase,
    });
    const committed = this.journal.commitGraphSettlement({
      jobId: durable.jobId,
      attemptId: binding.attemptId,
      outcomePhase,
      outcomeDetail,
      settlementPhase,
      settlementDetail,
      terminalPhase: status,
      receipt,
      evidenceLoop,
      applicationSecurityPhaseSettlement,
    });
    if (projectionRecord && state.authenticatedAdapterCapabilityBinding) {
      this.privateVerifiedResponseProjections.set(durable.jobId, projectionRecord);
    }
    await this.#injectGraphFault('after_graph_settlement_commit', {
      jobId: durable.jobId,
      attemptId: binding.attemptId,
      outcomePhase,
      settlementPhase,
    });
    return committed;
  }

  async #settleGraphEffect({ durable, state, binding, mutationEvidence }) {
    const graph = state.capabilityBody.operationGraph;
    const settlement = state.capabilityBody.settlementPlan;
    await this.#injectGraphFault('before_readback', { jobId: durable.jobId, attemptId: binding.attemptId });
    let response;
    let request;
    try {
      request = materializeOperationGraphActionRequest(graph, {
        nodeId: settlement.readbackNodeId,
        arguments: state.typedArguments,
        responses: state.graphResponses ?? new Map(),
      });
      response = await state.session.dispatch(request);
    } catch (error) {
      if (new Set(['session_transport_failed', 'session_body_failed']).has(error.code)) {
        return durable.publicState;
      }
      throw error;
    }
    await this.#injectGraphFault('after_readback_response', { jobId: durable.jobId, attemptId: binding.attemptId });
    let evaluation = null;
    let readbackEvidence;
    let verifiedResponseProjection = null;
    try {
      if (response.redirect) throw new VerifiedActionEngineError('readback_redirect_refused', 'independent graph readback attempted a redirect');
      const readbackNode = graph.nodes.find(node => node.id === settlement.readbackNodeId);
      if (!readbackNode.response.successStatuses.includes(response.status)) {
        throw new VerifiedActionEngineError(
          'operation_status_failed',
          `${settlement.readbackNodeId} returned undeclared HTTP ${response.status}`,
        );
      }
      const body = projectedResponseBody(response, readbackNode);
      verifiedResponseProjection = compileOperationGraphResponseProjection(graph, {
        nodeId: settlement.readbackNodeId,
        responseBody: body,
        arguments: state.typedArguments,
      });
      const settlementResponses = new Map(state.graphResponseEvidence ?? []);
      settlementResponses.set(settlement.readbackNodeId, {
        body: verifiedResponseProjection,
        bodySha256: response.bodySha256,
        requestDigest: request.requestDigest,
        verified: true,
      });
      evaluation = settlement.schema === 'apc-operation-graph-status-settlement.v1'
        ? evaluateOperationGraphStatusSettlement({
          graph,
          settlement,
          responses: new Map([[settlement.readbackNodeId, {
            status: response.status,
            responseSha256: response.bodySha256,
            requestDigest: request.requestDigest,
            verified: true,
            ...(settlement.evidence.some(item =>
              item?.role === 'authenticated-live-baseline') ? {
              body: response.body,
              headers: response.headers ?? {},
            } : {}),
          }]]),
        })
        : settlement.schema === 'apc-operation-graph-correlation-settlement.v1'
          ? evaluateOperationGraphCorrelationSettlement({
            graph,
            settlement,
            verifiedResponseProjections: new Map([[settlement.readbackNodeId, {
              projection: verifiedResponseProjection,
              responseSha256: response.bodySha256,
              requestDigest: request.requestDigest,
              verified: true,
            }]]),
          })
          : evaluateOperationGraphSettlement({
            graph,
            settlement,
            arguments: state.typedArguments,
            responses: settlementResponses,
          });
      readbackEvidence = {
        operationId: settlement.readbackNodeId,
        requestDigest: request.requestDigest,
        status: response.status,
        responseSha256: response.bodySha256,
        outcome: evaluation.outcome,
        identityComplete: evaluation.identityComplete ?? evaluation.outcome === 'effect',
        stateSatisfied: evaluation.stateSatisfied ?? evaluation.outcome === 'effect',
        evaluationDigest: evaluation.evaluationDigest,
      };
    } catch (error) {
      readbackEvidence = {
        operationId: settlement.readbackNodeId,
        requestDigest: request.requestDigest,
        status: response.status,
        responseSha256: response.bodySha256,
        reasonCode: error.code ?? 'readback_failed',
        diagnostic: error.message ?? 'readback evaluation failed',
      };
    }
    const verified = evaluation?.outcome === 'effect';
    const reasonCode = verified ? null : readbackEvidence.reasonCode ?? 'graph_settlement_assertions_unproved';
    const stateChange = {
      classification: verified ? 'expected' : 'unknown',
      identityComplete: evaluation?.identityComplete ?? verified,
      stateSatisfied: evaluation?.stateSatisfied ?? verified,
      beforeAbsenceProved: state.beforeReadback.absenceProved,
    };
    return this.#commitGraphEffectSettlement({
      durable,
      state,
      binding,
      mutationEvidence,
      readbackEvidence,
      stateChange,
      reasonCode,
      verified,
      verifiedResponseProjection,
      response,
      request,
    });
  }

  async #injectGraphFault(phase, context) {
    if (typeof this.graphFaultInjector === 'function') await this.graphFaultInjector(phase, context);
  }

  status(jobId) {
    if (this.#isSourceJob(jobId)) return this.#sourceRuntime().status(jobId);
    const durable = this.journal.readJob(jobId);
    if (!durable) throw new VerifiedActionEngineError('job_not_found', 'job does not exist');
    if (!TERMINAL_PHASES.has(durable.phase) && (!this.jobs.has(jobId) || durable.ownerGeneration !== this.ownerGeneration)) {
      const recovery = this.journal.readGraphJobRecovery(jobId);
      const recoveryAttempt = recovery
        ? readGraphRecoveryAttempt(this.journal, durable) : null;
      if (recovery && isGraphRecoveryWindow(durable, recoveryAttempt)) {
        const settlementImport = GRAPH_DURABLE_OUTCOME_PHASES
          .has(recoveryAttempt?.attempt.phase)
          || GRAPH_DURABLE_SETTLEMENT_PHASES.has(recoveryAttempt?.attempt.phase);
        return {
          ...durable.publicState,
          status: 'verifying',
          recovery: settlementImport
            ? 'register_the_same_session_scope_then_finalize_durable_settlement'
            : 'register_the_same_session_scope_then_resume_readback_only',
          recoveryNetworkRequests: settlementImport ? 0 : 1,
          automaticRedispatch: false,
        };
      }
      return this.#settleLostOwner(durable);
    }
    return durable.publicState;
  }

  #settleLostOwner(durable) {
    if (TERMINAL_PHASES.has(durable.phase)) return durable.publicState;
    const possibleEffect = new Set(['dispatch_intent_durable', 'dispatching', 'verifying']).has(durable.phase);
    const status = possibleEffect ? 'unknown_outcome' : 'reauth_required';
    const detail = {
      reasonCode: 'session_owner_lost',
      dispatched: possibleEffect,
    };
    if (possibleEffect) {
      const approvalEvent = durable.events.find(event => event.phase === 'approval_required');
      const dev = approvalEvent?.detail?.dev;
      const binding = this.journal.readSettlementBindingForJob(durable.jobId);
      if (dev?.evidencePrelude && binding) {
        const decision = {
          schema: 'apc-dev-policy-decision.v1',
          decisionId: dev.decisionId,
          decision: 'admit',
          tier: dev.tier,
          manifestDigest: dev.manifestDigest,
        };
        const unknown = { reasonCode: 'session_owner_lost' };
        const evidenceLoop = createActionEvidenceLoop({
          decision,
          capabilityId: durable.capabilityId,
          operationId: dev.evidencePrelude.operationId,
          intention: dev.evidencePrelude.intention,
          request: dev.evidencePrelude.request,
          approval: {
            challenge: approvalEvent.detail.approval.challenge,
            permitDigest: binding.approvalSha256,
            expiresMs: approvalEvent.detail.approval.expiresMs,
          },
          before: dev.evidencePrelude.before,
          response: { transport: 'unknown', ...unknown },
          stateChange: { classification: 'unknown', ...unknown },
          readback: unknown,
          settlement: { status: 'unknown_outcome', ...unknown },
          continuationCursor: { jobId: durable.jobId, attemptId: binding.attemptId, phase: durable.phase },
        });
        this.journal.recordEvidenceLoop({
          loop: evidenceLoop,
          kind: 'dev_action',
          attemptId: binding.attemptId,
          jobId: durable.jobId,
        });
        detail.dev = { manifestDigest: dev.manifestDigest, decisionId: dev.decisionId, tier: dev.tier };
        detail.evidenceLoop = evidenceLoop;
      }
    }
    const publicState = publicStatus(durable.jobId, durable.capabilityId, status, detail);
    this.journal.transitionJob(durable.jobId, status, publicState);
    return publicState;
  }

  async close() {
    this.#sourceActions?.close();
    for (const session of this.sessions.values()) await session.close?.();
    this.sessions.clear();
    this.jobs.clear();
    this.privateRecoveryArguments.clear();
    this.privateVerifiedResponseProjections.clear();
    if (this.ownsJournal) this.journal.close();
  }
}
