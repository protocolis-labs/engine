import { approveStandaloneJob } from './request-standalone-relay.mjs';
import { createHash, createPublicKey, sign, verify } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateApplicationDevActionPackage,
  validateApplicationDevActionPackageForRecovery,
} from './application-dev-action-package.mjs';
import {
  bindApplicationActionRecoverySession,
  bindApplicationActionSettlementFinalizationSession,
  bindApplicationDevActionPackageSession,
  validateApplicationActionSessionBinding,
} from './application-action-broker-session.mjs';
import {
  executePreparedAdapterLiveShadowEdge,
  prepareAdapterLiveShadowEdge,
} from './adapter-live-shadow.mjs';
import {
  recordApplicationActionLiveShadowReceipt,
} from './application-action-live-shadow-evidence.mjs';
import {
  compileApplicationBrokerOperationErasureReconciliation,
} from './application-broker-operation-erasure.mjs';
import {
  compileApplicationBrokerOperationValueFlowAttestation,
} from './application-broker-operation-value-flow-attestation.mjs';
import { compileOperationGraphActionProgramCandidate } from './operation-graph-action-program.mjs';
import {
  compileClientFlowBrokerErasedOperationValueFlowProof,
} from './client-flow-lifecycle-value-flow.mjs';
import { VerifiedActionEngine } from './verified-action-engine.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const DECISION_ID = /^decision_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const PREFLIGHT_SIGNING_DOMAIN = Buffer.from('APC-APPLICATION-ACTION-PREFLIGHT-V1\0', 'utf8');
const RECOVERABLE_PHASES = new Set(['dispatch_intent_durable', 'dispatching', 'verifying']);
const RECOVERY_TERMINAL_PHASES = new Set(['verified', 'verified_no_effect', 'unknown_outcome']);
const RECOVERY_ATTEMPT_PHASES = new Set([
  'dispatch_intent_durable',
  'dispatching',
  'verifying',
  'verified_effect',
  'uncertain',
  'settled_success',
  'settled_uncertain',
]);
const DURABLE_SETTLEMENT_IMPORT_PHASES = new Set([
  'verified_effect',
  'uncertain',
  'settled_success',
  'settled_uncertain',
]);

function readApplicationActionRecoveryAttempt(journal, job) {
  const bindings = typeof journal.readSettlementBindingsForJob === 'function'
    ? journal.readSettlementBindingsForJob(job.jobId)
    : [journal.readSettlementBindingForJob?.(job.jobId)].filter(Boolean);
  const candidates = bindings.map(binding => ({
    binding,
    attempt: journal.read(binding.attemptId),
  })).filter(candidate => RECOVERY_ATTEMPT_PHASES.has(candidate.attempt?.phase));
  if (candidates.length > 1) {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_ambiguous',
      'multiple durable settlement attempts exist for one application action',
    );
  }
  if (candidates.length === 0) return null;
  const candidate = candidates[0];
  if (candidate.attempt.kind !== 'settlement'
    || candidate.binding.jobId !== job.jobId
    || candidate.binding.capabilityId !== job.capabilityId
    || candidate.binding.sessionScopeId !== job.sessionScopeId) {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_binding_invalid',
      'application action settlement attempt differs from its durable job',
    );
  }
  return candidate;
}

function hasDurableAttemptIntentSplit(journal, job, recoveryAttempt = null) {
  if (job.phase !== 'approved'
    || typeof journal.read !== 'function') return false;
  const candidate = recoveryAttempt ?? readApplicationActionRecoveryAttempt(journal, job);
  if (!candidate || candidate.attempt.phase !== 'dispatch_intent_durable') return false;
  const { binding, attempt } = candidate;
  if (attempt.kind !== 'settlement' || binding.jobId !== job.jobId
    || binding.capabilityId !== job.capabilityId
    || binding.sessionScopeId !== job.sessionScopeId) return false;
  const approvals = attempt.events.filter(event => event.phase === 'approved');
  const intents = attempt.events.filter(event => event.phase === 'dispatch_intent_durable');
  return approvals.length === 1 && intents.length === 1
    && approvals[0].detail?.jobId === job.jobId
    && approvals[0].detail?.approvalSha256 === binding.approvalSha256
    && intents[0].detail?.jobId === job.jobId
    && intents[0].detail?.effectKey === binding.effectKey
    && intents[0].detail?.requestSha256 === binding.resolvedRequestSha256;
}

export class ApplicationActionLaunchError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationActionLaunchError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function actionProjection(started) {
  return {
    capabilityId: started.capabilityId,
    effect: started.approval.effect,
    method: started.approval.method,
    destinationOrigin: started.approval.destinationOrigin,
    destinationPath: started.approval.destinationPath,
    bodySha256: started.approval.bodySha256,
    securityMaterialEpochDigest: started.approval.securityMaterialEpochDigest ?? null,
    securityMaterializationCommitment: started.approval.securityMaterializationCommitment ?? null,
    graphDigest: started.graph.graphDigest,
    settlementDigest: started.graph.settlementDigest,
    effectNodeId: started.graph.effectNodeId,
    readbackNodeId: started.graph.readbackNodeId,
    manifestDigest: started.dev.manifestDigest,
    decisionId: started.dev.decisionId,
    tier: started.dev.tier,
    idempotencyIdentityId: started.dev.idempotency?.identityId ?? null,
  };
}

function signedPreflight(unsigned, signer) {
  if (!signer?.privateKey || typeof signer.keyId !== 'string'
    || typeof signer.publicKeySpki !== 'string') {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_signer_invalid',
      'application action preflight signer is invalid',
    );
  }
  const bytes = Buffer.concat([
    PREFLIGHT_SIGNING_DOMAIN,
    Buffer.from(canonicalJson(unsigned), 'utf8'),
  ]);
  return {
    algorithm: 'Ed25519',
    keyId: signer.keyId,
    publicKeySpki: signer.publicKeySpki,
    value: sign(null, bytes, signer.privateKey).toString('base64'),
  };
}

export function compileStartedApplicationActionPreflight({
  applicationPackage,
  sessionBinding,
  session,
  started,
  signer,
  preflightId,
  trustedIdempotencyKeyIds = [signer?.keyId].filter(Boolean),
  nowMs = Date.now(),
} = {}) {
  if (!signer || !UUID.test(preflightId ?? '')
    || !Number.isSafeInteger(nowMs) || nowMs < 0
    || !Array.isArray(trustedIdempotencyKeyIds)
    || trustedIdempotencyKeyIds.length < 1
    || trustedIdempotencyKeyIds.some(keyId => typeof keyId !== 'string')) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_input_invalid',
      'started application action preflight requires its signer, identifier, trust roots, and clock',
    );
  }
  const packaged = validateApplicationDevActionPackage(applicationPackage, {
    trustedIdempotencyKeyIds,
    nowMs,
  });
  const binding = validateApplicationActionSessionBinding(sessionBinding);
  const lowering = packaged.application.lowering;
  if (!session || typeof session !== 'object' || Array.isArray(session)
    || typeof session.sessionRef !== 'string'
    || typeof session.sessionScopeId !== 'string'
    || typeof session.origin !== 'string'
    || !session.accountBinding
    || session.sessionRef !== `apc-application-action-session://${preflightId}`
    || binding.bindingScope !== 'full'
    || binding.packageDigest !== packaged.packageDigest
    || binding.graphDigest !== lowering.graph.graphDigest
    || binding.settlementDigest !== lowering.settlement.settlementDigest
    || !SHA256_HEX.test(binding.currentLoweringSha256)
    || binding.sessionScopeId !== session.sessionScopeId
    || binding.accountBindingSha256 !== sha256(canonicalJson(session.accountBinding))
    || session.origin !== new URL(packaged.invocation.entryUrl).origin) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_session_mismatch',
      'started application action preflight is detached from its exact live bound session',
    );
  }
  if (!started || typeof started !== 'object' || Array.isArray(started)
    || started.status !== 'approval_required' || started.dispatched !== false
    || !UUID.test(started.jobId ?? '')
    || !CAPABILITY_ID.test(started.capabilityId ?? '')
    || started.safePrerequisiteRequests !== 1 + binding.materialSourceReads
    || started.graph?.graphDigest !== lowering.graph.graphDigest
    || started.graph?.settlementDigest !== lowering.settlement.settlementDigest
    || started.graph?.effectNodeId !== lowering.settlement.effectNodeId
    || started.graph?.readbackNodeId !== lowering.settlement.readbackNodeId
    || started.dev?.manifestDigest !== packaged.manifestDigest
    || started.dev?.tier !== packaged.manifest.action.tier
    || !SHA256_HEX.test(started.approval?.challenge ?? '')
    || !Number.isSafeInteger(started.approval?.expiresMs)
    || started.approval.expiresMs <= nowMs) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_failed',
      'started application action is not one exact live approval-waiting package job',
    );
  }
  const projection = actionProjection(started);
  const core = {
    schema: 'apc-application-action-preflight.v1',
    status: 'approval_required',
    preflightId,
    packageDigest: packaged.packageDigest,
    sessionRef: session.sessionRef,
    sessionScopeId: session.sessionScopeId,
    sessionBinding: binding,
    action: projection,
    approval: {
      challenge: started.approval.challenge,
      expiresMs: started.approval.expiresMs,
    },
    preflightJobId: started.jobId,
    safePrerequisiteRequests: started.safePrerequisiteRequests,
    mutationDispatches: 0,
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  const unsigned = { ...core, preflightDigest: sha256(canonicalJson(core)) };
  const artifact = { ...unsigned, signature: signedPreflight(unsigned, signer) };
  return validateApplicationActionPreflight(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs,
  });
}

async function startBoundJob({
  packaged,
  session,
  signer,
  journal,
  now,
  applicationSecurityCompilerLineage = null,
  applicationBrokerOperationValueFlowAttestation = null,
}) {
  const bound = await bindApplicationDevActionPackageSession({
    applicationPackage: packaged,
    session,
    trustedIdempotencyKeyIds: [signer.keyId],
    nowMs: now(),
  });
  const engine = new VerifiedActionEngine({ signer, journal, now });
  try {
    engine.registerSession(bound.session);
    const started = await engine.startGraphJob({
      graph: packaged.application.lowering.graph,
      settlement: packaged.application.lowering.settlement,
      url: packaged.invocation.entryUrl,
      sessionScopeId: bound.session.sessionScopeId,
      intent: packaged.invocation.intent,
      arguments: packaged.invocation.arguments,
      devManifest: packaged.manifest,
      applicationSecurityCompilerLineage,
      applicationBrokerOperationValueFlowAttestation,
    });
    if (started.status !== 'approval_required' || started.dispatched !== false) {
      throw new ApplicationActionLaunchError(
        'application_action_preflight_failed',
        'application action did not stop at its exact approval boundary',
      );
    }
    return { bound, engine, started };
  } catch (error) {
    await engine.close().catch(() => undefined);
    throw error;
  }
}

export async function prepareApplicationActionPreflight({
  applicationPackage,
  session,
  signer,
  journal,
  preflightId,
  applicationSecurityCompilerEvidence = null,
  now = () => Date.now(),
} = {}) {
  if (!signer || !journal || !UUID.test(preflightId ?? '') || typeof now !== 'function') {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_input_invalid',
      'application action preflight requires its signer, journal, identifier, and clock',
    );
  }
  const packaged = validateApplicationDevActionPackage(applicationPackage, {
    trustedIdempotencyKeyIds: [signer.keyId],
    nowMs: now(),
  });
  let applicationSecurityCompilerLineage = null;
  let applicationBrokerOperationValueFlowEvidence = null;
  if (applicationSecurityCompilerEvidence !== null) {
    if (!applicationSecurityCompilerEvidence
      || typeof applicationSecurityCompilerEvidence !== 'object'
      || Array.isArray(applicationSecurityCompilerEvidence)) {
      throw new ApplicationActionLaunchError(
        'application_security_compiler_evidence_invalid',
        'D1 compiler evidence must be one bounded value-free evidence object',
      );
    }
    try {
      const { compileApplicationSecurityCompilerLineage } = await import(
        './application-security-split-join.mjs'
      );
      applicationSecurityCompilerLineage = compileApplicationSecurityCompilerLineage({
        ...applicationSecurityCompilerEvidence,
        applicationPackage: packaged,
        signer,
        trustedIdempotencyKeyIds: [signer.keyId],
        nowMs: now(),
      });
      if (applicationSecurityCompilerLineage.erasureProof.schema
          === 'apc-application-security-erasure-proof.v2') {
        const reconciliation =
          compileApplicationBrokerOperationErasureReconciliation({
            coldCandidate: applicationSecurityCompilerEvidence.coldCandidate,
            graph: packaged.application.lowering.graph,
            compilerLineage: applicationSecurityCompilerLineage.artifact,
            erasureProof: applicationSecurityCompilerLineage.erasureProof,
            trustedKeyIds: [signer.keyId],
          });
        const proof = compileClientFlowBrokerErasedOperationValueFlowProof({
          coldCandidate: applicationSecurityCompilerEvidence.coldCandidate,
          graph: packaged.application.lowering.graph,
          reconciliation,
          trustedKeyIds: [signer.keyId],
        });
        const attestation =
          compileApplicationBrokerOperationValueFlowAttestation({
            proof,
            coldCandidate: applicationSecurityCompilerEvidence.coldCandidate,
            graph: packaged.application.lowering.graph,
            signer,
            createdAtMs: now(),
            expiresAtMs: packaged.manifest.expiresMs,
          });
        applicationBrokerOperationValueFlowEvidence = {
          reconciliation,
          proof,
          attestation,
        };
      }
    } catch (error) {
      throw new ApplicationActionLaunchError(
        error.code ?? 'application_security_compiler_evidence_invalid',
        `D1 compiler lineage refused before broker preflight: ${error.message}`,
      );
    }
  }
  const { bound, engine, started } = await startBoundJob({
    packaged,
    session,
    signer,
    journal,
    now,
    applicationSecurityCompilerLineage,
    applicationBrokerOperationValueFlowAttestation:
      applicationBrokerOperationValueFlowEvidence?.attestation ?? null,
  });
  try {
    const artifact = compileStartedApplicationActionPreflight({
      applicationPackage: packaged,
      sessionBinding: bound.binding,
      session: bound.session,
      started,
      signer,
      preflightId,
      trustedIdempotencyKeyIds: [signer.keyId],
      nowMs: now(),
    });
    return {
      artifact,
      engine,
      ...(applicationSecurityCompilerLineage ? {
        applicationSecurity: applicationSecurityCompilerLineage,
      } : {}),
      ...(applicationBrokerOperationValueFlowEvidence ? {
        applicationBrokerOperationValueFlow:
          applicationBrokerOperationValueFlowEvidence,
      } : {}),
    };
  } catch (error) {
    await engine.close().catch(() => undefined);
    throw error;
  }
}

export function validateApplicationActionPreflight(input, {
  nowMs = Date.now(),
  trustedKeyIds,
  allowExpiredForRecovery = false,
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_invalid',
      `application action preflight is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'action', 'approval', 'authorityValuesPresent', 'dispatchAuthority', 'mutationDispatches',
    'packageDigest', 'preflightDigest', 'preflightId', 'preflightJobId',
    'safePrerequisiteRequests', 'schema', 'sessionBinding', 'sessionRef', 'sessionScopeId', 'signature',
    'status',
  ], 'application action preflight');
  exactKeys(value.approval, ['challenge', 'expiresMs'], 'application action preflight approval');
  exactKeys(value.signature, [
    'algorithm', 'keyId', 'publicKeySpki', 'value',
  ], 'application action preflight signature');
  exactKeys(value.action, [
    'bodySha256', 'capabilityId', 'decisionId', 'destinationOrigin', 'destinationPath',
    'effect', 'effectNodeId', 'graphDigest', 'idempotencyIdentityId', 'manifestDigest',
    'method', 'readbackNodeId', 'securityMaterialEpochDigest',
    'securityMaterializationCommitment', 'settlementDigest', 'tier',
  ], 'application action preflight projection');
  const binding = validateApplicationActionSessionBinding(value.sessionBinding);
  if (value.schema !== 'apc-application-action-preflight.v1'
    || value.status !== 'approval_required' || !UUID.test(value.preflightId ?? '')
    || !SHA256_HEX.test(value.packageDigest ?? '') || !SHA256_HEX.test(value.preflightDigest ?? '')
    || !SHA256_HEX.test(value.approval?.challenge ?? '')
    || !Number.isSafeInteger(value.approval?.expiresMs)
    || (!allowExpiredForRecovery && value.approval.expiresMs <= nowMs)
    || value.sessionRef !== `apc-application-action-session://${value.preflightId}`
    || value.sessionScopeId !== binding.sessionScopeId
    || value.packageDigest !== binding.packageDigest
    || !SHA256_HEX.test(value.action?.bodySha256 ?? '')
    || !SHA256_HEX.test(value.action?.graphDigest ?? '')
    || !SHA256_HEX.test(value.action?.settlementDigest ?? '')
    || !SHA256_HEX.test(value.action?.manifestDigest ?? '')
    || !DECISION_ID.test(value.action?.decisionId ?? '')
    || !CAPABILITY_ID.test(value.action?.capabilityId ?? '')
    || !(
      value.action.securityMaterialEpochDigest === null
        && value.action.securityMaterializationCommitment === null
      || SHA256_HEX.test(value.action.securityMaterialEpochDigest ?? '')
        && SHA256_HEX.test(value.action.securityMaterializationCommitment ?? '')
    )
    || value.action.idempotencyIdentityId === null
    || typeof value.action.idempotencyIdentityId !== 'string'
    || value.safePrerequisiteRequests !== 1 + binding.materialSourceReads
    || binding.bindingScope !== 'full' || value.mutationDispatches !== 0
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_invalid',
      'application action preflight envelope is invalid or expired',
    );
  }
  const { signature, ...unsigned } = value;
  const { preflightDigest, ...core } = unsigned;
  if (preflightDigest !== sha256(canonicalJson(core))) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_invalid',
      'application action preflight digest is invalid',
    );
  }
  let publicDer;
  let signatureBytes;
  try {
    publicDer = Buffer.from(signature.publicKeySpki, 'base64');
    signatureBytes = Buffer.from(signature.value, 'base64');
  } catch {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_signature_invalid',
      'application action preflight signature encoding is invalid',
    );
  }
  const derivedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  const trusted = new Set(Array.isArray(trustedKeyIds) ? trustedKeyIds : []);
  const signedBytes = Buffer.concat([
    PREFLIGHT_SIGNING_DOMAIN,
    Buffer.from(canonicalJson(unsigned), 'utf8'),
  ]);
  let verified = false;
  try {
    verified = signature.algorithm === 'Ed25519'
      && signature.keyId === derivedKeyId && trusted.has(signature.keyId)
      && verify(null, signedBytes, createPublicKey({
        key: publicDer,
        format: 'der',
        type: 'spki',
      }), signatureBytes);
  } catch {
    verified = false;
  }
  if (!verified) {
    throw new ApplicationActionLaunchError(
      'application_action_preflight_signature_invalid',
      'application action preflight signature is invalid or untrusted',
    );
  }
  return value;
}

function recoveryPayloadMatchesApproval(recovery, approved) {
  const payload = recovery?.payload;
  const body = payload?.capability?.body;
  let requestUrl;
  try {
    requestUrl = new URL(payload?.requestEvidence?.url);
  } catch {
    return false;
  }
  return payload?.schema === 'apc-operation-graph-action-recovery.v1'
    && payload?.capability?.capabilityId === approved.action.capabilityId
    && body?.operationGraph?.graphDigest === approved.action.graphDigest
    && body?.settlementPlan?.settlementDigest === approved.action.settlementDigest
    && body?.settlementPlan?.effectNodeId === approved.action.effectNodeId
    && body?.settlementPlan?.readbackNodeId === approved.action.readbackNodeId
    && payload?.devDecision?.manifestDigest === approved.action.manifestDigest
    && payload?.devDecision?.decisionId === approved.action.decisionId
    && payload?.devDecision?.tier === approved.action.tier
    && payload?.idempotencyIdentity?.identityId === approved.action.idempotencyIdentityId
    && payload?.requestEvidence?.method === approved.action.method
    && requestUrl.origin === approved.action.destinationOrigin
    && requestUrl.pathname === approved.action.destinationPath
    && payload?.requestEvidence?.bodySha256 === approved.action.bodySha256
    && (payload?.requestEvidence?.securityMaterialization?.materialEpochDigest ?? null)
      === approved.action.securityMaterialEpochDigest
    && (payload?.requestEvidence?.securityMaterialization?.materializationCommitment ?? null)
      === approved.action.securityMaterializationCommitment;
}

export function locateApplicationActionRecovery({
  applicationPackage,
  preflight,
  signer,
  journal,
} = {}) {
  if (!signer || !journal || typeof journal.findJobs !== 'function'
    || typeof journal.readGraphJobRecovery !== 'function') {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_input_invalid',
      'application action recovery requires its signer and durable journal',
    );
  }
  const approved = validateApplicationActionPreflight(preflight, {
    trustedKeyIds: [signer.keyId],
    allowExpiredForRecovery: true,
  });
  const packaged = validateApplicationDevActionPackageForRecovery(applicationPackage, {
    trustedIdempotencyKeyIds: [signer.keyId],
  });
  if (packaged.packageDigest !== approved.packageDigest) {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_package_mismatch',
      'application action recovery package differs from the approved action',
    );
  }
  const matches = journal.findJobs({
    capabilityId: approved.action.capabilityId,
    sessionScopeId: approved.sessionScopeId,
  }).map(job => ({
    job,
    recoveryAttempt: readApplicationActionRecoveryAttempt(journal, job),
  })).filter(({ job, recoveryAttempt }) => ((RECOVERABLE_PHASES.has(job.phase)
      && recoveryAttempt !== null)
      || (RECOVERY_TERMINAL_PHASES.has(job.phase) && recoveryAttempt !== null)
      || hasDurableAttemptIntentSplit(journal, job, recoveryAttempt))
    && recoveryPayloadMatchesApproval(journal.readGraphJobRecovery(job.jobId), approved));
  if (matches.length !== 1) {
    throw new ApplicationActionLaunchError(
      matches.length === 0
        ? 'application_action_recovery_not_found'
        : 'application_action_recovery_ambiguous',
      matches.length === 0
        ? 'no exact post-intent application action is available for readback recovery'
        : 'multiple exact application actions require an explicit recovery decision',
    );
  }
  const { job, recoveryAttempt } = matches[0];
  const durableSettlementImport = DURABLE_SETTLEMENT_IMPORT_PHASES
    .has(recoveryAttempt.attempt.phase);
  return {
    schema: 'apc-application-action-recovery-location.v1',
    status: RECOVERY_TERMINAL_PHASES.has(job.phase)
      ? 'terminal'
      : durableSettlementImport
        ? 'settlement_finalize_required'
        : 'readback_required',
    preflightId: approved.preflightId,
    packageDigest: packaged.packageDigest,
    jobId: job.jobId,
    phase: job.phase,
    sessionRef: approved.sessionRef,
    sessionScopeId: approved.sessionScopeId,
    mutationDispatches: 0,
    automaticRedispatch: false,
    publicState: job.publicState,
  };
}

export async function resumeApplicationActionRecovery({
  applicationPackage,
  preflight,
  location,
  session,
  signer,
  journal,
  now = () => Date.now(),
} = {}) {
  if (typeof now !== 'function') {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_input_invalid',
      'application action recovery requires a clock',
    );
  }
  const current = locateApplicationActionRecovery({
    applicationPackage,
    preflight,
    signer,
    journal,
  });
  if (canonicalJson({ ...current, publicState: null })
    !== canonicalJson({ ...location, publicState: null })) {
    throw new ApplicationActionLaunchError(
      'application_action_recovery_changed',
      'application action recovery state changed after it was selected',
    );
  }
  if (current.status === 'terminal') {
    const core = {
      schema: 'apc-application-action-recovery-result.v1',
      status: current.publicState.status,
      preflightId: current.preflightId,
      packageDigest: current.packageDigest,
      recoveredJobId: current.jobId,
      priorPhase: current.phase,
      receipt: current.publicState,
      recoveryMutationDispatches: 0,
      automaticRedispatch: false,
      authorityValuesPresent: false,
    };
    return { result: { ...core, resultDigest: sha256(canonicalJson(core)) }, engine: null };
  }
  const approved = validateApplicationActionPreflight(preflight, {
    trustedKeyIds: [signer.keyId],
    allowExpiredForRecovery: true,
  });
  const settlementFinalize = current.status === 'settlement_finalize_required';
  const bound = settlementFinalize
    ? bindApplicationActionSettlementFinalizationSession({
        applicationPackage,
        session,
        trustedIdempotencyKeyIds: [signer.keyId],
      })
    : await bindApplicationActionRecoverySession({
        applicationPackage,
        session,
        trustedIdempotencyKeyIds: [signer.keyId],
        nowMs: now(),
      });
  const bindingMismatch = settlementFinalize
    ? bound.binding.schema
        !== 'apc-application-action-settlement-finalization-binding.v1'
      || bound.binding.preflightNetworkRequests !== 0
      || bound.binding.dispatchAuthority !== false
      || bound.binding.packageDigest !== approved.packageDigest
      || bound.binding.graphDigest !== approved.action.graphDigest
      || bound.binding.settlementDigest !== approved.action.settlementDigest
      || bound.binding.sessionScopeId !== approved.sessionScopeId
      || bound.binding.accountBindingSha256
        !== approved.sessionBinding.accountBindingSha256
    : bound.binding.bindingScope !== 'readback_only'
      || bound.binding.readbackBindingDigest
        !== approved.sessionBinding.readbackBindingDigest;
  if (bindingMismatch) {
    await bound.session.close().catch(() => undefined);
    throw new ApplicationActionLaunchError(
      'application_action_recovery_rebind_mismatch',
      'fresh recovery security binding differs from the approved application action',
    );
  }
  const engine = new VerifiedActionEngine({ signer, journal, now });
  try {
    engine.registerSession(bound.session);
    const recoveryStatus = engine.status(current.jobId);
    const expectedRecovery = settlementFinalize
      ? 'register_the_same_session_scope_then_finalize_durable_settlement'
      : 'register_the_same_session_scope_then_resume_readback_only';
    if (recoveryStatus.recovery !== expectedRecovery
      || recoveryStatus.recoveryNetworkRequests !== (settlementFinalize ? 0 : 1)) {
      throw new ApplicationActionLaunchError(
        'application_action_recovery_phase_invalid',
        'application action is no longer in its exact durable recovery window',
      );
    }
    const receipt = await engine.resumeJob(current.jobId);
    const core = {
      schema: 'apc-application-action-recovery-result.v1',
      status: receipt.status,
      preflightId: approved.preflightId,
      packageDigest: current.packageDigest,
      recoveredJobId: current.jobId,
      priorPhase: current.phase,
      receipt,
      recoveryMutationDispatches: 0,
      automaticRedispatch: false,
      authorityValuesPresent: false,
    };
    return { result: { ...core, resultDigest: sha256(canonicalJson(core)) }, engine };
  } catch (error) {
    await engine.close().catch(() => undefined);
    throw error;
  }
}

export async function executeApplicationActionPreflight({
  applicationPackage,
  preflight,
  challenge,
  yes = false,
  session,
  signer,
  journal,
  adapterCurrentEvidenceCheck = null,
  shadowReadEngine = null,
  now = () => Date.now(),
} = {}) {
  if (yes !== true) {
    throw new ApplicationActionLaunchError(
      'application_action_approval_required',
      'application action execution requires explicit confirmation',
    );
  }
  const approved = validateApplicationActionPreflight(preflight, {
    nowMs: now(),
    trustedKeyIds: [signer.keyId],
  });
  if (challenge !== approved.approval.challenge) {
    throw new ApplicationActionLaunchError(
      'application_action_approval_mismatch',
      'application action approval challenge does not match the preflight',
    );
  }
  const packaged = validateApplicationDevActionPackage(applicationPackage, {
    trustedIdempotencyKeyIds: [signer.keyId],
    nowMs: now(),
  });
  if (packaged.packageDigest !== approved.packageDigest
    || session?.sessionRef !== approved.sessionRef
    || session?.sessionScopeId !== approved.sessionScopeId) {
    throw new ApplicationActionLaunchError(
      'application_action_rebind_mismatch',
      'application action execution inputs differ from the approved preflight',
    );
  }
  const { bound, engine, started } = await startBoundJob({
    packaged, session, signer, journal, now,
  });
  try {
    if (bound.binding.bindingScope !== 'full'
      || bound.binding.bindingDigest !== approved.sessionBinding.bindingDigest
      || canonicalJson(actionProjection(started)) !== canonicalJson(approved.action)) {
      throw new ApplicationActionLaunchError(
        'application_action_rebind_mismatch',
        'fresh broker preflight changed the approved request or security binding',
      );
    }
    const recovery = journal.readGraphJobRecovery(started.jobId)?.payload;
    let preparedLiveShadow = null;
    if (adapterCurrentEvidenceCheck !== null) {
      if (!shadowReadEngine || typeof shadowReadEngine.executeExactRead !== 'function') {
        throw new ApplicationActionLaunchError(
          'application_action_live_shadow_runtime_invalid',
          'application action live shadow requires APC current evidence and a verified read engine',
        );
      }
      if (recovery?.schema !== 'apc-operation-graph-action-recovery.v1') {
        throw new ApplicationActionLaunchError(
          'application_action_live_shadow_evidence_missing',
          'application action lacks its durable source capability before approval',
        );
      }
      const graph = packaged.application.lowering.graph;
      const settlement = packaged.application.lowering.settlement;
      const lifecycle = compileOperationGraphActionProgramCandidate({
        graph,
        settlement,
        candidate: {
          schema: 'apc-operation-graph-action-program-candidate.v1',
          graphDigest: graph.graphDigest,
          resourceClass: settlement.resourceClass,
          settlementDigest: settlement.settlementDigest,
          precondition: {
            kind: 'fresh_absence_readback_status',
            nodeId: recovery.beforeReadback.operationId,
            expectedStatus: recovery.beforeReadback.status,
          },
        },
      });
      const plan = prepareAdapterLiveShadowEdge({
        currentEvidenceCheck: adapterCurrentEvidenceCheck,
        currentGraph: graph,
        currentLifecycle: lifecycle,
        effectNodeId: settlement.effectNodeId,
        arguments: packaged.invocation.arguments,
      });
      preparedLiveShadow = { graph, lifecycle, plan };
    }
    await approveStandaloneJob({ engine,
      jobId: started.jobId,
      challenge: started.approval.challenge,
      yes: true,
    });
    const receipt = await engine.resumeJob(started.jobId);
    let liveShadow = null;
    if (preparedLiveShadow && receipt.status === 'verified') {
      if (!receipt.verifiedResponseProjection) {
        throw new ApplicationActionLaunchError(
          'application_action_live_shadow_evidence_missing',
          'verified action lacks its durable readback projection',
        );
      }
      liveShadow = await executePreparedAdapterLiveShadowEdge({
        plan: preparedLiveShadow.plan,
        currentEvidenceCheck: adapterCurrentEvidenceCheck,
        currentGraph: preparedLiveShadow.graph,
        currentLifecycle: preparedLiveShadow.lifecycle,
        sourceCapability: recovery.capability,
        verifiedResponseProjections: [receipt.verifiedResponseProjection],
        session: bound.session,
        signer,
        readEngine: shadowReadEngine,
      });
      recordApplicationActionLiveShadowReceipt({
        journal,
        jobId: started.jobId,
        currentEvidenceCheck: adapterCurrentEvidenceCheck,
        receipt: liveShadow,
      });
    }
    const core = {
      schema: 'apc-application-action-execution-result.v1',
      status: receipt.status,
      preflightId: approved.preflightId,
      preflightDigest: approved.preflightDigest,
      packageDigest: packaged.packageDigest,
      sessionBindingDigest: bound.binding.bindingDigest,
      approvedChallenge: approved.approval.challenge,
      reboundChallenge: started.approval.challenge,
      jobId: started.jobId,
      receipt,
      ...(adapterCurrentEvidenceCheck !== null ? { liveShadow } : {}),
      mutationDispatches: receipt.dispatched === true ? 1 : 0,
      automaticRedispatch: false,
      authorityValuesPresent: false,
    };
    return { result: { ...core, resultDigest: sha256(canonicalJson(core)) }, engine };
  } catch (error) {
    await engine.close().catch(() => undefined);
    throw error;
  }
}
