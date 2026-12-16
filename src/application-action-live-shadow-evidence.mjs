import { createHash } from 'node:crypto';

import {
  compileEvidenceBackedApplicationActionAdapterCandidate,
} from './adapter-candidate.mjs';
import {
  checkAdapterCurrentEvidence,
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import { validateAdapterLiveShadowReceipt } from './adapter-live-shadow.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileOperationGraphActionProgramCandidate,
} from './operation-graph-action-program.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const VERIFIER_VERSION = 'r43f30-action-shadow-trial-v1';
const LIVE_SHADOW_VERSION = 'r43f29-action-live-shadow-v1';
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class ApplicationActionLiveShadowEvidenceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationActionLiveShadowEvidenceError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireDigest(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function currentProgram(graph, settlement, beforeStatus, beforeNodeId) {
  return compileOperationGraphActionProgramCandidate({
    graph,
    settlement,
    candidate: {
      schema: 'apc-operation-graph-action-program-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass: settlement.resourceClass,
      settlementDigest: settlement.settlementDigest,
      precondition: {
        kind: 'fresh_absence_readback_status',
        nodeId: beforeNodeId,
        expectedStatus: beforeStatus,
      },
    },
  });
}

export function applicationActionProgramTopologyDigest(lifecycle) {
  const phase = lifecycle?.phases?.[0];
  const settlement = lifecycle?.settlements?.[0];
  const core = {
    phaseIndex: 0,
    role: phase?.role,
    effectNodeId: phase?.effectNodeId,
    readbackNodeId: phase?.readbackNodeId,
    settlementSchema: settlement?.schema,
  };
  if (phase?.guard?.nodeId !== phase?.readbackNodeId) {
    core.serverIdentityGuard = {
      kind: phase?.guard?.kind,
      nodeId: phase?.guard?.nodeId,
      expectedStatus: phase?.guard?.expectedStatus,
    };
  }
  return sha256(canonicalJson(core));
}

function validatedParent(journal, jobId, currentEvidenceCheck) {
  if (!journal || typeof journal.readJob !== 'function'
    || typeof journal.readGraphJobRecovery !== 'function'
    || typeof journal.readApplicationActionLiveShadowReceipt !== 'function'
    || typeof journal.read !== 'function'
    || typeof journal.readReadBinding !== 'function'
    || typeof journal.readOneShotReadAuthorization !== 'function') {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_journal_invalid',
      'action shadow accumulation requires an APC attempt journal',
    );
  }
  if (!UUID.test(jobId ?? '')) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_job_invalid',
      'action shadow accumulation requires a valid action job ID',
    );
  }
  validateAdapterCurrentEvidenceCheck(currentEvidenceCheck);
  const row = journal.readJob(jobId);
  const recovered = journal.readGraphJobRecovery(jobId);
  const payload = recovered?.payload;
  const graph = payload?.capability?.body?.operationGraph;
  const settlement = payload?.capability?.body?.settlementPlan;
  if (!row || row.phase !== 'verified' || row.publicState?.status !== 'verified'
    || payload?.schema !== 'apc-operation-graph-action-recovery.v1'
    || !graph || !settlement || ![404, 410].includes(row.publicState?.beforeReadback?.status)) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_parent_invalid',
      'action shadow parent is not one complete verified application action',
    );
  }
  let candidate;
  let lifecycle;
  try {
    candidate = compileEvidenceBackedApplicationActionAdapterCandidate({ journal, jobId });
    lifecycle = currentProgram(
      graph,
      settlement,
      row.publicState.beforeReadback.status,
      row.publicState.beforeReadback.operationId,
    );
  } catch (error) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_parent_invalid',
      `action shadow parent does not reproduce its adapter evidence: ${error.message}`,
    );
  }
  const regenerated = checkAdapterCurrentEvidence({
    falsified: currentEvidenceCheck.sourceFalsification,
    currentGraph: graph,
    currentLifecycle: lifecycle,
  });
  const sourceAdapter = currentEvidenceCheck.sourceFalsification
    .sourceMinimization.sourceReconciliation.adapter;
  if (currentEvidenceCheck.status !== 'current_evidence_matched_candidate'
    || currentEvidenceCheck.decision.mayProceedToLiveShadow !== true
    || regenerated.currentEvidenceCheckDigest
      !== currentEvidenceCheck.currentEvidenceCheckDigest
    || canonicalJson(regenerated) !== canonicalJson(currentEvidenceCheck)
    || candidate.adapterDigest !== sourceAdapter.adapterDigest
    || candidate.portableProgram.portableProgramDigest
      !== currentEvidenceCheck.sourceFalsification.sourceMinimization
        .portableProgram.portableProgramDigest) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_current_check_stale',
      'action shadow current-evidence check does not reproduce against its durable job',
    );
  }
  return { row, payload, graph, settlement, lifecycle, candidate };
}

function validateReceiptBinding({ journal, row, graph, settlement, lifecycle, receipt, check }) {
  try {
    validateAdapterLiveShadowReceipt(receipt);
  } catch (error) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_receipt_invalid',
      `action shadow receipt is invalid: ${error.message}`,
    );
  }
  const projection = row.publicState.verifiedResponseProjection;
  const attempt = journal.read(receipt.candidate.journalAttemptId);
  const binding = journal.readReadBinding(receipt.candidate.journalAttemptId);
  const authorization = journal.readOneShotReadAuthorization(receipt.shadowCapabilityId);
  const responseEvent = attempt?.events?.find(item => item.phase === 'response_recorded');
  const verifiedEvent = attempt?.events?.find(item => item.phase === 'verified');
  const program = check.sourceFalsification.sourceMinimization.portableProgram;
  const mismatches = [
    ['receipt.verifierVersion', receipt.verifierVersion === LIVE_SHADOW_VERSION],
    ['receipt.status', receipt.status === 'live_shadow_matched_edge'],
    ['receipt.sourceCapabilityId', receipt.sourceCapabilityId === row.capabilityId],
    ['receipt.currentEvidenceCheckDigest', receipt.currentEvidenceCheckDigest
      === check.currentEvidenceCheckDigest],
    ['receipt.currentGraphDigest', receipt.currentGraphDigest === graph.graphDigest],
    ['receipt.currentLifecycleDigest', receipt.currentLifecycleDigest === lifecycle.lifecycleDigest],
    ['receipt.portableProgramDigest', receipt.portableProgramDigest
      === program.portableProgramDigest],
    ['receipt.effectNodeId', receipt.effectNodeId === settlement.effectNodeId],
    ['receipt.readbackNodeId', receipt.readbackNodeId === settlement.readbackNodeId],
    ['receipt.control.requestDigest', receipt.control.requestDigest === projection?.requestDigest],
    ['receipt.control.responseSha256', receipt.control.responseSha256
      === projection?.responseSha256],
    ['receipt.control.projectionDigest', receipt.control.projectionDigest
      === sha256(canonicalJson(projection?.projection))],
    ['receipt.targetRequests', receipt.targetRequests === 1],
    ['receipt.mutationRequests', receipt.mutationRequests === 0],
    ['receipt.primaryAuthority', receipt.decision.primaryResultAuthority === true],
    ['receipt.accumulation', receipt.decision.mayAccumulatePromotionEvidence === true],
    ['attempt.kind', attempt?.kind === 'read'],
    ['attempt.phase', attempt?.phase === 'verified'],
    ['attempt.request', attempt?.inputSha256 === receipt.candidate.requestDigest],
    ['binding.capabilityId', binding?.capabilityId === receipt.shadowCapabilityId],
    ['binding.operationId', binding?.operationId === settlement.readbackNodeId],
    ['binding.request', binding?.resolvedRequestSha256 === receipt.candidate.requestDigest],
    ['binding.session', binding?.sessionScopeId === row.sessionScopeId],
    ['authorization.attemptId', authorization?.attemptId
      === receipt.candidate.journalAttemptId],
    ['authorization.operationId', authorization?.operationId === settlement.readbackNodeId],
    ['authorization.request', authorization?.resolvedRequestSha256
      === receipt.candidate.requestDigest],
    ['authorization.session', authorization?.sessionScopeId === row.sessionScopeId],
    ['response.status', responseEvent?.detail?.status === receipt.candidate.responseStatus],
    ['response.digest', responseEvent?.detail?.bodySha256 === receipt.candidate.responseSha256],
    ['response.bytes', responseEvent?.detail?.decodedBytes === receipt.candidate.responseBytes],
    ['verified.digest', verifiedEvent?.detail?.bodySha256 === receipt.candidate.responseSha256],
  ].filter(([, matched]) => !matched).map(([field]) => field);
  if (mismatches.length > 0) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_binding_mismatch',
      `action shadow receipt is detached from its parent or one-shot read: ${mismatches.join(', ')}`,
    );
  }
  return { projection, attempt };
}

export function recordApplicationActionLiveShadowReceipt({
  journal,
  jobId,
  currentEvidenceCheck,
  receipt,
} = {}) {
  const parent = validatedParent(journal, jobId, currentEvidenceCheck);
  validateReceiptBinding({
    journal,
    row: parent.row,
    graph: parent.graph,
    settlement: parent.settlement,
    lifecycle: parent.lifecycle,
    receipt,
    check: currentEvidenceCheck,
  });
  if (typeof journal.appendApplicationActionLiveShadowReceipt !== 'function') {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_journal_invalid',
      'attempt journal cannot append action shadow evidence',
    );
  }
  journal.appendApplicationActionLiveShadowReceipt({
    jobId,
    sourceCapabilityId: receipt.sourceCapabilityId,
    currentEvidenceCheckDigest: receipt.currentEvidenceCheckDigest,
    portableProgramDigest: receipt.portableProgramDigest,
    receiptDigest: receipt.liveShadowReceiptDigest,
    receipt,
  });
  return {
    schema: 'apc-application-action-live-shadow-ledger-entry.v1',
    jobId,
    sourceCapabilityId: receipt.sourceCapabilityId,
    receiptDigest: receipt.liveShadowReceiptDigest,
    status: receipt.status,
  };
}

export function accumulateApplicationActionLiveShadowTrial({
  journal,
  jobId,
  currentEvidenceCheck,
} = {}) {
  const parent = validatedParent(journal, jobId, currentEvidenceCheck);
  const stored = journal.readApplicationActionLiveShadowReceipt(jobId);
  if (!stored || stored.jobId !== jobId
    || stored.sourceCapabilityId !== parent.row.capabilityId
    || stored.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_missing',
      'action job has no matching durable live-shadow receipt',
    );
  }
  const receipt = stored.receipt;
  const { projection } = validateReceiptBinding({
    journal,
    row: parent.row,
    graph: parent.graph,
    settlement: parent.settlement,
    lifecycle: parent.lifecycle,
    receipt,
    check: currentEvidenceCheck,
  });
  if (stored.receiptDigest !== receipt.liveShadowReceiptDigest
    || stored.portableProgramDigest !== receipt.portableProgramDigest) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_ledger_mismatch',
      'durable action shadow row is detached from its receipt',
    );
  }
  const evidence = parent.candidate.source.evidence[0];
  const actionTopologyDigest = applicationActionProgramTopologyDigest(parent.lifecycle);
  const actionEvidenceRootDigest = sha256(canonicalJson({
    evidenceLoopRootDigest: evidence.evidenceLoopRootDigest,
    beforeReadbackRequestDigest: parent.row.publicState.beforeReadback.requestDigest,
    beforeReadbackResponseSha256: parent.row.publicState.beforeReadback.responseSha256,
    effectRequestDigest: parent.row.publicState.requestDigest,
    settlementProjectionDigest: sha256(canonicalJson(projection)),
    shadowReceiptDigest: receipt.liveShadowReceiptDigest,
  }));
  const inputPartitionDigest = parent.payload.intention?.argumentDigest;
  requireDigest(inputPartitionDigest, 'inputPartitionDigest');
  const sessionPartitionDigest = sha256(canonicalJson({
    sessionScopeId: parent.row.sessionScopeId,
  }));
  const subject = {
    schema: 'apc-application-action-live-shadow-subject.v1',
    jobId,
    graphDigest: parent.graph.graphDigest,
    lifecycleDigest: parent.lifecycle.lifecycleDigest,
    sessionScopeDigest: sessionPartitionDigest,
  };
  const core = {
    schema: 'apc-application-action-live-shadow-trial.v1',
    verifierVersion: VERIFIER_VERSION,
    status: 'complete_action_shadow_matched',
    subject,
    currentEvidenceCheckDigest: currentEvidenceCheck.currentEvidenceCheckDigest,
    portableProgramDigest: receipt.portableProgramDigest,
    inputPartitionDigest,
    actionTopologyDigest,
    actionEvidenceRootDigest,
    receiptDigest: receipt.liveShadowReceiptDigest,
    observedShadowTargetRequests: 1,
    accumulationTargetRequests: 0,
    accumulationMutationRequests: 0,
    rawValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferencesIncluded: false,
    decision: {
      schema: 'apc-application-action-live-shadow-trial-decision.v1',
      status: 'independent_trial_ready',
      currentEvidenceRechecked: true,
      completeActionShadowRechecked: true,
      mayProceedToIndependentTrial: true,
      mayProposePromotion: false,
      mayPromoteAdapter: false,
      mayIssueCapability: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
    },
  };
  const result = { ...core, actionShadowDigest: sha256(canonicalJson(core)) };
  validateApplicationActionLiveShadowTrial(result);
  return result;
}

export function validateApplicationActionLiveShadowTrial(value) {
  exactKeys(value, [
    'accumulationMutationRequests', 'accumulationTargetRequests', 'actionEvidenceRootDigest',
    'actionShadowDigest', 'actionTopologyDigest', 'currentEvidenceCheckDigest', 'decision',
    'inputPartitionDigest', 'materializedRequestsIncluded', 'observedShadowTargetRequests',
    'portableProgramDigest', 'rawValuesIncluded', 'receiptDigest', 'schema',
    'sessionReferencesIncluded', 'status', 'subject', 'verifierVersion',
  ], 'action shadow trial');
  exactKeys(value.subject, [
    'graphDigest', 'jobId', 'lifecycleDigest', 'schema', 'sessionScopeDigest',
  ], 'action shadow trial subject');
  exactKeys(value.decision, [
    'completeActionShadowRechecked', 'currentEvidenceRechecked', 'effectDispatchAuthority',
    'mayIssueCapability', 'mayProceedToIndependentTrial', 'mayPromoteAdapter',
    'mayProposePromotion', 'schema', 'status', 'warmReuseAuthority',
  ], 'action shadow trial decision');
  if (value.schema !== 'apc-application-action-live-shadow-trial.v1'
    || value.verifierVersion !== VERIFIER_VERSION
    || value.status !== 'complete_action_shadow_matched'
    || value.subject.schema !== 'apc-application-action-live-shadow-subject.v1'
    || !UUID.test(value.subject.jobId ?? '')
    || value.observedShadowTargetRequests !== 1
    || value.accumulationTargetRequests !== 0
    || value.accumulationMutationRequests !== 0
    || value.rawValuesIncluded !== false
    || value.materializedRequestsIncluded !== false
    || value.sessionReferencesIncluded !== false
    || value.decision.schema !== 'apc-application-action-live-shadow-trial-decision.v1'
    || value.decision.status !== 'independent_trial_ready'
    || value.decision.currentEvidenceRechecked !== true
    || value.decision.completeActionShadowRechecked !== true
    || value.decision.mayProceedToIndependentTrial !== true
    || value.decision.mayProposePromotion !== false
    || value.decision.mayPromoteAdapter !== false
    || value.decision.mayIssueCapability !== false
    || value.decision.warmReuseAuthority !== false
    || value.decision.effectDispatchAuthority !== false) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_invalid',
      'action shadow trial header or authority boundary is invalid',
    );
  }
  for (const [field, digest] of Object.entries({
    currentEvidenceCheckDigest: value.currentEvidenceCheckDigest,
    portableProgramDigest: value.portableProgramDigest,
    inputPartitionDigest: value.inputPartitionDigest,
    actionTopologyDigest: value.actionTopologyDigest,
    actionEvidenceRootDigest: value.actionEvidenceRootDigest,
    receiptDigest: value.receiptDigest,
    actionShadowDigest: value.actionShadowDigest,
    graphDigest: value.subject.graphDigest,
    lifecycleDigest: value.subject.lifecycleDigest,
    sessionScopeDigest: value.subject.sessionScopeDigest,
  })) requireDigest(digest, field);
  const core = clone(value);
  delete core.actionShadowDigest;
  if (sha256(canonicalJson(core)) !== value.actionShadowDigest) {
    throw new ApplicationActionLiveShadowEvidenceError(
      'application_action_shadow_evidence_digest_invalid',
      'action shadow trial digest is invalid',
    );
  }
  canonicalJson(value, { maxBytes: 256 * 1024 });
  return value;
}

export const applicationActionLiveShadowTrialVerifierVersion = () => VERIFIER_VERSION;
