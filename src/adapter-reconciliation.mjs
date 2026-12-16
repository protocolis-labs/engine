import { createHash } from 'node:crypto';

import {
  adapterForgeVersion,
  applicationActionAdapterForgeVersion,
  compileEvidenceBackedApplicationActionAdapterCandidate,
  compileEvidenceBackedAdapterCandidate,
  declaredAdapterForgeVersion,
  validateAdapterCandidate,
} from './adapter-candidate.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { evaluateDeclaredPhaseGuard } from './declared-phase-lifecycle.mjs';
import {
  materializeOperationGraphNode,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import { evaluateOperationGraphSettlementFromProjections } from './operation-graph-settlement.mjs';
import { evaluateOperationGraphStatusSettlement } from './operation-graph-status-settlement.mjs';
import { evaluateOperationGraphCorrelationSettlement } from './operation-graph-correlation-settlement.mjs';
import { materializeOperationGraphActionEffectRequest } from './operation-graph-action-program.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const RECONCILIATION_VERSION = 'r32-projection-replay-v1';
const DECLARED_RECONCILIATION_VERSION = 'r43e1-declared-projection-replay-v1';
const ACTION_RECONCILIATION_VERSION = 'r43f25-action-projection-replay-v1';
const MINIMUM_RUNS = 2;
const MAXIMUM_RUNS = 16;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function declaredLifecycle(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

function actionProgram(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function lifecyclePhases(lifecycle) {
  return declaredLifecycle(lifecycle) || actionProgram(lifecycle)
    ? lifecycle.phases : lifecycle.phaseContracts;
}

function reconciliationVersion(adapter) {
  return adapter?.forgeVersion === applicationActionAdapterForgeVersion()
    ? ACTION_RECONCILIATION_VERSION
    : adapter?.forgeVersion === declaredAdapterForgeVersion()
    ? DECLARED_RECONCILIATION_VERSION
    : RECONCILIATION_VERSION;
}

export class AdapterReconciliationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterReconciliationError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function normalizedRunIds(runIds) {
  if (!Array.isArray(runIds) || runIds.length < MINIMUM_RUNS || runIds.length > MAXIMUM_RUNS
    || runIds.some(runId => !UUID.test(runId ?? ''))) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_runs_invalid',
      `reconciliation requires ${MINIMUM_RUNS}-${MAXIMUM_RUNS} lifecycle run IDs`,
    );
  }
  if (new Set(runIds).size !== runIds.length) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_run_duplicate',
      'reconciliation refuses duplicate lifecycle run IDs',
    );
  }
  return [...runIds].sort();
}

function adapterRecord(candidate) {
  return {
    schema: 'apc-adapter-reconciled-program.v1',
    forgeVersion: candidate.forgeVersion,
    adapterDigest: candidate.adapterDigest,
    portableProgram: candidate.portableProgram,
    replayContract: candidate.replayContract,
    minimality: candidate.minimality,
    invalidation: candidate.invalidation,
  };
}

function r31EvidenceCandidate(candidate) {
  return {
    candidateDigest: candidate.candidateDigest,
    source: candidate.source,
    promotion: candidate.promotion,
  };
}

function reconstructedCandidate(adapter, evidenceCandidate) {
  return {
    schema: 'apc-adapter-candidate.v1',
    status: 'candidate',
    dispatchAuthority: false,
    forgeVersion: adapter.forgeVersion,
    source: evidenceCandidate.source,
    portableProgram: adapter.portableProgram,
    replayContract: adapter.replayContract,
    minimality: adapter.minimality,
    invalidation: adapter.invalidation,
    promotion: evidenceCandidate.promotion,
    adapterDigest: adapter.adapterDigest,
    candidateDigest: evidenceCandidate.candidateDigest,
  };
}

function assertSameAdapter(candidate, expected) {
  if (candidate.adapterDigest !== expected.adapterDigest
    || canonicalJson(adapterRecord(candidate)) !== canonicalJson(expected)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_identity_mismatch',
      'lifecycle runs compiled to different adapter identities',
    );
  }
}

function replayDeclaredGuard({ journal, graph, lifecycle, phase, payload, child, projections }) {
  const guard = phase.guard;
  let request;
  try {
    request = materializeOperationGraphNode(graph, {
      nodeId: guard.nodeId,
      arguments: payload.typedArguments,
      verifiedResponseProjections: projections,
    });
  } catch (error) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_materialization_failed',
      `offline guard materialization failed for ${phase.effectNodeId}: ${error.message}`,
    );
  }
  const before = child.publicState?.beforeReadback;
  if (!before || before.operationId !== guard.nodeId
    || before.requestDigest !== request.requestDigest
    || !SHA256_HEX.test(before.responseSha256 ?? '') || !Number.isInteger(before.status)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_evidence_invalid',
      `declared guard evidence is missing or detached for ${phase.effectNodeId}`,
    );
  }
  if (guard.kind === 'precondition_status') {
    if (before.status !== guard.expectedStatus || before.absenceProved !== true) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_guard_evidence_invalid',
        `declared absence guard did not reproduce for ${phase.effectNodeId}`,
      );
    }
    const evaluation = evaluateDeclaredPhaseGuard({
      graph,
      lifecycle,
      phaseIndex: phase.index,
      arguments: payload.typedArguments,
      response: {
        nodeId: guard.nodeId,
        requestDigest: request.requestDigest,
        status: before.status,
        responseSha256: before.responseSha256,
        verified: true,
      },
    });
    if (evaluation.outcome !== 'satisfied') {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_guard_evaluation_mismatch',
        `declared absence guard replay failed for ${phase.effectNodeId}`,
      );
    }
    return {
      guardEvaluationDigest: evaluation.evaluationDigest,
      guardRequestDigest: request.requestDigest,
      guardProjectionDigest: null,
      guardStatus: before.status,
    };
  }
  if (typeof journal.readGraphJobRecovery !== 'function') {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_projection_missing',
      'declared replay requires readable durable child recovery projections',
    );
  }
  const recovery = journal.readGraphJobRecovery(child.jobId);
  const records = recovery?.payload?.verifiedResponseProjections?.filter(
    item => item?.projection?.nodeId === guard.nodeId,
  ) ?? [];
  if (records.length !== 1) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_projection_missing',
      `declared owned-state guard has no unique durable projection for ${phase.effectNodeId}`,
    );
  }
  const record = records[0];
  const guardNode = graph.nodes.find(node => node.id === guard.nodeId);
  if (record.verified !== true || record.requestDigest !== before.requestDigest
    || record.responseSha256 !== before.responseSha256
    || !guardNode?.response?.successStatuses?.includes(before.status)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_projection_invalid',
      `declared owned-state guard projection is detached for ${phase.effectNodeId}`,
    );
  }
  if (projections.has(guard.nodeId)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_projection_invalid',
      `declared owned-state guard projection is not fresh for ${phase.effectNodeId}`,
    );
  }
  try {
    validateOperationGraphResponseProjection(graph, record.projection);
  } catch (error) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_projection_invalid',
      `declared owned-state guard projection is invalid for ${phase.effectNodeId}: ${error.message}`,
    );
  }
  projections.set(guard.nodeId, record);
  const evaluation = evaluateDeclaredPhaseGuard({
    graph,
    lifecycle,
    phaseIndex: phase.index,
    arguments: payload.typedArguments,
    projections,
  });
  if (evaluation.outcome !== 'satisfied'
    || evaluation.assertions.some(assertion => assertion.passed !== true)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_guard_evaluation_mismatch',
      `declared owned-state guard replay failed for ${phase.effectNodeId}`,
    );
  }
  return {
    guardEvaluationDigest: evaluation.evaluationDigest,
    guardRequestDigest: request.requestDigest,
    guardProjectionDigest: sha256(canonicalJson(record)),
    guardStatus: before.status,
  };
}

function replayRun({ journal, candidate, row, payload }) {
  if (payload.graph.graphDigest !== candidate.source.graphDigest
    || payload.lifecycle.lifecycleDigest !== candidate.source.lifecycleDigest
    || payload.graph.artifactDigest !== candidate.source.artifactDigest) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_source_detached',
      'candidate source is detached from its durable lifecycle run',
    );
  }
  const graph = candidate.portableProgram.graph;
  const lifecycle = candidate.portableProgram.lifecycle;
  const declared = declaredLifecycle(lifecycle);
  const projections = new Map();
  const phases = [];
  for (const [index, phase] of lifecyclePhases(lifecycle).entries()) {
    const edge = payload.settledEdges[index];
    const projectionRecord = payload.verifiedResponseProjections[index];
    const child = journal.readJob(edge.childJobId);
    const receipt = child?.publicState;
    if (!receipt || child.phase !== 'verified') {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_child_invalid',
        `replay child ${index} is missing or not verified`,
      );
    }
    const guardReplay = declared
      ? replayDeclaredGuard({
        journal, graph, lifecycle, phase, payload, child, projections,
      })
      : null;
    let effectRequest;
    let readbackRequest;
    try {
      effectRequest = materializeOperationGraphNode(graph, {
        nodeId: phase.effectNodeId,
        arguments: payload.typedArguments,
        verifiedResponseProjections: projections,
      });
      readbackRequest = materializeOperationGraphNode(graph, {
        nodeId: phase.readbackNodeId,
        arguments: payload.typedArguments,
        verifiedResponseProjections: projections,
      });
    } catch (error) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_materialization_failed',
        `offline materialization failed for phase ${index}: ${error.message}`,
      );
    }
    if (effectRequest.requestDigest !== receipt.requestDigest
      || readbackRequest.requestDigest !== receipt.readback?.requestDigest
      || readbackRequest.requestDigest !== projectionRecord.requestDigest) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_request_mismatch',
        `offline materialization diverged from durable request evidence for phase ${index}`,
      );
    }
    projections.set(projectionRecord.projection.nodeId, projectionRecord);
    const settlement = lifecycle.settlements.find(item => item.effectNodeId === phase.effectNodeId);
    let evaluation;
    try {
      evaluation = settlement.schema === 'apc-operation-graph-status-settlement.v1'
        ? evaluateOperationGraphStatusSettlement({
          graph,
          settlement,
          responses: new Map([[phase.readbackNodeId, {
            status: receipt.readback.status,
            responseSha256: receipt.readback.responseSha256,
            requestDigest: receipt.readback.requestDigest,
            verified: true,
          }]]),
        })
        : settlement.schema === 'apc-operation-graph-correlation-settlement.v1'
        ? evaluateOperationGraphCorrelationSettlement({
          graph,
          settlement,
          verifiedResponseProjections: projections,
        })
        : evaluateOperationGraphSettlementFromProjections({
          graph,
          settlement,
          arguments: payload.typedArguments,
          verifiedResponseProjections: projections,
        });
    } catch (error) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_settlement_failed',
        `offline settlement failed for phase ${index}: ${error.message}`,
      );
    }
    const directMatchSettlement = [
      'apc-operation-graph-status-settlement.v1',
      'apc-operation-graph-correlation-settlement.v1',
    ].includes(settlement.schema);
    const settlementPassed = evaluation.outcome === 'effect' && (directMatchSettlement
      ? evaluation.matched === true
      : evaluation.identityComplete === true && evaluation.stateSatisfied === true
        && evaluation.assertions.every(item => item.passed === true));
    if (!settlementPassed) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_settlement_mismatch',
        `offline settlement did not reproduce an effect for phase ${index}`,
      );
    }
    const sourceEvidence = candidate.source.evidence[index];
    const core = {
      schema: 'apc-adapter-projection-replay-phase.v1',
      phaseIndex: index,
      effectRole: phase.role,
      effectNodeId: phase.effectNodeId,
      readbackNodeId: phase.readbackNodeId,
      effectRequestDigest: effectRequest.requestDigest,
      readbackRequestDigest: readbackRequest.requestDigest,
      projectionDigest: edge.projectionDigest,
      evidenceLoopRootDigest: sourceEvidence.evidenceLoopRootDigest,
      portableSettlementDigest: settlement.settlementDigest,
      portableEvaluationDigest: evaluation.evaluationDigest,
      outcome: 'effect',
      assertions: evaluation.assertions?.length ?? 0,
      passed: true,
      ...(declared ? {
        settlementSchema: settlement.schema,
        expectedStatus: settlement.expectedStatus ?? null,
        observedStatus: evaluation.observedStatus ?? null,
        ...guardReplay,
      } : {}),
    };
    phases.push({ ...core, phaseReplayDigest: sha256(canonicalJson(core)) });
  }
  const core = {
    schema: 'apc-adapter-projection-replay.v1',
    runId: row.runId,
    candidateDigest: candidate.candidateDigest,
    sourceDigest: candidate.source.sourceDigest,
    replayMode: 'verified_projection_only',
    requestMaterializationRecomputed: true,
    settlementRecomputed: true,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    dispatchAuthority: false,
    phases,
  };
  return { ...core, replayDigest: sha256(canonicalJson(core)) };
}

function replayActionJob({ candidate, row, payload }) {
  if (payload?.capability?.body?.operationGraph?.graphDigest !== candidate.source.graphDigest
    || payload?.capability?.body?.operationGraph?.artifactDigest !== candidate.source.artifactDigest
    || payload?.schema !== 'apc-operation-graph-action-recovery.v1') {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_source_detached',
      'action candidate source is detached from its durable graph job',
    );
  }
  const graph = candidate.portableProgram.graph;
  const lifecycle = candidate.portableProgram.lifecycle;
  const phase = lifecycle.phases[0];
  const receipt = row.publicState;
  const projectionRecord = receipt.verifiedResponseProjection;
  let effectRequest;
  let preconditionRequest;
  let readbackRequest;
  try {
    effectRequest = materializeOperationGraphActionEffectRequest({
      graph,
      phase,
      typedArguments: payload.typedArguments,
      idempotencyIdentity: payload.idempotencyIdentity,
    });
    preconditionRequest = materializeOperationGraphNode(graph, {
      nodeId: phase.guard.nodeId,
      arguments: payload.typedArguments,
    });
    readbackRequest = materializeOperationGraphNode(graph, {
      nodeId: phase.readbackNodeId,
      arguments: payload.typedArguments,
    });
  } catch (error) {
    if (error instanceof AdapterReconciliationError) throw error;
    throw new AdapterReconciliationError(
      'adapter_reconciliation_materialization_failed',
      `offline action materialization failed: ${error.message}`,
    );
  }
  if (effectRequest.requestDigest !== receipt.requestDigest
    || preconditionRequest.requestDigest !== receipt.beforeReadback?.requestDigest
    || readbackRequest.requestDigest !== receipt.readback?.requestDigest
    || readbackRequest.requestDigest !== projectionRecord?.requestDigest
    || receipt.beforeReadback?.status !== phase.guard.expectedStatus
    || receipt.beforeReadback?.absenceProved !== true) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_request_mismatch',
      'offline action materialization diverged from its durable effect, precondition, or readback',
    );
  }
  const projections = new Map([[phase.readbackNodeId, projectionRecord]]);
  const settlement = lifecycle.settlements[0];
  let evaluation;
  try {
    evaluation = evaluateOperationGraphSettlementFromProjections({
      graph,
      settlement,
      arguments: payload.typedArguments,
      verifiedResponseProjections: projections,
    });
  } catch (error) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_settlement_failed',
      `offline action settlement failed: ${error.message}`,
    );
  }
  if (evaluation.outcome !== 'effect' || evaluation.identityComplete !== true
    || evaluation.stateSatisfied !== true
    || evaluation.assertions.some(assertion => assertion.passed !== true)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_settlement_mismatch',
      'offline action settlement did not reproduce the verified effect',
    );
  }
  const source = candidate.source.evidence[0];
  const phaseCore = {
    schema: 'apc-adapter-projection-replay-phase.v1',
    phaseIndex: 0,
    effectRole: phase.role,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    effectRequestDigest: effectRequest.requestDigest,
    readbackRequestDigest: readbackRequest.requestDigest,
    projectionDigest: sha256(canonicalJson(projectionRecord)),
    evidenceLoopRootDigest: source.evidenceLoopRootDigest,
    portableSettlementDigest: settlement.settlementDigest,
    portableEvaluationDigest: evaluation.evaluationDigest,
    outcome: 'effect',
    assertions: evaluation.assertions.length,
    passed: true,
    preconditionRequestDigest: receipt.beforeReadback.requestDigest,
    preconditionResponseSha256: receipt.beforeReadback.responseSha256,
    preconditionStatus: receipt.beforeReadback.status,
  };
  const phaseReplay = {
    ...phaseCore,
    phaseReplayDigest: sha256(canonicalJson(phaseCore)),
  };
  const core = {
    schema: 'apc-adapter-projection-replay.v1',
    runId: row.jobId,
    candidateDigest: candidate.candidateDigest,
    sourceDigest: candidate.source.sourceDigest,
    replayMode: 'verified_projection_only',
    requestMaterializationRecomputed: true,
    settlementRecomputed: true,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    dispatchAuthority: false,
    phases: [phaseReplay],
  };
  return { ...core, replayDigest: sha256(canonicalJson(core)) };
}

function promotionRecord(runCount, distinctInputBindings) {
  return {
    schema: 'apc-adapter-reconciliation-promotion-state.v1',
    status: 'replay_verified_candidate',
    completedEvidenceRuns: runCount,
    distinctInputBindings,
    minimumIndependentSuccessfulRuns: MINIMUM_RUNS,
    minimumDistinctInputBindings: MINIMUM_RUNS,
    historicalReplayPassed: true,
    requiresLiveDriftCheck: true,
    requiresAdversarialReplay: true,
    requiresBehavioralMinimization: true,
    requiresExplicitPromotion: true,
    mayIssueCapability: false,
    warmReuseAuthority: false,
  };
}

export function reconcileEvidenceBackedAdapterCandidates({ journal, runIds } = {}) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readJob !== 'function' || typeof journal.readEvidenceLoop !== 'function') {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_journal_invalid',
      'adapter reconciliation requires a readable APC attempt journal',
    );
  }
  const ids = normalizedRunIds(runIds);
  const runs = ids.map(runId => {
    const candidate = compileEvidenceBackedAdapterCandidate({ journal, runId });
    const row = journal.readLifecycleRun(runId);
    let payload;
    try {
      payload = validateOperationGraphLifecycleRunRecord(row);
    } catch (error) {
      throw new AdapterReconciliationError('adapter_reconciliation_run_invalid', error.message);
    }
    return { candidate, row, payload };
  });
  const adapter = adapterRecord(runs[0].candidate);
  for (const { candidate } of runs) assertSameAdapter(candidate, adapter);
  const inputBindings = new Set(runs.map(({ payload }) => canonicalJson(payload.typedArguments)));
  if (inputBindings.size < MINIMUM_RUNS) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_input_diversity_insufficient',
      'reconciliation requires at least two distinct sealed input bindings',
    );
  }
  const evidenceCandidates = runs.map(({ candidate }) => r31EvidenceCandidate(candidate));
  const replays = runs.map(item => replayRun({ journal, ...item }));
  const independence = {
    schema: 'apc-adapter-reconciliation-independence.v1',
    completedEvidenceRuns: runs.length,
    distinctLifecycleRuns: new Set(runs.map(item => item.row.runId)).size,
    distinctEvidenceSources: new Set(runs.map(item => item.candidate.source.sourceDigest)).size,
    distinctInputBindings: inputBindings.size,
    inputValuesIncluded: false,
    inputCommitmentsIncluded: false,
    verifiedPrivately: true,
  };
  const core = {
    schema: 'apc-adapter-reconciled-candidate.v1',
    status: 'replay_verified_candidate',
    reconciliationVersion: reconciliationVersion(adapter),
    dispatchAuthority: false,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    adapter,
    evidenceCandidates,
    replays,
    independence,
    promotion: promotionRecord(runs.length, inputBindings.size),
  };
  const reconciled = { ...core, reconciliationDigest: sha256(canonicalJson(core)) };
  validateReconciledAdapterCandidate(reconciled);
  return reconciled;
}

export function reconcileEvidenceBackedApplicationActionAdapterCandidates({ journal, jobIds } = {}) {
  if (!journal || typeof journal.readJob !== 'function'
    || typeof journal.readGraphJobRecovery !== 'function'
    || typeof journal.readEvidenceLoop !== 'function') {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_journal_invalid',
      'action adapter reconciliation requires a readable APC attempt journal',
    );
  }
  const ids = normalizedRunIds(jobIds);
  const runs = ids.map(jobId => {
    const candidate = compileEvidenceBackedApplicationActionAdapterCandidate({ journal, jobId });
    const row = journal.readJob(jobId);
    const payload = journal.readGraphJobRecovery(jobId)?.payload;
    return { candidate, row, payload };
  });
  const adapter = adapterRecord(runs[0].candidate);
  for (const { candidate } of runs) assertSameAdapter(candidate, adapter);
  const inputBindings = new Set(runs.map(({ payload }) => canonicalJson(payload.typedArguments)));
  if (inputBindings.size < MINIMUM_RUNS) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_input_diversity_insufficient',
      'action reconciliation requires at least two distinct sealed input bindings',
    );
  }
  const evidenceCandidates = runs.map(({ candidate }) => r31EvidenceCandidate(candidate));
  const replays = runs.map(item => replayActionJob(item));
  const independence = {
    schema: 'apc-adapter-reconciliation-independence.v1',
    completedEvidenceRuns: runs.length,
    distinctLifecycleRuns: new Set(runs.map(item => item.row.jobId)).size,
    distinctEvidenceSources: new Set(runs.map(item => item.candidate.source.sourceDigest)).size,
    distinctInputBindings: inputBindings.size,
    inputValuesIncluded: false,
    inputCommitmentsIncluded: false,
    verifiedPrivately: true,
  };
  const core = {
    schema: 'apc-adapter-reconciled-candidate.v1',
    status: 'replay_verified_candidate',
    reconciliationVersion: ACTION_RECONCILIATION_VERSION,
    dispatchAuthority: false,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    adapter,
    evidenceCandidates,
    replays,
    independence,
    promotion: promotionRecord(runs.length, inputBindings.size),
  };
  const reconciled = { ...core, reconciliationDigest: sha256(canonicalJson(core)) };
  validateReconciledAdapterCandidate(reconciled);
  return reconciled;
}

export function validateReconciledAdapterCandidate(reconciled) {
  exactKeys(reconciled, [
    'adapter', 'dispatchAuthority', 'evidenceCandidates', 'independence', 'promotion',
    'rawObservedValuesIncluded', 'reconciliationDigest', 'reconciliationVersion', 'replays',
    'schema', 'status', 'targetRequests',
  ], 'reconciled');
  if (reconciled.schema !== 'apc-adapter-reconciled-candidate.v1'
    || reconciled.status !== 'replay_verified_candidate'
    || reconciled.reconciliationVersion !== reconciliationVersion(reconciled.adapter)
    || reconciled.dispatchAuthority !== false || reconciled.targetRequests !== 0
    || reconciled.rawObservedValuesIncluded !== false) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_invalid',
      'reconciled candidate header is invalid',
    );
  }
  const adapter = reconciled.adapter;
  exactKeys(adapter, [
    'adapterDigest', 'forgeVersion', 'invalidation', 'minimality', 'portableProgram',
    'replayContract', 'schema',
  ], 'reconciled.adapter');
  if (adapter.schema !== 'apc-adapter-reconciled-program.v1'
    || ![
      adapterForgeVersion(), declaredAdapterForgeVersion(), applicationActionAdapterForgeVersion(),
    ].includes(adapter.forgeVersion)) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_program_invalid',
      'reconciled adapter program header is invalid',
    );
  }
  requireSha256(adapter.adapterDigest, 'reconciled.adapter.adapterDigest');
  if (!Array.isArray(reconciled.evidenceCandidates)
    || reconciled.evidenceCandidates.length < MINIMUM_RUNS
    || reconciled.evidenceCandidates.length > MAXIMUM_RUNS) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_evidence_invalid',
      'reconciled evidence candidates are invalid',
    );
  }
  const runIds = [];
  for (const [index, evidence] of reconciled.evidenceCandidates.entries()) {
    exactKeys(evidence, ['candidateDigest', 'promotion', 'source'], `reconciled.evidenceCandidates[${index}]`);
    const candidate = reconstructedCandidate(adapter, evidence);
    try {
      validateAdapterCandidate(candidate);
    } catch (error) {
      throw new AdapterReconciliationError('adapter_reconciliation_evidence_invalid', error.message);
    }
    runIds.push(evidence.source.runId);
  }
  if (canonicalJson(runIds) !== canonicalJson([...runIds].sort()) || new Set(runIds).size !== runIds.length) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_order_invalid',
      'reconciled evidence sources are duplicated or not canonically ordered',
    );
  }
  if (!Array.isArray(reconciled.replays) || reconciled.replays.length !== runIds.length) {
    throw new AdapterReconciliationError('adapter_reconciliation_replay_invalid', 'replay count is invalid');
  }
  const graph = adapter.portableProgram.graph;
  const phases = lifecyclePhases(adapter.portableProgram.lifecycle);
  const declared = declaredLifecycle(adapter.portableProgram.lifecycle);
  const action = actionProgram(adapter.portableProgram.lifecycle);
  for (const [index, replay] of reconciled.replays.entries()) {
    exactKeys(replay, [
      'candidateDigest', 'dispatchAuthority', 'phases', 'rawObservedValuesIncluded',
      'replayDigest', 'replayMode', 'requestMaterializationRecomputed', 'runId', 'schema',
      'settlementRecomputed', 'sourceDigest', 'targetRequests',
    ], `reconciled.replays[${index}]`);
    const evidence = reconciled.evidenceCandidates[index];
    if (replay.schema !== 'apc-adapter-projection-replay.v1'
      || replay.runId !== runIds[index] || replay.candidateDigest !== evidence.candidateDigest
      || replay.sourceDigest !== evidence.source.sourceDigest
      || replay.replayMode !== 'verified_projection_only'
      || replay.requestMaterializationRecomputed !== true || replay.settlementRecomputed !== true
      || replay.targetRequests !== 0 || replay.rawObservedValuesIncluded !== false
      || replay.dispatchAuthority !== false || !Array.isArray(replay.phases)
      || replay.phases.length !== phases.length) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_replay_invalid',
        `replay ${index} is not bound to its evidence source`,
      );
    }
    for (const [phaseIndex, phaseReplay] of replay.phases.entries()) {
      exactKeys(phaseReplay, [
        'assertions', 'effectNodeId', 'effectRequestDigest', 'effectRole', 'evidenceLoopRootDigest',
        'outcome', 'passed', 'phaseIndex', 'phaseReplayDigest', 'portableEvaluationDigest',
        'portableSettlementDigest', 'projectionDigest', 'readbackNodeId', 'readbackRequestDigest', 'schema',
        ...(declared ? [
          'expectedStatus', 'guardEvaluationDigest', 'guardProjectionDigest',
          'guardRequestDigest', 'guardStatus', 'observedStatus', 'settlementSchema',
        ] : []),
        ...(action ? [
          'preconditionRequestDigest', 'preconditionResponseSha256', 'preconditionStatus',
        ] : []),
      ], `reconciled.replays[${index}].phases[${phaseIndex}]`);
      const phase = phases[phaseIndex];
      const source = evidence.source.evidence[phaseIndex];
      const settlement = adapter.portableProgram.lifecycle.settlements
        .find(item => item.effectNodeId === phase.effectNodeId);
      const directMatchSettlement = [
        'apc-operation-graph-status-settlement.v1',
        'apc-operation-graph-correlation-settlement.v1',
      ].includes(settlement.schema);
      const phaseCore = { ...phaseReplay };
      delete phaseCore.phaseReplayDigest;
      if (phaseReplay.schema !== 'apc-adapter-projection-replay-phase.v1'
        || phaseReplay.phaseIndex !== phaseIndex || phaseReplay.effectRole !== phase.role
        || phaseReplay.effectNodeId !== phase.effectNodeId
        || phaseReplay.readbackNodeId !== phase.readbackNodeId
        || phaseReplay.evidenceLoopRootDigest !== source.evidenceLoopRootDigest
        || phaseReplay.portableSettlementDigest !== phase.settlementDigest
        || phaseReplay.outcome !== 'effect' || phaseReplay.passed !== true
        || !Number.isInteger(phaseReplay.assertions)
        || (directMatchSettlement ? phaseReplay.assertions !== 0 : phaseReplay.assertions < 2)
        || (declared && (phaseReplay.settlementSchema !== settlement.schema
          || phaseReplay.expectedStatus !== (settlement.expectedStatus ?? null)
          || phaseReplay.observedStatus !== (settlement.expectedStatus ?? null)
          || !SHA256_HEX.test(phaseReplay.guardEvaluationDigest ?? '')
          || !SHA256_HEX.test(phaseReplay.guardRequestDigest ?? '')
          || !Number.isInteger(phaseReplay.guardStatus)
          || (phase.guard.kind === 'precondition_status'
            ? phaseReplay.guardProjectionDigest !== null
              || phaseReplay.guardStatus !== phase.guard.expectedStatus
            : !SHA256_HEX.test(phaseReplay.guardProjectionDigest ?? '')
              || !graph.nodes.find(node => node.id === phase.guard.nodeId)
                ?.response.successStatuses.includes(phaseReplay.guardStatus))))
        || (action && (
          !graph.nodes.some(node => node.id === phase.guard.nodeId)
          || !SHA256_HEX.test(phaseReplay.preconditionRequestDigest ?? '')
          || phaseReplay.preconditionStatus !== phase.guard.expectedStatus
          || ![404, 410].includes(phaseReplay.preconditionStatus)
          || !SHA256_HEX.test(phaseReplay.preconditionResponseSha256 ?? '')
        ))
        || [phaseReplay.effectRequestDigest, phaseReplay.readbackRequestDigest,
          phaseReplay.projectionDigest, phaseReplay.portableEvaluationDigest,
          phaseReplay.phaseReplayDigest].some(value => !SHA256_HEX.test(value ?? ''))
        || sha256(canonicalJson(phaseCore)) !== phaseReplay.phaseReplayDigest) {
        throw new AdapterReconciliationError(
          'adapter_reconciliation_replay_invalid',
          `replay ${index} phase ${phaseIndex} is invalid`,
        );
      }
    }
    const replayCore = { ...replay };
    delete replayCore.replayDigest;
    requireSha256(replay.replayDigest, `reconciled.replays[${index}].replayDigest`);
    if (sha256(canonicalJson(replayCore)) !== replay.replayDigest) {
      throw new AdapterReconciliationError(
        'adapter_reconciliation_replay_invalid',
        `replay ${index} digest is invalid`,
      );
    }
  }
  const independence = reconciled.independence;
  exactKeys(independence, [
    'completedEvidenceRuns', 'distinctEvidenceSources', 'distinctInputBindings',
    'distinctLifecycleRuns', 'inputCommitmentsIncluded', 'inputValuesIncluded', 'schema', 'verifiedPrivately',
  ], 'reconciled.independence');
  if (independence.schema !== 'apc-adapter-reconciliation-independence.v1'
    || independence.completedEvidenceRuns !== runIds.length
    || independence.distinctLifecycleRuns !== runIds.length
    || independence.distinctEvidenceSources !== runIds.length
    || !Number.isInteger(independence.distinctInputBindings)
    || independence.distinctInputBindings < MINIMUM_RUNS
    || independence.distinctInputBindings > runIds.length
    || independence.inputValuesIncluded !== false
    || independence.inputCommitmentsIncluded !== false
    || independence.verifiedPrivately !== true
    || canonicalJson(reconciled.promotion)
      !== canonicalJson(promotionRecord(runIds.length, independence.distinctInputBindings))) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_independence_invalid',
      'reconciled independence or promotion state is invalid',
    );
  }
  requireSha256(reconciled.reconciliationDigest, 'reconciled.reconciliationDigest');
  const core = clone(reconciled);
  delete core.reconciliationDigest;
  if (sha256(canonicalJson(core)) !== reconciled.reconciliationDigest) {
    throw new AdapterReconciliationError(
      'adapter_reconciliation_digest_invalid',
      'reconciled candidate digest is invalid',
    );
  }
  canonicalJson(reconciled, { maxBytes: 4 * 1024 * 1024 });
  return reconciled;
}

export const adapterReconciliationVersion = () => RECONCILIATION_VERSION;
export const declaredAdapterReconciliationVersion = () => DECLARED_RECONCILIATION_VERSION;
export const applicationActionAdapterReconciliationVersion = () => ACTION_RECONCILIATION_VERSION;
