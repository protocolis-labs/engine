import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import {
  compileDeclaredPhaseLifecycleCandidate,
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import { validateActionEvidenceLoop } from './dev-action-manifest.mjs';
import {
  compileOperationGraphCandidate,
  materializeOperationGraphNode,
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import {
  compileOperationGraphActionProgramCandidate,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import {
  compileOperationGraphLifecycleCandidate,
  validateOperationGraphLifecycle,
} from './operation-graph-lifecycle.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import {
  compileOperationGraphSettlementCandidate,
  evaluateOperationGraphSettlement,
  validateOperationGraphSettlement,
} from './operation-graph-settlement.mjs';
import { compileOperationGraphCorrelationSettlementCandidate } from './operation-graph-correlation-settlement.mjs';
import { compileOperationGraphStatusSettlementCandidate } from './operation-graph-status-settlement.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const FORGE_VERSION = 'r31-evidence-forge-v1';
const DECLARED_FORGE_VERSION = 'r43e-declared-evidence-forge-v1';
const ACTION_FORGE_VERSION = 'r43f24-action-evidence-forge-v1';
const ACCOUNT_SLOT = 'apc:adapter-account-slot';
const EVIDENCE_EVENT_ORDER = [
  'intended_action',
  'authorized_request',
  'before_observation',
  'response',
  'state_change',
  'independent_readback',
  'settlement',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class AdapterCandidateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterCandidateError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterCandidateError('adapter_candidate_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterCandidateError('adapter_candidate_digest_invalid', `${field} is not a SHA-256 digest`);
  }
}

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

function forgeVersion(lifecycle) {
  return actionProgram(lifecycle) ? ACTION_FORGE_VERSION
    : declaredLifecycle(lifecycle) ? DECLARED_FORGE_VERSION : FORGE_VERSION;
}

function portableGraph(sourceGraph) {
  validateOperationGraph(sourceGraph);
  return compileOperationGraphCandidate({
    schema: 'apc-operation-graph-candidate.v1',
    origin: sourceGraph.origin,
    accountBinding: { kind: sourceGraph.accountBinding.kind, opaqueId: ACCOUNT_SLOT },
    artifactDigest: sourceGraph.artifactDigest,
    inputContract: sourceGraph.inputContract,
    maximumEffects: sourceGraph.maximumEffects,
    resources: sourceGraph.resources,
    nodes: sourceGraph.nodes.map(({ index: _index, ...node }) => node),
    result: sourceGraph.result,
  });
}

function portableSettlement(graph, settlement) {
  if (settlement.schema === 'apc-operation-graph-correlation-settlement.v1') {
    return compileOperationGraphCorrelationSettlementCandidate({
      graph,
      candidate: {
        schema: 'apc-operation-graph-correlation-settlement-candidate.v1',
        graphDigest: graph.graphDigest,
        effectNodeId: settlement.effectNodeId,
        readbackNodeId: settlement.readbackNodeId,
        resourceClass: settlement.resourceClass,
        correlationDigest: settlement.correlationDigest,
        outcomes: settlement.outcomes,
        evidence: settlement.evidence,
      },
    });
  }
  if (settlement.schema === 'apc-operation-graph-status-settlement.v1') {
    return compileOperationGraphStatusSettlementCandidate({
      graph,
      candidate: {
        schema: 'apc-operation-graph-status-settlement-candidate.v1',
        graphDigest: graph.graphDigest,
        effectNodeId: settlement.effectNodeId,
        readbackNodeId: settlement.readbackNodeId,
        resourceClass: settlement.resourceClass,
        expectedStatus: settlement.expectedStatus,
        outcomes: settlement.outcomes,
        evidence: settlement.evidence,
      },
    });
  }
  return compileOperationGraphSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-settlement-candidate.v1',
      graphDigest: graph.graphDigest,
      effectNodeId: settlement.effectNodeId,
      readbackNodeId: settlement.readbackNodeId,
      resourceClass: settlement.resourceClass,
      identityAssertions: settlement.identityAssertions,
      stateAssertions: settlement.stateAssertions,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    },
  });
}

function declaredGuardCandidate(phase) {
  if (phase.guard.kind === 'precondition_correlation_absence') {
    return { kind: phase.guard.kind, nodeId: phase.guard.nodeId };
  }
  if (phase.guard.kind === 'precondition_status') {
    return {
      kind: phase.guard.kind,
      nodeId: phase.guard.nodeId,
      expectedStatus: phase.guard.expectedStatus,
    };
  }
  return {
    kind: phase.guard.kind,
    nodeId: phase.guard.nodeId,
    identity: {
      observedOutput: phase.guard.identity.observed.output,
      expected: phase.guard.identity.expected,
    },
    state: phase.guard.state.map(assertion => ({
      observedOutput: assertion.observed.output,
      expected: assertion.expected,
    })),
  };
}

function portableLifecycle(graph, sourceLifecycle) {
  const settlements = sourceLifecycle.settlements.map(item => portableSettlement(graph, item));
  if (actionProgram(sourceLifecycle)) {
    const phase = sourceLifecycle.phases[0];
    return compileOperationGraphActionProgramCandidate({
      graph,
      settlement: settlements[0],
      candidate: {
        schema: 'apc-operation-graph-action-program-candidate.v1',
        graphDigest: graph.graphDigest,
        resourceClass: sourceLifecycle.resourceClass,
        settlementDigest: settlements[0].settlementDigest,
        precondition: {
          kind: phase.guard.kind,
          nodeId: phase.guard.nodeId,
          expectedStatus: phase.guard.expectedStatus,
        },
      },
    });
  }
  if (declaredLifecycle(sourceLifecycle)) {
    const invocationContract = compileDeclaredInvocationContract({
      graph,
      constraints: sourceLifecycle.invocationContract.constraints,
    });
    return compileDeclaredPhaseLifecycleCandidate({
      graph,
      settlements,
      candidate: {
        schema: 'apc-declared-phase-lifecycle-candidate.v1',
        graphDigest: graph.graphDigest,
        resourceClass: sourceLifecycle.resourceClass,
        invocationContract,
        phases: sourceLifecycle.phases.map((phase, index) => ({
          effectNodeId: phase.effectNodeId,
          settlementDigest: settlements[index].settlementDigest,
          guard: declaredGuardCandidate(phase),
        })),
      },
    });
  }
  return compileOperationGraphLifecycleCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-lifecycle-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass: sourceLifecycle.resourceClass,
      beforeState: sourceLifecycle.beforeState,
      generationGuards: sourceLifecycle.generationGuards,
      cleanupAbsence: sourceLifecycle.cleanupAbsence,
      settlements,
    },
  });
}

function portableProgram(sourceGraph, sourceLifecycle) {
  const graph = portableGraph(sourceGraph);
  const lifecycle = portableLifecycle(graph, sourceLifecycle);
  const core = {
    schema: 'apc-adapter-portable-program.v1',
    graph,
    lifecycle,
  };
  return { ...core, portableProgramDigest: sha256(canonicalJson(core)) };
}

function replayContract(program) {
  const { graph, lifecycle } = program;
  const phases = lifecyclePhases(lifecycle);
  const core = {
    schema: 'apc-adapter-symbolic-replay-contract.v1',
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    inputs: graph.inputContract.names.map(name => ({
      name,
      kind: 'symbolic_utf8',
      maximumUtf8Bytes: graph.inputContract.maximumUtf8BytesEach,
    })),
    phases: phases.map(phase => {
      const readback = graph.nodes.find(node => node.id === phase.readbackNodeId);
      const settlement = lifecycle.settlements.find(item => item.effectNodeId === phase.effectNodeId);
      return {
        index: phase.index,
        role: phase.role,
        effectNodeId: phase.effectNodeId,
        readbackNodeId: phase.readbackNodeId,
        successStatuses: readback.response.successStatuses,
        outputs: readback.response.outputs,
        identityAssertions: settlement.identityAssertions ?? [],
        stateAssertions: settlement.stateAssertions ?? [],
        ...(declaredLifecycle(lifecycle) || actionProgram(lifecycle) ? {
          settlementSchema: settlement.schema,
          expectedStatus: settlement.expectedStatus ?? null,
        } : {}),
        ...(actionProgram(lifecycle) ? {
          precondition: {
            kind: phase.guard.kind,
            nodeId: phase.guard.nodeId,
            expectedStatus: phase.guard.expectedStatus,
          },
        } : {}),
      };
    }),
    observedValuesIncluded: false,
    executable: false,
  };
  return { ...core, replayContractDigest: sha256(canonicalJson(core)) };
}

function lifecycleClosure(graph, lifecycle) {
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const retained = new Set(lifecyclePhases(lifecycle)
    .flatMap(phase => [phase.effectNodeId, phase.readbackNodeId]));
  const pending = [...retained];
  while (pending.length > 0) {
    const node = byId.get(pending.pop());
    if (!node) throw new AdapterCandidateError('adapter_candidate_minimality_invalid', 'lifecycle references a missing graph node');
    for (const dependency of node.dependencies) {
      if (!retained.has(dependency)) {
        retained.add(dependency);
        pending.push(dependency);
      }
    }
  }
  return graph.nodes.filter(node => retained.has(node.id)).map(node => node.id);
}

function minimalityRecord(program) {
  const retainedNodeIds = lifecycleClosure(program.graph, program.lifecycle);
  if (retainedNodeIds.length !== program.graph.nodes.length) {
    throw new AdapterCandidateError(
      'adapter_candidate_minimality_invalid',
      'R31 refuses a lifecycle graph containing nodes outside the lifecycle dependency closure',
    );
  }
  const core = {
    schema: 'apc-adapter-minimality.v1',
    criterion: actionProgram(program.lifecycle)
      ? 'structurally_minimal_under_single_action_contract'
      : declaredLifecycle(program.lifecycle)
        ? 'structurally_minimal_under_declared_lifecycle_contract'
        : 'structurally_minimal_under_r30_lifecycle_contract',
    sourceNodeCount: program.graph.nodes.length,
    retainedNodeCount: retainedNodeIds.length,
    retainedNodeIds,
    removableNodeIds: [],
    behavioralOneMinimalClaimed: false,
  };
  return { ...core, minimalityDigest: sha256(canonicalJson(core)) };
}

function invalidationRecord(program) {
  return {
    schema: 'apc-adapter-invalidation.v1',
    forgeVersion: forgeVersion(program.lifecycle),
    exactOrigin: program.graph.origin,
    accountBindingKind: program.graph.accountBinding.kind,
    artifactDigest: program.graph.artifactDigest,
    portableGraphDigest: program.graph.graphDigest,
    portableLifecycleDigest: program.lifecycle.lifecycleDigest,
    onMismatch: 'recompile_and_replay_before_use',
    reuseAuthority: false,
  };
}

function promotionRecord() {
  return {
    schema: 'apc-adapter-promotion-state.v1',
    status: 'unpromoted',
    completedEvidenceRuns: 1,
    minimumIndependentSuccessfulRuns: 2,
    minimumDistinctInputBindings: 2,
    requiresReplay: true,
    requiresDriftCheck: true,
    requiresExplicitPromotion: true,
    mayIssueCapability: false,
  };
}

function structuralIdentity({ portableProgram: program, replayContract: replay, minimality, invalidation }) {
  return {
    schema: 'apc-adapter-structural-identity.v1',
    forgeVersion: forgeVersion(program.lifecycle),
    portableProgramDigest: program.portableProgramDigest,
    replayContractDigest: replay.replayContractDigest,
    minimalityDigest: minimality.minimalityDigest,
    invalidation,
  };
}

function requireCompletedRun(row, payload) {
  const phases = lifecyclePhases(payload.lifecycle);
  if (row.phase !== 'complete' || payload.nextPhaseIndex !== phases.length
    || payload.settledEdges.length !== phases.length
    || row.publicState?.status !== 'complete'
    || row.publicState?.lifecycleComplete !== true
    || row.publicState?.cleanupAbsenceProved !== true) {
    throw new AdapterCandidateError(
      'adapter_candidate_run_incomplete',
      'adapter forging requires a completed lifecycle with independently proved cleanup absence',
    );
  }
}

function evidenceSummary(journal, row, payload, index) {
  const phase = lifecyclePhases(payload.lifecycle)[index];
  const edge = payload.settledEdges[index];
  const projection = payload.verifiedResponseProjections[index];
  const child = journal.readJob(edge.childJobId);
  if (!child || child.phase !== 'verified' || child.jobId !== edge.childJobId
    || child.capabilityId !== edge.capabilityId || child.sessionScopeId !== row.sessionScopeId) {
    throw new AdapterCandidateError('adapter_candidate_child_invalid', `lifecycle child ${index} is missing or not verified`);
  }
  const receipt = child.publicState;
  if (receipt?.status !== 'verified' || receipt.verified !== true || receipt.dispatched !== true
    || receipt.dispatchCount !== 1 || receipt.mutationDispatchCount !== 1
    || receipt.automaticRedispatch !== false || receipt.capabilityId !== edge.capabilityId
    || receipt.jobId !== edge.childJobId || receipt.graph?.graphDigest !== payload.graph.graphDigest
    || receipt.graph?.settlementDigest !== edge.settlementDigest
    || receipt.graph?.evaluationDigest !== edge.evaluationDigest
    || receipt.dev?.tier !== 'D3' || receipt.dev?.lifecycleDigest !== payload.lifecycle.lifecycleDigest
    || receipt.dev?.lifecycleEffectRole !== phase.role
    || receipt.evidenceLoop?.rootDigest !== edge.evidenceLoopRootDigest
    || receipt.readback?.operationId !== phase.readbackNodeId
    || receipt.readback?.evaluationDigest !== edge.evaluationDigest
    || receipt.readback?.outcome !== 'effect'
    || canonicalJson(receipt.verifiedResponseProjection) !== canonicalJson(projection)) {
    throw new AdapterCandidateError('adapter_candidate_child_invalid', `lifecycle child ${index} is detached from its parent edge`);
  }
  try {
    validateOperationGraphResponseProjection(payload.graph, projection.projection);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_projection_invalid', error.message);
  }
  if (projection.requestDigest !== receipt.readback.requestDigest
    || projection.responseSha256 !== receipt.readback.responseSha256) {
    throw new AdapterCandidateError('adapter_candidate_projection_invalid', `lifecycle projection ${index} is detached from readback evidence`);
  }
  const stored = journal.readEvidenceLoop(edge.evidenceLoopRootDigest);
  if (!stored || stored.rootDigest !== edge.evidenceLoopRootDigest || stored.kind !== 'dev_action'
    || stored.jobId !== edge.childJobId || stored.attemptId !== receipt.attemptId
    || stored.manifestDigest !== receipt.dev.manifestDigest || stored.decisionId !== receipt.dev.decisionId
    || canonicalJson(stored.loop) !== canonicalJson(receipt.evidenceLoop)) {
    throw new AdapterCandidateError('adapter_candidate_evidence_missing', `lifecycle evidence loop ${index} is missing or detached`);
  }
  try {
    validateActionEvidenceLoop(stored.loop);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_evidence_invalid', error.message);
  }
  if (stored.loop.capabilityId !== edge.capabilityId || stored.loop.operationId !== phase.effectNodeId
    || stored.loop.continuationCursor?.jobId !== edge.childJobId
    || stored.loop.continuationCursor?.attemptId !== receipt.attemptId
    || canonicalJson(stored.loop.events.map(event => event.kind)) !== canonicalJson(EVIDENCE_EVENT_ORDER)
    || stored.loop.events[1].payload?.requestDigest !== receipt.requestDigest
    || stored.loop.events[5].payload?.evaluationDigest !== edge.evaluationDigest
    || stored.loop.events[6].payload?.status !== 'verified'
    || stored.loop.events[6].payload?.dispatchCount !== 1
    || stored.loop.events[6].payload?.automaticRedispatch !== false) {
    throw new AdapterCandidateError('adapter_candidate_evidence_invalid', `lifecycle evidence loop ${index} violates the exact R31 contract`);
  }
  const readback = payload.graph.nodes.find(node => node.id === phase.readbackNodeId);
  return {
    phaseIndex: index,
    effectRole: phase.role,
    effectNodeId: phase.effectNodeId,
    readbackNodeId: phase.readbackNodeId,
    settlementDigest: edge.settlementDigest,
    evaluationDigest: edge.evaluationDigest,
    evidenceLoopRootDigest: edge.evidenceLoopRootDigest,
    responseOutputSchemaDigest: sha256(canonicalJson(
      readback.response.correlation ? readback.response : readback.response.outputs,
    )),
  };
}

function sourceRecord(journal, row, payload) {
  const evidence = lifecyclePhases(payload.lifecycle)
    .map((_phase, index) => evidenceSummary(journal, row, payload, index));
  const core = {
    schema: 'apc-adapter-evidence-source.v1',
    runId: row.runId,
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    artifactDigest: payload.graph.artifactDigest,
    accountBindingKind: payload.graph.accountBinding.kind,
    evidence,
  };
  return { ...core, sourceDigest: sha256(canonicalJson(core)) };
}

function actionEvidenceSource(
  journal,
  row,
  recovery,
  graph,
  settlement,
  lifecycle,
  typedArguments,
  privateVerifiedResponseProjection,
) {
  const receipt = row.publicState;
  const durableProjection = receipt.verifiedResponseProjection;
  const projection = privateVerifiedResponseProjection ?? durableProjection;
  const readback = graph.nodes.find(node => node.id === settlement.readbackNodeId);
  const request = materializeOperationGraphNode(graph, {
    nodeId: settlement.readbackNodeId,
    arguments: typedArguments,
  });
  if (!projection || projection.verified !== true
    || projection.requestDigest !== request.requestDigest
    || projection.requestDigest !== receipt.readback?.requestDigest
    || projection.responseSha256 !== receipt.readback?.responseSha256
    || (durableProjection?.schema === 'apc-private-response-projection-reference.v1'
      && (durableProjection.projectionDigest !== sha256(canonicalJson(projection))
        || durableProjection.nodeId !== projection.projection?.nodeId
        || durableProjection.requestDigest !== projection.requestDigest
        || durableProjection.responseSha256 !== projection.responseSha256))) {
    throw new AdapterCandidateError(
      'adapter_candidate_projection_invalid',
      'action job lacks one exact durable verified readback projection',
    );
  }
  try {
    validateOperationGraphResponseProjection(graph, projection.projection);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_projection_invalid', error.message);
  }
  let evaluation;
  try {
    evaluation = evaluateOperationGraphSettlement({
      graph,
      settlement,
      arguments: typedArguments,
      responses: new Map([[settlement.readbackNodeId, {
        body: projection.projection,
        bodySha256: projection.responseSha256,
        requestDigest: projection.requestDigest,
        verified: true,
      }]]),
    });
  } catch (error) {
    throw new AdapterCandidateError(
      'adapter_candidate_projection_invalid',
      `action settlement replay failed: ${error.message}`,
    );
  }
  if (evaluation.outcome !== 'effect'
    || evaluation.evaluationDigest !== receipt.graph?.evaluationDigest
    || evaluation.evaluationDigest !== receipt.readback?.evaluationDigest) {
    throw new AdapterCandidateError(
      'adapter_candidate_projection_invalid',
      'action readback projection does not reproduce its durable settlement',
    );
  }
  const stored = journal.readEvidenceLoop(receipt.evidenceLoop?.rootDigest);
  if (!stored || stored.rootDigest !== receipt.evidenceLoop?.rootDigest
    || stored.kind !== 'dev_action' || stored.jobId !== row.jobId
    || stored.attemptId !== receipt.attemptId
    || stored.manifestDigest !== receipt.dev?.manifestDigest
    || stored.decisionId !== receipt.dev?.decisionId
    || canonicalJson(stored.loop) !== canonicalJson(receipt.evidenceLoop)) {
    throw new AdapterCandidateError(
      'adapter_candidate_evidence_missing',
      'action evidence loop is missing or detached from its job',
    );
  }
  try {
    validateActionEvidenceLoop(stored.loop);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_evidence_invalid', error.message);
  }
  if (stored.loop.capabilityId !== row.capabilityId
    || stored.loop.operationId !== settlement.effectNodeId
    || stored.loop.continuationCursor?.jobId !== row.jobId
    || stored.loop.continuationCursor?.attemptId !== receipt.attemptId
    || canonicalJson(stored.loop.events.map(event => event.kind)) !== canonicalJson(EVIDENCE_EVENT_ORDER)
    || stored.loop.events[1].payload?.requestDigest !== receipt.requestDigest
    || stored.loop.events[2].payload?.status !== receipt.beforeReadback?.status
    || stored.loop.events[5].payload?.evaluationDigest !== evaluation.evaluationDigest
    || stored.loop.events[6].payload?.status !== 'verified'
    || stored.loop.events[6].payload?.dispatchCount !== 1
    || stored.loop.events[6].payload?.automaticRedispatch !== false) {
    throw new AdapterCandidateError(
      'adapter_candidate_evidence_invalid',
      'action evidence loop violates the exact single-action forge contract',
    );
  }
  const evidence = [{
    phaseIndex: 0,
    effectRole: graph.nodes.find(node => node.id === settlement.effectNodeId).role,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    settlementDigest: settlement.settlementDigest,
    evaluationDigest: evaluation.evaluationDigest,
    evidenceLoopRootDigest: stored.rootDigest,
    responseOutputSchemaDigest: sha256(canonicalJson(
      readback.response.correlation ? readback.response : readback.response.outputs,
    )),
  }];
  const core = {
    schema: 'apc-adapter-evidence-source.v2',
    runKind: 'action_job',
    runId: row.jobId,
    graphDigest: graph.graphDigest,
    lifecycleDigest: lifecycle.lifecycleDigest,
    artifactDigest: graph.artifactDigest,
    accountBindingKind: graph.accountBinding.kind,
    evidence,
  };
  return { ...core, sourceDigest: sha256(canonicalJson(core)) };
}

export function compileEvidenceBackedApplicationActionAdapterCandidate({
  journal,
  jobId,
  arguments: privateArguments = null,
  verifiedResponseProjection: privateVerifiedResponseProjection = null,
} = {}) {
  if (!journal || typeof journal.readJob !== 'function'
    || typeof journal.readGraphJobRecovery !== 'function'
    || typeof journal.readEvidenceLoop !== 'function') {
    throw new AdapterCandidateError(
      'adapter_candidate_journal_invalid',
      'action adapter forging requires a readable APC attempt journal',
    );
  }
  if (!UUID.test(jobId ?? '')) {
    throw new AdapterCandidateError(
      'adapter_candidate_run_invalid',
      'action adapter forging requires one durable action job ID',
    );
  }
  const row = journal.readJob(jobId);
  const recovered = journal.readGraphJobRecovery(jobId);
  const payload = recovered?.payload;
  const graph = payload?.capability?.body?.operationGraph;
  const settlement = payload?.capability?.body?.settlementPlan;
  const typedArguments = payload?.typedArguments ?? privateArguments;
  const authenticated = payload?.authenticatedAdapterAdmission?.schema
    === 'apc-authenticated-action-adapter-capability-binding.v1';
  if (!row || row.phase !== 'verified' || row.publicState?.status !== 'verified'
    || row.publicState?.verified !== true || row.publicState?.dispatched !== true
    || row.publicState?.dispatchCount !== 1 || row.publicState?.mutationDispatchCount !== 1
    || row.publicState?.automaticRedispatch !== false
    || payload?.schema !== 'apc-operation-graph-action-recovery.v1'
    || payload?.capability?.capabilityId !== row.capabilityId
    || !typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)
    || (authenticated && (
      payload.typedArguments !== null
      || sha256(canonicalJson(typedArguments)) !== payload.argumentDigest
      || payload.authenticatedAdapterAdmission.argumentDigest !== payload.argumentDigest
      || !privateVerifiedResponseProjection
    ))
    || (!authenticated && privateArguments !== null)
    || payload.devDecision?.tier !== 'D2') {
    throw new AdapterCandidateError(
      'adapter_candidate_run_incomplete',
      'action adapter forging requires one verified D2 graph job with durable recovery evidence',
    );
  }
  try {
    validateOperationGraph(graph);
    validateOperationGraphSettlement(graph, settlement);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_run_invalid', error.message);
  }
  const receipt = row.publicState;
  if (receipt.capabilityId !== row.capabilityId
    || receipt.graph?.graphDigest !== graph.graphDigest
    || receipt.graph?.settlementDigest !== settlement.settlementDigest
    || receipt.dev?.manifestDigest !== payload.devDecision.manifestDigest
    || receipt.dev?.decisionId !== payload.devDecision.decisionId
    || receipt.beforeReadback?.absenceProved !== true
    || ![404, 410].includes(receipt.beforeReadback?.status)
    || receipt.readback?.operationId !== settlement.readbackNodeId
    || receipt.readback?.outcome !== 'effect') {
    throw new AdapterCandidateError(
      'adapter_candidate_run_invalid',
      'action job is detached from its graph, decision, absence precondition, or settlement',
    );
  }
  let lifecycle;
  try {
    lifecycle = compileOperationGraphActionProgramCandidate({
      graph,
      settlement,
      candidate: {
        schema: 'apc-operation-graph-action-program-candidate.v1',
        graphDigest: graph.graphDigest,
        resourceClass: settlement.resourceClass,
        settlementDigest: settlement.settlementDigest,
        precondition: {
          kind: 'fresh_absence_readback_status',
          nodeId: receipt.beforeReadback.operationId,
          expectedStatus: receipt.beforeReadback.status,
        },
      },
    });
  } catch (error) {
    throw new AdapterCandidateError(
      'adapter_candidate_program_invalid',
      `action job does not compile to the single-action adapter subset: ${error.message}`,
    );
  }
  if (receipt.beforeReadback.operationId !== lifecycle.phases[0].guard.nodeId) {
    throw new AdapterCandidateError(
      'adapter_candidate_run_invalid',
      'action absence evidence is detached from the compiled guard',
    );
  }
  const program = portableProgram(graph, lifecycle);
  const replay = replayContract(program);
  const minimality = minimalityRecord(program);
  const invalidation = invalidationRecord(program);
  const source = actionEvidenceSource(
    journal,
    row,
    payload,
    graph,
    settlement,
    lifecycle,
    typedArguments,
    privateVerifiedResponseProjection,
  );
  const promotion = promotionRecord();
  const adapterDigest = sha256(canonicalJson(structuralIdentity({
    portableProgram: program,
    replayContract: replay,
    minimality,
    invalidation,
  })));
  const core = {
    schema: 'apc-adapter-candidate.v1',
    status: 'candidate',
    dispatchAuthority: false,
    forgeVersion: ACTION_FORGE_VERSION,
    source,
    portableProgram: program,
    replayContract: replay,
    minimality,
    invalidation,
    promotion,
    adapterDigest,
  };
  const candidate = { ...core, candidateDigest: sha256(canonicalJson(core)) };
  validateAdapterCandidate(candidate);
  return candidate;
}

export function compileEvidenceBackedAdapterCandidate({ journal, runId } = {}) {
  if (!journal || typeof journal.readLifecycleRun !== 'function'
    || typeof journal.readJob !== 'function' || typeof journal.readEvidenceLoop !== 'function') {
    throw new AdapterCandidateError('adapter_candidate_journal_invalid', 'adapter forging requires a readable APC attempt journal');
  }
  if (!UUID.test(runId ?? '')) {
    throw new AdapterCandidateError('adapter_candidate_run_invalid', 'adapter forging requires one lifecycle run ID');
  }
  const row = journal.readLifecycleRun(runId);
  if (!row) throw new AdapterCandidateError('adapter_candidate_run_missing', 'lifecycle run does not exist');
  let payload;
  try {
    payload = validateOperationGraphLifecycleRunRecord(row);
  } catch (error) {
    throw new AdapterCandidateError('adapter_candidate_run_invalid', error.message);
  }
  requireCompletedRun(row, payload);
  const program = portableProgram(payload.graph, payload.lifecycle);
  const replay = replayContract(program);
  const minimality = minimalityRecord(program);
  const invalidation = invalidationRecord(program);
  const source = sourceRecord(journal, row, payload);
  const promotion = promotionRecord();
  const selectedForgeVersion = forgeVersion(program.lifecycle);
  const adapterDigest = sha256(canonicalJson(structuralIdentity({
    portableProgram: program,
    replayContract: replay,
    minimality,
    invalidation,
  })));
  const core = {
    schema: 'apc-adapter-candidate.v1',
    status: 'candidate',
    dispatchAuthority: false,
    forgeVersion: selectedForgeVersion,
    source,
    portableProgram: program,
    replayContract: replay,
    minimality,
    invalidation,
    promotion,
    adapterDigest,
  };
  const candidate = { ...core, candidateDigest: sha256(canonicalJson(core)) };
  validateAdapterCandidate(candidate);
  return candidate;
}

export function validateAdapterCandidate(candidate) {
  exactKeys(candidate, [
    'adapterDigest', 'candidateDigest', 'dispatchAuthority', 'forgeVersion', 'invalidation', 'minimality',
    'portableProgram', 'promotion', 'replayContract', 'schema', 'source', 'status',
  ], 'candidate');
  if (candidate.schema !== 'apc-adapter-candidate.v1' || candidate.status !== 'candidate'
    || candidate.dispatchAuthority !== false
    || ![FORGE_VERSION, DECLARED_FORGE_VERSION, ACTION_FORGE_VERSION]
      .includes(candidate.forgeVersion)) {
    throw new AdapterCandidateError('adapter_candidate_invalid', 'adapter candidate header is invalid');
  }
  const program = candidate.portableProgram;
  exactKeys(program, ['graph', 'lifecycle', 'portableProgramDigest', 'schema'], 'candidate.portableProgram');
  if (program.schema !== 'apc-adapter-portable-program.v1') {
    throw new AdapterCandidateError('adapter_candidate_program_invalid', 'portable program schema is invalid');
  }
  validateOperationGraph(program.graph);
  if (actionProgram(program.lifecycle)) {
    validateOperationGraphActionProgram(program.graph, program.lifecycle);
  } else if (declaredLifecycle(program.lifecycle)) {
    validateDeclaredPhaseLifecycle(program.graph, program.lifecycle);
  } else {
    validateOperationGraphLifecycle(program.graph, program.lifecycle);
  }
  const phases = lifecyclePhases(program.lifecycle);
  if (candidate.forgeVersion !== forgeVersion(program.lifecycle)) {
    throw new AdapterCandidateError(
      'adapter_candidate_invalid',
      'adapter candidate forge version does not match its lifecycle contract',
    );
  }
  if (program.graph.accountBinding.opaqueId !== ACCOUNT_SLOT
    || program.graph.dispatchAuthority !== false || program.lifecycle.dispatchAuthority !== false) {
    throw new AdapterCandidateError('adapter_candidate_authority_invalid', 'portable program is not bound to the non-authoritative account slot');
  }
  const expectedProgram = portableProgram(program.graph, program.lifecycle);
  if (canonicalJson(expectedProgram) !== canonicalJson(program)) {
    throw new AdapterCandidateError('adapter_candidate_program_invalid', 'portable program is not canonical');
  }
  const expectedReplay = replayContract(program);
  if (canonicalJson(expectedReplay) !== canonicalJson(candidate.replayContract)) {
    throw new AdapterCandidateError('adapter_candidate_replay_invalid', 'symbolic replay contract is not canonical');
  }
  const expectedMinimality = minimalityRecord(program);
  if (canonicalJson(expectedMinimality) !== canonicalJson(candidate.minimality)) {
    throw new AdapterCandidateError('adapter_candidate_minimality_invalid', 'minimality record is not canonical');
  }
  const expectedInvalidation = invalidationRecord(program);
  if (canonicalJson(expectedInvalidation) !== canonicalJson(candidate.invalidation)) {
    throw new AdapterCandidateError('adapter_candidate_invalidation_invalid', 'invalidation contract is not canonical');
  }
  if (canonicalJson(candidate.promotion) !== canonicalJson(promotionRecord())) {
    throw new AdapterCandidateError('adapter_candidate_promotion_invalid', 'candidate promotion state is invalid');
  }
  const source = candidate.source;
  const actionSource = source?.schema === 'apc-adapter-evidence-source.v2';
  exactKeys(source, [
    'accountBindingKind', 'artifactDigest', 'evidence', 'graphDigest', 'lifecycleDigest',
    'runId', 'schema', 'sourceDigest', ...(actionSource ? ['runKind'] : []),
  ], 'candidate.source');
  if (!['apc-adapter-evidence-source.v1', 'apc-adapter-evidence-source.v2'].includes(source.schema)
    || actionSource !== actionProgram(program.lifecycle)
    || actionSource && source.runKind !== 'action_job'
    || !UUID.test(source.runId ?? '')
    || source.accountBindingKind !== program.graph.accountBinding.kind
    || source.artifactDigest !== program.graph.artifactDigest || !Array.isArray(source.evidence)
    || source.evidence.length !== phases.length) {
    throw new AdapterCandidateError('adapter_candidate_source_invalid', 'candidate evidence source is invalid');
  }
  requireSha256(source.graphDigest, 'candidate.source.graphDigest');
  requireSha256(source.lifecycleDigest, 'candidate.source.lifecycleDigest');
  requireSha256(source.artifactDigest, 'candidate.source.artifactDigest');
  const sourceCore = { ...source };
  delete sourceCore.sourceDigest;
  if (sha256(canonicalJson(sourceCore)) !== source.sourceDigest) {
    throw new AdapterCandidateError('adapter_candidate_source_invalid', 'candidate evidence source digest is invalid');
  }
  for (const [index, item] of source.evidence.entries()) {
    exactKeys(item, [
      'effectNodeId', 'effectRole', 'evaluationDigest', 'evidenceLoopRootDigest', 'phaseIndex',
      'readbackNodeId', 'responseOutputSchemaDigest', 'settlementDigest',
    ], `candidate.source.evidence[${index}]`);
    const phase = phases[index];
    if (item.phaseIndex !== index || item.effectRole !== phase.role
      || item.effectNodeId !== phase.effectNodeId || item.readbackNodeId !== phase.readbackNodeId) {
      throw new AdapterCandidateError('adapter_candidate_source_invalid', `candidate evidence source ${index} has stale topology`);
    }
    for (const [field, value] of Object.entries({
      evaluationDigest: item.evaluationDigest,
      evidenceLoopRootDigest: item.evidenceLoopRootDigest,
      responseOutputSchemaDigest: item.responseOutputSchemaDigest,
      settlementDigest: item.settlementDigest,
    })) requireSha256(value, `candidate.source.evidence[${index}].${field}`);
    const readback = program.graph.nodes.find(node => node.id === phase.readbackNodeId);
    if (item.responseOutputSchemaDigest !== sha256(canonicalJson(
      readback.response.correlation ? readback.response : readback.response.outputs,
    ))) {
      throw new AdapterCandidateError('adapter_candidate_source_invalid', `candidate evidence source ${index} has a stale response schema`);
    }
  }
  requireSha256(candidate.adapterDigest, 'candidate.adapterDigest');
  const expectedAdapterDigest = sha256(canonicalJson(structuralIdentity({
    portableProgram: program,
    replayContract: candidate.replayContract,
    minimality: candidate.minimality,
    invalidation: candidate.invalidation,
  })));
  if (candidate.adapterDigest !== expectedAdapterDigest) {
    throw new AdapterCandidateError('adapter_candidate_digest_invalid', 'adapter structural digest is invalid');
  }
  requireSha256(candidate.candidateDigest, 'candidate.candidateDigest');
  const core = { ...candidate };
  delete core.candidateDigest;
  if (candidate.candidateDigest !== sha256(canonicalJson(core))) {
    throw new AdapterCandidateError('adapter_candidate_digest_invalid', 'adapter candidate digest is invalid');
  }
  canonicalJson(candidate, { maxBytes: 4 * 1024 * 1024 });
  return candidate;
}

export const adapterCandidateAccountSlot = () => ACCOUNT_SLOT;
export const adapterForgeVersion = () => FORGE_VERSION;
export const declaredAdapterForgeVersion = () => DECLARED_FORGE_VERSION;
export const applicationActionAdapterForgeVersion = () => ACTION_FORGE_VERSION;
