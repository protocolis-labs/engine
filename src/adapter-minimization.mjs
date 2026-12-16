import { createHash } from 'node:crypto';

import { adapterCandidateAccountSlot } from './adapter-candidate.mjs';
import {
  reconcileEvidenceBackedApplicationActionAdapterCandidates,
  reconcileEvidenceBackedAdapterCandidates,
  validateReconciledAdapterCandidate,
} from './adapter-reconciliation.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { compileDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import {
  compileDeclaredPhaseLifecycleCandidate,
  evaluateDeclaredPhaseGuard,
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import {
  compileOperationGraphCandidate,
  materializeOperationGraphNode,
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import {
  compileOperationGraphLifecycleCandidate,
  validateOperationGraphLifecycle,
} from './operation-graph-lifecycle.mjs';
import {
  compileOperationGraphActionProgramCandidate,
  materializeOperationGraphActionEffectRequest,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import {
  compileOperationGraphSettlementCandidate,
  evaluateOperationGraphSettlementFromProjections,
} from './operation-graph-settlement.mjs';
import {
  compileOperationGraphStatusSettlementCandidate,
  evaluateOperationGraphStatusSettlement,
} from './operation-graph-status-settlement.mjs';
import {
  compileOperationGraphCorrelationSettlementCandidate,
  evaluateOperationGraphCorrelationSettlement,
} from './operation-graph-correlation-settlement.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const REDUCER_VERSION = 'r33-replay-reducer-v1';
const DECLARED_REDUCER_VERSION = 'r43e2-declared-replay-reducer-v2';
const CORRELATION_REDUCER_VERSION = 'r43f1-correlation-replay-reducer-v1';
const ACTION_REDUCER_VERSION = 'r43f26-action-replay-reducer-v1';
const TRANSFORM_SET = [
  'remove_input',
  'remove_response_output',
  'remove_dependency',
  'remove_request_header',
  'remove_request_body_field',
];
const CORRELATION_TRANSFORM_SET = [
  'remove_input',
  'remove_response_output',
  'remove_correlation_projection',
  'remove_dependency',
  'remove_request_header',
  'remove_request_body_field',
];
const PROTECTED_FAMILIES = [
  'account_binding_kind_and_symbolic_slot',
  'destination_and_source_evidence',
  'effect_and_retry_classification',
  'resource_ownership_and_cleanup',
  'generation_and_before_state_guards',
  'identity_and_state_assertions',
  'settlement_outcomes',
  'dispatch_separation',
];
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

function correlationAwareProgram(program) {
  return declaredLifecycle(program?.lifecycle)
    && program.graph.nodes.some(node => node.response.correlation);
}

function reducerVersion(program) {
  if (actionProgram(program?.lifecycle)) return ACTION_REDUCER_VERSION;
  if (correlationAwareProgram(program)) return CORRELATION_REDUCER_VERSION;
  return declaredLifecycle(program?.lifecycle) ? DECLARED_REDUCER_VERSION : REDUCER_VERSION;
}

function zeroDeletionReducer(version) {
  return new Set([
    ACTION_REDUCER_VERSION,
    CORRELATION_REDUCER_VERSION,
    DECLARED_REDUCER_VERSION,
  ]).has(version);
}

function reducerVersionSupported(program, version) {
  if (version === reducerVersion(program)) return true;
  return declaredLifecycle(program?.lifecycle)
    && !actionProgram(program?.lifecycle)
    && !correlationAwareProgram(program)
    && version === REDUCER_VERSION;
}

function transformSet(program) {
  return correlationAwareProgram(program) ? CORRELATION_TRANSFORM_SET : TRANSFORM_SET;
}

function validateLifecycle(graph, lifecycle) {
  if (actionProgram(lifecycle)) validateOperationGraphActionProgram(graph, lifecycle);
  else if (declaredLifecycle(lifecycle)) validateDeclaredPhaseLifecycle(graph, lifecycle);
  else validateOperationGraphLifecycle(graph, lifecycle);
}

export class AdapterMinimizationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterMinimizationError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterMinimizationError('adapter_minimization_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterMinimizationError('adapter_minimization_digest_invalid', `${field} is not a SHA-256 digest`);
  }
}

function portableProgram(graph, lifecycle) {
  const core = { schema: 'apc-adapter-portable-program.v1', graph, lifecycle };
  return { ...core, portableProgramDigest: sha256(canonicalJson(core)) };
}

function graphCandidate(graph) {
  return {
    schema: 'apc-operation-graph-candidate.v1',
    origin: graph.origin,
    accountBinding: graph.accountBinding,
    artifactDigest: graph.artifactDigest,
    inputContract: graph.inputContract,
    maximumEffects: graph.maximumEffects,
    resources: graph.resources,
    nodes: graph.nodes.map(({ index: _index, ...node }) => node),
    result: graph.result,
  };
}

function settlementForGraph(graph, settlement) {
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

function declaredGuardCandidate(guard) {
  if (guard.kind === 'precondition_correlation_absence') {
    return { kind: guard.kind, nodeId: guard.nodeId };
  }
  if (guard.kind === 'precondition_status') {
    return {
      kind: guard.kind,
      nodeId: guard.nodeId,
      expectedStatus: guard.expectedStatus,
    };
  }
  return {
    kind: guard.kind,
    nodeId: guard.nodeId,
    identity: {
      observedOutput: guard.identity.observed.output,
      expected: guard.identity.expected,
    },
    state: guard.state.map(assertion => ({
      observedOutput: assertion.observed.output,
      expected: assertion.expected,
    })),
  };
}

function lifecycleForGraph(graph, sourceLifecycle) {
  const settlements = sourceLifecycle.settlements.map(settlement => settlementForGraph(graph, settlement));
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
          guard: declaredGuardCandidate(phase.guard),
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

function protectedSemantics(program) {
  const { graph, lifecycle } = program;
  const protectedSettlement = settlement => ({
    schema: settlement.schema,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    resourceClass: settlement.resourceClass,
    ...(settlement.schema === 'apc-operation-graph-status-settlement.v1'
      ? {
          expectedStatus: settlement.expectedStatus,
          outcomes: settlement.outcomes,
        }
      : settlement.schema === 'apc-operation-graph-correlation-settlement.v1'
      ? {
          cardinality: settlement.cardinality,
          correlationDigest: settlement.correlationDigest,
          outcomes: settlement.outcomes,
        }
      : {
          identityAssertions: settlement.identityAssertions.map(assertion => (
            assertion.comparator === 'correlation_unique'
              ? { ...assertion, correlationDigest: 'bound_to_compiled_readback_correlation' }
              : assertion
          )),
          stateAssertions: settlement.stateAssertions,
          outcomes: settlement.outcomes,
        }),
    evidence: settlement.evidence,
  });
  return {
    origin: graph.origin,
    accountBinding: graph.accountBinding,
    artifactDigest: graph.artifactDigest,
    maximumEffects: graph.maximumEffects,
    resources: graph.resources,
    result: graph.result,
    nodes: graph.nodes.map(node => ({
      id: node.id,
      role: node.role,
      method: node.method,
      urlTemplate: node.urlTemplate,
      baseResolution: node.baseResolution,
      destinationProof: node.destinationProof,
      evidence: node.evidence,
      bindings: node.bindings,
      response: {
        representation: node.response.representation,
        successStatuses: node.response.successStatuses,
      },
      effect: node.effect,
    })),
    lifecycle: actionProgram(lifecycle)
      ? {
          schema: lifecycle.schema,
          riskTier: lifecycle.riskTier,
          resourceClass: lifecycle.resourceClass,
          phases: lifecycle.phases.map(phase => ({
            role: phase.role,
            effectNodeId: phase.effectNodeId,
            readbackNodeId: phase.readbackNodeId,
            settlementSchema: phase.settlementSchema,
            guard: phase.guard,
          })),
          settlements: lifecycle.settlements.map(protectedSettlement),
          recoveryPolicy: lifecycle.recoveryPolicy,
          obligations: lifecycle.obligations,
        }
      : declaredLifecycle(lifecycle)
      ? {
          schema: lifecycle.schema,
          resourceClass: lifecycle.resourceClass,
          invocationConstraints: lifecycle.invocationContract.constraints,
          phases: lifecycle.phases.map(phase => ({
            role: phase.role,
            effectNodeId: phase.effectNodeId,
            readbackNodeId: phase.readbackNodeId,
            settlementSchema: phase.settlementSchema,
            guard: phase.guard,
          })),
          settlements: lifecycle.settlements.map(protectedSettlement),
          recoveryPolicy: lifecycle.recoveryPolicy,
        }
      : {
          resourceClass: lifecycle.resourceClass,
          beforeState: lifecycle.beforeState,
          generationGuards: lifecycle.generationGuards,
          cleanupAbsence: lifecycle.cleanupAbsence,
          settlements: lifecycle.settlements.map(protectedSettlement),
        },
  };
}

function measure(program) {
  const graph = program.graph;
  const responseOutputs = graph.nodes.reduce((sum, node) => sum + node.response.outputs.length, 0);
  const dependencyEdges = graph.nodes.reduce((sum, node) => sum + node.dependencies.length, 0);
  const requestHeaders = graph.nodes.reduce((sum, node) => sum + Object.keys(node.request.headers).length, 0);
  const requestBodyFields = graph.nodes.reduce((sum, node) => (
    sum + (node.request.body?.kind === 'object' ? node.request.body.fields.length : 0)
  ), 0);
  const assertions = program.lifecycle.settlements.reduce(
    (sum, settlement) => sum
      + (settlement.identityAssertions?.length ?? 0)
      + (settlement.stateAssertions?.length ?? 0),
    0,
  );
  return {
    schema: 'apc-adapter-program-measure.v1',
    nodes: graph.nodes.length,
    inputs: graph.inputContract.names.length,
    responseOutputs,
    dependencyEdges,
    requestHeaders,
    requestBodyFields,
    assertions,
    reducibleUnits: graph.inputContract.names.length + responseOutputs + dependencyEdges
      + requestHeaders + requestBodyFields,
    canonicalBytes: Buffer.byteLength(canonicalJson(program), 'utf8'),
  };
}

function opportunities(program) {
  const values = [];
  for (const name of program.graph.inputContract.names) {
    values.push({ kind: 'remove_input', nodeId: null, field: name });
  }
  for (const node of program.graph.nodes) {
    for (const output of node.response.outputs) {
      values.push({
        kind: node.response.correlation ? 'remove_correlation_projection' : 'remove_response_output',
        nodeId: node.id,
        field: output.name,
      });
    }
    for (const dependency of node.dependencies) {
      values.push({ kind: 'remove_dependency', nodeId: node.id, field: dependency });
    }
    for (const name of Object.keys(node.request.headers).sort()) {
      values.push({ kind: 'remove_request_header', nodeId: node.id, field: name });
    }
    if (node.request.body?.kind === 'object') {
      for (const field of node.request.body.fields) {
        values.push({ kind: 'remove_request_body_field', nodeId: node.id, field: field.key });
      }
    }
  }
  return values.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

const transformId = transform => `${transform.kind}:${transform.nodeId ?? '-'}:${transform.field}`;

function transformProgram(program, transform) {
  const candidate = clone(graphCandidate(program.graph));
  if (transform.kind === 'remove_input') {
    candidate.inputContract.names = candidate.inputContract.names.filter(name => name !== transform.field);
  } else {
    const node = candidate.nodes.find(item => item.id === transform.nodeId);
    if (!node) throw new AdapterMinimizationError('adapter_minimization_transform_invalid', 'transform node is missing');
    if (transform.kind === 'remove_response_output') {
      node.response.outputs = node.response.outputs.filter(output => output.name !== transform.field);
    } else if (transform.kind === 'remove_correlation_projection') {
      if (!node.response.correlation) {
        throw new AdapterMinimizationError(
          'adapter_minimization_transform_invalid',
          'correlation projection transform requires a correlated response',
        );
      }
      node.response.outputs = node.response.outputs.filter(output => output.name !== transform.field);
      const correlationCore = {
        schema: node.response.correlation.schema,
        status: node.response.correlation.status,
        dispatchAuthority: node.response.correlation.dispatchAuthority,
        cardinality: node.response.correlation.cardinality,
        collection: node.response.correlation.collection,
        predicates: node.response.correlation.predicates,
        projections: node.response.correlation.projections.filter(item => item.name !== transform.field),
      };
      node.response.correlation = {
        ...correlationCore,
        correlationDigest: sha256(canonicalJson(correlationCore)),
      };
    } else if (transform.kind === 'remove_dependency') {
      node.dependencies = node.dependencies.filter(dependency => dependency !== transform.field);
    } else if (transform.kind === 'remove_request_header') {
      delete node.request.headers[transform.field];
    } else if (transform.kind === 'remove_request_body_field') {
      if (node.request.body?.kind !== 'object') {
        throw new AdapterMinimizationError('adapter_minimization_transform_invalid', 'request body is not an object');
      }
      node.request.body.fields = node.request.body.fields.filter(field => field.key !== transform.field);
    } else {
      throw new AdapterMinimizationError('adapter_minimization_transform_invalid', 'transform kind is unsupported');
    }
  }
  const graph = compileOperationGraphCandidate(candidate);
  const lifecycle = lifecycleForGraph(graph, program.lifecycle);
  return portableProgram(graph, lifecycle);
}

function projectedArguments(graph, values) {
  return Object.fromEntries(graph.inputContract.names.map(name => [name, values[name]]));
}

function narrowedProjection(graph, sourceRecord) {
  const node = graph.nodes.find(item => item.id === sourceRecord.projection.nodeId);
  if (!node) throw new AdapterMinimizationError('adapter_minimization_projection_invalid', 'projection node is missing');
  const values = {};
  for (const output of node.response.outputs) {
    if (!Object.hasOwn(sourceRecord.projection.values, output.name)) {
      throw new AdapterMinimizationError(
        'adapter_minimization_projection_invalid',
        `source projection lacks ${node.id}.${output.name}`,
      );
    }
    values[output.name] = clone(sourceRecord.projection.values[output.name]);
  }
  return {
    verified: true,
    requestDigest: sourceRecord.requestDigest,
    responseSha256: sourceRecord.responseSha256,
    projection: {
      schema: 'apc-operation-graph-response-projection.v1',
      nodeId: node.id,
      outputSchemaDigest: sha256(canonicalJson(
        node.response.correlation ? node.response : node.response.outputs,
      )),
      values,
      ...(sourceRecord.projection.correlationEvaluation
        ? { correlationEvaluation: clone(sourceRecord.projection.correlationEvaluation) } : {}),
    },
  };
}

function replayDeclaredGuard({ journal, graph, lifecycle, phase, arguments: args, child, projections }) {
  let request;
  try {
    request = materializeOperationGraphNode(graph, {
      nodeId: phase.guard.nodeId,
      arguments: args,
      verifiedResponseProjections: projections,
    });
  } catch (error) {
    throw new AdapterMinimizationError('adapter_minimization_guard_failed', error.message);
  }
  const before = child.publicState?.beforeReadback;
  if (!before || before.operationId !== phase.guard.nodeId
    || before.requestDigest !== request.requestDigest
    || !SHA256_HEX.test(before.responseSha256 ?? '') || !Number.isInteger(before.status)) {
    throw new AdapterMinimizationError(
      'adapter_minimization_guard_evidence_invalid',
      `declared guard evidence is detached for ${phase.effectNodeId}`,
    );
  }
  if (phase.guard.kind === 'precondition_status') {
    const evaluation = evaluateDeclaredPhaseGuard({
      graph,
      lifecycle,
      phaseIndex: phase.index,
      arguments: args,
      response: {
        nodeId: phase.guard.nodeId,
        requestDigest: request.requestDigest,
        status: before.status,
        responseSha256: before.responseSha256,
        verified: true,
      },
    });
    if (evaluation.outcome !== 'satisfied') {
      throw new AdapterMinimizationError(
        'adapter_minimization_guard_mismatch',
        `declared status guard diverged for ${phase.effectNodeId}`,
      );
    }
    return {
      requestDigest: request.requestDigest,
      evaluationDigest: evaluation.evaluationDigest,
      projectionDigest: null,
    };
  }
  if (typeof journal.readGraphJobRecovery !== 'function') {
    throw new AdapterMinimizationError(
      'adapter_minimization_guard_projection_missing',
      'declared minimization requires durable guard recovery evidence',
    );
  }
  const recovery = journal.readGraphJobRecovery(child.jobId);
  const records = recovery?.payload?.verifiedResponseProjections?.filter(
    item => item?.projection?.nodeId === phase.guard.nodeId,
  ) ?? [];
  if (records.length !== 1 || projections.has(phase.guard.nodeId)) {
    throw new AdapterMinimizationError(
      'adapter_minimization_guard_projection_missing',
      `declared owned-state guard lacks one fresh projection for ${phase.effectNodeId}`,
    );
  }
  const record = narrowedProjection(graph, records[0]);
  if (record.requestDigest !== before.requestDigest || record.responseSha256 !== before.responseSha256) {
    throw new AdapterMinimizationError(
      'adapter_minimization_guard_projection_invalid',
      `declared owned-state guard projection is detached for ${phase.effectNodeId}`,
    );
  }
  try {
    validateOperationGraphResponseProjection(graph, record.projection);
  } catch (error) {
    throw new AdapterMinimizationError('adapter_minimization_guard_projection_invalid', error.message);
  }
  projections.set(phase.guard.nodeId, record);
  const evaluation = evaluateDeclaredPhaseGuard({
    graph,
    lifecycle,
    phaseIndex: phase.index,
    arguments: args,
    projections,
  });
  if (evaluation.outcome !== 'satisfied'
    || evaluation.assertions.some(assertion => assertion.passed !== true)) {
    throw new AdapterMinimizationError(
      'adapter_minimization_guard_mismatch',
      `declared owned-state guard diverged for ${phase.effectNodeId}`,
    );
  }
  return {
    requestDigest: request.requestDigest,
    evaluationDigest: evaluation.evaluationDigest,
    projectionDigest: sha256(canonicalJson(record)),
  };
}

function replayActionProgram({ journal, program, sourceReconciliation }) {
  const graph = program.graph;
  const lifecycle = program.lifecycle;
  const phase = lifecycle.phases[0];
  const settlement = lifecycle.settlements[0];
  const replays = [];
  for (const evidenceCandidate of sourceReconciliation.evidenceCandidates) {
    const row = journal.readJob(evidenceCandidate.source.runId);
    const payload = journal.readGraphJobRecovery(evidenceCandidate.source.runId)?.payload;
    const sourceGraph = payload?.capability?.body?.operationGraph;
    const receipt = row?.publicState;
    if (!row || row.jobId !== evidenceCandidate.source.runId
      || row.phase !== 'verified' || receipt?.status !== 'verified'
      || payload?.schema !== 'apc-operation-graph-action-recovery.v1'
      || sourceGraph?.graphDigest !== evidenceCandidate.source.graphDigest
      || sourceGraph?.artifactDigest !== evidenceCandidate.source.artifactDigest) {
      throw new AdapterMinimizationError(
        'adapter_minimization_run_invalid',
        'action replay source is missing, incomplete, or detached from its durable graph job',
      );
    }
    const args = projectedArguments(graph, payload.typedArguments);
    let effectRequest;
    let preconditionRequest;
    let readbackRequest;
    try {
      effectRequest = materializeOperationGraphActionEffectRequest({
        graph,
        phase,
        typedArguments: args,
        idempotencyIdentity: payload.idempotencyIdentity,
      });
      preconditionRequest = materializeOperationGraphNode(graph, {
        nodeId: phase.guard.nodeId,
        arguments: args,
      });
      readbackRequest = materializeOperationGraphNode(graph, {
        nodeId: phase.readbackNodeId,
        arguments: args,
      });
    } catch (error) {
      throw new AdapterMinimizationError(
        'adapter_minimization_materialization_failed',
        `offline action materialization failed: ${error.message}`,
      );
    }
    const sourceProjection = receipt.verifiedResponseProjection;
    if (effectRequest.requestDigest !== receipt.requestDigest
      || preconditionRequest.requestDigest !== receipt.beforeReadback?.requestDigest
      || readbackRequest.requestDigest !== receipt.readback?.requestDigest
      || readbackRequest.requestDigest !== sourceProjection?.requestDigest
      || receipt.beforeReadback?.status !== phase.guard.expectedStatus
      || receipt.beforeReadback?.absenceProved !== true
      || sourceProjection?.verified !== true) {
      throw new AdapterMinimizationError(
        'adapter_minimization_request_mismatch',
        'action variant diverged from its durable effect, precondition, or readback request',
      );
    }
    const projection = narrowedProjection(graph, sourceProjection);
    const projections = new Map([[phase.readbackNodeId, projection]]);
    let evaluation;
    try {
      evaluation = evaluateOperationGraphSettlementFromProjections({
        graph,
        settlement,
        arguments: args,
        verifiedResponseProjections: projections,
      });
    } catch (error) {
      throw new AdapterMinimizationError(
        'adapter_minimization_settlement_failed',
        `offline action settlement failed: ${error.message}`,
      );
    }
    if (evaluation.outcome !== 'effect' || evaluation.identityComplete !== true
      || evaluation.stateSatisfied !== true
      || evaluation.assertions.some(assertion => assertion.passed !== true)) {
      throw new AdapterMinimizationError(
        'adapter_minimization_settlement_mismatch',
        'action variant did not reproduce the verified effect',
      );
    }
    const phaseCore = {
      schema: 'apc-adapter-minimization-replay-phase.v1',
      phaseIndex: 0,
      effectRole: phase.role,
      effectNodeId: phase.effectNodeId,
      readbackNodeId: phase.readbackNodeId,
      effectRequestDigest: effectRequest.requestDigest,
      readbackRequestDigest: readbackRequest.requestDigest,
      narrowedProjectionDigest: sha256(canonicalJson(projection)),
      portableSettlementDigest: settlement.settlementDigest,
      portableEvaluationDigest: evaluation.evaluationDigest,
      outcome: 'effect',
      assertions: evaluation.assertions.length,
      passed: true,
      preconditionRequestDigest: receipt.beforeReadback.requestDigest,
      preconditionResponseSha256: receipt.beforeReadback.responseSha256,
      preconditionStatus: receipt.beforeReadback.status,
    };
    const phases = [{ ...phaseCore, phaseReplayDigest: sha256(canonicalJson(phaseCore)) }];
    const core = {
      schema: 'apc-adapter-minimization-replay.v1',
      runId: row.jobId,
      sourceDigest: evidenceCandidate.source.sourceDigest,
      replayMode: 'narrowed_verified_projection_only',
      requestDigestsPreserved: true,
      settlementsPreserved: true,
      targetRequests: 0,
      rawObservedValuesIncluded: false,
      dispatchAuthority: false,
      phases,
    };
    replays.push({ ...core, replayDigest: sha256(canonicalJson(core)) });
  }
  return replays;
}

function replayProgram({ journal, program, sourceReconciliation }) {
  validateOperationGraph(program.graph);
  validateLifecycle(program.graph, program.lifecycle);
  if (actionProgram(program.lifecycle)) {
    return replayActionProgram({ journal, program, sourceReconciliation });
  }
  const declared = declaredLifecycle(program.lifecycle);
  const replays = [];
  for (const evidenceCandidate of sourceReconciliation.evidenceCandidates) {
    const row = journal.readLifecycleRun(evidenceCandidate.source.runId);
    let payload;
    try {
      payload = validateOperationGraphLifecycleRunRecord(row);
    } catch (error) {
      throw new AdapterMinimizationError('adapter_minimization_run_invalid', error.message);
    }
    const args = projectedArguments(program.graph, payload.typedArguments);
    const projections = new Map();
    const phases = [];
    for (const [index, phase] of lifecyclePhases(program.lifecycle).entries()) {
      const edge = payload.settledEdges[index];
      const child = journal.readJob(edge.childJobId);
      const receipt = child?.publicState;
      if (!receipt || (receipt.status !== 'verified' && child.phase !== 'verified')) {
        throw new AdapterMinimizationError('adapter_minimization_child_invalid', `child ${index} is not verified`);
      }
      const guardReplay = declared
        ? replayDeclaredGuard({
            journal,
            graph: program.graph,
            lifecycle: program.lifecycle,
            phase,
            arguments: args,
            child,
            projections,
          })
        : null;
      let effectRequest;
      let readbackRequest;
      try {
        effectRequest = materializeOperationGraphNode(program.graph, {
          nodeId: phase.effectNodeId,
          arguments: args,
          verifiedResponseProjections: projections,
        });
        readbackRequest = materializeOperationGraphNode(program.graph, {
          nodeId: phase.readbackNodeId,
          arguments: args,
          verifiedResponseProjections: projections,
        });
      } catch (error) {
        throw new AdapterMinimizationError('adapter_minimization_materialization_failed', error.message);
      }
      const sourceProjection = payload.verifiedResponseProjections[index];
      if (effectRequest.requestDigest !== receipt.requestDigest
        || readbackRequest.requestDigest !== receipt.readback?.requestDigest
        || readbackRequest.requestDigest !== sourceProjection.requestDigest) {
        throw new AdapterMinimizationError(
          'adapter_minimization_request_mismatch',
          `variant request diverged at phase ${index}`,
        );
      }
      const projection = narrowedProjection(program.graph, sourceProjection);
      projections.set(projection.projection.nodeId, projection);
      const settlement = program.lifecycle.settlements.find(item => item.effectNodeId === phase.effectNodeId);
      let evaluation;
      try {
        evaluation = settlement.schema === 'apc-operation-graph-status-settlement.v1'
          ? evaluateOperationGraphStatusSettlement({
              graph: program.graph,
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
              graph: program.graph,
              settlement,
              verifiedResponseProjections: projections,
            })
          : evaluateOperationGraphSettlementFromProjections({
              graph: program.graph,
              settlement,
              arguments: args,
              verifiedResponseProjections: projections,
            });
      } catch (error) {
        throw new AdapterMinimizationError('adapter_minimization_settlement_failed', error.message);
      }
      const directMatchSettlement = [
        'apc-operation-graph-status-settlement.v1',
        'apc-operation-graph-correlation-settlement.v1',
      ].includes(settlement.schema);
      if (evaluation.outcome !== 'effect'
        || (directMatchSettlement ? evaluation.matched !== true
          : evaluation.assertions.some(assertion => assertion.passed !== true))) {
        throw new AdapterMinimizationError(
          'adapter_minimization_settlement_mismatch',
          `variant settlement diverged at phase ${index}`,
        );
      }
      const phaseCore = {
        schema: 'apc-adapter-minimization-replay-phase.v1',
        phaseIndex: index,
        effectRole: phase.role,
        effectNodeId: phase.effectNodeId,
        readbackNodeId: phase.readbackNodeId,
        effectRequestDigest: effectRequest.requestDigest,
        readbackRequestDigest: readbackRequest.requestDigest,
        narrowedProjectionDigest: sha256(canonicalJson(projection)),
        portableSettlementDigest: settlement.settlementDigest,
        portableEvaluationDigest: evaluation.evaluationDigest,
        outcome: 'effect',
        assertions: evaluation.assertions?.length ?? 0,
        passed: true,
        ...(declared ? {
          settlementSchema: settlement.schema,
          guardRequestDigest: guardReplay.requestDigest,
          guardEvaluationDigest: guardReplay.evaluationDigest,
          guardProjectionDigest: guardReplay.projectionDigest,
        } : {}),
      };
      phases.push({ ...phaseCore, phaseReplayDigest: sha256(canonicalJson(phaseCore)) });
    }
    const core = {
      schema: 'apc-adapter-minimization-replay.v1',
      runId: row.runId,
      sourceDigest: evidenceCandidate.source.sourceDigest,
      replayMode: 'narrowed_verified_projection_only',
      requestDigestsPreserved: true,
      settlementsPreserved: true,
      targetRequests: 0,
      rawObservedValuesIncluded: false,
      dispatchAuthority: false,
      phases,
    };
    replays.push({ ...core, replayDigest: sha256(canonicalJson(core)) });
  }
  return replays;
}

function minimizationPromotion(runCount) {
  return {
    schema: 'apc-adapter-minimization-promotion-state.v1',
    status: 'replay_minimized_candidate',
    completedEvidenceRuns: runCount,
    historicalReplayPassed: true,
    oneMinimalWithinTransformSet: true,
    globalBehavioralOneMinimalClaimed: false,
    requiresAdversarialGeneration: true,
    requiresCurrentArtifactDriftCheck: true,
    requiresLiveShadow: true,
    requiresExplicitPromotion: true,
    mayIssueCapability: false,
    warmReuseAuthority: false,
  };
}

function minimizeReconciledAdapter({ journal, sourceReconciliation }) {
  let current = clone(sourceReconciliation.adapter.portableProgram);
  const selectedReducerVersion = reducerVersion(current);
  const selectedTransformSet = transformSet(current);
  const zeroDeletionAllowed = zeroDeletionReducer(selectedReducerVersion);
  const initialMeasure = measure(current);
  const protectedDigest = sha256(canonicalJson(protectedSemantics(current)));
  const attempts = [];
  let attemptIndex = 0;
  let pass = 0;
  while (true) {
    let acceptedInPass = false;
    for (const next of opportunities(current)) {
      const id = transformId(next);
      const before = current.portableProgramDigest;
      let variant;
      let reasonCode = null;
      try {
        variant = transformProgram(current, next);
        if (sha256(canonicalJson(protectedSemantics(variant))) !== protectedDigest) {
          throw new AdapterMinimizationError(
            'adapter_minimization_protected_semantics_changed',
            'variant changed a policy-protected semantic field',
          );
        }
        const beforeMeasure = measure(current);
        const afterMeasure = measure(variant);
        if (afterMeasure.reducibleUnits >= beforeMeasure.reducibleUnits
          || afterMeasure.canonicalBytes >= beforeMeasure.canonicalBytes) {
          throw new AdapterMinimizationError(
            'adapter_minimization_measure_not_reduced',
            'variant did not monotonically reduce the program measure',
          );
        }
        replayProgram({ journal, program: variant, sourceReconciliation });
      } catch (error) {
        reasonCode = error.code ?? 'adapter_minimization_variant_refused';
      }
      const accepted = reasonCode === null;
      const after = accepted ? variant.portableProgramDigest : null;
      const attemptCore = {
        index: attemptIndex,
        pass,
        transform: next,
        transformId: id,
        outcome: accepted ? 'accepted' : 'refused',
        reasonCode,
        beforeProgramDigest: before,
        afterProgramDigest: after,
      };
      attempts.push({ ...attemptCore, attemptDigest: sha256(canonicalJson(attemptCore)) });
      attemptIndex += 1;
      if (accepted) {
        current = variant;
        acceptedInPass = true;
        break;
      }
    }
    if (!acceptedInPass) break;
    pass += 1;
  }
  const replays = replayProgram({ journal, program: current, sourceReconciliation });
  const finalMeasure = measure(current);
  const accepted = attempts.filter(item => item.outcome === 'accepted').length;
  const refused = attempts.length - accepted;
  if ((!zeroDeletionAllowed && accepted < 1)
    || (accepted > 0 && finalMeasure.reducibleUnits >= initialMeasure.reducibleUnits)) {
    throw new AdapterMinimizationError(
      'adapter_minimization_no_reduction',
      zeroDeletionAllowed
        ? 'specialized reduction did not reach a valid monotonic fixed point'
        : 'R33 requires at least one replay-preserving protocol reduction',
    );
  }
  const reductionCore = {
    schema: 'apc-adapter-reduction-certificate.v1',
    reducerVersion: selectedReducerVersion,
    transformSet: selectedTransformSet,
    protectedFamilies: PROTECTED_FAMILIES,
    protectedSemanticsDigest: protectedDigest,
    initialMeasure,
    finalMeasure,
    attempts,
    accepted,
    refused,
    fixpointPass: pass,
    fixpointChecks: opportunities(current).length,
    fixpoint: true,
    oneMinimalWithinTransformSet: true,
    ...(zeroDeletionAllowed ? { zeroDeletionFixedPoint: accepted === 0 } : {}),
    globalBehavioralOneMinimalClaimed: false,
    semanticAssertionsProtected: true,
    proofEvidenceProtected: true,
    requestDigestsPreserved: true,
    settlementsPreserved: true,
    targetRequests: 0,
  };
  const reduction = { ...reductionCore, reductionDigest: sha256(canonicalJson(reductionCore)) };
  const core = {
    schema: 'apc-adapter-minimized-candidate.v1',
    status: 'replay_minimized_candidate',
    reducerVersion: selectedReducerVersion,
    dispatchAuthority: false,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    sourceReconciliation,
    portableProgram: current,
    reduction,
    replays,
    promotion: minimizationPromotion(replays.length),
  };
  const minimized = { ...core, minimizationDigest: sha256(canonicalJson(core)) };
  validateMinimizedAdapterCandidate(minimized);
  return minimized;
}

export function minimizeEvidenceBackedAdapter({ journal, runIds } = {}) {
  return minimizeReconciledAdapter({
    journal,
    sourceReconciliation: reconcileEvidenceBackedAdapterCandidates({ journal, runIds }),
  });
}

export function minimizeEvidenceBackedApplicationActionAdapter({ journal, jobIds } = {}) {
  return minimizeReconciledAdapter({
    journal,
    sourceReconciliation: reconcileEvidenceBackedApplicationActionAdapterCandidates({ journal, jobIds }),
  });
}

export function validateMinimizedAdapterCandidate(minimized) {
  exactKeys(minimized, [
    'dispatchAuthority', 'minimizationDigest', 'portableProgram', 'promotion', 'rawObservedValuesIncluded',
    'reducerVersion', 'reduction', 'replays', 'schema', 'sourceReconciliation', 'status', 'targetRequests',
  ], 'minimized');
  if (minimized.schema !== 'apc-adapter-minimized-candidate.v1'
    || minimized.status !== 'replay_minimized_candidate'
    || minimized.dispatchAuthority !== false || minimized.targetRequests !== 0
    || minimized.rawObservedValuesIncluded !== false) {
    throw new AdapterMinimizationError('adapter_minimization_invalid', 'minimized candidate header is invalid');
  }
  validateReconciledAdapterCandidate(minimized.sourceReconciliation);
  const program = minimized.portableProgram;
  exactKeys(program, ['graph', 'lifecycle', 'portableProgramDigest', 'schema'], 'minimized.portableProgram');
  if (program.schema !== 'apc-adapter-portable-program.v1') {
    throw new AdapterMinimizationError('adapter_minimization_program_invalid', 'portable program schema is invalid');
  }
  validateOperationGraph(program.graph);
  validateLifecycle(program.graph, program.lifecycle);
  const selectedReducerVersion = minimized.reducerVersion;
  const selectedTransformSet = transformSet(program);
  const zeroDeletionAllowed = zeroDeletionReducer(selectedReducerVersion);
  if (!reducerVersionSupported(program, selectedReducerVersion)) {
    throw new AdapterMinimizationError('adapter_minimization_invalid', 'minimized reducer version is invalid');
  }
  const programCore = { schema: program.schema, graph: program.graph, lifecycle: program.lifecycle };
  if (sha256(canonicalJson(programCore)) !== program.portableProgramDigest
    || program.graph.accountBinding.opaqueId !== adapterCandidateAccountSlot()
    || program.graph.dispatchAuthority !== false || program.lifecycle.dispatchAuthority !== false) {
    throw new AdapterMinimizationError('adapter_minimization_program_invalid', 'portable program is stale or authoritative');
  }
  const sourceProgram = minimized.sourceReconciliation.adapter.portableProgram;
  if (sha256(canonicalJson(protectedSemantics(program)))
    !== sha256(canonicalJson(protectedSemantics(sourceProgram)))) {
    throw new AdapterMinimizationError(
      'adapter_minimization_protected_semantics_changed',
      'minimized program changed protected semantics',
    );
  }
  const reduction = minimized.reduction;
  exactKeys(reduction, [
    'accepted', 'attempts', 'finalMeasure', 'fixpoint', 'fixpointChecks', 'fixpointPass',
    'globalBehavioralOneMinimalClaimed',
    'initialMeasure', 'oneMinimalWithinTransformSet', 'proofEvidenceProtected', 'protectedFamilies',
    'protectedSemanticsDigest', 'reducerVersion', 'reductionDigest', 'refused', 'requestDigestsPreserved',
    'schema', 'semanticAssertionsProtected', 'settlementsPreserved', 'targetRequests', 'transformSet',
    ...(zeroDeletionAllowed ? ['zeroDeletionFixedPoint'] : []),
  ], 'minimized.reduction');
  if (reduction.schema !== 'apc-adapter-reduction-certificate.v1'
    || reduction.reducerVersion !== selectedReducerVersion
    || canonicalJson(reduction.transformSet) !== canonicalJson(selectedTransformSet)
    || canonicalJson(reduction.protectedFamilies) !== canonicalJson(PROTECTED_FAMILIES)
    || reduction.protectedSemanticsDigest !== sha256(canonicalJson(protectedSemantics(program)))
    || canonicalJson(reduction.initialMeasure) !== canonicalJson(measure(sourceProgram))
    || canonicalJson(reduction.finalMeasure) !== canonicalJson(measure(program))
    || !Array.isArray(reduction.attempts)
    || (!zeroDeletionAllowed && reduction.attempts.length < 1)
    || reduction.accepted !== reduction.attempts.filter(item => item.outcome === 'accepted').length
    || reduction.refused !== reduction.attempts.filter(item => item.outcome === 'refused').length
    || (!zeroDeletionAllowed && reduction.accepted < 1)
    || reduction.accepted + reduction.refused !== reduction.attempts.length
    || reduction.fixpointPass !== reduction.accepted
    || reduction.fixpointChecks !== opportunities(program).length
    || (reduction.accepted > 0
      && reduction.finalMeasure.reducibleUnits >= reduction.initialMeasure.reducibleUnits)
    || (reduction.accepted > 0
      && reduction.finalMeasure.canonicalBytes >= reduction.initialMeasure.canonicalBytes)
    || (zeroDeletionAllowed && reduction.zeroDeletionFixedPoint !== (reduction.accepted === 0))
    || reduction.fixpoint !== true || reduction.oneMinimalWithinTransformSet !== true
    || reduction.globalBehavioralOneMinimalClaimed !== false
    || reduction.semanticAssertionsProtected !== true || reduction.proofEvidenceProtected !== true
    || reduction.requestDigestsPreserved !== true || reduction.settlementsPreserved !== true
    || reduction.targetRequests !== 0) {
    throw new AdapterMinimizationError('adapter_minimization_certificate_invalid', 'reduction certificate is invalid');
  }
  for (const [index, attempt] of reduction.attempts.entries()) {
    exactKeys(attempt, [
      'afterProgramDigest', 'attemptDigest', 'beforeProgramDigest', 'index', 'outcome', 'pass',
      'reasonCode', 'transform', 'transformId',
    ], `minimized.reduction.attempts[${index}]`);
    exactKeys(attempt.transform, ['field', 'kind', 'nodeId'], `minimized.reduction.attempts[${index}].transform`);
    const attemptCore = { ...attempt };
    delete attemptCore.attemptDigest;
    if (attempt.index !== index || !Number.isInteger(attempt.pass) || attempt.pass < 0
      || attempt.pass > reduction.fixpointPass || !selectedTransformSet.includes(attempt.transform.kind)
      || attempt.transformId !== transformId(attempt.transform)
      || !['accepted', 'refused'].includes(attempt.outcome)
      || (attempt.outcome === 'accepted') !== (attempt.reasonCode === null && SHA256_HEX.test(attempt.afterProgramDigest ?? ''))
      || (attempt.outcome === 'refused') !== (typeof attempt.reasonCode === 'string' && attempt.afterProgramDigest === null)
      || !SHA256_HEX.test(attempt.beforeProgramDigest ?? '')
      || sha256(canonicalJson(attemptCore)) !== attempt.attemptDigest) {
      throw new AdapterMinimizationError('adapter_minimization_certificate_invalid', `attempt ${index} is invalid`);
    }
  }
  const fixpointAttempts = reduction.attempts.filter(item => item.pass === reduction.fixpointPass);
  if (fixpointAttempts.length !== reduction.fixpointChecks
    || fixpointAttempts.some(item => item.outcome !== 'refused')
    || canonicalJson(fixpointAttempts.map(item => item.transform)) !== canonicalJson(opportunities(program))) {
    throw new AdapterMinimizationError(
      'adapter_minimization_certificate_invalid',
      'final reducer pass does not certify the complete transform-set fixpoint',
    );
  }
  const reductionCore = { ...reduction };
  delete reductionCore.reductionDigest;
  requireSha256(reduction.reductionDigest, 'minimized.reduction.reductionDigest');
  if (sha256(canonicalJson(reductionCore)) !== reduction.reductionDigest) {
    throw new AdapterMinimizationError('adapter_minimization_certificate_invalid', 'reduction digest is invalid');
  }
  if (!Array.isArray(minimized.replays)
    || minimized.replays.length !== minimized.sourceReconciliation.evidenceCandidates.length) {
    throw new AdapterMinimizationError('adapter_minimization_replay_invalid', 'minimization replay count is invalid');
  }
  for (const [index, replay] of minimized.replays.entries()) {
    exactKeys(replay, [
      'dispatchAuthority', 'phases', 'rawObservedValuesIncluded', 'replayDigest', 'replayMode',
      'requestDigestsPreserved', 'runId', 'schema', 'settlementsPreserved', 'sourceDigest', 'targetRequests',
    ], `minimized.replays[${index}]`);
    const evidence = minimized.sourceReconciliation.evidenceCandidates[index];
    if (replay.schema !== 'apc-adapter-minimization-replay.v1' || replay.runId !== evidence.source.runId
      || replay.sourceDigest !== evidence.source.sourceDigest
      || replay.replayMode !== 'narrowed_verified_projection_only'
      || replay.requestDigestsPreserved !== true || replay.settlementsPreserved !== true
      || replay.targetRequests !== 0 || replay.rawObservedValuesIncluded !== false
      || replay.dispatchAuthority !== false || !Array.isArray(replay.phases)
      || replay.phases.length !== lifecyclePhases(program.lifecycle).length) {
      throw new AdapterMinimizationError('adapter_minimization_replay_invalid', `replay ${index} is invalid`);
    }
    for (const [phaseIndex, phaseReplay] of replay.phases.entries()) {
      exactKeys(phaseReplay, [
        'assertions', 'effectNodeId', 'effectRequestDigest', 'effectRole', 'narrowedProjectionDigest',
        'outcome', 'passed', 'phaseIndex', 'phaseReplayDigest', 'portableEvaluationDigest',
        'portableSettlementDigest', 'readbackNodeId', 'readbackRequestDigest', 'schema',
        ...(declaredLifecycle(program.lifecycle)
          ? ['guardEvaluationDigest', 'guardProjectionDigest', 'guardRequestDigest', 'settlementSchema']
          : []),
        ...(actionProgram(program.lifecycle)
          ? ['preconditionRequestDigest', 'preconditionResponseSha256', 'preconditionStatus']
          : []),
      ], `minimized.replays[${index}].phases[${phaseIndex}]`);
      const phase = lifecyclePhases(program.lifecycle)[phaseIndex];
      const settlement = program.lifecycle.settlements.find(item => item.effectNodeId === phase.effectNodeId);
      const phaseCore = { ...phaseReplay };
      delete phaseCore.phaseReplayDigest;
      if (phaseReplay.schema !== 'apc-adapter-minimization-replay-phase.v1'
        || phaseReplay.phaseIndex !== phaseIndex || phaseReplay.effectRole !== phase.role
        || phaseReplay.effectNodeId !== phase.effectNodeId || phaseReplay.readbackNodeId !== phase.readbackNodeId
        || phaseReplay.portableSettlementDigest !== phase.settlementDigest
        || (declaredLifecycle(program.lifecycle)
          && (phaseReplay.settlementSchema !== settlement.schema
            || !SHA256_HEX.test(phaseReplay.guardEvaluationDigest ?? '')
            || !SHA256_HEX.test(phaseReplay.guardRequestDigest ?? '')
            || (phase.guard.kind === 'precondition_status'
              ? phaseReplay.guardProjectionDigest !== null
              : !SHA256_HEX.test(phaseReplay.guardProjectionDigest ?? ''))))
        || (actionProgram(program.lifecycle)
          && (!program.graph.nodes.some(node => node.id === phase.guard.nodeId)
            || !SHA256_HEX.test(phaseReplay.preconditionRequestDigest ?? '')
            || phaseReplay.preconditionStatus !== phase.guard.expectedStatus
            || ![404, 410].includes(phaseReplay.preconditionStatus)
            || !SHA256_HEX.test(phaseReplay.preconditionResponseSha256 ?? '')))
        || phaseReplay.outcome !== 'effect' || phaseReplay.passed !== true
        || !Number.isInteger(phaseReplay.assertions)
        || phaseReplay.assertions < (declaredLifecycle(program.lifecycle) ? 0 : 2)
        || [phaseReplay.effectRequestDigest, phaseReplay.readbackRequestDigest,
          phaseReplay.narrowedProjectionDigest, phaseReplay.portableEvaluationDigest,
          phaseReplay.phaseReplayDigest].some(value => !SHA256_HEX.test(value ?? ''))
        || sha256(canonicalJson(phaseCore)) !== phaseReplay.phaseReplayDigest) {
        throw new AdapterMinimizationError(
          'adapter_minimization_replay_invalid',
          `replay ${index} phase ${phaseIndex} is invalid`,
        );
      }
    }
    const replayCore = { ...replay };
    delete replayCore.replayDigest;
    requireSha256(replay.replayDigest, `minimized.replays[${index}].replayDigest`);
    if (sha256(canonicalJson(replayCore)) !== replay.replayDigest) {
      throw new AdapterMinimizationError('adapter_minimization_replay_invalid', `replay ${index} digest is invalid`);
    }
  }
  if (canonicalJson(minimized.promotion) !== canonicalJson(minimizationPromotion(minimized.replays.length))) {
    throw new AdapterMinimizationError('adapter_minimization_promotion_invalid', 'promotion boundary is invalid');
  }
  requireSha256(minimized.minimizationDigest, 'minimized.minimizationDigest');
  const core = clone(minimized);
  delete core.minimizationDigest;
  if (sha256(canonicalJson(core)) !== minimized.minimizationDigest) {
    throw new AdapterMinimizationError('adapter_minimization_digest_invalid', 'minimization digest is invalid');
  }
  canonicalJson(minimized, { maxBytes: 8 * 1024 * 1024 });
  return minimized;
}

export const adapterReducerVersion = () => REDUCER_VERSION;
export const declaredAdapterReducerVersion = () => DECLARED_REDUCER_VERSION;
export const correlationAdapterReducerVersion = () => CORRELATION_REDUCER_VERSION;
export const applicationActionAdapterReducerVersion = () => ACTION_REDUCER_VERSION;
