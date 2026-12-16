import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import { compileDeclaredPhaseLifecycleCandidate } from './declared-phase-lifecycle.mjs';
import { compileOperationGraphLifecycleCandidate } from './operation-graph-lifecycle.mjs';
import { compileOperationGraphActionProgramCandidate } from './operation-graph-action-program.mjs';
import { compileOperationGraphCorrelationSettlementCandidate } from './operation-graph-correlation-settlement.mjs';
import { compileOperationGraphSettlementCandidate } from './operation-graph-settlement.mjs';
import { compileOperationGraphStatusSettlementCandidate } from './operation-graph-status-settlement.mjs';

export class OperationGraphLifecycleRecompileError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphLifecycleRecompileError';
    this.code = code;
  }
}

export function isDeclaredPhaseLifecycle(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

export function isOperationGraphActionProgram(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function recompileSettlement(graph, settlement) {
  if (settlement?.schema === 'apc-operation-graph-correlation-settlement.v1') {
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
  if (settlement?.schema === 'apc-operation-graph-status-settlement.v1') {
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
      effectNodeId: settlement?.effectNodeId,
      readbackNodeId: settlement?.readbackNodeId,
      resourceClass: settlement?.resourceClass,
      identityAssertions: settlement?.identityAssertions,
      stateAssertions: settlement?.stateAssertions,
      outcomes: settlement?.outcomes,
      evidence: settlement?.evidence,
    },
  });
}

function declaredGuardCandidate(guard) {
  if (guard?.kind === 'precondition_correlation_absence') {
    return { kind: guard.kind, nodeId: guard.nodeId };
  }
  if (guard?.kind === 'precondition_status') {
    return {
      kind: guard.kind,
      nodeId: guard.nodeId,
      expectedStatus: guard.expectedStatus,
    };
  }
  return {
    kind: guard?.kind,
    nodeId: guard?.nodeId,
    identity: {
      observedOutput: guard?.identity?.observed?.output,
      expected: guard?.identity?.expected,
    },
    state: Array.isArray(guard?.state)
      ? guard.state.map(assertion => ({
          observedOutput: assertion?.observed?.output,
          expected: assertion?.expected,
        }))
      : guard?.state,
  };
}

export function recompileOperationGraphLifecycleForGraph({
  graph,
  lifecycle,
  expectedLifecycle = lifecycle,
} = {}) {
  const declared = isDeclaredPhaseLifecycle(expectedLifecycle);
  const action = isOperationGraphActionProgram(expectedLifecycle);
  if (isDeclaredPhaseLifecycle(lifecycle) !== declared
    || isOperationGraphActionProgram(lifecycle) !== action) {
    throw new OperationGraphLifecycleRecompileError(
      'operation_graph_lifecycle_proof_model_mismatch',
      'source and expected lifecycle proof models do not match',
    );
  }
  if (!Array.isArray(lifecycle?.settlements) || !Array.isArray(expectedLifecycle?.settlements)) {
    throw new OperationGraphLifecycleRecompileError(
      'operation_graph_lifecycle_settlements_invalid',
      'lifecycle recompilation requires source and expected settlements',
    );
  }
  const settlements = expectedLifecycle.settlements.map(expectedSettlement => {
    const current = lifecycle.settlements.find(
      item => item.effectNodeId === expectedSettlement.effectNodeId,
    );
    if (!current || current.schema !== expectedSettlement.schema) {
      throw new OperationGraphLifecycleRecompileError(
        'operation_graph_lifecycle_settlement_model_mismatch',
        `settlement proof model changed for ${expectedSettlement.effectNodeId}`,
      );
    }
    return recompileSettlement(graph, current);
  });
  if (declared) {
    const invocationContract = compileDeclaredInvocationContract({
      graph,
      constraints: lifecycle.invocationContract?.constraints,
    });
    return compileDeclaredPhaseLifecycleCandidate({
      graph,
      settlements,
      candidate: {
        schema: 'apc-declared-phase-lifecycle-candidate.v1',
        graphDigest: graph.graphDigest,
        resourceClass: lifecycle.resourceClass,
        invocationContract,
        phases: expectedLifecycle.phases.map((expectedPhase, index) => {
          const current = lifecycle.phases.find(
            item => item.effectNodeId === expectedPhase.effectNodeId,
          );
          if (!current) {
            throw new OperationGraphLifecycleRecompileError(
              'operation_graph_lifecycle_phase_mismatch',
              `declared phase is missing for ${expectedPhase.effectNodeId}`,
            );
          }
          return {
            effectNodeId: current.effectNodeId,
            settlementDigest: settlements[index].settlementDigest,
            guard: declaredGuardCandidate(current.guard),
          };
        }),
      },
    });
  }
  if (action) {
    if (!Array.isArray(lifecycle.phases) || lifecycle.phases.length !== 1
      || !Array.isArray(expectedLifecycle.phases) || expectedLifecycle.phases.length !== 1) {
      throw new OperationGraphLifecycleRecompileError(
        'operation_graph_lifecycle_phase_mismatch',
        'action program recompilation requires one source and expected phase',
      );
    }
    const phase = lifecycle.phases[0];
    return compileOperationGraphActionProgramCandidate({
      graph,
      settlement: settlements[0],
      candidate: {
        schema: 'apc-operation-graph-action-program-candidate.v1',
        graphDigest: graph.graphDigest,
        resourceClass: lifecycle.resourceClass,
        settlementDigest: settlements[0].settlementDigest,
        precondition: {
          kind: phase.guard?.kind,
          nodeId: phase.guard?.nodeId,
          expectedStatus: phase.guard?.expectedStatus,
        },
      },
    });
  }
  return compileOperationGraphLifecycleCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-lifecycle-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass: lifecycle.resourceClass,
      beforeState: lifecycle.beforeState,
      generationGuards: lifecycle.generationGuards,
      cleanupAbsence: lifecycle.cleanupAbsence,
      settlements,
    },
  });
}

export function operationGraphLifecycleTopologyDigest(lifecycle) {
  if (!isDeclaredPhaseLifecycle(lifecycle)) return null;
  return createHash('sha256').update(canonicalJson(lifecycle.phases.map((phase, phaseIndex) => {
    const settlement = lifecycle.settlements.find(
      item => item.settlementDigest === phase.settlementDigest,
    );
    return {
      phaseIndex,
      role: phase.role,
      effectNodeId: phase.effectNodeId,
      readbackNodeId: settlement?.readbackNodeId,
      settlementSchema: settlement?.schema,
    };
  }))).digest('hex');
}
