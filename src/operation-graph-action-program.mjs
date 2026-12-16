import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { materializeOperationGraphNode, validateOperationGraph } from './operation-graph.mjs';
import { validateOperationGraphSettlement } from './operation-graph-settlement.mjs';

const ABSENT_STATUS = new Set([404, 410]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphActionProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphActionProgramError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphActionProgramError(
      'action_program_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function actionShape(graph, settlement, { allowDirectLegacy = false } = {}) {
  const effect = graph.nodes.find(node => node.id === settlement.effectNodeId);
  const readback = graph.nodes.find(node => node.id === settlement.readbackNodeId);
  const resource = graph.resources.find(item => item.class === settlement.resourceClass);
  const legacy = graph.nodes.length === 2;
  const correlated = graph.nodes.length === 3
    && readback?.response?.correlation?.cardinality === 'exactly_one'
    && resource?.identityNodeId === readback?.id
    && settlement.identityAssertions.some(assertion => (
      assertion.comparator === 'correlation_unique'
      && assertion.observed.nodeId === readback.id
      && assertion.correlationDigest === readback.response.correlation.correlationDigest
    ));
  const guard = legacy ? readback : graph.nodes.find(node => (
    node.role === 'read' && effect?.dependencies.includes(node.id)
  ));
  if (graph.effectCount !== 1 || graph.maximumEffects !== 1
    || graph.resources.length !== 1
    || effect?.role !== 'provision' || effect.effect.class !== 'idempotent_write'
    || effect.effect.retry !== 'never_automatic'
    || readback?.role !== 'readback' || readback.method !== 'GET'
    || effect.effect.settlementNodeId !== readback.id
    || resource?.producerNodeId !== effect.id
    || resource?.cleanupNodeId !== null || resource?.compensationNodeId !== null
    || (!legacy && !correlated)) {
    throw new OperationGraphActionProgramError(
      'action_program_candidate_invalid',
      'action program admits one exact account-bound idempotent provision plus independent GET settlement',
    );
  }
  if (legacy) {
    if (canonicalJson(readback.dependencies) !== canonicalJson([effect.id])
      || effect.dependencies.length !== 0
      || (!allowDirectLegacy && resource.identityNodeId !== readback.id)
      || resource.identityOutput === undefined) {
      throw new OperationGraphActionProgramError(
        'action_program_candidate_invalid',
        'client-identified action program topology is invalid',
      );
    }
    return { effect, readback, resource, guard, identitySource: 'client_identified_readback' };
  }
  if (!guard || guard.method !== 'GET' || guard.effect.class !== 'read'
    || guard.effect.resourceClass !== null || guard.dependencies.length !== 0
    || guard.response.outputs.length !== 0
    || effect.index !== 1 || canonicalJson(effect.dependencies) !== canonicalJson([guard.id])
    || readback.index !== 2 || canonicalJson(readback.dependencies) !== canonicalJson([effect.id])
    || effect.response.outputs.length !== 0
    || readback.response.correlation.predicates.every(item => item.expected.kind !== 'argument')) {
    throw new OperationGraphActionProgramError(
      'action_program_server_identity_invalid',
      'server-generated identity requires guard -> effect -> complete exact-one correlated readback',
    );
  }
  return { effect, readback, resource, guard, identitySource: 'independent_correlation' };
}

export function inspectOperationGraphActionShape(graph, settlement, options = {}) {
  return actionShape(graph, settlement, options);
}

function normalizePrecondition(graph, settlement, value) {
  exactKeys(value, ['expectedStatus', 'kind', 'nodeId'], 'candidate.precondition');
  const { guard, readback } = actionShape(graph, settlement);
  if (value.kind !== 'fresh_absence_readback_status'
    || value.nodeId !== guard?.id || !ABSENT_STATUS.has(value.expectedStatus)
    || (guard.id !== readback.id
      && !guard.response.successStatuses.includes(value.expectedStatus))) {
    throw new OperationGraphActionProgramError(
      'action_program_precondition_invalid',
      'action program requires one freshly observed 404/410 on its compiled guard route',
    );
  }
  return {
    kind: value.kind,
    nodeId: guard.id,
    expectedStatus: value.expectedStatus,
    automaticRepeat: false,
  };
}

function providerIdempotencyHeader(identity) {
  const digest = identity?.identityId?.match(/^idem_identity_sha256:([a-f0-9]{64})$/u)?.[1];
  if (!digest || identity.mechanism !== 'provider_key' || identity.placement !== 'header'
    || typeof identity.fieldName !== 'string') {
    throw new OperationGraphActionProgramError(
      'action_program_idempotency_invalid',
      'action replay lacks its deterministic provider idempotency identity',
    );
  }
  const bytes = Buffer.from(digest.slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return {
    fieldName: identity.fieldName,
    value: `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`,
  };
}

export function materializeOperationGraphActionEffectRequest({
  graph,
  phase,
  typedArguments,
  idempotencyIdentity,
} = {}) {
  const request = materializeOperationGraphNode(graph, {
    nodeId: phase?.effectNodeId,
    arguments: typedArguments,
  });
  const idempotency = providerIdempotencyHeader(idempotencyIdentity);
  const fact = {
    operationId: request.nodeId,
    method: request.method,
    url: request.url,
    headers: { ...request.headers, [idempotency.fieldName]: idempotency.value },
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
  };
  return { ...fact, requestDigest: sha256(canonicalJson(fact)) };
}

export function evaluateOperationGraphActionPrecondition({
  graph,
  program,
  typedArguments,
  response,
} = {}) {
  validateOperationGraphActionProgram(graph, program);
  exactKeys(response, [
    'absenceProved', 'nodeId', 'requestDigest', 'responseSha256', 'status', 'verified',
  ], 'precondition response');
  const phase = program.phases[0];
  const request = materializeOperationGraphNode(graph, {
    nodeId: phase.guard.nodeId,
    arguments: typedArguments,
  });
  const requestMatched = response.nodeId === phase.guard.nodeId
    && response.requestDigest === request.requestDigest;
  const statusMatched = response.status === phase.guard.expectedStatus;
  const evidenceValid = response.verified === true && response.absenceProved === true
    && typeof response.responseSha256 === 'string' && /^[a-f0-9]{64}$/u.test(response.responseSha256);
  const core = {
    schema: 'apc-operation-graph-action-precondition-evaluation.v1',
    nodeId: phase.guard.nodeId,
    expectedStatus: phase.guard.expectedStatus,
    observedStatus: response.status,
    requestDigest: request.requestDigest,
    requestMatched,
    statusMatched,
    evidenceValid,
    outcome: requestMatched && statusMatched && evidenceValid ? 'satisfied' : 'refused',
    dispatchAuthority: false,
  };
  return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
}

export function compileOperationGraphActionProgramCandidate({ graph, settlement, candidate } = {}) {
  validateOperationGraph(graph);
  validateOperationGraphSettlement(graph, settlement);
  exactKeys(candidate, [
    'graphDigest', 'precondition', 'resourceClass', 'schema', 'settlementDigest',
  ], 'candidate');
  const { effect, readback, resource } = actionShape(graph, settlement);
  if (candidate.schema !== 'apc-operation-graph-action-program-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest
    || candidate.settlementDigest !== settlement.settlementDigest
    || settlement.resourceClass !== candidate.resourceClass) {
    throw new OperationGraphActionProgramError(
      'action_program_candidate_invalid',
      'action program admits one exact account-bound idempotent provision plus independent GET settlement',
    );
  }
  const precondition = normalizePrecondition(graph, settlement, candidate.precondition);
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    resourceClass: resource.class,
    settlementDigest: settlement.settlementDigest,
    precondition: {
      kind: precondition.kind,
      nodeId: precondition.nodeId,
      expectedStatus: precondition.expectedStatus,
    },
  };
  const core = {
    schema: 'apc-operation-graph-action-program.v1',
    status: 'compiled',
    dispatchAuthority: false,
    riskTier: 'D2',
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    resourceClass: resource.class,
    phases: [{
      index: 0,
      role: effect.role,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementSchema: settlement.schema,
      settlementDigest: settlement.settlementDigest,
      guard: precondition,
    }],
    settlements: [JSON.parse(canonicalJson(settlement))],
    recoveryPolicy: {
      automaticAdvance: false,
      automaticMutationRedispatch: false,
      postIntent: 'readback_only',
      approvalPerPhase: true,
    },
    obligations: [
      {
        id: 'single-idempotent-effect',
        status: 'satisfied',
        evidence: `${effect.id} -> ${readback.id}`,
      },
      {
        id: 'fresh-absence-before-effect',
        status: 'satisfied',
        evidence: `${precondition.nodeId}:HTTP ${precondition.expectedStatus}`,
      },
      {
        id: 'independent-settlement',
        status: 'satisfied',
        evidence: settlement.settlementDigest,
      },
      {
        id: 'owned-cleanup-lifecycle',
        status: 'out_of_scope',
        evidence: 'single action candidate grants no cleanup or lifecycle authority',
      },
    ],
  };
  return { ...core, lifecycleDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraphActionProgram(graph, input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new OperationGraphActionProgramError(
      'action_program_invalid',
      `action program is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'candidateDigest', 'dispatchAuthority', 'graphDigest', 'lifecycleDigest', 'obligations',
    'phases', 'recoveryPolicy', 'resourceClass', 'riskTier', 'schema', 'settlements', 'status',
  ], 'action program');
  if (value.schema !== 'apc-operation-graph-action-program.v1'
    || value.status !== 'compiled' || value.dispatchAuthority !== false
    || value.riskTier !== 'D2' || value.graphDigest !== graph?.graphDigest
    || !Array.isArray(value.phases) || value.phases.length !== 1
    || !Array.isArray(value.settlements) || value.settlements.length !== 1
    || !Array.isArray(value.obligations) || value.obligations.length !== 4) {
    throw new OperationGraphActionProgramError(
      'action_program_invalid',
      'action program envelope is invalid',
    );
  }
  const phase = value.phases[0];
  exactKeys(phase, [
    'effectNodeId', 'guard', 'index', 'readbackNodeId', 'role', 'settlementDigest',
    'settlementSchema',
  ], 'action program phase');
  exactKeys(phase.guard, [
    'automaticRepeat', 'expectedStatus', 'kind', 'nodeId',
  ], 'action program phase guard');
  const settlement = value.settlements[0];
  const rebuilt = compileOperationGraphActionProgramCandidate({
    graph,
    settlement,
    candidate: {
      schema: 'apc-operation-graph-action-program-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass: value.resourceClass,
      settlementDigest: settlement.settlementDigest,
      precondition: {
        kind: phase.guard.kind,
        nodeId: phase.guard.nodeId,
        expectedStatus: phase.guard.expectedStatus,
      },
    },
  });
  if (canonicalJson(rebuilt) !== canonicalJson(value)) {
    throw new OperationGraphActionProgramError(
      'action_program_invalid',
      'action program is not the canonical compilation of its graph and settlement',
    );
  }
  return value;
}
