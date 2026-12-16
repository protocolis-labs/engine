import { createHash } from 'node:crypto';

import {
  checkAdapterCurrentEvidence,
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileOperationGraphResponseProjection,
  materializeOperationGraphNode,
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import {
  validateOperationGraphEffectCapability,
  validateOperationGraphDeclaredLifecycleEffectCapability,
  validateOperationGraphLifecycleEffectCapability,
} from './operation-graph-action-lowering.mjs';
import { validateOperationGraphActionProgram } from './operation-graph-action-program.mjs';
import { validateDeclaredInvocationArguments } from './declared-invocation-contract.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';
import {
  evaluateOperationGraphSettlementFromProjections,
} from './operation-graph-settlement.mjs';
import {
  evaluateOperationGraphStatusSettlement,
} from './operation-graph-status-settlement.mjs';
import {
  evaluateOperationGraphCorrelationSettlement,
} from './operation-graph-correlation-settlement.mjs';
import { compileExactReadCapability } from './exact-read-capability.mjs';
import {
  MAX_VERIFIED_READ_RESPONSE_BYTES,
} from './read-policy.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const LEGACY_VERIFIER_VERSION = 'r36-live-shadow-v1';
const DECLARED_CORRELATION_VERIFIER_VERSION = 'r43f3-declared-correlation-live-shadow-v1';
const DECLARED_STATUS_VERIFIER_VERSION = 'r43f4-declared-status-live-shadow-v1';
const DECLARED_ABSENCE_CORRELATION_VERIFIER_VERSION = 'r44g-e-b5i1p2b-declared-absence-correlation-live-shadow-v1';
const ACTION_VERIFIER_VERSION = 'r43f29-action-live-shadow-v1';
const VERIFIER_VERSIONS = new Set([
  LEGACY_VERIFIER_VERSION,
  DECLARED_CORRELATION_VERIFIER_VERSION,
  DECLARED_STATUS_VERIFIER_VERSION,
  DECLARED_ABSENCE_CORRELATION_VERIFIER_VERSION,
  ACTION_VERIFIER_VERSION,
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function declaredLifecycle(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

function actionProgram(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function verifierVersion(lifecycle, settlement) {
  if (actionProgram(lifecycle)) return ACTION_VERIFIER_VERSION;
  if (!declaredLifecycle(lifecycle)) return LEGACY_VERIFIER_VERSION;
  if (settlement?.schema === 'apc-operation-graph-status-settlement.v1') {
    return DECLARED_STATUS_VERIFIER_VERSION;
  }
  return settlement?.schema === 'apc-operation-graph-correlation-settlement.v1'
    ? DECLARED_ABSENCE_CORRELATION_VERIFIER_VERSION
    : DECLARED_CORRELATION_VERIFIER_VERSION;
}

const statusVerifier = version => version === DECLARED_STATUS_VERIFIER_VERSION;
const absenceCorrelationVerifier = version => (
  version === DECLARED_ABSENCE_CORRELATION_VERIFIER_VERSION
);
const correlationVerifier = version => version === DECLARED_CORRELATION_VERIFIER_VERSION
  || absenceCorrelationVerifier(version);

function validateLifecycle(graph, lifecycle) {
  if (actionProgram(lifecycle)) return validateOperationGraphActionProgram(graph, lifecycle);
  return declaredLifecycle(lifecycle)
    ? validateDeclaredPhaseLifecycle(graph, lifecycle)
    : validateOperationGraphLifecycle(graph, lifecycle);
}

export class AdapterLiveShadowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterLiveShadowError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterLiveShadowError('adapter_live_shadow_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function currentCheck(check, graph, lifecycle) {
  validateAdapterCurrentEvidenceCheck(check);
  validateOperationGraph(graph);
  validateLifecycle(graph, lifecycle);
  if (check.status !== 'current_evidence_matched_candidate'
    || check.decision.mayProceedToLiveShadow !== true) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_current_match_required',
      'live shadow requires an R35 current-evidence match',
    );
  }
  const regenerated = checkAdapterCurrentEvidence({
    falsified: check.sourceFalsification,
    currentGraph: graph,
    currentLifecycle: lifecycle,
  });
  if (regenerated.currentEvidenceCheckDigest !== check.currentEvidenceCheckDigest
    || canonicalJson(regenerated) !== canonicalJson(check)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_current_check_stale',
      'current graph/lifecycle no longer reproduces the R35 match',
    );
  }
  return check.sourceFalsification.sourceMinimization.portableProgram;
}

function recordsMap(records, field) {
  if (!Array.isArray(records) || records.length > 6) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_projection_invalid',
      `${field} must contain at most six verified projections`,
    );
  }
  const mapped = new Map();
  for (const record of records) {
    const nodeId = record?.projection?.nodeId;
    if (mapped.has(nodeId) || record?.verified !== true
      || !SHA256_HEX.test(record?.requestDigest ?? '')
      || !SHA256_HEX.test(record?.responseSha256 ?? '')) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_projection_invalid',
        `${field} contains duplicate or unverified projection evidence`,
      );
    }
    mapped.set(nodeId, record);
  }
  return mapped;
}

function responseEnvelopesMap(envelopes, field = 'verifiedResponseEnvelopes') {
  if (!Array.isArray(envelopes) || envelopes.length > 6) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_response_envelope_invalid',
      `${field} must contain at most six verified response envelopes`,
    );
  }
  const mapped = new Map();
  for (const envelope of envelopes) {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)
      || canonicalJson(Object.keys(envelope).sort()) !== canonicalJson([
        'nodeId', 'requestDigest', 'responseSha256', 'status', 'verified',
      ])
      || !NAME.test(envelope.nodeId ?? '') || mapped.has(envelope.nodeId)
      || envelope.verified !== true || !Number.isInteger(envelope.status)
      || envelope.status < 100 || envelope.status > 599
      || !SHA256_HEX.test(envelope.requestDigest ?? '')
      || !SHA256_HEX.test(envelope.responseSha256 ?? '')) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_response_envelope_invalid',
        `${field} contains duplicate, malformed, or unverified evidence`,
      );
    }
    mapped.set(envelope.nodeId, clone(envelope));
  }
  return mapped;
}

function statusSettlementResponse(envelope) {
  return {
    requestDigest: envelope.requestDigest,
    responseSha256: envelope.responseSha256,
    status: envelope.status,
    verified: envelope.verified,
  };
}

function projectRecord(currentGraph, candidateGraph, record) {
  validateOperationGraphResponseProjection(currentGraph, record.projection);
  const node = candidateGraph.nodes.find(item => item.id === record.projection.nodeId);
  if (!node) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_projection_invalid',
      `candidate does not retain projection node ${record.projection.nodeId}`,
    );
  }
  const values = {};
  for (const output of node.response.outputs) {
    if (!Object.hasOwn(record.projection.values, output.name)) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_projection_invalid',
        `current projection lacks retained output ${node.id}.${output.name}`,
      );
    }
    values[output.name] = clone(record.projection.values[output.name]);
  }
  const projection = {
    schema: 'apc-operation-graph-response-projection.v1',
    nodeId: node.id,
    outputSchemaDigest: sha256(canonicalJson(
      node.response.correlation ? node.response : node.response.outputs,
    )),
    values,
    ...(record.projection.correlationEvaluation
      ? { correlationEvaluation: clone(record.projection.correlationEvaluation) } : {}),
  };
  validateOperationGraphResponseProjection(candidateGraph, projection);
  return {
    projection,
    requestDigest: record.requestDigest,
    responseSha256: record.responseSha256,
    verified: true,
  };
}

function projectedRecords(currentGraph, candidateGraph, records) {
  return [...recordsMap(records, 'verifiedResponseProjections').values()]
    .map(record => projectRecord(currentGraph, candidateGraph, record))
    .sort((left, right) => left.projection.nodeId.localeCompare(right.projection.nodeId));
}

function requestForOutput(request) {
  return {
    operationId: request.nodeId,
    method: request.method,
    url: request.url,
    headers: request.headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
    body: request.body,
    requestDigest: request.requestDigest,
  };
}

function phase(lifecycle, effectNodeId) {
  const selected = ((declaredLifecycle(lifecycle) || actionProgram(lifecycle))
    ? lifecycle.phases : lifecycle.phaseContracts)
    .find(item => item.effectNodeId === effectNodeId);
  if (!selected) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_phase_invalid',
      'effect node is not a current lifecycle phase',
    );
  }
  return selected;
}

function validateArguments(graph, lifecycle, values) {
  if (declaredLifecycle(lifecycle)) {
    return validateDeclaredInvocationArguments(graph, lifecycle.invocationContract, values);
  }
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_arguments_invalid',
      'shadow arguments do not match the current graph contract',
    );
  }
  for (const name of graph.inputContract.names) {
    if (typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > graph.inputContract.maximumUtf8BytesEach) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_arguments_invalid',
        `shadow argument ${name} is invalid`,
      );
    }
  }
  return clone(values);
}

export function prepareAdapterLiveShadowEdge({
  currentEvidenceCheck,
  currentGraph,
  currentLifecycle,
  effectNodeId,
  arguments: suppliedArguments,
  verifiedResponseProjections = [],
  verifiedResponseEnvelopes = [],
} = {}) {
  const program = currentCheck(currentEvidenceCheck, currentGraph, currentLifecycle);
  const selectedPhase = phase(currentLifecycle, effectNodeId);
  const candidatePhase = phase(program.lifecycle, effectNodeId);
  if (selectedPhase.readbackNodeId !== candidatePhase.readbackNodeId) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_phase_invalid',
      'current and candidate readback phases diverged',
    );
  }
  const currentReadback = currentGraph.nodes.find(item => item.id === selectedPhase.readbackNodeId);
  const candidateReadback = program.graph.nodes.find(item => item.id === candidatePhase.readbackNodeId);
  const currentSettlement = currentLifecycle.settlements
    .find(item => item.effectNodeId === effectNodeId);
  const candidateSettlement = program.lifecycle.settlements
    .find(item => item.effectNodeId === effectNodeId);
  const version = verifierVersion(currentLifecycle, currentSettlement);
  if (version === DECLARED_CORRELATION_VERIFIER_VERSION
    && (!currentReadback?.response?.correlation || !candidateReadback?.response?.correlation
      || currentSettlement?.schema !== 'apc-operation-graph-settlement.v1'
      || candidateSettlement?.schema !== 'apc-operation-graph-settlement.v1')) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_declared_subset_unsupported',
      'R43F-3 admits only a declared correlated readback with body settlement',
    );
  }
  if (absenceCorrelationVerifier(version)
    && (!currentReadback?.response?.correlation || !candidateReadback?.response?.correlation
      || currentReadback.response.correlation.cardinality !== 'exactly_zero'
      || candidateReadback.response.correlation.cardinality !== 'exactly_zero'
      || currentSettlement?.schema !== 'apc-operation-graph-correlation-settlement.v1'
      || candidateSettlement?.schema !== 'apc-operation-graph-correlation-settlement.v1'
      || currentSettlement.correlationDigest !== candidateSettlement.correlationDigest)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_declared_subset_unsupported',
      'P2B absence shadow requires one identical declared exact-zero correlation settlement',
    );
  }
  if (statusVerifier(version)
    && (currentSettlement?.schema !== 'apc-operation-graph-status-settlement.v1'
      || candidateSettlement?.schema !== 'apc-operation-graph-status-settlement.v1'
      || currentSettlement.expectedStatus !== candidateSettlement.expectedStatus)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_declared_subset_unsupported',
      'R43F-4 status shadow requires one identical declared status settlement',
    );
  }
  if (version === ACTION_VERIFIER_VERSION
    && (currentSettlement?.schema !== 'apc-operation-graph-settlement.v1'
      || candidateSettlement?.schema !== 'apc-operation-graph-settlement.v1')) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_action_subset_unsupported',
      'R43F-29 action shadow requires one independently projected body settlement',
    );
  }
  const typedArguments = validateArguments(currentGraph, currentLifecycle, suppliedArguments);
  const currentMap = recordsMap(verifiedResponseProjections, 'verifiedResponseProjections');
  responseEnvelopesMap(verifiedResponseEnvelopes);
  for (const record of currentMap.values()) {
    validateOperationGraphResponseProjection(currentGraph, record.projection);
  }
  const candidateRecords = projectedRecords(
    currentGraph,
    program.graph,
    verifiedResponseProjections,
  );
  const candidateMap = new Map(candidateRecords.map(record => [record.projection.nodeId, record]));
  const currentRequest = materializeOperationGraphNode(currentGraph, {
    nodeId: selectedPhase.readbackNodeId,
    arguments: typedArguments,
    verifiedResponseProjections: currentMap,
  });
  const candidateRequest = materializeOperationGraphNode(program.graph, {
    nodeId: candidatePhase.readbackNodeId,
    arguments: typedArguments,
    verifiedResponseProjections: candidateMap,
  });
  if (currentRequest.method !== 'GET' || candidateRequest.method !== 'GET'
    || currentRequest.body !== null || candidateRequest.body !== null
    || currentRequest.requestDigest !== candidateRequest.requestDigest) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_request_mismatch',
      'candidate readback does not exactly reproduce the current control read request',
    );
  }
  const core = {
    schema: 'apc-adapter-live-shadow-plan.v1',
    verifierVersion: version,
    currentEvidenceCheckDigest: currentEvidenceCheck.currentEvidenceCheckDigest,
    currentGraphDigest: currentGraph.graphDigest,
    currentLifecycleDigest: currentLifecycle.lifecycleDigest,
    portableProgramDigest: program.portableProgramDigest,
    effectNodeId,
    readbackNodeId: selectedPhase.readbackNodeId,
    controlRequestDigest: currentRequest.requestDigest,
    candidateRequest: requestForOutput(candidateRequest),
    typedArguments,
    priorProjectedRecords: candidateRecords,
    targetRequests: 0,
    dispatchAuthority: false,
    ...(correlationVerifier(version) ? {
      correlationContractDigest: sha256(canonicalJson(currentReadback.response.correlation)),
      correlationVerifier: absenceCorrelationVerifier(version)
        ? 'exact_zero_complete_response_correlation_v1'
        : 'exact_unique_complete_response_correlation_v1',
    } : {}),
    ...(statusVerifier(version) ? {
      settlementSchema: currentSettlement.schema,
      settlementDigest: currentSettlement.settlementDigest,
      expectedStatus: currentSettlement.expectedStatus,
      statusEnvelopeVerifier: 'exact_verified_status_envelope_v1',
    } : {}),
  };
  return { ...core, planDigest: sha256(canonicalJson(core)) };
}

function validatePlan(plan) {
  const declaredCorrelation = correlationVerifier(plan?.verifierVersion);
  const declaredStatus = statusVerifier(plan?.verifierVersion);
  exactKeys(plan, [
    'candidateRequest', 'controlRequestDigest', 'currentEvidenceCheckDigest', 'currentGraphDigest',
    'currentLifecycleDigest', 'dispatchAuthority', 'effectNodeId', 'planDigest', 'portableProgramDigest',
    'priorProjectedRecords', 'readbackNodeId', 'schema', 'targetRequests', 'typedArguments',
    'verifierVersion',
    ...(declaredCorrelation ? ['correlationContractDigest', 'correlationVerifier'] : []),
    ...(declaredStatus ? [
      'expectedStatus', 'settlementDigest', 'settlementSchema', 'statusEnvelopeVerifier',
    ] : []),
  ], 'plan');
  if (plan.schema !== 'apc-adapter-live-shadow-plan.v1'
    || !VERIFIER_VERSIONS.has(plan.verifierVersion) || plan.targetRequests !== 0
    || plan.dispatchAuthority !== false
    || !NAME.test(plan.effectNodeId ?? '') || !NAME.test(plan.readbackNodeId ?? '')
    || [plan.currentEvidenceCheckDigest, plan.currentGraphDigest, plan.currentLifecycleDigest,
      plan.portableProgramDigest, plan.controlRequestDigest, plan.planDigest]
      .some(value => !SHA256_HEX.test(value ?? ''))) {
    throw new AdapterLiveShadowError('adapter_live_shadow_plan_invalid', 'live-shadow plan header is invalid');
  }
  if (declaredCorrelation
    && (!SHA256_HEX.test(plan.correlationContractDigest ?? '')
      || !new Set([
        'exact_unique_complete_response_correlation_v1',
        'exact_zero_complete_response_correlation_v1',
      ]).has(plan.correlationVerifier)
      || absenceCorrelationVerifier(plan.verifierVersion)
        !== (plan.correlationVerifier === 'exact_zero_complete_response_correlation_v1'))) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_invalid',
      'declared live-shadow correlation authority is invalid',
    );
  }
  if (declaredStatus
    && (plan.settlementSchema !== 'apc-operation-graph-status-settlement.v1'
      || !SHA256_HEX.test(plan.settlementDigest ?? '')
      || !Number.isInteger(plan.expectedStatus) || plan.expectedStatus < 100
      || plan.expectedStatus > 599
      || plan.statusEnvelopeVerifier !== 'exact_verified_status_envelope_v1')) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_invalid',
      'declared status live-shadow authority is invalid',
    );
  }
  exactKeys(plan.candidateRequest, [
    'body', 'bodyBytes', 'bodySha256', 'headers', 'method', 'operationId', 'requestDigest', 'url',
  ], 'plan.candidateRequest');
  if (plan.candidateRequest.operationId !== plan.readbackNodeId
    || plan.candidateRequest.method !== 'GET' || plan.candidateRequest.body !== null
    || plan.candidateRequest.bodyBytes !== 0
    || plan.candidateRequest.bodySha256 !== sha256(Buffer.alloc(0))
    || !SHA256_HEX.test(plan.candidateRequest.requestDigest ?? '')
    || plan.candidateRequest.requestDigest !== plan.controlRequestDigest
    || !plan.candidateRequest.headers || typeof plan.candidateRequest.headers !== 'object'
    || Array.isArray(plan.candidateRequest.headers)
    || typeof plan.candidateRequest.url !== 'string') {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_invalid',
      'live-shadow plan does not contain one exact bodyless GET',
    );
  }
  const requestFact = {
    nodeId: plan.candidateRequest.operationId,
    method: plan.candidateRequest.method,
    url: plan.candidateRequest.url,
    headers: plan.candidateRequest.headers,
    bodySha256: plan.candidateRequest.bodySha256,
    bodyBytes: plan.candidateRequest.bodyBytes,
  };
  if (sha256(canonicalJson(requestFact)) !== plan.candidateRequest.requestDigest
    || !plan.typedArguments || typeof plan.typedArguments !== 'object'
    || Array.isArray(plan.typedArguments) || !Array.isArray(plan.priorProjectedRecords)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_invalid',
      'live-shadow plan request or private inputs are invalid',
    );
  }
  const core = clone(plan);
  delete core.planDigest;
  if (sha256(canonicalJson(core)) !== plan.planDigest) {
    throw new AdapterLiveShadowError('adapter_live_shadow_plan_invalid', 'live-shadow plan digest is invalid');
  }
  return plan;
}

function shadowCapability({
  program,
  check,
  graph,
  lifecycle,
  sourceCapability,
  session,
  plan,
  signer,
}) {
  const node = program.graph.nodes.find(item => item.id === plan.readbackNodeId);
  const proposalDigest = sha256(canonicalJson({
    schema: 'apc-adapter-live-shadow-proposal.v1',
    currentEvidenceCheckDigest: check.currentEvidenceCheckDigest,
    sourceCapabilityId: sourceCapability.capabilityId,
    planDigest: plan.planDigest,
  }));
  const shadowBinding = {
    schema: 'apc-adapter-live-shadow-binding.v1',
    currentEvidenceCheckDigest: check.currentEvidenceCheckDigest,
    sourceCapabilityId: sourceCapability.capabilityId,
    currentGraphDigest: graph.graphDigest,
    currentLifecycleDigest: lifecycle.lifecycleDigest,
    portableProgramDigest: program.portableProgramDigest,
    effectNodeId: plan.effectNodeId,
    readbackNodeId: plan.readbackNodeId,
    controlRequestDigest: plan.controlRequestDigest,
    planDigest: plan.planDigest,
  };
  return compileExactReadCapability({
    sourceOperation: {
      ...node,
      id: node.id,
      effectClass: 'read',
      representation: 'bundle',
    },
    request: plan.candidateRequest,
    acceptedStatuses: node.response.successStatuses,
    origin: graph.origin,
    sessionScopeId: session.sessionScopeId,
    artifactDigest: graph.artifactDigest,
    proposalDigest,
    proofStateSchema: 'apc-adapter-live-shadow-proof.v1',
    proofBinding: shadowBinding,
    bindingField: 'shadowBinding',
    signer,
  });
}

function projectionComparison(node, control, candidate) {
  return node.response.outputs.map(output => {
    const controlDigest = sha256(canonicalJson(control.values[output.name]));
    const candidateDigest = sha256(canonicalJson(candidate.values[output.name]));
    return {
      output: output.name,
      valueType: output.valueType,
      controlDigest,
      candidateDigest,
      matched: controlDigest === candidateDigest,
    };
  });
}

function receipt({
  check,
  graph,
  lifecycle,
  plan,
  sourceCapability,
  shadowCapabilityId,
  exactRead = null,
  controlRecord,
  controlEnvelope = null,
  controlEvaluation,
  shadowProjection = null,
  shadowEvaluation = null,
  comparisons = [],
  statusComparison = null,
  reasonCodes = [],
  targetRequests,
}) {
  const declaredStatus = statusVerifier(plan.verifierVersion);
  const outputsMatched = declaredStatus || absenceCorrelationVerifier(plan.verifierVersion)
    ? true : comparisons.length > 0 && comparisons.every(item => item.matched);
  const matched = reasonCodes.length === 0
    && outputsMatched && (!declaredStatus || statusComparison?.matched === true)
    && controlEvaluation?.outcome === 'effect' && shadowEvaluation?.outcome === 'effect';
  const normalizedReasons = [...new Set(reasonCodes)].sort();
  const candidateEnvelope = declaredStatus && exactRead ? {
    nodeId: plan.readbackNodeId,
    requestDigest: exactRead.requestDigest,
    responseSha256: exactRead.responseSha256,
    status: exactRead.responseStatus,
    verified: true,
  } : null;
  const core = {
    schema: 'apc-adapter-live-shadow-edge.v1',
    status: matched ? 'live_shadow_matched_edge' : 'invalidated_live_shadow_edge',
    verifierVersion: plan.verifierVersion,
    currentEvidenceCheckDigest: check.currentEvidenceCheckDigest,
    currentGraphDigest: graph.graphDigest,
    currentLifecycleDigest: lifecycle.lifecycleDigest,
    portableProgramDigest: plan.portableProgramDigest,
    planDigest: plan.planDigest,
    sourceCapabilityId: sourceCapability.capabilityId,
    shadowCapabilityId,
    effectNodeId: plan.effectNodeId,
    readbackNodeId: plan.readbackNodeId,
    control: {
      requestDigest: controlRecord.requestDigest,
      responseSha256: controlRecord.responseSha256,
      projectionDigest: sha256(canonicalJson(controlRecord.projection)),
      evaluationDigest: controlEvaluation?.evaluationDigest ?? null,
      ...(declaredStatus ? {
        responseStatus: controlEnvelope?.status ?? null,
        statusEnvelopeDigest: controlEnvelope ? sha256(canonicalJson(controlEnvelope)) : null,
      } : {}),
    },
    candidate: {
      requestDigest: plan.candidateRequest.requestDigest,
      responseStatus: exactRead?.responseStatus ?? null,
      responseSha256: exactRead?.responseSha256 ?? null,
      responseBytes: exactRead?.responseBytes ?? null,
      projectionDigest: shadowProjection ? sha256(canonicalJson(shadowProjection)) : null,
      evaluationDigest: shadowEvaluation?.evaluationDigest ?? null,
      journalAttemptId: exactRead?.attemptId ?? null,
      ...(declaredStatus ? {
        statusEnvelopeDigest: candidateEnvelope ? sha256(canonicalJson(candidateEnvelope)) : null,
      } : {}),
    },
    comparison: {
      requestMatched: plan.controlRequestDigest === plan.candidateRequest.requestDigest,
      retainedOutputs: comparisons,
      retainedOutputsMatched: outputsMatched,
      settlementMatched: controlEvaluation?.outcome === 'effect' && shadowEvaluation?.outcome === 'effect',
      reasonCodes: normalizedReasons,
      ...(correlationVerifier(plan.verifierVersion) ? {
        correlation: {
          contractDigest: plan.correlationContractDigest,
          verifier: plan.correlationVerifier,
          structurallyVerified: shadowProjection !== null,
        },
      } : {}),
      ...(declaredStatus ? {
        settlementSchema: plan.settlementSchema,
        status: statusComparison,
      } : {}),
    },
    decision: {
      status: matched ? 'shadow_match' : 'invalidated',
      candidateResultIgnoredByPrimary: true,
      primaryResultAuthority: true,
      mayAccumulatePromotionEvidence: matched,
      onMismatch: matched ? null : 'recompile_from_current_evidence',
      reuseAuthority: false,
      effectDispatchAuthority: false,
    },
    promotion: {
      currentEvidenceMatched: true,
      liveShadowEdgeMatched: matched,
      completeLifecycleShadowMatched: false,
      independentDeploymentMatched: false,
      mayIssueCapability: false,
      warmReuseAuthority: false,
    },
    targetRequests,
    mutationRequests: 0,
    automaticRedispatch: false,
    rawObservedValuesIncluded: false,
    materializedRequestIncluded: false,
    sessionReferenceIncluded: false,
  };
  return { ...core, liveShadowReceiptDigest: sha256(canonicalJson(core)) };
}

export async function executePreparedAdapterLiveShadowEdge({
  plan,
  currentEvidenceCheck,
  currentGraph,
  currentLifecycle,
  sourceCapability,
  verifiedResponseProjections,
  verifiedResponseEnvelopes = [],
  session,
  signer,
  readEngine,
} = {}) {
  validatePlan(plan);
  const program = currentCheck(currentEvidenceCheck, currentGraph, currentLifecycle);
  if (plan.currentEvidenceCheckDigest !== currentEvidenceCheck.currentEvidenceCheckDigest
    || plan.currentGraphDigest !== currentGraph.graphDigest
    || plan.currentLifecycleDigest !== currentLifecycle.lifecycleDigest
    || plan.portableProgramDigest !== program.portableProgramDigest) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_stale',
      'live-shadow plan is stale for current evidence',
    );
  }
  if (!session || !signer || !readEngine || typeof readEngine.executeExactRead !== 'function') {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_runtime_invalid',
      'live shadow requires APC signer, read engine, and mediated session',
    );
  }
  const regeneratedPlan = prepareAdapterLiveShadowEdge({
    currentEvidenceCheck,
    currentGraph,
    currentLifecycle,
    effectNodeId: plan.effectNodeId,
    arguments: plan.typedArguments,
    verifiedResponseProjections: (verifiedResponseProjections ?? [])
      .filter(record => record?.projection?.nodeId !== plan.readbackNodeId),
    verifiedResponseEnvelopes: (verifiedResponseEnvelopes ?? [])
      .filter(envelope => envelope?.nodeId !== plan.readbackNodeId),
  });
  if (canonicalJson(regeneratedPlan) !== canonicalJson(plan)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_plan_stale',
      'live-shadow plan does not re-materialize from current verified pre-edge state',
    );
  }
  const validateSourceCapability = actionProgram(currentLifecycle)
    ? validateOperationGraphEffectCapability
    : declaredLifecycle(currentLifecycle)
      ? validateOperationGraphDeclaredLifecycleEffectCapability
      : validateOperationGraphLifecycleEffectCapability;
  const sourceBody = validateSourceCapability(sourceCapability, {
    trustedKeyIds: [signer.keyId],
    origin: session.origin,
    sessionScopeId: session.sessionScopeId,
    accountBinding: session.accountBinding,
  });
  const sourceLifecycleMatched = actionProgram(currentLifecycle)
    ? sourceBody.settlementPlan?.settlementDigest
        === currentLifecycle.settlements[0]?.settlementDigest
      && sourceBody.settlementPlan?.effectNodeId === plan.effectNodeId
      && sourceBody.settlementPlan?.readbackNodeId === plan.readbackNodeId
    : sourceBody.lifecyclePlan?.lifecycleDigest === currentLifecycle.lifecycleDigest
      && sourceBody.lifecyclePhase?.effectNodeId === plan.effectNodeId;
  if (sourceBody.operationGraph.graphDigest !== currentGraph.graphDigest
    || !sourceLifecycleMatched) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_source_capability_stale',
      'source lifecycle capability is stale for the planned shadow edge',
    );
  }
  const currentRecords = recordsMap(verifiedResponseProjections, 'verifiedResponseProjections');
  const currentEnvelopes = responseEnvelopesMap(verifiedResponseEnvelopes);
  const controlRecord = currentRecords.get(plan.readbackNodeId);
  if (!controlRecord || controlRecord.requestDigest !== plan.controlRequestDigest) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_control_missing',
      'settled control readback evidence does not match the prepared request',
    );
  }
  const controlEnvelope = currentEnvelopes.get(plan.readbackNodeId) ?? null;
  if (statusVerifier(plan.verifierVersion)
    && (!controlEnvelope || controlEnvelope.requestDigest !== controlRecord.requestDigest
      || controlEnvelope.responseSha256 !== controlRecord.responseSha256)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_control_missing',
      'settled control status envelope is missing or detached from its response projection',
    );
  }
  const projected = projectedRecords(currentGraph, program.graph, verifiedResponseProjections);
  const projectedMap = new Map(projected.map(record => [record.projection.nodeId, record]));
  const controlCandidateRecord = projectedMap.get(plan.readbackNodeId);
  const settlement = program.lifecycle.settlements.find(item => item.effectNodeId === plan.effectNodeId);
  const controlEvaluation = statusVerifier(plan.verifierVersion)
    ? evaluateOperationGraphStatusSettlement({
      graph: program.graph,
      settlement,
      responses: new Map([[plan.readbackNodeId, statusSettlementResponse(controlEnvelope)]]),
    })
    : absenceCorrelationVerifier(plan.verifierVersion)
    ? evaluateOperationGraphCorrelationSettlement({
      graph: program.graph,
      settlement,
      verifiedResponseProjections: projectedMap,
    })
    : evaluateOperationGraphSettlementFromProjections({
      graph: program.graph,
      settlement,
      arguments: plan.typedArguments,
      verifiedResponseProjections: projectedMap,
    });
  const capability = shadowCapability({
    program,
    check: currentEvidenceCheck,
    graph: currentGraph,
    lifecycle: currentLifecycle,
    sourceCapability,
    session,
    plan,
    signer,
  });
  let targetRequests = 0;
  let permitUsed = false;
  const client = {
    credentialAccess: session.credentialAccess === true,
    executeRead: async (request, authorization) => {
      if (permitUsed || !Buffer.isBuffer(authorization?.permit)
        || authorization.permit.length !== 32
        || authorization.capabilityId !== capability.capabilityId
        || authorization.operationId !== plan.readbackNodeId
        || authorization.requestDigest !== plan.candidateRequest.requestDigest) {
        throw new AdapterLiveShadowError(
          'adapter_live_shadow_permit_invalid',
          'shadow read permit is missing, stale, or already consumed',
        );
      }
      permitUsed = true;
      targetRequests += 1;
      return session.dispatch({ ...request, maxResponseBytes: MAX_VERIFIED_READ_RESPONSE_BYTES });
    },
  };
  let exactRead = null;
  let shadowProjection = null;
  let shadowEvaluation = null;
  let comparisons = [];
  let statusComparison = null;
  const reasonCodes = [];
  try {
    exactRead = await readEngine.executeExactRead({
      capability,
      origin: currentGraph.origin,
      sessionScopeId: session.sessionScopeId,
      artifactDigest: currentGraph.artifactDigest,
      request: plan.candidateRequest,
      client,
    });
    if (statusVerifier(plan.verifierVersion)) {
      const shadowEnvelope = {
        nodeId: plan.readbackNodeId,
        requestDigest: exactRead.requestDigest,
        responseSha256: exactRead.responseSha256,
        status: exactRead.responseStatus,
        verified: true,
      };
      shadowEvaluation = evaluateOperationGraphStatusSettlement({
        graph: program.graph,
        settlement,
        responses: new Map([[plan.readbackNodeId, statusSettlementResponse(shadowEnvelope)]]),
      });
      statusComparison = {
        expectedStatus: plan.expectedStatus,
        controlStatus: controlEnvelope.status,
        candidateStatus: exactRead.responseStatus,
        matched: controlEnvelope.status === plan.expectedStatus
          && exactRead.responseStatus === plan.expectedStatus,
      };
      if (!statusComparison.matched) reasonCodes.push('status_settlement_mismatch');
    } else {
      let decoded;
      try {
        decoded = JSON.parse(exactRead.responseBody.toString('utf8'));
      } catch {
        throw new AdapterLiveShadowError(
          'adapter_live_shadow_json_invalid',
          'shadow response is not valid JSON',
        );
      }
      shadowProjection = compileOperationGraphResponseProjection(program.graph, {
        nodeId: plan.readbackNodeId,
        responseBody: decoded,
        arguments: plan.typedArguments,
      });
      comparisons = projectionComparison(
        program.graph.nodes.find(item => item.id === plan.readbackNodeId),
        controlCandidateRecord.projection,
        shadowProjection,
      );
      const shadowRecord = {
        projection: shadowProjection,
        requestDigest: exactRead.requestDigest,
        responseSha256: exactRead.responseSha256,
        verified: true,
      };
      const shadowMap = new Map(projectedMap);
      shadowMap.set(plan.readbackNodeId, shadowRecord);
      shadowEvaluation = absenceCorrelationVerifier(plan.verifierVersion)
        ? evaluateOperationGraphCorrelationSettlement({
          graph: program.graph,
          settlement,
          verifiedResponseProjections: shadowMap,
        })
        : evaluateOperationGraphSettlementFromProjections({
          graph: program.graph,
          settlement,
          arguments: plan.typedArguments,
          verifiedResponseProjections: shadowMap,
        });
      if (comparisons.some(item => !item.matched)) reasonCodes.push('retained_projection_mismatch');
    }
    if (controlEvaluation.outcome !== 'effect' || shadowEvaluation.outcome !== 'effect') {
      reasonCodes.push('settlement_mismatch');
    }
  } catch (error) {
    reasonCodes.push(error.code ?? 'shadow_observation_failed');
  }
  const result = receipt({
    check: currentEvidenceCheck,
    graph: currentGraph,
    lifecycle: currentLifecycle,
    plan,
    sourceCapability,
    shadowCapabilityId: capability.capabilityId,
    exactRead,
    controlRecord: controlCandidateRecord,
    controlEnvelope,
    controlEvaluation,
    shadowProjection,
    shadowEvaluation,
    comparisons,
    statusComparison,
    reasonCodes,
    targetRequests,
  });
  validateAdapterLiveShadowReceipt(result);
  return result;
}

export function validateAdapterLiveShadowReceipt(result) {
  const declaredCorrelation = correlationVerifier(result?.verifierVersion);
  const declaredStatus = statusVerifier(result?.verifierVersion);
  exactKeys(result, [
    'automaticRedispatch', 'candidate', 'comparison', 'control', 'currentEvidenceCheckDigest',
    'currentGraphDigest', 'currentLifecycleDigest', 'decision', 'effectNodeId',
    'liveShadowReceiptDigest', 'materializedRequestIncluded', 'mutationRequests', 'planDigest',
    'portableProgramDigest', 'promotion', 'rawObservedValuesIncluded', 'readbackNodeId',
    'schema', 'sessionReferenceIncluded', 'shadowCapabilityId', 'sourceCapabilityId', 'status',
    'targetRequests', 'verifierVersion',
  ], 'receipt');
  if (result.schema !== 'apc-adapter-live-shadow-edge.v1'
    || !['live_shadow_matched_edge', 'invalidated_live_shadow_edge'].includes(result.status)
    || !VERIFIER_VERSIONS.has(result.verifierVersion)
    || !CAPABILITY_ID.test(result.sourceCapabilityId ?? '')
    || !CAPABILITY_ID.test(result.shadowCapabilityId ?? '')
    || [result.currentEvidenceCheckDigest, result.currentGraphDigest, result.currentLifecycleDigest,
      result.portableProgramDigest, result.planDigest, result.liveShadowReceiptDigest]
      .some(value => !SHA256_HEX.test(value ?? ''))
    || !Number.isInteger(result.targetRequests) || result.targetRequests < 0 || result.targetRequests > 1
    || result.mutationRequests !== 0 || result.automaticRedispatch !== false
    || result.rawObservedValuesIncluded !== false || result.materializedRequestIncluded !== false
    || result.sessionReferenceIncluded !== false) {
    throw new AdapterLiveShadowError('adapter_live_shadow_receipt_invalid', 'live-shadow receipt header is invalid');
  }
  exactKeys(result.control, [
    'evaluationDigest', 'projectionDigest', 'requestDigest', 'responseSha256',
    ...(declaredStatus ? ['responseStatus', 'statusEnvelopeDigest'] : []),
  ], 'receipt.control');
  exactKeys(result.candidate, [
    'evaluationDigest', 'journalAttemptId', 'projectionDigest', 'requestDigest', 'responseBytes',
    'responseSha256', 'responseStatus',
    ...(declaredStatus ? ['statusEnvelopeDigest'] : []),
  ], 'receipt.candidate');
  exactKeys(result.comparison, [
    'reasonCodes', 'requestMatched', 'retainedOutputs', 'retainedOutputsMatched', 'settlementMatched',
    ...(declaredCorrelation ? ['correlation'] : []),
    ...(declaredStatus ? ['settlementSchema', 'status'] : []),
  ], 'receipt.comparison');
  exactKeys(result.decision, [
    'candidateResultIgnoredByPrimary', 'effectDispatchAuthority', 'mayAccumulatePromotionEvidence',
    'onMismatch', 'primaryResultAuthority', 'reuseAuthority', 'status',
  ], 'receipt.decision');
  exactKeys(result.promotion, [
    'completeLifecycleShadowMatched', 'currentEvidenceMatched', 'independentDeploymentMatched',
    'liveShadowEdgeMatched', 'mayIssueCapability', 'warmReuseAuthority',
  ], 'receipt.promotion');
  if (!NAME.test(result.effectNodeId ?? '') || !NAME.test(result.readbackNodeId ?? '')
    || [result.control.requestDigest, result.control.responseSha256, result.control.projectionDigest,
      result.control.evaluationDigest, result.candidate.requestDigest]
      .some(value => !SHA256_HEX.test(value ?? ''))
    || result.control.requestDigest !== result.candidate.requestDigest
    || !Array.isArray(result.comparison.retainedOutputs)
    || result.comparison.retainedOutputs.length > 16
    || !Array.isArray(result.comparison.reasonCodes)
    || result.comparison.reasonCodes.some(code => typeof code !== 'string' || !NAME.test(code))
    || canonicalJson([...new Set(result.comparison.reasonCodes)].sort())
      !== canonicalJson(result.comparison.reasonCodes)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_receipt_invalid',
      'live-shadow receipt evidence identities are invalid',
    );
  }
  for (const item of result.comparison.retainedOutputs) {
    exactKeys(item, ['candidateDigest', 'controlDigest', 'matched', 'output', 'valueType'], 'retained output');
    if (!NAME.test(item.output ?? '') || !['scalar', 'json'].includes(item.valueType)
      || !SHA256_HEX.test(item.controlDigest ?? '') || !SHA256_HEX.test(item.candidateDigest ?? '')
      || item.matched !== (item.controlDigest === item.candidateDigest)) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_receipt_invalid',
        'live-shadow retained-output evidence is invalid',
      );
    }
  }
  if (declaredCorrelation) {
    exactKeys(result.comparison.correlation, [
      'contractDigest', 'structurallyVerified', 'verifier',
    ], 'receipt.comparison.correlation');
    if (!SHA256_HEX.test(result.comparison.correlation.contractDigest ?? '')
      || !new Set([
        'exact_unique_complete_response_correlation_v1',
        'exact_zero_complete_response_correlation_v1',
      ]).has(result.comparison.correlation.verifier)
      || absenceCorrelationVerifier(result.verifierVersion)
        !== (result.comparison.correlation.verifier
          === 'exact_zero_complete_response_correlation_v1')
      || typeof result.comparison.correlation.structurallyVerified !== 'boolean') {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_receipt_invalid',
        'declared live-shadow correlation evidence is invalid',
      );
    }
  }
  if (declaredStatus) {
    if (result.comparison.settlementSchema !== 'apc-operation-graph-status-settlement.v1'
      || !Number.isInteger(result.control.responseStatus)
      || result.control.responseStatus < 100 || result.control.responseStatus > 599
      || !SHA256_HEX.test(result.control.statusEnvelopeDigest ?? '')
      || result.control.statusEnvelopeDigest !== sha256(canonicalJson({
        nodeId: result.readbackNodeId,
        requestDigest: result.control.requestDigest,
        responseSha256: result.control.responseSha256,
        status: result.control.responseStatus,
        verified: true,
      }))) {
      throw new AdapterLiveShadowError(
        'adapter_live_shadow_receipt_invalid',
        'declared status control evidence is invalid',
      );
    }
    if (result.comparison.status !== null) {
      exactKeys(result.comparison.status, [
        'candidateStatus', 'controlStatus', 'expectedStatus', 'matched',
      ], 'receipt.comparison.status');
      const status = result.comparison.status;
      if (![status.candidateStatus, status.controlStatus, status.expectedStatus]
        .every(value => Number.isInteger(value) && value >= 100 && value <= 599)
        || status.controlStatus !== result.control.responseStatus
        || status.candidateStatus !== result.candidate.responseStatus
        || status.matched !== (status.controlStatus === status.expectedStatus
          && status.candidateStatus === status.expectedStatus)) {
        throw new AdapterLiveShadowError(
          'adapter_live_shadow_receipt_invalid',
          'declared status comparison evidence is invalid',
        );
      }
    }
  }
  const matched = result.status === 'live_shadow_matched_edge';
  const outputsMatched = declaredStatus || absenceCorrelationVerifier(result.verifierVersion)
    ? result.comparison.retainedOutputs.length === 0
    : result.comparison.retainedOutputs.length > 0
      && result.comparison.retainedOutputs.every(item => item.matched);
  const candidateObserved = result.candidate.responseStatus !== null;
  if (result.comparison.retainedOutputsMatched !== outputsMatched
    || result.comparison.requestMatched !== true
    || (candidateObserved && (!Number.isInteger(result.candidate.responseStatus)
      || result.candidate.responseStatus < 100 || result.candidate.responseStatus > 599
      || !Number.isInteger(result.candidate.responseBytes) || result.candidate.responseBytes < 0
      || !SHA256_HEX.test(result.candidate.responseSha256 ?? '')
      || (result.candidate.projectionDigest !== null
        && !SHA256_HEX.test(result.candidate.projectionDigest ?? ''))
      || (result.candidate.evaluationDigest !== null
        && !SHA256_HEX.test(result.candidate.evaluationDigest ?? ''))
      || (!declaredStatus && result.candidate.evaluationDigest !== null
        && result.candidate.projectionDigest === null)
      || (declaredStatus && (!SHA256_HEX.test(result.candidate.statusEnvelopeDigest ?? '')
        || result.candidate.statusEnvelopeDigest !== sha256(canonicalJson({
          nodeId: result.readbackNodeId,
          requestDigest: result.candidate.requestDigest,
          responseSha256: result.candidate.responseSha256,
          status: result.candidate.responseStatus,
          verified: true,
        }))))
      || !UUID.test(result.candidate.journalAttemptId ?? '')))
    || (!candidateObserved && [result.candidate.responseBytes, result.candidate.responseSha256,
      result.candidate.projectionDigest, result.candidate.evaluationDigest,
      result.candidate.journalAttemptId,
      ...(declaredStatus ? [result.candidate.statusEnvelopeDigest] : [])]
      .some(value => value !== null))) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_receipt_invalid',
      'live-shadow candidate observation is internally inconsistent',
    );
  }
  const semanticMatch = outputsMatched && result.comparison.settlementMatched === true
    && result.comparison.reasonCodes.length === 0 && result.targetRequests === 1
    && (!declaredCorrelation || result.comparison.correlation.structurallyVerified === true)
    && (!declaredStatus || result.comparison.status?.matched === true);
  if (matched !== semanticMatch) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_receipt_invalid',
      'live-shadow status does not match its comparison evidence',
    );
  }
  if (result.decision?.candidateResultIgnoredByPrimary !== true
    || result.decision?.primaryResultAuthority !== true
    || result.decision?.status !== (matched ? 'shadow_match' : 'invalidated')
    || result.decision?.mayAccumulatePromotionEvidence !== matched
    || result.decision?.onMismatch !== (matched ? null : 'recompile_from_current_evidence')
    || result.decision?.reuseAuthority !== false
    || result.decision?.effectDispatchAuthority !== false
    || result.promotion?.currentEvidenceMatched !== true
    || result.promotion?.liveShadowEdgeMatched !== matched
    || result.promotion?.completeLifecycleShadowMatched !== false
    || result.promotion?.independentDeploymentMatched !== false
    || result.promotion?.mayIssueCapability !== false
    || result.promotion?.warmReuseAuthority !== false
    || (!matched && result.comparison.reasonCodes.length === 0)) {
    throw new AdapterLiveShadowError(
      'adapter_live_shadow_authority_invalid',
      'live-shadow receipt comparison or authority boundary is invalid',
    );
  }
  const core = clone(result);
  delete core.liveShadowReceiptDigest;
  if (sha256(canonicalJson(core)) !== result.liveShadowReceiptDigest) {
    throw new AdapterLiveShadowError('adapter_live_shadow_receipt_invalid', 'live-shadow receipt digest is invalid');
  }
  canonicalJson(result, { maxBytes: 512 * 1024 });
  return result;
}

export const adapterLiveShadowVerifierVersion = () => LEGACY_VERIFIER_VERSION;
export const applicationActionAdapterLiveShadowVerifierVersion = () => ACTION_VERIFIER_VERSION;
