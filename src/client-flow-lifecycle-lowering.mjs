import { createHash } from 'node:crypto';

import {
  validateApplicationAmbientSessionTransportProof,
} from './application-ambient-session-transport.mjs';
import {
  validateApplicationHeaderSecurityIntent,
} from './application-header-security-intent.mjs';
import {
  authenticatedDeploymentAccountBindingSha256,
} from './authenticated-deployment-witness.mjs';
import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileClientFlowLifecycleBaselineEvidence,
  validateAuthenticatedClientFlowLifecycleBaselineReceipt,
  validateClientFlowLifecycleBaselineEvidence,
} from './client-flow-lifecycle-baseline.mjs';
import {
  validateAuthenticatedClientFlowLifecycleMotifSet,
} from './client-flow-lifecycle-motif.mjs';
import { compileDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import {
  compileDeclaredPhaseLifecycleCandidate,
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import { createDestinationProof } from './destination-proof.mjs';
import {
  compileOperationGraphCandidate,
  validateOperationGraph,
} from './operation-graph.mjs';
import {
  compileOperationGraphSettlementCandidate,
} from './operation-graph-settlement.mjs';
import {
  compileOperationGraphStatusSettlementCandidate,
} from './operation-graph-status-settlement.mjs';
import {
  compileResponseObjectWitness,
  responseObjectWitnessVirtualSelector,
} from './response-object-witness.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ClientFlowLifecycleLoweringError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleLoweringError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 4_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    approvalAuthority: false,
    applyAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function selectedCandidate(motifSet) {
  const candidates = motifSet.candidates.filter(item =>
    item.candidateId === motifSet.selection.candidateId);
  if (motifSet.status !== 'selected_with_obligations'
    || candidates.length !== 1) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_motif_unselected',
      'lifecycle lowering requires one deterministically selected motif',
    );
  }
  const candidate = candidates[0];
  const allowed = new Set([
    'declared_lifecycle_lowerer_pending',
    'initial_absence_status_unproved',
    'metamorphic_object_witness_live_validation_required',
    'metamorphic_baseline_observation_required',
    'terminal_absence_status_unproved',
  ]);
  const objectWitness = candidate.responseEvidence.objectWitnessCandidate;
  if (!Array.isArray(candidate.proofObligations)
    || candidate.proofObligations.some(item => !allowed.has(item))
    || candidate.recoveryClass !== 'request_derived'
    || (objectWitness === null && (candidate.responseEvidence.identity.length < 1
      || candidate.responseEvidence.state.length < 1))) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_obligations_open',
      'selected motif retains an obligation outside baseline-bound lowering',
    );
  }
  return candidate;
}

function sourceOperation(forgeInput, root, methods) {
  const matches = forgeInput.body.payload.result.operations.filter(item =>
    item.id === root.operationId);
  if (matches.length !== 1 || !methods.includes(matches[0].method)) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_operation_missing',
      `source operation ${root.operationId} is not exact-one`,
    );
  }
  const operation = matches[0];
  let ambient;
  let security;
  try {
    ambient = validateApplicationAmbientSessionTransportProof(
      operation.ambientSessionTransportProof,
      { operation },
    );
    security = validateApplicationHeaderSecurityIntent(
      operation.headerSecurityIntent,
    );
  } catch (error) {
    throw new ClientFlowLifecycleLoweringError(
      error.code ?? 'client_flow_lifecycle_lowering_security_invalid',
      `source operation security is invalid: ${error.message}`,
    );
  }
  const recipes = security.intents.filter(item =>
    item.kind === 'ambient_session_cookie_transport');
  if (operation.destinationProof?.status !== 'proved'
    || operation.destinationProof.targetOrigin !== forgeInput.body.applicationOrigin
    || operation.securityMode !== 'opaque-session'
    || !['same-origin', 'include'].includes(ambient.fetchContract.credentialsMode)
    || recipes.length !== 1
    || recipes[0].credentialsMode !== ambient.fetchContract.credentialsMode
    || recipes[0].transportProofSha256 !== ambient.proofSha256
    || security.operationId !== operation.id
    || operation.requestTemplate?.transportClosure !== 'proved'
    || operation.requestTemplate.unresolvedProofObligations.length !== 0) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_security_detached',
      `source operation ${operation.id} is not one closed ambient-session request`,
    );
  }
  return operation;
}

function literalHeaders(operation) {
  const result = {};
  for (const field of operation.requestTemplate.headers?.fields ?? []) {
    const name = String(field?.key ?? '').toLowerCase();
    if (!name || Object.hasOwn(result, name)) {
      throw new ClientFlowLifecycleLoweringError(
        'client_flow_lifecycle_lowering_headers_invalid',
        `source operation ${operation.id} has duplicate or invalid headers`,
      );
    }
    result[name] = clone(field.value);
  }
  return Object.fromEntries(Object.entries(result)
    .sort(([left], [right]) => left.localeCompare(right)));
}

function graphRequest(operation) {
  const body = clone(operation.requestTemplate.body ?? null);
  const encoding = operation.requestTemplate.bodyEncoding;
  if (body === null && encoding !== null
    || body !== null && !['json', 'form_urlencoded_indexed_brackets'].includes(encoding)) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_body_invalid',
      `source operation ${operation.id} has an unsupported body encoding`,
    );
  }
  return {
    headers: literalHeaders(operation),
    body,
    ...(encoding === 'form_urlencoded_indexed_brackets'
      ? { bodyEncoding: encoding } : {}),
  };
}

function graphBindings(values) {
  return values.map(binding => ({
    placeholder: binding.placeholder,
    value: {
      kind: 'encode',
      codec: 'uri_component',
      input: { kind: 'argument', name: binding.argumentName },
    },
  }));
}

function nodeEvidence(operation, baseline = null) {
  const values = clone(operation.evidence);
  if (baseline) values.push(clone(baseline));
  return values;
}

function graphNode({
  operation,
  id,
  role,
  dependencies,
  bindings,
  response,
  effect,
  baseline = null,
} = {}) {
  const evidence = nodeEvidence(operation, baseline);
  return {
    id,
    role,
    method: operation.method,
    urlTemplate: operation.urlTemplate,
    baseResolution: operation.baseResolution,
    destinationProof: createDestinationProof({
      kind: operation.destinationProof.kind,
      transport: operation.destinationProof.transport,
      urlTemplate: operation.urlTemplate,
      evidence,
      sourceClass: operation.destinationProof.sourceClass,
    }),
    evidence,
    dependencies,
    bindings,
    request: graphRequest(operation),
    response,
    effect,
  };
}

function responseOutputs(candidate, provision, argumentNames) {
  if (candidate.responseEvidence.objectWitnessCandidate !== null) {
    const objectWitness = compileResponseObjectWitness({
      candidate: candidate.responseEvidence.objectWitnessCandidate,
      argumentNames,
    });
    const mapped = objectWitness.fields.map(field => ({
      name: field.name,
      expected: clone(field.expected),
      role: field.role,
    }));
    return {
      identity: mapped.filter(field => field.role === 'identity'),
      state: mapped.filter(field => field.role === 'state'),
      outputs: objectWitness.fields.map(field => ({
        name: field.name,
        selector: responseObjectWitnessVirtualSelector(field.name),
        valueType: 'scalar',
      })),
      objectWitness,
    };
  }
  const identityArguments = [...new Set(candidate.address.resourceBindings
    .map(item => item.argumentName))].sort();
  const bodyFields = provision.requestTemplate.body?.kind === 'object'
    ? provision.requestTemplate.body.fields.filter(field =>
      field.value?.kind === 'argument') : [];
  const pointerTail = pointer => String(pointer).split('/').filter(Boolean)
    .at(-1)?.toLowerCase() ?? '';
  const matchArgument = (field, names) => {
    const matches = names.filter(name => name.toLowerCase() === pointerTail(field.pointer));
    if (matches.length !== 1 || !argumentNames.includes(matches[0])) {
      throw new ClientFlowLifecycleLoweringError(
        'client_flow_lifecycle_lowering_response_argument_ambiguous',
        `response pointer ${field.pointer} does not bind one invocation argument`,
      );
    }
    return matches[0];
  };
  const identity = candidate.responseEvidence.identity.map((field, index) => ({
    name: `identity_${index}`,
    pointer: field.pointer,
    expected: {
      kind: 'argument',
      name: matchArgument(field, identityArguments),
    },
  }));
  const state = candidate.responseEvidence.state.map((field, index) => {
    const matches = bodyFields.filter(item =>
      item.key.toLowerCase() === pointerTail(field.pointer)
      || item.value.name.toLowerCase() === pointerTail(field.pointer));
    if (matches.length !== 1 || !argumentNames.includes(matches[0].value.name)) {
      throw new ClientFlowLifecycleLoweringError(
        'client_flow_lifecycle_lowering_response_argument_ambiguous',
        `response pointer ${field.pointer} does not bind one request-body argument`,
      );
    }
    return {
      name: `state_${index}`,
      pointer: field.pointer,
      expected: { kind: 'argument', name: matches[0].value.name },
    };
  });
  if (identity.length !== 1 || state.length < 1) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_response_contract_unsupported',
      'first lowering requires one exact identity and at least one exact state field',
    );
  }
  const outputs = [...identity, ...state].map(item => ({
    name: item.name,
    selector: `$response.body#${item.pointer}`,
    valueType: 'scalar',
  }));
  return { identity, state, outputs, objectWitness: null };
}

function successResponse(operation, { outputs = [] } = {}) {
  const contract = operation.publisherResponseContract;
  if (contract?.status !== 'independently-corroborated'
    || !['empty', 'json'].includes(contract.representation)
    || !Array.isArray(contract.successStatuses)
    || contract.successStatuses.length < 1
    || outputs.length > 0 && contract.representation !== 'json') {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_response_contract_unproved',
      `source operation ${operation.id} lacks one closed response contract`,
    );
  }
  return {
    representation: contract.representation,
    successStatuses: [...contract.successStatuses],
    outputs: clone(outputs),
  };
}

function effectResponse(operation, { opaque = false } = {}) {
  return opaque
    ? { representation: 'opaque', successStatuses: [], outputs: [] }
    : successResponse(operation);
}

function evidenceUnion(...values) {
  const byCanonical = new Map();
  for (const item of values.flat()) byCanonical.set(productJson(item), clone(item));
  return [...byCanonical.entries()].sort(([left], [right]) =>
    left.localeCompare(right)).map(([, item]) => item);
}

export function compileAuthenticatedClientFlowLifecycleTopology({
  forgeInput: forgeInputValue,
  motifSet: motifSetValue,
  baselineReceipt: baselineReceiptValue,
  intent,
  arguments: suppliedArguments = {},
  accountBinding,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  let forgeInput;
  let motifSet;
  let receipt;
  try {
    forgeInput = validateAuthenticatedDeploymentForgeInput(forgeInputValue, {
      trustedKeyIds,
      nowMs,
    });
    motifSet = validateAuthenticatedClientFlowLifecycleMotifSet(motifSetValue, {
      forgeInput,
      intent,
      arguments: suppliedArguments,
      trustedKeyIds,
      nowMs,
    });
    receipt = validateAuthenticatedClientFlowLifecycleBaselineReceipt(
      baselineReceiptValue,
      { trustedKeyIds },
    );
  } catch (error) {
    throw new ClientFlowLifecycleLoweringError(
      error.code ?? 'client_flow_lifecycle_lowering_source_invalid',
      `lifecycle lowering source is invalid: ${error.message}`,
    );
  }
  const candidate = selectedCandidate(motifSet);
  const receiptPayload = JSON.parse(Buffer.from(receipt.envelope.payload, 'base64'));
  let accountBindingSha256;
  try {
    accountBindingSha256 = authenticatedDeploymentAccountBindingSha256(accountBinding);
  } catch (error) {
    throw new ClientFlowLifecycleLoweringError(
      error.code ?? 'client_flow_lifecycle_lowering_account_invalid',
      `lifecycle lowering account is invalid: ${error.message}`,
    );
  }
  if (receiptPayload.forgeInputId !== forgeInput.body.inputId
    || receiptPayload.motifSetSha256 !== motifSet.motifSetSha256
    || receiptPayload.motifCandidateId !== candidate.candidateId
    || receiptPayload.argumentDigest !== motifSet.arguments.argumentDigest
    || receiptPayload.accountBindingSha256 !== accountBindingSha256
    || receiptPayload.baselineProbeDigest !== candidate.baselineProbe.probeDigest) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_baseline_detached',
      'live baseline receipt differs from the selected source, arguments, or account',
    );
  }
  if (!['empty', 'json'].includes(receiptPayload.outcome.observedRepresentation)) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_lowering_baseline_representation_unsupported',
      'current graph IR supports only empty or JSON lifecycle baselines',
    );
  }
  const baseline = compileClientFlowLifecycleBaselineEvidence(receipt, {
    trustedKeyIds,
  });
  const provisionSource = sourceOperation(
    forgeInput,
    candidate.operations.provision,
    ['POST', 'PUT'],
  );
  const readSource = sourceOperation(
    forgeInput,
    candidate.operations.readback,
    ['GET'],
  );
  const cleanupSource = sourceOperation(
    forgeInput,
    candidate.operations.cleanup,
    ['DELETE'],
  );
  const argumentNames = [...motifSet.arguments.names];
  const projected = responseOutputs(candidate, provisionSource, argumentNames);
  const resourceClass = 'compiled_application_resource';
  const resourceBindings = graphBindings(candidate.address.resourceBindings);
  const provisionBindings = graphBindings(candidate.address.provisionBindings);
  const baselineResponse = {
    representation: receiptPayload.outcome.observedRepresentation,
    successStatuses: [receiptPayload.outcome.status],
    outputs: [],
  };
  const readbackResponse = projected.objectWitness ? {
    representation: 'json',
    successStatuses: [200],
    outputs: projected.outputs,
    objectWitness: projected.objectWitness,
  } : successResponse(readSource, { outputs: projected.outputs });
  const nodes = [
    graphNode({
      operation: readSource,
      id: 'resource_initial_baseline',
      role: 'read',
      dependencies: [],
      bindings: resourceBindings,
      response: baselineResponse,
      effect: {
        class: 'read', resourceClass: null, retry: 'recorded_response',
        settlementNodeId: null,
      },
      baseline,
    }),
    graphNode({
      operation: provisionSource,
      id: 'resource_provision',
      role: 'provision',
      dependencies: ['resource_initial_baseline'],
      bindings: provisionBindings,
      response: effectResponse(provisionSource, {
        opaque: projected.objectWitness !== null,
      }),
      effect: {
        class: 'reversible_write', resourceClass, retry: 'never_automatic',
        settlementNodeId: 'resource_provision_readback',
      },
    }),
    graphNode({
      operation: readSource,
      id: 'resource_provision_readback',
      role: 'readback',
      dependencies: ['resource_provision'],
      bindings: resourceBindings,
      response: readbackResponse,
      effect: {
        class: 'read', resourceClass, retry: 'recorded_response',
        settlementNodeId: null,
      },
    }),
    graphNode({
      operation: readSource,
      id: 'resource_cleanup_guard',
      role: 'readback',
      dependencies: ['resource_provision_readback'],
      bindings: resourceBindings,
      response: readbackResponse,
      effect: {
        class: 'read', resourceClass, retry: 'recorded_response',
        settlementNodeId: null,
      },
    }),
    graphNode({
      operation: cleanupSource,
      id: 'resource_cleanup',
      role: 'cleanup',
      dependencies: ['resource_cleanup_guard'],
      bindings: resourceBindings,
      response: effectResponse(cleanupSource, {
        opaque: projected.objectWitness !== null,
      }),
      effect: {
        class: 'idempotent_write', resourceClass, retry: 'never_automatic',
        settlementNodeId: 'resource_cleanup_readback',
      },
    }),
    graphNode({
      operation: readSource,
      id: 'resource_cleanup_readback',
      role: 'readback',
      dependencies: ['resource_cleanup'],
      bindings: resourceBindings,
      response: baselineResponse,
      effect: {
        class: 'read', resourceClass, retry: 'recorded_response',
        settlementNodeId: null,
      },
      baseline,
    }),
  ];
  const graph = compileOperationGraphCandidate({
    schema: 'apc-operation-graph-candidate.v1',
    origin: forgeInput.body.applicationOrigin,
    accountBinding: clone(accountBinding),
    artifactDigest: forgeInput.body.artifactSetSha256,
    inputContract: { names: argumentNames, maximumUtf8BytesEach: 4_096 },
    maximumEffects: 2,
    resources: [{
      class: resourceClass,
      producerNodeId: 'resource_provision',
      identityNodeId: 'resource_provision_readback',
      identityOutput: projected.identity[0].name,
      readbackNodeIds: [
        'resource_provision_readback',
        'resource_cleanup_guard',
        'resource_cleanup_readback',
      ],
      compensationNodeId: null,
      cleanupNodeId: 'resource_cleanup',
    }],
    nodes,
    result: { nodeId: 'resource_provision_readback', output: projected.state[0].name },
  });
  const byId = id => graph.nodes.find(node => node.id === id);
  const provisionSettlement = compileOperationGraphSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-settlement-candidate.v1',
      graphDigest: graph.graphDigest,
      effectNodeId: 'resource_provision',
      readbackNodeId: 'resource_provision_readback',
      resourceClass,
      identityAssertions: projected.identity.map(item => ({
        observed: { nodeId: 'resource_provision_readback', output: item.name },
        expected: clone(item.expected),
        comparator: 'strict_equal',
      })),
      stateAssertions: projected.state.map(item => ({
        observed: { nodeId: 'resource_provision_readback', output: item.name },
        expected: clone(item.expected),
        comparator: 'strict_equal',
      })),
      outcomes: { allAssertions: 'effect', otherwise: 'unknown' },
      evidence: evidenceUnion(
        byId('resource_provision').evidence,
        byId('resource_provision_readback').evidence,
      ),
    },
  });
  const cleanupSettlement = compileOperationGraphStatusSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-status-settlement-candidate.v1',
      graphDigest: graph.graphDigest,
      effectNodeId: 'resource_cleanup',
      readbackNodeId: 'resource_cleanup_readback',
      resourceClass,
      expectedStatus: receiptPayload.outcome.status,
      outcomes: { match: 'effect', otherwise: 'unknown' },
      evidence: evidenceUnion(
        byId('resource_cleanup').evidence,
        byId('resource_cleanup_readback').evidence,
      ),
    },
  });
  const invocationContract = compileDeclaredInvocationContract({ graph });
  const lifecycle = compileDeclaredPhaseLifecycleCandidate({
    graph,
    settlements: [provisionSettlement, cleanupSettlement],
    candidate: {
      schema: 'apc-declared-phase-lifecycle-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass,
      invocationContract,
      phases: [{
        effectNodeId: 'resource_provision',
        settlementDigest: provisionSettlement.settlementDigest,
        guard: {
          kind: 'precondition_status',
          nodeId: 'resource_initial_baseline',
          expectedStatus: receiptPayload.outcome.status,
        },
      }, {
        effectNodeId: 'resource_cleanup',
        settlementDigest: cleanupSettlement.settlementDigest,
        guard: {
          kind: 'owned_fresh_state_assertion',
          nodeId: 'resource_cleanup_guard',
          identity: {
            observedOutput: projected.identity[0].name,
            expected: {
              kind: 'response',
              nodeId: 'resource_provision_readback',
              output: projected.identity[0].name,
            },
          },
          state: projected.state.map(item => ({
            observedOutput: item.name,
            expected: clone(item.expected),
          })),
        },
      }],
    },
  });
  const operationBindings = lifecycle.phases.flatMap(phase => [{
    phaseIndex: phase.index,
    mappingKind: 'guard',
    graphNodeId: phase.guard.nodeId,
    operationId: readSource.id,
  }, {
    phaseIndex: phase.index,
    mappingKind: 'effect',
    graphNodeId: phase.effectNodeId,
    operationId: phase.role === 'provision' ? provisionSource.id : cleanupSource.id,
  }, {
    phaseIndex: phase.index,
    mappingKind: 'readback',
    graphNodeId: phase.readbackNodeId,
    operationId: readSource.id,
  }]);
  const core = {
    schema: 'apc-authenticated-client-flow-lifecycle-topology.v1',
    status: 'compiled_nonauthoritative',
    source: {
      forgeInputId: forgeInput.body.inputId,
      candidateSha256: forgeInput.body.candidateSha256,
      artifactSetSha256: forgeInput.body.artifactSetSha256,
      motifSetSha256: motifSet.motifSetSha256,
      motifCandidateId: candidate.candidateId,
      motifCandidateDigest: candidate.candidateDigest,
      baselineReceiptSha256: receipt.receiptSha256,
      accountBindingSha256,
      argumentDigest: motifSet.arguments.argumentDigest,
    },
    baselineEvidence: baseline,
    graph,
    lifecycle,
    operationBindings,
    targetRequests: 0,
    mutationRequests: 0,
    rawArgumentValuesIncluded: false,
    rawResponseBodyIncluded: false,
    authority: authorityBoundary(),
  };
  return validateAuthenticatedClientFlowLifecycleTopology({
    ...core,
    topologySha256: sha256(
      `APC-AUTHENTICATED-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-V1\0${productJson(core)}`,
    ),
  });
}

export function validateAuthenticatedClientFlowLifecycleTopology(input) {
  const value = clone(input);
  exactKeys(value, [
    'authority', 'baselineEvidence', 'graph', 'lifecycle', 'mutationRequests',
    'operationBindings', 'rawArgumentValuesIncluded', 'rawResponseBodyIncluded',
    'schema', 'source', 'status', 'targetRequests', 'topologySha256',
  ], 'lifecycle topology');
  exactKeys(value.source, [
    'accountBindingSha256', 'argumentDigest', 'artifactSetSha256',
    'baselineReceiptSha256', 'candidateSha256', 'forgeInputId',
    'motifCandidateDigest', 'motifCandidateId', 'motifSetSha256',
  ], 'lifecycle topology source');
  try {
    validateOperationGraph(value.graph);
    validateDeclaredPhaseLifecycle(value.graph, value.lifecycle);
    validateClientFlowLifecycleBaselineEvidence(value.baselineEvidence);
  } catch (error) {
    throw new ClientFlowLifecycleLoweringError(
      error.code ?? 'client_flow_lifecycle_topology_invalid',
      `lifecycle topology is invalid: ${error.message}`,
    );
  }
  const core = clone(value);
  delete core.topologySha256;
  const sourceDigests = [
    value.source.accountBindingSha256,
    value.source.argumentDigest,
    value.source.artifactSetSha256,
    value.source.baselineReceiptSha256,
    value.source.candidateSha256,
    value.source.forgeInputId,
    value.source.motifCandidateDigest,
    value.source.motifSetSha256,
  ];
  if (value.schema !== 'apc-authenticated-client-flow-lifecycle-topology.v1'
    || value.status !== 'compiled_nonauthoritative'
    || !SHA256_HEX.test(value.topologySha256 ?? '')
    || value.topologySha256 !== sha256(
      `APC-AUTHENTICATED-CLIENT-FLOW-LIFECYCLE-TOPOLOGY-V1\0${productJson(core)}`,
    )
    || sourceDigests.some(item => !SHA256_HEX.test(item ?? ''))
    || !NAME.test(value.source.motifCandidateId ?? '')
    || value.source.baselineReceiptSha256 !== value.baselineEvidence.sha256
    || value.source.accountBindingSha256
      !== value.baselineEvidence.provenance.accountBindingSha256
    || value.source.argumentDigest !== value.baselineEvidence.provenance.argumentDigest
    || value.source.motifSetSha256 !== value.baselineEvidence.provenance.motifSetSha256
    || value.source.motifCandidateId
      !== value.baselineEvidence.provenance.motifCandidateId
    || value.graph.artifactDigest !== value.source.artifactSetSha256
    || value.lifecycle.graphDigest !== value.graph.graphDigest
    || !Array.isArray(value.operationBindings)
    || value.operationBindings.length !== 6
    || value.targetRequests !== 0 || value.mutationRequests !== 0
    || value.rawArgumentValuesIncluded !== false
    || value.rawResponseBodyIncluded !== false
    || !sameJson(value.authority, authorityBoundary())) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_topology_invalid',
      'lifecycle topology is detached, malformed, or authoritative',
    );
  }
  return value;
}

export function compileClientFlowLifecycleDevManifests({
  topology: topologyInput,
  entryUrl,
  intent,
  arguments: suppliedArguments = {},
  expiresMs = Date.now() + 15 * 60_000,
} = {}) {
  const topology = validateAuthenticatedClientFlowLifecycleTopology(topologyInput);
  let target;
  try {
    target = new URL(entryUrl);
  } catch {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_manifest_entry_invalid',
      'lifecycle manifest entry URL is invalid',
    );
  }
  if (target.origin !== topology.graph.origin || target.username || target.password
    || target.hash || typeof intent !== 'string' || intent.trim().length === 0
    || Buffer.byteLength(intent, 'utf8') > 2_048
    || !Number.isSafeInteger(expiresMs)) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_manifest_scope_invalid',
      'lifecycle manifests require the exact topology origin, bounded intent, and expiry',
    );
  }
  if (!suppliedArguments || typeof suppliedArguments !== 'object'
    || Array.isArray(suppliedArguments)
    || !sameJson(Object.keys(suppliedArguments).sort(),
      topology.graph.inputContract.names)
    || Object.values(suppliedArguments).some(value => typeof value !== 'string'
      || Buffer.byteLength(value, 'utf8')
        > topology.graph.inputContract.maximumUtf8BytesEach)) {
    throw new ClientFlowLifecycleLoweringError(
      'client_flow_lifecycle_manifest_argument_contract_mismatch',
      'lifecycle manifest arguments do not satisfy the topology input contract',
    );
  }
  return topology.lifecycle.phases.map(phase => {
    const effect = topology.graph.nodes.find(node => node.id === phase.effectNodeId);
    const settlement = topology.lifecycle.settlements.find(item =>
      item.settlementDigest === phase.settlementDigest);
    if (!effect || !settlement) {
      throw new ClientFlowLifecycleLoweringError(
        'client_flow_lifecycle_manifest_phase_detached',
        'lifecycle manifest phase differs from its graph settlement',
      );
    }
    return {
      schema: 'apc-dev-action-manifest.v3',
      target: {
        entryUrl: target.href,
        allowedOrigins: [topology.graph.origin],
        account: clone(topology.graph.accountBinding),
      },
      action: {
        tier: 'D3',
        intent: intent.trim(),
        arguments: clone(suppliedArguments),
        resource: {
          class: topology.lifecycle.resourceClass,
          maximumCardinality: 1,
        },
        semantics: {
          mode: effect.effect.class,
          externalConsequence: true,
          financialValue: false,
          finality: 'temporary',
          declarationEvidenceSha256: topology.lifecycle.lifecycleDigest,
        },
      },
      limits: { maximumMutationDispatches: 1, maximumEffects: 1 },
      evidence: {
        beforeReadback: true,
        afterReadback: true,
        independentReadback: true,
        exactStateEquality: false,
      },
      approval: { required: true, mode: 'exact_challenge' },
      expiresMs,
      lifecycle: {
        graphDigest: topology.graph.graphDigest,
        lifecycleDigest: topology.lifecycle.lifecycleDigest,
        effectNodeId: phase.effectNodeId,
        settlementDigest: phase.settlementDigest,
      },
    };
  });
}
