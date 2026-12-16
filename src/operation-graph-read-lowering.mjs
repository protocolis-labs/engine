import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { translateReadProofState } from './read-proof-state.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const MAX_READ_NODES = 4;

export class OperationGraphReadLoweringError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphReadLoweringError';
    this.code = code;
  }
}

function exactArguments(graph, values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)) {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_arguments_invalid',
      `read graph arguments must be exactly: ${graph.inputContract.names.join(', ')}`,
    );
  }
  for (const name of graph.inputContract.names) {
    if (typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > graph.inputContract.maximumUtf8BytesEach) {
      throw new OperationGraphReadLoweringError(
        'operation_graph_read_arguments_invalid',
        `read graph argument ${name} must be a bounded string`,
      );
    }
  }
  return values;
}

function lowerUrlBinding(binding, node, indexes) {
  const value = binding.value;
  if (value.kind !== 'encode' || value.codec !== 'uri_component') {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_binding_unsupported',
      `${node.id} URL binding is outside the verified-read lowering subset`,
    );
  }
  if (value.input.kind === 'argument') {
    return { kind: 'argument', name: value.input.name };
  }
  if (value.input.kind !== 'response') {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_binding_unsupported',
      `${node.id} URL binding is not a direct typed argument or response output`,
    );
  }
  const sourceIndex = indexes.get(value.input.nodeId);
  if (!Number.isInteger(sourceIndex) || sourceIndex !== node.index - 1) {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_transition_unsupported',
      `${node.id} response input must come from the immediately preceding read in R27B`,
    );
  }
  return {
    kind: 'response',
    operationId: value.input.nodeId,
    selectors: [value.input.selector],
  };
}

export function lowerOperationGraphToReadProof({
  graph,
  intent,
  sessionScopeId,
  arguments: suppliedArguments = {},
} = {}) {
  validateOperationGraph(graph);
  if (typeof intent !== 'string' || intent.length === 0 || Buffer.byteLength(intent, 'utf8') > 2_048) {
    throw new OperationGraphReadLoweringError('operation_graph_read_intent_invalid', 'read graph intent must be bounded text');
  }
  if (sessionScopeId !== graph.accountBinding.opaqueId) {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_session_mismatch',
      'read graph session scope must match its opaque account binding',
    );
  }
  const args = exactArguments(graph, suppliedArguments);
  if (graph.effectCount !== 0 || graph.nodes.length > MAX_READ_NODES
    || graph.nodes.some(node => node.role !== 'read' || node.method !== 'GET'
      || node.request.body !== null || Object.keys(node.request.headers).length !== 0)) {
    throw new OperationGraphReadLoweringError(
      'operation_graph_read_subset_unsupported',
      `R27B admits at most ${MAX_READ_NODES} bodyless GET read nodes through the existing verified-read engine`,
    );
  }

  const indexes = new Map(graph.nodes.map(node => [node.id, node.index]));
  const transitions = [];
  const operations = graph.nodes.map(node => {
    const bindings = node.bindings.map(binding => lowerUrlBinding(binding, node, indexes));
    const responseBindings = node.bindings
      .map((binding, index) => ({ placeholder: binding.placeholder, lowered: bindings[index] }))
      .filter(item => item.lowered.kind === 'response');
    if (responseBindings.length > 1) {
      throw new OperationGraphReadLoweringError(
        'operation_graph_read_transition_unsupported',
        `${node.id} has more than one response URL binding`,
      );
    }
    if (responseBindings.length === 1) {
      const item = responseBindings[0];
      transitions.push({
        fromStep: indexes.get(item.lowered.operationId),
        toStep: node.index,
        bindingName: item.placeholder,
        selectorClass: 'observed-projection',
        selector: item.lowered.selectors[0],
        selectorCandidates: item.lowered.selectors,
        status: 'awaiting-response',
      });
    }
    const representation = node.evidence[0]?.representation ?? 'bundle';
    if (!['bundle', 'source-map', 'api-description'].includes(representation)) {
      throw new OperationGraphReadLoweringError(
        'operation_graph_read_evidence_unsupported',
        `${node.id} evidence representation cannot be lowered to a verified-read capability`,
      );
    }
    return {
      id: node.id,
      protocol: 'http',
      method: 'GET',
      effectClass: 'read',
      functionHint: node.id,
      operationName: null,
      urlTemplate: node.urlTemplate,
      baseResolution: node.baseResolution,
      destinationProof: JSON.parse(canonicalJson(node.destinationProof)),
      parameterNames: node.bindings.map(binding => binding.placeholder),
      response: JSON.parse(canonicalJson(node.response)),
      representation,
      evidence: JSON.parse(canonicalJson(node.evidence)),
    };
  });
  const proposal = {
    schema: 'uwc-app-capability-proposal.v1',
    capabilityId: `apc-graph:${graph.graphDigest.slice(0, 32)}`,
    intent,
    destinationOrigin: graph.origin,
    artifactSetSha256: graph.artifactDigest,
    operations,
    transitions,
    executionReadiness: {
      ready: true,
      steps: operations.map((operation, index) => ({ index, operationId: operation.id, ready: true, reasons: [] })),
    },
    dispatchAuthority: false,
  };
  const proofState = translateReadProofState({
    proposal,
    origin: graph.origin,
    sessionScopeId,
    arguments: args,
  });
  return {
    schema: 'apc-operation-graph-read-lowering.v1',
    status: 'lowered',
    graphDigest: graph.graphDigest,
    proposalDigest: sha256(canonicalJson(proposal)),
    dispatchAuthority: false,
    proposal,
    proofState,
  };
}

export async function executeReadOperationGraph({
  graph,
  intent,
  arguments: suppliedArguments = {},
  client,
  readEngine,
  history = null,
} = {}) {
  if (!readEngine || typeof readEngine.execute !== 'function') {
    throw new OperationGraphReadLoweringError('operation_graph_read_engine_required', 'read graph execution requires the existing verified-read engine');
  }
  const sessionScopeId = graph?.accountBinding?.opaqueId;
  const lowered = lowerOperationGraphToReadProof({
    graph,
    intent,
    sessionScopeId,
    arguments: suppliedArguments,
  });
  const execution = await readEngine.execute({
    proposal: lowered.proposal,
    origin: graph.origin,
    sessionScopeId,
    arguments: suppliedArguments,
    client,
    history,
  });
  const result = {
    schema: 'apc-operation-graph-read-execution.v1',
    status: execution.status,
    graphDigest: graph.graphDigest,
    proofStateDigest: execution.proofStateDigest,
    capabilityId: execution.capabilityId,
    steps: execution.steps,
    result: execution.result,
    resultSha256: execution.resultSha256,
    responseHistoryDigest: execution.responseHistoryDigest,
    journalAttemptIds: execution.journalAttemptIds,
    dispatchCount: execution.dispatchCount,
    replayCount: execution.replayCount,
    credentialAccess: execution.credentialAccess,
    mutationAuthority: false,
  };
  Object.defineProperty(result, 'responseHistory', {
    value: execution.responseHistory,
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return result;
}
