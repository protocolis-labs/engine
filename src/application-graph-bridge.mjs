import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileOperationGraphCandidate } from './operation-graph.mjs';

const PLACEHOLDER = /\{([^}]+)\}/gu;
const NODE_ID = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationGraphBridgeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationGraphBridgeError';
    this.code = code;
  }
}

const encoded = input => ({ kind: 'encode', codec: 'uri_component', input });

function typedInputNames(values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)) {
    throw new ApplicationGraphBridgeError('application_graph_arguments_invalid', 'application graph inputs must be an object');
  }
  const names = Object.keys(values).sort();
  for (const name of names) {
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name)
      || typeof values[name] !== 'string' || Buffer.byteLength(values[name], 'utf8') > 4_096) {
      throw new ApplicationGraphBridgeError('application_graph_arguments_invalid', `application graph input ${name} is invalid`);
    }
  }
  return names;
}

function bindingsFor(proposal, operation, index, inputNames, nodeIds) {
  const placeholders = [...new Set([...operation.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]))];
  const incoming = proposal.transitions.find(transition => transition.toStep === index) ?? null;
  const usedArguments = new Set();
  const bindings = [];
  const unresolved = [];
  for (const placeholder of placeholders) {
    if (incoming && placeholder === incoming.bindingName) {
      const selector = incoming.selector ?? incoming.selectorCandidates?.[0];
      if (typeof selector !== 'string') {
        throw new ApplicationGraphBridgeError('application_graph_transition_invalid', `${operation.id} transition has no exact selector`);
      }
      bindings.push({
        placeholder,
        value: encoded({ kind: 'response', nodeId: nodeIds[incoming.fromStep], selector }),
      });
    } else if (inputNames.includes(placeholder)) {
      usedArguments.add(placeholder);
      bindings.push({ placeholder, value: encoded({ kind: 'argument', name: placeholder }) });
    } else {
      unresolved.push(placeholder);
    }
  }
  const unconsumed = inputNames.filter(name => !usedArguments.has(name));
  if (unresolved.length === 1 && unconsumed.length === 1) {
    bindings.push({ placeholder: unresolved.pop(), value: encoded({ kind: 'argument', name: unconsumed[0] }) });
  }
  if (unresolved.length > 0) {
    throw new ApplicationGraphBridgeError(
      'application_graph_binding_ambiguous',
      `${operation.id} has unresolved URL placeholders: ${unresolved.join(', ')}`,
    );
  }
  return bindings.sort((left, right) => left.placeholder.localeCompare(right.placeholder));
}

function outputsFor(proposal, index) {
  const outputs = [];
  const seen = new Set();
  for (const transition of proposal.transitions.filter(item => item.fromStep === index)) {
    const selector = transition.selector ?? transition.selectorCandidates?.[0];
    if (typeof selector !== 'string' || seen.has(selector)) continue;
    seen.add(selector);
    outputs.push({
      name: `to_${transition.toStep}_${transition.bindingName}`,
      selector,
      valueType: 'scalar',
    });
  }
  if (index === proposal.operations.length - 1) {
    outputs.push({ name: 'result', selector: '$response.body#', valueType: 'json' });
  }
  if (outputs.length === 0) {
    outputs.push({ name: 'response', selector: '$response.body#', valueType: 'json' });
  }
  return outputs;
}

export function compileApplicationProposalGraph({
  proposal,
  accountBinding,
  arguments: suppliedArguments = {},
} = {}) {
  if (!proposal || proposal.schema !== 'uwc-app-capability-proposal.v1'
    || proposal.dispatchAuthority !== false || proposal.executionReadiness?.ready !== true
    || !Array.isArray(proposal.operations) || proposal.operations.length < 1
    || typeof proposal.destinationOrigin !== 'string'
    || !/^[a-f0-9]{64}$/u.test(proposal.artifactSetSha256 ?? '')) {
    throw new ApplicationGraphBridgeError('application_graph_proposal_invalid', 'application proposal is not ready for graph compilation');
  }
  if (!accountBinding || accountBinding.opaqueId !== `public:${proposal.destinationOrigin}`
    || accountBinding.kind !== 'public_credential_free') {
    throw new ApplicationGraphBridgeError(
      'application_graph_account_invalid',
      'public application graph compilation requires its exact credential-free origin binding',
    );
  }
  const inputNames = typedInputNames(suppliedArguments);
  const nodeIds = proposal.operations.map((operation, index) => NODE_ID.test(operation.id ?? '')
    ? operation.id
    : `node_${index}_${sha256(String(operation.id)).slice(0, 16)}`);
  const nodes = proposal.operations.map((operation, index) => {
    if (operation.method !== 'GET' || operation.effectClass !== 'read'
      || !operation.destinationProof || !Array.isArray(operation.evidence) || operation.evidence.length === 0) {
      throw new ApplicationGraphBridgeError('application_graph_operation_unproved', 'bridge accepts only destination-proved GET operations');
    }
    const dependencies = new Set();
    if (index > 0) dependencies.add(nodeIds[index - 1]);
    const incoming = proposal.transitions.find(transition => transition.toStep === index);
    if (incoming) dependencies.add(nodeIds[incoming.fromStep]);
    return {
      id: nodeIds[index],
      role: 'read',
      method: 'GET',
      urlTemplate: operation.urlTemplate,
      baseResolution: operation.baseResolution,
      destinationProof: JSON.parse(canonicalJson(operation.destinationProof)),
      evidence: JSON.parse(canonicalJson(operation.evidence)),
      dependencies: [...dependencies].sort(),
      bindings: bindingsFor(proposal, operation, index, inputNames, nodeIds),
      request: { headers: {}, body: null },
      response: {
        representation: 'json',
        successStatuses: [200],
        outputs: outputsFor(proposal, index),
      },
      effect: { class: 'read', resourceClass: null, retry: 'recorded_response', settlementNodeId: null },
    };
  });
  const candidate = {
    schema: 'apc-operation-graph-candidate.v1',
    origin: proposal.destinationOrigin,
    accountBinding,
    artifactDigest: proposal.artifactSetSha256,
    inputContract: { names: inputNames, maximumUtf8BytesEach: 4_096 },
    maximumEffects: 0,
    resources: [],
    nodes,
    result: { nodeId: nodes.at(-1).id, output: 'result' },
  };
  return compileOperationGraphCandidate(candidate);
}
