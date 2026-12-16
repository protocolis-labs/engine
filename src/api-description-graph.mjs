import { createHash } from 'node:crypto';

import { compileApplicationProposalGraph } from './application-graph-bridge.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { acquireApiDescriptionOperations } from './destination-proof.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const SELECTOR = /^\$response\.body#(?:|\/.*)$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApiDescriptionGraphError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApiDescriptionGraphError';
    this.code = code;
  }
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    throw new ApiDescriptionGraphError('api_graph_workflow_invalid', `${field} has an invalid fixed shape`);
  }
}

function validateWorkflow(workflow) {
  exactKeys(workflow, ['arguments', 'intent', 'schema', 'steps', 'transitions'], 'workflow');
  if (workflow.schema !== 'apc-api-read-workflow.v1'
    || typeof workflow.intent !== 'string' || workflow.intent.length === 0
    || Buffer.byteLength(workflow.intent, 'utf8') > 2_048
    || !Array.isArray(workflow.steps) || workflow.steps.length < 1 || workflow.steps.length > 4
    || workflow.steps.some(step => typeof step !== 'string' || !NAME.test(step))
    || new Set(workflow.steps).size !== workflow.steps.length
    || !workflow.arguments || typeof workflow.arguments !== 'object' || Array.isArray(workflow.arguments)
    || !Array.isArray(workflow.transitions) || workflow.transitions.length > workflow.steps.length - 1) {
    throw new ApiDescriptionGraphError('api_graph_workflow_invalid', 'API workflow header, steps, arguments, or transitions are invalid');
  }
  for (const [name, value] of Object.entries(workflow.arguments)) {
    if (!NAME.test(name) || typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 4_096) {
      throw new ApiDescriptionGraphError('api_graph_workflow_invalid', `workflow argument ${name} is invalid`);
    }
  }
  const targets = new Set();
  for (const [index, transition] of workflow.transitions.entries()) {
    exactKeys(transition, ['bindingName', 'fromStep', 'selector', 'toStep'], `workflow.transitions[${index}]`);
    if (!Number.isInteger(transition.fromStep) || transition.fromStep < 0
      || transition.toStep !== transition.fromStep + 1 || transition.toStep >= workflow.steps.length
      || !NAME.test(transition.bindingName ?? '') || !SELECTOR.test(transition.selector ?? '')
      || targets.has(transition.toStep)) {
      throw new ApiDescriptionGraphError('api_graph_transition_invalid', `workflow transition ${index} is invalid or ambiguous`);
    }
    targets.add(transition.toStep);
  }
  return workflow;
}

export async function compileApiDescriptionReadGraph({ workflow, descriptionUrl, client } = {}) {
  validateWorkflow(workflow);
  const acquisitionArguments = { ...workflow.arguments };
  for (const transition of workflow.transitions) {
    if (Object.hasOwn(acquisitionArguments, transition.bindingName)) {
      throw new ApiDescriptionGraphError(
        'api_graph_binding_conflict',
        `response binding ${transition.bindingName} conflicts with a supplied argument`,
      );
    }
    acquisitionArguments[transition.bindingName] = 'apc-response-placeholder';
  }
  let inventory;
  try {
    inventory = await acquireApiDescriptionOperations({
      url: descriptionUrl,
      client,
      arguments: acquisitionArguments,
    });
  } catch (error) {
    throw new ApiDescriptionGraphError(error.code ?? 'api_graph_description_failed', error.message);
  }
  const operations = workflow.steps.map(step => {
    const matches = inventory.operations.filter(operation => operation.functionHint === step);
    if (matches.length !== 1) {
      throw new ApiDescriptionGraphError(
        'api_graph_operation_unresolved',
        `workflow step ${step} matched ${matches.length} executable description operations`,
      );
    }
    return matches[0];
  });
  const origins = [...new Set(operations.map(operation => operation.destinationProof.targetOrigin))];
  if (origins.length !== 1) {
    throw new ApiDescriptionGraphError('api_graph_origin_set_unclosed', 'workflow steps do not share one exact destination origin');
  }
  for (const transition of workflow.transitions) {
    const target = operations[transition.toStep];
    if (!target.parameterNames.includes(transition.bindingName)) {
      throw new ApiDescriptionGraphError(
        'api_graph_transition_invalid',
        `workflow transition does not bind a declared parameter of ${workflow.steps[transition.toStep]}`,
      );
    }
  }
  const proposal = {
    schema: 'uwc-app-capability-proposal.v1',
    capabilityId: `apc-api:${sha256(canonicalJson({ source: inventory.source, steps: workflow.steps })).slice(0, 32)}`,
    intent: workflow.intent,
    operations,
    transitions: workflow.transitions.map(transition => ({
      fromStep: transition.fromStep,
      toStep: transition.toStep,
      bindingName: transition.bindingName,
      selectorClass: 'declared-workflow-output',
      selector: transition.selector,
      selectorCandidates: [transition.selector],
      status: 'awaiting-response',
    })),
    destinationOrigin: origins[0],
    executionReadiness: {
      ready: true,
      steps: operations.map((operation, index) => ({ index, operationId: operation.id, ready: true, reasons: [] })),
    },
    artifactSetSha256: inventory.source.bodySha256,
    dispatchAuthority: false,
  };
  const graph = compileApplicationProposalGraph({
    proposal,
    accountBinding: { kind: 'public_credential_free', opaqueId: `public:${origins[0]}` },
    arguments: workflow.arguments,
  });
  return {
    schema: 'apc-api-description-graph-result.v1',
    status: 'compiled_nonauthoritative',
    source: inventory.source,
    selectedOperations: operations.map((operation, index) => ({
      index,
      operationId: operation.functionHint,
      method: operation.method,
      urlTemplate: operation.urlTemplate,
      destinationOrigin: operation.destinationProof.targetOrigin,
    })),
    graph,
    dispatchAuthority: false,
    dispatched: false,
  };
}
