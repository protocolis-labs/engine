import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { validateOperationGraphSettlement } from './operation-graph-settlement.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ROLE_ORDER = ['provision', 'mutate', 'compensate', 'cleanup'];
const NODE_ROLE_ORDER = ['provision', 'readback', 'mutate', 'readback', 'compensate', 'readback', 'cleanup', 'readback'];
const EFFECT_CLASS = new Map([
  ['provision', 'idempotent_write'],
  ['mutate', 'reversible_write'],
  ['compensate', 'idempotent_write'],
  ['cleanup', 'idempotent_write'],
]);
const POST_INTENT = new Set(['intent_durable', 'dispatching', 'response_durable']);
const CHECKPOINTS = new Set(['not_started', ...POST_INTENT, 'settled_effect', 'settled_unknown']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphLifecycleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphLifecycleError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphLifecycleError('graph_lifecycle_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function declaredScalarOutput(graph, nodeId, outputName, field) {
  const node = graph.nodes.find(item => item.id === nodeId);
  const output = node?.response.outputs.find(item => item.name === outputName);
  if (!node || !output || output.valueType !== 'scalar') {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_output_unproved',
      `${field} is not one declared scalar graph output`,
    );
  }
  return { node, output };
}

function responseReferences(value, found = []) {
  if (!value || typeof value !== 'object') return found;
  if (value.kind === 'response') {
    found.push({ nodeId: value.nodeId, selector: value.selector });
  } else if (value.kind === 'concat') {
    for (const part of value.parts) responseReferences(part, found);
  } else if (value.kind === 'encode') {
    responseReferences(value.input, found);
  } else if (value.kind === 'object') {
    for (const field of value.fields) responseReferences(field.value, found);
  } else if (value.kind === 'array') {
    for (const item of value.items) responseReferences(item, found);
  }
  return found;
}

function nodeReferences(node) {
  const found = [];
  for (const binding of node.bindings) responseReferences(binding.value, found);
  for (const value of Object.values(node.request.headers)) responseReferences(value, found);
  responseReferences(node.request.body, found);
  return found;
}

function hasReference(value, nodeId, selector) {
  return responseReferences(value).some(reference => reference.nodeId === nodeId && reference.selector === selector);
}

function normalizedBeforeState(graph, value, provisionReadback, provisionSettlement) {
  exactKeys(value, ['addressOutput', 'generationOutput', 'identityOutput', 'readbackNodeId', 'stateOutputs'], 'candidate.beforeState');
  if (value.readbackNodeId !== provisionReadback.id || !Array.isArray(value.stateOutputs)
    || value.stateOutputs.length < 1 || value.stateOutputs.length > 4
    || new Set(value.stateOutputs).size !== value.stateOutputs.length) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_before_state_invalid',
      'before-state must be a bounded exact capture from provision readback',
    );
  }
  const names = [value.identityOutput, value.addressOutput, value.generationOutput, ...value.stateOutputs];
  if (names.some(name => typeof name !== 'string') || new Set(names).size !== names.length) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_before_state_invalid',
      'identity, address, generation, and state outputs must be distinct',
    );
  }
  for (const name of names) declaredScalarOutput(graph, provisionReadback.id, name, `candidate.beforeState.${name}`);
  const provisionIdentity = provisionSettlement.identityAssertions
    .some(assertion => assertion.observed.nodeId === provisionReadback.id
      && assertion.observed.output === value.identityOutput);
  const provisionState = new Set(provisionSettlement.stateAssertions
    .filter(assertion => assertion.observed.nodeId === provisionReadback.id)
    .map(assertion => assertion.observed.output));
  if (!provisionIdentity || value.stateOutputs.some(name => !provisionState.has(name))) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_before_state_unsettled',
      'before-state identity and state must already be proved by provision settlement',
    );
  }
  return {
    readbackNodeId: provisionReadback.id,
    identityOutput: value.identityOutput,
    addressOutput: value.addressOutput,
    stateOutputs: [...value.stateOutputs].sort(),
    generationOutput: value.generationOutput,
  };
}

function normalizedGenerationGuards(graph, values, phases) {
  if (!Array.isArray(values) || values.length !== 3) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_generation_guard_missing',
      'mutate, compensate, and cleanup require exact generation guards',
    );
  }
  const expectedSources = new Map([
    ['mutate', phases[0].readbackNodeId],
    ['compensate', phases[1].readbackNodeId],
    ['cleanup', phases[2].readbackNodeId],
  ]);
  const normalized = values.map((guard, index) => {
    exactKeys(guard, ['effectNodeId', 'header', 'output', 'readbackNodeId'], `candidate.generationGuards[${index}]`);
    const effect = graph.nodes.find(node => node.id === guard.effectNodeId);
    const sourceId = expectedSources.get(effect?.role);
    if (!effect || !sourceId || guard.readbackNodeId !== sourceId || guard.header !== 'if-match') {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_generation_guard_invalid',
        'generation guard must bind the immediately preceding independent readback through If-Match',
      );
    }
    const { output } = declaredScalarOutput(
      graph,
      guard.readbackNodeId,
      guard.output,
      `candidate.generationGuards[${index}].output`,
    );
    const header = effect.request.headers['if-match'];
    if (!header || canonicalJson(header) !== canonicalJson({
      kind: 'response', nodeId: guard.readbackNodeId, selector: output.selector,
    })) {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_generation_header_unbound',
        `${effect.id} does not bind its exact generation witness to If-Match`,
      );
    }
    return {
      effectNodeId: effect.id,
      readbackNodeId: guard.readbackNodeId,
      output: guard.output,
      header: 'if-match',
    };
  }).sort((left, right) => graph.nodes.find(item => item.id === left.effectNodeId).index
    - graph.nodes.find(item => item.id === right.effectNodeId).index);
  if (new Set(normalized.map(item => item.effectNodeId)).size !== 3
    || canonicalJson(normalized.map(item => graph.nodes.find(node => node.id === item.effectNodeId).role))
      !== canonicalJson(['mutate', 'compensate', 'cleanup'])) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_generation_guard_invalid',
      'generation guards must cover mutate, compensate, and cleanup exactly once',
    );
  }
  return normalized;
}

function normalizedCleanupAbsence(graph, value, cleanupPhase, cleanupSettlement) {
  exactKeys(value, ['output', 'readbackNodeId'], 'candidate.cleanupAbsence');
  if (value.readbackNodeId !== cleanupPhase.readbackNodeId) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_cleanup_absence_invalid',
      'cleanup absence must come from the cleanup independent readback',
    );
  }
  declaredScalarOutput(graph, value.readbackNodeId, value.output, 'candidate.cleanupAbsence.output');
  const assertion = cleanupSettlement.stateAssertions.find(item => item.observed.nodeId === value.readbackNodeId
    && item.observed.output === value.output);
  if (!assertion || canonicalJson(assertion.expected) !== canonicalJson({ kind: 'literal', value: true })) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_cleanup_absence_unproved',
      'cleanup settlement must assert the declared absence output is exactly true',
    );
  }
  return { readbackNodeId: value.readbackNodeId, output: value.output };
}

function normalizedSettlements(graph, values, resourceClass) {
  if (!Array.isArray(values) || values.length !== 4) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_settlements_invalid',
      'lifecycle requires exactly four independent settlement contracts',
    );
  }
  const settlements = values.map(settlement => {
    try {
      validateOperationGraphSettlement(graph, settlement);
    } catch (error) {
      throw new OperationGraphLifecycleError(error.code ?? 'graph_lifecycle_settlement_invalid', error.message);
    }
    if (settlement.resourceClass !== resourceClass) {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_resource_mismatch',
        'all lifecycle settlements must bind the same resource class',
      );
    }
    return JSON.parse(canonicalJson(settlement));
  }).sort((left, right) => graph.nodes.find(node => node.id === left.effectNodeId).index
    - graph.nodes.find(node => node.id === right.effectNodeId).index);
  if (new Set(settlements.map(item => item.effectNodeId)).size !== 4
    || canonicalJson(settlements.map(item => graph.nodes.find(node => node.id === item.effectNodeId)?.role))
      !== canonicalJson(ROLE_ORDER)) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_settlements_invalid',
      'settlements must cover provision, mutate, compensate, and cleanup exactly once',
    );
  }
  return settlements;
}

export function compileOperationGraphLifecycleCandidate({ graph, candidate } = {}) {
  validateOperationGraph(graph);
  exactKeys(candidate, [
    'beforeState', 'cleanupAbsence', 'generationGuards', 'graphDigest', 'resourceClass', 'schema', 'settlements',
  ], 'candidate');
  if (candidate.schema !== 'apc-operation-graph-lifecycle-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest
    || graph.resources.length !== 1 || graph.resources[0].class !== candidate.resourceClass
    || graph.nodes.length !== 8 || graph.effectCount !== 4 || graph.maximumEffects !== 4
    || canonicalJson(graph.nodes.map(node => node.role)) !== canonicalJson(NODE_ROLE_ORDER)) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_candidate_invalid',
      'R29A admits one exact account-bound eight-node lifecycle graph',
    );
  }
  const resource = graph.resources[0];
  const effects = ROLE_ORDER.map(role => graph.nodes.find(node => node.role === role));
  if (effects.some((effect, index) => effect.effect.class !== EFFECT_CLASS.get(ROLE_ORDER[index])
    || effect.effect.retry !== 'never_automatic')) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_effect_class_invalid',
      'lifecycle effect classes or retry contracts are invalid',
    );
  }
  if (resource.producerNodeId !== effects[0].id || resource.compensationNodeId !== effects[2].id
    || resource.cleanupNodeId !== effects[3].id) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_ownership_invalid',
      'resource producer, compensation, and cleanup ownership are not exact',
    );
  }
  const settlements = normalizedSettlements(graph, candidate.settlements, resource.class);
  const phases = effects.map((effect, index) => {
    const settlement = settlements[index];
    const readback = graph.nodes.find(node => node.id === settlement.readbackNodeId);
    const priorReadback = index === 0 ? null : graph.nodes.find(node => node.id === settlements[index - 1].readbackNodeId);
    if (effect.effect.settlementNodeId !== readback?.id || readback.index !== effect.index + 1
      || (priorReadback && !effect.dependencies.includes(priorReadback.id))) {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_phase_topology_invalid',
        'each effect must be followed by its settlement readback and depend on the prior settled phase',
      );
    }
    return {
      index,
      role: effect.role,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementDigest: settlement.settlementDigest,
      predecessorEffectNodeId: index === 0 ? null : effects[index - 1].id,
    };
  });
  const beforeState = normalizedBeforeState(graph, candidate.beforeState, graph.nodes[1], settlements[0]);
  const beforeOutput = name => declaredScalarOutput(graph, beforeState.readbackNodeId, name, `beforeState.${name}`).output;
  const addressSelector = beforeOutput(beforeState.addressOutput).selector;
  for (const effect of effects.slice(1)) {
    if (!effect.bindings.some(binding => hasReference(binding.value, beforeState.readbackNodeId, addressSelector))) {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_identity_binding_missing',
        `${effect.id} is not addressed by the provision-proved resource identity`,
      );
    }
  }
  const compensation = effects[2];
  for (const name of beforeState.stateOutputs) {
    const selector = beforeOutput(name).selector;
    if (!hasReference(compensation.request.body, beforeState.readbackNodeId, selector)) {
      throw new OperationGraphLifecycleError(
        'graph_lifecycle_compensation_before_state_missing',
        `compensation request does not restore captured before-state output ${name}`,
      );
    }
  }
  const compensationExpected = new Set(settlements[2].stateAssertions
    .filter(assertion => assertion.expected.kind === 'response'
      && assertion.expected.nodeId === beforeState.readbackNodeId)
    .map(assertion => assertion.expected.output));
  if (beforeState.stateOutputs.some(name => !compensationExpected.has(name))) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_compensation_settlement_invalid',
      'compensation settlement does not prove every captured before-state output was restored',
    );
  }
  const generationGuards = normalizedGenerationGuards(graph, candidate.generationGuards, phases);
  const cleanupAbsence = normalizedCleanupAbsence(graph, candidate.cleanupAbsence, phases[3], settlements[3]);
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    resourceClass: resource.class,
    beforeState,
    generationGuards,
    cleanupAbsence,
    settlements,
  };
  const lineageCore = {
    graphDigest: graph.graphDigest,
    accountBindingDigest: sha256(canonicalJson(graph.accountBinding)),
    resourceClass: resource.class,
    producerNodeId: resource.producerNodeId,
    identityReadbackNodeId: beforeState.readbackNodeId,
    identityOutput: beforeState.identityOutput,
    addressOutput: beforeState.addressOutput,
    provisionSettlementDigest: settlements[0].settlementDigest,
  };
  const phaseContracts = phases.map(phase => ({
    ...phase,
    generationGuard: generationGuards.find(item => item.effectNodeId === phase.effectNodeId) ?? null,
  }));
  const core = {
    schema: 'apc-operation-graph-lifecycle.v1',
    status: 'compiled',
    dispatchAuthority: false,
    riskTier: 'D3',
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    resourceClass: resource.class,
    beforeState,
    generationGuards,
    cleanupAbsence,
    settlements,
    phaseContracts,
    compensation: {
      effectNodeId: effects[2].id,
      declaredBeforeMutation: true,
      eligibility: 'mutation_settled_effect_and_generation_current',
      targetBeforeState: beforeState.stateOutputs.map(output => ({ nodeId: beforeState.readbackNodeId, output })),
      automatic: false,
    },
    cleanupFinalizer: {
      cleanupNodeId: effects[3].id,
      absenceReadbackNodeId: cleanupAbsence.readbackNodeId,
      absenceOutput: cleanupAbsence.output,
      lineage: lineageCore,
      lineageDigest: sha256(canonicalJson(lineageCore)),
      terminalRequiresAbsence: true,
    },
    recoveryPolicy: {
      automaticAdvance: false,
      automaticRedispatch: false,
      postIntent: 'readback_only',
      unknown: 'halt',
    },
    obligations: [
      { id: 'inverse-predeclared', status: 'satisfied', evidence: effects[2].id },
      { id: 'captured-before-state', status: 'satisfied', evidence: beforeState.readbackNodeId },
      { id: 'generation-guarded-effects', status: 'satisfied', evidence: `${generationGuards.length} If-Match guards` },
      { id: 'independent-per-effect-settlement', status: 'satisfied', evidence: `${settlements.length} settlement contracts` },
      { id: 'owned-cleanup-finalizer', status: 'satisfied', evidence: sha256(canonicalJson(lineageCore)) },
      { id: 'no-automatic-advance-or-retry', status: 'satisfied', evidence: 'every next effect requires a new approval' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ],
  };
  return { ...core, lifecycleDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraphLifecycle(graph, lifecycle) {
  exactKeys(lifecycle, [
    'beforeState', 'candidateDigest', 'cleanupAbsence', 'cleanupFinalizer', 'compensation', 'dispatchAuthority',
    'generationGuards', 'graphDigest', 'lifecycleDigest', 'obligations', 'phaseContracts', 'recoveryPolicy',
    'resourceClass', 'riskTier', 'schema', 'settlements', 'status',
  ], 'lifecycle');
  if (lifecycle.schema !== 'apc-operation-graph-lifecycle.v1' || lifecycle.status !== 'compiled'
    || lifecycle.dispatchAuthority !== false || lifecycle.riskTier !== 'D3'
    || !SHA256_HEX.test(lifecycle.lifecycleDigest ?? '')) {
    throw new OperationGraphLifecycleError('graph_lifecycle_invalid', 'compiled lifecycle header is invalid');
  }
  const reconstructed = compileOperationGraphLifecycleCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-lifecycle-candidate.v1',
      graphDigest: lifecycle.graphDigest,
      resourceClass: lifecycle.resourceClass,
      beforeState: lifecycle.beforeState,
      generationGuards: lifecycle.generationGuards,
      cleanupAbsence: lifecycle.cleanupAbsence,
      settlements: lifecycle.settlements,
    },
  });
  if (canonicalJson(reconstructed) !== canonicalJson(lifecycle)) {
    throw new OperationGraphLifecycleError(
      'graph_lifecycle_digest_mismatch',
      'compiled lifecycle does not match its canonical graph and contracts',
    );
  }
  return lifecycle;
}

export function decideOperationGraphLifecycleRecovery({ graph, lifecycle, effectNodeId, checkpoint } = {}) {
  validateOperationGraphLifecycle(graph, lifecycle);
  if (!CHECKPOINTS.has(checkpoint)) {
    throw new OperationGraphLifecycleError('graph_lifecycle_checkpoint_invalid', 'lifecycle checkpoint is invalid');
  }
  const phase = lifecycle.phaseContracts.find(item => item.effectNodeId === effectNodeId);
  if (!phase) throw new OperationGraphLifecycleError('graph_lifecycle_phase_invalid', 'effect is outside the lifecycle');
  const next = lifecycle.phaseContracts[phase.index + 1] ?? null;
  let decision;
  let readbackNodeId = null;
  let nextEffectNodeId = null;
  let requiresApproval = false;
  let lifecycleComplete = false;
  if (checkpoint === 'not_started') {
    decision = 'require_exact_approval';
    nextEffectNodeId = phase.effectNodeId;
    requiresApproval = true;
  } else if (POST_INTENT.has(checkpoint)) {
    decision = 'readback_only';
    readbackNodeId = phase.readbackNodeId;
  } else if (checkpoint === 'settled_unknown') {
    decision = 'halt_unknown';
  } else if (next) {
    decision = 'require_next_edge_approval';
    nextEffectNodeId = next.effectNodeId;
    requiresApproval = true;
  } else {
    decision = 'complete_after_cleanup_absence';
    lifecycleComplete = true;
  }
  const core = {
    schema: 'apc-operation-graph-lifecycle-recovery-decision.v1',
    lifecycleDigest: lifecycle.lifecycleDigest,
    effectNodeId: phase.effectNodeId,
    checkpoint,
    decision,
    readbackNodeId,
    nextEffectNodeId,
    requiresApproval,
    mayDispatchEffect: false,
    automaticRedispatch: false,
    lifecycleComplete,
  };
  return { ...core, decisionDigest: sha256(canonicalJson(core)) };
}
