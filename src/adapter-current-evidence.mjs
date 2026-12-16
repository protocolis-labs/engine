import { createHash } from 'node:crypto';

import {
  adapterCandidateAccountSlot,
  adapterForgeVersion,
  applicationActionAdapterForgeVersion,
  declaredAdapterForgeVersion,
} from './adapter-candidate.mjs';
import {
  adapterFalsifierVersion,
  applicationActionAdapterFalsifierVersion,
  correlationAdapterFalsifierVersion,
  validateFalsifiedAdapterCandidate,
} from './adapter-falsification.mjs';
import {
  adapterReducerVersion,
  applicationActionAdapterReducerVersion,
  correlationAdapterReducerVersion,
  declaredAdapterReducerVersion,
} from './adapter-minimization.mjs';
import {
  adapterReconciliationVersion,
  applicationActionAdapterReconciliationVersion,
  declaredAdapterReconciliationVersion,
} from './adapter-reconciliation.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  validateDeclaredPhaseLifecycle,
} from './declared-phase-lifecycle.mjs';
import {
  compileOperationGraphCandidate,
  validateOperationGraph,
} from './operation-graph.mjs';
import {
  validateOperationGraphLifecycle,
} from './operation-graph-lifecycle.mjs';
import { validateOperationGraphActionProgram } from './operation-graph-action-program.mjs';
import { recompileOperationGraphLifecycleForGraph } from './operation-graph-lifecycle-recompile.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const VERIFIER_VERSION = 'r35-current-evidence-v1';
const DECLARED_VERIFIER_VERSION = 'r43f2-declared-current-evidence-v1';
const DECLARED_CORRELATION_VERIFIER_VERSION = 'r43f2-declared-correlation-current-evidence-v1';
const ACTION_VERIFIER_VERSION = 'r43f29-action-current-evidence-v2';
const CATEGORIES = [
  'artifact_identity',
  'origin_account',
  'destination_evidence',
  'request_contract',
  'response_contract',
  'verification_policy',
];
const MISSING = { schema: 'apc-current-evidence-missing.v1' };
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function declaredLifecycle(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

function actionProgram(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-action-program.v1';
}

function correlationAwareProgram(program) {
  return declaredLifecycle(program?.lifecycle)
    && program.graph.nodes.some(node => node.response.correlation);
}

function verifierVersion(program) {
  if (actionProgram(program?.lifecycle)) return ACTION_VERIFIER_VERSION;
  if (correlationAwareProgram(program)) return DECLARED_CORRELATION_VERIFIER_VERSION;
  return declaredLifecycle(program?.lifecycle) ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION;
}

function validateLifecycle(graph, lifecycle) {
  if (actionProgram(lifecycle)) validateOperationGraphActionProgram(graph, lifecycle);
  else if (declaredLifecycle(lifecycle)) validateDeclaredPhaseLifecycle(graph, lifecycle);
  else validateOperationGraphLifecycle(graph, lifecycle);
}

export class AdapterCurrentEvidenceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterCurrentEvidenceError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function compilerVector(program) {
  const correlated = correlationAwareProgram(program);
  const declared = declaredLifecycle(program?.lifecycle);
  const action = actionProgram(program?.lifecycle);
  return {
    schema: 'apc-adapter-compiler-version-vector.v1',
    adapterForge: action
      ? applicationActionAdapterForgeVersion()
      : declared ? declaredAdapterForgeVersion() : adapterForgeVersion(),
    adapterReconciliation:
      action ? applicationActionAdapterReconciliationVersion()
        : declared ? declaredAdapterReconciliationVersion() : adapterReconciliationVersion(),
    adapterReducer: action ? applicationActionAdapterReducerVersion()
      : correlated ? correlationAdapterReducerVersion()
        : declared ? declaredAdapterReducerVersion() : adapterReducerVersion(),
    adapterFalsifier:
      action ? applicationActionAdapterFalsifierVersion()
        : correlated ? correlationAdapterFalsifierVersion() : adapterFalsifierVersion(),
    currentEvidenceVerifier: verifierVersion(program),
    operationGraphSchema: 'apc-operation-graph.v1',
    operationGraphLifecycleSchema: action
      ? 'apc-operation-graph-action-program.v1'
      : declared ? 'apc-operation-graph-declared-lifecycle.v1'
        : 'apc-operation-graph-lifecycle.v1',
  };
}

function addFact(facts, path, category, value) {
  if (facts.has(path) || !CATEGORIES.includes(category)) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_fact_invalid',
      `compatibility fact is invalid or duplicated: ${path}`,
    );
  }
  facts.set(path, { category, value: value === undefined ? MISSING : clone(value) });
}

function invocationContractSemantics(contract) {
  if (!contract) return undefined;
  return {
    schema: contract.schema,
    status: contract.status,
    argumentNames: contract.argumentNames,
    maximumUtf8BytesEach: contract.maximumUtf8BytesEach,
    constraints: contract.constraints,
  };
}

function settlementSemantics(settlement) {
  if (!settlement) return undefined;
  const common = {
    schema: settlement.schema,
    status: settlement.status,
    dispatchAuthority: settlement.dispatchAuthority,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    resourceClass: settlement.resourceClass,
  };
  if (settlement.schema === 'apc-operation-graph-status-settlement.v1') {
    return {
      ...common,
      expectedStatus: settlement.expectedStatus,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    };
  }
  if (settlement.schema === 'apc-operation-graph-correlation-settlement.v1') {
    return {
      ...common,
      cardinality: settlement.cardinality,
      correlationDigest: settlement.correlationDigest,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    };
  }
  return {
    ...common,
    identityAssertions: settlement.identityAssertions,
    stateAssertions: settlement.stateAssertions,
    outcomes: settlement.outcomes,
    evidence: settlement.evidence,
  };
}

function actionObligationsSemantics(lifecycle) {
  if (!Array.isArray(lifecycle?.obligations)) return undefined;
  return lifecycle.obligations.map(obligation => ({
    id: obligation.id,
    status: obligation.status,
    evidence: obligation.id === 'independent-settlement'
      ? settlementSemantics(lifecycle.settlements?.[0])
      : obligation.evidence,
  }));
}

function compatibilityFacts({ expectedProgram, program }) {
  const expectedGraph = expectedProgram.graph;
  const graph = program.graph;
  const expectedLifecycle = expectedProgram.lifecycle;
  const lifecycle = program.lifecycle;
  const declared = declaredLifecycle(expectedLifecycle);
  const action = actionProgram(expectedLifecycle);
  const facts = new Map();

  addFact(facts, 'graph.artifactDigest', 'artifact_identity', graph?.artifactDigest);
  addFact(facts, 'graph.origin', 'origin_account', graph?.origin);
  addFact(facts, 'graph.accountBinding.kind', 'origin_account', graph?.accountBinding?.kind);
  addFact(facts, 'graph.inputContract', 'request_contract', graph?.inputContract);
  addFact(facts, 'graph.maximumEffects', 'request_contract', graph?.maximumEffects);
  addFact(facts, 'graph.resources', 'request_contract', graph?.resources);
  addFact(facts, 'graph.result', 'request_contract', graph?.result);
  addFact(
    facts,
    'graph.nodeIds',
    'request_contract',
    Array.isArray(graph?.nodes) ? graph.nodes.map(node => node.id) : undefined,
  );

  for (const expectedNode of expectedGraph.nodes) {
    const node = graph?.nodes?.find(item => item.id === expectedNode.id);
    const prefix = `graph.nodes.${expectedNode.id}`;
    addFact(facts, `${prefix}.present`, 'request_contract', Boolean(node));
    addFact(facts, `${prefix}.role`, 'request_contract', node?.role);
    addFact(facts, `${prefix}.method`, 'destination_evidence', node?.method);
    addFact(facts, `${prefix}.urlTemplate`, 'destination_evidence', node?.urlTemplate);
    addFact(facts, `${prefix}.baseResolution`, 'destination_evidence', node?.baseResolution);
    addFact(facts, `${prefix}.destinationProof`, 'destination_evidence', node?.destinationProof);
    addFact(facts, `${prefix}.evidence`, 'destination_evidence', node?.evidence);
    addFact(facts, `${prefix}.dependencies`, 'request_contract', node?.dependencies);
    addFact(facts, `${prefix}.bindings`, 'request_contract', node?.bindings);
    addFact(facts, `${prefix}.request`, 'request_contract', node?.request);
    addFact(facts, `${prefix}.effect`, 'request_contract', node?.effect);
    addFact(
      facts,
      `${prefix}.response.representation`,
      'response_contract',
      node?.response?.representation,
    );
    addFact(
      facts,
      `${prefix}.response.successStatuses`,
      'response_contract',
      node?.response?.successStatuses,
    );
    if (expectedNode.response.correlation) {
      addFact(
        facts,
        `${prefix}.response.correlation`,
        'response_contract',
        node?.response?.correlation,
      );
    }
    for (const expectedOutput of expectedNode.response.outputs) {
      addFact(
        facts,
        `${prefix}.response.outputs.${expectedOutput.name}`,
        'response_contract',
        node?.response?.outputs?.find(output => output.name === expectedOutput.name),
      );
    }
  }

  addFact(facts, 'lifecycle.resourceClass', 'verification_policy', lifecycle?.resourceClass);
  if (declared || action) {
    addFact(facts, 'lifecycle.schema', 'verification_policy', lifecycle?.schema);
    addFact(facts, 'lifecycle.riskTier', 'verification_policy', lifecycle?.riskTier);
    if (declared) {
      addFact(
        facts,
        'lifecycle.invocationContract',
        'request_contract',
        invocationContractSemantics(lifecycle?.invocationContract),
      );
    }
    addFact(facts, 'lifecycle.recoveryPolicy', 'verification_policy', lifecycle?.recoveryPolicy);
    if (action) {
      addFact(
        facts,
        'lifecycle.obligations',
        'verification_policy',
        actionObligationsSemantics(lifecycle),
      );
    }
    addFact(
      facts,
      'lifecycle.phaseEffectNodeIds',
      'verification_policy',
      Array.isArray(lifecycle?.phases) ? lifecycle.phases.map(item => item.effectNodeId) : undefined,
    );
    for (const expectedPhase of expectedLifecycle.phases) {
      const phase = lifecycle?.phases?.find(item => item.effectNodeId === expectedPhase.effectNodeId);
      const prefix = `lifecycle.phases.${expectedPhase.effectNodeId}`;
      addFact(facts, `${prefix}.present`, 'verification_policy', Boolean(phase));
      addFact(facts, `${prefix}.role`, 'verification_policy', phase?.role);
      addFact(facts, `${prefix}.effectNodeId`, 'verification_policy', phase?.effectNodeId);
      addFact(facts, `${prefix}.readbackNodeId`, 'verification_policy', phase?.readbackNodeId);
      addFact(facts, `${prefix}.settlementSchema`, 'verification_policy', phase?.settlementSchema);
      addFact(facts, `${prefix}.guard`, 'verification_policy', phase?.guard);
    }
  } else {
    addFact(facts, 'lifecycle.beforeState', 'verification_policy', lifecycle?.beforeState);
    addFact(facts, 'lifecycle.generationGuards', 'verification_policy', lifecycle?.generationGuards);
    addFact(facts, 'lifecycle.cleanupAbsence', 'verification_policy', lifecycle?.cleanupAbsence);
  }
  addFact(
    facts,
    'lifecycle.settlementEffectNodeIds',
    'verification_policy',
    Array.isArray(lifecycle?.settlements) ? lifecycle.settlements.map(item => item.effectNodeId) : undefined,
  );
  for (const expectedSettlement of expectedLifecycle.settlements) {
    const settlement = lifecycle?.settlements?.find(item => (
      item.effectNodeId === expectedSettlement.effectNodeId
    ));
    const prefix = `lifecycle.settlements.${expectedSettlement.effectNodeId}`;
    addFact(facts, `${prefix}.present`, 'verification_policy', Boolean(settlement));
    if (declared || action) {
      addFact(facts, `${prefix}.contract`, 'verification_policy', settlementSemantics(settlement));
    } else {
      addFact(facts, `${prefix}.effectNodeId`, 'verification_policy', settlement?.effectNodeId);
      addFact(facts, `${prefix}.readbackNodeId`, 'verification_policy', settlement?.readbackNodeId);
      addFact(facts, `${prefix}.resourceClass`, 'verification_policy', settlement?.resourceClass);
      addFact(facts, `${prefix}.identityAssertions`, 'verification_policy', settlement?.identityAssertions);
      addFact(facts, `${prefix}.stateAssertions`, 'verification_policy', settlement?.stateAssertions);
      addFact(facts, `${prefix}.outcomes`, 'verification_policy', settlement?.outcomes);
      addFact(facts, `${prefix}.evidence`, 'verification_policy', settlement?.evidence);
    }
  }
  return facts;
}

function expectedAndCurrentFacts(expectedProgram, currentGraph, currentLifecycle) {
  return {
    expected: compatibilityFacts({ expectedProgram, program: expectedProgram }),
    current: compatibilityFacts({
      expectedProgram,
      program: { graph: currentGraph, lifecycle: currentLifecycle },
    }),
  };
}

function rootsForFacts(facts) {
  return Object.fromEntries(CATEGORIES.map(category => {
    const entries = [...facts]
      .filter(([, fact]) => fact.category === category)
      .map(([path, fact]) => ({ path, digest: sha256(canonicalJson(fact.value)) }))
      .sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
    return [category, sha256(canonicalJson({ category, entries }))];
  }));
}

function mismatchesForFacts(expected, current) {
  const mismatches = [];
  for (const [path, expectedFact] of expected) {
    const currentFact = current.get(path);
    if (!currentFact || currentFact.category !== expectedFact.category) {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_fact_invalid',
        `current fact topology diverged at ${path}`,
      );
    }
    const expectedDigest = sha256(canonicalJson(expectedFact.value));
    const currentDigest = sha256(canonicalJson(currentFact.value));
    if (expectedDigest !== currentDigest) {
      mismatches.push({
        schema: 'apc-adapter-current-evidence-mismatch.v1',
        category: expectedFact.category,
        path,
        expectedDigest,
        currentDigest,
      });
    }
  }
  return mismatches.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

function graphCandidate(graph, expectedGraph) {
  return {
    schema: 'apc-operation-graph-candidate.v1',
    origin: graph.origin,
    accountBinding: { kind: graph.accountBinding.kind, opaqueId: adapterCandidateAccountSlot() },
    artifactDigest: graph.artifactDigest,
    inputContract: graph.inputContract,
    maximumEffects: graph.maximumEffects,
    resources: graph.resources,
    nodes: expectedGraph.nodes.map(expectedNode => {
      const currentNode = graph.nodes.find(node => node.id === expectedNode.id);
      const { index: _index, ...candidate } = currentNode;
      return {
        ...candidate,
        response: {
          ...candidate.response,
          outputs: expectedNode.response.outputs.map(expectedOutput => (
            currentNode.response.outputs.find(output => output.name === expectedOutput.name)
          )),
        },
      };
    }),
    result: graph.result,
  };
}

function projectCurrentProgram(currentGraph, currentLifecycle, expectedProgram) {
  const graph = compileOperationGraphCandidate(graphCandidate(currentGraph, expectedProgram.graph));
  const lifecycle = recompileOperationGraphLifecycleForGraph({
    graph,
    lifecycle: currentLifecycle,
    expectedLifecycle: expectedProgram.lifecycle,
  });
  const core = { schema: 'apc-adapter-portable-program.v1', graph, lifecycle };
  return { ...core, portableProgramDigest: sha256(canonicalJson(core)) };
}

function additiveResponseOutputs(currentGraph, expectedGraph) {
  return expectedGraph.nodes
    .map(expectedNode => {
      const expectedNames = new Set(expectedNode.response.outputs.map(output => output.name));
      const current = currentGraph.nodes.find(node => node.id === expectedNode.id);
      return {
        nodeId: expectedNode.id,
        count: current?.response?.outputs
          ? current.response.outputs.filter(output => !expectedNames.has(output.name)).length
          : 0,
      };
    })
    .filter(item => item.count > 0);
}

function snapshotRecord({ expectedProgram, currentGraph, currentLifecycle, currentRoots }) {
  const vector = compilerVector(expectedProgram);
  const core = {
    schema: 'apc-adapter-current-evidence-snapshot.v1',
    currentGraphDigest: currentGraph.graphDigest,
    currentLifecycleDigest: currentLifecycle.lifecycleDigest,
    currentArtifactDigest: currentGraph.artifactDigest,
    currentOriginDigest: sha256(canonicalJson(currentGraph.origin)),
    currentAccountBindingKindDigest: sha256(canonicalJson(currentGraph.accountBinding.kind)),
    currentRoots,
    compilerVector: vector,
    compilerVectorDigest: sha256(canonicalJson(vector)),
    currentGraphIncluded: false,
    currentLifecycleIncluded: false,
    currentObservedValuesIncluded: false,
  };
  return { ...core, snapshotDigest: sha256(canonicalJson(core)) };
}

function comparisonRecord({
  expectedProgram,
  expectedRoots,
  currentRoots,
  mismatches,
  projectedProgramDigest,
  additiveOutputs,
}) {
  const correlated = correlationAwareProgram(expectedProgram);
  const declared = declaredLifecycle(expectedProgram.lifecycle);
  const action = actionProgram(expectedProgram.lifecycle);
  const retainedOutputs = expectedProgram.graph.nodes.reduce(
    (sum, node) => sum + node.response.outputs.length,
    0,
  );
  const core = {
    schema: 'apc-adapter-current-evidence-comparison.v1',
    mode: action
      ? 'exact_action_program_semantics_with_additive_response_outputs_ignored'
      : declared
      ? (correlated
          ? 'exact_declared_correlation_semantics_with_additive_response_outputs_ignored'
          : 'exact_declared_semantics_with_additive_response_outputs_ignored')
      : 'exact_retained_semantics_with_additive_response_outputs_ignored',
    expectedPortableProgramDigest: expectedProgram.portableProgramDigest,
    currentProjectedProgramDigest: projectedProgramDigest,
    expectedRoots,
    currentRoots,
    mismatches,
    matched: mismatches.length === 0,
    retainedNodes: expectedProgram.graph.nodes.length,
    retainedResponseOutputs: retainedOutputs,
    additiveCurrentResponseOutputs: additiveOutputs,
    additiveCurrentResponseOutputsIgnored: additiveOutputs.reduce((sum, item) => sum + item.count, 0),
    ...(declared ? {
      retainedResponseCorrelations: expectedProgram.graph.nodes
        .filter(node => node.response.correlation).length,
      retainedLifecyclePhases: expectedProgram.lifecycle.phases.length,
      completeCorrelationContractsCompared: true,
      completeDeclaredLifecycleCompared: true,
    } : {}),
    ...(action ? {
      retainedLifecyclePhases: expectedProgram.lifecycle.phases.length,
      completeActionProgramCompared: true,
    } : {}),
  };
  return { ...core, comparisonDigest: sha256(canonicalJson(core)) };
}

export function compareAdapterPortableProgramCurrentEvidence({
  portableProgram,
  currentGraph,
  currentLifecycle,
} = {}) {
  if (!portableProgram || portableProgram.schema !== 'apc-adapter-portable-program.v1') {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_program_invalid',
      'current-evidence comparison requires one portable adapter program',
    );
  }
  try {
    validateOperationGraph(portableProgram.graph);
    validateLifecycle(portableProgram.graph, portableProgram.lifecycle);
    validateOperationGraph(currentGraph);
    validateLifecycle(currentGraph, currentLifecycle);
  } catch (error) {
    throw new AdapterCurrentEvidenceError('adapter_current_evidence_input_invalid', error.message);
  }
  const programCore = {
    schema: portableProgram.schema,
    graph: portableProgram.graph,
    lifecycle: portableProgram.lifecycle,
  };
  if (portableProgram.portableProgramDigest !== sha256(canonicalJson(programCore))
    || portableProgram.graph.accountBinding.opaqueId !== adapterCandidateAccountSlot()
    || portableProgram.graph.dispatchAuthority !== false
    || portableProgram.lifecycle.dispatchAuthority !== false) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_program_invalid',
      'portable adapter program is stale or exceeds its authority boundary',
    );
  }
  const { expected, current } = expectedAndCurrentFacts(
    portableProgram,
    currentGraph,
    currentLifecycle,
  );
  const expectedRoots = rootsForFacts(expected);
  const currentRoots = rootsForFacts(current);
  const mismatches = mismatchesForFacts(expected, current);
  let projectedProgramDigest = null;
  if (mismatches.length === 0) {
    let projected;
    try {
      projected = projectCurrentProgram(currentGraph, currentLifecycle, portableProgram);
    } catch (error) {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_projection_invalid',
        `current retained projection did not recompile: ${error.message}`,
      );
    }
    if (projected.portableProgramDigest !== portableProgram.portableProgramDigest
      || canonicalJson(projected) !== canonicalJson(portableProgram)) {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_projection_diverged',
        'fact-equivalent current evidence did not reproduce the portable program',
      );
    }
    projectedProgramDigest = projected.portableProgramDigest;
  }
  return comparisonRecord({
    expectedProgram: portableProgram,
    expectedRoots,
    currentRoots,
    mismatches,
    projectedProgramDigest,
    additiveOutputs: additiveResponseOutputs(currentGraph, portableProgram.graph),
  });
}

function decisionRecord(matched, reasonCodes) {
  const core = {
    schema: 'apc-adapter-current-evidence-decision.v1',
    status: matched ? 'current_evidence_match' : 'invalidated',
    reasonCodes,
    mayProceedToLiveShadow: matched,
    onMismatch: matched ? null : 'recompile_from_current_evidence',
    currentEvidenceAuthority: false,
    reuseAuthority: false,
    dispatchAuthority: false,
  };
  return { ...core, decisionDigest: sha256(canonicalJson(core)) };
}

function promotionRecord(matched) {
  return {
    schema: 'apc-adapter-current-evidence-promotion-state.v1',
    status: matched ? 'current_evidence_matched_candidate' : 'invalidated_current_evidence',
    historicalReplayPassed: true,
    minimizationPassed: true,
    targetedAdversarialFalsificationPassed: true,
    currentArtifactDriftCheckPassed: matched,
    requiresLiveShadow: matched,
    requiresExplicitPromotion: true,
    mayIssueCapability: false,
    warmReuseAuthority: false,
  };
}

export function checkAdapterCurrentEvidence({ falsified, currentGraph, currentLifecycle } = {}) {
  validateFalsifiedAdapterCandidate(falsified);
  const expectedProgram = falsified.sourceMinimization.portableProgram;
  const comparison = compareAdapterPortableProgramCurrentEvidence({
    portableProgram: expectedProgram,
    currentGraph,
    currentLifecycle,
  });
  const { currentRoots, mismatches } = comparison;
  const reasonCodes = [...new Set(mismatches.map(item => item.category))].sort();
  const matched = mismatches.length === 0;
  const core = {
    schema: 'apc-adapter-current-evidence-check.v1',
    status: matched ? 'current_evidence_matched_candidate' : 'invalidated_current_evidence',
    verifierVersion: verifierVersion(expectedProgram),
    dispatchAuthority: false,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    sourceFalsification: falsified,
    currentSnapshot: snapshotRecord({
      expectedProgram,
      currentGraph,
      currentLifecycle,
      currentRoots,
    }),
    comparison,
    decision: decisionRecord(matched, reasonCodes),
    promotion: promotionRecord(matched),
  };
  const checked = { ...core, currentEvidenceCheckDigest: sha256(canonicalJson(core)) };
  validateAdapterCurrentEvidenceCheck(checked);
  return checked;
}

function validateRoots(roots, field) {
  exactKeys(roots, CATEGORIES, field);
  for (const category of CATEGORIES) requireSha256(roots[category], `${field}.${category}`);
}

export function validateAdapterCurrentEvidenceCheck(checked) {
  exactKeys(checked, [
    'comparison', 'currentEvidenceCheckDigest', 'currentSnapshot', 'decision', 'dispatchAuthority',
    'promotion', 'rawObservedValuesIncluded', 'schema', 'sourceFalsification', 'status',
    'targetRequests', 'verifierVersion',
  ], 'checked');
  if (checked.schema !== 'apc-adapter-current-evidence-check.v1'
    || !['current_evidence_matched_candidate', 'invalidated_current_evidence'].includes(checked.status)
    || checked.dispatchAuthority !== false || checked.targetRequests !== 0
    || checked.rawObservedValuesIncluded !== false) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_invalid',
      'current-evidence check header is invalid',
    );
  }
  const falsified = validateFalsifiedAdapterCandidate(checked.sourceFalsification);
  const expectedProgram = falsified.sourceMinimization.portableProgram;
  const declared = declaredLifecycle(expectedProgram.lifecycle);
  const correlated = correlationAwareProgram(expectedProgram);
  const action = actionProgram(expectedProgram.lifecycle);
  if (checked.verifierVersion !== verifierVersion(expectedProgram)) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_invalid',
      'current-evidence verifier version does not match the portable program mode',
    );
  }
  const expectedFacts = compatibilityFacts({ expectedProgram, program: expectedProgram });
  const expectedRoots = rootsForFacts(expectedFacts);

  const snapshot = checked.currentSnapshot;
  exactKeys(snapshot, [
    'compilerVector', 'compilerVectorDigest', 'currentAccountBindingKindDigest', 'currentArtifactDigest',
    'currentGraphDigest', 'currentGraphIncluded', 'currentLifecycleDigest', 'currentLifecycleIncluded',
    'currentObservedValuesIncluded', 'currentOriginDigest', 'currentRoots', 'schema', 'snapshotDigest',
  ], 'checked.currentSnapshot');
  const vector = compilerVector(expectedProgram);
  validateRoots(snapshot.currentRoots, 'checked.currentSnapshot.currentRoots');
  if (snapshot.schema !== 'apc-adapter-current-evidence-snapshot.v1'
    || [snapshot.currentGraphDigest, snapshot.currentLifecycleDigest, snapshot.currentArtifactDigest,
      snapshot.currentOriginDigest, snapshot.currentAccountBindingKindDigest,
      snapshot.compilerVectorDigest, snapshot.snapshotDigest].some(value => !SHA256_HEX.test(value ?? ''))
    || canonicalJson(snapshot.compilerVector) !== canonicalJson(vector)
    || snapshot.compilerVectorDigest !== sha256(canonicalJson(vector))
    || snapshot.currentGraphIncluded !== false || snapshot.currentLifecycleIncluded !== false
    || snapshot.currentObservedValuesIncluded !== false) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_snapshot_invalid',
      'current-evidence snapshot is invalid',
    );
  }
  const snapshotCore = { ...snapshot };
  delete snapshotCore.snapshotDigest;
  if (sha256(canonicalJson(snapshotCore)) !== snapshot.snapshotDigest) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_snapshot_invalid',
      'current-evidence snapshot digest is invalid',
    );
  }

  const comparison = checked.comparison;
  exactKeys(comparison, [
    'additiveCurrentResponseOutputs', 'additiveCurrentResponseOutputsIgnored', 'comparisonDigest',
    'currentProjectedProgramDigest', 'currentRoots', 'expectedPortableProgramDigest', 'expectedRoots',
    'matched', 'mismatches', 'mode', 'retainedNodes', 'retainedResponseOutputs', 'schema',
    ...(declared ? [
      'completeCorrelationContractsCompared', 'completeDeclaredLifecycleCompared',
      'retainedLifecyclePhases', 'retainedResponseCorrelations',
    ] : []),
    ...(action ? ['completeActionProgramCompared', 'retainedLifecyclePhases'] : []),
  ], 'checked.comparison');
  validateRoots(comparison.expectedRoots, 'checked.comparison.expectedRoots');
  validateRoots(comparison.currentRoots, 'checked.comparison.currentRoots');
  const retainedOutputs = expectedProgram.graph.nodes.reduce(
    (sum, node) => sum + node.response.outputs.length,
    0,
  );
  const expectedMode = action
    ? 'exact_action_program_semantics_with_additive_response_outputs_ignored'
    : declared
    ? (correlated
        ? 'exact_declared_correlation_semantics_with_additive_response_outputs_ignored'
        : 'exact_declared_semantics_with_additive_response_outputs_ignored')
    : 'exact_retained_semantics_with_additive_response_outputs_ignored';
  if (comparison.schema !== 'apc-adapter-current-evidence-comparison.v1'
    || comparison.mode !== expectedMode
    || comparison.expectedPortableProgramDigest !== expectedProgram.portableProgramDigest
    || canonicalJson(comparison.expectedRoots) !== canonicalJson(expectedRoots)
    || canonicalJson(comparison.currentRoots) !== canonicalJson(snapshot.currentRoots)
    || comparison.retainedNodes !== expectedProgram.graph.nodes.length
    || comparison.retainedResponseOutputs !== retainedOutputs
    || !Array.isArray(comparison.mismatches)
    || comparison.matched !== (comparison.mismatches.length === 0)
    || !Array.isArray(comparison.additiveCurrentResponseOutputs)
    || comparison.additiveCurrentResponseOutputsIgnored
      !== comparison.additiveCurrentResponseOutputs.reduce((sum, item) => sum + item.count, 0)
    || (declared && (
      comparison.retainedResponseCorrelations !== expectedProgram.graph.nodes
        .filter(node => node.response.correlation).length
      || comparison.retainedLifecyclePhases !== expectedProgram.lifecycle.phases.length
      || comparison.completeCorrelationContractsCompared !== true
      || comparison.completeDeclaredLifecycleCompared !== true
    ))
    || (action && (comparison.retainedLifecyclePhases !== expectedProgram.lifecycle.phases.length
      || comparison.completeActionProgramCompared !== true))) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_comparison_invalid',
      'current-evidence comparison is invalid',
    );
  }
  const expectedNodeIds = new Set(expectedProgram.graph.nodes.map(node => node.id));
  const additiveNodeIds = [];
  for (const [index, item] of comparison.additiveCurrentResponseOutputs.entries()) {
    exactKeys(item, ['count', 'nodeId'], `checked.comparison.additiveCurrentResponseOutputs[${index}]`);
    if (!expectedNodeIds.has(item.nodeId) || !Number.isInteger(item.count) || item.count < 1
      || additiveNodeIds.includes(item.nodeId)) {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_comparison_invalid',
        'additive response-output summary is invalid',
      );
    }
    additiveNodeIds.push(item.nodeId);
  }
  const mismatchPaths = [];
  for (const [index, mismatch] of comparison.mismatches.entries()) {
    exactKeys(mismatch, [
      'category', 'currentDigest', 'expectedDigest', 'path', 'schema',
    ], `checked.comparison.mismatches[${index}]`);
    const fact = expectedFacts.get(mismatch.path);
    if (mismatch.schema !== 'apc-adapter-current-evidence-mismatch.v1'
      || !fact || fact.category !== mismatch.category
      || mismatch.expectedDigest !== sha256(canonicalJson(fact.value))
      || !SHA256_HEX.test(mismatch.currentDigest ?? '')
      || mismatch.currentDigest === mismatch.expectedDigest
      || mismatchPaths.includes(mismatch.path)) {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_mismatch_invalid',
        `current-evidence mismatch ${index} is invalid`,
      );
    }
    mismatchPaths.push(mismatch.path);
  }
  if (canonicalJson(comparison.mismatches)
    !== canonicalJson([...comparison.mismatches].sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right))))) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_mismatch_invalid',
      'current-evidence mismatches are not canonical',
    );
  }
  const differingRootCategories = CATEGORIES
    .filter(category => comparison.expectedRoots[category] !== comparison.currentRoots[category]);
  const mismatchCategories = [...new Set(comparison.mismatches.map(item => item.category))].sort();
  if (canonicalJson(differingRootCategories.sort()) !== canonicalJson(mismatchCategories)) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_comparison_invalid',
      'mismatch paths and family roots disagree',
    );
  }
  if (comparison.matched) {
    if (comparison.currentProjectedProgramDigest !== expectedProgram.portableProgramDigest
      || checked.status !== 'current_evidence_matched_candidate') {
      throw new AdapterCurrentEvidenceError(
        'adapter_current_evidence_comparison_invalid',
        'matched evidence does not reproduce the portable program',
      );
    }
  } else if (comparison.currentProjectedProgramDigest !== null
    || checked.status !== 'invalidated_current_evidence') {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_comparison_invalid',
      'invalidated evidence claims a projected program match',
    );
  }
  const comparisonCore = { ...comparison };
  delete comparisonCore.comparisonDigest;
  requireSha256(comparison.comparisonDigest, 'checked.comparison.comparisonDigest');
  if (sha256(canonicalJson(comparisonCore)) !== comparison.comparisonDigest) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_comparison_invalid',
      'current-evidence comparison digest is invalid',
    );
  }

  const expectedDecision = decisionRecord(comparison.matched, mismatchCategories);
  if (canonicalJson(checked.decision) !== canonicalJson(expectedDecision)) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_decision_invalid',
      'current-evidence decision is invalid',
    );
  }
  if (canonicalJson(checked.promotion) !== canonicalJson(promotionRecord(comparison.matched))) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_promotion_invalid',
      'current-evidence promotion boundary is invalid',
    );
  }
  requireSha256(checked.currentEvidenceCheckDigest, 'checked.currentEvidenceCheckDigest');
  const core = clone(checked);
  delete core.currentEvidenceCheckDigest;
  if (sha256(canonicalJson(core)) !== checked.currentEvidenceCheckDigest) {
    throw new AdapterCurrentEvidenceError(
      'adapter_current_evidence_digest_invalid',
      'current-evidence check digest is invalid',
    );
  }
  canonicalJson(checked, { maxBytes: 24 * 1024 * 1024 });
  return checked;
}

export const adapterCurrentEvidenceVerifierVersion = () => VERIFIER_VERSION;
export const declaredAdapterCurrentEvidenceVerifierVersion = () => DECLARED_VERIFIER_VERSION;
export const declaredCorrelationAdapterCurrentEvidenceVerifierVersion = () => (
  DECLARED_CORRELATION_VERIFIER_VERSION
);
export const applicationActionAdapterCurrentEvidenceVerifierVersion = () => ACTION_VERIFIER_VERSION;
