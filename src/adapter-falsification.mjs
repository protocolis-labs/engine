import { createHash } from 'node:crypto';

import {
  minimizeEvidenceBackedApplicationActionAdapter,
  minimizeEvidenceBackedAdapter,
  validateMinimizedAdapterCandidate,
} from './adapter-minimization.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import {
  materializeOperationGraphNode,
  validateOperationGraph,
} from './operation-graph.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';
import { validateOperationGraphLifecycleRunRecord } from './operation-graph-lifecycle-run.mjs';
import {
  evaluateOperationGraphActionPrecondition,
  materializeOperationGraphActionEffectRequest,
  validateOperationGraphActionProgram,
} from './operation-graph-action-program.mjs';
import { evaluateOperationGraphSettlementFromProjections } from './operation-graph-settlement.mjs';
import {
  evaluateResponseCorrelation,
  validateResponseCorrelation,
} from './response-correlation.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const FALSIFIER_VERSION = 'r34-targeted-falsifier-v1';
const CORRELATION_FALSIFIER_VERSION = 'r43f1-correlation-targeted-falsifier-v1';
const ACTION_FALSIFIER_VERSION = 'r43f27-action-targeted-falsifier-v1';
const CORRELATION_MUTATION_CLASSES = [
  'zero_match',
  'duplicate_match',
  'incomplete_page',
  'oversized_page',
  'selector_tamper',
  'total_pointer_tamper',
  'cardinality_tamper',
];
const EFFECT_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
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

function correlationAware(minimized) {
  return declaredLifecycle(minimized?.portableProgram?.lifecycle)
    && minimized.portableProgram.graph.nodes.some(node => node.response.correlation);
}

function falsifierVersion(minimized) {
  if (actionProgram(minimized?.portableProgram?.lifecycle)) return ACTION_FALSIFIER_VERSION;
  return correlationAware(minimized) ? CORRELATION_FALSIFIER_VERSION : FALSIFIER_VERSION;
}

function validateLifecycle(graph, lifecycle) {
  if (actionProgram(lifecycle)) validateOperationGraphActionProgram(graph, lifecycle);
  else if (declaredLifecycle(lifecycle)) validateDeclaredPhaseLifecycle(graph, lifecycle);
  else validateOperationGraphLifecycle(graph, lifecycle);
}

export class AdapterFalsificationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterFalsificationError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterFalsificationError(
      'adapter_falsification_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterFalsificationError(
      'adapter_falsification_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function jsonType(value) {
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return typeof value;
  }
  throw new AdapterFalsificationError(
    'adapter_falsification_scalar_invalid',
    'targeted mutants require one JSON scalar',
  );
}

function mutateScalar(value) {
  const originalJsonType = jsonType(value);
  if (originalJsonType === 'string') {
    return {
      originalJsonType,
      mutationStrategy: 'replace_with_different_bounded_string',
      value: value === 'a' ? 'b' : 'a',
    };
  }
  if (originalJsonType === 'number') {
    return {
      originalJsonType,
      mutationStrategy: 'replace_with_different_finite_number',
      value: Object.is(value, 0) ? 1 : 0,
    };
  }
  if (originalJsonType === 'boolean') {
    return { originalJsonType, mutationStrategy: 'invert_boolean', value: !value };
  }
  return { originalJsonType, mutationStrategy: 'replace_null_with_false', value: false };
}

const evidenceRunId = run => run.row.runId ?? run.row.jobId;

function projectedArguments(graph, values) {
  return Object.fromEntries(graph.inputContract.names.map(name => [name, values[name]]));
}

function narrowedProjection(graph, sourceRecord) {
  const node = graph.nodes.find(item => item.id === sourceRecord?.projection?.nodeId);
  if (!node) {
    throw new AdapterFalsificationError(
      'adapter_falsification_projection_invalid',
      'source projection node is absent from the minimized graph',
    );
  }
  const values = {};
  for (const output of node.response.outputs) {
    if (!Object.hasOwn(sourceRecord.projection.values, output.name)) {
      throw new AdapterFalsificationError(
        'adapter_falsification_projection_invalid',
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

function walkResponseReferences(value, location, references) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  if (value.kind === 'response') {
    references.push({ nodeId: value.nodeId, selector: value.selector, location });
    return;
  }
  if (value.kind === 'encode') {
    walkResponseReferences(value.input, `${location}.encode`, references);
    return;
  }
  if (value.kind === 'concat') {
    value.parts.forEach((part, index) => walkResponseReferences(part, `${location}.parts[${index}]`, references));
    return;
  }
  if (value.kind === 'object') {
    value.fields.forEach(field => walkResponseReferences(field.value, `${location}.${field.key}`, references));
    return;
  }
  if (value.kind === 'array') {
    value.items.forEach((item, index) => walkResponseReferences(item, `${location}[${index}]`, references));
  }
}

function requestTargets(graph, lifecycle) {
  const targets = graph.nodes.filter(node => EFFECT_ROLES.has(node.role));
  if (declaredLifecycle(lifecycle)) {
    for (const phase of lifecycle.phases) {
      const guard = graph.nodes.find(node => node.id === phase.guard.nodeId);
      if (guard && !targets.some(node => node.id === guard.id)) targets.push(guard);
    }
  }
  return targets.sort((left, right) => left.index - right.index);
}

function requestDependencies(graph, lifecycle) {
  const grouped = new Map();
  for (const target of requestTargets(graph, lifecycle)) {
    const references = [];
    for (const binding of target.bindings) {
      walkResponseReferences(binding.value, `url_binding:${binding.placeholder}`, references);
    }
    for (const name of Object.keys(target.request.headers).sort()) {
      walkResponseReferences(target.request.headers[name], `header:${name}`, references);
    }
    if (target.request.body !== null) walkResponseReferences(target.request.body, 'body', references);
    for (const reference of references) {
      const key = canonicalJson({ targetNodeId: target.id, sourceNodeId: reference.nodeId, selector: reference.selector });
      const existing = grouped.get(key) ?? {
        targetNodeId: target.id,
        sourceNodeId: reference.nodeId,
        selector: reference.selector,
        locations: [],
      };
      existing.locations.push(reference.location);
      grouped.set(key, existing);
    }
  }
  return [...grouped.values()]
    .map(item => ({ ...item, locations: [...new Set(item.locations)].sort() }))
    .sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

function outputForSelector(graph, nodeId, selector) {
  const outputs = graph.nodes.find(node => node.id === nodeId)?.response.outputs
    .filter(output => output.selector === selector) ?? [];
  if (outputs.length !== 1) {
    throw new AdapterFalsificationError(
      'adapter_falsification_dependency_invalid',
      `request dependency ${nodeId} ${selector} lacks one exact retained output`,
    );
  }
  return outputs[0];
}

function requestTargetDescriptor(lifecycle, nodeId) {
  const phases = lifecyclePhases(lifecycle);
  const effectIndex = phases.findIndex(phase => phase.effectNodeId === nodeId);
  if (effectIndex >= 0) return { phaseIndex: effectIndex, kind: 'effect' };
  if (declaredLifecycle(lifecycle)) {
    const guardIndex = phases.findIndex(phase => phase.guard.nodeId === nodeId);
    if (guardIndex >= 0) return { phaseIndex: guardIndex, kind: 'guard' };
  }
  throw new AdapterFalsificationError(
    'adapter_falsification_dependency_invalid',
    `request target ${nodeId} is not a lifecycle effect or declared guard`,
  );
}

function sourceProjectionDescriptor(lifecycle, nodeId) {
  const phases = lifecyclePhases(lifecycle);
  const readbackIndex = phases.findIndex(phase => phase.readbackNodeId === nodeId);
  if (readbackIndex >= 0) return { phaseIndex: readbackIndex, kind: 'readback' };
  if (declaredLifecycle(lifecycle)) {
    const guardIndex = phases.findIndex(phase => phase.guard.nodeId === nodeId);
    if (guardIndex >= 0 && phases[guardIndex].guard.kind !== 'precondition_status') {
      return { phaseIndex: guardIndex, kind: 'guard' };
    }
  }
  throw new AdapterFalsificationError(
    'adapter_falsification_dependency_invalid',
    `response source ${nodeId} is not a lifecycle readback or owned-state guard`,
  );
}

function loadEvidenceRun({ journal, minimized, evidenceIndex }) {
  const evidence = minimized.sourceReconciliation.evidenceCandidates[evidenceIndex];
  const replay = minimized.replays[evidenceIndex];
  const graph = minimized.portableProgram.graph;
  const lifecycle = minimized.portableProgram.lifecycle;
  if (actionProgram(lifecycle)) {
    const row = journal.readJob(evidence.source.runId);
    const payload = journal.readGraphJobRecovery(evidence.source.runId)?.payload;
    const sourceGraph = payload?.capability?.body?.operationGraph;
    const source = row?.publicState?.verifiedResponseProjection;
    if (!row || row.jobId !== replay.runId || row.phase !== 'verified'
      || payload?.schema !== 'apc-operation-graph-action-recovery.v1'
      || sourceGraph?.graphDigest !== evidence.source.graphDigest
      || sourceGraph?.artifactDigest !== evidence.source.artifactDigest
      || !source) {
      throw new AdapterFalsificationError(
        'adapter_falsification_source_detached',
        'action evidence job is detached from the minimized adapter',
      );
    }
    const projection = narrowedProjection(graph, source);
    return {
      evidence,
      replay,
      row,
      payload,
      arguments: projectedArguments(graph, payload.typedArguments),
      projections: new Map([[projection.projection.nodeId, projection]]),
      projectionDigests: new Map([[
        projection.projection.nodeId,
        replay.phases[0].narrowedProjectionDigest,
      ]]),
    };
  }
  const row = journal.readLifecycleRun(evidence.source.runId);
  let payload;
  try {
    payload = validateOperationGraphLifecycleRunRecord(row);
  } catch (error) {
    throw new AdapterFalsificationError('adapter_falsification_run_invalid', error.message);
  }
  if (row.runId !== replay.runId || payload.graph.graphDigest !== evidence.source.graphDigest
    || payload.lifecycle.lifecycleDigest !== evidence.source.lifecycleDigest) {
    throw new AdapterFalsificationError(
      'adapter_falsification_source_detached',
      'R34 evidence run is detached from the minimized adapter',
    );
  }
  const projections = new Map();
  const projectionDigests = new Map();
  for (const source of payload.verifiedResponseProjections) {
    const projection = narrowedProjection(graph, source);
    projections.set(projection.projection.nodeId, projection);
    const descriptor = sourceProjectionDescriptor(lifecycle, projection.projection.nodeId);
    projectionDigests.set(
      projection.projection.nodeId,
      replay.phases[descriptor.phaseIndex].narrowedProjectionDigest,
    );
  }
  if (declaredLifecycle(lifecycle)) {
    for (const [phaseIndex, phase] of lifecycle.phases.entries()) {
      if (phase.guard.kind === 'precondition_status') continue;
      const edge = payload.settledEdges[phaseIndex];
      const records = journal.readGraphJobRecovery?.(edge.childJobId)
        ?.payload?.verifiedResponseProjections?.filter(
          item => item?.projection?.nodeId === phase.guard.nodeId,
        ) ?? [];
      if (records.length !== 1) {
        throw new AdapterFalsificationError(
          'adapter_falsification_projection_invalid',
          `declared guard ${phase.guard.nodeId} lacks one durable projection`,
        );
      }
      const projection = narrowedProjection(graph, records[0]);
      projections.set(projection.projection.nodeId, projection);
      projectionDigests.set(
        projection.projection.nodeId,
        replay.phases[phaseIndex].guardProjectionDigest,
      );
    }
  }
  return {
    evidence,
    replay,
    row,
    payload,
    arguments: projectedArguments(graph, payload.typedArguments),
    projections,
    projectionDigests,
  };
}

function pointerParts(pointer) {
  return pointer.slice(1).split('/').map(part => part.replaceAll('~1', '/').replaceAll('~0', '~'));
}

function setPath(target, parts, value, { overwrite = false } = {}) {
  let current = target;
  for (const part of parts.slice(0, -1)) {
    if (!Object.hasOwn(current, part)) current[part] = {};
    if (!current[part] || typeof current[part] !== 'object' || Array.isArray(current[part])) {
      throw new AdapterFalsificationError(
        'adapter_falsification_correlation_fixture_invalid',
        'correlation fixture paths overlap incompatibly',
      );
    }
    current = current[part];
  }
  const leaf = parts.at(-1);
  if (!overwrite && Object.hasOwn(current, leaf) && canonicalJson(current[leaf]) !== canonicalJson(value)) {
    throw new AdapterFalsificationError(
      'adapter_falsification_correlation_fixture_invalid',
      'correlation fixture fields require conflicting values',
    );
  }
  current[leaf] = clone(value);
}

function expectedCorrelationValue(expected, args) {
  return expected.kind === 'argument' ? args[expected.name] : expected.value;
}

function minimalCorrelationFixture(correlation, args, projection) {
  const item = {};
  for (const predicate of correlation.predicates) {
    setPath(item, pointerParts(predicate.itemPointer), expectedCorrelationValue(predicate.expected, args));
  }
  for (const output of correlation.projections) {
    if (!Object.hasOwn(projection.projection.values, output.name)) {
      throw new AdapterFalsificationError(
        'adapter_falsification_projection_invalid',
        `correlation projection ${output.name} is absent from durable evidence`,
      );
    }
    setPath(item, pointerParts(output.itemPointer), projection.projection.values[output.name]);
  }
  const body = {};
  const exactZero = correlation.cardinality === 'exactly_zero';
  setPath(body, correlation.collection.memberPath, exactZero ? [] : [item]);
  if (Object.hasOwn(correlation.collection, 'totalPointer')) {
    setPath(body, pointerParts(correlation.collection.totalPointer), exactZero ? 0 : 1);
  } else {
    setPath(
      body,
      pointerParts(correlation.collection.completeness.pointer),
      correlation.collection.completeness.value,
    );
  }
  return { body, item };
}

function correlationMutantsForRun({ minimized, run }) {
  const mutants = [];
  const graph = minimized.portableProgram.graph;
  for (const node of graph.nodes.filter(item => item.response.correlation)) {
    const correlation = node.response.correlation;
    const projection = run.projections.get(node.id);
    if (!projection) {
      throw new AdapterFalsificationError(
        'adapter_falsification_projection_invalid',
        `correlation node ${node.id} lacks durable projection evidence`,
      );
    }
    const { body, item } = minimalCorrelationFixture(correlation, run.arguments, projection);
    let baseline;
    try {
      baseline = evaluateResponseCorrelation({
        correlation,
        arguments: run.arguments,
        responseBody: body,
      });
    } catch (error) {
      throw new AdapterFalsificationError(
        'adapter_falsification_correlation_baseline_invalid',
        `correlation baseline failed for ${node.id}: ${error.message}`,
      );
    }
    if (canonicalJson(baseline.virtualBody.__apc_correlation)
      !== canonicalJson(projection.projection.values)) {
      throw new AdapterFalsificationError(
        'adapter_falsification_correlation_baseline_invalid',
        `correlation baseline diverged from durable projection for ${node.id}`,
      );
    }
    if (correlation.cardinality === 'exactly_one' && correlation.collection.maximumItems < 2) {
      throw new AdapterFalsificationError(
        'adapter_falsification_correlation_budget_too_small',
        'exact duplicate and incomplete-page proof requires a correlation budget of at least two items',
      );
    }
    const setCollection = (value, items) => {
      setPath(value, correlation.collection.memberPath, items, { overwrite: true });
      if (Object.hasOwn(correlation.collection, 'totalPointer')) {
        setPath(value, pointerParts(correlation.collection.totalPointer), items.length, { overwrite: true });
      }
      return value;
    };
    const setIncomplete = value => {
      if (Object.hasOwn(correlation.collection, 'totalPointer')) {
        setPath(
          value,
          pointerParts(correlation.collection.totalPointer),
          correlation.collection.maximumItems,
          { overwrite: true },
        );
      } else {
        setPath(
          value,
          pointerParts(correlation.collection.completeness.pointer),
          !correlation.collection.completeness.value,
          { overwrite: true },
        );
      }
      return value;
    };
    const exactZero = correlation.cardinality === 'exactly_zero';
    const runtimeCases = [
      {
        mutationClass: 'zero_match',
        expectedErrorCode: 'response_correlation_cardinality_unproved',
        body: (() => {
          const value = clone(body);
          return setCollection(value, exactZero ? [item] : []);
        })(),
      },
      {
        mutationClass: 'duplicate_match',
        expectedErrorCode: exactZero && correlation.collection.maximumItems < 2
          ? 'response_correlation_collection_budget_exceeded'
          : 'response_correlation_cardinality_unproved',
        body: (() => {
          const value = clone(body);
          return setCollection(value, [item, item]);
        })(),
      },
      {
        mutationClass: 'incomplete_page',
        expectedErrorCode: 'response_correlation_collection_incomplete',
        body: setIncomplete(clone(body)),
      },
      {
        mutationClass: 'oversized_page',
        expectedErrorCode: 'response_correlation_collection_budget_exceeded',
        body: (() => {
          const value = clone(body);
          const items = Array.from({ length: correlation.collection.maximumItems + 1 }, () => clone(item));
          return setCollection(value, items);
        })(),
      },
    ];
    for (const testCase of runtimeCases) {
      let observedErrorCode = null;
      try {
        evaluateResponseCorrelation({
          correlation,
          arguments: run.arguments,
          responseBody: testCase.body,
        });
      } catch (error) {
        observedErrorCode = error.code ?? null;
      }
      if (observedErrorCode !== testCase.expectedErrorCode) {
        throw new AdapterFalsificationError(
          'adapter_falsification_correlation_mutant_survived',
          `${node.id} ${testCase.mutationClass} produced ${observedErrorCode ?? 'no refusal'}`,
        );
      }
      const core = {
        schema: 'apc-adapter-correlation-mutant.v1',
        runId: evidenceRunId(run),
        nodeId: node.id,
        correlationDigest: correlation.correlationDigest,
        sourceProjectionDigest: run.projectionDigests.get(node.id),
        mutationClass: testCase.mutationClass,
        proofMode: 'in_memory_runtime_evaluation',
        expectedErrorCode: testCase.expectedErrorCode,
        observedErrorCode,
        killed: true,
        dispatchAuthority: false,
      };
      mutants.push({ ...core, mutantDigest: sha256(canonicalJson(core)) });
    }
    const structuralCases = [
      {
        mutationClass: 'selector_tamper',
        expectedErrorCode: 'response_correlation_selector_subset_refused',
        mutate: value => { value.collection.selector += '.__apc_tamper'; },
      },
      {
        mutationClass: 'total_pointer_tamper',
        expectedErrorCode: 'response_correlation_digest_mismatch',
        mutate: value => {
          if (Object.hasOwn(value.collection, 'totalPointer')) {
            value.collection.totalPointer += '/__apc_tamper';
          } else {
            value.collection.completeness.pointer += '/__apc_tamper';
          }
        },
      },
      {
        mutationClass: 'cardinality_tamper',
        expectedErrorCode: 'response_correlation_invalid',
        mutate: value => { value.cardinality = 'at_least_one'; },
      },
    ];
    for (const testCase of structuralCases) {
      const tampered = clone(correlation);
      testCase.mutate(tampered);
      let observedErrorCode = null;
      try {
        validateResponseCorrelation(tampered, { argumentNames: graph.inputContract.names });
      } catch (error) {
        observedErrorCode = error.code ?? null;
      }
      if (observedErrorCode !== testCase.expectedErrorCode) {
        throw new AdapterFalsificationError(
          'adapter_falsification_correlation_mutant_survived',
          `${node.id} ${testCase.mutationClass} produced ${observedErrorCode ?? 'no refusal'}`,
        );
      }
      const core = {
        schema: 'apc-adapter-correlation-mutant.v1',
        runId: evidenceRunId(run),
        nodeId: node.id,
        correlationDigest: correlation.correlationDigest,
        sourceProjectionDigest: run.projectionDigests.get(node.id),
        mutationClass: testCase.mutationClass,
        proofMode: 'compiled_contract_validation',
        expectedErrorCode: testCase.expectedErrorCode,
        observedErrorCode,
        killed: true,
        dispatchAuthority: false,
      };
      mutants.push({ ...core, mutantDigest: sha256(canonicalJson(core)) });
    }
  }
  return mutants;
}

function assertionMutantsForRun({ minimized, run }) {
  const { graph, lifecycle } = minimized.portableProgram;
  const mutants = [];
  for (const [phaseIndex, phase] of lifecyclePhases(lifecycle).entries()) {
    const settlement = lifecycle.settlements.find(item => item.effectNodeId === phase.effectNodeId);
    if (settlement.schema === 'apc-operation-graph-status-settlement.v1'
      || settlement.schema === 'apc-operation-graph-correlation-settlement.v1') continue;
    const originalProjections = new Map(
      [...run.projections].filter(([nodeId]) => (
        sourceProjectionDescriptor(lifecycle, nodeId).phaseIndex <= phaseIndex
      )),
    );
    const original = evaluateOperationGraphSettlementFromProjections({
      graph,
      settlement,
      arguments: run.arguments,
      verifiedResponseProjections: originalProjections,
    });
    if (original.outcome !== 'effect' || original.assertions.some(assertion => assertion.passed !== true)) {
      throw new AdapterFalsificationError(
        'adapter_falsification_baseline_invalid',
        `baseline settlement ${phaseIndex} is not an effect`,
      );
    }
    const families = [
      ['identity', settlement.identityAssertions],
      ['state', settlement.stateAssertions],
    ];
    for (const [assertionKind, assertions] of families) {
      for (const [assertionIndex, assertion] of assertions.entries()) {
        if (assertion.comparator === 'correlation_unique') continue;
        const projections = new Map([...originalProjections].map(([key, value]) => [key, clone(value)]));
        const projection = projections.get(assertion.observed.nodeId);
        const originalValue = projection?.projection?.values?.[assertion.observed.output];
        if (originalValue === undefined) {
          throw new AdapterFalsificationError(
            'adapter_falsification_projection_invalid',
            `observed output ${assertion.observed.nodeId}.${assertion.observed.output} is missing`,
          );
        }
        const mutation = mutateScalar(originalValue);
        projection.projection.values[assertion.observed.output] = mutation.value;
        const evaluation = evaluateOperationGraphSettlementFromProjections({
          graph,
          settlement,
          arguments: run.arguments,
          verifiedResponseProjections: projections,
        });
        const targeted = evaluation.assertions.find(item => (
          item.kind === assertionKind && item.index === assertionIndex
        ));
        const untargetedPreserved = evaluation.assertions.every(item => (
          item === targeted || item.passed === true
        ));
        if (evaluation.outcome !== 'unknown' || targeted?.passed !== false || !untargetedPreserved
          || evaluation.dispatchAuthority !== false) {
          throw new AdapterFalsificationError(
            'adapter_falsification_assertion_survived',
            `assertion mutant survived at ${phase.effectNodeId} ${assertionKind}[${assertionIndex}]`,
          );
        }
        const core = {
          schema: 'apc-adapter-assertion-mutant.v1',
          runId: evidenceRunId(run),
          phaseIndex,
          effectRole: phase.role,
          settlementDigest: settlement.settlementDigest,
          assertionKind,
          assertionIndex,
          observedNodeId: assertion.observed.nodeId,
          observedOutput: assertion.observed.output,
          sourceProjectionDigest: run.projectionDigests.get(assertion.observed.nodeId),
          originalJsonType: mutation.originalJsonType,
          mutationStrategy: mutation.mutationStrategy,
          outcome: 'unknown',
          targetedAssertionRejected: true,
          untargetedAssertionsPreserved: true,
          dispatchAuthority: false,
          evaluationDigest: evaluation.evaluationDigest,
        };
        mutants.push({ ...core, mutantDigest: sha256(canonicalJson(core)) });
      }
    }
  }
  return mutants;
}

function requestDependencyMutantsForRun({ journal, minimized, run, dependencies }) {
  const { graph, lifecycle } = minimized.portableProgram;
  const correlated = correlationAware(minimized);
  const mutants = [];
  for (const dependency of dependencies) {
    const target = requestTargetDescriptor(lifecycle, dependency.targetNodeId);
    const source = sourceProjectionDescriptor(lifecycle, dependency.sourceNodeId);
    const targetPhaseIndex = target.phaseIndex;
    const sourcePhaseIndex = source.phaseIndex;
    if (sourcePhaseIndex > targetPhaseIndex
      || (sourcePhaseIndex === targetPhaseIndex
        && !(source.kind === 'guard' && target.kind === 'effect'))) {
      throw new AdapterFalsificationError(
        'adapter_falsification_dependency_invalid',
        'request dependency is not an available predecessor projection',
      );
    }
    const requiredProjections = new Map(
      [...run.projections].filter(([nodeId]) => {
        const descriptor = sourceProjectionDescriptor(lifecycle, nodeId);
        return descriptor.phaseIndex < targetPhaseIndex
          || (descriptor.phaseIndex === targetPhaseIndex
            && descriptor.kind === 'guard' && target.kind === 'effect');
      }),
    );
    const original = materializeOperationGraphNode(graph, {
      nodeId: dependency.targetNodeId,
      arguments: run.arguments,
      verifiedResponseProjections: requiredProjections,
    });
    const edge = run.payload.settledEdges[targetPhaseIndex];
    const child = journal.readJob(edge.childJobId);
    const durableRequestDigest = target.kind === 'effect'
      ? child?.publicState?.requestDigest
      : child?.publicState?.beforeReadback?.requestDigest;
    const replayRequestDigest = target.kind === 'effect'
      ? run.replay.phases[targetPhaseIndex].effectRequestDigest
      : run.replay.phases[targetPhaseIndex].guardRequestDigest;
    if (original.requestDigest !== durableRequestDigest
      || original.requestDigest !== replayRequestDigest) {
      throw new AdapterFalsificationError(
        'adapter_falsification_request_mismatch',
        `baseline request diverged at ${dependency.targetNodeId}`,
      );
    }
    const projections = new Map([...requiredProjections].map(([key, value]) => [key, clone(value)]));
    const projection = projections.get(dependency.sourceNodeId);
    const output = outputForSelector(graph, dependency.sourceNodeId, dependency.selector);
    const mutation = mutateScalar(projection.projection.values[output.name]);
    projection.projection.values[output.name] = mutation.value;
    const changed = materializeOperationGraphNode(graph, {
      nodeId: dependency.targetNodeId,
      arguments: run.arguments,
      verifiedResponseProjections: projections,
    });
    if (changed.requestDigest === original.requestDigest || changed.dispatchAuthority !== false) {
      throw new AdapterFalsificationError(
        'adapter_falsification_dependency_survived',
        `request dependency mutant survived at ${dependency.targetNodeId}`,
      );
    }
    const core = {
      schema: 'apc-adapter-request-dependency-mutant.v1',
      runId: evidenceRunId(run),
      targetPhaseIndex,
      effectRole: lifecyclePhases(lifecycle)[targetPhaseIndex].role,
      targetNodeId: dependency.targetNodeId,
      sourceNodeId: dependency.sourceNodeId,
      selector: dependency.selector,
      locations: dependency.locations,
      sourceProjectionDigest: run.projectionDigests.get(dependency.sourceNodeId),
      originalJsonType: mutation.originalJsonType,
      mutationStrategy: mutation.mutationStrategy,
      originalRequestDigest: original.requestDigest,
      mutantRequestDigest: changed.requestDigest,
      requestChanged: true,
      dispatchAuthority: false,
      ...(correlated ? {
        targetRequestKind: target.kind,
        sourceProjectionKind: source.kind,
      } : {}),
    };
    mutants.push({ ...core, mutantDigest: sha256(canonicalJson(core)) });
  }
  return mutants;
}

function actionArgumentMutantsForRun({ minimized, run }) {
  const { graph, lifecycle } = minimized.portableProgram;
  const phase = lifecycle.phases[0];
  const settlement = lifecycle.settlements[0];
  const baselineEffect = materializeOperationGraphActionEffectRequest({
    graph,
    phase,
    typedArguments: run.arguments,
    idempotencyIdentity: run.payload.idempotencyIdentity,
  });
  const baselineReadback = materializeOperationGraphNode(graph, {
    nodeId: phase.readbackNodeId,
    arguments: run.arguments,
  });
  const baselineEvaluation = evaluateOperationGraphSettlementFromProjections({
    graph,
    settlement,
    arguments: run.arguments,
    verifiedResponseProjections: run.projections,
  });
  if (baselineEffect.requestDigest !== run.replay.phases[0].effectRequestDigest
    || baselineReadback.requestDigest !== run.replay.phases[0].readbackRequestDigest
    || baselineEvaluation.outcome !== 'effect') {
    throw new AdapterFalsificationError(
      'adapter_falsification_baseline_invalid',
      'action argument baseline is detached from minimized replay evidence',
    );
  }
  return graph.inputContract.names.map(name => {
    const mutation = mutateScalar(run.arguments[name]);
    const mutatedArguments = clone(run.arguments);
    mutatedArguments[name] = mutation.value;
    const mutantEffect = materializeOperationGraphActionEffectRequest({
      graph,
      phase,
      typedArguments: mutatedArguments,
      idempotencyIdentity: run.payload.idempotencyIdentity,
    });
    const mutantReadback = materializeOperationGraphNode(graph, {
      nodeId: phase.readbackNodeId,
      arguments: mutatedArguments,
    });
    const mutantEvaluation = evaluateOperationGraphSettlementFromProjections({
      graph,
      settlement,
      arguments: mutatedArguments,
      verifiedResponseProjections: run.projections,
    });
    const effectRequestChanged = mutantEffect.requestDigest !== baselineEffect.requestDigest;
    const readbackRequestChanged = mutantReadback.requestDigest !== baselineReadback.requestDigest;
    const settlementChanged = mutantEvaluation.evaluationDigest !== baselineEvaluation.evaluationDigest
      || mutantEvaluation.outcome !== baselineEvaluation.outcome;
    if (!effectRequestChanged && !readbackRequestChanged && !settlementChanged) {
      throw new AdapterFalsificationError(
        'adapter_falsification_argument_survived',
        `retained action argument ${name} changed no request or settlement observable`,
      );
    }
    const core = {
      schema: 'apc-adapter-action-argument-mutant.v1',
      runId: evidenceRunId(run),
      name,
      originalJsonType: mutation.originalJsonType,
      mutationStrategy: mutation.mutationStrategy,
      baselineEffectRequestDigest: baselineEffect.requestDigest,
      mutantEffectRequestDigest: mutantEffect.requestDigest,
      effectRequestChanged,
      baselineReadbackRequestDigest: baselineReadback.requestDigest,
      mutantReadbackRequestDigest: mutantReadback.requestDigest,
      readbackRequestChanged,
      baselineEvaluationDigest: baselineEvaluation.evaluationDigest,
      mutantEvaluationDigest: mutantEvaluation.evaluationDigest,
      settlementChanged,
      killed: true,
      dispatchAuthority: false,
    };
    return { ...core, mutantDigest: sha256(canonicalJson(core)) };
  });
}

const ACTION_PRECONDITION_MUTATION_CLASSES = [
  'wrong_absence_status',
  'absence_proof_removed',
  'request_binding_tamper',
];

function actionPreconditionMutantsForRun({ minimized, run }) {
  const { graph, lifecycle } = minimized.portableProgram;
  const phase = lifecycle.phases[0];
  const receipt = run.row.publicState.beforeReadback;
  const response = {
    nodeId: phase.guard.nodeId,
    requestDigest: receipt.requestDigest,
    responseSha256: receipt.responseSha256,
    status: receipt.status,
    absenceProved: true,
    verified: true,
  };
  const baseline = evaluateOperationGraphActionPrecondition({
    graph,
    program: lifecycle,
    typedArguments: run.arguments,
    response,
  });
  if (baseline.outcome !== 'satisfied'
    || baseline.requestDigest !== run.replay.phases[0].preconditionRequestDigest) {
    throw new AdapterFalsificationError(
      'adapter_falsification_baseline_invalid',
      'action precondition baseline is detached from minimized replay evidence',
    );
  }
  const cases = [
    {
      mutationClass: 'wrong_absence_status',
      mutate: value => { value.status = phase.guard.expectedStatus === 404 ? 410 : 404; },
    },
    {
      mutationClass: 'absence_proof_removed',
      mutate: value => { value.absenceProved = false; },
    },
    {
      mutationClass: 'request_binding_tamper',
      mutate: value => { value.requestDigest = '0'.repeat(64); },
    },
  ];
  return cases.map(testCase => {
    const mutantResponse = clone(response);
    testCase.mutate(mutantResponse);
    const evaluation = evaluateOperationGraphActionPrecondition({
      graph,
      program: lifecycle,
      typedArguments: run.arguments,
      response: mutantResponse,
    });
    if (evaluation.outcome !== 'refused' || evaluation.dispatchAuthority !== false) {
      throw new AdapterFalsificationError(
        'adapter_falsification_precondition_survived',
        `action precondition mutant ${testCase.mutationClass} survived`,
      );
    }
    const core = {
      schema: 'apc-adapter-action-precondition-mutant.v1',
      runId: evidenceRunId(run),
      phaseIndex: 0,
      nodeId: phase.guard.nodeId,
      mutationClass: testCase.mutationClass,
      expectedStatus: phase.guard.expectedStatus,
      baselineRequestDigest: baseline.requestDigest,
      baselineEvaluationDigest: baseline.evaluationDigest,
      mutantEvaluationDigest: evaluation.evaluationDigest,
      outcome: 'refused',
      killed: true,
      dispatchAuthority: false,
    };
    return { ...core, mutantDigest: sha256(canonicalJson(core)) };
  });
}

function coverageRecord({
  minimized,
  dependencies,
  assertionMutants,
  requestDependencyMutants,
  correlationMutants = [],
  actionArgumentMutants = [],
  actionPreconditionMutants = [],
}) {
  const lifecycle = minimized.portableProgram.lifecycle;
  const runs = minimized.replays.length;
  const bodySettlements = lifecycle.settlements.filter(
    settlement => settlement.schema === 'apc-operation-graph-settlement.v1',
  );
  const identityAssertions = bodySettlements.reduce(
    (sum, settlement) => sum + settlement.identityAssertions
      .filter(assertion => assertion.comparator !== 'correlation_unique').length,
    0,
  );
  const stateAssertions = bodySettlements.reduce(
    (sum, settlement) => sum + settlement.stateAssertions.length,
    0,
  );
  const protectedAssertions = identityAssertions + stateAssertions;
  const correlated = correlationAware(minimized);
  const action = actionProgram(lifecycle);
  const correlationNodes = minimized.portableProgram.graph.nodes
    .filter(node => node.response.correlation).length;
  const core = {
    schema: 'apc-adapter-falsification-coverage.v1',
    evidenceRuns: runs,
    settlementsPerRun: lifecycle.settlements.length,
    identityAssertionsPerRun: identityAssertions,
    stateAssertionsPerRun: stateAssertions,
    protectedAssertionsPerRun: protectedAssertions,
    assertionMutants: assertionMutants.length,
    assertionMutantsKilled: assertionMutants.length,
    requestDependenciesPerRun: dependencies.length,
    requestDependencyMutants: requestDependencyMutants.length,
    requestDependencyMutantsKilled: requestDependencyMutants.length,
    allProtectedAssertionsKilled: assertionMutants.length === protectedAssertions * runs,
    allRequestDependenciesSensitive: requestDependencyMutants.length === dependencies.length * runs,
    ...(correlated ? {
      correlationNodesPerRun: correlationNodes,
      correlationMutationClasses: CORRELATION_MUTATION_CLASSES,
      correlationMutants: correlationMutants.length,
      correlationMutantsKilled: correlationMutants.length,
      allCorrelationObligationsKilled:
        correlationMutants.length === correlationNodes * CORRELATION_MUTATION_CLASSES.length * runs,
    } : {}),
    ...(action ? {
      retainedArgumentsPerRun: minimized.portableProgram.graph.inputContract.names.length,
      actionArgumentMutants: actionArgumentMutants.length,
      actionArgumentMutantsKilled: actionArgumentMutants.length,
      allRetainedArgumentsSensitive: actionArgumentMutants.length
        === minimized.portableProgram.graph.inputContract.names.length * runs,
      preconditionMutationClasses: ACTION_PRECONDITION_MUTATION_CLASSES,
      actionPreconditionMutants: actionPreconditionMutants.length,
      actionPreconditionMutantsKilled: actionPreconditionMutants.length,
      allActionPreconditionsKilled: actionPreconditionMutants.length
        === ACTION_PRECONDITION_MUTATION_CLASSES.length * runs,
    } : {}),
    targetedMutationOnly: true,
    valuesSerialized: false,
    targetRequests: 0,
  };
  return { ...core, coverageDigest: sha256(canonicalJson(core)) };
}

function promotionRecord(runCount, { correlated = false, action = false } = {}) {
  return {
    schema: 'apc-adapter-falsification-promotion-state.v1',
    status: 'adversarially_falsified_candidate',
    completedEvidenceRuns: runCount,
    adversarialScope: action
      ? 'historical_action_assertion_argument_and_precondition_mutants'
      : correlated
      ? 'historical_assertion_request_dependency_and_correlation_proof_mutants'
      : 'historical_assertion_and_request_dependency_mutants',
    historicalReplayPassed: true,
    minimizationPassed: true,
    targetedAdversarialFalsificationPassed: true,
    requiresCurrentArtifactDriftCheck: true,
    requiresLiveShadow: true,
    requiresExplicitPromotion: true,
    mayIssueCapability: false,
    warmReuseAuthority: false,
  };
}

function falsifyMinimizedAdapter({ journal, sourceMinimization }) {
  const correlated = correlationAware(sourceMinimization);
  const action = actionProgram(sourceMinimization.portableProgram.lifecycle);
  const dependencies = requestDependencies(
    sourceMinimization.portableProgram.graph,
    sourceMinimization.portableProgram.lifecycle,
  );
  if (!action && dependencies.length < 1) {
    throw new AdapterFalsificationError(
      'adapter_falsification_dependencies_absent',
      'R34 requires at least one response-derived effect-request dependency',
    );
  }
  const assertionMutants = [];
  const requestDependencyMutants = [];
  const correlationMutants = [];
  const actionArgumentMutants = [];
  const actionPreconditionMutants = [];
  for (const evidenceIndex of sourceMinimization.replays.keys()) {
    const run = loadEvidenceRun({ journal, minimized: sourceMinimization, evidenceIndex });
    assertionMutants.push(...assertionMutantsForRun({ minimized: sourceMinimization, run }));
    requestDependencyMutants.push(...requestDependencyMutantsForRun({
      journal,
      minimized: sourceMinimization,
      run,
      dependencies,
    }));
    if (correlated) {
      correlationMutants.push(...correlationMutantsForRun({ minimized: sourceMinimization, run }));
    }
    if (action) {
      actionArgumentMutants.push(...actionArgumentMutantsForRun({
        minimized: sourceMinimization,
        run,
      }));
      actionPreconditionMutants.push(...actionPreconditionMutantsForRun({
        minimized: sourceMinimization,
        run,
      }));
    }
  }
  const coverage = coverageRecord({
    minimized: sourceMinimization,
    dependencies,
    assertionMutants,
    requestDependencyMutants,
    correlationMutants,
    actionArgumentMutants,
    actionPreconditionMutants,
  });
  if (!coverage.allProtectedAssertionsKilled || !coverage.allRequestDependenciesSensitive
    || (correlated && !coverage.allCorrelationObligationsKilled)
    || (action && (!coverage.allRetainedArgumentsSensitive
      || !coverage.allActionPreconditionsKilled))) {
    throw new AdapterFalsificationError(
      'adapter_falsification_coverage_incomplete',
      'targeted adversarial coverage is incomplete',
    );
  }
  const core = {
    schema: 'apc-adapter-falsification.v1',
    status: 'adversarially_falsified_candidate',
    falsifierVersion: falsifierVersion(sourceMinimization),
    dispatchAuthority: false,
    targetRequests: 0,
    rawObservedValuesIncluded: false,
    sourceMinimization,
    assertionMutants,
    requestDependencyMutants,
    ...(correlated ? { correlationMutants } : {}),
    ...(action ? { actionArgumentMutants, actionPreconditionMutants } : {}),
    coverage,
    promotion: promotionRecord(sourceMinimization.replays.length, { correlated, action }),
  };
  const falsified = { ...core, falsificationDigest: sha256(canonicalJson(core)) };
  validateFalsifiedAdapterCandidate(falsified);
  return falsified;
}

export function falsifyEvidenceBackedAdapter({ journal, runIds } = {}) {
  return falsifyMinimizedAdapter({
    journal,
    sourceMinimization: minimizeEvidenceBackedAdapter({ journal, runIds }),
  });
}

export function falsifyEvidenceBackedApplicationActionAdapter({ journal, jobIds } = {}) {
  return falsifyMinimizedAdapter({
    journal,
    sourceMinimization: minimizeEvidenceBackedApplicationActionAdapter({ journal, jobIds }),
  });
}

function assertionDescriptors(minimized) {
  const descriptors = [];
  for (const replay of minimized.replays) {
    for (const [phaseIndex, phase] of lifecyclePhases(minimized.portableProgram.lifecycle).entries()) {
      const settlement = minimized.portableProgram.lifecycle.settlements
        .find(item => item.effectNodeId === phase.effectNodeId);
      if (settlement.schema === 'apc-operation-graph-status-settlement.v1'
        || settlement.schema === 'apc-operation-graph-correlation-settlement.v1') continue;
      for (const [assertionKind, assertions] of [
        ['identity', settlement.identityAssertions],
        ['state', settlement.stateAssertions],
      ]) {
        for (const [assertionIndex, assertion] of assertions.entries()) {
          if (assertion.comparator === 'correlation_unique') continue;
          const source = sourceProjectionDescriptor(
            minimized.portableProgram.lifecycle,
            assertion.observed.nodeId,
          );
          descriptors.push({
            runId: replay.runId,
            phaseIndex,
            effectRole: phase.role,
            settlementDigest: settlement.settlementDigest,
            assertionKind,
            assertionIndex,
            observedNodeId: assertion.observed.nodeId,
            observedOutput: assertion.observed.output,
            sourceProjectionDigest: source.kind === 'guard'
              ? replay.phases[source.phaseIndex].guardProjectionDigest
              : replay.phases[source.phaseIndex].narrowedProjectionDigest,
          });
        }
      }
    }
  }
  return descriptors;
}

function requestDependencyDescriptors(minimized) {
  const dependencies = requestDependencies(
    minimized.portableProgram.graph,
    minimized.portableProgram.lifecycle,
  );
  const lifecycle = minimized.portableProgram.lifecycle;
  const correlated = correlationAware(minimized);
  const descriptors = [];
  for (const replay of minimized.replays) {
    for (const dependency of dependencies) {
      const target = requestTargetDescriptor(lifecycle, dependency.targetNodeId);
      const source = sourceProjectionDescriptor(lifecycle, dependency.sourceNodeId);
      const targetPhaseIndex = target.phaseIndex;
      const sourcePhaseIndex = source.phaseIndex;
      descriptors.push({
        runId: replay.runId,
        targetPhaseIndex,
        effectRole: lifecyclePhases(lifecycle)[targetPhaseIndex].role,
        ...dependency,
        sourceProjectionDigest: source.kind === 'guard'
          ? replay.phases[sourcePhaseIndex].guardProjectionDigest
          : replay.phases[sourcePhaseIndex].narrowedProjectionDigest,
        originalRequestDigest: target.kind === 'guard'
          ? replay.phases[targetPhaseIndex].guardRequestDigest
          : replay.phases[targetPhaseIndex].effectRequestDigest,
        ...(correlated ? {
          targetRequestKind: target.kind,
          sourceProjectionKind: source.kind,
        } : {}),
      });
    }
  }
  return { dependencies, descriptors };
}

function correlationMutantDescriptors(minimized) {
  const descriptors = [];
  const lifecycle = minimized.portableProgram.lifecycle;
  const nodes = minimized.portableProgram.graph.nodes.filter(node => node.response.correlation);
  const expectedCodes = {
    zero_match: 'response_correlation_cardinality_unproved',
    incomplete_page: 'response_correlation_collection_incomplete',
    oversized_page: 'response_correlation_collection_budget_exceeded',
    selector_tamper: 'response_correlation_selector_subset_refused',
    total_pointer_tamper: 'response_correlation_digest_mismatch',
    cardinality_tamper: 'response_correlation_invalid',
  };
  for (const replay of minimized.replays) {
    for (const node of nodes) {
      const source = sourceProjectionDescriptor(lifecycle, node.id);
      const sourceProjectionDigest = source.kind === 'guard'
        ? replay.phases[source.phaseIndex].guardProjectionDigest
        : replay.phases[source.phaseIndex].narrowedProjectionDigest;
      for (const mutationClass of CORRELATION_MUTATION_CLASSES) {
        descriptors.push({
          runId: replay.runId,
          nodeId: node.id,
          correlationDigest: node.response.correlation.correlationDigest,
          sourceProjectionDigest,
          mutationClass,
          proofMode: ['selector_tamper', 'total_pointer_tamper', 'cardinality_tamper']
            .includes(mutationClass)
            ? 'compiled_contract_validation'
            : 'in_memory_runtime_evaluation',
          expectedErrorCode: mutationClass === 'duplicate_match'
            && node.response.correlation.cardinality === 'exactly_zero'
            && node.response.correlation.collection.maximumItems < 2
            ? 'response_correlation_collection_budget_exceeded'
            : mutationClass === 'duplicate_match'
              ? 'response_correlation_cardinality_unproved'
              : expectedCodes[mutationClass],
        });
      }
    }
  }
  return descriptors;
}

function actionArgumentMutantDescriptors(minimized) {
  const descriptors = [];
  for (const replay of minimized.replays) {
    for (const name of minimized.portableProgram.graph.inputContract.names) {
      descriptors.push({
        runId: replay.runId,
        name,
        baselineEffectRequestDigest: replay.phases[0].effectRequestDigest,
        baselineReadbackRequestDigest: replay.phases[0].readbackRequestDigest,
      });
    }
  }
  return descriptors;
}

function actionPreconditionMutantDescriptors(minimized) {
  const phase = minimized.portableProgram.lifecycle.phases[0];
  return minimized.replays.flatMap(replay => ACTION_PRECONDITION_MUTATION_CLASSES.map(mutationClass => ({
    runId: replay.runId,
    phaseIndex: 0,
    nodeId: phase.guard.nodeId,
    mutationClass,
    expectedStatus: phase.guard.expectedStatus,
    baselineRequestDigest: replay.phases[0].preconditionRequestDigest,
  })));
}

function validateMutationType(record, field) {
  const strategies = {
    string: 'replace_with_different_bounded_string',
    number: 'replace_with_different_finite_number',
    boolean: 'invert_boolean',
    null: 'replace_null_with_false',
  };
  if (strategies[record.originalJsonType] !== record.mutationStrategy) {
    throw new AdapterFalsificationError(
      'adapter_falsification_mutation_invalid',
      `${field} mutation type and strategy disagree`,
    );
  }
}

export function validateFalsifiedAdapterCandidate(falsified) {
  const hasCorrelationMutants = Object.hasOwn(falsified ?? {}, 'correlationMutants');
  const hasActionMutants = Object.hasOwn(falsified ?? {}, 'actionArgumentMutants')
    || Object.hasOwn(falsified ?? {}, 'actionPreconditionMutants');
  exactKeys(falsified, [
    'assertionMutants', 'coverage', 'dispatchAuthority', 'falsificationDigest', 'falsifierVersion',
    'promotion', 'rawObservedValuesIncluded', 'requestDependencyMutants', 'schema',
    'sourceMinimization', 'status', 'targetRequests',
    ...(hasCorrelationMutants ? ['correlationMutants'] : []),
    ...(hasActionMutants ? ['actionArgumentMutants', 'actionPreconditionMutants'] : []),
  ], 'falsified');
  if (falsified.schema !== 'apc-adapter-falsification.v1'
    || falsified.status !== 'adversarially_falsified_candidate'
    || falsified.dispatchAuthority !== false || falsified.targetRequests !== 0
    || falsified.rawObservedValuesIncluded !== false) {
    throw new AdapterFalsificationError('adapter_falsification_invalid', 'falsification header is invalid');
  }
  const minimized = validateMinimizedAdapterCandidate(falsified.sourceMinimization);
  validateOperationGraph(minimized.portableProgram.graph);
  validateLifecycle(minimized.portableProgram.graph, minimized.portableProgram.lifecycle);
  const correlated = correlationAware(minimized);
  const action = actionProgram(minimized.portableProgram.lifecycle);
  if (falsified.falsifierVersion !== falsifierVersion(minimized)
    || hasCorrelationMutants !== correlated || hasActionMutants !== action) {
    throw new AdapterFalsificationError(
      'adapter_falsification_invalid',
      'falsification version or correlation coverage shape is invalid',
    );
  }

  const expectedAssertions = assertionDescriptors(minimized);
  if (!Array.isArray(falsified.assertionMutants)
    || falsified.assertionMutants.length !== expectedAssertions.length) {
    throw new AdapterFalsificationError(
      'adapter_falsification_assertion_coverage_invalid',
      'assertion mutant coverage is incomplete',
    );
  }
  for (const [index, mutant] of falsified.assertionMutants.entries()) {
    exactKeys(mutant, [
      'assertionIndex', 'assertionKind', 'dispatchAuthority', 'effectRole', 'evaluationDigest',
      'mutantDigest', 'mutationStrategy', 'observedNodeId', 'observedOutput', 'originalJsonType',
      'outcome', 'phaseIndex', 'runId', 'schema', 'settlementDigest', 'sourceProjectionDigest',
      'targetedAssertionRejected', 'untargetedAssertionsPreserved',
    ], `falsified.assertionMutants[${index}]`);
    const expected = expectedAssertions[index];
    const descriptor = Object.fromEntries(Object.keys(expected).map(key => [key, mutant[key]]));
    const core = { ...mutant };
    delete core.mutantDigest;
    validateMutationType(mutant, `falsified.assertionMutants[${index}]`);
    if (mutant.schema !== 'apc-adapter-assertion-mutant.v1'
      || canonicalJson(descriptor) !== canonicalJson(expected)
      || mutant.outcome !== 'unknown' || mutant.targetedAssertionRejected !== true
      || mutant.untargetedAssertionsPreserved !== true || mutant.dispatchAuthority !== false
      || !SHA256_HEX.test(mutant.evaluationDigest ?? '')
      || sha256(canonicalJson(core)) !== mutant.mutantDigest) {
      throw new AdapterFalsificationError(
        'adapter_falsification_assertion_invalid',
        `assertion mutant ${index} is invalid`,
      );
    }
  }

  const { dependencies, descriptors: expectedDependencies } = requestDependencyDescriptors(minimized);
  if (!Array.isArray(falsified.requestDependencyMutants)
    || falsified.requestDependencyMutants.length !== expectedDependencies.length) {
    throw new AdapterFalsificationError(
      'adapter_falsification_dependency_coverage_invalid',
      'request dependency mutant coverage is incomplete',
    );
  }
  for (const [index, mutant] of falsified.requestDependencyMutants.entries()) {
    exactKeys(mutant, [
      'dispatchAuthority', 'effectRole', 'locations', 'mutantDigest', 'mutantRequestDigest',
      'mutationStrategy', 'originalJsonType', 'originalRequestDigest', 'requestChanged', 'runId',
      'schema', 'selector', 'sourceNodeId', 'sourceProjectionDigest', 'targetNodeId', 'targetPhaseIndex',
      ...(correlated ? ['sourceProjectionKind', 'targetRequestKind'] : []),
    ], `falsified.requestDependencyMutants[${index}]`);
    const expected = expectedDependencies[index];
    const descriptor = Object.fromEntries(Object.keys(expected).map(key => [key, mutant[key]]));
    const core = { ...mutant };
    delete core.mutantDigest;
    validateMutationType(mutant, `falsified.requestDependencyMutants[${index}]`);
    if (mutant.schema !== 'apc-adapter-request-dependency-mutant.v1'
      || canonicalJson(descriptor) !== canonicalJson(expected)
      || mutant.requestChanged !== true || mutant.dispatchAuthority !== false
      || !SHA256_HEX.test(mutant.mutantRequestDigest ?? '')
      || mutant.mutantRequestDigest === mutant.originalRequestDigest
      || sha256(canonicalJson(core)) !== mutant.mutantDigest) {
      throw new AdapterFalsificationError(
        'adapter_falsification_dependency_invalid',
        `request dependency mutant ${index} is invalid`,
      );
    }
  }

  if (correlated) {
    const expectedCorrelationMutants = correlationMutantDescriptors(minimized);
    if (!Array.isArray(falsified.correlationMutants)
      || falsified.correlationMutants.length !== expectedCorrelationMutants.length) {
      throw new AdapterFalsificationError(
        'adapter_falsification_correlation_coverage_invalid',
        'correlation mutant coverage is incomplete',
      );
    }
    for (const [index, mutant] of falsified.correlationMutants.entries()) {
      exactKeys(mutant, [
        'correlationDigest', 'dispatchAuthority', 'expectedErrorCode', 'killed', 'mutantDigest',
        'mutationClass', 'nodeId', 'observedErrorCode', 'proofMode', 'runId', 'schema',
        'sourceProjectionDigest',
      ], `falsified.correlationMutants[${index}]`);
      const expected = expectedCorrelationMutants[index];
      const descriptor = Object.fromEntries(Object.keys(expected).map(key => [key, mutant[key]]));
      const core = { ...mutant };
      delete core.mutantDigest;
      if (mutant.schema !== 'apc-adapter-correlation-mutant.v1'
        || canonicalJson(descriptor) !== canonicalJson(expected)
        || mutant.observedErrorCode !== mutant.expectedErrorCode
        || mutant.killed !== true || mutant.dispatchAuthority !== false
        || !CORRELATION_MUTATION_CLASSES.includes(mutant.mutationClass)
        || sha256(canonicalJson(core)) !== mutant.mutantDigest) {
        throw new AdapterFalsificationError(
          'adapter_falsification_correlation_invalid',
          `correlation mutant ${index} is invalid`,
        );
      }
    }
  }

  if (action) {
    const expectedArgumentMutants = actionArgumentMutantDescriptors(minimized);
    if (!Array.isArray(falsified.actionArgumentMutants)
      || falsified.actionArgumentMutants.length !== expectedArgumentMutants.length) {
      throw new AdapterFalsificationError(
        'adapter_falsification_argument_coverage_invalid',
        'action argument mutant coverage is incomplete',
      );
    }
    for (const [index, mutant] of falsified.actionArgumentMutants.entries()) {
      exactKeys(mutant, [
        'baselineEffectRequestDigest', 'baselineEvaluationDigest', 'baselineReadbackRequestDigest',
        'dispatchAuthority', 'effectRequestChanged', 'killed', 'mutantDigest',
        'mutantEffectRequestDigest', 'mutantEvaluationDigest', 'mutantReadbackRequestDigest',
        'mutationStrategy', 'name', 'originalJsonType', 'readbackRequestChanged', 'runId',
        'schema', 'settlementChanged',
      ], `falsified.actionArgumentMutants[${index}]`);
      const expected = expectedArgumentMutants[index];
      const descriptor = Object.fromEntries(Object.keys(expected).map(key => [key, mutant[key]]));
      const core = { ...mutant };
      delete core.mutantDigest;
      validateMutationType(mutant, `falsified.actionArgumentMutants[${index}]`);
      const digests = [
        mutant.baselineEffectRequestDigest,
        mutant.baselineEvaluationDigest,
        mutant.baselineReadbackRequestDigest,
        mutant.mutantEffectRequestDigest,
        mutant.mutantEvaluationDigest,
        mutant.mutantReadbackRequestDigest,
      ];
      if (mutant.schema !== 'apc-adapter-action-argument-mutant.v1'
        || canonicalJson(descriptor) !== canonicalJson(expected)
        || digests.some(value => !SHA256_HEX.test(value ?? ''))
        || mutant.effectRequestChanged
          !== (mutant.baselineEffectRequestDigest !== mutant.mutantEffectRequestDigest)
        || mutant.readbackRequestChanged
          !== (mutant.baselineReadbackRequestDigest !== mutant.mutantReadbackRequestDigest)
        || mutant.settlementChanged
          !== (mutant.baselineEvaluationDigest !== mutant.mutantEvaluationDigest)
        || (!mutant.effectRequestChanged && !mutant.readbackRequestChanged && !mutant.settlementChanged)
        || mutant.killed !== true || mutant.dispatchAuthority !== false
        || sha256(canonicalJson(core)) !== mutant.mutantDigest) {
        throw new AdapterFalsificationError(
          'adapter_falsification_argument_invalid',
          `action argument mutant ${index} is invalid`,
        );
      }
    }

    const expectedPreconditionMutants = actionPreconditionMutantDescriptors(minimized);
    if (!Array.isArray(falsified.actionPreconditionMutants)
      || falsified.actionPreconditionMutants.length !== expectedPreconditionMutants.length) {
      throw new AdapterFalsificationError(
        'adapter_falsification_precondition_coverage_invalid',
        'action precondition mutant coverage is incomplete',
      );
    }
    for (const [index, mutant] of falsified.actionPreconditionMutants.entries()) {
      exactKeys(mutant, [
        'baselineEvaluationDigest', 'baselineRequestDigest', 'dispatchAuthority', 'expectedStatus',
        'killed', 'mutantDigest', 'mutantEvaluationDigest', 'mutationClass', 'nodeId', 'outcome',
        'phaseIndex', 'runId', 'schema',
      ], `falsified.actionPreconditionMutants[${index}]`);
      const expected = expectedPreconditionMutants[index];
      const descriptor = Object.fromEntries(Object.keys(expected).map(key => [key, mutant[key]]));
      const core = { ...mutant };
      delete core.mutantDigest;
      if (mutant.schema !== 'apc-adapter-action-precondition-mutant.v1'
        || canonicalJson(descriptor) !== canonicalJson(expected)
        || !SHA256_HEX.test(mutant.baselineEvaluationDigest ?? '')
        || !SHA256_HEX.test(mutant.mutantEvaluationDigest ?? '')
        || mutant.baselineEvaluationDigest === mutant.mutantEvaluationDigest
        || mutant.outcome !== 'refused' || mutant.killed !== true
        || mutant.dispatchAuthority !== false
        || sha256(canonicalJson(core)) !== mutant.mutantDigest) {
        throw new AdapterFalsificationError(
          'adapter_falsification_precondition_invalid',
          `action precondition mutant ${index} is invalid`,
        );
      }
    }
  }

  const expectedCoverage = coverageRecord({
    minimized,
    dependencies,
    assertionMutants: falsified.assertionMutants,
    requestDependencyMutants: falsified.requestDependencyMutants,
    correlationMutants: correlated ? falsified.correlationMutants : [],
    actionArgumentMutants: action ? falsified.actionArgumentMutants : [],
    actionPreconditionMutants: action ? falsified.actionPreconditionMutants : [],
  });
  if (canonicalJson(falsified.coverage) !== canonicalJson(expectedCoverage)
    || falsified.coverage.allProtectedAssertionsKilled !== true
    || falsified.coverage.allRequestDependenciesSensitive !== true
    || (correlated && falsified.coverage.allCorrelationObligationsKilled !== true)
    || (action && (falsified.coverage.allRetainedArgumentsSensitive !== true
      || falsified.coverage.allActionPreconditionsKilled !== true))) {
    throw new AdapterFalsificationError(
      'adapter_falsification_coverage_invalid',
      'falsification coverage certificate is invalid',
    );
  }
  if (canonicalJson(falsified.promotion)
    !== canonicalJson(promotionRecord(minimized.replays.length, { correlated, action }))) {
    throw new AdapterFalsificationError(
      'adapter_falsification_promotion_invalid',
      'falsification promotion boundary is invalid',
    );
  }
  requireSha256(falsified.falsificationDigest, 'falsified.falsificationDigest');
  const core = clone(falsified);
  delete core.falsificationDigest;
  if (sha256(canonicalJson(core)) !== falsified.falsificationDigest) {
    throw new AdapterFalsificationError(
      'adapter_falsification_digest_invalid',
      'falsification digest is invalid',
    );
  }
  canonicalJson(falsified, { maxBytes: 16 * 1024 * 1024 });
  return falsified;
}

export const adapterFalsifierVersion = () => FALSIFIER_VERSION;
export const correlationAdapterFalsifierVersion = () => CORRELATION_FALSIFIER_VERSION;
export const applicationActionAdapterFalsifierVersion = () => ACTION_FALSIFIER_VERSION;
