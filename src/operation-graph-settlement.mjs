import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  resolveOperationGraphResponseValue,
  resolveOperationGraphVerifiedProjectionValue,
  validateOperationGraph,
} from './operation-graph.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const EFFECT_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphSettlementError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphSettlementError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphSettlementError('graph_settlement_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function scalar(value, field) {
  if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) {
    throw new OperationGraphSettlementError('graph_settlement_value_invalid', `${field} must be a JSON scalar`);
  }
  canonicalJson(value);
  return value;
}

function output(graph, reference, field) {
  exactKeys(reference, ['nodeId', 'output'], field);
  const node = graph.nodes.find(item => item.id === reference.nodeId);
  const declared = node?.response.outputs.find(item => item.name === reference.output);
  if (!node || !declared || declared.valueType !== 'scalar') {
    throw new OperationGraphSettlementError('graph_settlement_output_unproved', `${field} is not one declared scalar output`);
  }
  return { node, declared, reference: { nodeId: reference.nodeId, output: reference.output } };
}

function expectedValue(graph, value, effectIndex, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new OperationGraphSettlementError('graph_settlement_value_invalid', `${field} must be a typed expected value`);
  }
  if (value.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], field);
    return { kind: 'literal', value: scalar(value.value, `${field}.value`) };
  }
  if (value.kind === 'argument') {
    exactKeys(value, ['kind', 'name'], field);
    if (!NAME.test(value.name ?? '') || !graph.inputContract.names.includes(value.name)) {
      throw new OperationGraphSettlementError('graph_settlement_argument_unbound', `${field} references an undeclared argument`);
    }
    return { kind: 'argument', name: value.name };
  }
  if (value.kind === 'response') {
    exactKeys(value, ['kind', 'nodeId', 'output'], field);
    const resolved = output(graph, { nodeId: value.nodeId, output: value.output }, field);
    if (resolved.node.index >= effectIndex) {
      throw new OperationGraphSettlementError(
        'graph_settlement_self_attestation',
        `${field} must precede the effect and cannot use its response or readback`,
      );
    }
    return { kind: 'response', ...resolved.reference };
  }
  throw new OperationGraphSettlementError('graph_settlement_value_invalid', `${field} has an unsupported expected-value kind`);
}

function assertions(graph, values, {
  field, effect, readback, resource, kind,
}) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 8) {
    throw new OperationGraphSettlementError('graph_settlement_assertions_invalid', `${field} must contain 1-8 assertions`);
  }
  const seen = new Set();
  return values.map((assertion, index) => {
    const itemField = `${field}[${index}]`;
    if (!['strict_equal', 'correlation_unique'].includes(assertion?.comparator)) {
      throw new OperationGraphSettlementError('graph_settlement_comparator_unsupported', `${itemField} comparator is unsupported`);
    }
    exactKeys(
      assertion,
      assertion.comparator === 'correlation_unique'
        ? ['comparator', 'correlationDigest', 'observed']
        : ['comparator', 'expected', 'observed'],
      itemField,
    );
    const observed = output(graph, assertion.observed, `${itemField}.observed`);
    if (observed.node.id !== readback.id || observed.node.id === effect.id) {
      throw new OperationGraphSettlementError(
        'graph_settlement_self_attestation',
        `${itemField} must observe the declared independent readback`,
      );
    }
    const key = `${observed.reference.nodeId}:${observed.reference.output}`;
    if (seen.has(key)) {
      throw new OperationGraphSettlementError('graph_settlement_assertions_invalid', `${field} duplicates observed output ${key}`);
    }
    seen.add(key);
    if (assertion.comparator === 'correlation_unique') {
      const correlation = readback.response.correlation;
      const projection = correlation?.projections.find(item => item.name === observed.reference.output);
      if (kind !== 'identity' || !correlation || correlation.cardinality !== 'exactly_one'
        || projection?.valueType !== 'scalar'
        || assertion.correlationDigest !== correlation.correlationDigest
        || resource.identityNodeId !== readback.id
        || resource.identityOutput !== observed.reference.output) {
        throw new OperationGraphSettlementError(
          'graph_settlement_correlation_identity_unproved',
          `${itemField} is not the resource identity emitted by the independent exact-one correlation`,
        );
      }
      return {
        comparator: 'correlation_unique',
        observed: observed.reference,
        correlationDigest: correlation.correlationDigest,
      };
    }
    return {
      comparator: 'strict_equal',
      observed: observed.reference,
      expected: expectedValue(graph, assertion.expected, effect.index, `${itemField}.expected`),
    };
  }).sort((left, right) => canonicalJson(left.observed).localeCompare(canonicalJson(right.observed)));
}

function exactEvidence(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 32) {
    throw new OperationGraphSettlementError('graph_settlement_evidence_invalid', 'settlement requires bounded current evidence');
  }
  const normalized = values.map((item, index) => {
    canonicalJson(item, { maxBytes: 16 * 1024 });
    if (!SHA256_HEX.test(item?.sha256 ?? '') || item?.provenance?.generatedAnchorValid !== true) {
      throw new OperationGraphSettlementError(
        'graph_settlement_evidence_unproved',
        `settlement evidence ${index} is not an exact current anchor`,
      );
    }
    return JSON.parse(canonicalJson(item));
  });
  return normalized.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

export function compileOperationGraphSettlementCandidate({ graph, candidate } = {}) {
  validateOperationGraph(graph);
  exactKeys(candidate, [
    'effectNodeId', 'evidence', 'graphDigest', 'identityAssertions', 'outcomes', 'readbackNodeId',
    'resourceClass', 'schema', 'stateAssertions',
  ], 'candidate');
  if (candidate.schema !== 'apc-operation-graph-settlement-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest || !NAME.test(candidate.resourceClass ?? '')) {
    throw new OperationGraphSettlementError('graph_settlement_candidate_invalid', 'settlement candidate header is invalid or stale');
  }
  exactKeys(candidate.outcomes, ['allAssertions', 'otherwise'], 'candidate.outcomes');
  if (candidate.outcomes.allAssertions !== 'effect' || candidate.outcomes.otherwise !== 'unknown') {
    throw new OperationGraphSettlementError(
      'graph_settlement_outcome_invalid',
      'R28A admits only all-assertions=effect and otherwise=unknown',
    );
  }
  const effect = graph.nodes.find(node => node.id === candidate.effectNodeId);
  const readback = graph.nodes.find(node => node.id === candidate.readbackNodeId);
  const resource = graph.resources.find(item => item.class === candidate.resourceClass);
  if (!effect || !readback || !resource || !EFFECT_ROLES.has(effect.role)
    || readback.role !== 'readback' || effect.effect.resourceClass !== resource.class
    || effect.effect.settlementNodeId !== readback.id || !resource.readbackNodeIds.includes(readback.id)) {
    throw new OperationGraphSettlementError(
      'graph_settlement_edge_invalid',
      'settlement does not bind one graph-declared effect/readback/resource edge',
    );
  }
  const identityAssertions = assertions(graph, candidate.identityAssertions, {
    field: 'candidate.identityAssertions', effect, readback, resource, kind: 'identity',
  });
  const stateAssertions = assertions(graph, candidate.stateAssertions, {
    field: 'candidate.stateAssertions', effect, readback, resource, kind: 'state',
  });
  const allObserved = [...identityAssertions, ...stateAssertions].map(item => canonicalJson(item.observed));
  if (new Set(allObserved).size !== allObserved.length) {
    throw new OperationGraphSettlementError(
      'graph_settlement_assertions_invalid',
      'identity and state assertions cannot reuse one observed output',
    );
  }
  const evidence = exactEvidence(candidate.evidence);
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    identityAssertions,
    stateAssertions,
    outcomes: { allAssertions: 'effect', otherwise: 'unknown' },
    evidence,
  };
  const core = {
    schema: 'apc-operation-graph-settlement.v1',
    status: 'compiled',
    dispatchAuthority: false,
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    identityAssertions,
    stateAssertions,
    outcomes: normalizedCandidate.outcomes,
    evidence,
    evidenceDigest: sha256(canonicalJson(evidence)),
    obligations: [
      { id: 'independent-readback', status: 'satisfied', evidence: readback.id },
      { id: 'identity-bound', status: 'satisfied', evidence: `${identityAssertions.length} assertions` },
      { id: 'state-bound', status: 'satisfied', evidence: `${stateAssertions.length} assertions` },
      { id: 'mutation-response-excluded', status: 'satisfied', evidence: effect.id },
      { id: 'non-effect-is-unknown', status: 'satisfied', evidence: 'no_effect is not inferred' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ],
  };
  return { ...core, settlementDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraphSettlement(graph, settlement) {
  exactKeys(settlement, [
    'candidateDigest', 'dispatchAuthority', 'effectNodeId', 'evidence', 'evidenceDigest', 'graphDigest',
    'identityAssertions', 'obligations', 'outcomes', 'readbackNodeId', 'resourceClass', 'schema',
    'settlementDigest', 'stateAssertions', 'status',
  ], 'settlement');
  if (settlement.schema !== 'apc-operation-graph-settlement.v1' || settlement.status !== 'compiled'
    || settlement.dispatchAuthority !== false || !SHA256_HEX.test(settlement.settlementDigest ?? '')) {
    throw new OperationGraphSettlementError('graph_settlement_invalid', 'compiled settlement header is invalid');
  }
  const reconstructed = compileOperationGraphSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-settlement-candidate.v1',
      graphDigest: settlement.graphDigest,
      effectNodeId: settlement.effectNodeId,
      readbackNodeId: settlement.readbackNodeId,
      resourceClass: settlement.resourceClass,
      identityAssertions: settlement.identityAssertions,
      stateAssertions: settlement.stateAssertions,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    },
  });
  if (reconstructed.candidateDigest !== settlement.candidateDigest
    || reconstructed.evidenceDigest !== settlement.evidenceDigest
    || reconstructed.settlementDigest !== settlement.settlementDigest
    || canonicalJson(reconstructed) !== canonicalJson(settlement)) {
    throw new OperationGraphSettlementError('graph_settlement_digest_mismatch', 'compiled settlement is not canonical');
  }
  return settlement;
}

function resolvedOutput(graph, responses, reference) {
  const resolved = output(graph, reference, 'evaluation.output');
  const response = responses.get(reference.nodeId);
  if (!response || response.verified !== true || !SHA256_HEX.test(response.bodySha256 ?? '')
    || !SHA256_HEX.test(response.requestDigest ?? '')) {
    throw new OperationGraphSettlementError(
      'graph_settlement_response_unverified',
      `verified response evidence is missing for ${reference.nodeId}`,
    );
  }
  try {
    return resolveOperationGraphResponseValue(graph, {
      nodeId: reference.nodeId,
      selector: resolved.declared.selector,
      response: response.body,
    });
  } catch (error) {
    throw new OperationGraphSettlementError(
      'graph_settlement_output_ambiguous',
      `declared scalar output ${reference.nodeId}.${reference.output} did not resolve exactly: ${error.message}`,
    );
  }
}

function resolvedProjectionOutput(graph, projections, reference) {
  const resolved = output(graph, reference, 'evaluation.output');
  if (!(projections instanceof Map) || !projections.has(reference.nodeId)) {
    throw new OperationGraphSettlementError(
      'graph_settlement_projection_unverified',
      `verified response projection is missing for ${reference.nodeId}`,
    );
  }
  try {
    return resolveOperationGraphVerifiedProjectionValue(graph, {
      nodeId: reference.nodeId,
      selector: resolved.declared.selector,
      record: projections.get(reference.nodeId),
    });
  } catch (error) {
    throw new OperationGraphSettlementError(
      'graph_settlement_projection_ambiguous',
      `declared scalar projection ${reference.nodeId}.${reference.output} did not resolve exactly: ${error.message}`,
    );
  }
}

function argumentsValue(graph, values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)) {
    throw new OperationGraphSettlementError('graph_settlement_arguments_invalid', 'settlement arguments do not match the graph contract');
  }
  for (const name of graph.inputContract.names) {
    if (typeof values[name] !== 'string' || Buffer.byteLength(values[name], 'utf8') > 4_096) {
      throw new OperationGraphSettlementError('graph_settlement_arguments_invalid', `argument ${name} is invalid`);
    }
  }
  return values;
}

function expected(graph, evidence, args, value, resolveOutput) {
  if (value.kind === 'literal') return value.value;
  if (value.kind === 'argument') return args[value.name];
  if (value.kind === 'response') {
    return resolveOutput(graph, evidence, { nodeId: value.nodeId, output: value.output });
  }
  throw new OperationGraphSettlementError('graph_settlement_value_invalid', 'compiled expected value kind is invalid');
}

function evaluateSettlement({ graph, settlement, values, evidence, resolveOutput }) {
  validateOperationGraph(graph);
  validateOperationGraphSettlement(graph, settlement);
  const args = argumentsValue(graph, values);
  const evaluate = (assertion, kind, index) => {
    const actual = resolveOutput(graph, evidence, assertion.observed);
    if (assertion.comparator === 'correlation_unique') {
      const passed = (typeof actual === 'string' && actual.length > 0)
        || Number.isSafeInteger(actual);
      return {
        kind,
        index,
        observed: assertion.observed,
        actualDigest: sha256(canonicalJson(actual)),
        expectedDigest: sha256(canonicalJson({
          comparator: 'correlation_unique',
          correlationDigest: assertion.correlationDigest,
        })),
        passed,
      };
    }
    const wanted = expected(graph, evidence, args, assertion.expected, resolveOutput);
    const passed = typeof actual === typeof wanted && canonicalJson(actual) === canonicalJson(wanted);
    return {
      kind,
      index,
      observed: assertion.observed,
      actualDigest: sha256(canonicalJson(actual)),
      expectedDigest: sha256(canonicalJson(wanted)),
      passed,
    };
  };
  const identity = settlement.identityAssertions.map((item, index) => evaluate(item, 'identity', index));
  const state = settlement.stateAssertions.map((item, index) => evaluate(item, 'state', index));
  const effect = [...identity, ...state].every(item => item.passed);
  const core = {
    schema: 'apc-operation-graph-settlement-evaluation.v1',
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    outcome: effect ? 'effect' : 'unknown',
    identityComplete: identity.every(item => item.passed),
    stateSatisfied: state.every(item => item.passed),
    mutationResponseUsed: false,
    noEffectClaimed: false,
    assertions: [...identity, ...state],
    dispatchAuthority: false,
  };
  return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
}

export function evaluateOperationGraphSettlement({ graph, settlement, arguments: values = {}, responses } = {}) {
  if (!(responses instanceof Map)) {
    throw new OperationGraphSettlementError('graph_settlement_responses_invalid', 'settlement responses must be a Map');
  }
  return evaluateSettlement({ graph, settlement, values, evidence: responses, resolveOutput: resolvedOutput });
}

export function evaluateOperationGraphSettlementFromProjections({
  graph,
  settlement,
  arguments: values = {},
  verifiedResponseProjections,
} = {}) {
  if (!(verifiedResponseProjections instanceof Map)) {
    throw new OperationGraphSettlementError(
      'graph_settlement_projections_invalid',
      'settlement projections must be a Map',
    );
  }
  return evaluateSettlement({
    graph,
    settlement,
    values,
    evidence: verifiedResponseProjections,
    resolveOutput: resolvedProjectionOutput,
  });
}
