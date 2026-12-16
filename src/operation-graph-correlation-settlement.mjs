import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const EFFECT_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphCorrelationSettlementError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphCorrelationSettlementError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function exactEvidence(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 32) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_evidence_invalid',
      'correlation settlement requires bounded current evidence',
    );
  }
  return values.map((item, index) => {
    canonicalJson(item, { maxBytes: 16 * 1024 });
    if (!SHA256_HEX.test(item?.sha256 ?? '') || item?.provenance?.generatedAnchorValid !== true) {
      throw new OperationGraphCorrelationSettlementError(
        'graph_correlation_settlement_evidence_unproved',
        `correlation settlement evidence ${index} is not one exact current anchor`,
      );
    }
    return JSON.parse(canonicalJson(item));
  }).sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

export function compileOperationGraphCorrelationSettlementCandidate({ graph, candidate } = {}) {
  validateOperationGraph(graph);
  exactKeys(candidate, [
    'correlationDigest', 'effectNodeId', 'evidence', 'graphDigest', 'outcomes',
    'readbackNodeId', 'resourceClass', 'schema',
  ], 'candidate');
  exactKeys(candidate.outcomes, ['match', 'otherwise'], 'candidate.outcomes');
  if (candidate.schema !== 'apc-operation-graph-correlation-settlement-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest || !NAME.test(candidate.resourceClass ?? '')
    || !SHA256_HEX.test(candidate.correlationDigest ?? '')
    || candidate.outcomes.match !== 'effect' || candidate.outcomes.otherwise !== 'unknown') {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_candidate_invalid',
      'correlation settlement candidate header or outcome policy is invalid',
    );
  }
  const effect = graph.nodes.find(node => node.id === candidate.effectNodeId);
  const readback = graph.nodes.find(node => node.id === candidate.readbackNodeId);
  const resource = graph.resources.find(item => item.class === candidate.resourceClass);
  const correlation = readback?.response?.correlation;
  if (!effect || !readback || !resource || !EFFECT_ROLES.has(effect.role)
    || readback.role !== 'readback' || effect.effect.resourceClass !== resource.class
    || effect.effect.settlementNodeId !== readback.id || !resource.readbackNodeIds.includes(readback.id)
    || readback.response.representation !== 'json' || correlation?.cardinality !== 'exactly_zero'
    || correlation.correlationDigest !== candidate.correlationDigest
    || correlation.projections.length !== 0 || readback.response.outputs.length !== 0) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_edge_invalid',
      'correlation settlement does not bind one exact-zero independent readback edge',
    );
  }
  const evidence = exactEvidence(candidate.evidence);
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    correlationDigest: correlation.correlationDigest,
    outcomes: { match: 'effect', otherwise: 'unknown' },
    evidence,
  };
  const core = {
    schema: 'apc-operation-graph-correlation-settlement.v1',
    status: 'compiled',
    dispatchAuthority: false,
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    cardinality: 'exactly_zero',
    correlationDigest: correlation.correlationDigest,
    outcomes: normalizedCandidate.outcomes,
    evidence,
    evidenceDigest: sha256(canonicalJson(evidence)),
    obligations: [
      { id: 'independent-readback', status: 'satisfied', evidence: readback.id },
      { id: 'exact-filter-predicate', status: 'satisfied', evidence: correlation.correlationDigest },
      { id: 'complete-page-witness', status: 'satisfied', evidence: canonicalJson(correlation.collection) },
      { id: 'exact-zero-cardinality', status: 'satisfied', evidence: 'matchCount=0' },
      { id: 'mutation-response-excluded', status: 'satisfied', evidence: effect.id },
      { id: 'mismatch-is-unknown', status: 'satisfied', evidence: 'no absence inference from mismatch' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ],
  };
  return { ...core, settlementDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraphCorrelationSettlement(graph, settlement) {
  exactKeys(settlement, [
    'candidateDigest', 'cardinality', 'correlationDigest', 'dispatchAuthority', 'effectNodeId',
    'evidence', 'evidenceDigest', 'graphDigest', 'obligations', 'outcomes', 'readbackNodeId',
    'resourceClass', 'schema', 'settlementDigest', 'status',
  ], 'settlement');
  if (settlement.schema !== 'apc-operation-graph-correlation-settlement.v1'
    || settlement.status !== 'compiled' || settlement.dispatchAuthority !== false
    || settlement.cardinality !== 'exactly_zero'
    || !SHA256_HEX.test(settlement.settlementDigest ?? '')) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_invalid',
      'compiled graph correlation settlement header is invalid',
    );
  }
  const reconstructed = compileOperationGraphCorrelationSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-correlation-settlement-candidate.v1',
      graphDigest: settlement.graphDigest,
      effectNodeId: settlement.effectNodeId,
      readbackNodeId: settlement.readbackNodeId,
      resourceClass: settlement.resourceClass,
      correlationDigest: settlement.correlationDigest,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    },
  });
  if (canonicalJson(reconstructed) !== canonicalJson(settlement)) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_digest_mismatch',
      'compiled graph correlation settlement is not canonical',
    );
  }
  return settlement;
}

export function evaluateOperationGraphCorrelationSettlement({
  graph,
  settlement,
  verifiedResponseProjections,
} = {}) {
  validateOperationGraph(graph);
  validateOperationGraphCorrelationSettlement(graph, settlement);
  const record = verifiedResponseProjections instanceof Map
    ? verifiedResponseProjections.get(settlement.readbackNodeId) : null;
  exactKeys(record, ['projection', 'requestDigest', 'responseSha256', 'verified'], 'projection record');
  if (record.verified !== true || !SHA256_HEX.test(record.requestDigest ?? '')
    || !SHA256_HEX.test(record.responseSha256 ?? '')) {
    throw new OperationGraphCorrelationSettlementError(
      'graph_correlation_settlement_response_unverified',
      'correlation settlement requires one independently verified response projection',
    );
  }
  validateOperationGraphResponseProjection(graph, record.projection);
  const evaluation = record.projection.correlationEvaluation;
  const matched = evaluation?.correlationDigest === settlement.correlationDigest
    && evaluation?.matchCount === 0;
  const core = {
    schema: 'apc-operation-graph-correlation-settlement-evaluation.v1',
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    correlationDigest: settlement.correlationDigest,
    cardinality: 'exactly_zero',
    candidateCount: evaluation?.candidateCount ?? null,
    matchCount: evaluation?.matchCount ?? null,
    requestDigest: record.requestDigest,
    responseSha256: record.responseSha256,
    matched,
    outcome: matched ? 'effect' : 'unknown',
    mutationResponseUsed: false,
    dispatchAuthority: false,
  };
  return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
}
