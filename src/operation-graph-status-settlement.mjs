import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  fingerprintClientFlowLifecycleOutcome,
  validateClientFlowLifecycleBaselineEvidence,
} from './client-flow-lifecycle-baseline-evidence.mjs';
import { validateOperationGraph } from './operation-graph.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const EFFECT_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphStatusSettlementError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphStatusSettlementError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function exactEvidence(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 32) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_evidence_invalid',
      'status settlement requires bounded current evidence',
    );
  }
  return values.map((item, index) => {
    canonicalJson(item, { maxBytes: 16 * 1024 });
    if (!SHA256_HEX.test(item?.sha256 ?? '') || item?.provenance?.generatedAnchorValid !== true) {
      throw new OperationGraphStatusSettlementError(
        'graph_status_settlement_evidence_unproved',
        `status settlement evidence ${index} is not one exact current anchor`,
      );
    }
    return JSON.parse(canonicalJson(item));
  }).sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

function lifecycleBaselineEvidence(values) {
  const matches = values.filter(item => item?.role === 'authenticated-live-baseline');
  if (matches.length === 0) return null;
  if (matches.length !== 1) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_baseline_ambiguous',
      'status settlement contains multiple live baseline anchors',
    );
  }
  try {
    return validateClientFlowLifecycleBaselineEvidence(matches[0]);
  } catch (error) {
    throw new OperationGraphStatusSettlementError(
      error.code ?? 'graph_status_settlement_baseline_invalid',
      `status settlement baseline is invalid: ${error.message}`,
    );
  }
}

export function compileOperationGraphStatusSettlementCandidate({ graph, candidate } = {}) {
  validateOperationGraph(graph);
  exactKeys(candidate, [
    'effectNodeId', 'evidence', 'expectedStatus', 'graphDigest', 'outcomes', 'readbackNodeId',
    'resourceClass', 'schema',
  ], 'candidate');
  exactKeys(candidate.outcomes, ['match', 'otherwise'], 'candidate.outcomes');
  if (candidate.schema !== 'apc-operation-graph-status-settlement-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest || !NAME.test(candidate.resourceClass ?? '')
    || !Number.isInteger(candidate.expectedStatus) || candidate.expectedStatus < 100 || candidate.expectedStatus > 599
    || candidate.outcomes.match !== 'effect' || candidate.outcomes.otherwise !== 'unknown') {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_candidate_invalid',
      'status settlement candidate header or outcome policy is invalid',
    );
  }
  const effect = graph.nodes.find(node => node.id === candidate.effectNodeId);
  const readback = graph.nodes.find(node => node.id === candidate.readbackNodeId);
  const resource = graph.resources.find(item => item.class === candidate.resourceClass);
  if (!effect || !readback || !resource || !EFFECT_ROLES.has(effect.role)
    || readback.role !== 'readback' || effect.effect.resourceClass !== resource.class
    || effect.effect.settlementNodeId !== readback.id || !resource.readbackNodeIds.includes(readback.id)
    || !readback.response.successStatuses.includes(candidate.expectedStatus)) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_edge_invalid',
      'status settlement does not bind one graph-declared effect/readback/status edge',
    );
  }
  const evidence = exactEvidence(candidate.evidence);
  const baseline = lifecycleBaselineEvidence(evidence);
  if (baseline && (baseline.provenance.status !== candidate.expectedStatus
    || !readback.evidence.some(item => canonicalJson(item) === canonicalJson(baseline)))) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_baseline_detached',
      'status settlement baseline differs from its terminal readback evidence',
    );
  }
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    expectedStatus: candidate.expectedStatus,
    outcomes: { match: 'effect', otherwise: 'unknown' },
    evidence,
  };
  const core = {
    schema: 'apc-operation-graph-status-settlement.v1',
    status: 'compiled',
    dispatchAuthority: false,
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    effectNodeId: effect.id,
    readbackNodeId: readback.id,
    resourceClass: resource.class,
    expectedStatus: candidate.expectedStatus,
    outcomes: normalizedCandidate.outcomes,
    evidence,
    evidenceDigest: sha256(canonicalJson(evidence)),
    obligations: baseline ? [
      { id: 'independent-readback', status: 'satisfied', evidence: readback.id },
      { id: 'baseline-outcome-restoration', status: 'satisfied', evidence: baseline.sha256 },
      { id: 'mutation-response-excluded', status: 'satisfied', evidence: effect.id },
      { id: 'baseline-mismatch-is-unknown', status: 'satisfied', evidence: 'status, media type, and structural shape must all match' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ] : [
      { id: 'independent-readback', status: 'satisfied', evidence: readback.id },
      { id: 'status-declared-by-graph', status: 'satisfied', evidence: String(candidate.expectedStatus) },
      { id: 'mutation-response-excluded', status: 'satisfied', evidence: effect.id },
      { id: 'status-mismatch-is-unknown', status: 'satisfied', evidence: 'no effect inference from mismatch' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ],
  };
  return { ...core, settlementDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraphStatusSettlement(graph, settlement) {
  exactKeys(settlement, [
    'candidateDigest', 'dispatchAuthority', 'effectNodeId', 'evidence', 'evidenceDigest', 'expectedStatus',
    'graphDigest', 'obligations', 'outcomes', 'readbackNodeId', 'resourceClass', 'schema',
    'settlementDigest', 'status',
  ], 'settlement');
  if (settlement.schema !== 'apc-operation-graph-status-settlement.v1'
    || settlement.status !== 'compiled' || settlement.dispatchAuthority !== false
    || !SHA256_HEX.test(settlement.settlementDigest ?? '')) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_invalid',
      'compiled graph status settlement header is invalid',
    );
  }
  const reconstructed = compileOperationGraphStatusSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-status-settlement-candidate.v1',
      graphDigest: settlement.graphDigest,
      effectNodeId: settlement.effectNodeId,
      readbackNodeId: settlement.readbackNodeId,
      resourceClass: settlement.resourceClass,
      expectedStatus: settlement.expectedStatus,
      outcomes: settlement.outcomes,
      evidence: settlement.evidence,
    },
  });
  if (canonicalJson(reconstructed) !== canonicalJson(settlement)) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_digest_mismatch',
      'compiled graph status settlement is not canonical',
    );
  }
  return settlement;
}

export function evaluateOperationGraphStatusSettlement({ graph, settlement, responses } = {}) {
  validateOperationGraph(graph);
  validateOperationGraphStatusSettlement(graph, settlement);
  const response = responses instanceof Map ? responses.get(settlement.readbackNodeId) : null;
  const baseline = lifecycleBaselineEvidence(settlement.evidence);
  exactKeys(response, baseline
    ? ['body', 'headers', 'requestDigest', 'responseSha256', 'status', 'verified']
    : ['requestDigest', 'responseSha256', 'status', 'verified'], 'response');
  if (response.verified !== true || !Number.isInteger(response.status)
    || !SHA256_HEX.test(response.responseSha256 ?? '') || !SHA256_HEX.test(response.requestDigest ?? '')) {
    throw new OperationGraphStatusSettlementError(
      'graph_status_settlement_response_unverified',
      'status settlement requires one independently verified response envelope',
    );
  }
  let observedFingerprint = null;
  if (baseline) {
    try {
      observedFingerprint = fingerprintClientFlowLifecycleOutcome({
        status: response.status,
        body: response.body,
        headers: response.headers,
      });
    } catch (error) {
      throw new OperationGraphStatusSettlementError(
        error.code ?? 'graph_status_settlement_baseline_response_invalid',
        `status settlement baseline response is invalid: ${error.message}`,
      );
    }
    if (observedFingerprint.bodySha256 !== response.responseSha256) {
      throw new OperationGraphStatusSettlementError(
        'graph_status_settlement_response_detached',
        'status settlement response bytes differ from their verified digest',
      );
    }
  }
  const matched = response.status === settlement.expectedStatus
    && (!baseline || observedFingerprint.outcomeFingerprintSha256
      === baseline.provenance.outcomeFingerprintSha256);
  const core = {
    schema: 'apc-operation-graph-status-settlement-evaluation.v1',
    graphDigest: graph.graphDigest,
    settlementDigest: settlement.settlementDigest,
    effectNodeId: settlement.effectNodeId,
    readbackNodeId: settlement.readbackNodeId,
    expectedStatus: settlement.expectedStatus,
    observedStatus: response.status,
    requestDigest: response.requestDigest,
    responseSha256: response.responseSha256,
    ...(baseline ? {
      expectedOutcomeFingerprintSha256:
        baseline.provenance.outcomeFingerprintSha256,
      observedOutcomeFingerprintSha256:
        observedFingerprint.outcomeFingerprintSha256,
    } : {}),
    matched,
    outcome: matched ? 'effect' : 'unknown',
  };
  return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
}
