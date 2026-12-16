import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateFrameworkPayloadFlowProof } from './framework-payload-flow-proof.mjs';
import { validateFrameworkHeaderFlowProof } from './framework-header-flow-proof.mjs';
import { validatePublisherRequestContractReconciliation } from './application-protocol-contract-reconciliation.mjs';
import { validatePublisherResponseContractReconciliation } from './application-response-contract-reconciliation.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import {
  validateApplicationAmbientSessionTransportProof,
  validateApplicationFetchContract,
} from './application-ambient-session-transport.mjs';
import { validateDestinationProof } from './destination-proof.mjs';
import { validateAngularQueryFlowProof } from './angular-query-flow-proof.mjs';
import { validateApplicationUrlBindings } from './application-url-bindings.mjs';

const MAX_HYPOTHESES = 32;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CANDIDATE_ID = /^application-protocol-[a-f0-9]{16}$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function evidenceRoots(operation) {
  const roots = [];
  for (const item of operation.evidence ?? []) {
    const provenance = item.provenance ?? {};
    const artifactSha256 = provenance.embeddedSourceSha256
      ?? provenance.bundleSha256
      ?? provenance.artifactSha256
      ?? null;
    if (!SHA256_HEX.test(artifactSha256 ?? '') || typeof item.sourceUrl !== 'string') continue;
    roots.push({
      sourceUrl: item.sourceUrl,
      artifactSha256,
      representation: item.representation ?? operation.representation ?? null,
    });
  }
  const byDigest = new Map(roots.map(item => [canonicalJson(item), item]));
  return [...byDigest.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, item]) => item);
}

function proofObligations(operation) {
  const obligations = [...(operation.requestTemplate?.unresolvedProofObligations ?? [])];
  if (operation.destinationProof?.status !== 'proved') obligations.push('destination_proof_unresolved');
  if (operation.response?.decoder !== 'json' && !operation.publisherResponseContract) {
    obligations.push('response_decoder_unproved');
  }
  if ((!Array.isArray(operation.response?.projections) || operation.response.projections.length === 0)
    && !operation.publisherResponseContract) {
    obligations.push('response_projection_unproved');
  }
  if (!operation.publisherResponseContract) obligations.push('response_success_status_unproved');
  if (operation.effectClass === 'mutation') {
    obligations.push('effect_semantics_unproved', 'independent_settlement_unproved');
  }
  if (operation.headerSecurityIntent && operation.headerSecurityIntent.artifactMode !== 'public') {
    obligations.push('request_security_materializer_unbound');
  }
  return uniqueSorted(obligations);
}

function requestCore(operation) {
  const { templateSha256: _digest, ...requestTemplate } = operation.requestTemplate;
  return {
    method: operation.method,
    urlTemplate: operation.urlTemplate,
    request: requestTemplate,
    payloadFlowProof: operation.payloadFlowProof ?? null,
    headerFlowProof: operation.headerFlowProof ?? null,
    headerSecurityIntent: operation.headerSecurityIntent ?? null,
    publisherRequestContract: operation.publisherRequestContract ?? null,
    publisherResponseContract: operation.publisherResponseContract ?? null,
    response: operation.response,
    ...(operation.fetchContract ? { fetchContract: operation.fetchContract } : {}),
    ...(operation.securityMode ? { securityMode: operation.securityMode } : {}),
    ...(operation.urlBindings ? { urlBindings: operation.urlBindings } : {}),
    ...(operation.queryFlowProof ? { queryFlowProof: operation.queryFlowProof } : {}),
    ...(operation.ambientSessionTransportProof
      ? { ambientSessionTransportProof: operation.ambientSessionTransportProof } : {}),
  };
}

function graphSource(operation) {
  return {
    baseResolution: operation.baseResolution,
    destinationProof: operation.destinationProof,
    evidence: operation.evidence,
    ...(operation.publisherTransportProof
      ? { publisherTransportProof: operation.publisherTransportProof } : {}),
  };
}

function candidatePriority(operation, selected) {
  const unresolved = operation.requestTemplate?.unresolvedProofObligations?.length ?? Number.MAX_SAFE_INTEGER;
  return [
    selected.has(operation.id) ? 0 : 1,
    unresolved,
    operation.effectClass === 'read' ? 0 : 1,
    -(operation.evidence?.length ?? 0),
    operation.id,
  ];
}

function comparePriority(left, right) {
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const l = left[index];
    const r = right[index];
    if (l === r) continue;
    if (typeof l === 'number' && typeof r === 'number') return l - r;
    return String(l).localeCompare(String(r));
  }
  return 0;
}

export function compileApplicationProtocolHypothesisSet({
  operations = [],
  selectedOperationIds = [],
  artifactSetSha256,
} = {}) {
  if (!SHA256_HEX.test(artifactSetSha256 ?? '') || !Array.isArray(operations)
    || !Array.isArray(selectedOperationIds)) {
    throw new TypeError('application protocol hypothesis inputs are invalid');
  }
  const selected = new Set(selectedOperationIds);
  const eligible = operations.filter(operation => operation?.requestTemplate
    && typeof operation.method === 'string'
    && typeof operation.urlTemplate === 'string'
    && operation.destinationProof?.status === 'proved');
  const retained = [...eligible]
    .sort((left, right) => comparePriority(candidatePriority(left, selected), candidatePriority(right, selected)))
    .slice(0, MAX_HYPOTHESES);
  const candidates = retained.map(operation => {
    const template = requestCore(operation);
    const obligations = proofObligations(operation);
    const destinationProofSha256 = sha256(canonicalJson(operation.destinationProof));
    const roots = evidenceRoots(operation);
    const source = graphSource(operation);
    const core = {
      id: `application-protocol-${sha256(canonicalJson({ operationId: operation.id, template })).slice(0, 16)}`,
      operationId: operation.id,
      selected: selected.has(operation.id),
      effectClass: operation.effectClass,
      requestStatus: obligations.some(value => value.startsWith('request_')) ? 'partial' : 'closed',
      loweringStatus: obligations.length === 0 ? 'eligible' : 'awaiting_proof',
      template,
      templateSha256: sha256(canonicalJson(template)),
      requestTemplateSha256: operation.requestTemplate.templateSha256,
      destinationProofSha256,
      graphSource: source,
      graphSourceSha256: sha256(canonicalJson(source)),
      evidenceRoots: roots,
      evidenceRootsSha256: sha256(canonicalJson(roots)),
      proofObligations: obligations,
    };
    return { ...core, hypothesisSha256: sha256(canonicalJson(core)) };
  }).sort((left, right) => left.id.localeCompare(right.id));
  const selectedCandidateIds = candidates.filter(candidate => candidate.selected).map(candidate => candidate.id);
  const core = {
    schema: 'apc-application-protocol-hypothesis-set.v1',
    artifactSetSha256,
    candidateBudget: MAX_HYPOTHESES,
    eligibleCandidateCount: eligible.length,
    omittedCandidateCount: eligible.length - retained.length,
    selectedCandidateIds,
    candidates,
    dispatchAuthority: false,
  };
  return { ...core, hypothesisSetSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationProtocolHypothesisSet(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`application protocol hypothesis set is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-application-protocol-hypothesis-set.v1'
    || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.artifactSetSha256 ?? '')
    || !SHA256_HEX.test(value.hypothesisSetSha256 ?? '')
    || !Array.isArray(value.candidates) || value.candidates.length > MAX_HYPOTHESES
    || value.candidateBudget !== MAX_HYPOTHESES
    || !Number.isInteger(value.eligibleCandidateCount) || value.eligibleCandidateCount < value.candidates?.length
    || !Number.isInteger(value.omittedCandidateCount) || value.omittedCandidateCount < 0
    || value.eligibleCandidateCount - value.candidates.length !== value.omittedCandidateCount
    || !Array.isArray(value.selectedCandidateIds)) {
    throw new TypeError('application protocol hypothesis set envelope is invalid');
  }
  const ids = new Set();
  for (const candidate of value.candidates) {
    if (!CANDIDATE_ID.test(candidate?.id ?? '') || ids.has(candidate.id)
      || typeof candidate.operationId !== 'string'
      || typeof candidate.selected !== 'boolean'
      || !['read', 'mutation'].includes(candidate.effectClass)
      || !['closed', 'partial'].includes(candidate.requestStatus)
      || !['eligible', 'awaiting_proof'].includes(candidate.loweringStatus)
      || !SHA256_HEX.test(candidate.templateSha256 ?? '')
      || !SHA256_HEX.test(candidate.requestTemplateSha256 ?? '')
      || !SHA256_HEX.test(candidate.destinationProofSha256 ?? '')
      || !SHA256_HEX.test(candidate.graphSourceSha256 ?? '')
      || !SHA256_HEX.test(candidate.evidenceRootsSha256 ?? '')
      || !SHA256_HEX.test(candidate.hypothesisSha256 ?? '')
      || !Array.isArray(candidate.evidenceRoots)
      || !Array.isArray(candidate.proofObligations)) {
      throw new TypeError('application protocol hypothesis candidate is invalid');
    }
    const canonicalObligations = uniqueSorted(candidate.proofObligations);
    const expectedRequestStatus = canonicalObligations.some(item => item.startsWith('request_')) ? 'partial' : 'closed';
    const expectedLoweringStatus = canonicalObligations.length === 0 ? 'eligible' : 'awaiting_proof';
    if (canonicalJson(canonicalObligations) !== canonicalJson(candidate.proofObligations)
      || candidate.requestStatus !== expectedRequestStatus
      || candidate.loweringStatus !== expectedLoweringStatus) {
      throw new TypeError('application protocol hypothesis candidate status is inconsistent');
    }
    const { hypothesisSha256, ...core } = candidate;
    const payloadFlowProof = candidate.template?.payloadFlowProof !== null
      ? validateFrameworkPayloadFlowProof(candidate.template.payloadFlowProof)
      : null;
    const headerFlowProof = candidate.template?.headerFlowProof !== null
      ? validateFrameworkHeaderFlowProof(candidate.template.headerFlowProof)
      : null;
    if (payloadFlowProof?.schema === 'apc-framework-payload-flow-proof.v2'
      && (!headerFlowProof
        || payloadFlowProof.requestTemplateSha256 !== candidate.requestTemplateSha256
        || payloadFlowProof.headerFlowProofSha256 !== headerFlowProof.proofSha256
        || payloadFlowProof.framework !== headerFlowProof.framework
        || payloadFlowProof.frameworkVersion !== headerFlowProof.frameworkVersion
        || payloadFlowProof.chainDigest !== headerFlowProof.chainDigest
        || candidate.template.request?.body?.kind !== 'argument'
        || candidate.template.request.bodyEncoding !== payloadFlowProof.explicitBodyEncoding)) {
      throw new TypeError(
        'application protocol scalar payload proof is detached from its request or header proof',
      );
    }
    if (candidate.template?.headerSecurityIntent !== null) {
      validateApplicationHeaderSecurityIntent(candidate.template.headerSecurityIntent);
    }
    if (candidate.template?.securityMode !== undefined
      && !['anonymous', 'bearer', 'opaque-session'].includes(candidate.template.securityMode)) {
      throw new TypeError('application protocol security mode is invalid');
    }
    const ambientProof = candidate.template?.ambientSessionTransportProof ?? null;
    const fetchContract = candidate.template?.fetchContract
      ? validateApplicationFetchContract(candidate.template.fetchContract, {
          method: candidate.template.method,
        })
      : null;
    const ambientIntents = candidate.template?.headerSecurityIntent?.intents
      ?.filter(intent => intent.kind === 'ambient_session_cookie_transport') ?? [];
    if (ambientProof) {
      validateApplicationAmbientSessionTransportProof(ambientProof, {
        operation: {
          method: candidate.template.method,
          urlTemplate: candidate.template.urlTemplate,
          requestTemplate: { templateSha256: candidate.requestTemplateSha256 },
          destinationProof: candidate.graphSource?.destinationProof,
          evidence: candidate.graphSource?.evidence,
        },
      });
    }
    if (ambientProof && canonicalJson(fetchContract) !== canonicalJson(ambientProof.fetchContract)
      || ambientIntents.length > 1 || ambientIntents.length === 1 && !ambientProof
      || ambientIntents.length === 1
        && (ambientIntents[0].transportProofSha256 !== ambientProof.proofSha256
          || ambientIntents[0].credentialsMode !== ambientProof.fetchContract.credentialsMode
          || ambientIntents[0].sourceIdentity
            !== `ambient-fetch:${ambientProof.transportSemanticsSha256}`)
      || ambientIntents.length === 1
        && (candidate.template.securityMode !== 'opaque-session'
          || candidate.template.headerSecurityIntent?.artifactMode !== 'session-bound')
      || candidate.template.headerSecurityIntent?.artifactMode === 'session-bound'
        && ambientProof && ambientIntents.length !== 1
      || candidate.template.headerSecurityIntent?.artifactMode === 'bearer'
        && ambientIntents.length !== 0) {
      throw new TypeError('application protocol ambient-session proof is detached from its security intent');
    }
    if (candidate.template?.urlBindings) {
      validateApplicationUrlBindings(candidate.template.urlTemplate, candidate.template.urlBindings);
    }
    if (candidate.template?.queryFlowProof) {
      validateAngularQueryFlowProof(candidate.template.queryFlowProof);
    }
    if (candidate.template?.publisherRequestContract !== null) {
      validatePublisherRequestContractReconciliation(candidate.template.publisherRequestContract);
    }
    if (candidate.template?.publisherResponseContract !== null) {
      validatePublisherResponseContractReconciliation(candidate.template.publisherResponseContract);
    }
    validateDestinationProof({
      baseResolution: candidate.graphSource?.baseResolution,
      urlTemplate: candidate.template?.urlTemplate,
      destinationProof: candidate.graphSource?.destinationProof,
      evidence: candidate.graphSource?.evidence,
    });
    if (sha256(canonicalJson(candidate.template)) !== candidate.templateSha256
      || sha256(canonicalJson(candidate.template?.request)) !== candidate.requestTemplateSha256
      || sha256(canonicalJson(candidate.graphSource)) !== candidate.graphSourceSha256
      || sha256(canonicalJson(candidate.graphSource?.destinationProof)) !== candidate.destinationProofSha256
      || sha256(canonicalJson(candidate.evidenceRoots)) !== candidate.evidenceRootsSha256
      || sha256(canonicalJson(core)) !== hypothesisSha256) {
      throw new TypeError('application protocol hypothesis candidate digest is invalid');
    }
    ids.add(candidate.id);
  }
  const actualSelected = value.candidates.filter(candidate => candidate.selected).map(candidate => candidate.id).sort();
  if (new Set(value.selectedCandidateIds).size !== value.selectedCandidateIds.length
    || value.selectedCandidateIds.some(id => !CANDIDATE_ID.test(id) || !ids.has(id))
    || canonicalJson(actualSelected) !== canonicalJson([...value.selectedCandidateIds].sort())) {
    throw new TypeError('application protocol selected candidates are inconsistent');
  }
  const { hypothesisSetSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== hypothesisSetSha256) {
    throw new TypeError('application protocol hypothesis set digest is invalid');
  }
  return value;
}

export const applicationProtocolHypothesisLimits = Object.freeze({ maxHypotheses: MAX_HYPOTHESES });
