import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const JSON_MEDIA = /^(?:application|text)\/(?:[^;]+\+)?json(?:;|$)/iu;
const EXACT_SUCCESS = /^2\d\d$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function exactOperationMatch(operation, claim) {
  return operation?.method === claim?.method && operation?.urlTemplate === claim?.urlTemplate;
}

function projectionPointer(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2_048) return null;
  const parts = value.split('/').filter(Boolean);
  if (parts.length === 0 || parts.some(part => !/^[A-Za-z0-9_$.-]+$/u.test(part))) return null;
  return `/${parts.map(part => part.replace(/~/gu, '~0').replace(/\//gu, '~1')).join('/')}`;
}

function sourceEvidence(claim) {
  return {
    role: 'publisher-response-contract',
    sha256: claim.claimDigest,
    sourceUrl: claim.source.descriptionUrl,
    representation: 'api-description',
    provenance: {
      mode: 'api-description-protocol-claim',
      descriptionSha256: claim.source.descriptionSha256,
      referenceSetSha256: claim.source.referenceSetSha256,
      generatedAnchorValid: true,
    },
  };
}

function conflict(operation, claim, reasonCodes, details) {
  const core = {
    schema: 'apc-publisher-response-contract-conflict.v1',
    operationId: operation.id,
    protocolClaimDigest: claim.claimDigest,
    reasonCodes: uniqueSorted(reasonCodes),
    details,
  };
  return { ...core, reasonCode: core.reasonCodes[0], conflictDigest: sha256(canonicalJson(core)) };
}

function reconcileOne(operation, claim) {
  const mediaDirectedDecoder = operation.response?.decoder === 'publisher-media-type-directed'
    && operation.publisherTransportProof?.responseDecoder?.status === 'structurally_closed'
    && operation.publisherTransportProof.responseDecoder.targetCodeExecuted === false;
  const emptyStatusDecoder = operation.response?.decoder === 'text'
    || mediaDirectedDecoder;
  if (claim.projectionComplete !== true || claim.dispatchAuthority !== false
    || operation.response?.decoder !== 'json' && !emptyStatusDecoder) {
    return { status: 'partial', reasonCode: 'publisher_response_contract_incomplete' };
  }
  const jsonResponses = claim.responses.filter(response => EXACT_SUCCESS.test(response.status)
    && response.representation === 'json' && JSON_MEDIA.test(response.mediaType ?? ''));
  const decoderEmptyStatuses = mediaDirectedDecoder
    ? operation.publisherTransportProof.responseDecoder.emptySuccessStatuses ?? []
    : null;
  const emptyResponses = emptyStatusDecoder ? claim.responses.filter(response =>
    EXACT_SUCCESS.test(response.status) && response.representation === 'empty'
      && (decoderEmptyStatuses === null
        || decoderEmptyStatuses.includes(Number(response.status)))) : [];
  const representation = jsonResponses.length > 0
    && operation.response?.decoder !== 'text' ? 'json'
      : emptyResponses.length > 0 ? 'empty' : null;
  const responses = representation === 'json' ? jsonResponses : emptyResponses;
  if (!representation || responses.length === 0) {
    return { status: 'partial', reasonCode: 'publisher_response_success_status_unproved' };
  }
  if (representation === 'empty' && (operation.response.projections ?? []).length > 0) {
    return {
      status: 'conflict',
      conflict: conflict(operation, claim, ['publisher_response_projection_conflict'], {
        undeclaredArtifactProjections: [...operation.response.projections].sort(),
      }),
    };
  }
  const allFields = responses.flatMap(response => response.fields
    .filter(field => field.projectionComplete !== false));
  const projections = [];
  const missing = [];
  for (const artifactProjection of operation.response.projections ?? []) {
    const pointer = projectionPointer(artifactProjection);
    const matches = pointer === null ? [] : allFields.filter(field => field.pointer === pointer);
    if (matches.length === 0) {
      missing.push(artifactProjection);
      continue;
    }
    const types = uniqueSorted(matches.flatMap(field => field.types ?? []));
    projections.push({ artifactProjection, responsePointer: pointer, types });
  }
  if (missing.length > 0) {
    return {
      status: 'conflict',
      conflict: conflict(operation, claim, ['publisher_response_projection_conflict'], {
        undeclaredArtifactProjections: missing.sort(),
      }),
    };
  }
  const evidence = sourceEvidence(claim);
  const declaredOutcomes = claim.responses
    .filter(response => /^\d{3}$/u.test(response.status)
      && ['empty', 'json'].includes(response.representation)
      && response.projectionComplete === true)
    .map(response => ({
      status: Number(response.status),
      representation: response.representation,
    }))
    .sort((left, right) => left.status - right.status
      || left.representation.localeCompare(right.representation));
  const declaredFields = uniqueSorted(allFields.map(field => field.pointer)).map(pointer => ({
    pointer,
    types: uniqueSorted(allFields.filter(field => field.pointer === pointer).flatMap(field => field.types ?? [])),
    requiredInEverySuccessResponse: responses.every(response => response.fields
      .some(field => field.pointer === pointer && field.required === true)),
  }));
  const core = {
    schema: 'apc-publisher-response-contract-reconciliation.v1',
    status: 'independently-corroborated',
    operationId: operation.id,
    protocolClaimDigest: claim.claimDigest,
    descriptionUrl: claim.source.descriptionUrl,
    descriptionSha256: claim.source.descriptionSha256,
    referenceSetSha256: claim.source.referenceSetSha256,
    representation,
    successStatuses: uniqueSorted(responses.map(response => response.status)).map(Number),
    declaredOutcomes,
    declaredFields,
    projections: projections.sort((left, right) => left.artifactProjection.localeCompare(right.artifactProjection)),
    wholeBodyProjectionAllowed: representation === 'json',
    evidence,
    effectSemanticsProved: false,
    settlementProved: false,
    dispatchAuthority: false,
  };
  return {
    status: 'corroborated',
    reconciliation: { ...core, reconciliationSha256: sha256(canonicalJson(core)) },
  };
}

export function validatePublisherResponseContractReconciliation(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`publisher response contract is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-publisher-response-contract-reconciliation.v1'
    || value.status !== 'independently-corroborated' || typeof value.operationId !== 'string'
    || !SHA256_HEX.test(value.protocolClaimDigest ?? '') || typeof value.descriptionUrl !== 'string'
    || !SHA256_HEX.test(value.descriptionSha256 ?? '')
    || value.referenceSetSha256 !== null && !SHA256_HEX.test(value.referenceSetSha256 ?? '')
    || !['empty', 'json'].includes(value.representation)
    || !Array.isArray(value.successStatuses)
    || value.successStatuses.length < 1 || value.successStatuses.some(status => !Number.isInteger(status)
      || status < 200 || status > 299)
    || value.declaredOutcomes !== undefined && !Array.isArray(value.declaredOutcomes)
    || !Array.isArray(value.declaredFields) || !Array.isArray(value.projections)
    || value.wholeBodyProjectionAllowed !== (value.representation === 'json')
    || value.effectSemanticsProved !== false || value.settlementProved !== false
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.reconciliationSha256 ?? '')) {
    throw new TypeError('publisher response contract envelope is invalid');
  }
  const statuses = [...new Set(value.successStatuses)].sort((left, right) => left - right);
  if (canonicalJson(statuses) !== canonicalJson(value.successStatuses)
    || value.evidence?.role !== 'publisher-response-contract'
    || value.evidence.sha256 !== value.protocolClaimDigest
    || value.evidence.sourceUrl !== value.descriptionUrl
    || value.evidence.provenance?.generatedAnchorValid !== true
    || value.evidence.provenance.descriptionSha256 !== value.descriptionSha256
    || value.evidence.provenance.referenceSetSha256 !== value.referenceSetSha256) {
    throw new TypeError('publisher response contract evidence is invalid');
  }
  const outcomes = [];
  const outcomeKeys = new Set();
  for (const outcome of value.declaredOutcomes ?? []) {
    if (!outcome || typeof outcome !== 'object' || Array.isArray(outcome)
      || canonicalJson(Object.keys(outcome).sort())
        !== canonicalJson(['representation', 'status'])
      || !Number.isInteger(outcome.status) || outcome.status < 100 || outcome.status > 599
      || !['empty', 'json'].includes(outcome.representation)
      || outcomeKeys.has(`${outcome.status}:${outcome.representation}`)) {
      throw new TypeError('publisher response contract declared outcome is invalid');
    }
    outcomeKeys.add(`${outcome.status}:${outcome.representation}`);
    outcomes.push(outcome);
  }
  if (canonicalJson(outcomes) !== canonicalJson([...outcomes].sort((left, right) =>
    left.status - right.status || left.representation.localeCompare(right.representation)))
    || value.declaredOutcomes !== undefined && value.successStatuses.some(status =>
      !outcomes.some(outcome => outcome.status === status
        && outcome.representation === value.representation))) {
    throw new TypeError('publisher response contract declared outcomes are inconsistent');
  }
  if (value.representation === 'empty'
    && (value.declaredFields.length !== 0 || value.projections.length !== 0)) {
    throw new TypeError('publisher empty response contract must not declare body fields');
  }
  const seen = new Set();
  for (const field of value.declaredFields) {
    if (typeof field?.pointer !== 'string' || !field.pointer.startsWith('/')
      || !Array.isArray(field.types)
      || canonicalJson(uniqueSorted(field.types)) !== canonicalJson(field.types)
      || typeof field.requiredInEverySuccessResponse !== 'boolean' || seen.has(field.pointer)) {
      throw new TypeError('publisher response contract declared field is invalid');
    }
    seen.add(field.pointer);
  }
  if (canonicalJson([...value.declaredFields].sort((left, right) => left.pointer.localeCompare(right.pointer)))
    !== canonicalJson(value.declaredFields)) {
    throw new TypeError('publisher response contract declared fields are not canonical');
  }
  seen.clear();
  for (const projection of value.projections) {
    if (typeof projection?.artifactProjection !== 'string'
      || projection.responsePointer !== projectionPointer(projection.artifactProjection)
      || !Array.isArray(projection.types)
      || canonicalJson(uniqueSorted(projection.types)) !== canonicalJson(projection.types)
      || seen.has(projection.artifactProjection)) {
      throw new TypeError('publisher response contract projection is invalid');
    }
    seen.add(projection.artifactProjection);
  }
  if (canonicalJson([...value.projections].sort((left, right) => left.artifactProjection.localeCompare(right.artifactProjection)))
    !== canonicalJson(value.projections)) {
    throw new TypeError('publisher response contract projections are not canonical');
  }
  const { reconciliationSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== reconciliationSha256) {
    throw new TypeError('publisher response contract digest is invalid');
  }
  return value;
}

export function reconcileApplicationResponseContracts({ operations = [], protocolClaims = [] } = {}) {
  if (!Array.isArray(operations) || !Array.isArray(protocolClaims)) {
    throw new TypeError('application response contract reconciliation inputs are invalid');
  }
  const output = [];
  const corroborated = [];
  const conflicts = [];
  const partial = [];
  for (const operation of operations) {
    const matches = protocolClaims.filter(claim => exactOperationMatch(operation, claim));
    if (matches.length !== 1) {
      output.push(operation);
      if (matches.length > 1) partial.push({ operationId: operation.id, reasonCode: 'publisher_response_contract_ambiguous' });
      continue;
    }
    const result = reconcileOne(operation, matches[0]);
    if (result.status === 'conflict') {
      conflicts.push(result.conflict);
      output.push({
        ...operation,
        publisherResponseContractConflict: result.conflict,
      });
      continue;
    }
    if (result.status === 'partial') {
      output.push(operation);
      partial.push({ operationId: operation.id, protocolClaimDigest: matches[0].claimDigest, reasonCode: result.reasonCode });
      continue;
    }
    output.push({ ...operation, publisherResponseContract: result.reconciliation });
    corroborated.push({
      operationId: operation.id,
      reconciliationSha256: result.reconciliation.reconciliationSha256,
      protocolClaimDigest: result.reconciliation.protocolClaimDigest,
    });
  }
  return {
    schema: 'apc-application-response-contract-reconciliation-report.v1',
    operations: output,
    corroborated,
    conflicts,
    partial,
  };
}
