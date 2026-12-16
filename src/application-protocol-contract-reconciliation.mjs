import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const JSON_MEDIA = /^(?:application|text)\/(?:[^;]+\+)?json(?:;|$)/iu;
const FORM_MEDIA = /^application\/x-www-form-urlencoded(?:;|$)/iu;

const sha256 = value => createHash('sha256').update(value).digest('hex');

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function literalType(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function typeCompatible(templateValue, declaredTypes) {
  if (templateValue?.kind !== 'literal' || !Array.isArray(declaredTypes) || declaredTypes.length === 0) return true;
  const actual = literalType(templateValue.value);
  return declaredTypes.includes(actual) || actual === 'integer' && declaredTypes.includes('number');
}

function exactOperationMatch(operation, claim) {
  return operation?.method === claim?.method
    && operation?.urlTemplate === claim?.urlTemplate;
}

function conflict(operation, claim, reasonCodes, details) {
  const core = {
    schema: 'apc-publisher-request-contract-conflict.v1',
    operationId: operation.id,
    protocolClaimDigest: claim.claimDigest,
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    reasonCodes: uniqueSorted(reasonCodes),
    details,
  };
  return {
    ...core,
    reasonCode: core.reasonCodes[0],
    conflictDigest: sha256(canonicalJson(core)),
  };
}

function reconcileOne(operation, claim) {
  const requestBody = claim.request?.body;
  const template = operation.requestTemplate;
  if (claim.projectionComplete !== true || claim.dispatchAuthority !== false
    || !requestBody?.shape || requestBody.shape.kind !== 'object'
    || (!JSON_MEDIA.test(requestBody.mediaType ?? '') && !FORM_MEDIA.test(requestBody.mediaType ?? ''))
    || template?.body?.kind !== 'object') {
    return { status: 'partial', reasonCode: 'publisher_request_contract_incomplete' };
  }
  const fields = new Map(requestBody.shape.fields.map(field => [field.name, field]));
  const bodyFields = new Map(template.body.fields.map(field => [field.key, field.value]));
  const requiredMissing = requestBody.shape.declaredRequiredFields.filter(name => !bodyFields.has(name));
  const readOnlyUsed = [...bodyFields.keys()].filter(name => fields.get(name)?.readOnly === true);
  const incompleteFields = [...bodyFields.keys()].filter(name => fields.get(name)?.projectionComplete === false);
  const literalTypeConflicts = [...bodyFields.entries()].filter(([name, value]) => {
    const field = fields.get(name);
    return field && !field.readOnly && !typeCompatible(value, field.constraint?.types);
  }).map(([name]) => name);
  const expectedEncoding = JSON_MEDIA.test(requestBody.mediaType) ? 'json' : 'form_urlencoded';
  const encodingConflict = template.bodyEncoding !== expectedEncoding;
  const reasonCodes = [
    ...(requiredMissing.length > 0 ? ['publisher_request_required_field_missing'] : []),
    ...(readOnlyUsed.length > 0 ? ['publisher_request_read_only_field_used'] : []),
    ...(incompleteFields.length > 0 ? ['publisher_request_field_projection_incomplete'] : []),
    ...(literalTypeConflicts.length > 0 ? ['publisher_request_literal_type_conflict'] : []),
    ...(encodingConflict ? ['publisher_request_media_type_conflict'] : []),
  ];
  if (reasonCodes.length > 0) {
    return {
      status: 'conflict',
      conflict: conflict(operation, claim, reasonCodes, {
        requiredMissing: requiredMissing.sort(),
        readOnlyUsed: readOnlyUsed.sort(),
        incompleteFields: incompleteFields.sort(),
        literalTypeConflicts: literalTypeConflicts.sort(),
        artifactBodyEncoding: template.bodyEncoding,
        publisherMediaType: requestBody.mediaType,
      }),
    };
  }
  const declaredFields = [...fields.keys()].sort();
  const artifactFields = [...bodyFields.keys()].sort();
  const core = {
    schema: 'apc-publisher-request-contract-reconciliation.v1',
    status: 'independently-corroborated',
    operationId: operation.id,
    protocolClaimDigest: claim.claimDigest,
    requestTemplateSha256: template.templateSha256,
    descriptionUrl: claim.source.descriptionUrl,
    descriptionSha256: claim.source.descriptionSha256,
    referenceSetSha256: claim.source.referenceSetSha256,
    mediaType: requestBody.mediaType,
    bodyKind: 'object',
    requiredFields: [...requestBody.shape.declaredRequiredFields].sort(),
    declaredFields,
    artifactFields,
    matchedDeclaredFields: artifactFields.filter(name => fields.has(name)),
    headerContractProved: false,
    effectSemanticsProved: false,
    settlementProved: false,
    dispatchAuthority: false,
  };
  return {
    status: 'corroborated',
    reconciliation: { ...core, reconciliationSha256: sha256(canonicalJson(core)) },
  };
}

export function validatePublisherRequestContractReconciliation(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`publisher request contract is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-publisher-request-contract-reconciliation.v1'
    || value.status !== 'independently-corroborated'
    || typeof value.operationId !== 'string'
    || !SHA256_HEX.test(value.protocolClaimDigest ?? '')
    || !SHA256_HEX.test(value.requestTemplateSha256 ?? '')
    || typeof value.descriptionUrl !== 'string'
    || !SHA256_HEX.test(value.descriptionSha256 ?? '')
    || value.referenceSetSha256 !== null && !SHA256_HEX.test(value.referenceSetSha256 ?? '')
    || (!JSON_MEDIA.test(value.mediaType ?? '') && !FORM_MEDIA.test(value.mediaType ?? ''))
    || value.bodyKind !== 'object'
    || !Array.isArray(value.requiredFields) || !Array.isArray(value.declaredFields)
    || !Array.isArray(value.artifactFields) || !Array.isArray(value.matchedDeclaredFields)
    || value.headerContractProved !== false || value.effectSemanticsProved !== false
    || value.settlementProved !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.reconciliationSha256 ?? '')) {
    throw new TypeError('publisher request contract envelope is invalid');
  }
  for (const field of ['requiredFields', 'declaredFields', 'artifactFields', 'matchedDeclaredFields']) {
    if (canonicalJson(uniqueSorted(value[field])) !== canonicalJson(value[field])) {
      throw new TypeError('publisher request contract fields are not canonical');
    }
  }
  if (value.requiredFields.some(name => !value.artifactFields.includes(name))
    || value.matchedDeclaredFields.some(name => !value.artifactFields.includes(name) || !value.declaredFields.includes(name))) {
    throw new TypeError('publisher request contract field coverage is inconsistent');
  }
  const { reconciliationSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== reconciliationSha256) {
    throw new TypeError('publisher request contract digest is invalid');
  }
  return value;
}

export function reconcileApplicationProtocolContracts({ operations = [], protocolClaims = [] } = {}) {
  if (!Array.isArray(operations) || !Array.isArray(protocolClaims)) {
    throw new TypeError('application protocol contract reconciliation inputs are invalid');
  }
  const output = [];
  const corroborated = [];
  const conflicts = [];
  const partial = [];
  for (const operation of operations) {
    if (!operation?.requestTemplate?.body) {
      output.push(operation);
      continue;
    }
    const matches = protocolClaims.filter(claim => exactOperationMatch(operation, claim));
    if (matches.length !== 1) {
      output.push(operation);
      if (matches.length > 1) partial.push({ operationId: operation.id, reasonCode: 'publisher_request_contract_ambiguous' });
      continue;
    }
    const result = reconcileOne(operation, matches[0]);
    if (result.status === 'conflict') {
      conflicts.push(result.conflict);
      output.push(operation);
      continue;
    }
    if (result.status === 'partial') {
      output.push(operation);
      partial.push({ operationId: operation.id, protocolClaimDigest: matches[0].claimDigest, reasonCode: result.reasonCode });
      continue;
    }
    const withContract = { ...operation, publisherRequestContract: result.reconciliation };
    output.push(withContract);
    corroborated.push({
      operationId: operation.id,
      reconciliationSha256: result.reconciliation.reconciliationSha256,
      protocolClaimDigest: result.reconciliation.protocolClaimDigest,
    });
  }
  return {
    schema: 'apc-application-protocol-contract-reconciliation-report.v1',
    operations: output,
    corroborated,
    conflicts,
    partial,
  };
}
