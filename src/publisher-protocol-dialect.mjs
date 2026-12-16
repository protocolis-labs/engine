import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function unique(values) {
  return [...new Set(values.filter(value => value !== null && value !== undefined))].sort();
}

function unavailable(reasonCode) {
  return {
    schema: 'apc-publisher-protocol-dialect-byproduct.v1',
    status: 'unavailable',
    reasonCode,
    candidate: null,
    authority: false,
  };
}

function transportSummary(proof) {
  const evidence = proof?.evidence ?? [];
  return {
    requestChain: proof?.requestMaterializer?.closureParts ?? [],
    requestBodyEncoding: proof?.requestMaterializer?.bodyEncoding ?? null,
    requestMediaTypes: proof?.requestMaterializer?.mediaTypes ?? null,
    responseRepresentation: proof?.responseDecoder?.representationSelection ?? null,
    authorizationSchemes: proof?.authorizationMaterializer?.supportedSchemes ?? [],
    idempotency: proof?.idempotencyMaterializer ? {
      headerName: proof.idempotencyMaterializer.headerName,
      methods: proof.idempotencyMaterializer.v1Methods,
      generation: proof.idempotencyMaterializer.generation,
      apcBindingRequired: proof.idempotencyMaterializer.apcBindingRequired,
    } : null,
    evidenceSha256s: unique(evidence.map(item => item.sha256)),
  };
}

function operationSummary(operation) {
  return {
    operationId: operation.id,
    operationName: operation.operationName,
    method: operation.method,
    urlTemplate: operation.urlTemplate,
    protocolClaimDigest: operation.publisherRequestContract.protocolClaimDigest,
    requestMediaType: operation.publisherRequestContract.mediaType,
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    responseStatuses: operation.publisherResponseContract.successStatuses,
    responseRepresentation: operation.publisherResponseContract.representation,
    securityIntentSha256: operation.headerSecurityIntent.intentSha256,
  };
}

function operationSourceArtifacts(operation) {
  const values = operation.evidence
    .filter(item => item.provenance?.mode === 'direct'
      && typeof item.sourceUrl === 'string'
      && SHA256_HEX.test(item.provenance?.bundleSha256 ?? ''))
    .map(item => ({ url: item.sourceUrl, sha256: item.provenance.bundleSha256 }));
  const proof = operation.publisherTransportProof ?? {};
  for (const component of [
    proof.requestMaterializer,
    proof.responseDecoder,
    proof.authorizationMaterializer,
    proof.idempotencyMaterializer,
  ]) {
    if (typeof component?.sourceArtifactUrl === 'string'
      && SHA256_HEX.test(component?.sourceArtifactSha256 ?? '')) {
      values.push({ url: component.sourceArtifactUrl, sha256: component.sourceArtifactSha256 });
    }
    for (const evidence of Array.isArray(component?.evidence)
      ? component.evidence : component?.evidence ? [component.evidence] : []) {
      if (typeof evidence.sourceArtifactUrl === 'string'
        && SHA256_HEX.test(evidence.sourceArtifactSha256 ?? '')) {
        values.push({ url: evidence.sourceArtifactUrl, sha256: evidence.sourceArtifactSha256 });
      }
    }
  }
  return values;
}

export function compilePublisherProtocolDialectByproduct({ operations = [] } = {}) {
  if (!Array.isArray(operations)) throw new TypeError('publisher protocol dialect operations are invalid');
  const eligible = operations.filter(operation => (
    operation.destinationProof?.status === 'proved'
    && operation.destinationProof?.kind === 'publisher-sdk-endpoint-table'
    && operation.publisherSdkRequestMaterialization?.status === 'independently_corroborated'
    && operation.publisherRequestContract?.status === 'independently-corroborated'
    && operation.publisherResponseContract?.status === 'independently-corroborated'
    && operation.headerSecurityIntent?.status === 'independently-corroborated'
    && operation.publisherTransportProof?.targetCodeExecuted === false
    && operation.publisherTransportProof?.dispatchAuthority === false
  ));
  if (eligible.length === 0) return unavailable('publisher_protocol_dialect_evidence_unclosed');
  const origins = unique(eligible.map(operation => operation.destinationProof?.targetOrigin));
  if (origins.length !== 1) return unavailable('publisher_protocol_dialect_origin_ambiguous');
  const transportDigests = unique(eligible.map(operation => sha256(canonicalJson(
    transportSummary(operation.publisherTransportProof),
  ))));
  if (transportDigests.length !== 1) return unavailable('publisher_protocol_dialect_transport_ambiguous');
  const operationSet = eligible.map(operationSummary)
    .sort((left, right) => left.method.localeCompare(right.method)
      || left.urlTemplate.localeCompare(right.urlTemplate)
      || left.operationId.localeCompare(right.operationId));
  const sourceArtifacts = [...new Map(eligible.flatMap(operationSourceArtifacts)
    .map(item => [canonicalJson(item), item])).values()]
    .sort((left, right) => left.url.localeCompare(right.url));
  const hasMutation = operationSet.some(operation => !['GET', 'HEAD'].includes(operation.method));
  const core = {
    schema: 'apc-publisher-protocol-dialect.v1',
    status: 'compiled_nonauthoritative',
    targetOrigin: origins[0],
    sourceArtifacts,
    transport: transportSummary(eligible[0].publisherTransportProof),
    operations: operationSet,
    remainingObligations: unique([
      'broker-security-materialization',
      ...(hasMutation ? ['effect-semantics', 'independent-settlement'] : []),
      ...(operationSet.some(operation => operation.method === 'DELETE')
        ? ['terminal-absence-proof'] : []),
    ]),
    targetCodeExecuted: false,
    dispatchAuthority: false,
  };
  return {
    schema: 'apc-publisher-protocol-dialect-byproduct.v1',
    status: 'candidate_emitted',
    reasonCode: null,
    candidate: { ...core, dialectDigest: sha256(canonicalJson(core)) },
    authority: false,
  };
}

export function validatePublisherProtocolDialect(candidate) {
  let value;
  try {
    value = JSON.parse(canonicalJson(candidate));
  } catch (error) {
    throw new TypeError(`publisher protocol dialect is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-publisher-protocol-dialect.v1'
    || value.status !== 'compiled_nonauthoritative'
    || typeof value.targetOrigin !== 'string'
    || !Array.isArray(value.sourceArtifacts) || value.sourceArtifacts.length < 1
    || !Array.isArray(value.operations) || value.operations.length < 1
    || !Array.isArray(value.remainingObligations)
    || value.targetCodeExecuted !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.dialectDigest ?? '')) {
    throw new TypeError('publisher protocol dialect envelope is invalid');
  }
  const { dialectDigest, ...core } = value;
  if (sha256(canonicalJson(core)) !== dialectDigest) {
    throw new TypeError('publisher protocol dialect digest is invalid');
  }
  return value;
}
