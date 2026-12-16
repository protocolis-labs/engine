import { compileApplicationRequestTemplate } from './application-request-template.mjs';

const PLACEHOLDER = /\{([^}]+)\}/gu;

function exactMatch(operation, claim) {
  return operation?.method === claim?.method
    && operation?.urlTemplate === claim?.urlTemplate;
}

function property(key, argumentName) {
  return {
    type: 'ObjectProperty',
    computed: false,
    method: false,
    shorthand: false,
    key: { type: 'StringLiteral', value: key },
    value: { type: 'Identifier', name: argumentName },
  };
}

function literalProperty(key, value) {
  return {
    type: 'ObjectProperty',
    computed: false,
    method: false,
    shorthand: false,
    key: { type: 'StringLiteral', value: key },
    value: { type: 'StringLiteral', value },
  };
}

function objectNode(properties) {
  return { type: 'ObjectExpression', properties };
}

function materialize(operation, claim, argumentNames) {
  const transport = operation.publisherTransportProof;
  if (transport?.requestMaterializer?.status !== 'structurally_closed'
    || transport?.responseDecoder?.status !== 'structurally_closed'
    || transport.targetCodeExecuted !== false || transport.dispatchAuthority !== false) {
    return { reasonCode: 'publisher_sdk_transport_unproved' };
  }
  if (claim?.projectionComplete !== true || claim.dispatchAuthority !== false) {
    return { reasonCode: 'publisher_sdk_protocol_claim_incomplete' };
  }
  const declaredArguments = new Set(argumentNames);
  const placeholders = [...operation.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]);
  if (placeholders.some(name => !declaredArguments.has(name))) {
    return { reasonCode: 'publisher_sdk_path_argument_unbound' };
  }
  const parameters = claim.request?.parameters ?? [];
  const unsupportedRequired = parameters.filter(parameter => parameter.required === true
    && parameter.in !== 'path');
  if (unsupportedRequired.length > 0) {
    return { reasonCode: 'publisher_sdk_required_parameter_materialization_unsupported' };
  }
  const pathParameters = parameters.filter(parameter => parameter.in === 'path').map(item => item.name).sort();
  if (JSON.stringify([...new Set(placeholders)].sort()) !== JSON.stringify(pathParameters)) {
    return { reasonCode: 'publisher_sdk_path_contract_mismatch' };
  }
  const requestBody = claim.request?.body ?? null;
  let bodyNode = null;
  let implicitBodyEncoding = null;
  const headers = [];
  if (requestBody !== null) {
    if (!['application/json', 'application/x-www-form-urlencoded'].includes(requestBody.mediaType)
      || requestBody.shape?.kind !== 'object') {
      return { reasonCode: 'publisher_sdk_request_body_contract_unsupported' };
    }
    const writable = requestBody.shape.fields.filter(field => field.readOnly !== true);
    const missing = requestBody.shape.declaredRequiredFields.filter(name => !declaredArguments.has(name));
    if (missing.length > 0) return { reasonCode: 'publisher_sdk_required_body_argument_unbound' };
    bodyNode = objectNode(writable.filter(field => declaredArguments.has(field.name))
      .map(field => property(field.name, field.name)));
    implicitBodyEncoding = requestBody.mediaType === 'application/json' ? 'json' : 'form_urlencoded';
    headers.push(literalProperty('content-type', requestBody.mediaType === 'application/json'
      ? transport.requestMaterializer.defaultContentType
      : 'application/x-www-form-urlencoded'));
  }
  const requestTemplate = compileApplicationRequestTemplate({
    bodyNode,
    headersNode: objectNode(headers),
    definitions: new Map(),
    parameterNames: argumentNames,
    argumentNames,
    implicitBodyEncoding,
    transportClosure: 'proved',
  });
  return {
    operation: {
      ...operation,
      requestTemplate,
      bodySymbols: requestTemplate.boundArguments,
      response: { decoder: 'publisher-media-type-directed', projections: [] },
      publisherSdkRequestMaterialization: {
        schema: 'apc-publisher-sdk-request-materialization.v1',
        status: 'independently_corroborated',
        protocolClaimDigest: claim.claimDigest,
        requestMaterializerEvidenceSha256: (Array.isArray(transport.requestMaterializer.evidence)
          ? transport.requestMaterializer.evidence : [transport.requestMaterializer.evidence])
          .map(item => item.sha256).sort(),
        responseDecoderEvidenceSha256: transport.responseDecoder.evidence.map(item => item.sha256).sort(),
        targetCodeExecuted: false,
        dispatchAuthority: false,
      },
    },
  };
}

export function reconcilePublisherSdkRequests({ operations = [], protocolClaims = [], argumentNames = [] } = {}) {
  if (!Array.isArray(operations) || !Array.isArray(protocolClaims) || !Array.isArray(argumentNames)) {
    throw new TypeError('publisher SDK request reconciliation inputs are invalid');
  }
  const output = [];
  const reconciled = [];
  const refusals = [];
  for (const operation of operations) {
    if (!operation.publisherEndpoint || operation.requestTemplate) {
      output.push(operation);
      continue;
    }
    const matches = protocolClaims.filter(claim => exactMatch(operation, claim));
    if (matches.length !== 1) {
      output.push(operation);
      refusals.push({
        operationId: operation.id,
        reasonCode: matches.length === 0
          ? 'publisher_sdk_protocol_claim_missing' : 'publisher_sdk_protocol_claim_ambiguous',
      });
      continue;
    }
    const result = materialize(operation, matches[0], [...new Set(argumentNames)].sort());
    if (!result.operation) {
      output.push(operation);
      refusals.push({ operationId: operation.id, reasonCode: result.reasonCode });
      continue;
    }
    output.push(result.operation);
    reconciled.push({
      operationId: operation.id,
      protocolClaimDigest: matches[0].claimDigest,
      requestTemplateSha256: result.operation.requestTemplate.templateSha256,
    });
  }
  return {
    schema: 'apc-publisher-sdk-request-reconciliation-report.v1',
    operations: output,
    reconciled,
    refusals,
    dispatchAuthority: false,
  };
}
