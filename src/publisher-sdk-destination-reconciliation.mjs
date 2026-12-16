import { createDestinationProof } from './destination-proof.mjs';

function exactRelativeMatch(operation, claim) {
  return operation?.publisherEndpoint?.pathTemplate === claim?.route
    && operation?.method === claim?.method
    && typeof claim?.urlTemplate === 'string'
    && typeof claim?.origin === 'string'
    && claim.urlTemplate.startsWith(`${claim.origin}/`)
    && claim.dispatchAuthority === false;
}

function protocolEvidence(claim) {
  return {
    role: 'publisher-api-description-route-origin',
    byteStart: 0,
    byteEnd: 1,
    sha256: claim.claimDigest,
    sourceUrl: claim.source.descriptionUrl,
    representation: 'api-description-protocol-claim',
    provenance: {
      mode: 'api-description-protocol-claim',
      descriptionSha256: claim.source.descriptionSha256,
      protocolClaimSha256: claim.claimDigest,
      referenceSetSha256: claim.source.referenceSetSha256,
      generatedAnchorValid: true,
    },
  };
}

function publisherInputLocations(claim) {
  const parameters = claim.request?.parameters ?? [];
  if (parameters.some(parameter => !['path', 'query'].includes(parameter.in))) return null;
  return parameters.map(parameter => ({ name: parameter.name, location: parameter.in }))
    .sort((left, right) => left.location.localeCompare(right.location)
      || left.name.localeCompare(right.name));
}

export function reconcilePublisherSdkDestinations({ operations = [], protocolClaims = [] } = {}) {
  if (!Array.isArray(operations) || !Array.isArray(protocolClaims)) {
    throw new TypeError('publisher SDK destination reconciliation inputs are invalid');
  }
  const output = [];
  const reconciled = [];
  const refusals = [];
  for (const operation of operations) {
    if (!operation?.publisherEndpoint || operation.urlTemplate) {
      output.push(operation);
      continue;
    }
    const matches = protocolClaims.filter(claim => exactRelativeMatch(operation, claim));
    if (matches.length !== 1) {
      output.push(operation);
      refusals.push({
        operationId: operation.id,
        reasonCode: matches.length === 0
          ? 'publisher_sdk_destination_protocol_claim_missing'
          : 'publisher_sdk_destination_protocol_claim_ambiguous',
      });
      continue;
    }
    const claim = matches[0];
    const evidence = [...operation.evidence, protocolEvidence(claim)];
    const inputLocations = publisherInputLocations(claim);
    const closed = {
      ...operation,
      urlTemplate: claim.urlTemplate,
      baseResolution: 'publisher-protocol-claim',
      destinationProof: createDestinationProof({
        kind: 'publisher-sdk-endpoint-table',
        transport: 'https-client',
        urlTemplate: claim.urlTemplate,
        evidence,
        sourceClass: 'publisher-endpoint-call-with-pinned-protocol-claim',
      }),
      evidence,
      ...(inputLocations ? { inputLocations } : {}),
      publisherDestinationReconciliation: {
        schema: 'apc-publisher-sdk-destination-reconciliation.v1',
        status: 'independently_corroborated',
        protocolClaimDigest: claim.claimDigest,
        descriptionSha256: claim.source.descriptionSha256,
        targetOrigin: claim.origin,
        dispatchAuthority: false,
      },
    };
    output.push(closed);
    reconciled.push({
      operationId: operation.id,
      protocolClaimDigest: claim.claimDigest,
      targetOrigin: claim.origin,
    });
  }
  return {
    schema: 'apc-publisher-sdk-destination-reconciliation-report.v1',
    operations: output,
    reconciled,
    refusals,
    dispatchAuthority: false,
  };
}
