import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileColdLifecyclePlan } from './cold-lifecycle-plan.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PLACEHOLDER = /\{([^}]+)\}/gu;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function placeholders(urlTemplate) {
  return [...new Set([...String(urlTemplate).matchAll(PLACEHOLDER)].map(match => match[1]))].sort();
}

function pointer(name) {
  return `/${name.replace(/~/gu, '~0').replace(/\//gu, '~1')}`;
}

function exactStringField(claim, status, name) {
  const response = claim.responses.find(item => item.status === String(status));
  const matches = response?.fields?.filter(field => field.pointer === pointer(name)
    && field.projectionComplete !== false
    && canonicalJson(field.types) === canonicalJson(['string'])) ?? [];
  return response?.representation === 'json' && matches.length === 1 ? matches[0] : null;
}

function statusClaim(claim, status, representation) {
  const matches = claim.responses.filter(item => item.status === String(status)
    && item.representation === representation);
  return matches.length === 1 ? matches[0] : null;
}

function protocolDigest(candidate) {
  const values = [
    candidate.template?.headerSecurityIntent?.protocolClaimDigest,
    candidate.template?.publisherRequestContract?.protocolClaimDigest,
    candidate.template?.publisherResponseContract?.protocolClaimDigest,
  ].filter(Boolean);
  const unique = [...new Set(values)];
  return unique.length === 1 ? unique[0] : null;
}

function bodyArgumentFields(candidate) {
  const request = candidate.template?.request;
  if (!['json', 'form_urlencoded'].includes(request?.bodyEncoding)
    || request.body?.kind !== 'object') return null;
  const fields = [];
  for (const field of request.body.fields ?? []) {
    if (field?.value?.kind !== 'argument') return null;
    fields.push({ field: field.key, argument: field.value.name });
  }
  return fields.length > 0 ? {
    encoding: request.bodyEncoding,
    fields: fields.sort((left, right) => left.field.localeCompare(right.field)),
  } : null;
}

function candidateClaim(candidate, protocolClaims) {
  const digest = protocolDigest(candidate);
  const matches = protocolClaims.filter(claim => claim.claimDigest === digest
    && claim.method === candidate.template?.method
    && claim.urlTemplate === candidate.template?.urlTemplate
    && claim.dispatchAuthority === false);
  return matches.length === 1 ? matches[0] : null;
}

function relationshipCandidate(create, read, cleanup, protocolClaims) {
  const createClaim = candidateClaim(create, protocolClaims);
  const readClaim = candidateClaim(read, protocolClaims);
  const cleanupClaim = candidateClaim(cleanup, protocolClaims);
  if (!createClaim || !readClaim || !cleanupClaim
    || read.template.urlTemplate !== cleanup.template.urlTemplate
    || create.graphSource?.destinationProof?.targetOrigin
      !== read.graphSource?.destinationProof?.targetOrigin
    || create.graphSource?.destinationProof?.targetOrigin
      !== cleanup.graphSource?.destinationProof?.targetOrigin
    || create.graphSource?.destinationProof?.kind !== 'publisher-sdk-endpoint-table'
    || read.graphSource?.destinationProof?.kind !== 'publisher-sdk-endpoint-table'
    || cleanup.graphSource?.destinationProof?.kind !== 'publisher-sdk-endpoint-table') return null;

  const collection = placeholders(create.template.urlTemplate);
  const item = placeholders(read.template.urlTemplate);
  const context = item.filter(name => collection.includes(name));
  const identityTargets = item.filter(name => !collection.includes(name));
  const body = bodyArgumentFields(create);
  if (identityTargets.length !== 1 || context.length !== collection.length || !body) return null;
  const bodyFields = body.fields;
  const identityTarget = identityTargets[0];
  const identityBody = bodyFields.filter(field => field.field === identityTarget);
  if (identityBody.length !== 1 || !exactStringField(readClaim, 200, identityTarget)) return null;

  const stateFields = bodyFields.filter(field => field !== identityBody[0]).map(field => ({
    ...field,
    responseField: exactStringField(readClaim, 200, field.field),
  }));
  if (stateFields.length < 1 || stateFields.some(field => !field.responseField)
    || !statusClaim(createClaim, 201, 'json')
    || !statusClaim(readClaim, 200, 'json')
    || !statusClaim(readClaim, 404, 'json')
    || !statusClaim(cleanupClaim, 204, 'empty')) return null;

  const requiredContext = claim => claim.request.parameters
    .filter(parameter => parameter.in === 'path' && parameter.required === true)
    .map(parameter => parameter.name).sort();
  if (canonicalJson(requiredContext(createClaim)) !== canonicalJson(collection)
    || canonicalJson(requiredContext(readClaim)) !== canonicalJson(item)
    || canonicalJson(requiredContext(cleanupClaim)) !== canonicalJson(item)) return null;

  return {
    create,
    read,
    cleanup,
    createClaim,
    readClaim,
    cleanupClaim,
    context,
    identityTarget,
    identityArgument: identityBody[0].argument,
    bodyEncoding: body.encoding,
    bodyFields,
    stateFields,
  };
}

function exactBooleanField(claim, status, name) {
  const response = claim.responses.find(item => item.status === String(status));
  const matches = response?.fields?.filter(field => field.pointer === pointer(name)
    && field.projectionComplete !== false
    && canonicalJson(field.types) === canonicalJson(['boolean'])) ?? [];
  return response?.representation === 'json' && matches.length === 1 ? matches[0] : null;
}

function scalarIntegerAllowsOne(constraint) {
  return constraint?.types?.includes('integer') === true
    && (constraint.minimum === undefined || constraint.minimum <= 1)
    && (constraint.maximum === undefined || constraint.maximum >= 1)
    && (constraint.exclusiveMinimum === undefined || constraint.exclusiveMinimum < 1)
    && (constraint.exclusiveMaximum === undefined || constraint.exclusiveMaximum > 1)
    && (constraint.enum === undefined || constraint.enum.includes(1));
}

function normalizedIdentityName(value) {
  const normalized = String(value).toLowerCase().replace(/[^a-z0-9]+/gu, '');
  if (normalized.endsWith('ies') && normalized.length > 3) return `${normalized.slice(0, -3)}y`;
  if (normalized.endsWith('s') && normalized.length > 1) return normalized.slice(0, -1);
  return normalized;
}

function memberSelector(pointerValue) {
  const parts = String(pointerValue).slice(1).split('/')
    .map(part => part.replaceAll('~1', '/').replaceAll('~0', '~'));
  return parts.length > 0 && parts.every(part => /^[A-Za-z_][A-Za-z0-9_]*$/u.test(part))
    ? `$.${parts.join('.')}[*]` : null;
}

function semanticAbsenceRelationshipCandidate(create, read, cleanup, list, protocolClaims) {
  const createClaim = candidateClaim(create, protocolClaims);
  const readClaim = candidateClaim(read, protocolClaims);
  const cleanupClaim = candidateClaim(cleanup, protocolClaims);
  const listClaim = candidateClaim(list, protocolClaims);
  if (!createClaim || !readClaim || !cleanupClaim || !listClaim
    || create.template.urlTemplate !== list.template.urlTemplate
    || read.template.urlTemplate !== cleanup.template.urlTemplate
    || new Set([create, read, cleanup, list]
      .map(item => item.graphSource?.destinationProof?.targetOrigin)).size !== 1
    || [create, read, cleanup, list].some(item =>
      item.graphSource?.destinationProof?.kind !== 'publisher-sdk-endpoint-table')) return null;

  const collection = placeholders(create.template.urlTemplate);
  const item = placeholders(read.template.urlTemplate);
  const context = item.filter(name => collection.includes(name));
  const identityTargets = item.filter(name => !collection.includes(name));
  const body = bodyArgumentFields(create);
  if (identityTargets.length !== 1 || context.length !== collection.length
    || body?.encoding !== 'form_urlencoded') return null;
  const bodyFields = body.fields;
  const identityTarget = identityTargets[0];
  const identityBody = bodyFields.filter(field => field.field === identityTarget);
  if (identityBody.length !== 1 || !exactStringField(readClaim, 200, identityTarget)
    || !statusClaim(createClaim, 200, 'json') || !statusClaim(readClaim, 200, 'json')
    || !statusClaim(cleanupClaim, 200, 'json') || !statusClaim(listClaim, 200, 'json')
    || !exactStringField(cleanupClaim, 200, identityTarget)
    || !exactBooleanField(cleanupClaim, 200, 'deleted')) return null;

  const stateFields = bodyFields.filter(field => field !== identityBody[0]).map(field => ({
    ...field,
    responseField: exactStringField(readClaim, 200, field.field),
  }));
  if (stateFields.length < 1 || stateFields.some(field => !field.responseField)) return null;

  const listResponse = listClaim.responses.find(item => item.status === '200'
    && item.representation === 'json');
  const identitySuffix = `/*${pointer(identityTarget)}`;
  const identityFields = listResponse?.fields.filter(field =>
    field.pointer.endsWith(identitySuffix)
    && field.projectionComplete !== false
    && canonicalJson(field.types) === canonicalJson(['string'])) ?? [];
  const completionFields = listResponse?.fields.filter(field => /^\/[^/]+$/u.test(field.pointer)
    && field.projectionComplete !== false
    && canonicalJson(field.types) === canonicalJson(['boolean'])) ?? [];
  if (identityFields.length !== 1 || completionFields.length !== 1) return null;
  const memberPointer = identityFields[0].pointer.slice(0, -identitySuffix.length);
  const selector = memberSelector(memberPointer);
  if (!selector) return null;

  const query = listClaim.request.parameters.filter(parameter => parameter.in === 'query'
    && parameter.projectionComplete !== false);
  const identityFilters = query.filter(parameter =>
    canonicalJson(parameter.constraint?.types) === canonicalJson(['array'])
    && parameter.constraint?.items?.types?.includes('string') === true
    && (parameter.constraint.minItems === undefined || parameter.constraint.minItems <= 1)
    && (parameter.constraint.maxItems === undefined || parameter.constraint.maxItems >= 1)
    && normalizedIdentityName(parameter.name) === normalizedIdentityName(identityTarget));
  const bounds = query.filter(parameter => scalarIntegerAllowsOne(parameter.constraint));
  if (identityFilters.length !== 1 || bounds.length !== 1
    || identityFilters[0].name === bounds[0].name) return null;
  const transport = list.graphSource?.publisherTransportProof?.requestMaterializer;
  if (transport?.bodyEncoding !== 'path_versioned_form_or_json'
    || !transport.closureParts?.includes('query-routing')
    || !transport.closureParts?.includes('payload-encoding')) return null;

  const requiredContext = claim => claim.request.parameters
    .filter(parameter => parameter.in === 'path' && parameter.required === true)
    .map(parameter => parameter.name).sort();
  if (canonicalJson(requiredContext(createClaim)) !== canonicalJson(collection)
    || canonicalJson(requiredContext(listClaim)) !== canonicalJson(collection)
    || canonicalJson(requiredContext(readClaim)) !== canonicalJson(item)
    || canonicalJson(requiredContext(cleanupClaim)) !== canonicalJson(item)) return null;

  return {
    create,
    read,
    cleanup,
    absence: list,
    createClaim,
    readClaim,
    cleanupClaim,
    absenceClaim: listClaim,
    context,
    identityTarget,
    identityArgument: identityBody[0].argument,
    bodyEncoding: body.encoding,
    bodyFields,
    stateFields,
    absenceProof: {
      identityQueryParameter: identityFilters[0].name,
      boundQueryParameter: bounds[0].name,
      selector,
      memberPointer,
      identityItemPointer: pointer(identityTarget),
      completenessPointer: completionFields[0].pointer,
    },
  };
}

function routeClaimFor(protocol, routeClaims) {
  const matches = routeClaims.filter(claim => claim.functionHint === protocol.operationId
    && claim.method === protocol.method && claim.urlTemplate === protocol.urlTemplate);
  return matches.length === 1 ? matches[0] : null;
}

function argumentValue(name) {
  return { kind: 'argument', name };
}

function responseValue(nodeId, output) {
  return { kind: 'response', nodeId, output };
}

function pathBindings(names, relationship, { responseIdentity = null } = {}) {
  return names.map(name => ({
    name,
    value: name === relationship.identityTarget && responseIdentity
      ? responseValue(responseIdentity.nodeId, responseIdentity.output)
      : argumentValue(name === relationship.identityTarget
        ? relationship.identityArgument
        : name),
  }));
}

function responseOutputs(relationship) {
  return [{
    name: 'identity',
    pointer: pointer(relationship.identityTarget),
    valueType: 'scalar',
  }, ...relationship.stateFields.map((field, index) => ({
    name: `state_${index}`,
    pointer: pointer(field.field),
    valueType: 'scalar',
  }))];
}

function synthesizePlan(relationship, descriptionRootSha256) {
  const itemNames = placeholders(relationship.read.template.urlTemplate);
  const collectionNames = placeholders(relationship.create.template.urlTemplate);
  const outputs = responseOutputs(relationship);
  const stateAssertions = relationship.stateFields.map((field, index) => ({
    observedOutput: `state_${index}`,
    expected: argumentValue(field.argument),
  }));
  const argumentNames = [...new Set([
    ...relationship.context,
    relationship.identityArgument,
    ...relationship.bodyFields.map(field => field.argument),
  ])].sort();
  return {
    schema: 'apc-cold-lifecycle-plan-candidate.v1',
    descriptionRootSha256,
    accountBinding: {
      kind: 'opaque_account',
      opaqueId: `publisher-sdk-lifecycle:${descriptionRootSha256.slice(0, 24)}`,
    },
    argumentNames,
    maximumEffects: 2,
    resources: [{
      class: 'publisher_resource',
      producerNodeId: 'provision',
      identityOutput: 'created_identity',
      readbackNodeIds: ['provision_readback', 'cleanup_guard', 'cleanup_readback'],
      compensationNodeId: null,
      cleanupNodeId: 'cleanup',
    }],
    nodes: [{
      id: 'initial_absence',
      role: 'read',
      operationId: relationship.readClaim.operationId,
      dependencies: [],
      pathBindings: pathBindings(itemNames, relationship),
      bodyFields: null,
      response: { successStatuses: [404], outputs: [] },
      effect: { resourceClass: null },
      guard: null,
      settlement: null,
    }, {
      id: 'provision',
      role: 'provision',
      operationId: relationship.createClaim.operationId,
      dependencies: ['initial_absence'],
      pathBindings: pathBindings(collectionNames, relationship),
      bodyFields: relationship.bodyFields.map(field => ({
        name: field.field,
        value: argumentValue(field.argument),
      })),
      response: {
        successStatuses: [201],
        outputs: [{
          name: 'created_identity',
          pointer: pointer(relationship.identityTarget),
          valueType: 'scalar',
        }],
      },
      effect: {
        class: 'reversible_write',
        resourceClass: 'publisher_resource',
        settlementNodeId: 'provision_readback',
      },
      guard: { kind: 'precondition_status', nodeId: 'initial_absence', expectedStatus: 404 },
      settlement: {
        kind: 'body_assertions',
        identity: [{ observedOutput: 'identity', expected: argumentValue(relationship.identityArgument) }],
        state: stateAssertions,
      },
    }, {
      id: 'provision_readback',
      role: 'readback',
      operationId: relationship.readClaim.operationId,
      dependencies: ['provision'],
      pathBindings: pathBindings(itemNames, relationship),
      bodyFields: null,
      response: { successStatuses: [200], outputs },
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }, {
      id: 'cleanup_guard',
      role: 'readback',
      operationId: relationship.readClaim.operationId,
      dependencies: ['provision_readback'],
      pathBindings: pathBindings(itemNames, relationship, {
        responseIdentity: { nodeId: 'provision_readback', output: 'identity' },
      }),
      bodyFields: null,
      response: { successStatuses: [200], outputs },
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }, {
      id: 'cleanup',
      role: 'cleanup',
      operationId: relationship.cleanupClaim.operationId,
      dependencies: ['cleanup_guard'],
      pathBindings: pathBindings(itemNames, relationship, {
        responseIdentity: { nodeId: 'cleanup_guard', output: 'identity' },
      }),
      bodyFields: null,
      response: { successStatuses: [204], outputs: [] },
      effect: {
        class: 'idempotent_write',
        resourceClass: 'publisher_resource',
        settlementNodeId: 'cleanup_readback',
      },
      guard: {
        kind: 'owned_fresh_state_assertion',
        nodeId: 'cleanup_guard',
        identity: {
          observedOutput: 'identity',
          expected: responseValue('provision_readback', 'identity'),
        },
        state: stateAssertions,
      },
      settlement: { kind: 'status', expectedStatus: 404 },
    }, {
      id: 'cleanup_readback',
      role: 'readback',
      operationId: relationship.readClaim.operationId,
      dependencies: ['cleanup', 'cleanup_guard'],
      pathBindings: pathBindings(itemNames, relationship, {
        responseIdentity: { nodeId: 'cleanup_guard', output: 'identity' },
      }),
      bodyFields: null,
      response: { successStatuses: [404], outputs: [] },
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }],
    result: { nodeId: 'provision_readback', output: 'identity' },
  };
}

function synthesizeSemanticAbsencePlan(relationship, descriptionRootSha256) {
  const itemNames = placeholders(relationship.read.template.urlTemplate);
  const collectionNames = placeholders(relationship.create.template.urlTemplate);
  const outputs = responseOutputs(relationship);
  const stateAssertions = relationship.stateFields.map((field, index) => ({
    observedOutput: `state_${index}`,
    expected: argumentValue(field.argument),
  }));
  const argumentNames = [...new Set([
    ...relationship.context,
    relationship.identityArgument,
    ...relationship.bodyFields.map(field => field.argument),
  ])].sort();
  const absenceResponse = () => ({
    successStatuses: [200],
    correlation: {
      schema: 'apc-response-correlation-candidate.v1',
      cardinality: 'exactly_zero',
      collection: {
        context: '$response.body',
        selector: relationship.absenceProof.selector,
        type: { type: 'jsonpath', version: 'rfc9535' },
        maximumItems: 1,
        completeness: {
          kind: 'boolean_terminal',
          pointer: relationship.absenceProof.completenessPointer,
          value: false,
        },
      },
      predicates: [{
        itemPointer: relationship.absenceProof.identityItemPointer,
        expected: argumentValue(relationship.identityArgument),
      }],
      projections: [],
    },
  });
  const absenceQueryBindings = () => [{
    name: relationship.absenceProof.identityQueryParameter,
    encoding: 'indexed_singleton',
    value: argumentValue(relationship.identityArgument),
  }, {
    name: relationship.absenceProof.boundQueryParameter,
    value: { kind: 'literal', value: 1 },
  }];
  return {
    schema: 'apc-cold-lifecycle-plan-candidate.v1',
    descriptionRootSha256,
    accountBinding: {
      kind: 'opaque_account',
      opaqueId: `publisher-sdk-lifecycle:${descriptionRootSha256.slice(0, 24)}`,
    },
    argumentNames,
    maximumEffects: 2,
    resources: [{
      class: 'publisher_resource',
      producerNodeId: 'provision',
      identityOutput: 'created_identity',
      readbackNodeIds: ['provision_readback', 'cleanup_guard', 'cleanup_readback'],
      compensationNodeId: null,
      cleanupNodeId: 'cleanup',
    }],
    nodes: [{
      id: 'initial_absence',
      role: 'read',
      operationId: relationship.absenceClaim.operationId,
      dependencies: [],
      pathBindings: pathBindings(collectionNames, relationship),
      queryBindings: absenceQueryBindings(),
      bodyFields: null,
      response: absenceResponse(),
      effect: { resourceClass: null },
      guard: null,
      settlement: null,
    }, {
      id: 'provision',
      role: 'provision',
      operationId: relationship.createClaim.operationId,
      dependencies: ['initial_absence'],
      pathBindings: pathBindings(collectionNames, relationship),
      bodyFields: relationship.bodyFields.map(field => ({
        name: field.field,
        value: argumentValue(field.argument),
      })),
      response: {
        successStatuses: [200],
        outputs: [{
          name: 'created_identity',
          pointer: pointer(relationship.identityTarget),
          valueType: 'scalar',
        }],
      },
      effect: {
        class: 'reversible_write',
        resourceClass: 'publisher_resource',
        settlementNodeId: 'provision_readback',
      },
      guard: { kind: 'precondition_correlation_absence', nodeId: 'initial_absence' },
      settlement: {
        kind: 'body_assertions',
        identity: [{
          observedOutput: 'identity', expected: argumentValue(relationship.identityArgument),
        }],
        state: stateAssertions,
      },
    }, {
      id: 'provision_readback',
      role: 'readback',
      operationId: relationship.readClaim.operationId,
      dependencies: ['provision'],
      pathBindings: pathBindings(itemNames, relationship),
      bodyFields: null,
      response: { successStatuses: [200], outputs },
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }, {
      id: 'cleanup_guard',
      role: 'readback',
      operationId: relationship.readClaim.operationId,
      dependencies: ['provision_readback'],
      pathBindings: pathBindings(itemNames, relationship, {
        responseIdentity: { nodeId: 'provision_readback', output: 'identity' },
      }),
      bodyFields: null,
      response: { successStatuses: [200], outputs },
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }, {
      id: 'cleanup',
      role: 'cleanup',
      operationId: relationship.cleanupClaim.operationId,
      dependencies: ['cleanup_guard'],
      pathBindings: pathBindings(itemNames, relationship, {
        responseIdentity: { nodeId: 'cleanup_guard', output: 'identity' },
      }),
      bodyFields: null,
      response: { successStatuses: [200], outputs: [{
        name: 'deleted_identity', pointer: pointer(relationship.identityTarget), valueType: 'scalar',
      }, {
        name: 'deleted', pointer: '/deleted', valueType: 'scalar',
      }] },
      effect: {
        class: 'idempotent_write',
        resourceClass: 'publisher_resource',
        settlementNodeId: 'cleanup_readback',
      },
      guard: {
        kind: 'owned_fresh_state_assertion',
        nodeId: 'cleanup_guard',
        identity: {
          observedOutput: 'identity',
          expected: responseValue('provision_readback', 'identity'),
        },
        state: stateAssertions,
      },
      settlement: { kind: 'correlation_absence' },
    }, {
      id: 'cleanup_readback',
      role: 'readback',
      operationId: relationship.absenceClaim.operationId,
      dependencies: ['cleanup'],
      pathBindings: pathBindings(collectionNames, relationship),
      queryBindings: absenceQueryBindings(),
      bodyFields: null,
      response: absenceResponse(),
      effect: { resourceClass: 'publisher_resource' },
      guard: null,
      settlement: null,
    }],
    result: { nodeId: 'provision_readback', output: 'identity' },
  };
}

function unavailable(reasonCodes, diagnostics = {}) {
  return {
    schema: 'apc-publisher-sdk-lifecycle-byproduct.v1',
    status: 'unavailable',
    reasonCodes: [...new Set(reasonCodes)].sort(),
    diagnostics,
    candidate: null,
    authority: false,
  };
}

export function compilePublisherSdkLifecycleByproduct({
  hypothesisSet,
  protocolClaims = [],
  routeClaims = [],
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  if (!Array.isArray(protocolClaims) || !Array.isArray(routeClaims)) {
    throw new TypeError('publisher SDK lifecycle inputs are invalid');
  }
  const selected = ledger.candidates.filter(candidate => candidate.selected);
  const creates = selected.filter(candidate => candidate.template?.method === 'POST');
  const reads = selected.filter(candidate => candidate.template?.method === 'GET');
  const cleanups = selected.filter(candidate => candidate.template?.method === 'DELETE');
  const matches = [];
  for (const create of creates) for (const read of reads) for (const cleanup of cleanups) {
    const candidate = relationshipCandidate(create, read, cleanup, protocolClaims);
    if (candidate) matches.push({ ...candidate, absenceMode: 'status' });
    for (const list of reads) {
      const semantic = semanticAbsenceRelationshipCandidate(
        create,
        read,
        cleanup,
        list,
        protocolClaims,
      );
      if (semantic) matches.push({ ...semantic, absenceMode: 'filtered_collection' });
    }
  }
  if (matches.length !== 1) {
    return unavailable([
      matches.length === 0
        ? 'publisher_sdk_reversible_crud_motif_unproved'
        : 'publisher_sdk_reversible_crud_motif_ambiguous',
    ], {
      selectedOperations: selected.length,
      createCandidates: creates.length,
      readCandidates: reads.length,
      cleanupCandidates: cleanups.length,
      motifMatches: matches.length,
    });
  }
  const relation = matches[0];
  const selectedProtocols = [
    relation.createClaim,
    relation.readClaim,
    relation.cleanupClaim,
    ...(relation.absenceClaim ? [relation.absenceClaim] : []),
  ];
  const selectedRouteClaims = selectedProtocols.map(claim => routeClaimFor(claim, routeClaims));
  if (selectedRouteClaims.some(claim => !claim)) {
    return unavailable(['publisher_sdk_lifecycle_route_claim_unproved']);
  }
  const descriptionRoots = [...new Set(selectedProtocols.map(claim => claim.source.descriptionSha256))];
  const referenceRoots = [...new Set(selectedProtocols.map(claim => claim.source.referenceSetSha256))];
  if (descriptionRoots.length !== 1 || !SHA256_HEX.test(descriptionRoots[0] ?? '')
    || referenceRoots.length !== 1) {
    return unavailable(['publisher_sdk_lifecycle_description_root_unclosed']);
  }
  const descriptionRootSha256 = descriptionRoots[0];
  const inventory = {
    schema: 'apc-api-description-inspection-result.v1',
    status: 'compiled_nonauthoritative',
    source: {
      bodySha256: descriptionRootSha256,
      referenceSet: referenceRoots[0] === null ? null : {
        referenceSetDigest: referenceRoots[0],
      },
    },
    operations: [],
    claims: selectedRouteClaims,
    protocolClaims: selectedProtocols,
    dispatchAuthority: false,
    dispatched: false,
  };
  const plan = relation.absenceMode === 'filtered_collection'
    ? synthesizeSemanticAbsencePlan(relation, descriptionRootSha256)
    : synthesizePlan(relation, descriptionRootSha256);
  const applicationSecurityBindings = {
    schema: 'apc-application-security-operation-bindings.v1',
    hypothesisSet: ledger,
    bindings: [
      { operationId: relation.createClaim.operationId, candidateId: relation.create.id },
      { operationId: relation.readClaim.operationId, candidateId: relation.read.id },
      { operationId: relation.cleanupClaim.operationId, candidateId: relation.cleanup.id },
      ...(relation.absenceClaim ? [{
        operationId: relation.absenceClaim.operationId,
        candidateId: relation.absence.id,
      }] : []),
    ].sort((left, right) => left.operationId.localeCompare(right.operationId)),
  };
  const coldPlan = compileColdLifecyclePlan({ inventory, plan, applicationSecurityBindings });
  const motif = {
    class: relation.absenceMode === 'filtered_collection'
      ? 'publisher_collection_item_semantic_absence_crud'
      : 'publisher_collection_item_reversible_crud',
    contextArguments: relation.context,
    identity: {
      targetPlaceholder: relation.identityTarget,
      argument: relation.identityArgument,
      responsePointer: pointer(relation.identityTarget),
    },
    state: relation.stateFields.map(field => ({
      requestField: field.field,
      argument: field.argument,
      responsePointer: field.responseField.pointer,
    })),
    operationIds: {
      provision: relation.createClaim.operationId,
      readback: relation.readClaim.operationId,
      cleanup: relation.cleanupClaim.operationId,
      ...(relation.absenceClaim ? { absence: relation.absenceClaim.operationId } : {}),
    },
    absence: relation.absenceProof ? {
      mode: 'exact_zero_filtered_complete_collection',
      queryParameter: relation.absenceProof.identityQueryParameter,
      boundParameter: relation.absenceProof.boundQueryParameter,
      selector: relation.absenceProof.selector,
      completenessPointer: relation.absenceProof.completenessPointer,
    } : { mode: 'declared_absent_status' },
  };
  const core = {
    schema: 'apc-publisher-sdk-lifecycle-candidate.v1',
    status: 'compiled_nonauthoritative',
    motif,
    hypothesisSetSha256: ledger.hypothesisSetSha256,
    descriptionRootSha256,
    referenceSetSha256: referenceRoots[0],
    plan,
    compilerInputs: {
      inventory,
      applicationSecurityBindings,
    },
    coldPlan,
    securityBindingMode: 'value_free_publisher_sdk_bearer_intent',
    targetCodeExecuted: false,
    dispatchAuthority: false,
  };
  const candidate = { ...core, candidateDigest: sha256(canonicalJson(core)) };
  return {
    schema: 'apc-publisher-sdk-lifecycle-byproduct.v1',
    status: 'candidate_emitted',
    reasonCodes: [],
    diagnostics: {
      selectedOperations: selected.length,
      motifMatches: 1,
      graphNodes: coldPlan.graph.nodes.length,
      lifecyclePhases: coldPlan.lifecycle.phases.length,
    },
    candidate,
    authority: false,
  };
}

export function validatePublisherSdkLifecycleCandidate(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new TypeError(`publisher SDK lifecycle candidate is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-publisher-sdk-lifecycle-candidate.v1'
    || value.status !== 'compiled_nonauthoritative'
    || value.dispatchAuthority !== false || value.targetCodeExecuted !== false
    || value.securityBindingMode !== 'value_free_publisher_sdk_bearer_intent'
    || !SHA256_HEX.test(value.candidateDigest ?? '')
    || !SHA256_HEX.test(value.descriptionRootSha256 ?? '')) {
    throw new TypeError('publisher SDK lifecycle candidate envelope is invalid');
  }
  const { candidateDigest, ...core } = value;
  if (candidateDigest !== sha256(canonicalJson(core))) {
    throw new TypeError('publisher SDK lifecycle candidate digest is invalid');
  }
  const rebuilt = compileColdLifecyclePlan({
    inventory: value.compilerInputs?.inventory,
    plan: value.plan,
    applicationSecurityBindings: value.compilerInputs?.applicationSecurityBindings,
  });
  if (canonicalJson(rebuilt) !== canonicalJson(value.coldPlan)) {
    throw new TypeError('publisher SDK lifecycle candidate does not reproduce its cold plan');
  }
  return value;
}

export function recompilePublisherSdkLifecycleCandidate(input, { accountBinding } = {}) {
  const candidate = validatePublisherSdkLifecycleCandidate(input);
  if (!accountBinding || !['opaque_account', 'opaque_test_account'].includes(accountBinding.kind)
    || typeof accountBinding.opaqueId !== 'string' || accountBinding.opaqueId.length < 1
    || Buffer.byteLength(accountBinding.opaqueId, 'utf8') > 256) {
    throw new TypeError('publisher SDK lifecycle account binding is invalid');
  }
  return compileColdLifecyclePlan({
    inventory: candidate.compilerInputs.inventory,
    plan: {
      ...candidate.plan,
      accountBinding: JSON.parse(canonicalJson(accountBinding)),
    },
    applicationSecurityBindings: candidate.compilerInputs.applicationSecurityBindings,
  });
}
