import { createHash } from 'node:crypto';

import { test as isArazzoRuntimeExpression } from '@swaggerexpert/arazzo-runtime-expression';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const HTTP_METHODS = new Set(['delete', 'get', 'head', 'patch', 'post', 'put']);
const MAX_RELATIONSHIPS = 128;
const MAX_BINDINGS = 32;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationOperationRelationshipError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationOperationRelationshipError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationOperationRelationshipError(
      'application_relationship_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function pointerParts(reference) {
  if (typeof reference !== 'string' || !reference.startsWith('#/')) return null;
  try {
    return reference.slice(2).split('/').map(part => decodeURIComponent(part)
      .replace(/~1/gu, '/').replace(/~0/gu, '~'));
  } catch {
    return null;
  }
}

function resolveInternalReference(document, reference) {
  const parts = pointerParts(reference);
  if (!parts) return null;
  let current = document;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, part)) return null;
    current = current[part];
  }
  return current;
}

function resolvedObject(document, value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (typeof value.$ref !== 'string') return value;
  if (!value.$ref.startsWith('#/')) return null;
  const target = resolveInternalReference(document, value.$ref);
  return target && typeof target === 'object' && !Array.isArray(target) ? target : null;
}

function operationIndex(document, claims) {
  const byObject = new Map();
  const byOperationId = new Map();
  const byPointer = new Map();
  for (const [route, rawPathItem] of Object.entries(document.paths ?? {})) {
    const pathItem = resolvedObject(document, rawPathItem);
    if (!pathItem) continue;
    for (const method of HTTP_METHODS) {
      const operation = resolvedObject(document, pathItem[method]);
      if (!operation) continue;
      const matches = claims.filter(claim => claim.route === route && claim.method === method.toUpperCase());
      if (matches.length !== 1) continue;
      const claim = matches[0];
      byObject.set(operation, claim);
      byPointer.set(`#/paths/${route.replace(/~/gu, '~0').replace(/\//gu, '~1')}/${method}`, claim);
      if (typeof operation.operationId === 'string') {
        const existing = byOperationId.get(operation.operationId) ?? [];
        existing.push(claim);
        byOperationId.set(operation.operationId, existing);
      }
    }
  }
  return { byObject, byOperationId, byPointer };
}

function targetFromLink(link, index) {
  if (typeof link.operationId === 'string') {
    const matches = index.byOperationId.get(link.operationId) ?? [];
    return matches.length === 1 ? matches[0] : null;
  }
  if (typeof link.operationRef === 'string' && link.operationRef.startsWith('#/')) {
    return index.byPointer.get(link.operationRef) ?? null;
  }
  return null;
}

function consumerTarget(claim, rawName) {
  if (typeof rawName !== 'string' || rawName.length === 0) return null;
  let location = null;
  let name = rawName;
  const qualified = /^(path|query|header|cookie)\.(.+)$/u.exec(rawName);
  if (qualified) [, location, name] = qualified;
  const matches = (claim.request?.parameters ?? []).filter(parameter => parameter.name === name
    && (location === null || parameter.in === location));
  if (matches.length !== 1) return null;
  return { name, in: matches[0].in, required: matches[0].required === true };
}

function runtimeSource(raw, context = {}) {
  if (typeof raw !== 'string') {
    return {
      declaredExpression: null,
      expressionSha256: sha256(canonicalJson(raw)),
      source: {
        kind: 'publisher_literal', in: null, name: null, pointer: null,
        stepId: null, outputName: null, valueSha256: sha256(canonicalJson(raw)),
      },
    };
  }
  const expression = /^\{(\$[^{}]+)\}$/u.exec(raw)?.[1] ?? raw;
  if (!expression.startsWith('$') || !isArazzoRuntimeExpression(expression)) {
    return {
      declaredExpression: null,
      expressionSha256: sha256(raw),
      source: {
        kind: 'publisher_literal', in: null, name: null, pointer: null,
        stepId: null, outputName: null, valueSha256: sha256(raw),
      },
    };
  }
  let match = /^\$request\.(path|query|header)\.([^#]+)$/u.exec(expression);
  if (match) {
    return {
      declaredExpression: expression,
      expressionSha256: sha256(expression),
      source: {
        kind: 'producer_request_parameter', in: match[1], name: match[2], pointer: null,
        stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
      },
    };
  }
  match = /^\$request\.body(#.*)?$/u.exec(expression);
  if (match) {
    return {
      declaredExpression: expression,
      expressionSha256: sha256(expression),
      source: {
        kind: 'producer_request_body', in: 'body', name: null, pointer: match[1]?.slice(1) || '',
        stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
      },
    };
  }
  match = /^\$response\.body(#.*)?$/u.exec(expression);
  if (match) {
    return {
      declaredExpression: expression,
      expressionSha256: sha256(expression),
      source: {
        kind: 'producer_response_body', in: 'body', name: null, pointer: match[1]?.slice(1) || '',
        stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
      },
    };
  }
  match = /^\$response\.(header|query|path)\.([^#]+)$/u.exec(expression);
  if (match) {
    return {
      declaredExpression: expression,
      expressionSha256: sha256(expression),
      source: {
        kind: 'producer_response_parameter', in: match[1], name: match[2], pointer: null,
        stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
      },
    };
  }
  match = /^\$inputs\.([^#]+)(#.*)?$/u.exec(expression);
  if (match) {
    return {
      declaredExpression: expression,
      expressionSha256: sha256(expression),
      source: {
        kind: 'workflow_input', in: null, name: match[1], pointer: match[2]?.slice(1) || '',
        stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
      },
    };
  }
  return {
    declaredExpression: expression,
    expressionSha256: sha256(expression),
    source: {
      kind: 'unsupported_runtime_expression', in: null, name: null, pointer: null,
      stepId: context.stepId ?? null, outputName: context.outputName ?? null, valueSha256: null,
    },
  };
}

function recovery(bindings, consumer) {
  const requiredPath = (consumer.request?.parameters ?? [])
    .filter(parameter => parameter.in === 'path' && parameter.required === true);
  if (requiredPath.length === 0) {
    return { recoveryClass: 'unresolved', recoveryIndependentOfMutationResponse: false };
  }
  const material = [];
  for (const parameter of requiredPath) {
    const matches = bindings.filter(binding => binding.target.in === 'path'
      && binding.target.name === parameter.name);
    if (matches.length !== 1) {
      return { recoveryClass: 'unresolved', recoveryIndependentOfMutationResponse: false };
    }
    material.push(matches[0].source.kind);
  }
  const requestKinds = new Set(['producer_request_parameter', 'producer_request_body', 'workflow_input']);
  const responseKinds = new Set(['producer_response_body', 'producer_response_parameter']);
  if (material.every(kind => requestKinds.has(kind))) {
    return { recoveryClass: 'request_derived', recoveryIndependentOfMutationResponse: true };
  }
  if (material.every(kind => responseKinds.has(kind))) {
    return { recoveryClass: 'response_dependent', recoveryIndependentOfMutationResponse: false };
  }
  if (material.every(kind => requestKinds.has(kind) || responseKinds.has(kind))) {
    return { recoveryClass: 'mixed', recoveryIndependentOfMutationResponse: false };
  }
  return { recoveryClass: 'unresolved', recoveryIndependentOfMutationResponse: false };
}

function declaredResponseStatuses(claim) {
  return [...new Set((claim.responses ?? [])
    .map(response => response?.status)
    .filter(status => /^(?:[1-5][0-9]{2}|default)$/u.test(status ?? '')))].sort();
}

function relationship({ sourceKind, producer, consumer, bindings, source, gaps = [] }) {
  const canonicalBindings = [...bindings].sort((left, right) => left.target.in.localeCompare(right.target.in)
    || left.target.name.localeCompare(right.target.name));
  const classification = recovery(canonicalBindings, consumer);
  const identity = {
    sourceKind,
    producerClaimDigest: producer.claimDigest,
    consumerClaimDigest: consumer.claimDigest,
    bindings: canonicalBindings,
    source,
  };
  const core = {
    schema: 'apc-publisher-operation-relationship.v1',
    id: `application-relationship-${sha256(canonicalJson(identity)).slice(0, 16)}`,
    sourceKind,
    producer: {
      operationId: producer.operationId,
      method: producer.method,
      route: producer.route,
      protocolClaimDigest: producer.claimDigest,
      declaredResponseStatuses: declaredResponseStatuses(producer),
      requiredPathParameters: (producer.request?.parameters ?? [])
        .filter(parameter => parameter.in === 'path' && parameter.required === true)
        .map(parameter => parameter.name).sort(),
    },
    consumer: {
      operationId: consumer.operationId,
      method: consumer.method,
      route: consumer.route,
      protocolClaimDigest: consumer.claimDigest,
      declaredResponseStatuses: declaredResponseStatuses(consumer),
      requiredPathParameters: (consumer.request?.parameters ?? [])
        .filter(parameter => parameter.in === 'path' && parameter.required === true)
        .map(parameter => parameter.name).sort(),
    },
    bindings: canonicalBindings,
    ...classification,
    gaps: [...new Set(gaps)].sort(),
    source,
    dispatchAuthority: false,
  };
  return { ...core, relationshipDigest: sha256(canonicalJson(core)) };
}

function linkBindings(link, consumer) {
  if (!link.parameters || typeof link.parameters !== 'object' || Array.isArray(link.parameters)) return [];
  const bindings = [];
  for (const [rawTarget, rawValue] of Object.entries(link.parameters)) {
    const target = consumerTarget(consumer, rawTarget);
    if (!target || bindings.length >= MAX_BINDINGS) continue;
    bindings.push({ target, ...runtimeSource(rawValue) });
  }
  return bindings;
}

export function projectOpenApiOperationRelationships({ document, source, protocolClaims = [] } = {}) {
  if (!document || typeof document !== 'object' || !source || !SHA256_HEX.test(source.bodySha256 ?? '')
    || !Array.isArray(protocolClaims)) {
    throw new ApplicationOperationRelationshipError(
      'application_relationship_input_invalid',
      'OpenAPI relationship projection requires one pinned description and its protocol claims',
    );
  }
  const index = operationIndex(document, protocolClaims);
  const output = [];
  for (const [route, rawPathItem] of Object.entries(document.paths ?? {}).sort(([left], [right]) => left.localeCompare(right))) {
    const pathItem = resolvedObject(document, rawPathItem);
    if (!pathItem) continue;
    for (const method of [...HTTP_METHODS].sort()) {
      const operation = resolvedObject(document, pathItem[method]);
      const producer = operation ? index.byObject.get(operation) : null;
      if (!operation || !producer) continue;
      for (const [status, rawResponse] of Object.entries(operation.responses ?? {}).sort(([left], [right]) => left.localeCompare(right))) {
        if (!/^2\d\d$/u.test(status)) continue;
        const response = resolvedObject(document, rawResponse);
        for (const [linkName, rawLink] of Object.entries(response?.links ?? {}).sort(([left], [right]) => left.localeCompare(right))) {
          const link = resolvedObject(document, rawLink);
          const consumer = link ? targetFromLink(link, index) : null;
          if (!link || !consumer || output.length >= MAX_RELATIONSHIPS) continue;
          const bindings = linkBindings(link, consumer);
          output.push(relationship({
            sourceKind: 'openapi_link',
            producer,
            consumer,
            bindings,
            source: {
              descriptionUrl: source.finalUrl,
              descriptionSha256: source.bodySha256,
              location: `#/paths/${route.replace(/~/gu, '~0').replace(/\//gu, '~1')}/${method}/responses/${status}/links/${linkName.replace(/~/gu, '~0').replace(/\//gu, '~1')}`,
            },
            gaps: bindings.length === 0 ? ['relationship_parameter_binding_missing'] : [],
          }));
        }
      }
    }
  }
  return output.sort((left, right) => left.id.localeCompare(right.id));
}

function claimForArazzoOperation(raw, claims) {
  if (typeof raw !== 'string') return null;
  let operationId = raw;
  const sourceExpression = /^\$sourceDescriptions\.[A-Za-z0-9_-]+\.(.+)$/u.exec(raw);
  if (sourceExpression) operationId = sourceExpression[1];
  const matches = claims.filter(claim => claim.operationId === operationId);
  return matches.length === 1 ? matches[0] : null;
}

function appendPointer(base, suffix) {
  if (!suffix) return base;
  if (!base) return suffix;
  return `${base}${suffix}`;
}

function arazzoBinding(value, producerStep, target) {
  if (typeof value !== 'string') return { target, ...runtimeSource(value) };
  const match = /^\$steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_.-]+)(#.*)?$/u.exec(value);
  if (!match || match[1] !== producerStep.stepId) return null;
  const output = producerStep.outputs?.[match[2]];
  const resolved = runtimeSource(output, { stepId: producerStep.stepId, outputName: match[2] });
  if (resolved.source.pointer !== null && match[3]) {
    resolved.source.pointer = appendPointer(resolved.source.pointer, match[3].slice(1));
  }
  resolved.declaredExpression = value;
  resolved.expressionSha256 = sha256(value);
  return { target, ...resolved };
}

export function projectArazzoOperationRelationships({ document, source, protocolClaims = [] } = {}) {
  if (!document || typeof document !== 'object' || !/^1\.(?:0|1)\.\d+$/u.test(document.arazzo ?? '')
    || !source || !SHA256_HEX.test(source.bodySha256 ?? '') || !Array.isArray(protocolClaims)) {
    throw new ApplicationOperationRelationshipError(
      'application_relationship_input_invalid',
      'Arazzo relationship projection requires one bounded 1.0/1.1 document and protocol claims',
    );
  }
  const output = [];
  for (const [workflowIndex, workflow] of (document.workflows ?? []).entries()) {
    if (!workflow || typeof workflow !== 'object' || !Array.isArray(workflow.steps)) continue;
    const prior = new Map();
    for (const [stepIndex, consumerStep] of workflow.steps.entries()) {
      const consumer = claimForArazzoOperation(consumerStep?.operationId, protocolClaims);
      if (!consumer) {
        if (typeof consumerStep?.stepId === 'string') prior.set(consumerStep.stepId, consumerStep);
        continue;
      }
      const grouped = new Map();
      for (const parameter of consumerStep.parameters ?? []) {
        if (!parameter || typeof parameter !== 'object' || typeof parameter.name !== 'string') continue;
        const target = consumerTarget(consumer, `${parameter.in}.${parameter.name}`);
        if (!target) continue;
        const reference = typeof parameter.value === 'string'
          ? /^\$steps\.([A-Za-z0-9_-]+)\.outputs\./u.exec(parameter.value) : null;
        const producerStep = reference ? prior.get(reference[1]) : null;
        if (!producerStep) continue;
        const producer = claimForArazzoOperation(producerStep.operationId, protocolClaims);
        const binding = producer ? arazzoBinding(parameter.value, producerStep, target) : null;
        if (!producer || !binding) continue;
        const key = `${producerStep.stepId}\0${producer.claimDigest}`;
        const group = grouped.get(key) ?? { producerStep, producer, bindings: [] };
        group.bindings.push(binding);
        grouped.set(key, group);
      }
      for (const group of grouped.values()) {
        if (output.length >= MAX_RELATIONSHIPS) break;
        output.push(relationship({
          sourceKind: 'arazzo_workflow',
          producer: group.producer,
          consumer,
          bindings: group.bindings,
          source: {
            descriptionUrl: source.finalUrl,
            descriptionSha256: source.bodySha256,
            location: `#/workflows/${workflowIndex}/steps/${stepIndex}`,
          },
          gaps: [],
        }));
      }
      if (typeof consumerStep?.stepId === 'string') prior.set(consumerStep.stepId, consumerStep);
    }
  }
  return output.sort((left, right) => left.id.localeCompare(right.id));
}

function validateEndpoint(value, field) {
  exactKeys(value, [
    'declaredResponseStatuses', 'method', 'operationId', 'protocolClaimDigest',
    'requiredPathParameters', 'route',
  ], field);
  if (value.operationId !== null && !NAME.test(value.operationId ?? '')
    || typeof value.method !== 'string' || typeof value.route !== 'string'
    || !SHA256_HEX.test(value.protocolClaimDigest ?? '') || !Array.isArray(value.requiredPathParameters)
    || !Array.isArray(value.declaredResponseStatuses)
    || value.declaredResponseStatuses.some(status => !/^(?:[1-5][0-9]{2}|default)$/u.test(status ?? ''))
    || canonicalJson([...new Set(value.declaredResponseStatuses)].sort())
      !== canonicalJson(value.declaredResponseStatuses)
    || value.requiredPathParameters.some(name => !NAME.test(name ?? ''))
    || canonicalJson([...new Set(value.requiredPathParameters)].sort())
      !== canonicalJson(value.requiredPathParameters)) {
    throw new ApplicationOperationRelationshipError('application_relationship_invalid', `${field} is invalid`);
  }
}

export function validatePublisherOperationRelationship(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationOperationRelationshipError('application_relationship_invalid', error.message);
  }
  exactKeys(value, [
    'bindings', 'consumer', 'dispatchAuthority', 'gaps', 'id', 'producer', 'recoveryClass',
    'recoveryIndependentOfMutationResponse', 'relationshipDigest', 'schema', 'source', 'sourceKind',
  ], 'relationship');
  if (value.schema !== 'apc-publisher-operation-relationship.v1'
    || !/^application-relationship-[a-f0-9]{16}$/u.test(value.id ?? '')
    || !['openapi_link', 'arazzo_workflow'].includes(value.sourceKind)
    || !['request_derived', 'response_dependent', 'mixed', 'unresolved'].includes(value.recoveryClass)
    || value.recoveryIndependentOfMutationResponse !== (value.recoveryClass === 'request_derived')
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.relationshipDigest ?? '')
    || !Array.isArray(value.bindings) || value.bindings.length > MAX_BINDINGS
    || !Array.isArray(value.gaps)) {
    throw new ApplicationOperationRelationshipError('application_relationship_invalid', 'relationship envelope is invalid');
  }
  validateEndpoint(value.producer, 'relationship.producer');
  validateEndpoint(value.consumer, 'relationship.consumer');
  exactKeys(value.source, ['descriptionSha256', 'descriptionUrl', 'location'], 'relationship.source');
  if (!SHA256_HEX.test(value.source.descriptionSha256 ?? '') || typeof value.source.descriptionUrl !== 'string'
    || typeof value.source.location !== 'string') {
    throw new ApplicationOperationRelationshipError('application_relationship_invalid', 'relationship source is invalid');
  }
  const targetKeys = new Set();
  for (const binding of value.bindings) {
    exactKeys(binding, ['declaredExpression', 'expressionSha256', 'source', 'target'], 'relationship.binding');
    exactKeys(binding.target, ['in', 'name', 'required'], 'relationship.binding.target');
    exactKeys(binding.source, ['in', 'kind', 'name', 'outputName', 'pointer', 'stepId', 'valueSha256'], 'relationship.binding.source');
    const targetKey = `${binding.target.in}:${binding.target.name}`;
    if (!['path', 'query', 'header', 'cookie'].includes(binding.target.in)
      || typeof binding.target.name !== 'string' || typeof binding.target.required !== 'boolean'
      || targetKeys.has(targetKey) || !SHA256_HEX.test(binding.expressionSha256 ?? '')
      || ![
        'producer_request_parameter', 'producer_request_body', 'producer_response_body',
        'producer_response_parameter', 'workflow_input', 'publisher_literal',
        'unsupported_runtime_expression',
      ].includes(binding.source.kind)) {
      throw new ApplicationOperationRelationshipError('application_relationship_invalid', 'relationship binding is invalid');
    }
    targetKeys.add(targetKey);
  }
  const inferred = recovery(value.bindings, {
    request: {
      parameters: value.consumer.requiredPathParameters.map(name => ({
        name, in: 'path', required: true,
      })),
    },
  });
  if (inferred.recoveryClass !== value.recoveryClass
    || inferred.recoveryIndependentOfMutationResponse !== value.recoveryIndependentOfMutationResponse) {
    throw new ApplicationOperationRelationshipError(
      'application_relationship_recovery_invalid',
      'relationship recoverability is inconsistent with its complete required-path bindings',
    );
  }
  const { relationshipDigest, ...core } = value;
  if (relationshipDigest !== sha256(canonicalJson(core))) {
    throw new ApplicationOperationRelationshipError('application_relationship_digest_invalid', 'relationship digest is invalid');
  }
  return value;
}

function hypothesisForClaim(ledger, digest) {
  const matches = ledger.candidates.filter(candidate => [
    candidate.template?.publisherRequestContract?.protocolClaimDigest,
    candidate.template?.publisherResponseContract?.protocolClaimDigest,
  ].includes(digest));
  return matches.length === 1 ? matches[0] : null;
}

export function compileApplicationOperationRelationshipSet({ hypothesisSet, relationships = [] } = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  if (!Array.isArray(relationships) || relationships.length > MAX_RELATIONSHIPS) {
    throw new ApplicationOperationRelationshipError('application_relationship_set_invalid', 'relationship set exceeds its budget');
  }
  const candidates = [];
  for (const input of relationships) {
    const relation = validatePublisherOperationRelationship(input);
    const producer = hypothesisForClaim(ledger, relation.producer.protocolClaimDigest);
    const consumer = hypothesisForClaim(ledger, relation.consumer.protocolClaimDigest);
    if (!producer || !consumer || producer.id === consumer.id) continue;
    const core = {
      id: relation.id,
      relationshipDigest: relation.relationshipDigest,
      producerCandidateId: producer.id,
      producerHypothesisSha256: producer.hypothesisSha256,
      consumerCandidateId: consumer.id,
      consumerHypothesisSha256: consumer.hypothesisSha256,
      relationship: relation,
    };
    candidates.push({ ...core, candidateDigest: sha256(canonicalJson(core)) });
  }
  candidates.sort((left, right) => left.id.localeCompare(right.id));
  const core = {
    schema: 'apc-application-operation-relationship-set.v1',
    hypothesisSetSha256: ledger.hypothesisSetSha256,
    candidates,
    dispatchAuthority: false,
  };
  return { ...core, relationshipSetSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationOperationRelationshipSet(input, { hypothesisSet } = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationOperationRelationshipError('application_relationship_set_invalid', error.message);
  }
  exactKeys(value, [
    'candidates', 'dispatchAuthority', 'hypothesisSetSha256', 'relationshipSetSha256', 'schema',
  ], 'relationshipSet');
  if (value.schema !== 'apc-application-operation-relationship-set.v1'
    || value.hypothesisSetSha256 !== ledger.hypothesisSetSha256
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.relationshipSetSha256 ?? '')
    || !Array.isArray(value.candidates) || value.candidates.length > MAX_RELATIONSHIPS) {
    throw new ApplicationOperationRelationshipError('application_relationship_set_invalid', 'relationship set envelope is invalid');
  }
  const ids = new Set();
  for (const candidate of value.candidates) {
    exactKeys(candidate, [
      'candidateDigest', 'consumerCandidateId', 'consumerHypothesisSha256', 'id',
      'producerCandidateId', 'producerHypothesisSha256', 'relationship', 'relationshipDigest',
    ], 'relationshipSet.candidate');
    const relation = validatePublisherOperationRelationship(candidate.relationship);
    const producer = ledger.candidates.find(item => item.id === candidate.producerCandidateId);
    const consumer = ledger.candidates.find(item => item.id === candidate.consumerCandidateId);
    const { candidateDigest, ...core } = candidate;
    if (ids.has(candidate.id) || candidate.id !== relation.id
      || candidate.relationshipDigest !== relation.relationshipDigest
      || producer?.hypothesisSha256 !== candidate.producerHypothesisSha256
      || consumer?.hypothesisSha256 !== candidate.consumerHypothesisSha256
      || !SHA256_HEX.test(candidateDigest ?? '') || candidateDigest !== sha256(canonicalJson(core))) {
      throw new ApplicationOperationRelationshipError('application_relationship_set_invalid', 'relationship candidate is detached');
    }
    ids.add(candidate.id);
  }
  const { relationshipSetSha256, ...core } = value;
  if (relationshipSetSha256 !== sha256(canonicalJson(core))) {
    throw new ApplicationOperationRelationshipError('application_relationship_set_digest_invalid', 'relationship set digest is invalid');
  }
  return value;
}

export const applicationOperationRelationshipLimits = Object.freeze({
  maxRelationships: MAX_RELATIONSHIPS,
  maxBindings: MAX_BINDINGS,
});
