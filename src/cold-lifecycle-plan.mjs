import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { compileDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import { compileDeclaredPhaseLifecycleCandidate } from './declared-phase-lifecycle.mjs';
import { createDestinationProof } from './destination-proof.mjs';
import { compileOperationGraphCandidate } from './operation-graph.mjs';
import { compileOperationGraphCorrelationSettlementCandidate } from './operation-graph-correlation-settlement.mjs';
import { compileOperationGraphSettlementCandidate } from './operation-graph-settlement.mjs';
import { compileOperationGraphStatusSettlementCandidate } from './operation-graph-status-settlement.mjs';
import { compileResponseCorrelation, correlationVirtualSelector } from './response-correlation.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const OPERATION_ID = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const POINTER = /^\/(?:[^~\/]|~[01])*(?:\/(?:[^~\/]|~[01])*)*$/u;
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf).*)$/iu;
const READ_ROLES = new Set(['read', 'readback']);
const WRITE_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ColdLifecyclePlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ColdLifecyclePlanError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ColdLifecyclePlanError('cold_plan_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function operationClaims(inventory) {
  if (inventory?.schema !== 'apc-api-description-inspection-result.v1'
    || inventory.status !== 'compiled_nonauthoritative'
    || inventory.dispatchAuthority !== false || inventory.dispatched !== false
    || !SHA256_HEX.test(inventory.source?.bodySha256 ?? '')
    || !Array.isArray(inventory.protocolClaims) || !Array.isArray(inventory.claims)) {
    throw new ColdLifecyclePlanError(
      'cold_plan_inventory_invalid',
      'cold plan requires one pinned non-authoritative API-description inspection',
    );
  }
  const protocols = new Map();
  for (const claim of inventory.protocolClaims) {
    if (typeof claim.operationId !== 'string' || protocols.has(claim.operationId)) {
      throw new ColdLifecyclePlanError('cold_plan_claim_ambiguous', 'protocol operation IDs are missing or ambiguous');
    }
    protocols.set(claim.operationId, claim);
  }
  const routes = new Map();
  for (const claim of inventory.claims) {
    if (typeof claim.functionHint !== 'string') continue;
    if (!routes.has(claim.functionHint)) routes.set(claim.functionHint, []);
    routes.get(claim.functionHint).push(claim);
  }
  return { protocols, routes };
}

function applicationSecurityBindingMap(input, protocols) {
  if (input === null || input === undefined) return new Map();
  exactKeys(input, ['bindings', 'hypothesisSet', 'schema'], 'applicationSecurityBindings');
  if (input.schema !== 'apc-application-security-operation-bindings.v1'
    || !Array.isArray(input.bindings) || input.bindings.length < 1 || input.bindings.length > 32) {
    throw new ColdLifecyclePlanError(
      'cold_plan_application_security_invalid',
      'application security operation bindings have an invalid envelope',
    );
  }
  let ledger;
  try {
    ledger = validateApplicationProtocolHypothesisSet(input.hypothesisSet);
  } catch (error) {
    throw new ColdLifecyclePlanError('cold_plan_application_security_invalid', error.message);
  }
  const bindings = new Map();
  for (const [index, binding] of input.bindings.entries()) {
    exactKeys(binding, ['candidateId', 'operationId'], `applicationSecurityBindings.bindings[${index}]`);
    if (!OPERATION_ID.test(binding.operationId ?? '') || bindings.has(binding.operationId)) {
      throw new ColdLifecyclePlanError(
        'cold_plan_application_security_invalid',
        'application security operation binding IDs are invalid or duplicated',
      );
    }
    const protocol = protocols.get(binding.operationId);
    const candidate = ledger.candidates.find(item => item.id === binding.candidateId);
    const intent = candidate?.template?.headerSecurityIntent;
    const brokerIntents = intent?.intents?.filter(item => item.kind === 'broker_bearer') ?? [];
    if (!protocol || !candidate || candidate.selected !== true
      || candidate.template?.method !== protocol.method
      || candidate.template?.urlTemplate !== protocol.urlTemplate
      || intent?.protocolClaimDigest !== protocol.claimDigest
      || intent?.targetOrigin !== candidate.graphSource?.destinationProof?.targetOrigin
      || intent?.artifactMode !== 'bearer' || intent?.publisherMode !== protocol.security.mode
      || intent?.brokerBindingProved !== false || intent?.authorityValuesPresent !== false
      || intent?.materializationAuthority !== false || intent?.dispatchAuthority !== false
      || brokerIntents.length !== 1 || brokerIntents[0].headerName !== 'authorization'
      || brokerIntents[0].scheme !== 'bearer') {
      throw new ColdLifecyclePlanError(
        'cold_plan_application_security_unproved',
        `${binding.operationId} lacks one exact value-free publisher SDK bearer intent`,
      );
    }
    const allowedObligations = new Set([
      'effect_semantics_unproved',
      'independent_settlement_unproved',
      'request_security_materializer_unbound',
      'response_decoder_unproved',
      'response_projection_unproved',
      'response_success_status_unproved',
    ]);
    if (candidate.proofObligations.some(item => !allowedObligations.has(item))) {
      throw new ColdLifecyclePlanError(
        'cold_plan_application_security_unproved',
        `${binding.operationId} retains an obligation outside the lifecycle translation boundary`,
      );
    }
    bindings.set(binding.operationId, { candidate, intent });
  }
  return bindings;
}

function validatePlan(plan, inventory) {
  exactKeys(plan, [
    'accountBinding', 'argumentNames', 'descriptionRootSha256', 'maximumEffects', 'nodes', 'resources', 'result', 'schema',
  ], 'plan');
  if (plan.schema !== 'apc-cold-lifecycle-plan-candidate.v1'
    || plan.descriptionRootSha256 !== inventory.source.bodySha256
    || !Array.isArray(plan.argumentNames) || plan.argumentNames.length < 1 || plan.argumentNames.length > 32
    || plan.argumentNames.some(name => typeof name !== 'string' || !NAME.test(name))
    || new Set(plan.argumentNames).size !== plan.argumentNames.length
    || !Number.isInteger(plan.maximumEffects) || plan.maximumEffects < 1 || plan.maximumEffects > 6
    || !Array.isArray(plan.nodes) || plan.nodes.length < 1 || plan.nodes.length > 12
    || !Array.isArray(plan.resources) || plan.resources.length < 1 || plan.resources.length > 8) {
    throw new ColdLifecyclePlanError('cold_plan_invalid', 'cold lifecycle plan header or budgets are invalid');
  }
  exactKeys(plan.accountBinding, ['kind', 'opaqueId'], 'plan.accountBinding');
  if (!['opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(plan.accountBinding.kind)
    || typeof plan.accountBinding.opaqueId !== 'string' || plan.accountBinding.opaqueId.length < 1
    || Buffer.byteLength(plan.accountBinding.opaqueId, 'utf8') > 256) {
    throw new ColdLifecyclePlanError('cold_plan_account_invalid', 'cold lifecycle plan account binding is invalid');
  }
  exactKeys(plan.result, ['nodeId', 'output'], 'plan.result');
  return plan;
}

function normalizedValue(value, context) {
  if (value?.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], context.field);
    canonicalJson(value.value, { maxBytes: 16 * 1024 });
    return { kind: 'literal', value: JSON.parse(canonicalJson(value.value)) };
  }
  exactKeys(value, value?.kind === 'argument' ? ['kind', 'name'] : ['kind', 'nodeId', 'output'], context.field);
  if (value.kind === 'argument') {
    if (!context.argumentNames.has(value.name)) {
      throw new ColdLifecyclePlanError('cold_plan_argument_unbound', `${context.field} references an undeclared argument`);
    }
    return { kind: 'argument', name: value.name };
  }
  if (value.kind === 'response') {
    if (!NAME.test(value.nodeId ?? '') || !NAME.test(value.output ?? '')) {
      throw new ColdLifecyclePlanError('cold_plan_response_unbound', `${context.field} has an invalid response reference`);
    }
    const source = context.compiledNodes.get(value.nodeId);
    const output = source?.response.outputs.find(item => item.name === value.output);
    if (!source || !output) {
      throw new ColdLifecyclePlanError('cold_plan_response_unbound', `${context.field} references an unavailable prior output`);
    }
    return { kind: 'response', nodeId: value.nodeId, selector: output.selector };
  }
  throw new ColdLifecyclePlanError('cold_plan_value_invalid', `${context.field} has an unsupported symbolic value`);
}

function stringInvocationConstraint(constraint, field) {
  if (!constraint || !Array.isArray(constraint.types) || !constraint.types.includes('string')) {
    throw new ColdLifecyclePlanError(
      'cold_plan_argument_constraint_unsupported',
      `${field} does not admit APC's string-valued invocation ABI`,
    );
  }
  const normalized = { types: constraint.types.includes('null') ? ['null', 'string'] : ['string'] };
  for (const key of ['minLength', 'maxLength', 'pattern']) {
    if (constraint[key] !== undefined) normalized[key] = JSON.parse(canonicalJson(constraint[key]));
  }
  if (constraint.enum !== undefined) {
    const strings = constraint.enum.filter(item => typeof item === 'string');
    if (strings.length < 1) {
      throw new ColdLifecyclePlanError(
        'cold_plan_argument_constraint_unsupported',
        `${field} has no string member in its declared enumeration`,
      );
    }
    normalized.enum = strings;
  }
  return normalized;
}

function indexedSingletonConstraint(constraint, field) {
  if (!constraint || canonicalJson(constraint.types) !== canonicalJson(['array'])
    || !constraint.items || constraint.items.types?.includes('string') !== true
    || (constraint.minItems !== undefined && constraint.minItems > 1)
    || (constraint.maxItems !== undefined && constraint.maxItems < 1)) {
    throw new ColdLifecyclePlanError(
      'cold_plan_query_array_constraint_unsupported',
      `${field} does not prove one string-valued indexed singleton`,
    );
  }
  return stringInvocationConstraint(constraint.items, `${field}[0]`);
}

function literalSatisfiesConstraint(primitive, constraint) {
  const type = primitive === null ? 'null'
    : (Number.isInteger(primitive) ? 'integer' : typeof primitive === 'number' ? 'number' : typeof primitive);
  const numeric = typeof primitive === 'number' && Number.isFinite(primitive);
  const characters = typeof primitive === 'string' ? [...primitive].length : null;
  return primitive !== null && typeof primitive !== 'object'
    && constraint.types.some(item => item === type || (item === 'number' && type === 'integer'))
    && (constraint.enum === undefined
      || constraint.enum.some(item => canonicalJson(item) === canonicalJson(primitive)))
    && (constraint.minLength === undefined || (characters !== null && characters >= constraint.minLength))
    && (constraint.maxLength === undefined || (characters !== null && characters <= constraint.maxLength))
    && (constraint.pattern === undefined
      || (typeof primitive === 'string' && new RegExp(constraint.pattern.source).test(primitive)))
    && (constraint.minimum === undefined || (numeric && primitive >= constraint.minimum))
    && (constraint.maximum === undefined || (numeric && primitive <= constraint.maximum))
    && (constraint.exclusiveMinimum === undefined || (numeric && primitive > constraint.exclusiveMinimum))
    && (constraint.exclusiveMaximum === undefined || (numeric && primitive < constraint.exclusiveMaximum));
}

function selectedResponse(protocol, requestedStatuses, outputs, correlation, argumentNames) {
  if (!Array.isArray(requestedStatuses) || requestedStatuses.length < 1 || requestedStatuses.length > 16
    || requestedStatuses.some(status => !Number.isInteger(status) || status < 100 || status > 599)
    || new Set(requestedStatuses).size !== requestedStatuses.length) {
    throw new ColdLifecyclePlanError('cold_plan_response_invalid', 'node success statuses are invalid');
  }
  const claims = requestedStatuses.map(status => protocol.responses.find(item => item.status === String(status)));
  if (claims.some(item => !item)) {
    throw new ColdLifecyclePlanError(
      'cold_plan_status_unproved',
      `${protocol.operationId} does not declare every selected success status`,
    );
  }
  const representations = [...new Set(claims.map(item => item.representation))];
  if (representations.length !== 1 || !['empty', 'json'].includes(representations[0])) {
    throw new ColdLifecyclePlanError(
      'cold_plan_response_representation_unproved',
      `${protocol.operationId} has an ambiguous or unsupported selected response representation`,
    );
  }
  if (correlation !== null) {
    if (representations[0] !== 'json' || outputs !== null) {
      throw new ColdLifecyclePlanError(
        'cold_plan_response_correlation_invalid',
        `${protocol.operationId} correlation requires one JSON response and no pointer outputs`,
      );
    }
    const commonFields = claims[0].fields.filter(field => field.projectionComplete !== false
      && claims.every(claim => claim.fields.some(item => (
      item.pointer === field.pointer && item.projectionComplete !== false
        && canonicalJson(item.types) === canonicalJson(field.types)
    ))));
    const compiledCorrelation = compileResponseCorrelation({
      candidate: correlation,
      argumentNames: [...argumentNames],
      responseFields: commonFields,
    });
    return {
      representation: 'json',
      successStatuses: [...requestedStatuses].sort((left, right) => left - right),
      outputs: compiledCorrelation.projections.map(projection => ({
        name: projection.name,
        selector: correlationVirtualSelector(projection.name),
        valueType: projection.valueType,
      })),
      correlation: compiledCorrelation,
    };
  }
  if (!Array.isArray(outputs) || outputs.length > 16 || (representations[0] === 'empty' && outputs.length !== 0)) {
    throw new ColdLifecyclePlanError('cold_plan_response_invalid', `${protocol.operationId} response outputs are invalid`);
  }
  const normalizedOutputs = outputs.map((output, index) => {
    exactKeys(output, ['name', 'pointer', 'valueType'], `node.response.outputs[${index}]`);
    if (!NAME.test(output.name ?? '') || !POINTER.test(output.pointer ?? '')
      || !['json', 'scalar'].includes(output.valueType)) {
      throw new ColdLifecyclePlanError('cold_plan_response_invalid', `${protocol.operationId} response output is invalid`);
    }
    const fieldClaims = claims.filter(item => item.representation === 'json')
      .map(item => item.fields.find(field => field.pointer === output.pointer
        && field.projectionComplete !== false));
    if (fieldClaims.length !== claims.length || fieldClaims.some(item => !item)) {
      throw new ColdLifecyclePlanError(
        'cold_plan_response_output_unproved',
        `${protocol.operationId} does not declare response field ${output.pointer} for every success status`,
      );
    }
    return { name: output.name, selector: `$response.body#${output.pointer}`, valueType: output.valueType };
  });
  return {
    representation: representations[0],
    successStatuses: [...requestedStatuses].sort((left, right) => left - right),
    outputs: normalizedOutputs.sort((left, right) => left.name.localeCompare(right.name)),
  };
}

function protocolEvidence(protocol, routeClaim, applicationBinding = null) {
  const base = JSON.parse(canonicalJson(routeClaim.evidence));
  const first = base[0];
  base.push({
    role: 'api-description-protocol-claim',
    byteStart: first.byteStart,
    byteEnd: first.byteEnd,
    sha256: protocol.claimDigest,
    sourceUrl: first.sourceUrl,
    representation: 'api-description-protocol-claim',
    provenance: {
      mode: 'api-description-protocol-claim',
      descriptionSha256: protocol.source.descriptionSha256,
      protocolClaimSha256: protocol.claimDigest,
      referenceSetSha256: protocol.source.referenceSetSha256,
      securityMode: protocol.security.mode,
      generatedAnchorValid: true,
    },
  });
  if (applicationBinding) {
    base.push(...JSON.parse(canonicalJson(applicationBinding.candidate.graphSource.evidence)));
    base.push({
      role: 'publisher-sdk-security-intent',
      byteStart: 0,
      byteEnd: 1,
      sha256: applicationBinding.intent.intentSha256,
      sourceUrl: applicationBinding.candidate.graphSource.evidence[0].sourceUrl,
      representation: 'publisher-sdk-security-intent',
      provenance: {
        mode: 'publisher-sdk-security-intent',
        artifactSetSha256: applicationBinding.candidate.evidenceRootsSha256,
        hypothesisSha256: applicationBinding.candidate.hypothesisSha256,
        protocolClaimSha256: protocol.claimDigest,
        generatedAnchorValid: true,
      },
    });
  }
  return base.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
}

function requestHeadersFromApplicationBinding(binding) {
  if (!binding) return {};
  const raw = binding.candidate.template?.request?.headers;
  if (raw?.kind !== 'object' || !Array.isArray(raw.fields) || raw.fields.length > 32) {
    throw new ColdLifecyclePlanError(
      'cold_plan_application_headers_invalid',
      'publisher SDK request headers are not one bounded closed object',
    );
  }
  const headers = {};
  for (const field of raw.fields) {
    const name = String(field.key ?? '').toLowerCase();
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(name)
      || AUTHORITY_HEADER.test(name) || Object.hasOwn(headers, name)) {
      throw new ColdLifecyclePlanError(
        'cold_plan_application_headers_invalid',
        'publisher SDK request headers contain an authority-bearing or duplicate field',
      );
    }
    headers[name] = JSON.parse(canonicalJson(field.value));
  }
  return headers;
}

function nodeFromPlan(raw, context, index) {
  const hasQueryBindings = Object.hasOwn(raw ?? {}, 'queryBindings');
  exactKeys(
    raw,
    hasQueryBindings
      ? [
          'bodyFields', 'dependencies', 'effect', 'guard', 'id', 'operationId', 'pathBindings',
          'queryBindings', 'response', 'role', 'settlement',
        ]
      : [
          'bodyFields', 'dependencies', 'effect', 'guard', 'id', 'operationId', 'pathBindings',
          'response', 'role', 'settlement',
        ],
    `plan.nodes[${index}]`,
  );
  if (!NAME.test(raw.id ?? '') || !OPERATION_ID.test(raw.operationId ?? '')
    || ![...READ_ROLES, ...WRITE_ROLES].includes(raw.role)
    || !Array.isArray(raw.dependencies) || raw.dependencies.some(id => !context.compiledNodes.has(id))) {
    throw new ColdLifecyclePlanError('cold_plan_node_invalid', `plan node ${index} identity, role, or dependencies are invalid`);
  }
  const protocol = context.protocols.get(raw.operationId);
  const routeMatches = context.routes.get(raw.operationId) ?? [];
  if (!protocol || protocol.dispatchAuthority !== false
    || typeof protocol.urlTemplate !== 'string' || typeof protocol.origin !== 'string'
    || protocol.source.descriptionSha256 !== context.inventory.source.bodySha256 || routeMatches.length !== 1) {
    throw new ColdLifecyclePlanError(
      'cold_plan_operation_unproved',
      `plan node ${raw.id} does not resolve to one complete pinned protocol claim`,
    );
  }
  const applicationBinding = context.applicationSecurityBindings.get(raw.operationId) ?? null;
  if (protocol.security.mode !== 'bearer' && !applicationBinding) {
    throw new ColdLifecyclePlanError('cold_plan_security_unproved', `${raw.operationId} is not one resolved bearer operation claim`);
  }
  const isRead = READ_ROLES.has(raw.role);
  if (isRead !== ['GET', 'HEAD'].includes(protocol.method)) {
    throw new ColdLifecyclePlanError('cold_plan_role_method_conflict', `${raw.id} role conflicts with its declared HTTP method`);
  }
  if ((isRead && raw.settlement !== null) || (!isRead && (!raw.settlement || typeof raw.settlement !== 'object'))) {
    throw new ColdLifecyclePlanError('cold_plan_settlement_missing', `${raw.id} settlement declaration is invalid`);
  }
  if ((isRead && raw.guard !== null) || (!isRead && (!raw.guard || typeof raw.guard !== 'object'))) {
    throw new ColdLifecyclePlanError('cold_plan_guard_missing', `${raw.id} guard declaration is invalid`);
  }
  if (!Array.isArray(raw.pathBindings)) {
    throw new ColdLifecyclePlanError('cold_plan_path_bindings_invalid', `${raw.id} path bindings are invalid`);
  }
  const pathClaims = protocol.request.parameters.filter(parameter => parameter.in === 'path');
  const bindings = raw.pathBindings.map((binding, bindingIndex) => {
    exactKeys(binding, ['name', 'value'], `plan.nodes[${index}].pathBindings[${bindingIndex}]`);
    if (!pathClaims.some(parameter => parameter.name === binding.name
      && parameter.projectionComplete !== false)) {
      throw new ColdLifecyclePlanError('cold_plan_path_binding_unproved', `${raw.id} path binding ${binding.name} is undeclared`);
    }
    const value = normalizedValue(binding.value, { ...context, field: `${raw.id}.path.${binding.name}` });
    if (value.kind === 'argument') {
      const claim = pathClaims.find(parameter => parameter.name === binding.name);
      context.argumentConstraints.push({
        argument: value.name,
        operationId: raw.operationId,
        location: `path:${binding.name}`,
        constraint: stringInvocationConstraint(
          claim.constraint,
          `${raw.id}.path.${binding.name}`,
        ),
      });
    }
    return {
      placeholder: binding.name,
      value: {
        kind: 'encode',
        codec: 'uri_component',
        input: value,
      },
    };
  });
  if (canonicalJson(bindings.map(item => item.placeholder).sort())
    !== canonicalJson(pathClaims.map(item => item.name).sort())) {
    throw new ColdLifecyclePlanError('cold_plan_path_bindings_invalid', `${raw.id} path bindings are not exact`);
  }
  const queryClaims = protocol.request.parameters.filter(parameter => parameter.in === 'query');
  const rawQueryBindings = hasQueryBindings ? raw.queryBindings : [];
  if (!Array.isArray(rawQueryBindings)) {
    throw new ColdLifecyclePlanError('cold_plan_query_bindings_invalid', `${raw.id} query bindings are invalid`);
  }
  const queryBindings = rawQueryBindings.map((binding, bindingIndex) => {
    const indexedSingleton = Object.hasOwn(binding ?? {}, 'encoding');
    exactKeys(
      binding,
      indexedSingleton ? ['encoding', 'name', 'value'] : ['name', 'value'],
      `plan.nodes[${index}].queryBindings[${bindingIndex}]`,
    );
    if (indexedSingleton && binding.encoding !== 'indexed_singleton') {
      throw new ColdLifecyclePlanError(
        'cold_plan_query_binding_unproved',
        `${raw.id} query binding ${binding.name} has an unsupported encoding`,
      );
    }
    const claim = queryClaims.find(parameter => parameter.name === binding.name);
    if (!claim || claim.projectionComplete === false) {
      throw new ColdLifecyclePlanError(
        'cold_plan_query_binding_unproved',
        `${raw.id} query binding ${binding.name} is undeclared`,
      );
    }
    const value = normalizedValue(binding.value, { ...context, field: `${raw.id}.query.${binding.name}` });
    if (value.kind === 'argument') {
      context.argumentConstraints.push({
        argument: value.name,
        operationId: raw.operationId,
        location: `query:${binding.name}`,
        constraint: indexedSingleton
          ? indexedSingletonConstraint(claim.constraint, `${raw.id}.query.${binding.name}`)
          : stringInvocationConstraint(claim.constraint, `${raw.id}.query.${binding.name}`),
      });
    } else if (value.kind === 'literal') {
      const primitive = value.value;
      const constraint = indexedSingleton
        ? indexedSingletonConstraint(claim.constraint, `${raw.id}.query.${binding.name}`)
        : claim.constraint;
      if (!literalSatisfiesConstraint(primitive, constraint)) {
        throw new ColdLifecyclePlanError(
          'cold_plan_query_literal_constraint_failed',
          `${raw.id} query binding ${binding.name} violates its pinned scalar constraint`,
        );
      }
    }
    return {
      name: binding.name,
      encodedName: indexedSingleton
        ? `${encodeURIComponent(binding.name)}[0]` : encodeURIComponent(binding.name),
      placeholder: indexedSingleton ? `query_${binding.name}_0` : `query_${binding.name}`,
      binding: {
        placeholder: indexedSingleton ? `query_${binding.name}_0` : `query_${binding.name}`,
        value: { kind: 'encode', codec: 'uri_component', input: value },
      },
    };
  }).sort((left, right) => left.name.localeCompare(right.name));
  if (new Set(queryBindings.map(item => item.name)).size !== queryBindings.length
    || queryClaims.some(claim => claim.required && !queryBindings.some(item => item.name === claim.name))) {
    throw new ColdLifecyclePlanError(
      'cold_plan_query_bindings_invalid',
      `${raw.id} query bindings are duplicated or omit a required query parameter`,
    );
  }
  bindings.push(...queryBindings.map(item => item.binding));
  let body = null;
  let bodyEncoding = null;
  if (raw.bodyFields !== null) {
    if (!protocol.request.body
      || !['application/json', 'application/x-www-form-urlencoded']
        .includes(protocol.request.body.mediaType)
      || !Array.isArray(raw.bodyFields) || raw.bodyFields.length < 1 || raw.bodyFields.length > 32) {
      throw new ColdLifecyclePlanError('cold_plan_body_unproved', `${raw.id} request body is not declared`);
    }
    const writable = new Map(protocol.request.body.shape.fields
      .filter(field => field.readOnly !== true && field.projectionComplete !== false)
      .map(field => [field.name, field]));
    const fields = raw.bodyFields.map((field, fieldIndex) => {
      exactKeys(field, ['name', 'value'], `plan.nodes[${index}].bodyFields[${fieldIndex}]`);
      if (!writable.has(field.name)) {
        throw new ColdLifecyclePlanError('cold_plan_body_field_unproved', `${raw.id} body field ${field.name} is undeclared or read-only`);
      }
      const value = normalizedValue(field.value, { ...context, field: `${raw.id}.body.${field.name}` });
      if (value.kind === 'argument') {
        context.argumentConstraints.push({
          argument: value.name,
          operationId: raw.operationId,
          location: `body:${field.name}`,
          constraint: stringInvocationConstraint(
            writable.get(field.name).constraint,
            `${raw.id}.body.${field.name}`,
          ),
        });
      }
      return { key: field.name, value };
    });
    const supplied = new Set(fields.map(field => field.key));
    const missing = protocol.request.body.shape.declaredRequiredFields.filter(name => !supplied.has(name));
    if (missing.length > 0) {
      throw new ColdLifecyclePlanError('cold_plan_required_body_field_missing', `${raw.id} omits required body field ${missing[0]}`);
    }
    body = { kind: 'object', fields };
    bodyEncoding = protocol.request.body.mediaType === 'application/x-www-form-urlencoded'
      ? 'form_urlencoded_indexed_brackets' : null;
  } else if (protocol.request.body?.required === true) {
    throw new ColdLifecyclePlanError('cold_plan_required_body_missing', `${raw.id} omits its required request body`);
  }
  const hasCorrelation = Object.hasOwn(raw.response ?? {}, 'correlation');
  exactKeys(
    raw.response,
    hasCorrelation ? ['correlation', 'successStatuses'] : ['outputs', 'successStatuses'],
    `plan.nodes[${index}].response`,
  );
  const response = selectedResponse(
    protocol,
    raw.response.successStatuses,
    hasCorrelation ? null : raw.response.outputs,
    hasCorrelation ? raw.response.correlation : null,
    context.argumentNames,
  );
  let effect;
  if (isRead) {
    exactKeys(raw.effect, ['resourceClass'], `plan.nodes[${index}].effect`);
    if ((raw.role === 'read' && raw.effect.resourceClass !== null)
      || (raw.role === 'readback' && !NAME.test(raw.effect.resourceClass ?? ''))) {
      throw new ColdLifecyclePlanError('cold_plan_effect_invalid', `${raw.id} read resource policy is invalid`);
    }
    effect = {
      class: 'read',
      resourceClass: raw.role === 'read' ? null : raw.effect.resourceClass,
      retry: 'recorded_response',
      settlementNodeId: null,
    };
  } else {
    exactKeys(raw.effect, ['class', 'resourceClass', 'settlementNodeId'], `plan.nodes[${index}].effect`);
    if (!['idempotent_write', 'reversible_write'].includes(raw.effect.class)
      || !NAME.test(raw.effect.resourceClass ?? '') || !NAME.test(raw.effect.settlementNodeId ?? '')) {
      throw new ColdLifecyclePlanError('cold_plan_effect_invalid', `${raw.id} effect policy is invalid`);
    }
    effect = { ...raw.effect, retry: 'never_automatic' };
  }
  const routeClaim = routeMatches[0];
  const evidence = protocolEvidence(protocol, routeClaim, applicationBinding);
  const urlTemplate = queryBindings.length === 0
    ? protocol.urlTemplate
    : `${protocol.urlTemplate}?${queryBindings
        .map(item => `${item.encodedName}={${item.placeholder}}`).join('&')}`;
  const node = {
    id: raw.id,
    role: raw.role,
    method: protocol.method,
    urlTemplate,
    baseResolution: applicationBinding ? 'publisher-client-default' : 'api-description',
    destinationProof: createDestinationProof({
      kind: applicationBinding ? 'publisher-sdk-endpoint-table' : 'api-description',
      transport: applicationBinding ? 'https-client' : 'independent-description',
      urlTemplate,
      evidence,
      sourceClass: applicationBinding
        ? 'publisher-endpoint-table-with-pinned-protocol-claim'
        : 'pinned-protocol-claim',
    }),
    evidence,
    dependencies: [...raw.dependencies],
    bindings,
    request: {
      headers: requestHeadersFromApplicationBinding(applicationBinding),
      body,
      ...(bodyEncoding ? { bodyEncoding } : {}),
    },
    response,
    effect,
  };
  context.compiledNodes.set(raw.id, node);
  context.phaseClaims.push({
    nodeId: raw.id,
    role: raw.role,
    operationId: raw.operationId,
    protocolClaimDigest: protocol.claimDigest,
    security: applicationBinding ? {
      mode: 'bearer',
      alternatives: [],
      source: {
        kind: 'publisher_sdk_header_intent',
        publisherMode: protocol.security.mode,
        intentSha256: applicationBinding.intent.intentSha256,
        hypothesisSha256: applicationBinding.candidate.hypothesisSha256,
      },
    } : protocol.security,
    selectedStatuses: response.successStatuses,
    responseRepresentation: response.representation,
  });
  if (!isRead) context.settlementDeclarations.push({
    effectNodeId: raw.id,
    declaration: raw.settlement,
    guard: JSON.parse(canonicalJson(raw.guard)),
  });
  return node;
}

function settlementExpected(value, context) {
  if (value?.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], context.field);
    canonicalJson(value.value, { maxBytes: 16 * 1024 });
    return { kind: 'literal', value: JSON.parse(canonicalJson(value.value)) };
  }
  if (value?.kind === 'argument') {
    exactKeys(value, ['kind', 'name'], context.field);
    if (!context.argumentNames.has(value.name)) {
      throw new ColdLifecyclePlanError('cold_plan_argument_unbound', `${context.field} references an undeclared argument`);
    }
    return { kind: 'argument', name: value.name };
  }
  if (value?.kind === 'response') {
    exactKeys(value, ['kind', 'nodeId', 'output'], context.field);
    const source = context.graph.nodes.find(node => node.id === value.nodeId);
    if (!source?.response.outputs.some(output => output.name === value.output)) {
      throw new ColdLifecyclePlanError('cold_plan_response_unbound', `${context.field} references an unavailable output`);
    }
    return { kind: 'response', nodeId: value.nodeId, output: value.output };
  }
  throw new ColdLifecyclePlanError('cold_plan_settlement_invalid', `${context.field} expected value is invalid`);
}

function bodyAssertions(values, readbackNodeId, context, field, kind) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 8) {
    throw new ColdLifecyclePlanError('cold_plan_settlement_invalid', `${field} assertions are invalid`);
  }
  return values.map((assertion, index) => {
    if (!assertion || typeof assertion !== 'object' || Array.isArray(assertion)) {
      throw new ColdLifecyclePlanError(
        'cold_plan_settlement_invalid',
        `${field}[${index}] assertion is invalid`,
      );
    }
    const readback = context.graph.nodes.find(node => node.id === readbackNodeId);
    if (!readback?.response.outputs.some(output => output.name === assertion.observedOutput)) {
      throw new ColdLifecyclePlanError(
        'cold_plan_settlement_output_unproved',
        `${field}[${index}] observes an undeclared readback output`,
      );
    }
    if (Object.hasOwn(assertion ?? {}, 'proof')) {
      exactKeys(assertion, ['observedOutput', 'proof'], `${field}[${index}]`);
      const projection = readback.response.correlation?.projections
        .find(item => item.name === assertion.observedOutput);
      if (kind !== 'identity' || assertion.proof !== 'correlation_unique'
        || readback.response.correlation?.cardinality !== 'exactly_one'
        || projection?.valueType !== 'scalar') {
        throw new ColdLifecyclePlanError(
          'cold_plan_correlation_identity_unproved',
          `${field}[${index}] is not an exact-one correlated identity projection`,
        );
      }
      return {
        comparator: 'correlation_unique',
        observed: { nodeId: readbackNodeId, output: assertion.observedOutput },
        correlationDigest: readback.response.correlation.correlationDigest,
      };
    }
    exactKeys(assertion, ['expected', 'observedOutput'], `${field}[${index}]`);
    return {
      comparator: 'strict_equal',
      observed: { nodeId: readbackNodeId, output: assertion.observedOutput },
      expected: settlementExpected(assertion.expected, { ...context, field: `${field}[${index}].expected` }),
    };
  });
}

function compileDeclaredSettlement({ effectNodeId, declaration }, context) {
  const effect = context.graph.nodes.find(node => node.id === effectNodeId);
  const readback = context.graph.nodes.find(node => node.id === effect?.effect.settlementNodeId);
  const evidence = [...effect.evidence, ...readback.evidence];
  if (declaration.kind === 'status') {
    exactKeys(declaration, ['expectedStatus', 'kind'], `settlement.${effectNodeId}`);
    return compileOperationGraphStatusSettlementCandidate({
      graph: context.graph,
      candidate: {
        schema: 'apc-operation-graph-status-settlement-candidate.v1',
        graphDigest: context.graph.graphDigest,
        effectNodeId,
        readbackNodeId: readback.id,
        resourceClass: effect.effect.resourceClass,
        expectedStatus: declaration.expectedStatus,
        outcomes: { match: 'effect', otherwise: 'unknown' },
        evidence,
      },
    });
  }
  if (declaration.kind === 'correlation_absence') {
    exactKeys(declaration, ['kind'], `settlement.${effectNodeId}`);
    if (readback.response.correlation?.cardinality !== 'exactly_zero') {
      throw new ColdLifecyclePlanError(
        'cold_plan_correlation_absence_unproved',
        `${effectNodeId} readback does not prove exact-zero correlation absence`,
      );
    }
    return compileOperationGraphCorrelationSettlementCandidate({
      graph: context.graph,
      candidate: {
        schema: 'apc-operation-graph-correlation-settlement-candidate.v1',
        graphDigest: context.graph.graphDigest,
        effectNodeId,
        readbackNodeId: readback.id,
        resourceClass: effect.effect.resourceClass,
        correlationDigest: readback.response.correlation.correlationDigest,
        outcomes: { match: 'effect', otherwise: 'unknown' },
        evidence,
      },
    });
  }
  if (declaration.kind === 'body_assertions') {
    exactKeys(declaration, ['identity', 'kind', 'state'], `settlement.${effectNodeId}`);
    return compileOperationGraphSettlementCandidate({
      graph: context.graph,
      candidate: {
        schema: 'apc-operation-graph-settlement-candidate.v1',
        graphDigest: context.graph.graphDigest,
        effectNodeId,
        readbackNodeId: readback.id,
        resourceClass: effect.effect.resourceClass,
        identityAssertions: bodyAssertions(
          declaration.identity,
          readback.id,
          context,
          `settlement.${effectNodeId}.identity`,
          'identity',
        ),
        stateAssertions: bodyAssertions(
          declaration.state,
          readback.id,
          context,
          `settlement.${effectNodeId}.state`,
          'state',
        ),
        outcomes: { allAssertions: 'effect', otherwise: 'unknown' },
        evidence,
      },
    });
  }
  throw new ColdLifecyclePlanError(
    'cold_plan_settlement_invalid',
    `${effectNodeId} settlement kind is unsupported`,
  );
}

export function compileColdLifecyclePlan({ inventory, plan, applicationSecurityBindings = null } = {}) {
  validatePlan(plan, inventory);
  const { protocols, routes } = operationClaims(inventory);
  const checkedApplicationSecurityBindings = applicationSecurityBindingMap(
    applicationSecurityBindings,
    protocols,
  );
  const context = {
    inventory,
    protocols,
    routes,
    applicationSecurityBindings: checkedApplicationSecurityBindings,
    argumentNames: new Set(plan.argumentNames),
    compiledNodes: new Map(),
    argumentConstraints: [],
    phaseClaims: [],
    settlementDeclarations: [],
  };
  const nodes = plan.nodes.map((node, index) => nodeFromPlan(node, context, index));
  const graph = compileOperationGraphCandidate({
    schema: 'apc-operation-graph-candidate.v1',
    origin: nodes[0].destinationProof.targetOrigin,
    accountBinding: plan.accountBinding,
    artifactDigest: plan.descriptionRootSha256,
    inputContract: { names: [...plan.argumentNames], maximumUtf8BytesEach: 4_096 },
    maximumEffects: plan.maximumEffects,
    resources: plan.resources,
    nodes,
    result: plan.result,
  });
  const settlementContext = { ...context, graph };
  const settlements = context.settlementDeclarations
    .map(declaration => compileDeclaredSettlement(declaration, settlementContext));
  if (graph.resources.length !== 1 || settlements.length !== context.settlementDeclarations.length) {
    throw new ColdLifecyclePlanError(
      'cold_plan_lifecycle_resource_invalid',
      'cold lifecycle lowering currently requires one exact owned-resource settlement set',
    );
  }
  const argumentConstraints = [...new Map(context.argumentConstraints
    .map(item => [canonicalJson(item), item])).values()]
    .sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  if (plan.argumentNames.some(name => !argumentConstraints.some(item => item.argument === name))) {
    throw new ColdLifecyclePlanError(
      'cold_plan_argument_constraint_missing',
      'every cold lifecycle argument must retain at least one pinned request constraint',
    );
  }
  const invocationContract = compileDeclaredInvocationContract({ graph, constraints: argumentConstraints });
  const lifecycle = compileDeclaredPhaseLifecycleCandidate({
    graph,
    settlements,
    candidate: {
      schema: 'apc-declared-phase-lifecycle-candidate.v1',
      graphDigest: graph.graphDigest,
      resourceClass: graph.resources[0].class,
      invocationContract,
      phases: context.settlementDeclarations.map((item, index) => ({
        effectNodeId: item.effectNodeId,
        settlementDigest: settlements[index].settlementDigest,
        guard: item.guard,
      })),
    },
  });
  const normalizedPlan = JSON.parse(canonicalJson(plan));
  const core = {
    schema: 'apc-cold-lifecycle-plan.v1',
    status: 'compiled_nonauthoritative',
    dispatchAuthority: false,
    descriptionRootSha256: inventory.source.bodySha256,
    referenceSetSha256: inventory.source.referenceSet?.referenceSetDigest ?? null,
    candidateDigest: sha256(canonicalJson(normalizedPlan)),
    argumentConstraints,
    invocationContract,
    phaseClaims: context.phaseClaims,
    graph,
    settlements,
    lifecycle,
    remainingObligations: [
      'effect-semantics-manifest-signature',
      'policy-capability-and-approval',
      'broker-session-binding',
    ],
  };
  return { ...core, planDigest: sha256(canonicalJson(core)) };
}
