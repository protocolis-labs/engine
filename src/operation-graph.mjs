import { createHash } from 'node:crypto';

import { test as isArazzoRuntimeExpression } from '@swaggerexpert/arazzo-runtime-expression';

import { canonicalJson } from './canonical-json.mjs';
import { destinationOriginFromTemplate, validateDestinationProof } from './destination-proof.mjs';
import {
  correlationVirtualSelector,
  evaluateResponseCorrelation,
  validateResponseCorrelation,
} from './response-correlation.mjs';
import {
  evaluateResponseObjectWitness,
  responseObjectWitnessVirtualSelector,
  validateResponseObjectWitness,
} from './response-object-witness.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const NODE_ID = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$/u;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]{1,128}$/u;
const PLACEHOLDER = /\{([^}]+)\}/gu;
const MAX_NODES = 12;
const MAX_EFFECTS = 6;
const MAX_VALUE_DEPTH = 32;
const READ_METHODS = new Set(['GET', 'HEAD']);
const EFFECT_ROLES = new Set(['provision', 'mutate', 'compensate', 'cleanup']);
const READ_ROLES = new Set(['read', 'readback']);
const FORBIDDEN_HEADERS = new Set([
  'authorization', 'connection', 'content-length', 'cookie', 'host', 'proxy-authorization', 'transfer-encoding',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class OperationGraphError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'OperationGraphError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new OperationGraphError('operation_graph_shape_invalid', `${field} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (canonicalJson(actual) !== canonicalJson(wanted)) {
    throw new OperationGraphError(
      'operation_graph_shape_invalid',
      `${field} fields must be exactly: ${wanted.join(', ')}`,
    );
  }
}

function boundedString(value, field, maximum = 4_096) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new OperationGraphError('operation_graph_value_invalid', `${field} must be a bounded nonempty string`);
  }
  return value;
}

function normalizedOrigin(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new OperationGraphError('operation_graph_origin_invalid', 'graph origin is invalid');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== value
    || parsed.username || parsed.password || parsed.hash) {
    throw new OperationGraphError('operation_graph_origin_invalid', 'graph origin must be one canonical HTTP(S) origin');
  }
  return parsed.origin;
}

function normalizedAccountBinding(value) {
  exactKeys(value, ['kind', 'opaqueId'], 'accountBinding');
  if (!['public_credential_free', 'opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(value.kind)) {
    throw new OperationGraphError('operation_graph_account_invalid', 'graph account class is invalid');
  }
  return { kind: value.kind, opaqueId: boundedString(value.opaqueId, 'accountBinding.opaqueId', 256) };
}

function normalizedInputContract(value) {
  exactKeys(value, ['maximumUtf8BytesEach', 'names'], 'inputContract');
  if (!Array.isArray(value.names) || value.names.length > 32
    || value.names.some(name => typeof name !== 'string' || !NAME.test(name))
    || new Set(value.names).size !== value.names.length
    || value.maximumUtf8BytesEach !== 4_096) {
    throw new OperationGraphError('operation_graph_inputs_invalid', 'graph input contract is invalid');
  }
  return { names: [...value.names].sort(), maximumUtf8BytesEach: 4_096 };
}

function normalizedSelector(value, field) {
  boundedString(value, field, 4_096);
  if (!value.startsWith('$response.body#') || !isArazzoRuntimeExpression(value)) {
    throw new OperationGraphError('operation_graph_selector_invalid', `${field} is not a bounded Arazzo JSON response selector`);
  }
  return value;
}

function normalizeValue(value, context, depth = 0) {
  if (depth > MAX_VALUE_DEPTH) {
    throw new OperationGraphError('operation_graph_value_depth_exceeded', `${context.field} exceeds the value depth limit`);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new OperationGraphError('operation_graph_value_invalid', `${context.field} must be a typed value node`);
  }
  switch (value.kind) {
    case 'literal': {
      exactKeys(value, ['kind', 'value'], context.field);
      canonicalJson(value.value, { maxBytes: 64 * 1024 });
      return { kind: 'literal', value: JSON.parse(canonicalJson(value.value)) };
    }
    case 'argument':
      exactKeys(value, ['kind', 'name'], context.field);
      if (!context.inputNames.has(value.name)) {
        throw new OperationGraphError('operation_graph_argument_unbound', `${context.field} references an undeclared argument`);
      }
      return { kind: 'argument', name: value.name };
    case 'response':
      exactKeys(value, ['kind', 'nodeId', 'selector'], context.field);
      if (typeof value.nodeId !== 'string' || !NODE_ID.test(value.nodeId)) {
        throw new OperationGraphError('operation_graph_response_ref_invalid', `${context.field} response node is invalid`);
      }
      context.responseReferences.add(value.nodeId);
      context.responseBindings.push({
        nodeId: value.nodeId,
        selector: value.selector,
        field: context.field,
      });
      return {
        kind: 'response',
        nodeId: value.nodeId,
        selector: normalizedSelector(value.selector, `${context.field}.selector`),
      };
    case 'concat':
      exactKeys(value, ['kind', 'parts'], context.field);
      if (!Array.isArray(value.parts) || value.parts.length < 1 || value.parts.length > 16) {
        throw new OperationGraphError('operation_graph_value_invalid', `${context.field}.parts is invalid`);
      }
      return {
        kind: 'concat',
        parts: value.parts.map((part, index) => normalizeValue(part, { ...context, field: `${context.field}.parts[${index}]` }, depth + 1)),
      };
    case 'encode':
      exactKeys(value, ['codec', 'input', 'kind'], context.field);
      if (value.codec !== 'uri_component') {
        throw new OperationGraphError('operation_graph_codec_unsupported', `${context.field} uses an unsupported codec`);
      }
      return {
        kind: 'encode',
        codec: 'uri_component',
        input: normalizeValue(value.input, { ...context, field: `${context.field}.input` }, depth + 1),
      };
    case 'object': {
      exactKeys(value, ['fields', 'kind'], context.field);
      if (!Array.isArray(value.fields) || value.fields.length > 32) {
        throw new OperationGraphError('operation_graph_value_invalid', `${context.field}.fields is invalid`);
      }
      const names = new Set();
      const fields = value.fields.map((field, index) => {
        exactKeys(field, ['key', 'value'], `${context.field}.fields[${index}]`);
        const key = boundedString(field.key, `${context.field}.fields[${index}].key`, 256);
        if (names.has(key)) throw new OperationGraphError('operation_graph_value_invalid', `${context.field} duplicates object key ${key}`);
        names.add(key);
        return {
          key,
          value: normalizeValue(field.value, { ...context, field: `${context.field}.fields[${index}].value` }, depth + 1),
        };
      }).sort((left, right) => left.key.localeCompare(right.key));
      return { kind: 'object', fields };
    }
    case 'array':
      exactKeys(value, ['items', 'kind'], context.field);
      if (!Array.isArray(value.items) || value.items.length > 32) {
        throw new OperationGraphError('operation_graph_value_invalid', `${context.field}.items is invalid`);
      }
      return {
        kind: 'array',
        items: value.items.map((item, index) => normalizeValue(item, { ...context, field: `${context.field}.items[${index}]` }, depth + 1)),
      };
    default:
      throw new OperationGraphError('operation_graph_value_kind_unsupported', `${context.field} has an unsupported value kind`);
  }
}

function normalizeRequest(value, context) {
  const hasBodyEncoding = Object.hasOwn(value ?? {}, 'bodyEncoding');
  exactKeys(
    value,
    hasBodyEncoding ? ['body', 'bodyEncoding', 'headers'] : ['body', 'headers'],
    `${context.field}.request`,
  );
  if (hasBodyEncoding && (value.body === null
    || value.bodyEncoding !== 'form_urlencoded_indexed_brackets')) {
    throw new OperationGraphError(
      'operation_graph_body_encoding_invalid',
      `${context.field}.request body encoding is invalid`,
    );
  }
  if (!value.headers || typeof value.headers !== 'object' || Array.isArray(value.headers)
    || Object.keys(value.headers).length > 16) {
    throw new OperationGraphError('operation_graph_headers_invalid', `${context.field}.request headers are invalid`);
  }
  const headers = {};
  for (const [rawName, rawValue] of Object.entries(value.headers)) {
    const name = rawName.toLowerCase();
    if (!HEADER_NAME.test(name) || FORBIDDEN_HEADERS.has(name) || Object.hasOwn(headers, name)) {
      throw new OperationGraphError('operation_graph_header_refused', `${context.field} contains a forbidden or duplicate header`);
    }
    headers[name] = normalizeValue(rawValue, { ...context, field: `${context.field}.request.headers.${name}` });
  }
  return {
    headers: Object.fromEntries(Object.entries(headers).sort(([left], [right]) => left.localeCompare(right))),
    body: value.body === null ? null : normalizeValue(value.body, { ...context, field: `${context.field}.request.body` }),
    ...(hasBodyEncoding ? { bodyEncoding: value.bodyEncoding } : {}),
  };
}

function formComponent(value) {
  return encodeURIComponent(String(value))
    .replace(/!/gu, '%21')
    .replace(/\*/gu, '%2A')
    .replace(/\(/gu, '%28')
    .replace(/\)/gu, '%29')
    .replace(/'/gu, '%27')
    .replace(/%5B/giu, '[')
    .replace(/%5D/giu, ']');
}

function formUrlencodedBody(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new OperationGraphError(
      'operation_graph_form_body_invalid',
      'form-url-encoded request body must materialize one object',
    );
  }
  const pairs = [];
  const encode = (key, child, depth = 0) => {
    if (depth > 16) {
      throw new OperationGraphError(
        'operation_graph_form_body_invalid',
        'form-url-encoded request body exceeds its nesting budget',
      );
    }
    if (child === null || ['string', 'number', 'boolean'].includes(typeof child)) {
      const scalar = child === null ? '' : String(child);
      pairs.push(`${formComponent(key)}=${formComponent(scalar)}`);
      return;
    }
    if (Array.isArray(child)) {
      child.forEach((item, index) => encode(`${key}[${index}]`, item, depth + 1));
      return;
    }
    if (!child || typeof child !== 'object') {
      throw new OperationGraphError(
        'operation_graph_form_body_invalid',
        'form-url-encoded request body contains a non-JSON value',
      );
    }
    for (const name of Object.keys(child).sort()) encode(`${key}[${name}]`, child[name], depth + 1);
  };
  for (const key of Object.keys(value).sort()) encode(key, value[key]);
  const body = Buffer.from(pairs.join('&'), 'utf8');
  if (body.length > 64 * 1024) {
    throw new OperationGraphError(
      'operation_graph_form_body_invalid',
      'form-url-encoded request body exceeds its byte budget',
    );
  }
  return body;
}

function normalizeResponse(value, field, inputNames, role, method) {
  const hasCorrelation = Object.hasOwn(value ?? {}, 'correlation');
  const hasObjectWitness = Object.hasOwn(value ?? {}, 'objectWitness');
  if (hasCorrelation && hasObjectWitness) {
    throw new OperationGraphError(
      'operation_graph_response_invalid',
      `${field}.response cannot combine correlation and object-witness semantics`,
    );
  }
  exactKeys(
    value,
    hasCorrelation
      ? ['correlation', 'outputs', 'representation', 'successStatuses']
      : hasObjectWitness
        ? ['objectWitness', 'outputs', 'representation', 'successStatuses']
      : ['outputs', 'representation', 'successStatuses'],
    `${field}.response`,
  );
  const opaque = value.representation === 'opaque';
  if (!['empty', 'json', 'opaque'].includes(value.representation)
    || opaque !== (EFFECT_ROLES.has(role) && value.successStatuses?.length === 0)
    || !Array.isArray(value.successStatuses)
    || (!opaque && value.successStatuses.length < 1) || value.successStatuses.length > 16
    || value.successStatuses.some(status => !Number.isInteger(status) || status < 100 || status > 599)
    || new Set(value.successStatuses).size !== value.successStatuses.length
    || !Array.isArray(value.outputs) || value.outputs.length > 16
    || (['empty', 'opaque'].includes(value.representation) && value.outputs.length !== 0)
    || (opaque && (hasCorrelation || hasObjectWitness))) {
    throw new OperationGraphError('operation_graph_response_invalid', `${field}.response is invalid`);
  }
  const outputNames = new Set();
  const outputs = value.outputs.map((output, index) => {
    exactKeys(output, ['name', 'selector', 'valueType'], `${field}.response.outputs[${index}]`);
    if (!NAME.test(output.name ?? '') || outputNames.has(output.name) || !['scalar', 'json'].includes(output.valueType)) {
      throw new OperationGraphError('operation_graph_output_invalid', `${field} has an invalid or duplicate output`);
    }
    outputNames.add(output.name);
    return {
      name: output.name,
      selector: normalizedSelector(output.selector, `${field}.response.outputs[${index}].selector`),
      valueType: output.valueType,
    };
  }).sort((left, right) => left.name.localeCompare(right.name));
  const normalized = {
    representation: value.representation,
    successStatuses: [...value.successStatuses].sort((left, right) => left - right),
    outputs,
  };
  if (!hasCorrelation && !hasObjectWitness) return normalized;
  if (hasObjectWitness) {
    if (value.representation !== 'json' || role !== 'readback' || method !== 'GET'
      || canonicalJson(value.successStatuses) !== canonicalJson([200])) {
      throw new OperationGraphError(
        'operation_graph_response_object_witness_detached',
        `${field} object witness requires one exact GET readback with HTTP 200 JSON`,
      );
    }
    const objectWitness = validateResponseObjectWitness(value.objectWitness, {
      argumentNames: [...inputNames],
    });
    const expectedOutputs = objectWitness.fields.map(witnessField => ({
      name: witnessField.name,
      selector: responseObjectWitnessVirtualSelector(witnessField.name),
      valueType: witnessField.valueType,
    })).sort((left, right) => left.name.localeCompare(right.name));
    if (canonicalJson(outputs) !== canonicalJson(expectedOutputs)) {
      throw new OperationGraphError(
        'operation_graph_response_object_witness_detached',
        `${field} object-witness fields do not exactly define its response outputs`,
      );
    }
    return { ...normalized, objectWitness: JSON.parse(canonicalJson(objectWitness)) };
  }
  const correlation = validateResponseCorrelation(value.correlation, {
    argumentNames: [...inputNames],
  });
  const expectedOutputs = correlation.projections.map(projection => ({
    name: projection.name,
    selector: correlationVirtualSelector(projection.name),
    valueType: projection.valueType,
  })).sort((left, right) => left.name.localeCompare(right.name));
  if (canonicalJson(outputs) !== canonicalJson(expectedOutputs)) {
    throw new OperationGraphError(
      'operation_graph_response_correlation_detached',
      `${field} correlation projections do not exactly define its response outputs`,
    );
  }
  return { ...normalized, correlation: JSON.parse(canonicalJson(correlation)) };
}

function normalizeEffect(value, { role, field }) {
  exactKeys(value, ['class', 'resourceClass', 'retry', 'settlementNodeId'], `${field}.effect`);
  if (READ_ROLES.has(role)) {
    if (value.class !== 'read' || value.retry !== 'recorded_response'
      || value.settlementNodeId !== null
      || (role === 'read' ? value.resourceClass !== null : typeof value.resourceClass !== 'string')) {
      throw new OperationGraphError('operation_graph_effect_invalid', `${field} read effect contract is invalid`);
    }
  } else if (!['idempotent_write', 'reversible_write'].includes(value.class)
    || value.retry !== 'never_automatic'
    || typeof value.resourceClass !== 'string' || !NAME.test(value.resourceClass)
    || typeof value.settlementNodeId !== 'string' || !NODE_ID.test(value.settlementNodeId)) {
    throw new OperationGraphError('operation_graph_effect_invalid', `${field} write effect contract is invalid`);
  }
  return { ...value };
}

function normalizeNode(value, inputNames, origin, index) {
  const field = `nodes[${index}]`;
  exactKeys(value, [
    'baseResolution', 'bindings', 'dependencies', 'destinationProof', 'effect', 'evidence', 'id', 'method',
    'request', 'response', 'role', 'urlTemplate',
  ], field);
  if (typeof value.id !== 'string' || !NODE_ID.test(value.id)
    || ![...READ_ROLES, ...EFFECT_ROLES].includes(value.role)
    || typeof value.method !== 'string' || !/^[A-Z]+$/u.test(value.method)
    || (READ_ROLES.has(value.role) && !READ_METHODS.has(value.method))
    || (EFFECT_ROLES.has(value.role) && READ_METHODS.has(value.method))) {
    throw new OperationGraphError('operation_graph_node_invalid', `${field} identity, role, or method is invalid`);
  }
  boundedString(value.urlTemplate, `${field}.urlTemplate`, 8_192);
  if (destinationOriginFromTemplate(value.urlTemplate) !== origin) {
    throw new OperationGraphError('operation_graph_origin_escape', `${field} leaves the graph origin`);
  }
  if (!Array.isArray(value.evidence) || value.evidence.length < 1 || value.evidence.length > 32) {
    throw new OperationGraphError('operation_graph_evidence_invalid', `${field} has no bounded evidence set`);
  }
  try {
    validateDestinationProof(value);
  } catch (error) {
    throw new OperationGraphError(error.code ?? 'operation_graph_destination_invalid', `${field} destination proof is invalid`);
  }
  if (value.destinationProof.targetOrigin !== origin) {
    throw new OperationGraphError('operation_graph_origin_escape', `${field} destination proof leaves the graph origin`);
  }
  if (!Array.isArray(value.dependencies) || value.dependencies.length > MAX_NODES
    || value.dependencies.some(id => typeof id !== 'string' || !NODE_ID.test(id))
    || new Set(value.dependencies).size !== value.dependencies.length) {
    throw new OperationGraphError('operation_graph_dependencies_invalid', `${field} dependencies are invalid`);
  }
  const responseReferences = new Set();
  const responseBindings = [];
  if (!Array.isArray(value.bindings) || value.bindings.length > 32) {
    throw new OperationGraphError('operation_graph_bindings_invalid', `${field} bindings are invalid`);
  }
  const bindingNames = new Set();
  const bindings = value.bindings.map((binding, bindingIndex) => {
    exactKeys(binding, ['placeholder', 'value'], `${field}.bindings[${bindingIndex}]`);
    if (!NAME.test(binding.placeholder ?? '') || bindingNames.has(binding.placeholder)) {
      throw new OperationGraphError('operation_graph_bindings_invalid', `${field} has an invalid or duplicate URL binding`);
    }
    bindingNames.add(binding.placeholder);
    return {
      placeholder: binding.placeholder,
      value: normalizeValue(binding.value, {
        field: `${field}.bindings[${bindingIndex}].value`, inputNames, responseReferences, responseBindings,
      }),
    };
  }).sort((left, right) => left.placeholder.localeCompare(right.placeholder));
  const placeholders = [...new Set([...value.urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]))].sort();
  if (canonicalJson(placeholders) !== canonicalJson([...bindingNames].sort())) {
    throw new OperationGraphError('operation_graph_bindings_incomplete', `${field} URL placeholders are not exactly bound`);
  }
  if (bindings.some(binding => binding.value.kind !== 'encode' || binding.value.codec !== 'uri_component')) {
    throw new OperationGraphError('operation_graph_url_binding_unencoded', `${field} URL bindings require an outer URI-component encoder`);
  }
  const request = normalizeRequest(value.request, { field, inputNames, responseReferences, responseBindings });
  const dependencies = [...value.dependencies].sort();
  if ([...responseReferences].some(id => !dependencies.includes(id))) {
    throw new OperationGraphError('operation_graph_hidden_dependency', `${field} response references must be explicit dependencies`);
  }
  return {
    id: value.id,
    role: value.role,
    method: value.method,
    urlTemplate: value.urlTemplate,
    baseResolution: value.baseResolution,
    destinationProof: JSON.parse(canonicalJson(value.destinationProof)),
    evidence: JSON.parse(canonicalJson(value.evidence)),
    dependencies,
    bindings,
    request,
    response: normalizeResponse(
      value.response,
      field,
      inputNames,
      value.role,
      value.method,
    ),
    effect: normalizeEffect(value.effect, { role: value.role, field }),
    responseReferences: [...responseReferences].sort(),
    responseBindings,
  };
}

function canonicalTopologicalOrder(nodes) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  if (byId.size !== nodes.length) throw new OperationGraphError('operation_graph_node_duplicate', 'graph node IDs must be unique');
  for (const node of nodes) {
    if (node.dependencies.includes(node.id) || node.dependencies.some(id => !byId.has(id))) {
      throw new OperationGraphError('operation_graph_dependency_missing', `node ${node.id} has a missing or self dependency`);
    }
  }
  const remaining = new Set(byId.keys());
  const completed = new Set();
  const ordered = [];
  while (remaining.size > 0) {
    const ready = [...remaining]
      .filter(id => byId.get(id).dependencies.every(dependency => completed.has(dependency)))
      .sort();
    if (ready.length === 0) throw new OperationGraphError('operation_graph_cycle', 'graph dependencies contain a cycle');
    const id = ready[0];
    remaining.delete(id);
    completed.add(id);
    ordered.push(byId.get(id));
  }
  return ordered;
}

function hasDependencyPath(nodesById, fromId, targetId, seen = new Set()) {
  if (fromId === targetId) return true;
  if (seen.has(fromId)) return false;
  seen.add(fromId);
  return nodesById.get(fromId)?.dependencies.some(dependency => hasDependencyPath(nodesById, dependency, targetId, seen)) ?? false;
}

function validateResponseBindings(nodes) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  for (const node of nodes) {
    for (const binding of node.responseBindings) {
      const source = byId.get(binding.nodeId);
      const outputs = source?.response.outputs.filter(output => output.selector === binding.selector) ?? [];
      if (outputs.length !== 1) {
        throw new OperationGraphError(
          'operation_graph_response_output_unproved',
          `${node.id} references a response selector that is not one exact declared output of ${binding.nodeId}`,
        );
      }
      if (binding.field.includes('.bindings[') && outputs[0].valueType !== 'scalar') {
        throw new OperationGraphError(
          'operation_graph_url_binding_type_invalid',
          `${node.id} URL binding must reference a scalar response output`,
        );
      }
    }
  }
}

function normalizeResources(resources, nodes) {
  if (!Array.isArray(resources) || resources.length > 8) {
    throw new OperationGraphError('operation_graph_resources_invalid', 'graph resources are invalid');
  }
  const byId = new Map(nodes.map(node => [node.id, node]));
  const classes = new Set();
  const normalized = resources.map((resource, index) => {
    const independentIdentity = Object.hasOwn(resource ?? {}, 'identityNodeId');
    exactKeys(
      resource,
      independentIdentity
        ? [
            'class', 'cleanupNodeId', 'compensationNodeId', 'identityNodeId', 'identityOutput',
            'producerNodeId', 'readbackNodeIds',
          ]
        : [
            'class', 'cleanupNodeId', 'compensationNodeId', 'identityOutput', 'producerNodeId',
            'readbackNodeIds',
          ],
      `resources[${index}]`,
    );
    if (!NAME.test(resource.class ?? '') || classes.has(resource.class)
      || typeof resource.producerNodeId !== 'string' || !byId.has(resource.producerNodeId)
      || (independentIdentity && (typeof resource.identityNodeId !== 'string'
        || !byId.has(resource.identityNodeId)))
      || !NAME.test(resource.identityOutput ?? '')
      || !Array.isArray(resource.readbackNodeIds) || resource.readbackNodeIds.length < 1
      || new Set(resource.readbackNodeIds).size !== resource.readbackNodeIds.length) {
      throw new OperationGraphError('operation_graph_resources_invalid', `resources[${index}] is invalid`);
    }
    classes.add(resource.class);
    const producer = byId.get(resource.producerNodeId);
    const identityNode = byId.get(independentIdentity ? resource.identityNodeId : resource.producerNodeId);
    if (!['provision', 'mutate'].includes(producer.role) || producer.effect.resourceClass !== resource.class
      || !identityNode?.response.outputs.some(output => (
        output.name === resource.identityOutput && output.valueType === 'scalar'
      ))) {
      throw new OperationGraphError('operation_graph_resource_producer_invalid', `resource ${resource.class} producer is invalid`);
    }
    if (independentIdentity && (identityNode.role !== 'readback'
      || identityNode.effect.resourceClass !== resource.class
      || !hasDependencyPath(byId, identityNode.id, producer.id)
      || identityNode.responseReferences.includes(producer.id))) {
      throw new OperationGraphError(
        'operation_graph_resource_identity_not_independent',
        `resource ${resource.class} server identity is not recovered by an independent readback`,
      );
    }
    const readbacks = [...resource.readbackNodeIds].sort();
    for (const id of readbacks) {
      const node = byId.get(id);
      if (!node || node.role !== 'readback' || node.effect.resourceClass !== resource.class
        || !hasDependencyPath(byId, id, resource.producerNodeId)) {
        throw new OperationGraphError('operation_graph_resource_readback_invalid', `resource ${resource.class} readback is invalid`);
      }
    }
    for (const [field, role] of [['compensationNodeId', 'compensate'], ['cleanupNodeId', 'cleanup']]) {
      const id = resource[field];
      if (id === null) continue;
      const node = byId.get(id);
      if (!node || node.role !== role || node.effect.resourceClass !== resource.class
        || !hasDependencyPath(byId, id, resource.producerNodeId)) {
        throw new OperationGraphError('operation_graph_resource_lifecycle_invalid', `resource ${resource.class} ${role} node is invalid`);
      }
    }
    const normalizedResource = {
      class: resource.class,
      producerNodeId: resource.producerNodeId,
      identityOutput: resource.identityOutput,
      readbackNodeIds: readbacks,
      compensationNodeId: resource.compensationNodeId,
      cleanupNodeId: resource.cleanupNodeId,
    };
    if (independentIdentity) normalizedResource.identityNodeId = resource.identityNodeId;
    return normalizedResource;
  }).sort((left, right) => left.class.localeCompare(right.class));

  for (const node of nodes) {
    if (node.effect.resourceClass !== null && !classes.has(node.effect.resourceClass)) {
      throw new OperationGraphError('operation_graph_resource_missing', `node ${node.id} references an unknown resource class`);
    }
    if (EFFECT_ROLES.has(node.role)) {
      const settlement = byId.get(node.effect.settlementNodeId);
      if (!settlement || settlement.role !== 'readback'
        || settlement.effect.resourceClass !== node.effect.resourceClass
        || !hasDependencyPath(byId, settlement.id, node.id)
        || settlement.responseReferences.includes(node.id)) {
        throw new OperationGraphError(
          'operation_graph_settlement_invalid',
          `effect node ${node.id} lacks an independent response-free readback path`,
        );
      }
    }
    if (node.role === 'mutate' && node.effect.class === 'reversible_write') {
      const resource = normalized.find(item => item.class === node.effect.resourceClass);
      if (!resource?.compensationNodeId || !hasDependencyPath(byId, resource.compensationNodeId, node.id)) {
        throw new OperationGraphError('operation_graph_compensation_missing', `reversible mutation ${node.id} lacks prior-registered compensation topology`);
      }
    }
  }
  return normalized;
}

function normalizedResult(result, nodes) {
  exactKeys(result, ['nodeId', 'output'], 'result');
  const node = nodes.find(item => item.id === result.nodeId);
  if (!node || !node.response.outputs.some(output => output.name === result.output)) {
    throw new OperationGraphError('operation_graph_result_invalid', 'graph result output does not exist');
  }
  return { nodeId: result.nodeId, output: result.output };
}

export function compileOperationGraphCandidate(candidate) {
  exactKeys(candidate, [
    'accountBinding', 'artifactDigest', 'inputContract', 'maximumEffects', 'nodes', 'origin', 'resources', 'result', 'schema',
  ], 'candidate');
  if (candidate.schema !== 'apc-operation-graph-candidate.v1'
    || !SHA256_HEX.test(candidate.artifactDigest ?? '')
    || !Number.isInteger(candidate.maximumEffects) || candidate.maximumEffects < 0 || candidate.maximumEffects > MAX_EFFECTS
    || !Array.isArray(candidate.nodes) || candidate.nodes.length < 1 || candidate.nodes.length > MAX_NODES) {
    throw new OperationGraphError('operation_graph_candidate_invalid', 'operation graph candidate header or budgets are invalid');
  }
  const origin = normalizedOrigin(candidate.origin);
  const accountBinding = normalizedAccountBinding(candidate.accountBinding);
  const inputContract = normalizedInputContract(candidate.inputContract);
  const inputNames = new Set(inputContract.names);
  const normalizedNodes = candidate.nodes.map((node, index) => normalizeNode(node, inputNames, origin, index));
  const ordered = canonicalTopologicalOrder(normalizedNodes);
  validateResponseBindings(ordered);
  const effectCount = ordered.filter(node => EFFECT_ROLES.has(node.role)).length;
  if (effectCount > candidate.maximumEffects) {
    throw new OperationGraphError('operation_graph_effect_budget_exceeded', 'graph contains more effects than its declared maximum');
  }
  const resources = normalizeResources(candidate.resources, ordered);
  const nodes = ordered.map((node, index) => {
    const { responseBindings: _responseBindings, responseReferences: _responseReferences, ...publicNode } = node;
    return { index, ...publicNode };
  });
  const result = normalizedResult(candidate.result, ordered);
  const normalizedCandidate = {
    schema: candidate.schema,
    origin,
    accountBinding,
    artifactDigest: candidate.artifactDigest,
    inputContract,
    maximumEffects: candidate.maximumEffects,
    resources,
    nodes: nodes.map(({ index: _index, ...node }) => node),
    result,
  };
  const core = {
    schema: 'apc-operation-graph.v1',
    status: 'compiled',
    dispatchAuthority: false,
    origin,
    accountBinding,
    artifactDigest: candidate.artifactDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    inputContract,
    maximumEffects: candidate.maximumEffects,
    effectCount,
    resources,
    nodes,
    result,
    obligations: [
      { id: 'bounded-acyclic-topology', status: 'satisfied', evidence: `${nodes.length}/${MAX_NODES} nodes` },
      { id: 'explicit-response-dependencies', status: 'satisfied', evidence: 'all response references are explicit dependencies' },
      { id: 'single-origin-destination-proof', status: 'satisfied', evidence: origin },
      { id: 'resource-lifecycle-ownership', status: 'satisfied', evidence: `${resources.length} resource classes` },
      { id: 'independent-effect-settlement', status: 'satisfied', evidence: `${effectCount} effect nodes have response-independent readbacks` },
      { id: 'no-automatic-effect-retry', status: 'satisfied', evidence: 'every effect retry contract is never_automatic' },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'compiled graph carries dispatchAuthority=false' },
    ],
  };
  return { ...core, graphDigest: sha256(canonicalJson(core)) };
}

export function validateOperationGraph(graph) {
  exactKeys(graph, [
    'accountBinding', 'artifactDigest', 'candidateDigest', 'dispatchAuthority', 'effectCount', 'graphDigest', 'inputContract',
    'maximumEffects', 'nodes', 'obligations', 'origin', 'resources', 'result', 'schema', 'status',
  ], 'graph');
  if (graph.schema !== 'apc-operation-graph.v1' || graph.status !== 'compiled' || graph.dispatchAuthority !== false
    || !SHA256_HEX.test(graph.graphDigest ?? '')) {
    throw new OperationGraphError('operation_graph_invalid', 'compiled operation graph header is invalid');
  }
  const candidate = {
    schema: 'apc-operation-graph-candidate.v1',
    origin: graph.origin,
    accountBinding: graph.accountBinding,
    artifactDigest: graph.artifactDigest,
    inputContract: graph.inputContract,
    maximumEffects: graph.maximumEffects,
    resources: graph.resources,
    nodes: graph.nodes.map(({ index: _index, ...node }) => node),
    result: graph.result,
  };
  const expected = compileOperationGraphCandidate(candidate);
  if (canonicalJson(expected) !== canonicalJson(graph)) {
    throw new OperationGraphError('operation_graph_digest_mismatch', 'compiled operation graph does not match its canonical candidate and digest');
  }
  return graph;
}

export function createOperationGraphHistory(graph) {
  validateOperationGraph(graph);
  return { schema: 'apc-operation-graph-history.v1', graphDigest: graph.graphDigest, events: [] };
}

function validateHistory(graph, history) {
  exactKeys(history, ['events', 'graphDigest', 'schema'], 'history');
  if (history.schema !== 'apc-operation-graph-history.v1' || history.graphDigest !== graph.graphDigest
    || !Array.isArray(history.events) || history.events.length > graph.nodes.length) {
    throw new OperationGraphError('operation_graph_history_invalid', 'operation graph history is invalid or stale');
  }
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const completed = new Set();
  let blocked = null;
  for (let index = 0; index < history.events.length; index += 1) {
    const event = history.events[index];
    exactKeys(event, ['evidenceDigest', 'nodeId', 'outcome'], `history.events[${index}]`);
    const node = byId.get(event.nodeId);
    if (!node || completed.has(node.id) || blocked || !SHA256_HEX.test(event.evidenceDigest ?? '')
      || !node.dependencies.every(id => completed.has(id))) {
      throw new OperationGraphError('operation_graph_history_invalid', `history event ${index} violates graph order or identity`);
    }
    const allowed = READ_ROLES.has(node.role)
      ? new Set(['verified_read'])
      : new Set(['effect', 'no_effect', 'unknown']);
    if (!allowed.has(event.outcome)) {
      throw new OperationGraphError('operation_graph_history_invalid', `history event ${index} has an invalid outcome`);
    }
    completed.add(node.id);
    if (['no_effect', 'unknown'].includes(event.outcome)) blocked = event;
  }
  return { completed, blocked };
}

export function operationGraphCursor(graph, history) {
  validateOperationGraph(graph);
  const state = validateHistory(graph, history);
  if (state.blocked) {
    return {
      schema: 'apc-operation-graph-cursor.v1',
      status: 'blocked',
      graphDigest: graph.graphDigest,
      blockedBy: state.blocked.nodeId,
      outcome: state.blocked.outcome,
      nextNodeId: null,
    };
  }
  const next = graph.nodes.find(node => !state.completed.has(node.id)
    && node.dependencies.every(id => state.completed.has(id)));
  return {
    schema: 'apc-operation-graph-cursor.v1',
    status: next ? 'ready' : 'complete',
    graphDigest: graph.graphDigest,
    blockedBy: null,
    outcome: null,
    nextNodeId: next?.id ?? null,
  };
}

export function appendOperationGraphEvent(graph, history, event) {
  const cursor = operationGraphCursor(graph, history);
  if (cursor.status !== 'ready' || event?.nodeId !== cursor.nextNodeId) {
    throw new OperationGraphError('operation_graph_event_out_of_order', 'graph event does not match the deterministic cursor');
  }
  const next = {
    schema: history.schema,
    graphDigest: history.graphDigest,
    events: [...history.events, JSON.parse(canonicalJson(event))],
  };
  validateHistory(graph, next);
  return next;
}

function materializationArguments(contract, values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)) {
    throw new OperationGraphError('operation_graph_arguments_invalid', 'graph arguments must be an exact object');
  }
  const supplied = Object.keys(values).sort();
  if (canonicalJson(supplied) !== canonicalJson(contract.names)) {
    throw new OperationGraphError('operation_graph_arguments_invalid', `graph arguments must be exactly: ${contract.names.join(', ')}`);
  }
  for (const name of contract.names) {
    if (typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > contract.maximumUtf8BytesEach) {
      throw new OperationGraphError('operation_graph_arguments_invalid', `graph argument ${name} must be a bounded string`);
    }
  }
  return values;
}

function pointerValue(value, selector) {
  const pointer = selector.slice('$response.body#'.length);
  if (pointer === '') return value;
  if (!pointer.startsWith('/')) return undefined;
  return pointer.slice(1).split('/').reduce((current, encoded) => {
    if (current === null || current === undefined) return undefined;
    const key = encoded.replaceAll('~1', '/').replaceAll('~0', '~');
    return current[key];
  }, value);
}

function declaredResponseValue(graph, nodeId, selector, response, runtimeArguments = {}) {
  const source = graph.nodes.find(node => node.id === nodeId);
  const output = source?.response.outputs.find(item => item.selector === selector);
  if (!output) {
    throw new OperationGraphError('operation_graph_response_output_unproved', `response selector is not declared by ${nodeId}`);
  }
  let resolved;
  if (response?.schema === 'apc-operation-graph-response-projection.v1') {
    validateOperationGraphResponseProjection(graph, response);
    resolved = response.values[output.name];
  } else {
    const body = source.response.correlation
      ? evaluateResponseCorrelation({
          correlation: source.response.correlation,
          arguments: runtimeArguments,
          responseBody: response,
        }).virtualBody
      : source.response.objectWitness
        ? evaluateResponseObjectWitness({
            witness: source.response.objectWitness,
            arguments: runtimeArguments,
            responseBody: response,
          }).virtualBody
      : response;
    resolved = pointerValue(body, selector);
  }
  if (resolved === undefined || (output.valueType === 'scalar' && resolved !== null && typeof resolved === 'object')) {
    throw new OperationGraphError('operation_graph_response_value_invalid', `response output from ${nodeId} did not resolve to its declared type`);
  }
  canonicalJson(resolved, { maxBytes: 64 * 1024 });
  return resolved;
}

function responseOutputSchemaDigest(node) {
  return sha256(canonicalJson(
    node.response.correlation || node.response.objectWitness
      ? node.response : node.response.outputs,
  ));
}

export function compileOperationGraphResponseProjection(graph, {
  nodeId,
  responseBody,
  arguments: runtimeArguments = {},
} = {}) {
  validateOperationGraph(graph);
  const node = graph.nodes.find(item => item.id === nodeId);
  if (!node || !responseBody || typeof responseBody !== 'object' || Array.isArray(responseBody)) {
    throw new OperationGraphError('operation_graph_response_projection_invalid', 'projection requires one graph node and decoded response object');
  }
  const correlationEvaluation = node.response.correlation?.cardinality === 'exactly_zero'
    ? evaluateResponseCorrelation({
        correlation: node.response.correlation,
        arguments: runtimeArguments,
        responseBody,
      })
    : null;
  const objectWitnessEvaluation = node.response.objectWitness
    ? evaluateResponseObjectWitness({
        witness: node.response.objectWitness,
        arguments: runtimeArguments,
        responseBody,
      })
    : null;
  const values = {};
  for (const output of node.response.outputs) {
    values[output.name] = declaredResponseValue(
      graph,
      nodeId,
      output.selector,
      responseBody,
      runtimeArguments,
    );
  }
  const projection = {
    schema: 'apc-operation-graph-response-projection.v1',
    nodeId,
    outputSchemaDigest: responseOutputSchemaDigest(node),
    values,
    ...(correlationEvaluation ? {
      correlationEvaluation: {
        correlationDigest: correlationEvaluation.correlationDigest,
        candidateCount: correlationEvaluation.candidateCount,
        matchCount: correlationEvaluation.matchCount,
      },
    } : {}),
    ...(objectWitnessEvaluation ? {
      objectWitnessEvaluation: {
        witnessDigest: objectWitnessEvaluation.witnessDigest,
        candidateCount: objectWitnessEvaluation.candidateCount,
        matchCount: objectWitnessEvaluation.matchCount,
        matchedPointerSha256: objectWitnessEvaluation.matchedPointerSha256,
      },
    } : {}),
  };
  canonicalJson(projection, { maxBytes: 16 * 1024 });
  return projection;
}

export function validateOperationGraphResponseProjection(graph, projection) {
  validateOperationGraph(graph);
  const node = graph.nodes.find(item => item.id === projection?.nodeId);
  if (!node || projection?.schema !== 'apc-operation-graph-response-projection.v1'
    || projection.outputSchemaDigest !== responseOutputSchemaDigest(node)
    || !projection.values || typeof projection.values !== 'object' || Array.isArray(projection.values)
    || canonicalJson(Object.keys(projection.values).sort())
      !== canonicalJson(node.response.outputs.map(output => output.name).sort())) {
    throw new OperationGraphError('operation_graph_response_projection_invalid', 'response projection is not exact for its graph node');
  }
  for (const output of node.response.outputs) {
    const value = projection.values[output.name];
    if (value === undefined || (output.valueType === 'scalar' && value !== null && typeof value === 'object')) {
      throw new OperationGraphError('operation_graph_response_projection_invalid', `projection output ${output.name} is invalid`);
    }
  }
  const exactZero = node.response.correlation?.cardinality === 'exactly_zero';
  if (exactZero) {
    exactKeys(
      projection.correlationEvaluation,
      ['candidateCount', 'correlationDigest', 'matchCount'],
      'projection.correlationEvaluation',
    );
    if (projection.correlationEvaluation.correlationDigest
        !== node.response.correlation.correlationDigest
      || !Number.isInteger(projection.correlationEvaluation.candidateCount)
      || projection.correlationEvaluation.candidateCount < 0
      || projection.correlationEvaluation.candidateCount
        > node.response.correlation.collection.maximumItems
      || projection.correlationEvaluation.matchCount !== 0) {
      throw new OperationGraphError(
        'operation_graph_response_projection_invalid',
        'exact-zero response projection lacks its compiled correlation evaluation',
      );
    }
  } else if (Object.hasOwn(projection ?? {}, 'correlationEvaluation')) {
    throw new OperationGraphError(
      'operation_graph_response_projection_invalid',
      'response projection carries a detached correlation evaluation',
    );
  }
  const objectWitness = node.response.objectWitness;
  if (objectWitness) {
    exactKeys(
      projection.objectWitnessEvaluation,
      ['candidateCount', 'matchedPointerSha256', 'matchCount', 'witnessDigest'],
      'projection.objectWitnessEvaluation',
    );
    if (projection.objectWitnessEvaluation.witnessDigest !== objectWitness.witnessDigest
      || !Number.isInteger(projection.objectWitnessEvaluation.candidateCount)
      || projection.objectWitnessEvaluation.candidateCount < 1
      || projection.objectWitnessEvaluation.candidateCount > objectWitness.scan.maximumObjects
      || projection.objectWitnessEvaluation.matchCount !== 1
      || !SHA256_HEX.test(projection.objectWitnessEvaluation.matchedPointerSha256 ?? '')) {
      throw new OperationGraphError(
        'operation_graph_response_projection_invalid',
        'object-witness response projection lacks its exact compiled evaluation',
      );
    }
  } else if (Object.hasOwn(projection ?? {}, 'objectWitnessEvaluation')) {
    throw new OperationGraphError(
      'operation_graph_response_projection_invalid',
      'response projection carries a detached object-witness evaluation',
    );
  }
  canonicalJson(projection, { maxBytes: 16 * 1024 });
  return projection;
}

function validatedVerifiedResponseProjection(graph, nodeId, record) {
  exactKeys(record, ['projection', 'requestDigest', 'responseSha256', 'verified'], 'verifiedResponseProjection');
  if (record.verified !== true || !SHA256_HEX.test(record.requestDigest ?? '')
    || !SHA256_HEX.test(record.responseSha256 ?? '') || record.projection?.nodeId !== nodeId) {
    throw new OperationGraphError(
      'operation_graph_verified_projection_invalid',
      `verified response projection is missing or detached for ${nodeId}`,
    );
  }
  validateOperationGraphResponseProjection(graph, record.projection);
  return record.projection;
}

export function resolveOperationGraphVerifiedProjectionValue(graph, {
  nodeId,
  selector,
  record,
} = {}) {
  validateOperationGraph(graph);
  const projection = validatedVerifiedResponseProjection(graph, nodeId, record);
  const node = graph.nodes.find(item => item.id === nodeId);
  const outputs = node?.response.outputs.filter(item => item.selector === selector) ?? [];
  if (outputs.length !== 1) {
    throw new OperationGraphError(
      'operation_graph_projection_output_unproved',
      `verified projection does not declare one exact output for ${nodeId}`,
    );
  }
  return JSON.parse(canonicalJson(projection.values[outputs[0].name]));
}

export function resolveOperationGraphResponseValue(graph, {
  nodeId,
  selector,
  response,
  arguments: runtimeArguments = {},
} = {}) {
  validateOperationGraph(graph);
  return declaredResponseValue(graph, nodeId, selector, response, runtimeArguments);
}

function evaluateMaterializedValue(value, {
  graph,
  arguments: args,
  responses,
  verifiedResponseProjections,
  depth = 0,
}) {
  if (depth > MAX_VALUE_DEPTH) {
    throw new OperationGraphError('operation_graph_value_depth_exceeded', 'materialized graph value exceeds its depth budget');
  }
  const next = child => evaluateMaterializedValue(child, {
    graph, arguments: args, responses, verifiedResponseProjections, depth: depth + 1,
  });
  switch (value.kind) {
    case 'literal':
      return JSON.parse(canonicalJson(value.value));
    case 'argument':
      return args[value.name];
    case 'response': {
      const hasResponse = responses.has(value.nodeId);
      const hasProjection = verifiedResponseProjections.has(value.nodeId);
      if (hasResponse && hasProjection) {
        throw new OperationGraphError(
          'operation_graph_response_ambiguous',
          `both raw and projected response evidence were supplied for ${value.nodeId}`,
        );
      }
      if (!hasResponse && !hasProjection) {
        throw new OperationGraphError('operation_graph_response_missing', `recorded response ${value.nodeId} is unavailable`);
      }
      if (hasProjection) {
        return resolveOperationGraphVerifiedProjectionValue(graph, {
          nodeId: value.nodeId,
          selector: value.selector,
          record: verifiedResponseProjections.get(value.nodeId),
        });
      }
      return declaredResponseValue(
        graph,
        value.nodeId,
        value.selector,
        responses.get(value.nodeId),
        args,
      );
    }
    case 'concat': {
      const parts = value.parts.map(next);
      if (parts.some(part => part !== null && typeof part === 'object')) {
        throw new OperationGraphError('operation_graph_value_type_invalid', 'concat accepts scalar values only');
      }
      return parts.map(part => String(part)).join('');
    }
    case 'encode': {
      const input = next(value.input);
      if (input !== null && typeof input === 'object') {
        throw new OperationGraphError('operation_graph_value_type_invalid', 'URI-component encoding accepts a scalar only');
      }
      return encodeURIComponent(String(input));
    }
    case 'object':
      return Object.fromEntries(value.fields.map(field => [field.key, next(field.value)]));
    case 'array':
      return value.items.map(next);
    default:
      throw new OperationGraphError('operation_graph_value_kind_unsupported', 'compiled graph contains an unsupported value kind');
  }
}

export function materializeOperationGraphNode(graph, {
  nodeId,
  arguments: suppliedArguments = {},
  responses = new Map(),
  verifiedResponseProjections = new Map(),
} = {}) {
  validateOperationGraph(graph);
  if (!(responses instanceof Map)) {
    throw new OperationGraphError('operation_graph_responses_invalid', 'graph responses must be a Map of verified decoded bodies');
  }
  if (!(verifiedResponseProjections instanceof Map)) {
    throw new OperationGraphError(
      'operation_graph_verified_projections_invalid',
      'verified response projections must be a Map',
    );
  }
  for (const [projectionNodeId, record] of verifiedResponseProjections) {
    validatedVerifiedResponseProjection(graph, projectionNodeId, record);
  }
  const node = graph.nodes.find(item => item.id === nodeId);
  if (!node) throw new OperationGraphError('operation_graph_node_missing', `graph node does not exist: ${nodeId}`);
  const args = materializationArguments(graph.inputContract, suppliedArguments);
  const environment = { graph, arguments: args, responses, verifiedResponseProjections };
  const values = new Map(node.bindings.map(binding => [binding.placeholder, evaluateMaterializedValue(binding.value, environment)]));
  let rawUrl = node.urlTemplate;
  rawUrl = rawUrl.replace(PLACEHOLDER, (_match, placeholder) => values.get(placeholder));
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new OperationGraphError('operation_graph_request_url_invalid', `${node.id} materialized an invalid URL`);
  }
  if (url.origin !== graph.origin || url.username || url.password || url.hash) {
    throw new OperationGraphError('operation_graph_origin_escape', `${node.id} materialized outside its exact origin`);
  }
  const headers = {};
  for (const [name, value] of Object.entries(node.request.headers)) {
    const materialized = evaluateMaterializedValue(value, environment);
    if (typeof materialized !== 'string' || /[\r\n]/u.test(materialized)
      || Buffer.byteLength(materialized, 'utf8') > 8_192) {
      throw new OperationGraphError('operation_graph_header_value_invalid', `${node.id} materialized an invalid header value`);
    }
    headers[name] = materialized;
  }
  let body = null;
  if (node.request.body !== null) {
    const bodyValue = evaluateMaterializedValue(node.request.body, environment);
    if (node.request.bodyEncoding === 'form_urlencoded_indexed_brackets') {
      body = formUrlencodedBody(bodyValue);
      if (headers['content-type']
        && !headers['content-type'].toLowerCase().startsWith('application/x-www-form-urlencoded')) {
        throw new OperationGraphError(
          'operation_graph_content_type_mismatch',
          `${node.id} form body conflicts with content-type`,
        );
      }
      headers['content-type'] ??= 'application/x-www-form-urlencoded';
    } else {
      body = Buffer.from(canonicalJson(bodyValue, { maxBytes: 64 * 1024 }), 'utf8');
      if (headers['content-type'] && !headers['content-type'].toLowerCase().startsWith('application/json')) {
        throw new OperationGraphError('operation_graph_content_type_mismatch', `${node.id} JSON body conflicts with content-type`);
      }
      headers['content-type'] ??= 'application/json';
    }
  }
  const fact = {
    nodeId: node.id,
    method: node.method,
    url: url.href,
    headers,
    bodySha256: sha256(body ?? Buffer.alloc(0)),
    bodyBytes: body?.length ?? 0,
  };
  return { ...fact, body, requestDigest: sha256(canonicalJson(fact)), dispatchAuthority: false };
}
