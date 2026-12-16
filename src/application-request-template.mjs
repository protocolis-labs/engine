import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const MAX_DEPTH = 32;
const MAX_FIELDS = 64;
const MAX_ITEMS = 64;
const MAX_TEMPLATE_BYTES = 64 * 1024;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const MAX_OBLIGATION_CODES = 64;
const MAX_OBLIGATION_CHARS = 128;
const OBLIGATION_CODE = /^[a-z][a-z0-9_]{0,127}$/u;
const SOURCE_OBLIGATION_CODE = /^source_[a-z][a-z0-9_]{0,121}$/u;
const TEMPLATE_KEYS = [
  'body',
  'bodyEncoding',
  'boundArguments',
  'headers',
  'schema',
  'templateSha256',
  'transportClosure',
  'unresolvedProofObligations',
];

const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function canonicalTemplateEnvelope(template) {
  let value;
  try {
    value = JSON.parse(canonicalJson(template, { maxBytes: MAX_TEMPLATE_BYTES }));
  } catch (error) {
    throw new TypeError(`application request template is not canonical JSON: ${error.message}`);
  }
  if (!exactKeys(value, TEMPLATE_KEYS)
    || value.schema !== 'apc-application-request-template.v1'
    || typeof value.templateSha256 !== 'string'
    || !/^[a-f0-9]{64}$/u.test(value.templateSha256)
    || !Array.isArray(value.unresolvedProofObligations)
    || !['proved', 'body_proved', 'destination_only', 'unproved'].includes(value.transportClosure)) {
    throw new TypeError('application request template envelope is invalid');
  }
  const { templateSha256, ...core } = value;
  let encoded;
  try {
    encoded = canonicalJson(core, { maxBytes: MAX_TEMPLATE_BYTES });
  } catch (error) {
    throw new TypeError(`application request template is not canonical JSON: ${error.message}`);
  }
  if (sha256(encoded) !== templateSha256) {
    throw new TypeError('application request template digest is invalid');
  }
  return { value, core };
}

function checkedSourceObligations(obligations) {
  // Snapshot before inspecting length, methods, or elements: additions are
  // data, never an accessor/proxy execution surface.
  try {
    obligations = JSON.parse(canonicalJson(obligations, { maxBytes: 16 * 1024 }));
  } catch {
    throw new TypeError('application request template source obligations are not canonical data');
  }
  if (!Array.isArray(obligations) || obligations.length > MAX_OBLIGATION_CODES
    || obligations.some(code => typeof code !== 'string'
      || code.length < 1 || code.length > MAX_OBLIGATION_CHARS
      || !SOURCE_OBLIGATION_CODE.test(code))) {
    throw new TypeError('application request template source obligations are invalid');
  }
  return obligations;
}

function checkedExistingObligations(obligations) {
  if (obligations.length > MAX_OBLIGATION_CODES
    || obligations.some(code => typeof code !== 'string'
      || code.length < 1 || code.length > MAX_OBLIGATION_CHARS
      || !OBLIGATION_CODE.test(code))
    || [...new Set(obligations)].length !== obligations.length
    || obligations.some((code, index) => index > 0 && obligations[index - 1] >= code)) {
    throw new TypeError('application request template obligations are invalid');
  }
  return obligations;
}

function staticName(node) {
  if (node?.type === 'Identifier' || node?.type === 'PrivateName') return node.name ?? node.id?.name ?? null;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberPath(node) {
  if (node?.type === 'Identifier') return [node.name];
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  const base = memberPath(node.object);
  const property = node.computed
    ? ['StringLiteral', 'NumericLiteral'].includes(node.property?.type) ? String(node.property.value) : null
    : staticName(node.property);
  return base && property ? [...base, property] : null;
}

function exactArgumentForPath(path, parameterNames, argumentNames) {
  if (!path || path.length < 2 || !parameterNames.has(path[0])) return null;
  const dotted = path.join('.');
  const withoutRoot = path.slice(1).join('.');
  if (argumentNames.has(dotted)) return dotted;
  if (argumentNames.has(withoutRoot)) return withoutRoot;
  return null;
}

function unresolved(reason, node = null) {
  return {
    value: null,
    reasons: [reason],
    nodes: Number.isInteger(node?.start) && Number.isInteger(node?.end)
      ? [{ byteStart: node.start, byteEnd: node.end }]
      : [],
  };
}

function mergeResults(results, value) {
  return {
    value,
    reasons: [...new Set(results.flatMap(result => result.reasons))].sort(),
    nodes: results.flatMap(result => result.nodes),
  };
}

function evaluate(node, context, seen = new Set(), depth = 0) {
  if (!node) return unresolved('request_value_missing');
  if (depth > MAX_DEPTH) return unresolved('request_value_depth_exceeded', node);
  if (seen.has(node)) return unresolved('request_value_cycle', node);
  const nextSeen = new Set(seen).add(node);
  if (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression', 'AwaitExpression'].includes(node.type)) {
    return evaluate(node.expression ?? node.argument, context, nextSeen, depth + 1);
  }
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral' || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
    return { value: { kind: 'literal', value: node.type === 'NullLiteral' ? null : node.value }, reasons: [], nodes: [] };
  }
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument?.type === 'NumericLiteral') {
    return { value: { kind: 'literal', value: -node.argument.value }, reasons: [], nodes: [] };
  }
  if (node.type === 'Identifier') {
    if (context.parameterNames.has(node.name)) {
      if (!context.argumentNames.has(node.name)) return unresolved('request_argument_unbound', node);
      return { value: { kind: 'argument', name: node.name }, reasons: [], nodes: [] };
    }
    if (context.definitions.has(node.name)) {
      return evaluate(context.definitions.get(node.name), context, nextSeen, depth + 1);
    }
    return unresolved('request_identifier_unresolved', node);
  }
  if (node.type === 'ObjectExpression') {
    if (node.properties.length > MAX_FIELDS) return unresolved('request_object_field_budget_exceeded', node);
    const fields = [];
    const results = [];
    for (const property of node.properties) {
      if (property.type !== 'ObjectProperty' || property.computed || property.method || property.shorthand && property.value?.type !== 'Identifier') {
        return unresolved('request_object_property_unsupported', property);
      }
      const key = staticName(property.key);
      if (!key || Buffer.byteLength(key, 'utf8') > 256) return unresolved('request_object_key_unresolved', property);
      const result = evaluate(property.value, context, nextSeen, depth + 1);
      if (!result.value) return result;
      results.push(result);
      fields.push({ key, value: result.value });
    }
    fields.sort((left, right) => left.key.localeCompare(right.key));
    if (new Set(fields.map(field => field.key)).size !== fields.length) return unresolved('request_object_key_duplicate', node);
    return mergeResults(results, { kind: 'object', fields });
  }
  if (node.type === 'ArrayExpression') {
    if (node.elements.length > MAX_ITEMS || node.elements.some(item => !item || item.type === 'SpreadElement')) {
      return unresolved('request_array_unsupported', node);
    }
    const results = node.elements.map(item => evaluate(item, context, nextSeen, depth + 1));
    if (results.some(result => !result.value)) return mergeResults(results, null);
    return mergeResults(results, { kind: 'array', items: results.map(result => result.value) });
  }
  if (['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) {
    const path = memberPath(node);
    const argument = exactArgumentForPath(path, context.parameterNames, context.argumentNames);
    if (argument) return { value: { kind: 'argument', name: argument }, reasons: [], nodes: [] };
    if (path?.length === 2 && context.definitions.has(path[0])) {
      const object = context.definitions.get(path[0]);
      if (object?.type === 'ObjectExpression') {
        const property = object.properties.find(item => item.type === 'ObjectProperty'
          && !item.computed && staticName(item.key) === path[1]);
        if (property) return evaluate(property.value, context, nextSeen, depth + 1);
      }
    }
    return unresolved('request_member_unresolved', node);
  }
  if (node.type === 'TemplateLiteral') {
    const parts = [];
    const results = [];
    for (let index = 0; index < node.quasis.length; index += 1) {
      const text = node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
      if (text) parts.push({ kind: 'literal', value: text });
      if (node.expressions[index]) {
        const result = evaluate(node.expressions[index], context, nextSeen, depth + 1);
        if (!result.value) return result;
        results.push(result);
        parts.push(result.value);
      }
    }
    return mergeResults(results, { kind: 'concat', parts });
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluate(node.left, context, nextSeen, depth + 1);
    const right = evaluate(node.right, context, nextSeen, depth + 1);
    if (!left.value || !right.value) return mergeResults([left, right], null);
    return mergeResults([left, right], { kind: 'concat', parts: [left.value, right.value] });
  }
  if (['CallExpression', 'OptionalCallExpression'].includes(node.type)) {
    const callee = memberPath(node.callee);
    if (callee?.join('.') === 'JSON.stringify' && node.arguments?.length === 1 && node.arguments[0]?.type !== 'SpreadElement') {
      const nested = evaluate(node.arguments[0], context, nextSeen, depth + 1);
      return nested.value ? { ...nested, encoding: 'json' } : nested;
    }
    return unresolved('request_call_unresolved', node);
  }
  return unresolved(`request_${String(node.type ?? 'unknown').toLowerCase()}_unsupported`, node);
}

function validateNames(values, field) {
  const result = new Set(values ?? []);
  if ([...result].some(value => typeof value !== 'string' || !NAME.test(value))) {
    throw new TypeError(`${field} contains an invalid name`);
  }
  return result;
}

export function compileApplicationRequestTemplate({
  bodyNode = null,
  headersNode = null,
  definitions = new Map(),
  parameterNames = [],
  argumentNames = [],
  implicitBodyEncoding = null,
  transportClosure = 'unproved',
} = {}) {
  if (!(definitions instanceof Map)) throw new TypeError('definitions must be a Map');
  const context = {
    definitions,
    parameterNames: validateNames(parameterNames, 'parameterNames'),
    argumentNames: validateNames(argumentNames, 'argumentNames'),
  };
  const body = bodyNode ? evaluate(bodyNode, context) : { value: null, reasons: [], nodes: [] };
  const headers = headersNode ? evaluate(headersNode, context) : {
    value: { kind: 'object', fields: [] },
    reasons: [],
    nodes: [],
  };
  const reasons = [...new Set([...body.reasons, ...headers.reasons])].sort();
  const bodyEncoding = body.encoding ?? (body.value ? implicitBodyEncoding : null);
  if (body.value && !bodyEncoding) reasons.push('request_body_encoding_unproved');
  if (!['proved', 'body_proved', 'destination_only', 'unproved'].includes(transportClosure)) {
    throw new TypeError('transportClosure is invalid');
  }
  if (transportClosure === 'body_proved') reasons.push('request_transport_header_flow_unproved');
  if (transportClosure === 'destination_only') reasons.push(
    'request_transport_header_flow_unproved',
    'request_transport_payload_flow_unproved',
  );
  if (transportClosure === 'unproved') reasons.push('request_transport_flow_unproved');
  const boundArguments = [];
  const collect = value => {
    if (!value || typeof value !== 'object') return;
    if (value.kind === 'argument') boundArguments.push(value.name);
    if (value.kind === 'object') value.fields.forEach(field => collect(field.value));
    if (value.kind === 'array') value.items.forEach(collect);
    if (value.kind === 'concat') value.parts.forEach(collect);
  };
  collect(body.value);
  collect(headers.value);
  const core = {
    schema: 'apc-application-request-template.v1',
    bodyEncoding,
    body: body.value,
    headers: headers.value,
    boundArguments: [...new Set(boundArguments)].sort(),
    unresolvedProofObligations: [...new Set(reasons)].sort(),
    transportClosure,
  };
  canonicalJson(core, { maxBytes: MAX_TEMPLATE_BYTES });
  return { ...core, templateSha256: sha256(canonicalJson(core)) };
}

// Add only source-derived proof barriers to a sealed v1 template.  This never
// refines transport state or removes an existing barrier.
export function addApplicationRequestTemplateObligations({ template, obligations = [] } = {}) {
  const { core } = canonicalTemplateEnvelope(template);
  const current = checkedExistingObligations(core.unresolvedProofObligations);
  const additions = checkedSourceObligations(obligations);
  const unresolvedProofObligations = [...new Set([...current, ...additions])].sort();
  if (unresolvedProofObligations.length > MAX_OBLIGATION_CODES) {
    throw new TypeError('application request template obligations exceed the maximum');
  }
  const nextCore = { ...core, unresolvedProofObligations };
  const encoded = canonicalJson(nextCore, { maxBytes: MAX_TEMPLATE_BYTES });
  return {
    ...nextCore,
    templateSha256: sha256(encoded),
  };
}

export function refineApplicationRequestTemplate({
  template,
  transportClosure,
  implicitBodyEncoding = null,
} = {}) {
  let value;
  try {
    value = JSON.parse(canonicalJson(template));
  } catch (error) {
    throw new TypeError(`application request template is not canonical JSON: ${error.message}`);
  }
  if (value?.schema !== 'apc-application-request-template.v1'
    || typeof value.templateSha256 !== 'string'
    || !Array.isArray(value.unresolvedProofObligations)
    || !['proved', 'body_proved', 'destination_only', 'unproved'].includes(value.transportClosure)) {
    throw new TypeError('application request template envelope is invalid');
  }
  const { templateSha256, ...currentCore } = value;
  if (sha256(canonicalJson(currentCore)) !== templateSha256) {
    throw new TypeError('application request template digest is invalid');
  }
  const transition = `${value.transportClosure}->${transportClosure}`;
  const allowed = transition === 'destination_only->body_proved'
    || transition === 'body_proved->proved'
    || transition === 'destination_only->proved' && currentCore.body === null;
  if (!allowed) {
    throw new TypeError('application request template refinement transition is invalid');
  }
  if (implicitBodyEncoding !== null && implicitBodyEncoding !== 'json') {
    throw new TypeError('application request template implicit encoding is invalid');
  }
  if (transportClosure === 'proved' && implicitBodyEncoding !== null) {
    throw new TypeError('application request header refinement cannot change body encoding');
  }
  const removed = transportClosure === 'body_proved'
    ? ['request_transport_payload_flow_unproved', ...(implicitBodyEncoding ? ['request_body_encoding_unproved'] : [])]
    : ['request_transport_header_flow_unproved', ...(currentCore.body === null ? ['request_transport_payload_flow_unproved'] : [])];
  const reasons = value.unresolvedProofObligations.filter(reason => !removed.includes(reason));
  if (transportClosure === 'body_proved') reasons.push('request_transport_header_flow_unproved');
  const core = {
    ...currentCore,
    bodyEncoding: currentCore.bodyEncoding ?? implicitBodyEncoding,
    unresolvedProofObligations: [...new Set(reasons)].sort(),
    transportClosure,
  };
  canonicalJson(core, { maxBytes: MAX_TEMPLATE_BYTES });
  return { ...core, templateSha256: sha256(canonicalJson(core)) };
}

export const applicationRequestTemplateLimits = Object.freeze({
  maxDepth: MAX_DEPTH,
  maxFields: MAX_FIELDS,
  maxItems: MAX_ITEMS,
  maxTemplateBytes: MAX_TEMPLATE_BYTES,
});
