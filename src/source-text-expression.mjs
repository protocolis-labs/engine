import { types } from 'node:util';

const MAX_DEPTH = 8;
const MAX_LEAVES = 16;
const MAX_STATIC_BYTES = 4 * 1024;
const MAX_BODY_KEY_BYTES = 256;
const RESERVED_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const fail = () => { throw new TypeError('source_text_expression_invalid'); };

const isIdentifier = (node, name = null) => node?.type === 'Identifier' && (name === null || node.name === name);
const stringLiteral = node => node?.type === 'StringLiteral' ? node.value : null;
const memberProperty = node => node?.type === 'MemberExpression' && !node.optional
  ? node.computed ? stringLiteral(node.property) : isIdentifier(node.property) ? node.property.name : null : null;

function validBodyKey(value) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= MAX_BODY_KEY_BYTES
    && !RESERVED_KEYS.has(value);
}

function canonicalBodyPath(value) {
  if (!Array.isArray(value) || types.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype
    || Object.getOwnPropertySymbols(value).length !== 0 || value.length < 2 || value.length > MAX_DEPTH) fail();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const expected = new Set(['length', ...Array.from({ length: value.length }, (_, index) => String(index))]);
  const names = Object.getOwnPropertyNames(value);
  if (names.length !== expected.size || names.some(name => !expected.has(name))) fail();
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = descriptors[index];
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, 'value')
      || !validBodyKey(descriptor.value)) fail();
  }
  return Array.from({ length: value.length }, (_, index) => descriptors[index].value);
}

function ownDataObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Object.getOwnPropertySymbols(value).length !== 0) return null;
  return Object.getOwnPropertyDescriptors(value);
}

function canonicalExpression(value, depth = 0) {
  if (depth > MAX_DEPTH) fail();
  const descriptors = ownDataObject(value);
  if (!descriptors) fail();
  const names = Object.keys(descriptors);
  if (Object.getOwnPropertyNames(value).length !== names.length) fail();
  for (const descriptor of Object.values(descriptors)) {
    if (!descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) fail();
  }
  const kind = descriptors.kind?.value;
  if (kind === 'literal' && names.length === 2 && typeof descriptors.value?.value === 'string') {
    const bytes = Buffer.byteLength(descriptors.value.value, 'utf8');
    if (bytes > MAX_STATIC_BYTES) fail();
    return { expression: { kind, value: descriptors.value.value }, leaves: 1, staticBytes: bytes, bodyReferences: 0 };
  }
  if (kind === 'body_property' && names.length === 2 && validBodyKey(descriptors.bodyKey?.value)) {
    return { expression: { kind, bodyKey: descriptors.bodyKey.value }, leaves: 1, staticBytes: 0, bodyReferences: 1 };
  }
  if (kind === 'body_path' && names.length === 2) {
    return { expression: { kind, path: canonicalBodyPath(descriptors.path?.value) }, leaves: 1, staticBytes: 0, bodyReferences: 1 };
  }
  if (kind !== 'concat' || names.length !== 3) fail();
  const left = canonicalExpression(descriptors.left?.value, depth + 1);
  const right = canonicalExpression(descriptors.right?.value, depth + 1);
  if (left.leaves + right.leaves > MAX_LEAVES || left.staticBytes + right.staticBytes > MAX_STATIC_BYTES) fail();
  return {
    expression: { kind, left: left.expression, right: right.expression },
    leaves: left.leaves + right.leaves,
    staticBytes: left.staticBytes + right.staticBytes,
    bodyReferences: left.bodyReferences + right.bodyReferences,
  };
}

// Lower one exact response-binding member chain.  This is static recognition;
// it never evaluates acquired source.
export function lowerSourceTextAccess(path, exactRecordBinding) {
  if (!path?.node || !exactRecordBinding) return null;
  const keys = [];
  let current = path;
  while (current?.isMemberExpression?.()) {
    if (current.node.optional) return null;
    const key = memberProperty(current.node);
    if (!validBodyKey(key)) return null;
    keys.unshift(key);
    if (keys.length > MAX_DEPTH) return null;
    current = current.get('object');
  }
  if (!current?.isIdentifier?.() || current.scope.getBinding(current.node.name) !== exactRecordBinding || !keys.length) return null;
  return keys.length === 1 ? { kind: 'body_property', bodyKey: keys[0] } : { kind: 'body_path', path: keys };
}

// Lower only an exact record-binding access, string literal, or binary
// string-concatenation syntax tree.  Nested access stays opt-in so existing
// consumers retain their direct-property admission boundary.
export function lowerSourceTextExpression(path, exactRecordBinding, { allowBodyPaths = false } = {}) {
  if (!path?.node || !exactRecordBinding) return null;
  function lower(value, depth = 0) {
    if (!value?.node || depth > MAX_DEPTH) return null;
    if (value.isStringLiteral()) {
      const bytes = Buffer.byteLength(value.node.value, 'utf8');
      return bytes <= MAX_STATIC_BYTES
        ? { expression: { kind: 'literal', value: value.node.value }, leaves: 1, staticBytes: bytes, bodyReferences: 0 }
        : null;
    }
    if (value.isMemberExpression()) {
      const expression = lowerSourceTextAccess(value, exactRecordBinding);
      if (!expression || (!allowBodyPaths && expression.kind === 'body_path')) return null;
      return { expression, leaves: 1, staticBytes: 0, bodyReferences: 1 };
    }
    if (!value.isBinaryExpression() || value.node.operator !== '+') return null;
    const left = lower(value.get('left'), depth + 1);
    const right = lower(value.get('right'), depth + 1);
    if (!left || !right || left.leaves + right.leaves > MAX_LEAVES
      || left.staticBytes + right.staticBytes > MAX_STATIC_BYTES) return null;
    return {
      expression: { kind: 'concat', left: left.expression, right: right.expression },
      leaves: left.leaves + right.leaves,
      staticBytes: left.staticBytes + right.staticBytes,
      bodyReferences: left.bodyReferences + right.bodyReferences,
    };
  }
  return lower(path);
}

export function validateSourceTextExpression(expression) {
  return canonicalExpression(expression).expression;
}

export function sourceTextExpressionProperties(expression) {
  const canonical = validateSourceTextExpression(expression);
  const properties = [];
  const seen = new Set();
  const visit = value => {
    if (value.kind === 'body_property') {
      if (!seen.has(value.bodyKey)) { seen.add(value.bodyKey); properties.push(value.bodyKey); }
      return;
    }
    if (value.kind === 'concat') { visit(value.left); visit(value.right); }
  };
  visit(canonical);
  return properties;
}

export function sourceTextExpressionAccessPaths(expression) {
  const canonical = validateSourceTextExpression(expression);
  const paths = [];
  const seen = new Set();
  const visit = value => {
    if (value.kind === 'body_property' || value.kind === 'body_path') {
      const path = value.kind === 'body_property' ? [value.bodyKey] : value.path;
      const identity = JSON.stringify(path);
      if (!seen.has(identity)) { seen.add(identity); paths.push([...path]); }
      return;
    }
    if (value.kind === 'concat') { visit(value.left); visit(value.right); }
  };
  visit(canonical);
  return paths;
}

function responseString(responseBody, key, maxValueBytes) {
  const descriptors = ownDataObject(responseBody);
  if (!descriptors) fail();
  const descriptor = descriptors[key];
  if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, 'value')
    || typeof descriptor.value !== 'string' || Buffer.byteLength(descriptor.value, 'utf8') > maxValueBytes) fail();
  return descriptor.value;
}

function responsePathString(responseBody, path, maxValueBytes) {
  let current = responseBody;
  for (let index = 0; index < path.length; index += 1) {
    const descriptors = ownDataObject(current);
    if (!descriptors) fail();
    const descriptor = descriptors[path[index]];
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) fail();
    if (index === path.length - 1) {
      if (typeof descriptor.value !== 'string' || Buffer.byteLength(descriptor.value, 'utf8') > maxValueBytes) fail();
      return descriptor.value;
    }
    current = descriptor.value;
  }
  fail();
}

function boundedLimit(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_STATIC_BYTES * MAX_LEAVES) fail();
  return value;
}

export function evaluateSourceTextExpression(expression, responseBody, {
  maxValueBytes = MAX_STATIC_BYTES,
  maxResultBytes = MAX_STATIC_BYTES,
} = {}) {
  const canonical = validateSourceTextExpression(expression);
  const valueLimit = boundedLimit(maxValueBytes);
  const resultLimit = boundedLimit(maxResultBytes);
  if (!ownDataObject(responseBody)) fail();
  const values = [];
  const collect = value => {
    if (value.kind === 'literal') { values.push(value.value); return; }
    if (value.kind === 'body_property') { values.push(responseString(responseBody, value.bodyKey, valueLimit)); return; }
    if (value.kind === 'body_path') { values.push(responsePathString(responseBody, value.path, valueLimit)); return; }
    collect(value.left); collect(value.right);
  };
  collect(canonical);
  let result = '';
  for (const value of values) {
    if (Buffer.byteLength(result, 'utf8') + Buffer.byteLength(value, 'utf8') > resultLimit) fail();
    result += value;
  }
  return result;
}
