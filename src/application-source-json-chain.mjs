// Compiler-only AST helpers for a deliberately tiny native Fetch JSON chain.
// These functions never evaluate acquired code and return null for every shape
// outside their syntactic contract.  Callers retain source/provenance and
// request-program admission responsibilities.

import { createHash } from 'node:crypto';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u;

export function sourceByteAnchor(source, node, prefix) {
  if (typeof source !== 'string' || !Number.isInteger(node?.start) || !Number.isInteger(node?.end)
    || node.start < 0 || node.end <= node.start || node.end > source.length) return null;
  const start = Buffer.byteLength(source.slice(0, node.start));
  const bytes = Buffer.from(source.slice(node.start, node.end));
  return {
    [`${prefix}ByteStart`]: start,
    [`${prefix}ByteEnd`]: start + bytes.length,
    [`${prefix}Sha256`]: sha256(bytes),
  };
}

export function staticMember(node, property) {
  return node?.type === 'MemberExpression' && node.computed === false && !node.optional
    && node.property?.type === 'Identifier' && node.property.name === property;
}

export function directThenCall(path) {
  const memberPath = path?.parentPath;
  const call = memberPath?.parentPath;
  if (!staticMember(memberPath?.node, 'then') || memberPath.node.object !== path.node
    || call?.node.type !== 'CallExpression' || call.node.optional
    || call.node.callee !== memberPath.node || call.node.arguments.length !== 1) return null;
  return call;
}

/** Return only a direct one-parameter callback with a single expression or a
 * sole return statement.  The binding is kept so callers can require exact
 * lexical roots rather than matching a name string. */
export function directCallback(call) {
  const path = call?.get?.('arguments')?.[0];
  const node = path?.node;
  if (!['ArrowFunctionExpression', 'FunctionExpression'].includes(node?.type)
    || node.async || node.generator || node.params.length !== 1
    || node.params[0]?.type !== 'Identifier') return null;
  let output = path.get('body');
  if (output.node.type === 'BlockStatement') {
    const statements = output.get('body');
    if (statements.length !== 1 || statements[0].node.type !== 'ReturnStatement'
      || !statements[0].node.argument) return null;
    output = statements[0].get('argument');
  }
  const binding = path.scope.getBinding(node.params[0].name);
  if (!binding || binding.path.node !== node.params[0] || binding.constant !== true
    || binding.constantViolations.length !== 0) return null;
  return { path, output, binding, name: node.params[0].name };
}

/** Require the fetch chain to be the direct return value of its containing
 * source function.  This rejects unmodeled surrounding control/effects. */
export function isDirectFunctionReturn(root, fetchPath) {
  const owner = fetchPath?.getFunctionParent?.();
  if (!owner || owner.node.generator) return null;
  if (owner.node.type === 'ArrowFunctionExpression' && owner.node.body === root?.node) return owner;
  const parent = root?.parentPath;
  const statements = owner.node.body?.type === 'BlockStatement' ? owner.node.body.body : null;
  if (parent?.node.type !== 'ReturnStatement' || parent.node.argument !== root.node
    || !statements || statements.length !== 1 || statements[0] !== parent.node) return null;
  return owner;
}

function staticPath(path, binding) {
  const parts = [];
  let current = path;
  while (current.node?.type === 'MemberExpression' && !current.node.computed && !current.node.optional
    && current.node.property?.type === 'Identifier') {
    const key = current.node.property.name;
    if (!NAME.test(key) || FORBIDDEN_KEYS.has(key)) return null;
    parts.unshift(key);
    if (parts.length > 8) return null;
    current = current.get('object');
  }
  if (parts.length === 0 || current.node?.type !== 'Identifier'
    || current.scope.getBinding(current.node.name) !== binding) return null;
  return parts;
}

function directOwnerParameter(path, owner) {
  const node = path?.node;
  if (node?.type !== 'Identifier' || !NAME.test(node.name)) return null;
  const parameter = owner.node.params?.find(item => item?.type === 'Identifier' && item.name === node.name);
  const binding = path.scope.getBinding(node.name);
  if (!parameter || !binding || binding.path.node !== parameter || binding.scope.path !== owner
    || binding.constant !== true || binding.constantViolations.length !== 0) return null;
  return { name: node.name, binding, reference: path };
}

function flattenConjunction(path) {
  // Do not recurse through acquired source.  A left-nested conjunction can
  // otherwise consume stack/work long before the post-walk clause limit runs.
  const output = [];
  const stack = [path];
  let nodes = 0;
  while (stack.length > 0) {
    if (++nodes > 16 || stack.length > 16) return null;
    const current = stack.pop();
    if (current?.node?.type === 'LogicalExpression' && current.node.operator === '&&') {
      // LIFO preserves source left-to-right clause order.
      stack.push(current.get('right'), current.get('left'));
      continue;
    }
    output.push(current);
    if (output.length > 8) return null;
  }
  return output;
}

/**
 * Analyze only this direct source shape:
 *   return fetch(...).then(r => r.json()).then(record =>
 *     record.a === a && record.state === state)
 *
 * The result is syntax/provenance input for callers.  It is not a response
 * interpreter, a dispatch permission, or a semantic verification result.
 */
export function inspectApplicationSourceReadPredicate(fetchPath) {
  const jsonThen = directThenCall(fetchPath);
  const response = directCallback(jsonThen);
  if (!jsonThen || !response) return null;
  const jsonCall = response.output.node;
  const receiver = jsonCall?.type === 'CallExpression' && staticMember(jsonCall.callee, 'json')
    ? response.output.get('callee').get('object') : null;
  if (jsonCall?.type !== 'CallExpression' || jsonCall.optional || jsonCall.arguments.length !== 0
    || !staticMember(jsonCall.callee, 'json') || receiver?.node?.type !== 'Identifier'
    || receiver.scope.getBinding(receiver.node.name) !== response.binding) return null;
  const predicateThen = directThenCall(jsonThen);
  const predicate = directCallback(predicateThen);
  if (!predicateThen || !predicate) return null;
  const owner = isDirectFunctionReturn(predicateThen, fetchPath);
  // Default/rest/destructured parameters may execute initialization or conceal
  // bindings before the direct fetch chain.  This pass never models them.
  if (!owner || !owner.node.params?.every(parameter => parameter?.type === 'Identifier'
    && NAME.test(parameter.name))) return null;
  const terms = flattenConjunction(predicate.output);
  if (!terms || terms.length < 1 || terms.length > 8) return null;
  const clauses = [];
  const references = new Set();
  const paths = new Set();
  for (const term of terms) {
    if (term.node?.type !== 'BinaryExpression' || term.node.operator !== '===') return null;
    const path = staticPath(term.get('left'), predicate.binding);
    const parameter = directOwnerParameter(term.get('right'), owner);
    if (!path || !parameter) return null;
    const pathKey = JSON.stringify(path);
    if (paths.has(pathKey)) return null;
    paths.add(pathKey);
    clauses.push({ path, argumentName: parameter.name, right: parameter.reference, binding: parameter.binding });
    references.add(parameter.reference.node);
  }
  return {
    owner,
    jsonThen,
    json: response,
    predicateThen,
    predicate,
    clauses,
    predicateArgumentNames: [...new Set(clauses.map(clause => clause.argumentName))].sort(),
    predicateReferenceNodes: references,
  };
}
