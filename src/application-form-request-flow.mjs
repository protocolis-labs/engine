import { createHash } from 'node:crypto';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { canonicalJson } from './canonical-json.mjs';
import { analyzeAmbientFetchCalls, validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import { compileApplicationRequestTemplate } from './application-request-template.mjs';
import { encodeUrlSearchParam } from './application-url-bindings.mjs';
import { lowerSourceTextAccess, lowerSourceTextExpression } from './source-text-expression.mjs';

const traverse = traverseModule.default;
const hash = value => createHash('sha256').update(value).digest('hex');
const globals = new Set(['document', 'fetch', 'URLSearchParams', 'JSON', 'Error']);
const MAX_DEPTH = 16;
const MAX_FIELDS = 16;
const syntax = { sourceType: 'unambiguous', allowAwaitOutsideFunction: true,
  plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'dynamicImport', 'topLevelAwait', 'importAttributes'] };
const isId = (node, name) => node?.type === 'Identifier' && (name === undefined || node.name === name);
const string = node => node?.type === 'StringLiteral' ? node.value : null;
const property = node => node?.type === 'MemberExpression' && !node.optional
  ? node.computed ? string(node.property) : isId(node.property) ? node.property.name : null : null;
// This is intentionally narrower than the CSS identifier grammar.  It is an
// exact normalization for the unambiguous subset only; dotted, colonized,
// escaped, and otherwise CSS-dependent selectors remain outside this source
// lowering pass.
const simpleHashId = value => typeof value === 'string' && /^#[A-Za-z_][A-Za-z0-9_-]*$/u.test(value)
  ? value.slice(1) : null;
const staticKey = node => node?.type === 'ObjectProperty' && !node.computed
  ? isId(node.key) ? node.key.name : string(node.key) ?? (node.key?.type === 'NumericLiteral' ? String(node.key.value) : null) : null;
const dataAttribute = value => typeof value === 'string' && /^data-.+/u.test(value)
  && Buffer.byteLength(value, 'utf8') <= 256;
const fail = () => { throw new TypeError('form_request_flow_unclosed'); };

function anchor(source, node, role) {
  const bytes = Buffer.from(source.slice(node.start, node.end));
  const byteStart = Buffer.byteLength(source.slice(0, node.start));
  return { role, byteStart, byteEnd: byteStart + bytes.length, sha256: hash(bytes) };
}

function containsQuery(path, visited = new Set()) {
  if (!path?.node || visited.size > 128 || visited.has(path.node)) return false;
  visited.add(path.node);
  if (path.isNewExpression?.() && isId(path.node.callee, 'URLSearchParams')) return true;
  if (path.isIdentifier?.()) {
    const binding = path.scope.getBinding(path.node.name);
    if (binding?.path?.isVariableDeclarator?.()) return containsQuery(binding.path.get('init'), visited);
  }
  for (const key of ['left', 'right', 'argument', 'expression', 'object', 'callee']) {
    if (path.node[key] && containsQuery(path.get(key), visited)) return true;
  }
  return false;
}

function globalMutation(ast) {
  let changed = false;
  traverse(ast, {
    'AssignmentExpression|UpdateExpression|UnaryExpression'(path) {
      if (path.isUnaryExpression() && path.node.operator !== 'delete') return;
      let target = path.node.left ?? path.node.argument;
      while (target?.type === 'MemberExpression') target = target.object;
      if (isId(target) && (globals.has(target.name)
        || ['globalThis', 'window', 'self', 'Document', 'HTMLFormElement', 'HTMLInputElement'].includes(target.name))) changed = true;
    },
  });
  return changed;
}

// This is a bounded abstract value graph, not acquired JavaScript execution.
// Const aliases normalize to the same value; reads, transforms and query
// serialization stay explicit and source-anchored until final lowering.
function valueGraph({ source, handlerPath }) {
  const allowedReferences = new Set();
  const resolvedBindings = new Set();
  const active = new Set();
  function resolve(path, depth = 0) {
    if (!path?.node || depth > MAX_DEPTH || active.has(path.node)) fail();
    active.add(path.node);
    try {
      const node = path.node;
      if (node.type === 'StringLiteral') {
        if (Buffer.byteLength(node.value) > 4096) fail();
        return { kind: 'literal', value: node.value };
      }
      if (node.type === 'Identifier') {
        const binding = path.scope.getBinding(node.name);
        if (!binding?.path?.isVariableDeclarator?.() || binding.kind !== 'const'
          || !binding.constant || binding.constantViolations.length || binding.path.node.start >= node.start) fail();
        allowedReferences.add(node); resolvedBindings.add(binding);
        return resolve(binding.path.get('init'), depth + 1);
      }
      if (node.type === 'CallExpression' && !node.optional && node.arguments.length === 1
        && property(node.callee) === 'getElementById' && isId(node.callee.object, 'document')
        && !path.scope.getBinding('document') && string(node.arguments[0])) {
        return { kind: 'element', id: node.arguments[0].value,
          anchors: [anchor(source, node, 'get-element-by-id')] };
      }
      if (node.type === 'CallExpression' && !node.optional && node.arguments.length === 1
        && property(node.callee) === 'querySelector' && isId(node.callee.object, 'document')
        && !path.scope.getBinding('document')) {
        const selector = string(node.arguments[0]);
        if (selector === 'form') return { kind: 'form_selector', selector: 'form',
          anchors: [anchor(source, node, 'query-selector-form')] };
        const id = simpleHashId(selector);
        if (id !== null) return { kind: 'element', id,
          anchors: [anchor(source, node, 'query-selector-id')] };
      }
      if (node.type === 'MemberExpression' && property(node) !== null) {
        const key = property(node);
        if (key === 'value') {
          if (path.getFunctionParent()?.node !== handlerPath.node) fail();
          const target = resolve(path.get('object'), depth + 1);
          if (!['element', 'form_element'].includes(target.kind)) fail();
          const control = target.kind === 'element' ? { kind: 'element_id', id: target.id }
            : { kind: 'form_element', formId: target.formId, name: target.name };
          return { kind: 'input', control, transform: 'identity',
            anchors: [...target.anchors, anchor(source, node, 'input-value')] };
        }
        if (property(node.object) === 'elements') {
          if (['__proto__', 'prototype', 'constructor'].includes(key) || Buffer.byteLength(key) > 256) fail();
          const form = resolve(path.get('object.object'), depth + 1);
          if (form.kind !== 'element') fail();
          return { kind: 'form_element', formId: form.id, name: key,
            anchors: [...form.anchors, anchor(source, node, 'form-elements')] };
        }
      }
      if (node.type === 'CallExpression' && !node.optional && node.arguments.length === 0) {
        const key = property(node.callee);
        if (key === 'trim') {
          const input = resolve(path.get('callee.object'), depth + 1);
          if (input.kind !== 'input' || input.transform !== 'identity') fail();
          return { ...input, transform: 'trim', anchors: [...input.anchors, anchor(source, node, 'input-value-trim')] };
        }
        if (key === 'toString') {
          const query = resolve(path.get('callee.object'), depth + 1);
          if (query.kind !== 'query') fail();
          return query;
        }
      }
      if (node.type === 'NewExpression' && isId(node.callee, 'URLSearchParams')
        && !path.scope.getBinding('URLSearchParams') && node.arguments.length === 1
        && node.arguments[0]?.type === 'ObjectExpression') {
        const entries = new Map();
        for (const member of path.get('arguments.0.properties')) {
          const key = staticKey(member.node);
          if (key === null || !key || Buffer.byteLength(key) > 256 || entries.has(key)
            || key === '__proto__' || entries.size >= MAX_FIELDS) fail();
          const value = resolve(member.get('value'), depth + 1);
          if (!['literal', 'input'].includes(value.kind)) fail();
          entries.set(key, value);
        }
        if (!entries.size) fail();
        // Object record construction enumerates integer-index keys first.
        const orderedKeys = Object.keys(Object.fromEntries([...entries.keys()].map(key => [key, true])));
        return { kind: 'query', entries: orderedKeys.map(key => ({ key, value: entries.get(key) })),
          anchor: anchor(source, node, 'url-search-params') };
      }
      if (node.type === 'BinaryExpression' && node.operator === '+') {
        const left = resolve(path.get('left'), depth + 1);
        const right = resolve(path.get('right'), depth + 1);
        if (![left, right].every(item => ['literal', 'query', 'concat'].includes(item.kind))) fail();
        const parts = [left, right].flatMap(item => item.kind === 'concat' ? item.parts : [item]);
        if (parts.every(item => item.kind === 'literal')) return { kind: 'literal', value: parts.map(item => item.value).join('') };
        return { kind: 'concat', parts };
      }
      fail();
    } finally { active.delete(path.node); }
  }
  return { resolve, allowedReferences, resolvedBindings };
}

function compileFlow({ path, ast, source, fetchAnalysis }) {
  const handlerPath = path.getFunctionParent();
  const registration = handlerPath?.parentPath;
  if (!handlerPath || !['ArrowFunctionExpression', 'FunctionExpression'].includes(handlerPath.node.type)
    || handlerPath.node.generator || handlerPath.node.params.length !== 1
    || handlerPath.node.params.some(node => !isId(node)) || handlerPath.node.body.type !== 'BlockStatement'
    || !registration?.isCallExpression?.() || registration.node.optional
    || registration.node.arguments.length !== 2 || registration.node.arguments[1] !== handlerPath.node
    || string(registration.node.arguments[0]) !== 'submit'
    || property(registration.node.callee) !== 'addEventListener') fail();
  if ([...globals].some(name => path.scope.getBinding(name)) || globalMutation(ast)) {
    throw new TypeError('form_request_native_shadowed');
  }
  if (fetchAnalysis?.status !== 'analyzed' || fetchAnalysis.method !== 'GET'
    || !fetchAnalysis.fetchContract) fail();
  validateApplicationFetchContract(fetchAnalysis.fetchContract, { method: 'GET' });
  const graph = valueGraph({ source, handlerPath });
  const form = graph.resolve(registration.get('callee.object'));
  if (form.kind !== 'element') fail();
  const url = graph.resolve(path.get('arguments.0'));
  const parts = url.kind === 'concat' ? url.parts : [url];
  const query = parts.at(-1);
  if (query?.kind !== 'query' || parts.length < 2
    || parts.slice(0, -1).some(item => item.kind !== 'literal')) fail();
  const prefix = parts.slice(0, -1).map(item => item.value).join('');
  if (!prefix.endsWith('?') || prefix.slice(0, -1).includes('?') || /[{}#\r\n]/u.test(prefix)
    || Buffer.byteLength(prefix) > 4096) fail();
  const bodyPaths = handlerPath.get('body.body');
  const statement = path.getStatementParent();
  const fetchIndex = bodyPaths.findIndex(item => item.node === statement?.node);
  if (fetchIndex < 0) fail();
  let value = statement.node.type === 'VariableDeclaration' && statement.node.kind === 'const'
    && statement.node.declarations.length === 1 ? statement.node.declarations[0].init
    : statement.node.type === 'ExpressionStatement' ? statement.node.expression
    : statement.node.type === 'ReturnStatement' ? statement.node.argument : null;
  if (value?.type === 'AwaitExpression') value = value.argument;
  if (value !== path.node) fail();
  const eventName = handlerPath.node.params[0].name;
  const eventBinding = handlerPath.scope.getBinding(eventName);
  if (!eventBinding) fail();
  let preventDefaultCount = 0;

  function localStatement(item) {
    const node = item.node;
    if (node.type === 'VariableDeclaration' && node.kind === 'const') {
      for (const declaration of item.get('declarations')) {
        if (!isId(declaration.node.id)) fail();
        graph.resolve(declaration.get('init'));
      }
      return;
    }
    if (node.type !== 'ExpressionStatement') fail();
    const expression = item.get('expression');
    const expr = expression.node;
    if (expr.type === 'CallExpression' && !expr.optional && expr.arguments.length === 0
      && property(expr.callee) === 'preventDefault' && isId(expr.callee.object, handlerPath.node.params[0]?.name)
      && expression.scope.getBinding(expr.callee.object.name) === eventBinding) {
      preventDefaultCount += 1;
      return;
    }
    if (expr.type === 'AssignmentExpression' && expr.operator === '=' && property(expr.left) === 'textContent'
      && string(expr.right) !== null && graph.resolve(expression.get('left.object')).kind === 'element') return;
    if (expr.type === 'CallExpression' && !expr.optional && property(expr.callee) === 'removeAttribute'
      && expr.arguments.length === 1 && string(expr.arguments[0])?.startsWith('data-')
      && graph.resolve(expression.get('callee.object')).kind === 'element') return;
    fail();
  }
  for (const item of bodyPaths.slice(0, fetchIndex)) localStatement(item);
  if (preventDefaultCount !== 1) fail();

  function isBoundIdentifier(value, binding) {
    return value?.isIdentifier?.() && value.scope.getBinding(value.node.name) === binding;
  }

  function responseMember(value, binding, name) {
    return value?.isMemberExpression?.() && property(value.node) === name
      && isBoundIdentifier(value.get('object'), binding);
  }

  function responseBindingForFetch() {
    if (statement.node.type !== 'VariableDeclaration' || statement.node.kind !== 'const'
      || statement.node.declarations.length !== 1) return null;
    const declaration = statement.get('declarations.0');
    if (declaration.node.init?.type !== 'AwaitExpression') return null;
    const init = declaration.get('init.argument');
    if (init.node !== path.node || !isId(declaration.node.id)) return null;
    const binding = declaration.scope.getBinding(declaration.node.id.name);
    return binding?.constant === true && binding.constantViolations.length === 0 ? binding : null;
  }

  function outputTarget(value) {
    try {
      const target = graph.resolve(value);
      if (target.kind !== 'element' || !Array.isArray(target.anchors) || target.anchors.length !== 1) return null;
      const targetLookup = target.anchors[0];
      if (targetLookup.role !== 'get-element-by-id') return null;
      return {
        target: { kind: 'document_get_element_by_id', id: target.id },
        targetLookup,
      };
    } catch {
      return null;
    }
  }

  function validatesNotOkBranch(item, responseBinding) {
    if (!item?.isIfStatement?.() || item.node.alternate !== null
      || item.node.test?.type !== 'UnaryExpression' || item.node.test.operator !== '!'
      || !responseMember(item.get('test.argument'), responseBinding, 'ok')
      || item.node.consequent?.type !== 'BlockStatement') return false;
    const statements = item.get('consequent.body');
    if (statements.length !== 2 || !statements[0].isExpressionStatement()
      || !statements[1].isReturnStatement() || statements[1].node.argument !== null) return false;
    const assignment = statements[0].get('expression');
    return assignment.isAssignmentExpression() && assignment.node.operator === '='
      && property(assignment.node.left) === 'textContent' && string(assignment.node.right) !== null
      && outputTarget(assignment.get('left.object')) !== null;
  }

  function payloadBindingFromDeclaration(item, responseBinding) {
    if (!item?.isVariableDeclaration?.() || item.node.kind !== 'const'
      || item.node.declarations.length !== 1) return null;
    const declaration = item.get('declarations.0');
    if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression') return null;
    const json = declaration.get('init.argument');
    if (!json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
      || !responseMember(json.get('callee'), responseBinding, 'json')) return null;
    const binding = declaration.scope.getBinding(declaration.node.id.name);
    return binding?.constant === true && binding.constantViolations.length === 0 ? binding : null;
  }

  function terminalResponseReturn(item, responseBinding, payloadBinding) {
    if (!item?.isReturnStatement?.() || !item.node.argument) return false;
    let value = item.get('argument');
    if (value.isAwaitExpression()) value = value.get('argument');
    if (value.isCallExpression() && !value.node.optional && value.node.arguments.length === 0
      && responseMember(value.get('callee'), responseBinding, 'json')) return true;
    return payloadBinding !== null && isBoundIdentifier(value, payloadBinding);
  }

  const tail = bodyPaths.slice(fetchIndex + 1);
  let renderedOutput = null;
  if (tail.length > 0) {
    const responseBinding = responseBindingForFetch();
    if (!responseBinding) fail();
    let payloadBinding = null;
    let notOkSeen = false;
    for (const [index, item] of tail.entries()) {
      if (!notOkSeen && validatesNotOkBranch(item, responseBinding)) {
        notOkSeen = true;
        continue;
      }
      const payload = payloadBindingFromDeclaration(item, responseBinding);
      if (payload && payloadBinding === null) {
        payloadBinding = payload;
        continue;
      }
      if (item.isExpressionStatement() && payloadBinding) {
        const expression = item.get('expression');
        if (expression.isAssignmentExpression() && expression.node.operator === '='
          && property(expression.node.left) === 'textContent') {
          const target = outputTarget(expression.get('left.object'));
          const rendered = lowerSourceTextExpression(expression.get('right'), payloadBinding);
          if (!target || !rendered || renderedOutput?.text) fail();
          if (renderedOutput && canonicalJson(renderedOutput.target) !== canonicalJson(target.target)) fail();
          renderedOutput ??= { target: target.target, targetLookup: target.targetLookup, text: null, metadata: [] };
          renderedOutput.text = {
            expression: rendered.expression,
            anchor: anchor(source, expression.node, 'rendered-output-text-content'),
          };
          continue;
        }
        if (expression.isCallExpression() && !expression.node.optional
          && property(expression.node.callee) === 'setAttribute') {
          const propertyKey = string(expression.node.arguments[0]);
          const target = outputTarget(expression.get('callee.object'));
          const rendered = lowerSourceTextExpression(expression.get('arguments.1'), payloadBinding);
          if (!dataAttribute(propertyKey) || !target || !rendered
            || expression.node.arguments.length !== 2
            || renderedOutput?.metadata.some(item => item.propertyKey === propertyKey)) fail();
          if (renderedOutput && canonicalJson(renderedOutput.target) !== canonicalJson(target.target)) fail();
          renderedOutput ??= { target: target.target, targetLookup: target.targetLookup, text: null, metadata: [] };
          renderedOutput.metadata.push({
            kind: 'attribute', propertyKey, expression: rendered.expression,
            anchor: anchor(source, expression.node, 'rendered-output-metadata'),
          });
          continue;
        }
      }
      if (index === tail.length - 1 && terminalResponseReturn(item, responseBinding, payloadBinding)) continue;
      fail();
    }
  }
  if (renderedOutput && !renderedOutput.text) fail();
  const program = path.findParent(item => item.isProgram());
  const registrationStatement = registration.getStatementParent();
  for (const item of program.get('body')) {
    if (item.node === registrationStatement.node || item.isFunctionDeclaration()) continue;
    if (item.isVariableDeclaration()) localStatement(item);
    else if (item.isEmptyStatement()) continue;
    else fail();
  }
  // Data objects used by request construction may not escape into unmodeled
  // calls or mutation paths. Pure aliases consumed by the value graph are fine.
  for (const binding of graph.resolvedBindings) {
    for (const reference of binding.referencePaths) {
      if (graph.allowedReferences.has(reference.node)) continue;
      fail();
    }
  }
  const inputs = [];
  const byInput = new Map();
  const urlBindings = [];
  const queryParts = [];
  for (const { key, value: input } of query.entries) {
    if (input.kind === 'literal') {
      queryParts.push(`${encodeUrlSearchParam(key)}=${encodeUrlSearchParam(input.value)}`); continue;
    }
    if (input.control.kind === 'form_element' && input.control.formId !== form.id) fail();
    const identity = canonicalJson({ control: input.control, transform: input.transform });
    let stored = byInput.get(identity);
    if (!stored) {
      stored = { argumentName: `apcInput${path.node.start}_${inputs.length}`,
        control: input.control, transform: input.transform, anchors: input.anchors };
      byInput.set(identity, stored); inputs.push(stored);
    }
    const binding = { kind: 'url-search-param-value', placeholder: `apcQuery${urlBindings.length}`,
      argumentName: stored.argumentName, queryKey: key, encoding: 'form-url-encoded' };
    urlBindings.push(binding);
    const { argumentName: ignored, ...queryBinding } = binding;
    stored.queryBinding ??= queryBinding;
    queryParts.push(`${encodeUrlSearchParam(key)}={${binding.placeholder}}`);
  }
  if (!inputs.length) fail();
  const core = {
    schema: 'apc-application-form-request-flow.v1', sourceSha256: hash(source),
    nodeStartUnit: 'utf16-code-unit', fetchStart: path.node.start, handlerStart: handlerPath.node.start,
    formId: form.id, template: prefix + queryParts.join('&'), symbols: inputs.map(item => item.argumentName),
    literals: [prefix, ...query.entries.map(item => item.key)], urlBindings, inputs,
    anchors: [anchor(source, { start: 0, end: source.length }, 'source'), ...form.anchors,
      anchor(source, registration.node, 'registration'), anchor(source, handlerPath.node, 'handler'),
      query.anchor, anchor(source, path.node, 'network')],
    ...(renderedOutput ? {
      renderedOutput: {
        schema: 'apc-application-rendered-output.v1',
        target: renderedOutput.target,
        expression: renderedOutput.text.expression,
        metadata: renderedOutput.metadata.map(({ anchor: ignored, ...metadata }) => metadata),
        anchors: [renderedOutput.targetLookup, renderedOutput.text.anchor,
          ...renderedOutput.metadata.map(item => item.anchor)],
      },
    } : {}),
  };
  return { ...core, flowDigest: hash(canonicalJson(core)) };
}

export function analyzeApplicationFormRequestFlows({ source, ast = null } = {}) {
  const flows = []; const failures = [];
  if (typeof source !== 'string' || Buffer.byteLength(source) > 4 * 1024 * 1024) return { flows, failures };
  let parsed;
  try { parsed = ast ?? parse(source, syntax); } catch { return { flows, failures }; }
  const calls = analyzeAmbientFetchCalls({ ast: parsed, source }).calls;
  traverse(parsed, { CallExpression(path) {
    if (!isId(path.node.callee, 'fetch') || !containsQuery(path.get('arguments.0'))) return;
    try { flows.push(compileFlow({ path, ast: parsed, source, fetchAnalysis: calls.get(path.node.start) })); }
    catch (error) { failures.push({ fetchStart: path.node.start,
      reasonCode: error.message === 'form_request_native_shadowed' ? error.message : 'form_request_flow_unclosed' }); }
  } });
  return { flows, failures };
}

// JSON POST flows are deliberately represented separately from the established
// GET form-flow contract above.  This is source analysis only: it produces a
// candidate for later HTML/proof reconciliation and never authorizes dispatch.
function jsonObjectKey(path, graph) {
  const node = path.node;
  let key = staticKey(node);
  if (node.computed) {
    const value = graph.resolve(path.get('key'));
    key = value.kind === 'literal' ? value.value : null;
  }
  if (typeof key !== 'string' || !key || Buffer.byteLength(key, 'utf8') > 256
    || ['__proto__', 'prototype', 'constructor'].includes(key)) fail();
  return key;
}

function orderedObjectKeys(entries) {
  // JSON.stringify enumerates own object keys using ECMAScript property order:
  // array-index keys first, then remaining strings in source insertion order.
  return Object.keys(Object.fromEntries(entries.map(({ key }) => [key, true])));
}

function directPostInit(path, graph) {
  if (!path?.isObjectExpression?.()) fail();
  const properties = new Map();
  for (const propertyPath of path.get('properties')) {
    const node = propertyPath.node;
    const key = staticKey(node);
    if (node?.type !== 'ObjectProperty' || node.computed || node.method || !key
      || properties.has(key)) fail();
    properties.set(key, propertyPath);
  }
  if (properties.size !== 3 || !properties.has('method') || !properties.has('headers') || !properties.has('body')) fail();
  if (string(properties.get('method').node.value) !== 'POST') fail();
  const headers = properties.get('headers').get('value');
  if (!headers.isObjectExpression()) fail();
  const headerProperties = headers.get('properties');
  if (headerProperties.length !== 1 || headerProperties[0].node.type !== 'ObjectProperty'
    || headerProperties[0].node.computed || staticKey(headerProperties[0].node)?.toLowerCase() !== 'content-type'
    || string(headerProperties[0].node.value) !== 'application/json') fail();
  const body = properties.get('body').get('value');
  if (!body.isCallExpression() || body.node.optional || body.node.arguments.length !== 1
    || !isId(body.node.callee?.object, 'JSON') || property(body.node.callee) !== 'stringify'
    || body.scope.getBinding('JSON')) fail();
  const object = body.get('arguments.0');
  if (!object.isObjectExpression() || object.node.properties.length < 1 || object.node.properties.length > MAX_FIELDS) fail();
  const entries = [];
  const seen = new Set();
  for (const item of object.get('properties')) {
    if (item.node.type !== 'ObjectProperty' || item.node.method || item.node.shorthand) fail();
    const key = jsonObjectKey(item, graph);
    if (seen.has(key)) fail();
    seen.add(key);
    const value = graph.resolve(item.get('value'));
    if (!['literal', 'input'].includes(value.kind)) fail();
    entries.push({ key, value, node: item.node });
  }
  const byKey = new Map(entries.map(item => [item.key, item]));
  return {
    entries: orderedObjectKeys(entries).map(key => byKey.get(key)),
    headers,
    jsonAnchor: body.node,
  };
}

function postResponseBodyExpression(path, binding) {
  return lowerSourceTextAccess(path, binding);
}

function directElementConst(path) {
  if (!path?.isIdentifier?.()) return null;
  const binding = path.scope.getBinding(path.node.name);
  if (!binding?.constant || binding.constantViolations.length || !binding.path?.isVariableDeclarator?.()
    || binding.kind !== 'const' || binding.path.node.start >= path.node.start) return null;
  const init = binding.path.get('init');
  if (!init?.isCallExpression?.() || init.node.optional || init.node.arguments.length !== 1
    || !isId(init.node.callee.object, 'document') || init.scope.getBinding('document')) return null;
  const lookup = property(init.node.callee) === 'getElementById' ? string(init.node.arguments[0])
    : property(init.node.callee) === 'querySelector' ? simpleHashId(string(init.node.arguments[0])) : null;
  if (lookup === null) return null;
  return binding;
}

function hasUniqueNativeFormSelector(ast) {
  let count = 0;
  traverse(ast, { CallExpression(path) {
    if (!path.node.optional && path.node.arguments.length === 1 && property(path.node.callee) === 'querySelector'
      && isId(path.node.callee.object, 'document') && !path.scope.getBinding('document')
      && string(path.node.arguments[0]) === 'form') count += 1;
  } });
  return count === 1;
}

function compileJsonPostFlow({ path, ast, source, fetchAnalysis, allFetches }) {
  const handlerPath = path.getFunctionParent();
  const registration = handlerPath?.parentPath;
  if (!handlerPath || !['ArrowFunctionExpression', 'FunctionExpression'].includes(handlerPath.node.type)
    || handlerPath.node.generator || !handlerPath.node.async || handlerPath.node.params.length !== 1
    || handlerPath.node.params.some(node => !isId(node)) || handlerPath.node.body.type !== 'BlockStatement'
    || !registration?.isCallExpression?.() || registration.node.optional
    || registration.node.arguments.length !== 2 || registration.node.arguments[1] !== handlerPath.node
    || string(registration.node.arguments[0]) !== 'submit'
    || property(registration.node.callee) !== 'addEventListener') fail();
  if ([...globals].some(name => path.scope.getBinding(name)) || globalMutation(ast)
    || !(allFetches instanceof Map) || allFetches.size !== 1) {
    throw new TypeError('form_request_native_shadowed');
  }
  if (fetchAnalysis?.status !== 'analyzed' || fetchAnalysis.method !== 'POST'
    || !fetchAnalysis.fetchContract || fetchAnalysis.requestInitShape !== 'closed_object') fail();
  validateApplicationFetchContract(fetchAnalysis.fetchContract, { method: 'POST' });
  if (path.node.arguments.length !== 2) fail();
  const graph = valueGraph({ source, handlerPath });
  const formValue = graph.resolve(registration.get('callee.object'));
  const form = formValue.kind === 'element' ? { kind: 'element_id', id: formValue.id }
    : formValue.kind === 'form_selector' ? { kind: 'document_query_selector', selector: 'form' } : null;
  if (!form || form.kind === 'document_query_selector' && !hasUniqueNativeFormSelector(ast)) fail();
  const endpoint = graph.resolve(path.get('arguments.0'));
  if (endpoint.kind !== 'literal' || !endpoint.value || Buffer.byteLength(endpoint.value, 'utf8') > 4096
    || /[{}#\r\n]/u.test(endpoint.value)) fail();
  const request = directPostInit(path.get('arguments.1'), graph);
  const bodyPaths = handlerPath.get('body.body');
  const statement = path.getStatementParent();
  const fetchIndex = bodyPaths.findIndex(item => item.node === statement?.node);
  if (fetchIndex < 1 || statement.node.type !== 'VariableDeclaration' || statement.node.kind !== 'const'
    || statement.node.declarations.length !== 1) fail();
  const responseDeclaration = statement.get('declarations.0');
  if (!isId(responseDeclaration.node.id) || responseDeclaration.node.init?.type !== 'AwaitExpression'
    || responseDeclaration.node.init.argument !== path.node) fail();
  const responseBinding = responseDeclaration.scope.getBinding(responseDeclaration.node.id.name);
  if (!responseBinding?.constant || responseBinding.constantViolations.length) fail();
  const eventBinding = handlerPath.scope.getBinding(handlerPath.node.params[0].name);
  if (!eventBinding) fail();
  let preventDefault = 0;
  for (const item of bodyPaths.slice(0, fetchIndex)) {
    const expr = item.node.type === 'ExpressionStatement' ? item.get('expression') : null;
    if (expr?.isCallExpression() && !expr.node.optional && expr.node.arguments.length === 0
      && property(expr.node.callee) === 'preventDefault' && isId(expr.node.callee.object, handlerPath.node.params[0].name)
      && expr.scope.getBinding(expr.node.callee.object.name) === eventBinding) {
      preventDefault += 1;
      continue;
    }
    if (!item.isVariableDeclaration() || item.node.kind !== 'const') fail();
    for (const declaration of item.get('declarations')) {
      if (!isId(declaration.node.id)) fail();
      graph.resolve(declaration.get('init'));
    }
  }
  if (preventDefault !== 1) fail();
  let guard = bodyPaths[fetchIndex + 1];
  if (guard?.isIfStatement()) {
    if (guard.node.alternate !== null || guard.node.test?.type !== 'UnaryExpression' || guard.node.test.operator !== '!'
      || property(guard.node.test.argument) !== 'ok' || !isId(guard.node.test.argument.object, responseDeclaration.node.id.name)
      || guard.get('test.argument.object').scope.getBinding(responseDeclaration.node.id.name) !== responseBinding
      || !guard.get('consequent').isThrowStatement()) fail();
    const thrown = guard.get('consequent.argument');
    if (!thrown.isNewExpression() || !isId(thrown.node.callee, 'Error') || thrown.scope.getBinding('Error')
      || thrown.node.arguments.length !== 1 || string(thrown.node.arguments[0]) === null) fail();
  } else {
    guard = null;
  }
  const payloadIndex = fetchIndex + (guard ? 2 : 1);
  const payload = bodyPaths[payloadIndex];
  if (!payload?.isVariableDeclaration() || payload.node.kind !== 'const' || payload.node.declarations.length !== 1) fail();
  const payloadDeclaration = payload.get('declarations.0');
  if (!isId(payloadDeclaration.node.id) || payloadDeclaration.node.init?.type !== 'AwaitExpression') fail();
  const json = payloadDeclaration.get('init.argument');
  if (!json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
    || property(json.node.callee) !== 'json' || !isId(json.node.callee.object, responseDeclaration.node.id.name)
    || json.get('callee.object').scope.getBinding(responseDeclaration.node.id.name) !== responseBinding) fail();
  const payloadBinding = payloadDeclaration.scope.getBinding(payloadDeclaration.node.id.name);
  if (!payloadBinding?.constant || payloadBinding.constantViolations.length) fail();
  const renderedOutputs = [];
  const outputIds = new Set();
  for (const output of bodyPaths.slice(payloadIndex + 1)) {
    if (!output.isExpressionStatement()) fail();
    const assignment = output.get('expression');
    const sinkProperty = property(assignment.node.left);
    if (!assignment.isAssignmentExpression() || assignment.node.operator !== '='
      || !['textContent', 'value'].includes(sinkProperty)) fail();
    if (!directElementConst(assignment.get('left.object'))) fail();
    const target = graph.resolve(assignment.get('left.object'));
    const expression = postResponseBodyExpression(assignment.get('right'), payloadBinding);
    if (target.kind !== 'element' || !expression || outputIds.has(target.id)) fail();
    outputIds.add(target.id);
    renderedOutputs.push({
      schema: 'apc-application-rendered-output.v1',
      target: { kind: 'document_get_element_by_id', id: target.id },
      ...(sinkProperty === 'value' ? { sink: { kind: 'html_output_value' } } : {}),
      expression, metadata: [],
      anchors: [...target.anchors, anchor(source, assignment.node,
        sinkProperty === 'value' ? 'rendered-output-value' : 'rendered-output-text-content')],
    });
  }
  if (!renderedOutputs.length || renderedOutputs.length > MAX_FIELDS) fail();
  const inputs = [];
  const fields = [];
  for (const entry of request.entries) {
    if (entry.value.kind === 'literal') {
      fields.push({ key: entry.key, value: { kind: 'literal', value: entry.value.value } });
      continue;
    }
    if (inputs.some(item => canonicalJson(item.control) === canonicalJson(entry.value.control))) fail();
    const argumentName = `apcFormInput${path.node.start}_${inputs.length}`;
    inputs.push({ argumentName, control: entry.value.control, transform: entry.value.transform,
      bodyBinding: { key: entry.key }, anchors: entry.value.anchors });
    fields.push({ key: entry.key, value: { kind: 'argument', name: argumentName } });
  }
  if (!inputs.length) fail();
  const headerTemplate = compileApplicationRequestTemplate({ headersNode: request.headers.node,
    parameterNames: [], argumentNames: [], transportClosure: 'unproved' });
  const requestCore = {
    schema: 'apc-application-request-template.v1', bodyEncoding: 'json',
    body: { kind: 'object', fields }, headers: headerTemplate.headers,
    boundArguments: inputs.map(item => item.argumentName),
    unresolvedProofObligations: ['request_transport_flow_unproved'], transportClosure: 'unproved',
  };
  const requestTemplate = { ...requestCore, templateSha256: hash(canonicalJson(requestCore)) };
  for (const binding of graph.resolvedBindings) {
    for (const reference of binding.referencePaths) {
      if (!graph.allowedReferences.has(reference.node)) fail();
    }
  }
  const core = {
    schema: 'apc-application-form-json-post-flow.v2', sourceSha256: hash(source),
    nodeStartUnit: 'utf16-code-unit', fetchStart: path.node.start, handlerStart: handlerPath.node.start,
    method: 'POST', form, template: endpoint.value, symbols: inputs.map(item => item.argumentName), inputs,
    requestTemplate, fetchContract: fetchAnalysis.fetchContract, renderedOutputs,
    ...(!guard ? { responseHandling: { kind: 'json_without_status_guard' } } : {}),
    anchors: [anchor(source, { start: 0, end: source.length }, 'source'), ...formValue.anchors,
      anchor(source, registration.node, 'registration'), anchor(source, handlerPath.node, 'handler'),
      anchor(source, path.node, 'network'), anchor(source, request.jsonAnchor, 'json-stringify'),
      ...(guard ? [anchor(source, guard.node, 'response-ok-guard')] : []), anchor(source, json.node, 'response-json'),
      ...renderedOutputs.flatMap(item => item.anchors)],
    candidateOnly: true, dispatchAuthority: false,
  };
  return { ...core, flowDigest: hash(canonicalJson(core)) };
}

export function analyzeApplicationFormJsonPostFlows({ source, ast = null } = {}) {
  const flows = []; const failures = [];
  if (typeof source !== 'string' || Buffer.byteLength(source) > 4 * 1024 * 1024) return { flows, failures };
  let parsed;
  try { parsed = ast ?? parse(source, syntax); } catch { return { flows, failures }; }
  const ambient = analyzeAmbientFetchCalls({ ast: parsed, source });
  traverse(parsed, { CallExpression(path) {
    if (!isId(path.node.callee, 'fetch')) return;
    try { flows.push(compileJsonPostFlow({ path, ast: parsed, source,
      fetchAnalysis: ambient.calls.get(path.node.start), allFetches: ambient.calls })); }
    catch (error) { failures.push({ fetchStart: path.node.start,
      reasonCode: error.message === 'form_request_native_shadowed' ? error.message : 'form_json_post_flow_unclosed' }); }
  } });
  return { flows, failures };
}
