import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { analyzeAmbientFetchCalls, validateApplicationFetchContract } from './application-ambient-session-transport.mjs';

const traverse = traverseModule.default;
const hash = value => createHash('sha256').update(value).digest('hex');
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_ID_BYTES = 256;
const MAX_URL_BYTES = 4 * 1024;
const MAX_DEPTH = 16;
// CSS dots and colons introduce class/pseudo-selector semantics. Query-selector
// support stays deliberately narrower than getElementById's literal-ID path.
const SIMPLE_SELECTOR_ID = /^[A-Za-z_][A-Za-z0-9_-]{0,255}$/u;
const DATA_SELECTOR = /^\[data-[a-z][a-z0-9]*(?:-[a-z0-9]+)*\]$/u;
const MAX_OUTPUTS = 16;
const MAX_LITERAL_CLEAR_BYTES = 4 * 1024;
const MAX_BROAD_ALIAS_DEPTH = 4;
const syntax = {
  sourceType: 'unambiguous', allowAwaitOutsideFunction: true,
  plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties',
    'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
};

const isId = (node, name) => node?.type === 'Identifier' && (name === undefined || node.name === name);
const string = node => node?.type === 'StringLiteral' ? node.value : null;
const property = node => node?.type === 'MemberExpression' && !node.optional
  ? node.computed ? string(node.property) : isId(node.property) ? node.property.name : null : null;
// Broad dispatch recognition is intentionally less permissive than a general
// call graph: it follows only source-declared, bounded aliases of one known
// event method. It never admits a flow; it only prevents a shaped-but-unclosed
// interaction from silently becoming the generic literal-GET lane.
const broadProperty = node => ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
  ? node.computed ? string(node.property) : isId(node.property) ? node.property.name : null : null;
const isBroadCall = path => Boolean(path?.isCallExpression?.() || path?.isOptionalCallExpression?.());
const isBroadMember = path => Boolean(path?.isMemberExpression?.() || path?.isOptionalMemberExpression?.());
const fail = () => { throw new TypeError('interaction_request_flow_unclosed'); };

function anchor(source, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) fail();
  const before = Buffer.byteLength(source.slice(0, node.start), 'utf8');
  const bytes = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return { role, byteStart: before, byteEnd: before + bytes.length, sha256: hash(bytes) };
}

function selectorId(value) {
  if (typeof value !== 'string' || !value.startsWith('#') || !SIMPLE_SELECTOR_ID.test(value.slice(1))
    || Buffer.byteLength(value, 'utf8') > MAX_ID_BYTES + 1) return null;
  return value.slice(1);
}

function dataSelector(value) {
  return typeof value === 'string' && DATA_SELECTOR.test(value)
    && Buffer.byteLength(value, 'utf8') <= MAX_ID_BYTES ? value : null;
}

function targetKey(target) {
  if (target?.kind === 'element_id') return `id:${target.id}`;
  if (target?.kind === 'document_query_selector') return `selector:${target.selector}`;
  return null;
}

function isBound(path, binding) {
  return path?.isIdentifier?.() && path.scope.getBinding(path.node.name) === binding;
}

function globalMutation(ast) {
  let mutated = false;
  const globals = new Set(['document', 'fetch', 'encodeURIComponent', 'JSON', 'Error']);
  traverse(ast, {
    'AssignmentExpression|UpdateExpression|UnaryExpression'(path) {
      if (path.isUnaryExpression() && path.node.operator !== 'delete') return;
      let target = path.node.left ?? path.node.argument;
      while (target?.type === 'MemberExpression') target = target.object;
      if (isId(target) && (globals.has(target.name) || ['window', 'self', 'globalThis'].includes(target.name))) mutated = true;
    },
  });
  return mutated;
}

function interactionGraph({ source, handlerPath, allowDataSelectors = false }) {
  const usedReferences = new Set();
  const usedBindings = new Set();
  const resolving = new Set();
  function resolve(path, depth = 0) {
    if (!path?.node || depth > MAX_DEPTH || resolving.has(path.node)) fail();
    resolving.add(path.node);
    try {
      if (path.isIdentifier()) {
        const binding = path.scope.getBinding(path.node.name);
        if (!binding?.path?.isVariableDeclarator?.() || binding.kind !== 'const' || !binding.constant
          || binding.constantViolations.length || binding.path.node.start >= path.node.start) fail();
        usedReferences.add(path.node); usedBindings.add(binding);
        return resolve(binding.path.get('init'), depth + 1);
      }
      const node = path.node;
      if (path.isCallExpression() && !node.optional && node.arguments.length === 1
        && isId(node.callee.object, 'document') && !path.scope.getBinding('document')
        && ['getElementById', 'querySelector'].includes(property(node.callee))) {
        const raw = string(node.arguments[0]);
        const method = property(node.callee);
        const id = method === 'getElementById' ? raw : selectorId(raw);
        const selector = allowDataSelectors && method === 'querySelector' ? dataSelector(raw) : null;
        if (!id && !selector) fail();
        const target = id ? { kind: 'element_id', id } : { kind: 'document_query_selector', selector };
        return { kind: 'element', target, anchors: [anchor(source, node,
          id ? (method === 'getElementById' ? 'get-element-by-id' : 'query-selector-id')
            : 'query-selector-data-attribute')] };
      }
      if (path.isMemberExpression() && property(node) === 'value') {
        if (path.getFunctionParent()?.node !== handlerPath.node) fail();
        const element = resolve(path.get('object'), depth + 1);
        if (element.kind !== 'element' || element.target.kind !== 'element_id') fail();
        return { kind: 'input', control: { kind: 'element_id', id: element.target.id }, transform: 'identity',
          anchors: [...element.anchors, anchor(source, node, 'input-value')] };
      }
      if (path.isCallExpression() && !node.optional && node.arguments.length === 1
        && isId(node.callee, 'encodeURIComponent') && !path.scope.getBinding('encodeURIComponent')) {
        const input = resolve(path.get('arguments.0'), depth + 1);
        if (input.kind !== 'input' || input.transform !== 'identity') fail();
        return { kind: 'uri_component', input, anchor: anchor(source, node, 'encode-uri-component') };
      }
      if (path.isStringLiteral()) {
        if (Buffer.byteLength(node.value, 'utf8') > MAX_URL_BYTES) fail();
        return { kind: 'literal', value: node.value };
      }
      if (path.isBinaryExpression() && node.operator === '+') {
        const left = resolve(path.get('left'), depth + 1);
        const right = resolve(path.get('right'), depth + 1);
        const parts = [left, right].flatMap(value => value.kind === 'concat' ? value.parts : [value]);
        if (parts.every(value => value.kind === 'literal')) return { kind: 'literal', value: parts.map(value => value.value).join('') };
        if (parts.some(value => !['literal', 'uri_component'].includes(value.kind))) fail();
        return { kind: 'concat', parts };
      }
      fail();
    } finally {
      resolving.delete(path.node);
    }
  }
  return { resolve, usedReferences, usedBindings };
}

function directResponseBinding(fetchPath) {
  const statement = fetchPath.getStatementParent();
  if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const'
    || statement.node.declarations.length !== 1) return null;
  const declaration = statement.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression'
    || declaration.node.init.argument !== fetchPath.node) return null;
  const binding = declaration.scope.getBinding(declaration.node.id.name);
  return binding?.constant && binding.constantViolations.length === 0 ? { statement, binding } : null;
}

function responseMember(path, binding, name) {
  return path?.isMemberExpression?.() && property(path.node) === name && isBound(path.get('object'), binding);
}

function outputStore(path, graph, payloadBinding, source) {
  if (!path?.isExpressionStatement?.()) return null;
  const assignment = path.get('expression');
  if (!assignment.isAssignmentExpression() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent') return null;
  const target = graph.resolve(assignment.get('left.object'));
  const value = assignment.get('right');
  if (target.kind !== 'element' || !value.isMemberExpression() || !isBound(value.get('object'), payloadBinding)) return null;
  const bodyKey = property(value.node);
  if (!bodyKey || Buffer.byteLength(bodyKey, 'utf8') > 256 || ['__proto__', 'prototype', 'constructor'].includes(bodyKey)) return null;
  return {
    target: target.target, expression: { kind: 'body_property', bodyKey },
    anchors: [...target.anchors, anchor(source, assignment.node, 'rendered-output-text-content')],
  };
}

function errorGuard(path, responseBinding, graph) {
  if (!path?.isIfStatement?.() || path.node.alternate !== null || path.node.test?.type !== 'UnaryExpression'
    || path.node.test.operator !== '!' || !responseMember(path.get('test.argument'), responseBinding, 'ok')
    || path.node.consequent?.type !== 'BlockStatement') return false;
  const statements = path.get('consequent.body');
  if (statements.length < 2 || statements.length > MAX_OUTPUTS + 1
    || !statements.at(-1).isReturnStatement() || statements.at(-1).node.argument !== null) return false;
  return statements.slice(0, -1).every(item => {
    if (!item.isExpressionStatement()) return false;
    const assignment = item.get('expression');
    const literal = string(assignment.node.right);
    if (!assignment.isAssignmentExpression() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent'
      || literal === null || Buffer.byteLength(literal, 'utf8') > MAX_LITERAL_CLEAR_BYTES) return false;
    try { return graph.resolve(assignment.get('left.object')).kind === 'element'; } catch { return false; }
  });
}

function scriptOrNoArgIife(handler) {
  const wrappers = [];
  for (let cursor = handler.parentPath; cursor && !cursor.isProgram(); cursor = cursor.parentPath) {
    if (!cursor.isFunction()) continue;
    const parent = cursor.parentPath;
    if (cursor.node.params.length !== 0 || cursor.node.async || cursor.node.generator || !parent?.isCallExpression?.()
      || parent.node.callee !== cursor.node || parent.node.arguments.length !== 0 || parent.node.optional) return null;
    wrappers.push(cursor);
  }
  return wrappers;
}

function directiveOrEmpty(path) {
  return path?.isEmptyStatement?.() || (path?.isExpressionStatement?.()
    && path.node.expression?.type === 'StringLiteral' && typeof path.node.directive === 'string');
}

function initializationPathClosed({ handler, registration, usedBindings }) {
  const wrappers = scriptOrNoArgIife(handler);
  if (wrappers === null) return false;
  const outer = wrappers.at(-1) ?? null;
  const container = outer ? outer.get('body') : handler.findParent(path => path.isProgram());
  if (!container?.isBlockStatement?.() && !container?.isProgram?.()) return false;
  if (outer) {
    const invoke = outer.parentPath;
    const invokeStatement = invoke?.getStatementParent?.();
    const program = invokeStatement?.parentPath;
    if (!invokeStatement?.isExpressionStatement?.() || !program?.isProgram?.()) return false;
    for (const statement of program.get('body')) {
      if (statement.node === invokeStatement.node || directiveOrEmpty(statement)) continue;
      return false;
    }
  }
  const registrationStatement = registration.getStatementParent();
  if (!registrationStatement) return false;
  const bindingStatements = new Set();
  for (const binding of usedBindings) {
    const statement = binding.path?.getStatementParent?.();
    if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const'
      || statement.node.declarations.length !== 1 || !statement.parentPath || statement.parentPath.node !== container.node) return false;
    bindingStatements.add(statement.node);
  }
  for (const statement of container.get('body')) {
    if (statement.node === registrationStatement.node || bindingStatements.has(statement.node) || directiveOrEmpty(statement)) continue;
    return false;
  }
  return true;
}

function clickHandlerCandidate(path) {
  const handler = path.getFunctionParent();
  const registration = handler?.parentPath;
  return Boolean(handler?.isArrowFunctionExpression?.() && registration?.isCallExpression?.()
    && registration.node.arguments?.length === 2 && registration.node.arguments[1] === handler.node
    && string(registration.node.arguments[0]) === 'click' && property(registration.node.callee) === 'addEventListener');
}

function compileFlow({ path, ast, source, fetchAnalysis, allFetches }) {
  const handler = path.getFunctionParent();
  const registration = handler?.parentPath;
  if (!handler || !handler.isArrowFunctionExpression() || !handler.node.async || handler.node.generator
    || handler.node.params.length !== 0 || handler.node.body.type !== 'BlockStatement'
    || !registration?.isCallExpression?.() || registration.node.optional || registration.node.arguments.length !== 2
    || registration.node.arguments[1] !== handler.node || string(registration.node.arguments[0]) !== 'click'
    || property(registration.node.callee) !== 'addEventListener') fail();
  if (globalMutation(ast) || ['document', 'fetch', 'encodeURIComponent', 'JSON', 'Error']
    .some(name => path.scope.getBinding(name)) || !(allFetches instanceof Map) || allFetches.size !== 1
    || fetchAnalysis?.status !== 'analyzed' || fetchAnalysis.method !== 'GET' || !fetchAnalysis.fetchContract) fail();
  validateApplicationFetchContract(fetchAnalysis.fetchContract, { method: 'GET' });
  if (fetchAnalysis.rawRequestTemplate?.unresolvedProofObligations?.length !== 0) fail();
  const graph = interactionGraph({ source, handlerPath: handler });
  const trigger = graph.resolve(registration.get('callee.object'));
  if (trigger.kind !== 'element' || trigger.target.kind !== 'element_id') fail();
  const url = graph.resolve(path.get('arguments.0'));
  const parts = url.kind === 'concat' ? url.parts : [url];
  if (parts.length !== 2 || parts[0].kind !== 'literal' || parts[1].kind !== 'uri_component') fail();
  const prefix = parts[0].value;
  const query = /^([^?#\r\n]+)\?([^=?&#\r\n]+)=$/u.exec(prefix);
  if (!query || Buffer.byteLength(prefix, 'utf8') > MAX_URL_BYTES) fail();
  const input = parts[1].input;
  const body = handler.get('body.body');
  const response = directResponseBinding(path);
  if (!response) fail();
  const fetchIndex = body.findIndex(item => item.node === response.statement.node);
  if (fetchIndex !== 0) fail();
  const guard = body[fetchIndex + 1];
  if (!errorGuard(guard, response.binding, graph)) fail();
  const payload = body[fetchIndex + 2];
  if (!payload?.isVariableDeclaration?.() || payload.node.kind !== 'const' || payload.node.declarations.length !== 1) fail();
  const declaration = payload.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression') fail();
  const json = declaration.get('init.argument');
  if (!json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
    || !responseMember(json.get('callee'), response.binding, 'json')) fail();
  const payloadBinding = declaration.scope.getBinding(declaration.node.id.name);
  if (!payloadBinding?.constant || payloadBinding.constantViolations.length) fail();
  const renderedOutputs = body.slice(fetchIndex + 3).map(item => outputStore(item, graph, payloadBinding, source));
  if (!renderedOutputs.length || renderedOutputs.length > MAX_OUTPUTS || renderedOutputs.some(value => value === null)
    || new Set(renderedOutputs.map(value => targetKey(value.target))).size !== renderedOutputs.length) fail();
  for (const binding of graph.usedBindings) {
    if (binding.referencePaths.some(reference => !graph.usedReferences.has(reference.node))) fail();
  }
  if (!initializationPathClosed({ handler, registration, usedBindings: graph.usedBindings })) fail();
  const binding = { kind: 'uri-component-argument', placeholder: `apcUri${path.node.start}`,
    argumentName: `apcInteractionInput${path.node.start}_0`, encoding: 'uri-component' };
  const request = {
    method: 'GET', template: `${prefix}{${binding.placeholder}}`, symbols: [binding.argumentName],
    literals: [prefix, query[2]], urlBindings: [binding], fetchContract: fetchAnalysis.fetchContract,
    requestTemplate: fetchAnalysis.rawRequestTemplate,
  };
  const core = {
    schema: 'apc-application-interaction-request-flow.v1', sourceSha256: hash(source),
    nodeStartUnit: 'utf16-code-unit', fetchStart: path.node.start, handlerStart: handler.node.start,
    trigger: { event: 'click', control: trigger.target }, request,
    inputs: [{ argumentName: binding.argumentName, control: input.control, transform: 'identity',
      anchors: [...input.anchors, parts[1].anchor] }], renderedOutputs,
    anchors: [anchor(source, { start: 0, end: source.length }, 'source'), ...trigger.anchors,
      anchor(source, registration.node, 'registration'), anchor(source, handler.node, 'handler'),
      anchor(source, path.node, 'network')],
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  return { ...core, flowDigest: hash(canonicalJson(core)) };
}

function clickRegistration(handler) {
  const registration = handler?.parentPath;
  if (!handler?.isArrowFunctionExpression?.() || handler.node.async || handler.node.generator
    || handler.node.params.length !== 0 || handler.node.body.type !== 'BlockStatement'
    || !registration?.isCallExpression?.() || registration.node.optional || registration.node.arguments.length !== 2
    || registration.node.arguments[1] !== handler.node || string(registration.node.arguments[0]) !== 'click'
    || property(registration.node.callee) !== 'addEventListener') return null;
  return registration;
}

function indirectClickRegistration(handler) {
  const declaration = handler?.parentPath;
  if (!handler?.isArrowFunctionExpression?.() || !declaration?.isVariableDeclarator?.() || !isId(declaration.node.id)
    || declaration.node.init !== handler.node) return null;
  const binding = declaration.scope.getBinding(declaration.node.id.name);
  if (!binding) return null;
  const registrations = binding.referencePaths.map(reference => {
    const call = reference.parentPath;
    return call?.isCallExpression?.() && call.node.arguments.length === 2 && call.node.arguments[1] === reference.node
      && string(call.node.arguments[0]) === 'click' && property(call.node.callee) === 'addEventListener' ? call : null;
  }).filter(Boolean);
  return registrations.length === 1 ? registrations[0] : null;
}

function variableAliasBinding(reference) {
  const declaration = reference?.parentPath;
  return declaration?.isVariableDeclarator?.() && declaration.node.init === reference.node && isId(declaration.node.id)
    ? declaration.scope.getBinding(declaration.node.id.name) : null;
}

function boundAliasBinding(reference) {
  const bindMember = reference?.parentPath;
  const bindCall = bindMember?.parentPath;
  const declaration = bindCall?.parentPath;
  if (!isBroadMember(bindMember) || bindMember.node.object !== reference.node || broadProperty(bindMember.node) !== 'bind'
    || !isBroadCall(bindCall) || bindCall.node.callee !== bindMember.node || !declaration?.isVariableDeclarator?.()
    || declaration.node.init !== bindCall.node || !isId(declaration.node.id)) return null;
  return declaration.scope.getBinding(declaration.node.id.name);
}

function broadRegistrationCall(path, callback) {
  if (!isBroadCall(path) || path.node.arguments.length < 2 || path.node.arguments[1] !== callback
    || string(path.node.arguments[0]) !== 'click') return null;
  if (broadProperty(path.node.callee) === 'addEventListener') return path;
  if (!path.get('callee').isIdentifier()) return null;
  const binding = path.scope.getBinding(path.node.callee.name);
  const declaration = binding?.path;
  const bindCall = declaration?.get?.('init');
  if (!declaration?.isVariableDeclarator?.() || !isId(declaration.node.id) || !isBroadCall(bindCall)
    || bindCall.node.arguments.length !== 1 || !isBroadMember(bindCall.get('callee'))) return null;
  const bindMember = bindCall.get('callee');
  const eventMember = bindMember.get('object');
  const receiver = bindCall.get('arguments.0');
  const owner = eventMember.get('object');
  const ownerBinding = owner.isIdentifier() ? owner.scope.getBinding(owner.node.name) : null;
  if (broadProperty(bindMember.node) !== 'bind' || !isBroadMember(eventMember)
    || broadProperty(eventMember.node) !== 'addEventListener' || !ownerBinding || !isBound(receiver, ownerBinding)) return null;
  return path;
}

function broadCallbackRegistrations(binding, depth = 0, seen = new Set(), state = { registrations: [], exhausted: false }) {
  if (!binding || seen.has(binding)) return state;
  seen.add(binding);
  for (const reference of binding.referencePaths) {
    const registration = broadRegistrationCall(reference.parentPath, reference.node);
    if (registration) {
      state.registrations.push(registration);
      continue;
    }
    const alias = variableAliasBinding(reference);
    if (!alias) continue;
    if (depth >= MAX_BROAD_ALIAS_DEPTH) {
      state.exhausted = true;
      continue;
    }
    broadCallbackRegistrations(alias, depth + 1, seen, state);
  }
  return state;
}

function broadClickRegistration(handler) {
  const direct = broadRegistrationCall(handler?.parentPath, handler?.node);
  if (direct) return { registration: direct, exhausted: false };
  const declaration = handler?.parentPath;
  if (!handler?.isFunction?.() || !declaration?.isVariableDeclarator?.() || declaration.node.init !== handler.node
    || !isId(declaration.node.id)) return { registration: null, exhausted: false };
  const state = broadCallbackRegistrations(declaration.scope.getBinding(declaration.node.id.name));
  return { registration: state.registrations[0] ?? null, exhausted: state.exhausted };
}

function routineInvocationPaths(binding, depth = 0, seen = new Set(), state = { calls: [], exhausted: false }) {
  if (!binding || seen.has(binding)) return state;
  seen.add(binding);
  for (const reference of binding.referencePaths) {
    const parent = reference.parentPath;
    if (isBroadCall(parent) && parent.node.callee === reference.node) {
      state.calls.push(parent);
      continue;
    }
    const alias = variableAliasBinding(reference) ?? boundAliasBinding(reference);
    if (!alias) continue;
    if (depth >= MAX_BROAD_ALIAS_DEPTH) {
      state.exhausted = true;
      continue;
    }
    routineInvocationPaths(alias, depth + 1, seen, state);
  }
  return state;
}

function broadNamedDispatchCandidate(fetchPath) {
  const routine = fetchPath.getFunctionParent();
  if (!routine?.isFunctionDeclaration?.() || !isId(routine.node.id)) return null;
  const binding = routine.parentPath?.scope?.getBinding(routine.node.id.name);
  if (!binding) return null;
  const state = routineInvocationPaths(binding);
  if (state.exhausted) return { routine, binding, exhausted: true };
  for (const invocation of state.calls) {
    for (let cursor = invocation.parentPath; cursor; cursor = cursor.parentPath) {
      if (!cursor.isFunction?.()) continue;
      const registration = broadClickRegistration(cursor);
      if (registration.exhausted) return { routine, binding, exhausted: true };
      if (registration.registration) return { routine, binding, invocation, handler: cursor, registration: registration.registration };
    }
  }
  return null;
}

// Identifies a fetch-bearing named routine only once it is syntactically reached
// from a click callback. This makes incomplete variants fail closed without
// classifying ordinary helper fetches as interactions.
function namedDispatchCandidate(fetchPath) {
  const routine = fetchPath.getFunctionParent();
  if (!routine?.isFunctionDeclaration?.() || !isId(routine.node.id)) return null;
  const binding = routine.parentPath?.scope?.getBinding(routine.node.id.name);
  // Recognition is deliberately broader than closure. A reassigned helper is
  // still a dispatch-shaped source construction and must block generic literal
  // fallback; `compileNamedNoInputFlow` proves immutability before admission.
  if (!binding) return null;
  const calls = binding.referencePaths.map(reference => {
    const invocation = reference.parentPath;
    if (!invocation?.isCallExpression?.() || invocation.node.callee !== reference.node) return null;
    const handler = invocation.findParent(path => path.isArrowFunctionExpression());
    const registration = clickRegistration(handler) ?? indirectClickRegistration(handler);
    return registration ? { reference, invocation, handler, registration } : null;
  }).filter(Boolean);
  return calls.length > 0 ? { routine, binding, calls } : null;
}

function literalThrowGuard(path, responseBinding) {
  if (!path?.isIfStatement?.() || path.node.alternate !== null || path.node.test?.type !== 'UnaryExpression'
    || path.node.test.operator !== '!' || !responseMember(path.get('test.argument'), responseBinding, 'ok')) return null;
  const consequent = path.get('consequent');
  const throwPath = consequent.isThrowStatement() ? consequent
    : consequent.isBlockStatement() && consequent.get('body').length === 1 && consequent.get('body.0').isThrowStatement()
      ? consequent.get('body.0') : null;
  const thrown = throwPath?.node.argument;
  if (!throwPath || thrown?.type !== 'NewExpression' || !isId(thrown.callee, 'Error')
    || thrown.arguments.length !== 1 || string(thrown.arguments[0]) === null
    || Buffer.byteLength(thrown.arguments[0].value, 'utf8') > MAX_LITERAL_CLEAR_BYTES) return null;
  return { guard: path, throwPath };
}

function routineJsonBinding(path, responseBinding) {
  if (!path?.isVariableDeclaration?.() || path.node.kind !== 'const' || path.node.declarations.length !== 1) return null;
  const declaration = path.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression') return null;
  const json = declaration.get('init.argument');
  if (!json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
    || !responseMember(json.get('callee'), responseBinding, 'json')) return null;
  const binding = declaration.scope.getBinding(declaration.node.id.name);
  return binding?.constant && binding.constantViolations.length === 0 ? { declaration, binding, json } : null;
}

function catchErrorPresentation({ dispatch, handlerGraph, normalTargets, source }) {
  const invocation = dispatch.invocation;
  const member = invocation.parentPath;
  const catchCall = member?.parentPath;
  if (!member?.isMemberExpression?.() || member.node.object !== invocation.node || member.node.optional
    || property(member.node) !== 'catch' || !catchCall?.isCallExpression?.() || catchCall.node.callee !== member.node
    || catchCall.node.optional || catchCall.node.arguments.length !== 1 || dispatch.handler.get('body.body').length !== 1
    || dispatch.handler.get('body.body.0').node !== catchCall.getStatementParent()?.node) return null;
  const catcher = catchCall.get('arguments.0');
  if (!catcher.isArrowFunctionExpression() || catcher.node.async || catcher.node.generator
    || catcher.node.params.length !== 1 || !isId(catcher.node.params[0]) || catcher.node.body.type !== 'BlockStatement'
    || catcher.get('body.body').length !== 1) return null;
  const errorBinding = catcher.scope.getBinding(catcher.node.params[0].name);
  const statement = catcher.get('body.body.0');
  const assignment = statement.isExpressionStatement() ? statement.get('expression') : null;
  if (!assignment?.isAssignmentExpression?.() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent') return null;
  const right = assignment.get('right');
  if (!right.isMemberExpression() || right.node.optional || property(right.node) !== 'message'
    || !isBound(right.get('object'), errorBinding)) return null;
  let target;
  try { target = handlerGraph.resolve(assignment.get('left.object')); } catch { return null; }
  if (target.kind !== 'element' || !normalTargets.some(item => targetKey(item) === targetKey(target.target))) return null;
  if (!errorBinding?.constant || errorBinding.constantViolations.length !== 0
    || errorBinding.referencePaths.length !== 1 || errorBinding.referencePaths[0].node !== right.get('object').node) return null;
  return {
    assignment,
    anchors: [anchor(source, dispatch.invocation.node, 'dispatch-routine-invocation'),
      anchor(source, catchCall.node, 'dispatch-catch'), anchor(source, catcher.node, 'dispatch-error-handler'),
      anchor(source, assignment.node, 'dispatch-error-message-output')],
  };
}

function closedNamedRoutineProgram({ routine, registration, usedBindings }) {
  const program = routine.parentPath;
  if (!program?.isProgram?.()) return false;
  const statements = new Set([routine.node, registration.getStatementParent()?.node]);
  if ([...statements].some(item => !item)) return false;
  for (const binding of usedBindings) {
    const statement = binding.path?.getStatementParent?.();
    if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const'
      || statement.node.declarations.length !== 1 || statement.parentPath?.node !== program.node) return false;
    statements.add(statement.node);
  }
  return program.get('body').every(statement => statements.has(statement.node) || directiveOrEmpty(statement));
}

function compileNamedNoInputFlow({ path, ast, source, fetchAnalysis, allFetches, candidate }) {
  const { routine, binding: routineBinding, calls } = candidate;
  if (calls.length !== 1 || routine.node.async !== true || routine.node.generator || routine.node.params.length !== 0
    || !routineBinding.constant || routineBinding.constantViolations.length !== 0
    || routine.node.body.type !== 'BlockStatement' || !SIMPLE_SELECTOR_ID.test(routine.node.id.name)
    || globalMutation(ast) || ['document', 'fetch', 'JSON', 'Error'].some(name => routine.scope.getBinding(name))
    || !(allFetches instanceof Map) || allFetches.size !== 1 || fetchAnalysis?.status !== 'analyzed'
    || fetchAnalysis.method !== 'GET' || !fetchAnalysis.fetchContract || fetchAnalysis.rawRequestTemplate?.unresolvedProofObligations?.length !== 0
    || path.node.arguments.length < 1 || path.node.arguments.length > 2 || path.node.arguments.some(item => item?.type === 'SpreadElement')
    || calls[0].invocation.node.arguments.length !== 0) fail();
  validateApplicationFetchContract(fetchAnalysis.fetchContract, { method: 'GET' });
  const rawUrl = string(path.node.arguments[0]);
  if (rawUrl === null || Buffer.byteLength(rawUrl, 'utf8') > MAX_URL_BYTES) fail();
  const dispatch = calls[0];
  if (clickRegistration(dispatch.handler)?.node !== dispatch.registration.node) fail();
  const handlerGraph = interactionGraph({ source, handlerPath: dispatch.handler, allowDataSelectors: true });
  const routineGraph = interactionGraph({ source, handlerPath: routine, allowDataSelectors: true });
  let trigger;
  try { trigger = handlerGraph.resolve(dispatch.registration.get('callee.object')); } catch { fail(); }
  if (trigger.kind !== 'element') fail();
  const body = routine.get('body.body');
  const response = directResponseBinding(path);
  if (!response || body.findIndex(item => item.node === response.statement.node) !== 0) fail();
  const guard = literalThrowGuard(body[1], response.binding);
  const payload = routineJsonBinding(body[2], response.binding);
  if (!guard || !payload) fail();
  const renderedOutputs = body.slice(3).map(item => outputStore(item, routineGraph, payload.binding, source));
  if (renderedOutputs.length < 1 || renderedOutputs.length > MAX_OUTPUTS || renderedOutputs.some(item => item === null)
    || new Set(renderedOutputs.map(item => targetKey(item.target))).size !== renderedOutputs.length) fail();
  const responseReferences = new Set([
    guard.guard.get('test.argument').get('object').node,
    payload.json.get('callee.object').node,
  ]);
  const payloadReferences = new Set(body.slice(3).map(item => item.get('expression.right.object').node));
  if (response.binding.referencePaths.length !== responseReferences.size
    || response.binding.referencePaths.some(reference => !responseReferences.has(reference.node))
    || payload.binding.referencePaths.length !== payloadReferences.size
    || payload.binding.referencePaths.some(reference => !payloadReferences.has(reference.node))) fail();
  const error = catchErrorPresentation({ dispatch, handlerGraph,
    normalTargets: renderedOutputs.map(item => item.target), source });
  if (!error) fail();
  if (routineBinding.referencePaths.length !== 1 || routineBinding.referencePaths[0].node !== dispatch.reference.node) fail();
  const usedBindings = new Set([...routineGraph.usedBindings, ...handlerGraph.usedBindings]);
  const usedReferences = new Set([...routineGraph.usedReferences, ...handlerGraph.usedReferences]);
  for (const current of usedBindings) {
    if (current.referencePaths.some(reference => !usedReferences.has(reference.node))) fail();
  }
  if (!closedNamedRoutineProgram({ routine, registration: dispatch.registration, usedBindings })) fail();
  const dispatchAnchors = [anchor(source, routine.node, 'dispatch-named-routine'),
    anchor(source, dispatch.registration.node, 'registration'),
    anchor(source, guard.guard.node, 'response-ok-guard'), anchor(source, guard.throwPath.node, 'response-error-throw'),
    ...error.anchors];
  const core = {
    schema: 'apc-application-interaction-request-flow.v1', sourceSha256: hash(source),
    nodeStartUnit: 'utf16-code-unit', fetchStart: path.node.start, handlerStart: routine.node.start,
    trigger: { event: 'click', control: trigger.target },
    request: { method: 'GET', template: rawUrl, symbols: [], literals: [rawUrl], urlBindings: [],
      fetchContract: fetchAnalysis.fetchContract, requestTemplate: fetchAnalysis.rawRequestTemplate },
    inputs: [], renderedOutputs,
    dispatch: { kind: 'named_async_no_input', routineName: routine.node.id.name, anchors: dispatchAnchors },
    anchors: [anchor(source, { start: 0, end: source.length }, 'source'), ...trigger.anchors,
      ...dispatchAnchors, anchor(source, path.node, 'network')],
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  return { ...core, flowDigest: hash(canonicalJson(core)) };
}

export function analyzeApplicationInteractionRequestFlows({ source, ast = null } = {}) {
  const flows = [];
  const failures = [];
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) return { flows, failures };
  let parsed;
  try { parsed = ast ?? parse(source, syntax); } catch { return { flows, failures }; }
  const ambient = analyzeAmbientFetchCalls({ ast: parsed, source });
  traverse(parsed, { CallExpression(path) {
    if (!isId(path.node.callee, 'fetch')) return;
    const directClick = clickHandlerCandidate(path);
    const dispatched = directClick ? null : namedDispatchCandidate(path);
    const broadDispatch = directClick ? null : broadNamedDispatchCandidate(path);
    if (!directClick && !broadDispatch) return;
    try {
      flows.push(directClick
        ? compileFlow({ path, ast: parsed, source, fetchAnalysis: ambient.calls.get(path.node.start), allFetches: ambient.calls })
        : dispatched
          ? compileNamedNoInputFlow({ path, ast: parsed, source, fetchAnalysis: ambient.calls.get(path.node.start), allFetches: ambient.calls, candidate: dispatched })
          : fail());
    } catch { failures.push({ fetchStart: path.node.start, reasonCode: 'interaction_request_flow_unclosed' }); }
  } });
  return { flows, failures };
}
