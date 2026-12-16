import { encodeUrlSearchParam } from './application-url-bindings.mjs';

const MAX_QUERY_SETTERS = 16;
const QUERY_KEY = /^[A-Za-z0-9_.~-]{1,128}$/u;
const GLOBALS = new Set(['URL', 'window', 'fetch']);

function unwrap(node) {
  let value = node;
  while (['AwaitExpression', 'ParenthesizedExpression', 'ChainExpression', 'TSAsExpression', 'TSTypeAssertion'].includes(value?.type)) {
    value = value.argument ?? value.expression;
  }
  return value;
}

function isStaticMember(node, object, property) {
  return node?.type === 'MemberExpression'
    && node.computed === false
    && node.object?.type === 'Identifier'
    && node.object.name === object
    && node.property?.type === 'Identifier'
    && node.property.name === property;
}

function isWindowLocationOrigin(node) {
  return node?.type === 'MemberExpression'
    && node.computed === false
    && node.property?.type === 'Identifier'
    && node.property.name === 'origin'
    && isStaticMember(node.object, 'window', 'location');
}

function containsNode(value, target) {
  if (value === target) return true;
  if (!value || typeof value !== 'object') return false;
  for (const [key, child] of Object.entries(value)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) {
      if (child.some(item => containsNode(item, target))) return true;
    } else if (containsNode(child, target)) return true;
  }
  return false;
}

function containsIdentifier(value, name) {
  if (!value || typeof value !== 'object') return false;
  if (value.type === 'Identifier' && value.name === name) return true;
  for (const [key, child] of Object.entries(value)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) {
      if (child.some(item => containsIdentifier(item, name))) return true;
    } else if (containsIdentifier(child, name)) return true;
  }
  return false;
}

function assignsIdentifier(value, name) {
  if (!value || typeof value !== 'object') return false;
  if ((value.type === 'AssignmentExpression' || value.type === 'UpdateExpression')
    && value.argument?.type === 'Identifier' && value.argument.name === name) return true;
  if (value.type === 'AssignmentExpression' && value.left?.type === 'Identifier' && value.left.name === name) return true;
  for (const [key, child] of Object.entries(value)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) {
      if (child.some(item => assignsIdentifier(item, name))) return true;
    } else if (assignsIdentifier(child, name)) return true;
  }
  return false;
}

function directFetchStatement(statement, fetchNode) {
  if (statement?.type === 'ExpressionStatement') return unwrap(statement.expression) === fetchNode;
  if (statement?.type === 'ReturnStatement') return unwrap(statement.argument) === fetchNode;
  if (statement?.type !== 'VariableDeclaration' || statement.declarations?.length !== 1) return false;
  return unwrap(statement.declarations[0]?.init) === fetchNode;
}

function urlDeclaration(statement, name) {
  if (statement?.type !== 'VariableDeclaration' || statement.kind !== 'const'
    || statement.declarations?.length !== 1) return null;
  const declaration = statement.declarations[0];
  if (declaration.id?.type !== 'Identifier' || declaration.id.name !== name
    || declaration.init?.type !== 'NewExpression'
    || declaration.init.callee?.type !== 'Identifier' || declaration.init.callee.name !== 'URL'
    || declaration.init.arguments?.length !== 2
    || declaration.init.arguments[0]?.type !== 'StringLiteral'
    || !isWindowLocationOrigin(declaration.init.arguments[1])) return null;
  const rawRoute = declaration.init.arguments[0].value;
  if (typeof rawRoute !== 'string' || rawRoute.length < 1 || rawRoute.length > 4_096
    || rawRoute.includes('?') || rawRoute.includes('#')) return null;
  try {
    const resolved = new URL(rawRoute, 'https://apc-url-construction.invalid/');
    if (resolved.origin !== 'https://apc-url-construction.invalid' || resolved.search || resolved.hash) return null;
    return { route: resolved.pathname, node: declaration };
  } catch {
    return null;
  }
}

function isUrlConstructorDeclaration(statement, name) {
  return statement?.type === 'VariableDeclaration'
    && statement.declarations?.some(declaration => declaration.id?.type === 'Identifier'
      && declaration.id.name === name
      && declaration.init?.type === 'NewExpression'
      && declaration.init.callee?.type === 'Identifier'
      && declaration.init.callee.name === 'URL');
}

function querySetter(statement, urlName, parameterNames) {
  const call = statement?.type === 'ExpressionStatement' ? statement.expression : null;
  if (call?.type !== 'CallExpression' || call.optional || call.arguments?.length !== 2
    || call.arguments.some(argument => argument?.type === 'SpreadElement')
    || call.callee?.type !== 'MemberExpression' || call.callee.computed
    || call.callee.property?.type !== 'Identifier' || call.callee.property.name !== 'set'
    || call.callee.object?.type !== 'MemberExpression' || call.callee.object.computed
    || call.callee.object.property?.type !== 'Identifier' || call.callee.object.property.name !== 'searchParams'
    || call.callee.object.object?.type !== 'Identifier' || call.callee.object.object.name !== urlName
    || call.arguments[0]?.type !== 'StringLiteral'
    || !QUERY_KEY.test(call.arguments[0].value ?? '')
    || call.arguments[1]?.type !== 'Identifier'
    || !parameterNames.has(call.arguments[1].name)) return null;
  return { key: call.arguments[0].value, parameterName: call.arguments[1].name };
}

function staticPropertyName(property) {
  if (property?.computed) return null;
  if (property.key?.type === 'Identifier' || property.key?.type === 'StringLiteral') return property.key.name ?? property.key.value;
  return null;
}

function directGetFetch(fetchNode) {
  const options = fetchNode?.arguments?.[1];
  if (fetchNode?.arguments?.length > 2 || options?.type === 'SpreadElement') return false;
  if (!options) return true;
  if (options.type !== 'ObjectExpression' || options.properties?.some(item => item.type !== 'ObjectProperty'
    || staticPropertyName(item) === null)) return false;
  const names = options.properties.map(staticPropertyName);
  if (new Set(names).size !== names.length || names.some(name => !['method', 'headers'].includes(name))) return false;
  const method = options.properties.find(item => staticPropertyName(item) === 'method');
  if (method && (method.value?.type !== 'StringLiteral' || method.value.value !== 'GET')) return false;
  const headers = options.properties.find(item => staticPropertyName(item) === 'headers');
  return !headers || (headers.value?.type === 'ObjectExpression'
    && headers.value.properties?.every(item => item.type === 'ObjectProperty'
      && staticPropertyName(item) !== null
      && item.value?.type === 'StringLiteral'));
}

function hasUnexpectedGlobalReference(statement) {
  return [...GLOBALS].some(name => containsIdentifier(statement, name));
}

function localFunctionParameters(functionNode) {
  if (!functionNode || !Array.isArray(functionNode.params)
    || functionNode.params.some(parameter => parameter?.type !== 'Identifier')) return null;
  const names = functionNode.params.map(parameter => parameter.name);
  if (new Set(names).size !== names.length || names.some(name => ['URL', 'window', 'fetch'].includes(name))) return null;
  return new Set(names);
}

function directDeclarations(statements, name) {
  return statements.flatMap((statement, index) => (
    statement?.type === 'VariableDeclaration'
      ? (statement.declarations ?? [])
        .filter(declaration => declaration.id?.type === 'Identifier' && declaration.id.name === name)
        .map(declaration => ({ statement, declaration, index }))
      : []
  ));
}

function unresolved(symbols = []) {
  return { status: 'unresolved', template: null, symbols: [...new Set(symbols)] };
}

// This deliberately recognizes only a direct lexical sequence. It models source-declared
// URL construction without evaluating acquired code or following aliases through arbitrary flow.
export function lowerLocalUrlSearchParamsFetch({ functionNode, fetchNode, shadowedGlobals = [] } = {}) {
  const fetchArgument = fetchNode?.arguments?.[0];
  const statements = functionNode?.body?.type === 'BlockStatement' ? functionNode.body.body : null;
  if (!statements) return { status: 'not-applicable' };
  const fetchIndex = statements.findIndex(statement => containsNode(statement, fetchNode));
  if (fetchIndex < 0) return { status: 'not-applicable' };
  if (fetchArgument?.type !== 'Identifier') return { status: 'not-applicable' };
  const urlName = fetchArgument.name;
  const declarationIndexes = directDeclarations(statements, urlName)
    .map(({ statement, index }) => ({ statement, index }));
  if (declarationIndexes.length === 0) return { status: 'not-applicable' };
  const urlConstructorIndexes = declarationIndexes.filter(({ statement }) => isUrlConstructorDeclaration(statement, urlName));
  if (urlConstructorIndexes.length === 0) return { status: 'not-applicable' };
  const parameterNames = localFunctionParameters(functionNode);
  if (!parameterNames) return unresolved([urlName]);
  if (!Array.isArray(shadowedGlobals) || shadowedGlobals.length > 0) return unresolved([urlName]);
  if (declarationIndexes.length !== 1 || declarationIndexes[0].index >= fetchIndex
    || !directFetchStatement(statements[fetchIndex], fetchNode)
    || !directGetFetch(fetchNode)) return unresolved([urlName]);
  const declarationIndex = declarationIndexes[0].index;
  if (!isUrlConstructorDeclaration(statements[declarationIndex], urlName)) {
    return { status: 'not-applicable' };
  }
  const declaration = urlDeclaration(statements[declarationIndex], urlName);
  if (!declaration) return unresolved([urlName]);
  if (statements.slice(0, declarationIndex).some(statement => (
    containsIdentifier(statement, urlName) || hasUnexpectedGlobalReference(statement)
  ))) {
    return unresolved([urlName]);
  }
  const setters = new Map();
  let setterCount = 0;
  for (let index = declarationIndex + 1; index <= fetchIndex; index += 1) {
    const statement = statements[index];
    if (index === fetchIndex) {
      if (!directFetchStatement(statement, fetchNode)) return unresolved([urlName]);
      const args = fetchNode.arguments ?? [];
      if (args[0] !== fetchArgument || args.slice(1).some(argument => containsIdentifier(argument, urlName))) {
        return unresolved([urlName]);
      }
      continue;
    }
    const setter = querySetter(statement, urlName, parameterNames);
    if (setter) {
      setterCount += 1;
      if (setterCount > MAX_QUERY_SETTERS
        || statements.slice(0, index).some(item => assignsIdentifier(item, setter.parameterName))) {
        return unresolved([urlName, setter.parameterName]);
      }
      setters.set(setter.key, setter.parameterName);
      continue;
    }
    if (containsIdentifier(statement, urlName)) return unresolved([urlName]);
    if (hasUnexpectedGlobalReference(statement)) return unresolved([urlName]);
  }
  if (setters.size === 0) return { status: 'not-applicable' };
  const bindings = [...setters.entries()].map(([key, parameterName], index) => ({
    kind: 'url-search-param-value',
    placeholder: `apcQuery${index}`,
    argumentName: parameterName,
    queryKey: key,
    encoding: 'form-url-encoded',
  }));
  const query = bindings
    .map(binding => `${encodeUrlSearchParam(binding.queryKey)}={${binding.placeholder}}`).join('&');
  return {
    status: 'supported',
    template: `${declaration.route}?${query}`,
    symbols: [...new Set(bindings.map(binding => binding.argumentName))],
    literals: [declaration.route, ...setters.keys()],
    urlBindings: bindings,
  };
}
