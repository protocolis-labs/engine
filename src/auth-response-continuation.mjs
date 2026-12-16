import { parse as parseJavaScript } from '@babel/parser';

const MAX_NODES = 500_000;
const SAFE_NAME = /^[A-Za-z_$][A-Za-z0-9_$-]{0,127}$/u;
const CALLABLE_TYPES = new Set([
  'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
  'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod',
]);

function children(node) {
  const result = [];
  for (const [key, value] of Object.entries(node ?? {})) {
    if (['loc', 'start', 'end', 'extra', 'errors', 'comments'].includes(key)) continue;
    if (Array.isArray(value)) {
      for (const child of value) if (child?.type) result.push(child);
    } else if (value?.type) result.push(value);
  }
  return result;
}

function walk(root, visitor, { skipNestedFunctions = false } = {}) {
  let count = 0;
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    count += 1;
    if (count > MAX_NODES) return false;
    visitor(node);
    if (skipNestedFunctions && node !== root && CALLABLE_TYPES.has(node.type)) continue;
    stack.push(...children(node));
  }
  return true;
}

function memberName(node) {
  if (!node || !['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return null;
  if (!node.computed && node.property?.type === 'Identifier') return node.property.name;
  if (node.computed && node.property?.type === 'StringLiteral') return node.property.value;
  return null;
}

function memberPath(node) {
  if (!node) return null;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'Identifier') return node.name;
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return null;
  const object = memberPath(node.object);
  const property = memberName(node);
  return object && property ? `${object}.${property}` : null;
}

function stateProperty(node, aliases) {
  if (!node || !['MemberExpression', 'OptionalMemberExpression'].includes(node.type)) return null;
  const property = memberName(node);
  const objectIsAlias = node.object?.type === 'ThisExpression'
    || (node.object?.type === 'Identifier' && aliases.has(node.object.name));
  return objectIsAlias && property && SAFE_NAME.test(property) ? property : null;
}

function stateReference(node, aliases) {
  const property = stateProperty(node, aliases);
  if (!property) return null;
  return {
    receiver: node.object.type === 'ThisExpression' ? 'this' : node.object.name,
    property,
  };
}

function sameStateReference(left, right) {
  return left?.receiver === right?.receiver && left?.property === right?.property;
}

function literal(node) {
  if (node?.type === 'StringLiteral' || node?.type === 'BooleanLiteral' || node?.type === 'NumericLiteral') return node.value;
  if (node?.type === 'NullLiteral') return null;
  if (node?.type === 'UnaryExpression' && node.operator === '!' && node.argument?.type === 'NumericLiteral') {
    return !node.argument.value;
  }
  return undefined;
}

function responsePath(node, responseRoots) {
  const path = [];
  let cursor = node;
  while (cursor && ['MemberExpression', 'OptionalMemberExpression'].includes(cursor.type)) {
    const property = memberName(cursor);
    if (!property || !SAFE_NAME.test(property)) return null;
    path.unshift(property);
    cursor = cursor.object;
  }
  return cursor?.type === 'Identifier' && responseRoots.has(cursor.name) && path.length > 0 ? path : null;
}

function containsParameterReference(node, parameters) {
  let found = false;
  walk(node, child => {
    if (child.type === 'Identifier' && parameters.has(child.name)) found = true;
  });
  return found;
}

function callName(node) {
  if (!node || !['CallExpression', 'OptionalCallExpression'].includes(node.type)) return null;
  return node.callee?.type === 'Identifier' ? node.callee.name : memberName(node.callee);
}

function containsCall(node, name) {
  let found = false;
  walk(node, child => {
    if (callName(child) === name) found = true;
  });
  return found;
}

function exactIdentifierCall(node, name, argumentCount) {
  return node?.type === 'CallExpression' && node.optional !== true
    && node.callee?.type === 'Identifier' && node.callee.name === name
    && node.arguments.length === argumentCount
    && node.arguments.every(argument => argument?.type !== 'SpreadElement');
}

function exactMemberCall(node, name, argumentCount) {
  return node?.type === 'CallExpression' && node.optional !== true
    && node.callee?.type === 'MemberExpression' && node.callee.optional !== true
    && memberName(node.callee) === name
    && node.arguments.length === argumentCount
    && node.arguments.every(argument => argument?.type !== 'SpreadElement');
}

function directExpressionNodes(block) {
  if (block?.type !== 'BlockStatement') return new Set();
  return new Set(block.body
    .filter(statement => statement.type === 'ExpressionStatement')
    .map(statement => statement.expression));
}

function directReturnNodes(block) {
  if (block?.type !== 'BlockStatement') return new Set();
  return new Set(block.body.filter(statement => statement.type === 'ReturnStatement'));
}

function directVariableDeclarators(block) {
  if (block?.type !== 'BlockStatement') return [];
  return block.body
    .filter(statement => statement.type === 'VariableDeclaration')
    .flatMap(statement => statement.declarations);
}

function patternIdentifiers(pattern, result = new Set()) {
  if (!pattern) return result;
  if (pattern.type === 'Identifier') {
    result.add(pattern.name);
    return result;
  }
  if (pattern.type === 'RestElement') return patternIdentifiers(pattern.argument, result);
  if (pattern.type === 'AssignmentPattern') return patternIdentifiers(pattern.left, result);
  if (pattern.type === 'ArrayPattern') {
    for (const element of pattern.elements) patternIdentifiers(element, result);
    return result;
  }
  if (pattern.type === 'ObjectPattern') {
    for (const property of pattern.properties) {
      patternIdentifiers(property.type === 'RestElement' ? property.argument : property.value, result);
    }
  }
  return result;
}

function hasIdentifierBindingOrWrite(root, names) {
  let found = false;
  walk(root, node => {
    if (node.type === 'VariableDeclarator'
      && [...patternIdentifiers(node.id)].some(name => names.has(name))) found = true;
    if ([...CALLABLE_TYPES, 'ClassDeclaration', 'ClassExpression'].includes(node.type)
      && node.id?.type === 'Identifier' && names.has(node.id.name)) found = true;
    if (CALLABLE_TYPES.has(node.type) && node.params?.some(parameter => {
      return [...patternIdentifiers(parameter)].some(name => names.has(name));
    })) found = true;
    if (node.type === 'CatchClause'
      && [...patternIdentifiers(node.param)].some(name => names.has(name))) found = true;
    if (node.type === 'AssignmentExpression'
      && [...patternIdentifiers(node.left)].some(name => names.has(name))) found = true;
    if (node.type === 'UpdateExpression' && node.argument?.type === 'Identifier' && names.has(node.argument.name)) found = true;
    if (['ImportSpecifier', 'ImportDefaultSpecifier', 'ImportNamespaceSpecifier'].includes(node.type)
      && node.local?.type === 'Identifier' && names.has(node.local.name)) found = true;
  });
  return found;
}

function identifierWriteNodes(root, name, { skipNestedFunctions = true } = {}) {
  const writes = [];
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && patternIdentifiers(node.id).has(name)) writes.push(node);
    if (node.type === 'AssignmentExpression' && patternIdentifiers(node.left).has(name)) writes.push(node);
    if (node.type === 'UpdateExpression' && node.argument?.type === 'Identifier' && node.argument.name === name) writes.push(node);
  }, { skipNestedFunctions });
  return writes;
}

function identifierBindingNodes(root, name) {
  const bindings = [];
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && patternIdentifiers(node.id).has(name)) bindings.push(node);
    if ([...CALLABLE_TYPES, 'ClassDeclaration', 'ClassExpression'].includes(node.type)
      && node.id?.type === 'Identifier' && node.id.name === name) bindings.push(node);
    if (CALLABLE_TYPES.has(node.type)
      && node.params?.some(parameter => patternIdentifiers(parameter).has(name))) bindings.push(node);
    if (node.type === 'CatchClause' && patternIdentifiers(node.param).has(name)) bindings.push(node);
    if (['ImportSpecifier', 'ImportDefaultSpecifier', 'ImportNamespaceSpecifier'].includes(node.type)
      && node.local?.type === 'Identifier' && node.local.name === name) bindings.push(node);
  });
  return bindings;
}

function stableThisAliases(root) {
  const candidates = new Map();
  walk(root, node => {
    if (node.type !== 'VariableDeclarator' || node.id?.type !== 'Identifier'
      || node.init?.type !== 'ThisExpression') return;
    const values = candidates.get(node.id.name) ?? [];
    values.push(node);
    candidates.set(node.id.name, values);
  });
  return new Set([...candidates]
    .filter(([name, values]) => values.length === 1
      && identifierBindingNodes(root, name).length === 1
      && identifierWriteNodes(root, name, { skipNestedFunctions: false }).length === 1)
    .map(([name]) => name));
}

function hasGlobalMemberMutation(root, names) {
  const globalRoots = new Set(['globalThis', 'window', 'self', 'global']);
  let found = false;
  const isTarget = node => ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    && node.object?.type === 'Identifier' && globalRoots.has(node.object.name)
    && names.has(memberName(node));
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && node.init?.type === 'Identifier'
      && globalRoots.has(node.init.name)) found = true;
    if (node.type === 'AssignmentExpression' && node.right?.type === 'Identifier'
      && globalRoots.has(node.right.name)) found = true;
    if (node.type === 'AssignmentExpression' && isTarget(node.left)) found = true;
    if (node.type === 'UpdateExpression' && isTarget(node.argument)) found = true;
    if (node.type === 'UnaryExpression' && node.operator === 'delete' && isTarget(node.argument)) found = true;
    if (node.type !== 'CallExpression' || node.optional === true
      || !['Object.defineProperty', 'Reflect.defineProperty', 'Reflect.set'].includes(memberPath(node.callee))
      || node.arguments.length < 2 || node.arguments[0]?.type !== 'Identifier'
      || !globalRoots.has(node.arguments[0].name) || !names.has(literal(node.arguments[1]))) return;
    found = true;
  });
  return found;
}

function hasExactGlobalObjectMutation(root, contracts) {
  const objectNames = new Set(contracts.keys());
  const globalRoots = new Set(['globalThis', 'window', 'self', 'global']);
  let found = false;
  const exactGlobalObjectName = node => {
    if (node?.type === 'Identifier' && objectNames.has(node.name)) return node.name;
    if (['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
      && node.object?.type === 'Identifier' && globalRoots.has(node.object.name)
      && objectNames.has(memberName(node))) return memberName(node);
    return null;
  };
  const isTarget = node => {
    if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return false;
    const objectName = exactGlobalObjectName(node.object);
    return objectName != null && contracts.get(objectName).has(memberName(node));
  };
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && exactGlobalObjectName(node.init)) found = true;
    if (node.type === 'AssignmentExpression' && exactGlobalObjectName(node.right)) found = true;
    if (node.type === 'AssignmentExpression' && isTarget(node.left)) found = true;
    if (node.type === 'UpdateExpression' && isTarget(node.argument)) found = true;
    if (node.type === 'UnaryExpression' && node.operator === 'delete' && isTarget(node.argument)) found = true;
    if (node.type !== 'CallExpression' || node.optional === true) return;
    const operation = memberPath(node.callee);
    const objectName = exactGlobalObjectName(node.arguments[0]);
    if (operation === 'Object.assign' && objectName) found = true;
    if (!['Object.defineProperty', 'Reflect.defineProperty', 'Reflect.set'].includes(operation)
      || !objectName || node.arguments.length < 2) return;
    if (contracts.get(objectName).has(literal(node.arguments[1]))) found = true;
  });
  return found;
}

function hasIdentifierMemberMutation(root, identifier, property) {
  let found = false;
  const isTarget = node => ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    && node.object?.type === 'Identifier' && node.object.name === identifier
    && memberName(node) === property;
  walk(root, node => {
    if (node.type === 'AssignmentExpression' && isTarget(node.left)) found = true;
    if (node.type === 'UpdateExpression' && isTarget(node.argument)) found = true;
    if (node.type === 'UnaryExpression' && node.operator === 'delete' && isTarget(node.argument)) found = true;
    if (node.type !== 'CallExpression' || node.optional === true
      || !['Object.defineProperty', 'Reflect.defineProperty', 'Reflect.set'].includes(memberPath(node.callee))
      || node.arguments.length < 2 || node.arguments[0]?.type !== 'Identifier'
      || node.arguments[0].name !== identifier || literal(node.arguments[1]) !== property) return;
    found = true;
  });
  return found;
}

function hasIdentifierAlias(root, identifier) {
  let found = false;
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && node.init?.type === 'Identifier'
      && node.init.name === identifier) found = true;
    if (node.type === 'AssignmentExpression' && node.right?.type === 'Identifier'
      && node.right.name === identifier) found = true;
  });
  return found;
}

function hasAliasOfAnyIdentifier(root, identifiers) {
  let found = false;
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && node.init?.type === 'Identifier'
      && identifiers.has(node.init.name)) found = true;
    if (node.type === 'AssignmentExpression' && node.right?.type === 'Identifier'
      && identifiers.has(node.right.name)) found = true;
  });
  return found;
}

function identifierDefinitionOrWriteNodes(root, name) {
  return new Set([
    ...identifierBindingNodes(root, name),
    ...identifierWriteNodes(root, name, { skipNestedFunctions: false }),
  ]);
}

function hasAttributeInvalidation(root, identifier, names) {
  let found = false;
  walk(root, node => {
    if (node.type !== 'CallExpression' || receiverIdentifier(node) !== identifier) return;
    const method = memberName(node.callee);
    if (method === 'removeAttribute' && names.has(literal(node.arguments[0]))) found = true;
    if (['toggleAttribute', 'setAttributeNS', 'removeAttributeNS'].includes(method)) found = true;
  });
  return found;
}

function stateWriteNodes(root, aliases, reference, { skipNestedFunctions = true } = {}) {
  const writes = [];
  walk(root, node => {
    if (node.type === 'AssignmentExpression' && sameStateReference(stateReference(node.left, aliases), reference)) {
      writes.push(node);
    }
    if (node.type === 'UpdateExpression' && sameStateReference(stateReference(node.argument, aliases), reference)) {
      writes.push(node);
    }
  }, { skipNestedFunctions });
  return writes;
}

function smallestContainingCallable(root, target) {
  if (!Number.isInteger(target?.start) || !Number.isInteger(target?.end)) return null;
  const candidates = [];
  walk(root, node => {
    if (!CALLABLE_TYPES.has(node.type) || !Number.isInteger(node.start) || !Number.isInteger(node.end)) return;
    if (node.start <= target.start && node.end >= target.end) candidates.push(node);
  });
  candidates.sort((left, right) => (left.end - left.start) - (right.end - right.start));
  return candidates[0] ?? null;
}

function queryInitializer(node, aliases) {
  let expression = node;
  if (['CallExpression', 'OptionalCallExpression'].includes(expression?.type)
    && memberName(expression.callee) === 'observable' && expression.arguments.length === 1) {
    expression = expression.arguments[0];
  }
  if (!['CallExpression', 'OptionalCallExpression'].includes(expression?.type)
    || memberName(expression.callee) !== 'get' || expression.arguments.length !== 1) return null;
  const search = expression.callee.object;
  if (search?.type !== 'NewExpression' || search.callee?.type !== 'Identifier'
    || search.callee.name !== 'URLSearchParams' || search.arguments.length !== 1
    || !['window.location.search', 'location.search'].includes(memberPath(search.arguments[0]))) return null;
  const nameState = stateProperty(expression.arguments[0], aliases);
  const directName = literal(expression.arguments[0]);
  if (!nameState && typeof directName !== 'string') return null;
  return nameState ? { kind: 'query-state-name', state: nameState } : { kind: 'query', name: directName };
}

function initializer(node, aliases) {
  let expression = node;
  if (['CallExpression', 'OptionalCallExpression'].includes(expression?.type)
    && memberName(expression.callee) === 'observable' && expression.arguments.length === 1) {
    expression = expression.arguments[0];
  }
  const constant = literal(expression);
  if (constant !== undefined) return { kind: 'constant', value: constant };
  return queryInitializer(node, aliases);
}

function resolveTemplateValue(node, aliases, initializers, responseState) {
  const constant = literal(node);
  if (constant !== undefined) return { kind: 'constant', value: constant };
  let property = stateProperty(node, aliases);
  if (!property && ['CallExpression', 'OptionalCallExpression'].includes(node?.type)
    && node.arguments.length === 0) property = stateProperty(node.callee, aliases);
  if (!property) return null;
  if (responseState.has(property)) return { kind: 'response', path: responseState.get(property) };
  const value = initializers.get(property);
  if (!value) return null;
  if (value.kind !== 'query-state-name') return value;
  const name = initializers.get(value.state);
  return name?.kind === 'constant' && typeof name.value === 'string'
    ? { kind: 'query', name: name.value }
    : null;
}

function objectTemplate(node, aliases, initializers, responseState) {
  if (node?.type !== 'ObjectExpression' || node.properties.length === 0 || node.properties.length > 32) return null;
  const result = [];
  for (const property of node.properties) {
    if (property.type !== 'ObjectProperty' || property.computed || property.shorthand) return null;
    const name = property.key?.type === 'Identifier' ? property.key.name
      : property.key?.type === 'StringLiteral' ? property.key.value : null;
    if (!name || !SAFE_NAME.test(name)) return null;
    const value = resolveTemplateValue(property.value, aliases, initializers, responseState);
    if (!value) return null;
    result.push({ name, value });
  }
  return result;
}

function receiverIdentifier(call) {
  if (!['CallExpression', 'OptionalCallExpression'].includes(call?.type)
    || !['MemberExpression', 'OptionalMemberExpression'].includes(call.callee?.type)
    || call.callee.object?.type !== 'Identifier') return null;
  return call.callee.object.name;
}

function createdElementVariables(root, tagName) {
  const result = new Set();
  const locals = new Set();
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') locals.add(node.id.name);
  }, { skipNestedFunctions: true });
  walk(root, node => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier'
      && ['CallExpression', 'OptionalCallExpression'].includes(node.init?.type)
      && memberName(node.init.callee) === 'createElement'
      && literal(node.init.arguments[0]) === tagName) {
      result.add(node.id.name);
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left?.type === 'Identifier' && locals.has(node.left.name)
      && ['CallExpression', 'OptionalCallExpression'].includes(node.right?.type)
      && memberName(node.right.callee) === 'createElement'
      && literal(node.right.arguments[0]) === tagName) result.add(node.left.name);
  }, { skipNestedFunctions: true });
  return result;
}

function encodedStateProperty(root, aliases, jsonVariable) {
  const directExpressions = directExpressionNodes(root);
  const candidates = [];
  walk(root, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=' || !directExpressions.has(node)) return;
    const reference = stateReference(node.left, aliases);
    if (!reference || !exactIdentifierCall(node.right, 'btoa', 1)) return;
    const unescapeCall = node.right.arguments[0];
    if (!exactIdentifierCall(unescapeCall, 'unescape', 1)) return;
    const encodeCall = unescapeCall.arguments[0];
    if (!exactIdentifierCall(encodeCall, 'encodeURIComponent', 1)
      || encodeCall.arguments[0]?.type !== 'Identifier'
      || encodeCall.arguments[0].name !== jsonVariable) return;
    if (stateWriteNodes(root, aliases, reference).length !== 1) return;
    candidates.push({ reference, assignment: node });
  }, { skipNestedFunctions: true });
  return candidates.length === 1 ? candidates[0] : null;
}

function compileHiddenInputFactory(callable, aliases, encodedState) {
  if (callable?.type !== 'ArrowFunctionExpression' || callable.params.length !== 0
    || callable.body?.type !== 'BlockStatement'
    || callable.body.body.length !== 2) return null;
  const bindings = directVariableDeclarators(callable.body).filter(declarator => {
    return declarator.id?.type === 'Identifier'
      && exactMemberCall(declarator.init, 'createElement', 1)
      && memberPath(declarator.init.callee.object) === 'document'
      && literal(declarator.init.arguments[0]) === 'input';
  });
  const returns = [...directReturnNodes(callable.body)];
  if (bindings.length !== 1 || returns.length !== 1) return null;
  const input = bindings[0].id.name;
  if (identifierWriteNodes(callable.body, input, { skipNestedFunctions: false }).length !== 1) return null;
  const sequence = returns[0].argument;
  if (sequence?.type !== 'SequenceExpression' || sequence.expressions.length !== 4
    || sequence.expressions[3]?.type !== 'Identifier' || sequence.expressions[3].name !== input) return null;
  const attributes = sequence.expressions.slice(0, 3).map(expression => {
    if (!exactMemberCall(expression, 'setAttribute', 2) || receiverIdentifier(expression) !== input) return null;
    return { name: String(literal(expression.arguments[0])).toLowerCase(), value: expression.arguments[1] };
  });
  if (attributes.some(attribute => !attribute)) return null;
  const type = attributes.find(attribute => attribute.name === 'type');
  const name = attributes.find(attribute => attribute.name === 'name');
  const value = attributes.find(attribute => attribute.name === 'value');
  if (new Set(attributes.map(attribute => attribute.name)).size !== 3
    || String(literal(type?.value)).toLowerCase() !== 'hidden'
    || typeof literal(name?.value) !== 'string' || !SAFE_NAME.test(literal(name.value))
    || stateProperty(value?.value, aliases) !== encodedState) return null;
  return { fieldName: literal(name.value) };
}

function derivedFormSink(root, aliases, encodedState, helperFunctions, afterPosition) {
  const directExpressions = directExpressionNodes(root);
  const formVariables = createdElementVariables(root, 'form');
  const inputVariables = createdElementVariables(root, 'input');
  const attributes = new Map();
  const appends = [];
  const submits = new Map();
  walk(root, node => {
    if (node.type !== 'CallExpression' || node.optional === true || !directExpressions.has(node)) return;
    const receiver = receiverIdentifier(node);
    const method = memberName(node.callee);
    if (!receiver || !method) return;
    if (method === 'setAttribute' && node.arguments.length === 2) {
      const name = literal(node.arguments[0]);
      if (typeof name !== 'string') return;
      const values = attributes.get(receiver) ?? [];
      values.push({ name: name.toLowerCase(), value: node.arguments[1], position: node.start });
      attributes.set(receiver, values);
      return;
    }
    if (['append', 'appendChild'].includes(method) && node.arguments.length === 1) {
      const input = node.arguments[0];
      if (input?.type === 'Identifier') appends.push({ form: receiver, input: input.name, position: node.start });
      else if (input?.type === 'CallExpression' && input.optional !== true
        && input.callee?.type === 'Identifier' && input.arguments.length === 0) {
        appends.push({ form: receiver, helper: input.callee.name, position: node.start });
      }
      return;
    }
    if (method === 'submit' && node.arguments.length === 0) {
      const positions = submits.get(receiver) ?? [];
      positions.push(node.start);
      submits.set(receiver, positions);
    }
  }, { skipNestedFunctions: true });
  const candidates = [];
  for (const form of formVariables) {
    const formBindings = directVariableDeclarators(root).filter(declarator => {
      return declarator.id?.type === 'Identifier' && declarator.id.name === form
        && exactMemberCall(declarator.init, 'createElement', 1)
        && memberPath(declarator.init.callee.object) === 'document'
        && literal(declarator.init.arguments[0]) === 'form';
    });
    if (formBindings.length !== 1
      || identifierWriteNodes(root, form, { skipNestedFunctions: false }).length !== 1) continue;
    const submitPositions = submits.get(form) ?? [];
    if (submitPositions.length !== 1 || submitPositions[0] <= afterPosition) continue;
    const formAttributes = attributes.get(form) ?? [];
    const methods = formAttributes.filter(item => item.name === 'method');
    const actions = formAttributes.filter(item => item.name === 'action');
    if (methods.length !== 1 || methods[0].position <= afterPosition
      || String(literal(methods[0].value)).toUpperCase() !== 'POST'
      || actions.length !== 1 || actions[0].position <= afterPosition
      || typeof literal(actions[0].value) !== 'string') continue;
    for (const input of inputVariables) {
      const matchingAppends = appends.filter(item => item.form === form && item.input === input);
      if (matchingAppends.length !== 1 || matchingAppends[0].position <= afterPosition) continue;
      const inputAttributes = attributes.get(input) ?? [];
      const names = [...new Set(inputAttributes
        .filter(item => item.name === 'name')
        .map(item => literal(item.value))
        .filter(value => typeof value === 'string'))];
      const valueSinks = inputAttributes.filter(item => item.name === 'value'
        && stateProperty(item.value, aliases) === encodedState);
      if (names.length === 1 && valueSinks.length === 1
        && methods[0].position < matchingAppends[0].position
        && actions[0].position < matchingAppends[0].position
        && matchingAppends[0].position < submitPositions[0]) {
        candidates.push({ action: literal(actions[0].value), fieldName: names[0] });
      }
    }
    for (const append of appends.filter(item => item.form === form && item.helper)) {
      if (append.position <= afterPosition) continue;
      const callable = helperFunctions.get(append.helper);
      const summary = compileHiddenInputFactory(callable, aliases, encodedState);
      if (summary && methods[0].position < append.position && actions[0].position < append.position
        && append.position < submitPositions[0]) {
        candidates.push({ action: literal(actions[0].value), fieldName: summary.fieldName });
      }
    }
  }
  const unique = [...new Map(candidates.map(candidate => [JSON.stringify(candidate), candidate])).values()];
  return unique.length === 1 ? unique[0] : null;
}

function compileFunctionRecipe({ callable, aliases, initializers, responseState, helperFunctions }) {
  const parameters = new Set(callable.params.filter(parameter => parameter.type === 'Identifier').map(parameter => parameter.name));
  const stringifyCalls = [];
  walk(callable.body, node => {
    if (callName(node) === 'stringify' && memberPath(node.callee) === 'JSON.stringify'
      && node.arguments.length === 1 && node.arguments[0]?.type === 'Identifier') stringifyCalls.push(node);
  }, { skipNestedFunctions: true });
  if (stringifyCalls.length !== 1) return null;
  const [stringify] = stringifyCalls;
  const objectVariable = stringify.arguments[0].name;
  const directExpressions = directExpressionNodes(callable.body);
  const objectBindings = directVariableDeclarators(callable.body)
    .filter(node => node.id?.type === 'Identifier' && node.id.name === objectVariable
      && node.init?.type === 'ObjectExpression')
    .map(node => ({ value: node.init, node }));
  walk(callable.body, node => {
    if (node.type === 'AssignmentExpression' && node.operator === '=' && directExpressions.has(node)
      && node.left?.type === 'Identifier' && node.left.name === objectVariable
      && node.right?.type === 'ObjectExpression') objectBindings.push({ value: node.right, node });
  }, { skipNestedFunctions: true });
  if (objectBindings.length !== 1
    || identifierWriteNodes(callable.body, objectVariable, { skipNestedFunctions: false }).length !== 1) return null;
  const templates = objectBindings
    .filter(candidate => !containsParameterReference(candidate.value, parameters))
    .map(candidate => objectTemplate(candidate.value, aliases, initializers, responseState))
    .filter(Boolean);
  if (templates.length !== 1) return null;
  const jsonBindings = [
    ...directVariableDeclarators(callable.body)
      .filter(node => node.id?.type === 'Identifier' && node.init === stringify)
      .map(node => ({ name: node.id.name, node })),
  ];
  walk(callable.body, node => {
    if (node.type === 'AssignmentExpression' && node.operator === '=' && directExpressions.has(node)
      && node.left?.type === 'Identifier' && node.right === stringify) {
      jsonBindings.push({ name: node.left.name, node });
    }
  }, { skipNestedFunctions: true });
  if (jsonBindings.length !== 1) return null;
  const [{ name: jsonVariable, node: jsonBinding }] = jsonBindings;
  if (identifierWriteNodes(callable.body, jsonVariable, { skipNestedFunctions: false }).length !== 1) return null;
  const encoded = encodedStateProperty(callable.body, aliases, jsonVariable);
  if (!encoded || objectBindings[0].node.start >= stringify.start
    || stringify.start >= encoded.assignment.start || jsonBinding.start > stringify.start) return null;
  const sink = derivedFormSink(
    callable.body,
    aliases,
    encoded.reference.property,
    helperFunctions,
    encoded.assignment.start,
  );
  if (!sink || !SAFE_NAME.test(sink.fieldName)) return null;
  return {
    kind: 'base64_json_form_post',
    method: 'POST',
    action: sink.action,
    fieldName: sink.fieldName,
    template: templates[0],
  };
}

export function compileResponseDerivedFormContinuations(source, { producerMethodNames = [], analysis = null } = {}) {
  if (analysis) analysis.examined += 1;
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    if (analysis) analysis.parseFailures += 1;
    return [];
  }
  if (analysis) {
    if (ast.errors?.length) analysis.parseRecoveries += 1;
    if (!walk(ast.program, () => {})) analysis.nodeBudgetExceeded += 1;
  }
  const exactGlobals = new Set([
    'btoa', 'unescape', 'encodeURIComponent', 'JSON', 'document',
    'URLSearchParams', 'window', 'location',
  ]);
  const exactGlobalObjects = new Map([
    ['JSON', new Set(['stringify'])],
    ['document', new Set(['createElement'])],
  ]);
  if (ast.errors?.length || hasIdentifierBindingOrWrite(ast.program, exactGlobals)
    || hasGlobalMemberMutation(ast.program, exactGlobals)
    || hasExactGlobalObjectMutation(ast.program, exactGlobalObjects)) {
    if (analysis && !ast.errors?.length) analysis.bindingRefusals += 1;
    return [];
  }
  const producers = new Set(producerMethodNames);
  const aliases = stableThisAliases(ast.program);
  if (hasAliasOfAnyIdentifier(ast.program, aliases)) {
    if (analysis) analysis.bindingRefusals += 1;
    return [];
  }
  const initializerCandidates = new Map();
  const functionCandidates = new Map();
  const statePropertyWriteCounts = new Map();
  const helperCandidates = new Map();
  walk(ast.program, node => {
    let helperName = null;
    let helperCallable = null;
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier'
      && ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.init?.type)) {
      helperName = node.id.name;
      helperCallable = node.init;
    } else if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left?.type === 'Identifier'
      && ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.right?.type)) {
      helperName = node.left.name;
      helperCallable = node.right;
    } else if (node.type === 'FunctionDeclaration' && node.id?.type === 'Identifier') {
      helperName = node.id.name;
      helperCallable = node;
    }
    if (helperName && helperCallable) {
      const candidates = helperCandidates.get(helperName) ?? [];
      candidates.push(helperCallable);
      helperCandidates.set(helperName, candidates);
    }
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const property = stateProperty(node.left, aliases);
    if (!property) return;
    statePropertyWriteCounts.set(property, (statePropertyWriteCounts.get(property) ?? 0) + 1);
    if (['FunctionExpression', 'ArrowFunctionExpression'].includes(node.right?.type)) {
      const candidates = functionCandidates.get(property) ?? [];
      candidates.push(node.right);
      functionCandidates.set(property, candidates);
    }
    else {
      const value = initializer(node.right, aliases);
      const prior = initializerCandidates.get(property);
      if (value && (!prior || node.start < prior.start)) initializerCandidates.set(property, { start: node.start, value });
    }
  });
  const helperFunctions = new Map([...helperCandidates]
    .filter(([name, candidates]) => candidates.length === 1
      && identifierDefinitionOrWriteNodes(ast.program, name).size === 1)
    .map(([name, candidates]) => [name, candidates[0]]));
  const functions = new Map([...functionCandidates]
    .filter(([name, candidates]) => candidates.length === 1 && statePropertyWriteCounts.get(name) === 1)
    .map(([name, candidates]) => [name, candidates[0]]));
  const initializers = new Map([...initializerCandidates]
    .filter(([name]) => statePropertyWriteCounts.get(name) === 1)
    .map(([name, candidate]) => [name, candidate.value]));
  const recipes = [];
  walk(ast.program, node => {
    if (!exactMemberCall(node, 'then', 1)) return;
    const producer = node.callee.object;
    if (producer?.type !== 'CallExpression' || producer.optional === true
      || producer.callee?.type !== 'MemberExpression' || producer.callee.optional === true
      || producer.arguments.some(argument => argument?.type === 'SpreadElement')
      || !producers.has(memberName(producer.callee))) return;
    const callback = node.arguments[0];
    if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(callback?.type)
      || callback.params.length !== 1 || callback.params[0]?.type !== 'Identifier') return;
    const responseRoots = responseAliases(callback);
    if (responseRoots.size === 0 || callback.body?.type !== 'BlockStatement') return;
    for (const branch of callback.body.body.filter(statement => statement.type === 'IfStatement')) {
      if (branch.consequent?.type !== 'BlockStatement') continue;
      let testedResponse = false;
      walk(branch.test, testNode => {
        if (responsePath(testNode, responseRoots)) testedResponse = true;
      });
      if (!testedResponse) continue;
      const responseState = new Map();
      const directCalls = branch.consequent.body
        .filter(statement => statement.type === 'ExpressionStatement'
          && statement.expression?.type === 'CallExpression')
        .map(statement => statement.expression);
      let invalidStateCall = false;
      for (const call of directCalls) {
        const property = stateProperty(call.callee, aliases);
        if (!property) continue;
        const path = call.arguments.length === 1 ? responsePath(call.arguments[0], responseRoots) : null;
        if (!path || responseState.has(property)) {
          invalidStateCall = true;
          break;
        }
        responseState.set(property, path);
      }
      const returns = branch.consequent.body.filter(statement => statement.type === 'ReturnStatement');
      if (invalidStateCall || responseState.size === 0 || returns.length !== 1) continue;
      let invocation = returns[0].argument;
      if (invocation?.type === 'UnaryExpression' && invocation.operator === 'void') invocation = invocation.argument;
      if (invocation?.type !== 'CallExpression' || invocation.optional === true
        || invocation.arguments.length !== 0 || returns[0].start <= Math.max(...directCalls.map(call => call.start))) continue;
      const functionName = stateProperty(invocation.callee, aliases);
      const callable = functionName ? functions.get(functionName) : null;
      if (!callable) continue;
      const recipe = compileFunctionRecipe({ callable, aliases, initializers, responseState, helperFunctions });
      if (recipe) recipes.push({ producerMethodName: memberName(producer.callee), ...recipe });
    }
  });
  const unique = new Map(recipes.map(recipe => [JSON.stringify(recipe), recipe]));
  return [...unique.values()];
}

function callableProperty(node) {
  if (!node || !['ObjectProperty', 'ObjectMethod'].includes(node.type)) return null;
  const name = node.key?.type === 'Identifier' && !node.computed ? node.key.name
    : node.key?.type === 'StringLiteral' ? node.key.value : null;
  if (!name || !SAFE_NAME.test(name)) return null;
  if (node.type === 'ObjectMethod') return { name, callable: node };
  return ['FunctionExpression', 'ArrowFunctionExpression'].includes(node.value?.type)
    ? { name, callable: node.value }
    : null;
}

function uniqueCallableProperties(root) {
  const candidates = new Map();
  const definitionCounts = new Map();
  walk(root, node => {
    if (['ObjectProperty', 'ObjectMethod'].includes(node.type)) {
      const name = node.key?.type === 'Identifier' && !node.computed ? node.key.name
        : node.key?.type === 'StringLiteral' ? node.key.value : null;
      if (name && SAFE_NAME.test(name)) {
        definitionCounts.set(name, (definitionCounts.get(name) ?? 0) + 1);
      }
    }
    const candidate = callableProperty(node);
    if (!candidate) return;
    const values = candidates.get(candidate.name) ?? [];
    values.push(candidate.callable);
    candidates.set(candidate.name, values);
  });
  return new Map([...candidates]
    .filter(([name, values]) => values.length === 1 && definitionCounts.get(name) === 1)
    .map(([name, values]) => [name, values[0]]));
}

function fetchMethod(call) {
  if (call?.type !== 'CallExpression' || call.optional === true
    || call.callee?.type !== 'Identifier' || call.callee.name !== 'fetch'
    || call.arguments.length !== 2) return null;
  const options = call.arguments[1];
  if (options?.type !== 'ObjectExpression'
    || options.properties.some(property => property.type !== 'ObjectProperty')) return null;
  const methods = options.properties.filter(property => property.type === 'ObjectProperty'
    && !property.computed
    && ((property.key?.type === 'Identifier' && property.key.name === 'method')
      || (property.key?.type === 'StringLiteral' && property.key.value === 'method')));
  return methods.length === 1 && typeof literal(methods[0].value) === 'string'
    ? literal(methods[0].value).toUpperCase()
    : null;
}

function stableFetchUrlExpression(callable, fetchCall) {
  const expression = fetchCall.arguments[0];
  if (expression?.type !== 'Identifier') return expression;
  if (callable.body?.type !== 'BlockStatement'
    || identifierWriteNodes(callable.body, expression.name, { skipNestedFunctions: false }).length !== 1) return null;
  const bindings = directVariableDeclarators(callable.body).filter(declarator => {
    return declarator.id?.type === 'Identifier' && declarator.id.name === expression.name
      && declarator.init && declarator.start < fetchCall.start;
  });
  return bindings.length === 1 ? bindings[0].init : null;
}

function concatTokens(node) {
  if (node?.type === 'StringLiteral') return [{ kind: 'constant', value: node.value }];
  if (node?.type === 'Identifier') return [{ kind: 'identifier', value: node.name }];
  if (node?.type !== 'BinaryExpression' || node.operator !== '+') return null;
  const left = concatTokens(node.left);
  const right = concatTokens(node.right);
  return left && right ? [...left, ...right] : null;
}

function factorProducerUrlRecipe(expression, parameterNames) {
  const tokens = concatTokens(expression);
  if (!tokens || tokens.length !== 6) return null;
  const [cid, nonce, service] = parameterNames;
  if (tokens[0].kind !== 'constant' || tokens[0].value !== '/'
    || tokens[1].kind !== 'identifier' || tokens[1].value !== service
    || tokens[2].kind !== 'constant'
    || tokens[3].kind !== 'identifier' || tokens[3].value !== cid
    || tokens[4].kind !== 'constant'
    || tokens[5].kind !== 'identifier' || tokens[5].value !== nonce) return null;
  const first = /^(\/[A-Za-z0-9_./-]+)\?([A-Za-z][A-Za-z0-9_-]{0,63})=$/u.exec(tokens[2].value);
  const second = /^&([A-Za-z][A-Za-z0-9_-]{0,63})=$/u.exec(tokens[4].value);
  if (!first || !second || first[2] === second[1]) return null;
  return {
    serviceSuffix: first[1],
    queryBindings: [
      { argument: 0, name: first[2] },
      { argument: 1, name: second[1] },
    ],
  };
}

function returnProducerUrlRecipe(expression, parameterNames, sameOriginBases) {
  let tokens = concatTokens(expression);
  if (tokens?.length === 5 && tokens[0].kind === 'identifier' && sameOriginBases.has(tokens[0].value)) {
    tokens = tokens.slice(1);
  }
  if (!tokens || tokens.length !== 4) return null;
  const [firstParameter, secondParameter] = parameterNames;
  if (tokens[0].kind !== 'constant'
    || tokens[1].kind !== 'identifier' || tokens[1].value !== firstParameter
    || tokens[2].kind !== 'constant'
    || tokens[3].kind !== 'identifier' || tokens[3].value !== secondParameter) return null;
  const first = /^(\/[A-Za-z0-9_./-]+)\?([A-Za-z][A-Za-z0-9_-]{0,63})=$/u.exec(tokens[0].value);
  const second = /^&([A-Za-z][A-Za-z0-9_-]{0,63})=$/u.exec(tokens[2].value);
  if (!first || !second || first[2] === second[1]) return null;
  return {
    path: first[1],
    queryBindings: [
      { argument: 0, name: first[2] },
      { argument: 1, name: second[1] },
    ],
  };
}

function sameOriginBasesForCallable(root, callable) {
  const containers = [root];
  walk(root, node => {
    if (node === callable || ![
      'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
      'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod',
    ].includes(node.type)) return;
    if (Number.isInteger(node.start) && Number.isInteger(node.end)
      && node.start <= callable.start && node.end >= callable.end) containers.push(node.body);
  });
  containers.sort((left, right) => (left.end - left.start) - (right.end - right.start));
  const callableLocals = new Set(callable.params
    .filter(parameter => parameter.type === 'Identifier')
    .map(parameter => parameter.name));
  walk(callable.body, node => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') callableLocals.add(node.id.name);
  }, { skipNestedFunctions: true });
  for (const container of containers) {
    const declarations = new Map();
    const writes = new Set();
    walk(container, node => {
      if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') {
        const values = declarations.get(node.id.name) ?? [];
        values.push(memberPath(node.init));
        declarations.set(node.id.name, values);
        return;
      }
      if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') {
        writes.add(node.left.name);
        return;
      }
      if (node.type === 'UpdateExpression' && node.argument?.type === 'Identifier') writes.add(node.argument.name);
    }, { skipNestedFunctions: true });
    const bases = new Set([...declarations]
      .filter(([name, values]) => values.length === 1
        && ['window.location.origin', 'location.origin'].includes(values[0])
        && !writes.has(name) && !callableLocals.has(name))
      .map(([name]) => name));
    if (bases.size > 0) return bases;
  }
  return new Set();
}

export function compileMetadataFactorProducers(source) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    return [];
  }
  const exactGlobals = new Set(['fetch', 'window', 'location']);
  if (ast.errors?.length || hasIdentifierBindingOrWrite(ast.program, exactGlobals)
    || hasGlobalMemberMutation(ast.program, exactGlobals)) return [];
  const recipes = [];
  for (const [name, callable] of uniqueCallableProperties(ast.program)) {
    if (callable.params.length !== 3
      || callable.params.some(parameter => parameter.type !== 'Identifier')) continue;
    const fetches = [];
    walk(callable, child => {
      if (fetchMethod(child) === 'GET') fetches.push(child);
    }, { skipNestedFunctions: true });
    if (fetches.length !== 1 || !provesReturnedJsonDecode(callable, fetches[0])) continue;
    const urlExpression = stableFetchUrlExpression(callable, fetches[0]);
    if (!urlExpression) continue;
    const parameterNames = callable.params.map(parameter => parameter.name);
    const recipe = factorProducerUrlRecipe(urlExpression, parameterNames);
    if (!recipe) continue;
    recipes.push({
      producerMethodName: name,
      method: 'GET',
      serviceSuffix: recipe.serviceSuffix,
      queryBindings: recipe.queryBindings,
      serviceArgument: 2,
    });
  }
  return [...new Map(recipes.map(recipe => [JSON.stringify(recipe), recipe])).values()];
}

function directQueryState(node, aliases, initializers) {
  let property = stateProperty(node, aliases);
  if (!property && ['CallExpression', 'OptionalCallExpression'].includes(node?.type)
    && node.arguments.length === 0) property = stateProperty(node.callee, aliases);
  const value = property ? initializers.get(property) : null;
  if (value?.kind === 'query') return { property, name: value.name };
  if (value?.kind === 'query-state-name') {
    const name = initializers.get(value.state);
    if (name?.kind === 'constant' && typeof name.value === 'string') return { property, name: name.value };
  }
  return null;
}

function responseAliases(callback) {
  if (callback.params.length !== 1 || callback.params[0]?.type !== 'Identifier'
    || callback.body?.type !== 'BlockStatement') return new Set();
  const parameter = callback.params[0].name;
  if (identifierWriteNodes(callback.body, parameter, { skipNestedFunctions: false }).length > 0) return new Set();
  const roots = new Set([parameter]);
  const directExpressions = directExpressionNodes(callback.body);
  const directDeclarations = new Set(directVariableDeclarators(callback.body));
  const testAssignments = new Set();
  for (const statement of callback.body.body.filter(item => item.type === 'IfStatement')) {
    walk(statement.test, node => {
      if (node.type === 'AssignmentExpression' && node.operator === '=') testAssignments.add(node);
    });
  }
  let changed = true;
  while (changed) {
    changed = false;
    walk(callback.body, child => {
      if (child.type === 'VariableDeclarator' && child.id?.type === 'Identifier'
        && directDeclarations.has(child) && child.init?.type === 'Identifier'
        && roots.has(child.init.name) && !roots.has(child.id.name)
        && identifierWriteNodes(callback.body, child.id.name, { skipNestedFunctions: false }).length === 1) {
        roots.add(child.id.name);
        changed = true;
        return;
      }
      if (child.type !== 'AssignmentExpression' || child.operator !== '='
        || child.left?.type !== 'Identifier' || child.right?.type !== 'Identifier'
        || !roots.has(child.right.name) || roots.has(child.left.name)) return;
      const direct = directExpressions.has(child);
      const testAlias = testAssignments.has(child)
        && [...directDeclarations].some(declaration => declaration.id?.type === 'Identifier'
          && declaration.id.name === child.left.name && declaration.init == null);
      const expectedWrites = testAlias ? 2 : 1;
      if ((!direct && !testAlias)
        || identifierWriteNodes(callback.body, child.left.name, { skipNestedFunctions: false }).length !== expectedWrites) return;
      roots.add(child.left.name);
      changed = true;
    }, { skipNestedFunctions: true });
  }
  return roots;
}

function exactStateRead(node, aliases, property) {
  if (stateProperty(node, aliases) === property) return true;
  return node?.type === 'CallExpression' && node.optional !== true && node.arguments.length === 0
    && stateProperty(node.callee, aliases) === property;
}

function isSubmitOperationAssignment(node) {
  if (node?.type !== 'AssignmentExpression' || node.operator !== '=' || literal(node.right) !== 'submit'
    || !['MemberExpression', 'OptionalMemberExpression'].includes(node.left?.type)
    || memberName(node.left) !== 'value') return false;
  const target = node.left.object;
  return exactMemberCall(target, 'getElementById', 1)
    && memberPath(target.callee.object) === 'document'
    && literal(target.arguments[0]) === 'operationType';
}

function provesSubmitOperation(functions, aliases, targetFunctionName) {
  const candidates = [];
  for (const callable of functions.values()) {
    if (callable.body?.type !== 'BlockStatement') continue;
    const directExpressions = directExpressionNodes(callable.body);
    const assignments = [];
    const invocations = [];
    walk(callable.body, node => {
      if (isSubmitOperationAssignment(node)) assignments.push({ node, direct: directExpressions.has(node) });
      if (node.type !== 'CallExpression' || node.arguments.length !== 0
        || stateProperty(node.callee, aliases) !== targetFunctionName) return;
      invocations.push({ node, direct: directExpressions.has(node) });
    }, { skipNestedFunctions: true });
    if (assignments.length === 1 && assignments[0].direct
      && invocations.length === 1 && invocations[0].direct
      && assignments[0].node.start < invocations[0].node.start) candidates.push(callable);
  }
  return candidates.length === 1;
}

function exactStateReceiver(node, reference, aliases) {
  return sameStateReference(stateReference(node, aliases), reference);
}

function provesFirstPathSegment(root, producerCall, aliases, reference) {
  const callable = smallestContainingCallable(root, producerCall);
  if (!callable?.body || callable.body.type !== 'BlockStatement') return false;
  const directExpressions = directExpressionNodes(callable.body);
  const writes = stateWriteNodes(callable.body, aliases, reference)
    .sort((left, right) => left.start - right.start);
  if (writes.length !== 3 || writes.some(write => write.type !== 'AssignmentExpression'
    || write.operator !== '=' || !directExpressions.has(write) || write.start >= producerCall.start)) return false;
  const [pathnameWrite, stripSlashWrite, segmentWrite] = writes;
  if (!['window.location.pathname', 'location.pathname'].includes(memberPath(pathnameWrite.right))) return false;
  if (!exactMemberCall(stripSlashWrite.right, 'substring', 1)
    || !exactStateReceiver(stripSlashWrite.right.callee.object, reference, aliases)
    || literal(stripSlashWrite.right.arguments[0]) !== 1) return false;
  if (!exactMemberCall(segmentWrite.right, 'substring', 2)
    || !exactStateReceiver(segmentWrite.right.callee.object, reference, aliases)
    || literal(segmentWrite.right.arguments[0]) !== 0) return false;
  const search = segmentWrite.right.arguments[1];
  return exactMemberCall(search, 'search', 1)
    && exactStateReceiver(search.callee.object, reference, aliases)
    && literal(search.arguments[0]) === '/';
}

function exactMetadataLookup(node, contextIdentifier, expectedKey) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    || node.optional === true || memberName(node) !== 'val') return false;
  const find = node.object;
  if (!exactMemberCall(find, 'find', 1)
    || find.callee.object?.type !== 'Identifier'
    || find.callee.object.name !== contextIdentifier) return false;
  const predicate = find.arguments[0];
  if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(predicate?.type)
    || predicate.params.length !== 1 || predicate.params[0]?.type !== 'Identifier') return false;
  let comparison = predicate.body;
  if (comparison?.type === 'BlockStatement') {
    const returns = comparison.body.filter(statement => statement.type === 'ReturnStatement');
    if (comparison.body.length !== 1 || returns.length !== 1) return false;
    comparison = returns[0].argument;
  }
  if (comparison?.type !== 'BinaryExpression' || comparison.operator !== '===') return false;
  const itemName = predicate.params[0].name;
  const isKeyMember = candidate => ['MemberExpression', 'OptionalMemberExpression'].includes(candidate?.type)
    && candidate.optional !== true && candidate.object?.type === 'Identifier'
    && candidate.object.name === itemName && memberName(candidate) === 'key';
  return (isKeyMember(comparison.left) && literal(comparison.right) === expectedKey)
    || (isKeyMember(comparison.right) && literal(comparison.left) === expectedKey);
}

function metadataActionReference(callback, aliases, contextIdentifier) {
  const directExpressions = directExpressionNodes(callback.body);
  const candidates = [];
  walk(callback.body, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=' || !directExpressions.has(node)) return;
    const reference = stateReference(node.left, aliases);
    if (reference && exactMetadataLookup(node.right, contextIdentifier, 'runtime.ui.formSubmitActionPath')) {
      candidates.push({ reference, assignment: node });
    }
  }, { skipNestedFunctions: true });
  return candidates.length === 1 ? candidates[0] : null;
}

function metadataFieldKind(call, aliases, {
  cidProperty, nonceProperty, validationProperty,
}) {
  if (call?.type !== 'CallExpression' || call.optional === true
    || call.callee?.type !== 'MemberExpression' || call.callee.optional === true
    || memberName(call.callee) !== 'createHiddenInput' || call.arguments.length !== 2
    || call.arguments.some(argument => argument?.type === 'SpreadElement')) return null;
  const [name, value] = call.arguments;
  const literalName = literal(name);
  if (literalName === 'cid' && exactStateRead(value, aliases, cidProperty)) return 'cid';
  if (literalName === 'nonce' && exactStateRead(value, aliases, nonceProperty)) return 'nonce';
  if (literalName === 'validationToken' && exactStateRead(value, aliases, validationProperty)) return 'validationToken';
  if (literalName === 'operationType') {
    let elementValue = false;
    walk(value, node => {
      if (!['MemberExpression', 'OptionalMemberExpression'].includes(node.type)
        || memberName(node) !== 'value') return;
      const target = node.object;
      if (['CallExpression', 'OptionalCallExpression'].includes(target?.type)
        && memberName(target.callee) === 'getElementById'
        && literal(target.arguments[0]) === 'operationType') elementValue = true;
    });
    return literal(value) === 'submit' || elementValue ? 'operationType' : null;
  }
  if (['MemberExpression', 'OptionalMemberExpression'].includes(name?.type) && memberName(name) === 'fieldId') {
    const entry = name.object;
    const valueEntry = value?.type === 'CallExpression' && value.optional !== true
      && value.arguments.length === 0 && memberName(value.callee) === 'value'
      ? value.callee.object
      : null;
    if (entry?.type === 'MemberExpression' && entry.computed
      && entry.object?.type === 'Identifier' && literal(entry.property) === 0
      && valueEntry?.type === 'MemberExpression' && valueEntry.computed
      && valueEntry.object?.type === 'Identifier' && valueEntry.object.name === entry.object.name
      && literal(valueEntry.property) === 0) return 'dynamicField';
  }
  return null;
}

function provesMetadataSubmit(functions, aliases, properties, actionReference) {
  const candidates = [];
  for (const [functionName, callable] of functions) {
    if (callable.body?.type !== 'BlockStatement') continue;
    const directExpressions = directExpressionNodes(callable.body);
    const formFields = new Map();
    const submittedForms = new Map();
    const formActions = new Map();
    walk(callable.body, node => {
      if (node.type !== 'CallExpression' || node.optional === true
        || node.callee?.type !== 'MemberExpression' || node.callee.optional === true
        || !directExpressions.has(node)) return;
      const form = receiverIdentifier(node);
      const method = memberName(node.callee);
      if (!form || !method) return;
      if (method === 'submit' && node.arguments.length === 0) {
        const positions = submittedForms.get(form) ?? [];
        positions.push(node.start);
        submittedForms.set(form, positions);
        return;
      }
      if (method === 'setAttribute' && node.arguments.length === 2
        && literal(node.arguments[0]) === 'action') {
        const actions = formActions.get(form) ?? [];
        actions.push({ reference: stateReference(node.arguments[1], aliases), position: node.start });
        formActions.set(form, actions);
        return;
      }
      if (!['append', 'appendChild'].includes(method) || node.arguments.length !== 1) return;
      const fieldKind = metadataFieldKind(node.arguments[0], aliases, properties);
      if (!fieldKind) return;
      const fields = formFields.get(form) ?? [];
      fields.push({ kind: fieldKind, position: node.start });
      formFields.set(form, fields);
    }, { skipNestedFunctions: true });
    for (const [form, submitPositions] of submittedForms) {
      const fields = formFields.get(form) ?? [];
      const actions = formActions.get(form) ?? [];
      const requiredFields = ['cid', 'nonce', 'validationToken', 'operationType', 'dynamicField'];
      const stableFormBindings = directVariableDeclarators(callable.body).filter(declarator => {
        return declarator.id?.type === 'Identifier' && declarator.id.name === form
          && exactMemberCall(declarator.init, 'getElementById', 1)
          && memberPath(declarator.init.callee.object) === 'document';
      });
      if (fields.length === requiredFields.length
        && requiredFields.every(field => fields.filter(item => item.kind === field).length === 1)
        && provesSubmitOperation(functions, aliases, functionName)
        && stableFormBindings.length === 1
        && identifierWriteNodes(callable.body, form, { skipNestedFunctions: false }).length === 1
        && !hasIdentifierAlias(callable.body, form)
        && !hasAttributeInvalidation(callable.body, form, new Set(['action']))
        && !hasIdentifierMemberMutation(callable.body, form, 'action')
        && submitPositions.length === 1 && actions.length === 1
        && fields.every(field => field.position < submitPositions[0])
        && sameStateReference(actions[0].reference, actionReference)
        && actions[0].position < submitPositions[0]) candidates.push(form);
    }
  }
  return candidates.length === 1;
}

export function compileMetadataFactorConsumers(source, { producerMethodNames = [] } = {}) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    return [];
  }
  const exactGlobals = new Set(['document', 'URLSearchParams', 'window', 'location']);
  const exactGlobalObjects = new Map([
    ['document', new Set(['getElementById'])],
  ]);
  if (ast.errors?.length || hasIdentifierBindingOrWrite(ast.program, exactGlobals)
    || hasGlobalMemberMutation(ast.program, exactGlobals)
    || hasExactGlobalObjectMutation(ast.program, exactGlobalObjects)) return [];
  const producers = new Set(producerMethodNames);
  const aliases = stableThisAliases(ast.program);
  if (hasAliasOfAnyIdentifier(ast.program, aliases)) return [];
  const initializerCandidates = new Map();
  const functionCandidates = new Map();
  const statePropertyWriteCounts = new Map();
  walk(ast.program, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const property = stateProperty(node.left, aliases);
    if (!property) return;
    statePropertyWriteCounts.set(property, (statePropertyWriteCounts.get(property) ?? 0) + 1);
    if (['FunctionExpression', 'ArrowFunctionExpression'].includes(node.right?.type)) {
      const candidates = functionCandidates.get(property) ?? [];
      candidates.push(node.right);
      functionCandidates.set(property, candidates);
    }
    const value = initializer(node.right, aliases);
    const prior = initializerCandidates.get(property);
    if (value && (!prior || node.start < prior.start)) initializerCandidates.set(property, { start: node.start, value });
  });
  const functions = new Map([...functionCandidates]
    .filter(([name, candidates]) => candidates.length === 1 && statePropertyWriteCounts.get(name) === 1)
    .map(([name, candidates]) => [name, candidates[0]]));
  const initializers = new Map([...initializerCandidates]
    .filter(([name]) => statePropertyWriteCounts.get(name) === 1)
    .map(([name, item]) => [name, item.value]));
  const stringSet = new Set();
  const memberSet = new Set();
  walk(ast.program, node => {
    if (node.type === 'StringLiteral') stringSet.add(node.value);
    const name = memberName(node);
    if (name) memberSet.add(name);
  });
  const requiredStrings = [
    'runtime.ui.fields', 'runtime.ui.formSubmitActionPath', 'fieldId', 'fieldType',
    'required', 'cid', 'nonce', 'validationToken', 'operationType', 'submit',
  ];
  if (requiredStrings.some(value => !stringSet.has(value))
    || !['key', 'val', 'value'].every(value => memberSet.has(value)) || !containsCall(ast.program, 'submit')) return [];
  const recipes = [];
  walk(ast.program, node => {
    if (!exactMemberCall(node, 'then', 1)) return;
    const producer = node.callee.object;
    const producerName = producer?.type === 'CallExpression' && producer.optional !== true
      && producer.callee?.type === 'MemberExpression' && producer.callee.optional !== true
      && !producer.arguments.some(argument => argument?.type === 'SpreadElement')
      ? memberName(producer.callee) : null;
    if (!producerName || !producers.has(producerName) || producer.arguments.length !== 3) return;
    const cid = directQueryState(producer.arguments[0], aliases, initializers);
    const nonce = directQueryState(producer.arguments[1], aliases, initializers);
    const serviceReference = stateReference(producer.arguments[2], aliases);
    if (!cid || !nonce || !serviceReference
      || !provesFirstPathSegment(ast.program, producer, aliases, serviceReference)) return;
    const callback = node.arguments[0];
    if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(callback?.type)) return;
    const roots = responseAliases(callback);
    if (roots.size === 0) return;
    const responseStates = new Map();
    const responseStateCalls = new Map();
    const contextBindings = [];
    const directExpressions = directExpressionNodes(callback.body);
    const directDeclarations = new Set(directVariableDeclarators(callback.body));
    walk(callback.body, child => {
      if (child.type === 'CallExpression' && child.arguments.length === 1) {
        const property = stateProperty(child.callee, aliases);
        if (property) {
          const calls = responseStateCalls.get(property) ?? [];
          calls.push(child);
          responseStateCalls.set(property, calls);
        }
        const path = responsePath(child.arguments[0], roots);
        if (property && path && directExpressions.has(child) && !responseStates.has(property)) {
          responseStates.set(property, path);
        }
      }
      if (child.type === 'VariableDeclarator' || child.type === 'AssignmentExpression') {
        const value = child.type === 'VariableDeclarator' ? child.init : child.right;
        const identifier = child.type === 'VariableDeclarator' ? child.id : child.left;
        const path = responsePath(value, roots);
        const direct = child.type === 'VariableDeclarator'
          ? directDeclarations.has(child)
          : directExpressions.has(child);
        if (path && direct && identifier?.type === 'Identifier') {
          contextBindings.push({ identifier: identifier.name, path, node: child });
        }
      }
    }, { skipNestedFunctions: true });
    const validation = [...responseStates.entries()].find(([property]) => /validation/i.test(property));
    const matchingContexts = contextBindings
      .filter(({ path }) => path.length === 1 && /context|metadata/i.test(path[0]));
    if (!validation || responseStateCalls.get(validation[0])?.length !== 1
      || matchingContexts.length !== 1) return;
    const [context] = matchingContexts;
    if (identifierWriteNodes(callback.body, context.identifier, { skipNestedFunctions: false }).length !== 1) return;
    const action = metadataActionReference(callback, aliases, context.identifier);
    const containingCallable = smallestContainingCallable(ast.program, producer);
    if (!action || !containingCallable) return;
    const actionWrites = stateWriteNodes(
      containingCallable.body,
      aliases,
      action.reference,
      { skipNestedFunctions: false },
    );
    if (actionWrites.length !== 2 || !actionWrites.includes(action.assignment)
      || actionWrites.filter(write => write !== action.assignment).length !== 1
      || literal(actionWrites.find(write => write !== action.assignment)?.right) !== '') return;
    if (!provesMetadataSubmit(functions, aliases, {
      cidProperty: cid.property,
      nonceProperty: nonce.property,
      validationProperty: validation[0],
    }, action.reference)) return;
    recipes.push({
      producerMethodName: producerName,
      method: 'GET',
      serviceMode: 'first-path-segment',
      queryBindings: [
        { argument: 0, name: cid.name },
        { argument: 1, name: nonce.name },
      ],
      validationPath: validation[1],
      contextPath: context.path,
      contextEntry: { key: 'key', value: 'val' },
      metadata: {
        action: 'runtime.ui.formSubmitActionPath',
        fields: 'runtime.ui.fields',
        fieldPrefix: 'runtime.ui.',
        fieldIdSuffix: 'fieldId',
        fieldTypeSuffix: 'fieldType',
        requiredSuffix: 'required',
      },
      fixedFields: { operationType: 'submit' },
    });
  });
  return [...new Map(recipes.map(recipe => [JSON.stringify(recipe), recipe])).values()];
}

function provesReturnedJsonDecode(callable, fetchCall) {
  if (callable.body?.type !== 'BlockStatement' || fetchCall?.type !== 'CallExpression'
    || fetchCall.optional === true) return false;
  const bindings = directVariableDeclarators(callable.body).filter(declarator => {
    return declarator.id?.type === 'Identifier'
      && declarator.init?.type === 'AwaitExpression'
      && declarator.init.argument === fetchCall;
  });
  if (bindings.length !== 1) return false;
  const responseName = bindings[0].id.name;
  if (identifierWriteNodes(callable.body, responseName, { skipNestedFunctions: false }).length !== 1
    || hasIdentifierMemberMutation(callable.body, responseName, 'json')) return false;
  const returns = [...directReturnNodes(callable.body)];
  if (returns.length !== 1 || returns[0].start <= bindings[0].start) return false;
  const expression = returns[0].argument;
  if (!exactMemberCall(expression, 'json', 0)
    || expression.callee.object?.type !== 'Identifier'
    || expression.callee.object.name !== responseName) return false;
  const allowedUses = new Set([bindings[0].id, expression.callee.object]);
  let unexpectedUse = false;
  walk(callable.body, node => {
    if (node.type === 'Identifier' && node.name === responseName && !allowedUses.has(node)) unexpectedUse = true;
  });
  return !unexpectedUse;
}

export function compileResponseFormReturnProducers(source) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    return [];
  }
  const exactGlobals = new Set(['fetch', 'window', 'location']);
  if (ast.errors?.length || hasIdentifierBindingOrWrite(ast.program, exactGlobals)
    || hasGlobalMemberMutation(ast.program, exactGlobals)) return [];
  const recipes = [];
  for (const [name, callable] of uniqueCallableProperties(ast.program)) {
    if (callable.params.length !== 2
      || callable.params.some(parameter => parameter.type !== 'Identifier')) continue;
    const fetches = [];
    walk(callable, child => {
      if (fetchMethod(child) === 'GET') fetches.push(child);
    }, { skipNestedFunctions: true });
    if (fetches.length !== 1 || !provesReturnedJsonDecode(callable, fetches[0])) continue;
    const urlExpression = stableFetchUrlExpression(callable, fetches[0]);
    if (!urlExpression) continue;
    const parameterNames = callable.params.map(parameter => parameter.name);
    const recipe = returnProducerUrlRecipe(
      urlExpression,
      parameterNames,
      sameOriginBasesForCallable(ast.program, callable),
    );
    if (!recipe) continue;
    recipes.push({
      producerMethodName: name,
      method: 'GET',
      path: recipe.path,
      queryBindings: recipe.queryBindings,
    });
  }
  return [...new Map(recipes.map(recipe => [JSON.stringify(recipe), recipe])).values()];
}

function provesReturnFormBinding(callable, form) {
  if (callable.body?.type !== 'BlockStatement' || hasIdentifierAlias(callable.body, form)) return false;
  const writes = identifierWriteNodes(callable.body, form, { skipNestedFunctions: false });
  const declarations = directVariableDeclarators(callable.body).filter(declarator => {
    return declarator.id?.type === 'Identifier' && declarator.id.name === form
      && exactMemberCall(declarator.init, 'getElementById', 1)
      && memberPath(declarator.init.callee.object) === 'document'
      && typeof literal(declarator.init.arguments[0]) === 'string';
  });
  if (writes.length !== 2 || declarations.length !== 1 || !writes.includes(declarations[0])) return false;
  const creation = writes.find(write => write !== declarations[0]);
  if (creation?.type !== 'AssignmentExpression' || creation.operator !== '='
    || creation.left?.type !== 'Identifier' || creation.left.name !== form
    || !exactMemberCall(creation.right, 'createElement', 1)
    || memberPath(creation.right.callee.object) !== 'document'
    || literal(creation.right.arguments[0]) !== 'form') return false;
  const containingIfs = callable.body.body.filter(statement => {
    return statement.type === 'IfStatement' && statement.consequent?.type === 'BlockStatement'
      && statement.consequent.start <= creation.start && statement.consequent.end >= creation.end;
  });
  if (containingIfs.length !== 1) return false;
  const test = containingIfs[0].test;
  if (test?.type !== 'BinaryExpression' || !['==', '==='].includes(test.operator)) return false;
  const isForm = node => node?.type === 'Identifier' && node.name === form;
  const isNull = node => node?.type === 'NullLiteral';
  return (isForm(test.left) && isNull(test.right)) || (isForm(test.right) && isNull(test.left));
}

function functionProvesResponseMapSubmit(callable) {
  if (callable.params.length !== 3 || callable.params.some(parameter => parameter.type !== 'Identifier')
    || callable.body?.type !== 'BlockStatement') return false;
  const [dataParameter, actionParameter, methodParameter] = callable.params.map(parameter => parameter.name);
  if ([dataParameter, actionParameter, methodParameter]
    .some(name => identifierWriteNodes(callable.body, name, { skipNestedFunctions: false }).length > 0)) return false;
  const formVariables = createdElementVariables(callable.body, 'form');
  if (formVariables.size === 0) return false;
  const directCallableExpressions = directExpressionNodes(callable.body);
  const formSinks = new Map();
  const invalidFormMutations = new Set();
  const mappingSinks = [];
  walk(callable.body, node => {
    if (node.type !== 'CallExpression' || node.optional === true || !directCallableExpressions.has(node)) return;
    const receiver = receiverIdentifier(node);
    const method = memberName(node.callee);
    if (receiver && formVariables.has(receiver)) {
      const state = formSinks.get(receiver) ?? { actions: [], methods: [], submits: [] };
      if (method === 'setAttribute' && node.arguments.length === 2) {
        const attribute = literal(node.arguments[0]);
        if (attribute === 'action') state.actions.push({ value: node.arguments[1], position: node.start });
        if (attribute === 'method') state.methods.push({ value: node.arguments[1], position: node.start });
      }
      if (method === 'submit' && node.arguments.length === 0) state.submits.push(node.start);
      if (method === 'removeAttribute' && ['action', 'method'].includes(literal(node.arguments[0]))) {
        invalidFormMutations.add(receiver);
      }
      formSinks.set(receiver, state);
    }
    if (method !== 'forEach' || node.callee.object?.type !== 'CallExpression'
      || memberPath(node.callee.object.callee) !== 'Object.keys'
      || node.callee.object.arguments.length !== 1
      || node.callee.object.arguments[0]?.type !== 'Identifier'
      || node.callee.object.arguments[0].name !== dataParameter) return;
    const callback = node.arguments[0];
    if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(callback?.type)
      || ![1, 2].includes(callback.params.length)
      || callback.params.some(parameter => parameter.type !== 'Identifier')) return;
    if (callback.params.length === 2) {
      let indexParameterUsed = false;
      walk(callback.body, child => {
        if (child.type === 'Identifier' && child.name === callback.params[1].name) indexParameterUsed = true;
      });
      if (indexParameterUsed) return;
    }
    const keyParameter = callback.params[0].name;
    if (identifierWriteNodes(callback.body, keyParameter, { skipNestedFunctions: false }).length > 0) return;
    if (callback.body?.type !== 'BlockStatement') return;
    const directCallbackExpressions = directExpressionNodes(callback.body);
    const inputBindings = directVariableDeclarators(callback.body).filter(declarator => {
      return declarator.id?.type === 'Identifier'
        && exactMemberCall(declarator.init, 'createElement', 1)
        && memberPath(declarator.init.callee.object) === 'document'
        && literal(declarator.init.arguments[0]) === 'input';
    });
    const stableInputBindings = inputBindings
      .filter(binding => identifierWriteNodes(
        callback.body,
        binding.id.name,
        { skipNestedFunctions: false },
      ).length === 1);
    const inputs = new Set(stableInputBindings.map(binding => binding.id.name));
    if (inputs.size === 0) return;
    const inputState = new Map();
    const allowedInputUses = new Map(stableInputBindings
      .map(binding => [binding.id.name, new Set([binding.id])]));
    const appends = [];
    walk(callback.body, child => {
      if (child.type !== 'CallExpression' || child.optional === true || !directCallbackExpressions.has(child)) return;
      const childReceiver = receiverIdentifier(child);
      const childMethod = memberName(child.callee);
      if (childReceiver && inputs.has(childReceiver) && childMethod === 'setAttribute'
        && child.arguments.length === 2) {
        const state = inputState.get(childReceiver) ?? { types: [], names: [], values: [] };
        const attribute = literal(child.arguments[0]);
        if (attribute === 'type') state.types.push({ value: child.arguments[1], position: child.start });
        if (attribute === 'name') state.names.push({ value: child.arguments[1], position: child.start });
        if (attribute === 'value') state.values.push({ value: child.arguments[1], position: child.start });
        inputState.set(childReceiver, state);
        allowedInputUses.get(childReceiver)?.add(child.callee.object);
      }
      if (childReceiver && formVariables.has(childReceiver)
        && ['append', 'appendChild'].includes(childMethod) && child.arguments.length === 1
        && child.arguments[0]?.type === 'Identifier') {
        appends.push({ form: childReceiver, input: child.arguments[0].name, position: child.start });
        allowedInputUses.get(child.arguments[0].name)?.add(child.arguments[0]);
      }
    }, { skipNestedFunctions: true });
    for (const [input, state] of inputState) {
      const matchingAppends = appends.filter(item => item.input === input);
      let unexpectedUse = false;
      walk(callback.body, node => {
        if (node.type === 'Identifier' && node.name === input
          && !allowedInputUses.get(input)?.has(node)) unexpectedUse = true;
      });
      if (state.types.length !== 1 || String(literal(state.types[0].value)).toLowerCase() !== 'hidden'
        || state.names.length !== 1 || state.names[0].value?.type !== 'Identifier'
        || state.names[0].value.name !== keyParameter
        || state.values.length !== 1
        || !['MemberExpression', 'OptionalMemberExpression'].includes(state.values[0].value?.type)
        || !state.values[0].value.computed
        || state.values[0].value.object?.type !== 'Identifier'
        || state.values[0].value.object.name !== dataParameter
        || state.values[0].value.property?.type !== 'Identifier'
        || state.values[0].value.property.name !== keyParameter
        || matchingAppends.length !== 1
        || unexpectedUse
        || Math.max(state.types[0].position, state.names[0].position, state.values[0].position)
          >= matchingAppends[0].position) continue;
      mappingSinks.push({ form: matchingAppends[0].form, position: node.start });
    }
  }, { skipNestedFunctions: true });
  const candidates = mappingSinks.filter(mapping => {
    const sink = formSinks.get(mapping.form);
    return sink?.actions.length === 1 && sink.methods.length === 1 && sink.submits.length === 1
      && provesReturnFormBinding(callable, mapping.form)
      && !invalidFormMutations.has(mapping.form)
      && !hasAttributeInvalidation(callable.body, mapping.form, new Set(['action', 'method']))
      && !hasIdentifierMemberMutation(callable.body, mapping.form, 'action')
      && !hasIdentifierMemberMutation(callable.body, mapping.form, 'method')
      && sink.actions[0].value?.type === 'Identifier' && sink.actions[0].value.name === actionParameter
      && sink.methods[0].value?.type === 'Identifier' && sink.methods[0].value.name === methodParameter
      && sink.actions[0].position > mapping.position && sink.methods[0].position > mapping.position
      && sink.submits[0] > sink.actions[0].position && sink.submits[0] > sink.methods[0].position;
  });
  return candidates.length === 1;
}

export function compileResponseFormReturnConsumers(source, { producerMethodNames = [] } = {}) {
  let ast;
  try {
    ast = parseJavaScript(source, { sourceType: 'unambiguous', errorRecovery: true });
  } catch {
    return [];
  }
  const exactGlobals = new Set(['document', 'Object', 'URLSearchParams', 'window', 'location']);
  const exactGlobalObjects = new Map([
    ['Object', new Set(['keys'])],
    ['document', new Set(['createElement', 'getElementById'])],
  ]);
  if (ast.errors?.length || hasIdentifierBindingOrWrite(ast.program, exactGlobals)
    || hasGlobalMemberMutation(ast.program, exactGlobals)
    || hasExactGlobalObjectMutation(ast.program, exactGlobalObjects)) return [];
  const producers = new Set(producerMethodNames);
  const aliases = stableThisAliases(ast.program);
  if (hasAliasOfAnyIdentifier(ast.program, aliases)) return [];
  const initializerCandidates = new Map();
  const functionCandidates = new Map();
  const statePropertyWriteCounts = new Map();
  walk(ast.program, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const property = stateProperty(node.left, aliases);
    if (!property) return;
    statePropertyWriteCounts.set(property, (statePropertyWriteCounts.get(property) ?? 0) + 1);
    if (['FunctionExpression', 'ArrowFunctionExpression'].includes(node.right?.type)) {
      const candidates = functionCandidates.get(property) ?? [];
      candidates.push(node.right);
      functionCandidates.set(property, candidates);
    }
    const value = initializer(node.right, aliases);
    const prior = initializerCandidates.get(property);
    if (value && (!prior || node.start < prior.start)) initializerCandidates.set(property, { start: node.start, value });
  });
  const functions = new Map([...functionCandidates]
    .filter(([name, candidates]) => candidates.length === 1 && statePropertyWriteCounts.get(name) === 1)
    .map(([name, candidates]) => [name, candidates[0]]));
  const initializers = new Map([...initializerCandidates]
    .filter(([name]) => statePropertyWriteCounts.get(name) === 1)
    .map(([name, item]) => [name, item.value]));
  const recipes = [];
  walk(ast.program, node => {
    if (!exactMemberCall(node, 'then', 1)) return;
    const producer = node.callee.object;
    const producerName = producer?.type === 'CallExpression' && producer.optional !== true
      && producer.callee?.type === 'MemberExpression' && producer.callee.optional !== true
      && !producer.arguments.some(argument => argument?.type === 'SpreadElement')
      ? memberName(producer.callee) : null;
    if (!producerName || !producers.has(producerName) || producer.arguments.length !== 2) return;
    const first = directQueryState(producer.arguments[0], aliases, initializers);
    const second = directQueryState(producer.arguments[1], aliases, initializers);
    if (!first || !second) return;
    const callback = node.arguments[0];
    if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(callback?.type)) return;
    const roots = responseAliases(callback);
    if (roots.size === 0 || callback.body?.type !== 'BlockStatement') return;
    const directExpressions = directExpressionNodes(callback.body);
    const directDeclarations = new Set(directVariableDeclarators(callback.body));
    const valuePathCandidates = new Map();
    walk(callback.body, child => {
      if (child.type === 'VariableDeclarator' && child.id?.type === 'Identifier'
        && directDeclarations.has(child)) {
        const path = responsePath(child.init, roots);
        if (path) {
          const values = valuePathCandidates.get(child.id.name) ?? [];
          values.push(path);
          valuePathCandidates.set(child.id.name, values);
        }
      }
      if (child.type === 'AssignmentExpression' && directExpressions.has(child)
        && child.left?.type === 'Identifier') {
        const path = responsePath(child.right, roots);
        if (path) {
          const values = valuePathCandidates.get(child.left.name) ?? [];
          values.push(path);
          valuePathCandidates.set(child.left.name, values);
        }
      }
    }, { skipNestedFunctions: true });
    const valuePaths = new Map([...valuePathCandidates]
      .filter(([name, paths]) => paths.length === 1
        && identifierWriteNodes(callback.body, name, { skipNestedFunctions: false }).length === 1)
      .map(([name, paths]) => [name, paths[0]]));
    const continuationCalls = [];
    for (const child of directExpressions) {
      if (child.type !== 'CallExpression' || child.optional === true || child.arguments.length !== 3) continue;
      const functionName = stateProperty(child.callee, aliases);
      const callable = functionName ? functions.get(functionName) : null;
      if (!callable || !functionProvesResponseMapSubmit(callable)) continue;
      const paths = child.arguments.map(argument => argument?.type === 'Identifier' ? valuePaths.get(argument.name) : null);
      if (paths.some(path => !path)) continue;
      continuationCalls.push({
        producerMethodName: producerName,
        method: 'GET',
        queryBindings: [
          { argument: 0, name: first.name },
          { argument: 1, name: second.name },
        ],
        dataPath: paths[0],
        actionPath: paths[1],
        methodPath: paths[2],
      });
    }
    if (continuationCalls.length === 1) recipes.push(continuationCalls[0]);
  });
  return [...new Map(recipes.map(recipe => [JSON.stringify(recipe), recipe])).values()];
}
