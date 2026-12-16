import traverseModule from '@babel/traverse';

import { inspectApplicationSourceReadPredicate } from './application-source-json-chain.mjs';

const traverse = traverseModule.default;
const MAX_AST_NODES = 200_000;
const MAX_FETCH_CALLS = 4_096;
const MAX_DEPTH = 32;
const MAX_FIELDS = 64;
const MAX_ITEMS = 64;
const MAX_ARGUMENT_NAMES = 32;
const MAX_REFERENCE_WORK = 50_000;
const MAX_ANCESTOR_WORK = 100_000;
const MAX_SCOPE_CHECKS = 50_000;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;

const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ApplicationSourceFormalsBudgetError extends Error {
  constructor() {
    super('source formal analysis budget exceeded');
    this.name = 'ApplicationSourceFormalsBudgetError';
    this.code = 'source_formal_analysis_budget_exceeded';
  }
}

function consumeAncestorWork(state) {
  state.ancestorWork += 1;
  if (state.ancestorWork > MAX_ANCESTOR_WORK) throw new ApplicationSourceFormalsBudgetError();
}

function scopedBinding(path, name, state) {
  let bindings = state.scopeBindingCache.get(path.scope);
  if (!bindings) {
    bindings = new Map();
    state.scopeBindingCache.set(path.scope, bindings);
  }
  if (bindings.has(name)) return bindings.get(name);
  state.scopeChecks += 1;
  if (state.scopeChecks > MAX_SCOPE_CHECKS) throw new ApplicationSourceFormalsBudgetError();
  const binding = path.scope.getBinding(name);
  bindings.set(name, binding);
  return binding;
}

function add(result, code) {
  result.unresolvedProofObligations.add(code);
}

function addFormal(result, name) {
  if (!NAME.test(name)) {
    add(result, 'source_formal_name_unsupported');
    return;
  }
  result.argumentNames.add(name);
}

function staticName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function isWithin(path, ancestor, state) {
  for (let current = path; current; current = current.parentPath) {
    consumeAncestorWork(state);
    if (current === ancestor) return true;
  }
  return false;
}

function rootedCarrier(path, state) {
  let current = path;
  while (current.parentPath?.isMemberExpression()
    && current.parentPath.node.object === current.node) {
    consumeAncestorWork(state);
    current = current.parentPath;
  }
  return current;
}

function parameterSafety(binding, fetchPath, result) {
  let perFetch = result.analysisState.safetyCache.get(binding);
  if (!perFetch) {
    perFetch = new WeakMap();
    result.analysisState.safetyCache.set(binding, perFetch);
  }
  const cached = perFetch.get(fetchPath.node);
  if (cached !== undefined) return cached;
  let status = null;
  if (binding.constant !== true || binding.constantViolations.length > 0) {
    status = 'source_formal_parameter_mutable';
    perFetch.set(fetchPath.node, status);
    return status;
  }
  for (const reference of binding.referencePaths) {
    result.analysisState.referenceWork += 1;
    if (result.analysisState.referenceWork > MAX_REFERENCE_WORK) {
      status = 'source_formal_parameter_reference_budget_exceeded';
      break;
    }
    const carrier = rootedCarrier(reference, result.analysisState);
    const parent = carrier.parentPath;
    if (parent?.isAssignmentExpression() && parent.node.left === carrier.node
      || parent?.isUpdateExpression() && parent.node.argument === carrier.node
      || parent?.isUnaryExpression({ operator: 'delete' }) && parent.node.argument === carrier.node) {
      status = 'source_formal_parameter_mutable';
      break;
    }
    // An occurrence outside this exact request can be a mutable alias, an
    // optional call, or an indirect sink we do not model.  Treat all of them
    // as escapes rather than attempting a local data-flow proof here.
    const allowedPredicateReferences = result.analysisState.predicateReferences.get(fetchPath.node);
    if (!isWithin(reference, fetchPath, result.analysisState)
      && !allowedPredicateReferences?.has(reference.node)) {
      status = 'source_formal_parameter_escaped';
      break;
    }
  }
  perFetch.set(fetchPath.node, status);
  return status;
}

function nearestDirectParameter(path, node, fetchPath, result) {
  const binding = scopedBinding(path, node.name, result.analysisState);
  if (!binding) {
    add(result, 'source_formal_identifier_global');
    return null;
  }
  if (binding.kind !== 'param') {
    add(result, 'source_formal_identifier_not_parameter');
    return null;
  }
  const functionPath = path.getFunctionParent();
  if (!functionPath || binding.scope.path !== functionPath) {
    add(result, 'source_formal_parameter_closure');
    return null;
  }
  const direct = functionPath.node.params?.find(parameter => (
    parameter?.type === 'Identifier' && parameter.name === node.name
  ));
  if (!direct || binding.path.node !== direct) {
    add(result, 'source_formal_parameter_pattern_unsupported');
    return null;
  }
  const safety = parameterSafety(binding, fetchPath, result);
  if (safety) {
    add(result, safety);
    return null;
  }
  return node.name;
}

function memberFormal(path, node, fetchPath, result, depth = 0) {
  if (depth > MAX_DEPTH) {
    add(result, 'source_formal_member_depth_exceeded');
    return null;
  }
  if (node.type === 'OptionalMemberExpression') {
    add(result, 'source_formal_member_optional');
    return null;
  }
  if (node.computed) {
    add(result, 'source_formal_member_computed');
    return null;
  }
  const property = staticName(node.property);
  if (!property) {
    add(result, 'source_formal_member_property_unsupported');
    return null;
  }
  if (node.object?.type === 'Identifier') {
    const root = nearestDirectParameter(path.get('object'), node.object, fetchPath, result);
    return root ? `${root}.${property}` : null;
  }
  if (node.object?.type === 'MemberExpression') {
    const prefix = memberFormal(path.get('object'), node.object, fetchPath, result, depth + 1);
    return prefix ? `${prefix}.${property}` : null;
  }
  add(result, 'source_formal_member_root_unsupported');
  return null;
}

function unshadowedJsonStringify(path, node, analysisState) {
  return node?.type === 'CallExpression'
    && node.callee?.type === 'MemberExpression'
    && node.callee.computed === false
    && node.callee.object?.type === 'Identifier'
    && node.callee.object.name === 'JSON'
    && node.callee.property?.type === 'Identifier'
    && node.callee.property.name === 'stringify'
    && scopedBinding(path, 'JSON', analysisState) === undefined
    && node.arguments.length === 1
    && node.arguments[0]?.type !== 'SpreadElement';
}

function inspectExpression(path, fetchPath, result, depth = 0) {
  const node = path?.node;
  if (!node) {
    add(result, 'source_formal_value_missing');
    return;
  }
  if (depth > MAX_DEPTH) {
    add(result, 'source_formal_value_depth_exceeded');
    return;
  }
  if (['StringLiteral', 'NumericLiteral', 'BooleanLiteral', 'NullLiteral'].includes(node.type)) return;
  if (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression', 'AwaitExpression'].includes(node.type)) {
    inspectExpression(path.get(node.type === 'AwaitExpression' ? 'argument' : 'expression'), fetchPath, result, depth + 1);
    return;
  }
  if (node.type === 'Identifier') {
    const formal = nearestDirectParameter(path, node, fetchPath, result);
    if (formal) addFormal(result, formal);
    return;
  }
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const formal = memberFormal(path, node, fetchPath, result);
    if (formal) addFormal(result, formal);
    return;
  }
  if (node.type === 'TemplateLiteral') {
    for (let index = 0; index < node.expressions.length; index += 1) {
      inspectExpression(path.get('expressions')[index], fetchPath, result, depth + 1);
    }
    return;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    inspectExpression(path.get('left'), fetchPath, result, depth + 1);
    inspectExpression(path.get('right'), fetchPath, result, depth + 1);
    return;
  }
  if (node.type === 'ObjectExpression') {
    if (node.properties.length > MAX_FIELDS) {
      add(result, 'source_formal_object_field_budget_exceeded');
      return;
    }
    for (let index = 0; index < node.properties.length; index += 1) {
      const property = node.properties[index];
      if (property.type !== 'ObjectProperty' || property.computed || property.method) {
        add(result, 'source_formal_object_property_unsupported');
        continue;
      }
      inspectExpression(path.get('properties')[index].get('value'), fetchPath, result, depth + 1);
    }
    return;
  }
  if (node.type === 'ArrayExpression') {
    if (node.elements.length > MAX_ITEMS) {
      add(result, 'source_formal_array_item_budget_exceeded');
      return;
    }
    for (let index = 0; index < node.elements.length; index += 1) {
      const item = node.elements[index];
      if (!item || item.type === 'SpreadElement') {
        add(result, 'source_formal_array_item_unsupported');
        continue;
      }
      inspectExpression(path.get('elements')[index], fetchPath, result, depth + 1);
    }
    return;
  }
  if (node.type === 'CallExpression') {
    if (!unshadowedJsonStringify(path, node, result.analysisState)) {
      add(result, node.callee?.object?.name === 'JSON'
        && node.callee?.property?.name === 'stringify'
        ? 'source_formal_json_stringify_shadowed_or_invalid' : 'source_formal_call_unsupported');
      return;
    }
    inspectExpression(path.get('arguments')[0], fetchPath, result, depth + 1);
    return;
  }
  add(result, `source_formal_${String(node.type).replace(/[A-Z]/gu, letter => `_${letter.toLowerCase()}`).replace(/^_/u, '')}_unsupported`);
}

function nativeFetch(path, analysisState) {
  const node = path.node;
  return node.callee?.type === 'Identifier'
    && node.callee.name === 'fetch'
    && scopedBinding(path, 'fetch', analysisState) === undefined
    && Number.isInteger(node.start);
}

function inspectFetch(path, analysisState) {
  const node = path.node;
  const result = {
    argumentNames: new Set(),
    unresolvedProofObligations: new Set(),
    analysisState,
  };
  // The Boolean source verifier is a separate, finite syntax pass.  Register
  // only its exact RHS reference nodes before checking request-formal safety;
  // every other out-of-Fetch use remains an escape.
  const predicate = inspectApplicationSourceReadPredicate(path);
  if (predicate) analysisState.predicateReferences.set(path.node, predicate.predicateReferenceNodes);
  if (node.arguments.length === 0 || node.arguments.length > 2 || node.arguments.some(argument => argument?.type === 'SpreadElement')) {
    add(result, 'source_formal_fetch_argument_shape_unsupported');
  } else {
    inspectExpression(path.get('arguments')[0], path, result);
    if (node.arguments[1]) {
      const init = node.arguments[1];
      if (init.type !== 'ObjectExpression') {
        add(result, 'source_formal_fetch_init_unsupported');
      } else {
        for (let index = 0; index < init.properties.length; index += 1) {
          const property = init.properties[index];
          if (property.type !== 'ObjectProperty' || property.computed || property.method) {
            add(result, 'source_formal_fetch_init_property_unsupported');
            continue;
          }
          const name = staticName(property.key);
          if (!name || !['body', 'headers', 'method'].includes(name)) {
            if (!name) add(result, 'source_formal_fetch_init_key_unsupported');
            continue;
          }
          if (name === 'method' && property.value?.type !== 'StringLiteral') {
            add(result, 'source_formal_fetch_method_dynamic');
            continue;
          }
          if (name === 'body' || name === 'headers') {
            inspectExpression(path.get('arguments')[1].get('properties')[index].get('value'), path, result);
          }
        }
      }
    }
  }
  let requestArgumentBudgetExceeded = false;
  if (result.argumentNames.size > MAX_ARGUMENT_NAMES) {
    // Do not emit a partial contract that a structured caller could mistake
    // for a closed subset of this request's source formals.
    result.argumentNames.clear();
    add(result, 'source_formal_argument_budget_exceeded');
    requestArgumentBudgetExceeded = true;
  }
  const argumentNames = [...result.argumentNames].sort(compare);
  if (!predicate || requestArgumentBudgetExceeded) return {
    argumentNames,
    unresolvedProofObligations: [...result.unresolvedProofObligations].sort(compare),
  };
  const predicateSafety = new Set();
  for (const clause of predicate.clauses) {
    const safety = parameterSafety(clause.binding, path, result);
    if (safety) predicateSafety.add(safety);
  }
  for (const code of predicateSafety) add(result, code);
  const predicateArgumentNames = predicate.predicateArgumentNames;
  const allArgumentNames = [...new Set([...argumentNames, ...predicateArgumentNames])].sort(compare);
  if (allArgumentNames.length > MAX_ARGUMENT_NAMES) {
    add(result, 'source_formal_argument_budget_exceeded');
    return {
      argumentNames,
      unresolvedProofObligations: [...result.unresolvedProofObligations].sort(compare),
    };
  }
  // Preserve the legacy request-only field.  These optional fields are emitted
  // only for an exact, unmodified predicate; callers can then distinguish the
  // source request contract from selection-only verifier inputs.
  if (predicateSafety.size === 0 && result.unresolvedProofObligations.size === 0) {
    return {
      argumentNames,
      requestArgumentNames: argumentNames,
      predicateArgumentNames,
      unresolvedProofObligations: [...result.unresolvedProofObligations].sort(compare),
    };
  }
  return {
    argumentNames,
    unresolvedProofObligations: [...result.unresolvedProofObligations].sort(compare),
  };
}

// Pure source analysis only.  The returned names are source-level formals, not
// caller values, execution authority, or a transport proof.
export function analyzeApplicationSourceFormals({ ast } = {}) {
  if (!ast || typeof ast !== 'object') throw new TypeError('source formal analysis requires a parsed AST');
  const output = new Map();
  let nodes = 0;
  let fetches = 0;
  const analysisState = {
    safetyCache: new WeakMap(),
    scopeBindingCache: new WeakMap(),
    referenceWork: 0,
    ancestorWork: 0,
    scopeChecks: 0,
    predicateReferences: new WeakMap(),
  };
  traverse(ast, {
    enter(path) {
      nodes += 1;
      if (nodes > MAX_AST_NODES) throw new ApplicationSourceFormalsBudgetError();
    },
    CallExpression(path) {
      if (!nativeFetch(path, analysisState)) return;
      fetches += 1;
      if (fetches > MAX_FETCH_CALLS) throw new ApplicationSourceFormalsBudgetError();
      output.set(path.node.start, inspectFetch(path, analysisState));
    },
  });
  return output;
}
