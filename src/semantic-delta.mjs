import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

import { parse } from '@babel/parser';

const MAX_AST_NODES = 100_000;
const MAX_CALL_DEPTH = 32;
const MAX_REQUESTS_PER_ROOT = 32;
const MIN_SELECTION_SCORE = 3;
const MIN_SELECTION_MARGIN = 2;

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

function staticName(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberName(node) {
  if (!node || node.type !== 'MemberExpression') return null;
  if (!node.computed) return staticName(node.property);
  if (node.property.type === 'StringLiteral' || node.property.type === 'NumericLiteral') return String(node.property.value);
  return null;
}

function walk(node, visit, state = { count: 0 }) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') {
    state.count += 1;
    if (state.count > MAX_AST_NODES) throw new Error(`semantic AST exceeds ${MAX_AST_NODES} nodes`);
    visit(node);
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'extra') continue;
    if (Array.isArray(value)) for (const child of value) walk(child, visit, state);
    else if (value && typeof value === 'object') walk(value, visit, state);
  }
}

function occurrenceOffsets(haystack, needle) {
  const offsets = [];
  if (needle.length === 0) return offsets;
  for (let offset = 0; offset <= haystack.length - needle.length;) {
    const found = haystack.indexOf(needle, offset);
    if (found < 0) break;
    offsets.push(found);
    offset = found + Math.max(1, needle.length);
  }
  return offsets;
}

function makeAnchor(module, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) return null;
  const sourceUtf8 = module.source.slice(node.start, node.end);
  if (!sourceUtf8 || module.originalRanges.length !== 1) return null;
  const [rangeStart, rangeEnd] = module.originalRanges[0];
  if (!Number.isInteger(rangeStart) || !Number.isInteger(rangeEnd) || rangeStart < 0 || rangeEnd <= rangeStart) return null;
  const normalizedMatches = occurrenceOffsets(module.source, sourceUtf8);
  const normalizedOrdinal = normalizedMatches.findIndex(offset => offset === node.start);
  const originalSlice = module.bundleBytes.subarray(rangeStart, rangeEnd);
  const needle = Buffer.from(sourceUtf8, 'utf8');
  const originalMatches = occurrenceOffsets(originalSlice, needle);
  let relative = null;
  let method = null;
  if (originalMatches.length === 1) {
    relative = originalMatches[0];
    method = 'unique_utf8_subsequence_within_recovered_module_range';
  } else if (normalizedOrdinal >= 0 && normalizedMatches.length === originalMatches.length && originalMatches[normalizedOrdinal] !== undefined) {
    relative = originalMatches[normalizedOrdinal];
    method = 'order_preserving_utf8_subsequence_ordinal_within_recovered_module_range';
  }
  if (relative === null) {
    return {
      status: 'ambiguous',
      role,
      normalizedModule: module.file,
      normalizedStart: node.start,
      normalizedEnd: node.end,
      sourceUtf8,
      candidateCount: originalMatches.length,
    };
  }
  const byteStart = rangeStart + relative;
  const byteEnd = byteStart + needle.length;
  const exactBytes = module.bundleBytes.subarray(byteStart, byteEnd);
  return {
    status: 'exact',
    role,
    normalizedModule: module.file,
    normalizedStart: node.start,
    normalizedEnd: node.end,
    byteStart,
    byteEnd,
    sourceUtf8,
    sha256: sha256(exactBytes),
    method,
  };
}

function withEvidence(value, evidence) {
  return { ...value, evidence: evidence.filter(Boolean) };
}

const unknown = (reason, evidence = []) => withEvidence({ kind: 'opaque', reason }, evidence);

function mergeEvidence(...values) {
  const result = [];
  const seen = new Set();
  for (const value of values.flat(Infinity)) {
    for (const item of value?.evidence ?? (value?.status ? [value] : [])) {
      const key = `${item.normalizedModule}:${item.normalizedStart}:${item.normalizedEnd}:${item.role}`;
      if (!seen.has(key)) {
        seen.add(key);
        result.push(item);
      }
    }
  }
  return result;
}

function parseModule(file, source, provenance, bundleBytes) {
  const ast = parse(source, {
    sourceType: 'unambiguous',
    allowAwaitOutsideFunction: false,
    plugins: ['jsx', 'typescript', 'dynamicImport', 'topLevelAwait'],
  });
  walk(ast, () => {});
  const module = {
    file,
    source,
    ast,
    bundleBytes,
    originalRanges: provenance?.ranges ?? [],
    imports: new Map(),
    exports: new Map(),
  };
  function recordExport(expression) {
    if (expression?.type === 'SequenceExpression') {
      for (const nested of expression.expressions) recordExport(nested);
      return;
    }
    if (expression?.type !== 'AssignmentExpression' || expression.operator !== '=' || expression.left.type !== 'MemberExpression') return;
    const object = expression.left.object;
    const name = memberName(expression.left);
    if (object.type === 'Identifier' && object.name === 'exports' && name && ['ArrowFunctionExpression', 'FunctionExpression'].includes(expression.right.type)) {
      module.exports.set(name, expression.right);
    }
  }
  for (const statement of ast.program.body) {
    if (statement.type === 'VariableDeclaration') {
      for (const declaration of statement.declarations) {
        if (declaration.id.type !== 'Identifier' || declaration.init?.type !== 'CallExpression') continue;
        const callee = declaration.init.callee;
        const argument = declaration.init.arguments[0];
        if (callee.type === 'Identifier' && callee.name === 'require' && argument?.type === 'StringLiteral') {
          module.imports.set(declaration.id.name, argument.value.replace(/^\.\//u, ''));
        }
      }
    }
    if (statement.type === 'ExpressionStatement') recordExport(statement.expression);
  }
  return module;
}

function formatPath(parts) {
  let result = '';
  for (const part of parts) {
    if (part === '[]') result += '[]';
    else result += result ? `.${part}` : part;
  }
  return result;
}

function flattenConcat(parts) {
  const result = [];
  for (const part of parts) {
    if (part.kind === 'concat') result.push(...part.parts);
    else result.push(part);
  }
  return result;
}

function valueHasOpaque(value, seen = new Set()) {
  if (!value || seen.has(value)) return false;
  seen.add(value);
  if (value.kind === 'opaque') return true;
  if (value instanceof Map) return [...value.values()].some(item => valueHasOpaque(item, seen));
  for (const child of Object.values(value)) {
    if (Array.isArray(child) && child.some(item => valueHasOpaque(item, seen))) return true;
    if (child && typeof child === 'object' && valueHasOpaque(child, seen)) return true;
  }
  return false;
}

function renderTemplate(value) {
  if (!value) return '{opaque}';
  if (value.kind === 'literal') return typeof value.value === 'string' ? value.value : String(value.value);
  if (value.kind === 'argument') return `{argument:${value.index}}`;
  if (value.kind === 'concat') return value.parts.map(renderTemplate).join('');
  if (value.kind === 'encode') {
    if (value.input.kind === 'argument') return `{argument:${value.input.index}|${value.codec}}`;
    return `{encode:${value.codec}:${renderTemplate(value.input)}}`;
  }
  if (value.kind === 'response') return `{response:${value.requestId}:${formatPath(value.path)}}`;
  return '{opaque}';
}

function normalizedSelection(value) {
  const predicate = value?.selection?.predicate;
  if (!predicate || predicate.kind !== 'compare') return null;
  const pairs = [[predicate.left, predicate.right], [predicate.right, predicate.left]];
  for (const [field, expected] of pairs) {
    if (field?.kind !== 'element_member' || expected?.kind !== 'argument') continue;
    return {
      path: formatPath([...field.source.path, '[]', field.property]),
      comparator: predicate.operator,
      argumentIndex: expected.index,
    };
  }
  return null;
}

function responseDependencies(...roots) {
  const found = new Map();
  const seen = new Set();
  function visit(value) {
    if (!value || typeof value !== 'object' || seen.has(value)) return;
    seen.add(value);
    if (value instanceof Map) {
      for (const nested of value.values()) visit(nested);
      return;
    }
    if (value.kind === 'response') {
      const item = {
        from: value.requestId,
        path: formatPath(value.path),
        ...(normalizedSelection(value) ? { selection: normalizedSelection(value) } : {}),
      };
      found.set(JSON.stringify(item), item);
    }
    for (const child of Object.values(value)) {
      if (Array.isArray(child)) for (const nested of child) visit(nested);
      else visit(child);
    }
  }
  for (const root of roots) visit(root);
  return [...found.values()].sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
}

function objectFields(value) {
  return value?.kind === 'object' ? value.fields : new Map();
}

function serializeValue(value) {
  if (!value) return null;
  if (value.kind === 'literal') return { kind: 'literal', value: value.value };
  if (value.kind === 'argument') return { kind: 'argument', index: value.index, name: value.name };
  if (value.kind === 'concat') return { kind: 'concat', parts: value.parts.map(serializeValue) };
  if (value.kind === 'encode') return { kind: 'encode', codec: value.codec, input: serializeValue(value.input) };
  if (value.kind === 'response') return {
    kind: 'response',
    requestId: value.requestId,
    path: [...value.path],
    selection: normalizedSelection(value),
  };
  if (value.kind === 'object') return {
    kind: 'object',
    fields: [...value.fields.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, field]) => ({ key, value: serializeValue(field.value) })),
  };
  if (value.kind === 'array') return { kind: 'array', items: value.items.map(serializeValue) };
  if (value.kind === 'json') return { kind: 'json', value: serializeValue(value.value) };
  if (value.kind === 'compare') return {
    kind: 'compare',
    operator: value.operator,
    left: serializeValue(value.left),
    right: serializeValue(value.right),
  };
  if (value.kind === 'logical') return {
    kind: 'logical',
    operator: value.operator,
    left: serializeValue(value.left),
    right: serializeValue(value.right),
  };
  return { kind: 'opaque', reason: value.reason ?? `unsupported_${value.kind}` };
}

function requestFact(raw) {
  const options = objectFields(raw.options);
  const methodValue = options.get('method')?.value;
  const method = methodValue?.kind === 'literal' && typeof methodValue.value === 'string' ? methodValue.value.toUpperCase() : null;
  const bodyValue = options.get('body')?.value ?? null;
  const decodedBody = bodyValue?.kind === 'json' ? bodyValue.value : bodyValue;
  const headersValue = options.get('headers')?.value ?? null;
  const body = objectFields(decodedBody);
  const booleanFacts = {};
  for (const [key, field] of [...body.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    if (field.value.kind === 'literal' && typeof field.value.value === 'boolean') booleanFacts[key] = field.value.value;
  }
  return {
    id: raw.id,
    method,
    urlTemplate: renderTemplate(raw.url),
    urlValue: serializeValue(raw.url),
    headersValue: serializeValue(headersValue),
    bodyValue: serializeValue(decodedBody),
    bodyEncoding: bodyValue?.kind === 'json' ? 'json' : bodyValue ? 'unknown' : null,
    bodyFields: [...body.keys()].sort(),
    booleanFacts,
    responseDependencies: responseDependencies(raw.url, decodedBody),
    complete: Boolean(method) && !valueHasOpaque(raw.url) && !valueHasOpaque(decodedBody),
    _values: [raw.url, raw.options],
  };
}

function sourceWords(text) {
  const expanded = String(text).replace(/([a-z0-9])([A-Z])/gu, '$1 $2').toLowerCase();
  return expanded.split(/[^a-z0-9]+/u).filter(Boolean).map(word => {
    if (word.length > 4 && word.endsWith('ies')) return `${word.slice(0, -3)}y`;
    if (word.length > 3 && word.endsWith('s') && !word.endsWith('ss')) return word.slice(0, -1);
    return word;
  });
}

const ignoredIntentWords = new Set(['a', 'an', 'and', 'by', 'find', 'in', 'its', 'make', 'named', 'of', 'the', 'to', 'with']);

function intentTokens(intent) {
  return [...new Set(sourceWords(intent).filter(word => !ignoredIntentWords.has(word)))].sort();
}

function addWeight(weights, text, amount) {
  for (const word of sourceWords(text)) {
    if (word === 'api' || word === 'svc' || word === 'id' || /^\d+$/u.test(word)) continue;
    weights.set(word, (weights.get(word) ?? 0) + amount);
  }
}

function collectLiteralStrings(value, output = []) {
  if (!value || typeof value !== 'object') return output;
  if (value.kind === 'literal' && typeof value.value === 'string') output.push(value.value);
  if (value.kind === 'concat') for (const part of value.parts) collectLiteralStrings(part, output);
  if (value.kind === 'encode') collectLiteralStrings(value.input, output);
  return output;
}

function scoreCandidate(requests, tokens) {
  const weights = new Map();
  for (const request of requests) {
    for (const literal of collectLiteralStrings(request._raw.url)) addWeight(weights, literal, 2);
    for (const key of request.bodyFields) addWeight(weights, key, 1);
    for (const dependency of request.responseDependencies) {
      addWeight(weights, dependency.path, 1);
      if (dependency.selection) addWeight(weights, dependency.selection.path, 2);
    }
    for (const [key, value] of Object.entries(request.booleanFacts)) {
      for (const word of sourceWords(key)) weights.set(word, (weights.get(word) ?? 0) + (value ? 3 : -2));
    }
  }
  const matches = tokens.filter(token => (weights.get(token) ?? 0) !== 0)
    .map(token => ({ token, weight: weights.get(token) }))
    .sort((left, right) => left.token.localeCompare(right.token));
  return { score: matches.reduce((total, item) => total + item.weight, 0), matches };
}

function collectPublicResponses(value, output = []) {
  if (!value || typeof value !== 'object') return output;
  if (value.kind === 'response') output.push(value);
  for (const child of Object.values(value)) {
    if (Array.isArray(child)) for (const nested of child) collectPublicResponses(nested, output);
    else collectPublicResponses(child, output);
  }
  return output;
}

function collectComparisons(value, output = []) {
  if (!value || typeof value !== 'object') return output;
  if (value.kind === 'compare') output.push(value);
  for (const child of Object.values(value)) {
    if (Array.isArray(child)) for (const nested of child) collectComparisons(nested, output);
    else collectComparisons(child, output);
  }
  return output;
}

function publicPath(value) {
  return value?.kind === 'response' ? formatPath(value.path) : null;
}

function synthesizeVerifier(requests, resultValue) {
  const requestOrder = new Map(requests.map((request, index) => [request.id, index]));
  const mutationRequestIds = requests
    .filter(request => !['GET', 'HEAD'].includes(request.method) || request.bodyValue !== null)
    .map(request => request.id);
  const responses = collectPublicResponses(resultValue);
  const responseRequestIds = [...new Set(responses.map(value => value.requestId))].sort();
  const lastMutationIndex = Math.max(-1, ...mutationRequestIds.map(id => requestOrder.get(id) ?? -1));
  const postMutationResponseIds = responseRequestIds.filter(id => (requestOrder.get(id) ?? -1) > lastMutationIndex);
  const independentOfMutationResponse = postMutationResponseIds.length > 0
    && responseRequestIds.every(id => !mutationRequestIds.includes(id));
  const identityBindings = [];
  const stateAssertions = [];
  for (const comparison of collectComparisons(resultValue)) {
    const pairs = [[comparison.left, comparison.right], [comparison.right, comparison.left]];
    for (const [observed, expected] of pairs) {
      if (observed?.kind === 'response' && expected?.kind === 'response'
        && observed.requestId !== expected.requestId
        && (requestOrder.get(observed.requestId) ?? -1) > lastMutationIndex
        && (requestOrder.get(observed.requestId) ?? -1) > (requestOrder.get(expected.requestId) ?? -1)
        && publicPath(observed)?.toLowerCase().endsWith('id')
        && publicPath(expected)?.toLowerCase().endsWith('id')) {
        identityBindings.push({
          comparator: comparison.operator,
          observed: { requestId: observed.requestId, path: publicPath(observed) },
          expected: { requestId: expected.requestId, path: publicPath(expected), selection: expected.selection },
        });
      }
      if (observed?.kind === 'response' && expected?.kind === 'literal' && typeof expected.value === 'string'
        && (requestOrder.get(observed.requestId) ?? -1) > lastMutationIndex) {
        stateAssertions.push({
          comparator: comparison.operator,
          requestId: observed.requestId,
          path: publicPath(observed),
          literal: expected.value,
        });
      }
    }
  }
  const fullyBound = independentOfMutationResponse && identityBindings.length > 0 && stateAssertions.length > 0;
  return {
    status: fullyBound ? 'candidate' : responseRequestIds.some(id => mutationRequestIds.includes(id)) ? 'self_attestation_only' : 'unavailable',
    mutationRequestIds,
    responseRequestIds,
    postMutationResponseIds,
    independentOfMutationResponse,
    identityBindings,
    stateAssertions,
    authority: 'none_static_candidate_only',
  };
}

function synthesizeEffectModel(requests) {
  const syntacticMutationCandidates = requests
    .filter(request => !['GET', 'HEAD'].includes(request.method) || request.bodyValue !== null)
    .map(request => request.id);
  return {
    classification: syntacticMutationCandidates.length > 0 ? 'candidate_mutation' : 'unknown',
    syntacticMutationCandidates,
    methodIsAuthority: false,
    observedStateDelta: null,
    productionAuthority: false,
  };
}

function memberValue(object, property, evidence) {
  if (object.kind === 'object') return object.fields.get(property)?.value ?? unknown('object_property_missing', evidence);
  if (object.kind === 'response') return withEvidence({ ...object, path: [...object.path, property] }, mergeEvidence(object, evidence));
  if (object.kind === 'selection') {
    return withEvidence({
      kind: 'response',
      requestId: object.source.requestId,
      path: [...object.source.path, '[]', property],
      selection: object,
    }, mergeEvidence(object, evidence));
  }
  if (object.kind === 'element') return withEvidence({ kind: 'element_member', source: object.source, property }, mergeEvidence(object, evidence));
  return unknown('member_base_unresolved', mergeEvidence(object, evidence));
}

function createEvaluator(modules) {
  function evaluateFunction(module, fn, args, context, depth) {
    if (depth > MAX_CALL_DEPTH) return unknown('call_depth_exceeded');
    const env = new Map();
    for (let index = 0; index < fn.params.length; index += 1) {
      const parameter = fn.params[index];
      if (parameter.type === 'Identifier') env.set(parameter.name, args[index] ?? unknown('argument_missing'));
    }
    const local = { module, env, context, depth };
    if (fn.body.type === 'BlockStatement') return evaluateStatements(fn.body.body, local);
    return evaluateExpression(fn.body, local);
  }

  function evaluateStatements(statements, local) {
    for (const statement of statements) {
      if (statement.type === 'VariableDeclaration') {
        for (const declaration of statement.declarations) {
          if (declaration.id.type === 'Identifier') local.env.set(declaration.id.name, evaluateExpression(declaration.init, local));
        }
      } else if (statement.type === 'ReturnStatement') {
        return evaluateExpression(statement.argument, local);
      } else if (statement.type === 'ExpressionStatement') {
        evaluateExpression(statement.expression, local);
      } else if (statement.type === 'BlockStatement') {
        const value = evaluateStatements(statement.body, local);
        if (value) return value;
      }
    }
    return unknown('function_has_no_supported_return');
  }

  function evaluateClosure(closure, args, local) {
    const nested = { ...local, env: new Map(closure.env) };
    for (let index = 0; index < closure.node.params.length; index += 1) {
      const parameter = closure.node.params[index];
      if (parameter.type === 'Identifier') nested.env.set(parameter.name, args[index] ?? unknown('callback_argument_missing'));
    }
    if (closure.node.body.type === 'BlockStatement') return evaluateStatements(closure.node.body.body, nested);
    return evaluateExpression(closure.node.body, nested);
  }

  function evaluateCall(node, local) {
    const args = node.arguments.map(argument => argument?.type === 'SpreadElement' ? unknown('spread_argument') : evaluateExpression(argument, local));
    if (node.callee.type === 'Identifier') {
      const name = node.callee.name;
      const anchor = makeAnchor(local.module, node.callee, 'standard-call');
      if (name === 'encodeURIComponent' || name === 'encodeURI') return withEvidence({ kind: 'encode', codec: name, input: args[0] ?? unknown('encoder_argument_missing') }, mergeEvidence(args[0], anchor));
      if (name === 'fetch') {
        if (local.context.requests.length >= MAX_REQUESTS_PER_ROOT) return unknown('request_budget_exceeded', [anchor]);
        const id = `request-${local.context.requests.length + 1}`;
        const raw = { id, url: args[0] ?? unknown('fetch_url_missing'), options: args[1] ?? withEvidence({ kind: 'object', fields: new Map() }, []) };
        local.context.requests.push(raw);
        return withEvidence({ kind: 'response', requestId: id, path: [], selection: null }, mergeEvidence(raw.url, raw.options, anchor));
      }
    }
    if (node.callee.type === 'MemberExpression') {
      const property = memberName(node.callee);
      if (node.callee.object.type === 'Identifier' && node.callee.object.name === 'JSON' && property === 'stringify') {
        return withEvidence({ kind: 'json', value: args[0] ?? unknown('json_argument_missing') }, mergeEvidence(args[0]));
      }
      if (node.callee.object.type === 'Identifier' && property) {
        const importedFile = local.module.imports.get(node.callee.object.name);
        const importedModule = modules.get(importedFile);
        const importedFunction = importedModule?.exports.get(property);
        if (importedFunction) return evaluateFunction(importedModule, importedFunction, args, local.context, local.depth + 1);
      }
      const object = evaluateExpression(node.callee.object, local);
      if (property === 'find' && object.kind === 'response' && args[0]?.kind === 'closure') {
        const element = withEvidence({ kind: 'element', source: object }, mergeEvidence(object));
        const predicate = evaluateClosure(args[0], [element], local);
        return withEvidence({ kind: 'selection', source: object, predicate }, mergeEvidence(object, predicate));
      }
      if (property === 'then' && object.kind === 'response') return object;
      if (property === 'json' && object.kind === 'response') return object;
      return unknown('member_call_unresolved', mergeEvidence(object, args));
    }
    return unknown('call_target_unresolved', mergeEvidence(args));
  }

  function evaluateExpression(node, local) {
    if (!node) return unknown('expression_missing');
    if (node.type === 'StringLiteral' || node.type === 'NumericLiteral' || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
      return withEvidence({ kind: 'literal', value: node.type === 'NullLiteral' ? null : node.value }, [makeAnchor(local.module, node, 'literal')]);
    }
    if (node.type === 'Identifier') return local.env.get(node.name) ?? unknown('identifier_unresolved', [makeAnchor(local.module, node, 'identifier')]);
    if (node.type === 'AwaitExpression') return evaluateExpression(node.argument, local);
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') return evaluateCall(node, local);
    if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const property = memberName(node);
      const anchor = makeAnchor(local.module, node, 'member');
      if (!property) return unknown('computed_member_unresolved', [anchor]);
      return memberValue(evaluateExpression(node.object, local), property, [anchor]);
    }
    if (node.type === 'LogicalExpression') {
      const left = evaluateExpression(node.left, local);
      const right = evaluateExpression(node.right, local);
      return withEvidence({ kind: 'logical', operator: node.operator, left, right }, mergeEvidence(left, right));
    }
    if (node.type === 'BinaryExpression') {
      const left = evaluateExpression(node.left, local);
      const right = evaluateExpression(node.right, local);
      if (node.operator === '+') return withEvidence({ kind: 'concat', parts: flattenConcat([left, right]) }, mergeEvidence(left, right));
      if (['===', '==', '!==', '!='].includes(node.operator)) return withEvidence({ kind: 'compare', operator: node.operator, left, right }, mergeEvidence(left, right));
      return unknown('binary_operator_unresolved', mergeEvidence(left, right));
    }
    if (node.type === 'UnaryExpression' && node.operator === '!') {
      const argument = evaluateExpression(node.argument, local);
      const anchor = makeAnchor(local.module, node, 'boolean-polarity');
      if (argument.kind === 'literal') return withEvidence({ kind: 'literal', value: !argument.value }, mergeEvidence(anchor));
      return unknown('unary_value_unresolved', mergeEvidence(argument, anchor));
    }
    if (node.type === 'ObjectExpression') {
      const fields = new Map();
      for (const property of node.properties) {
        if (property.type !== 'ObjectProperty' || property.computed) continue;
        const key = staticName(property.key);
        if (!key) continue;
        fields.set(key, {
          value: evaluateExpression(property.value, local),
          keyEvidence: makeAnchor(local.module, property.key, 'object-key'),
        });
      }
      return withEvidence({ kind: 'object', fields }, mergeEvidence([...fields.values()].map(field => [field.value, field.keyEvidence])));
    }
    if (node.type === 'ArrayExpression') return withEvidence({ kind: 'array', items: node.elements.map(item => evaluateExpression(item, local)) }, []);
    if (node.type === 'ArrowFunctionExpression' || node.type === 'FunctionExpression') return { kind: 'closure', node, env: new Map(local.env), evidence: [] };
    if (node.type === 'ConditionalExpression') return unknown('conditional_requires_path_split', mergeEvidence(evaluateExpression(node.test, local), evaluateExpression(node.consequent, local), evaluateExpression(node.alternate, local)));
    if (node.type === 'SequenceExpression') return node.expressions.reduce((_, expression) => evaluateExpression(expression, local), unknown('empty_sequence'));
    if (node.type === 'TSAsExpression' || node.type === 'TSTypeAssertion' || node.type === 'ParenthesizedExpression') return evaluateExpression(node.expression, local);
    if (node.type === 'TemplateLiteral') {
      const parts = [];
      for (let index = 0; index < node.quasis.length; index += 1) {
        const quasi = node.quasis[index];
        if (quasi.value.cooked) parts.push(withEvidence({ kind: 'literal', value: quasi.value.cooked }, [makeAnchor(local.module, quasi, 'template-literal')]));
        if (node.expressions[index]) parts.push(evaluateExpression(node.expressions[index], local));
      }
      return withEvidence({ kind: 'concat', parts: flattenConcat(parts) }, mergeEvidence(parts));
    }
    if (node.type === 'CallExpression') return evaluateCall(node, local);
    if (node.type === 'NewExpression') return unknown('constructor_not_executed', [makeAnchor(local.module, node.callee, 'constructor')]);
    return unknown(`unsupported_${node.type}`);
  }

  return { evaluateFunction };
}

function collectCandidateEvidence(rawRequests) {
  const anchors = mergeEvidence(rawRequests.map(request => [request.url, request.options]));
  return anchors.sort((left, right) => (left.byteStart ?? Number.MAX_SAFE_INTEGER) - (right.byteStart ?? Number.MAX_SAFE_INTEGER)
    || left.normalizedModule.localeCompare(right.normalizedModule)
    || left.normalizedStart - right.normalizedStart
    || left.role.localeCompare(right.role));
}

function publicRequest(request) {
  const { _values, _raw, ...publicFields } = request;
  return publicFields;
}

export async function recoverSemanticDelta({ unpackedRoot, moduleFiles, provenance, bundleBytes, intent }) {
  const modules = new Map();
  for (const file of moduleFiles) {
    const source = await readFile(path.join(unpackedRoot, file), 'utf8');
    modules.set(file, parseModule(file, source, provenance.modules?.[file], bundleBytes));
  }
  const evaluator = createEvaluator(modules);
  const tokens = intentTokens(intent);
  const candidates = [];
  for (const module of [...modules.values()].sort((left, right) => left.file.localeCompare(right.file))) {
    for (const [exportName, fn] of [...module.exports.entries()].sort(([left], [right]) => left.localeCompare(right))) {
      const context = { requests: [] };
      const args = fn.params.map((parameter, index) => withEvidence({
        kind: 'argument',
        index,
        name: parameter.type === 'Identifier' ? parameter.name : `arg${index}`,
      }, []));
      const resultValue = evaluator.evaluateFunction(module, fn, args, context, 0);
      const requests = context.requests.map(raw => ({ ...requestFact(raw), _raw: raw }));
      const score = scoreCandidate(requests, tokens);
      const primitiveEvidence = collectCandidateEvidence(context.requests);
      const exactPrimitives = primitiveEvidence.filter(item => item.status === 'exact').length;
      const ambiguousPrimitives = primitiveEvidence.length - exactPrimitives;
      const publicResultValue = serializeValue(resultValue);
      const publicRequests = requests.map(publicRequest);
      candidates.push({
        id: `${module.file}#${exportName}`,
        module: module.file,
        export: exportName,
        argumentCount: fn.params.length,
        requests: publicRequests,
        resultValue: publicResultValue,
        effectModel: synthesizeEffectModel(publicRequests),
        verifierPlan: synthesizeVerifier(publicRequests, publicResultValue),
        intentScore: score.score,
        intentMatches: score.matches,
        complete: requests.length > 0 && requests.every(request => request.complete) && ambiguousPrimitives === 0,
        primitiveEvidence,
        evidenceCoverage: {
          emittedPrimitives: primitiveEvidence.length,
          exactPrimitives,
          ambiguousPrimitives,
        },
      });
    }
  }
  const ranked = [...candidates]
    .filter(candidate => candidate.complete)
    .sort((left, right) => right.intentScore - left.intentScore || left.id.localeCompare(right.id));
  const first = ranked[0] ?? null;
  const second = ranked[1] ?? null;
  const margin = first ? first.intentScore - (second?.intentScore ?? 0) : 0;
  const selected = first && first.intentScore >= MIN_SELECTION_SCORE && margin >= MIN_SELECTION_MARGIN;
  return {
    schema: 'uwc-semantic-delta.v1',
    intent: { text: intent, tokens },
    candidates,
    selection: selected ? {
      status: 'selected',
      candidateId: first.id,
      score: first.intentScore,
      margin,
      basis: 'weighted lexical agreement with request literals, response projections, body keys, and evidenced boolean polarity',
    } : {
      status: 'ambiguous',
      candidateId: null,
      score: first?.intentScore ?? 0,
      margin,
      tiedCandidateIds: ranked.filter(candidate => candidate.intentScore === first?.intentScore).map(candidate => candidate.id),
      basis: 'insufficient unique semantic evidence',
    },
    limits: {
      astNodesPerModule: MAX_AST_NODES,
      callDepth: MAX_CALL_DEPTH,
      requestsPerRoot: MAX_REQUESTS_PER_ROOT,
      minimumSelectionScore: MIN_SELECTION_SCORE,
      minimumSelectionMargin: MIN_SELECTION_MARGIN,
    },
    dispatched: false,
    targetCodeExecuted: false,
    claimBoundary: 'Bounded static fast path. Effect authority, independent verification, executable lowering, and general JavaScript coverage remain unresolved.',
  };
}
