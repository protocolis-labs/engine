import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

const MAX_DIAGNOSTICS = 128;
const MAX_DISCOVERIES = 128;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_AST_NODES = 1_200_000;

const sha256 = value => createHash('sha256').update(value).digest('hex');

function walk(node, visit, parent = null, ancestors = []) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') visit(node, parent, ancestors);
  const nextAncestors = typeof node.type === 'string' ? [...ancestors, node] : ancestors;
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    if (Array.isArray(value)) {
      for (const child of value) walk(child, visit, node, nextAncestors);
    } else if (value && typeof value === 'object' && typeof value.type === 'string') {
      walk(value, visit, node, nextAncestors);
    }
  }
}

function staticPropertyName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function runtimeKey(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type !== 'MemberExpression' && node?.type !== 'OptionalMemberExpression') return null;
  const object = runtimeKey(node.object);
  const property = staticPropertyName(node.property);
  if (!object || property === null || (node.computed && node.property.type !== 'StringLiteral' && node.property.type !== 'NumericLiteral')) {
    return null;
  }
  return `${object}.${property}`;
}

function memberAssignment(node, propertyName) {
  if (node?.type !== 'AssignmentExpression' || node.operator !== '=') return null;
  const left = node.left;
  if (left?.type !== 'MemberExpression' && left?.type !== 'OptionalMemberExpression') return null;
  if (staticPropertyName(left.property) !== propertyName) return null;
  const key = runtimeKey(left.object);
  return key ? { key, value: node.right } : null;
}

function simpleObject(node, bindings) {
  if (node?.type === 'Identifier') return bindings.get(node.name) ?? null;
  if (node?.type !== 'ObjectExpression') return null;
  const result = new Map();
  for (const property of node.properties) {
    if (property.type !== 'ObjectProperty' || property.computed || property.method || property.shorthand) return null;
    const key = staticPropertyName(property.key);
    if (key === null) return null;
    if (property.value.type !== 'StringLiteral' && property.value.type !== 'NumericLiteral') return null;
    result.set(key, String(property.value.value));
  }
  return result;
}

function evaluateStaticString(node, { parameterName = null, parameterValue = null, bindings = new Map() } = {}) {
  if (!node) return { ok: false, reasonCode: 'webpack_chunk_url_expression_unsupported' };
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') {
    return { ok: true, value: String(node.value) };
  }
  if (node.type === 'Identifier') {
    if (node.name === parameterName) return { ok: true, value: parameterValue };
    return { ok: false, reasonCode: 'webpack_chunk_url_identifier_unbound' };
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluateStaticString(node.left, { parameterName, parameterValue, bindings });
    if (!left.ok) return left;
    const right = evaluateStaticString(node.right, { parameterName, parameterValue, bindings });
    if (!right.ok) return right;
    return { ok: true, value: left.value + right.value };
  }
  if (node.type === 'TemplateLiteral') {
    let value = '';
    for (let index = 0; index < node.quasis.length; index += 1) {
      value += node.quasis[index].value.cooked ?? node.quasis[index].value.raw;
      if (index < node.expressions.length) {
        const expression = evaluateStaticString(node.expressions[index], {
          parameterName,
          parameterValue,
          bindings,
        });
        if (!expression.ok) return expression;
        value += expression.value;
      }
    }
    return { ok: true, value };
  }
  if (node.type === 'MemberExpression' && node.computed) {
    let lookupKey = null;
    if (node.property.type === 'Identifier' && node.property.name === parameterName) lookupKey = parameterValue;
    else if (node.property.type === 'StringLiteral' || node.property.type === 'NumericLiteral') lookupKey = String(node.property.value);
    if (lookupKey === null) return { ok: false, reasonCode: 'webpack_chunk_map_key_unsupported' };
    const values = simpleObject(node.object, bindings);
    if (!values) return { ok: false, reasonCode: 'webpack_chunk_map_unsupported' };
    if (!values.has(lookupKey)) return { ok: false, reasonCode: 'webpack_chunk_map_entry_missing' };
    return { ok: true, value: values.get(lookupKey) };
  }
  return { ok: false, reasonCode: 'webpack_chunk_url_expression_unsupported' };
}

function functionResolver(node) {
  if (node?.type !== 'ArrowFunctionExpression' && node?.type !== 'FunctionExpression') return null;
  if (node.params.length !== 1 || node.params[0].type !== 'Identifier') return null;
  let expression = node.body;
  if (node.body.type === 'BlockStatement') {
    if (node.body.body.length !== 1 || node.body.body[0].type !== 'ReturnStatement') return null;
    expression = node.body.body[0].argument;
  }
  return expression ? { parameterName: node.params[0].name, expression } : null;
}

function literalChunkDemand(node, ancestors) {
  if (node?.type !== 'CallExpression' && node?.type !== 'OptionalCallExpression') return null;
  const callee = node.callee;
  if (callee?.type !== 'MemberExpression' && callee?.type !== 'OptionalMemberExpression') return null;
  if (staticPropertyName(callee.property) !== 'e') return null;
  const key = runtimeKey(callee.object);
  if (!key) return null;
  const runtimeParameter = [...ancestors].reverse().some(ancestor => [
    'ArrowFunctionExpression',
    'FunctionDeclaration',
    'FunctionExpression',
    'ObjectMethod',
  ].includes(ancestor.type) && ancestor.params?.some(parameter => parameter.type === 'Identifier'
    && parameter.name === key));
  const federationExposure = ancestors.some(ancestor => ancestor.type === 'ObjectProperty'
    && !ancestor.computed && staticPropertyName(ancestor.key) === '.');
  if (node.arguments.length !== 1 || node.arguments[0].type === 'SpreadElement') {
    return { key, chunkId: null, runtimeParameter, federationExposure, reasonCode: 'webpack_chunk_id_nonliteral', start: node.start ?? -1 };
  }
  const argument = node.arguments[0];
  if (argument.type !== 'StringLiteral' && argument.type !== 'NumericLiteral') {
    return { key, chunkId: null, runtimeParameter, federationExposure, reasonCode: 'webpack_chunk_id_nonliteral', start: node.start ?? -1 };
  }
  return { key, chunkId: String(argument.value), runtimeParameter, federationExposure, reasonCode: null, start: node.start ?? -1 };
}

function addBounded(values, value, limit) {
  if (values.length < limit) values.push(value);
}

function nestedStaticPropertyValues(node, propertyName, values = []) {
  if (!node || typeof node !== 'object') return values;
  if (node.type === 'ObjectProperty' && !node.computed
    && staticPropertyName(node.key) === propertyName
    && node.value?.type === 'StringLiteral') {
    values.push(node.value.value);
  }
  if (node.type === 'ObjectMethod' || node.type === 'SpreadElement') return values;
  for (const [key, value] of Object.entries(node)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    if (Array.isArray(value)) {
      for (const child of value) nestedStaticPropertyValues(child, propertyName, values);
    } else if (value && typeof value === 'object' && typeof value.type === 'string') {
      nestedStaticPropertyValues(value, propertyName, values);
    }
  }
  return values;
}

export function discoverModuleFederationEntryReferences({ references, entryUrl, entrySha256 } = {}) {
  if (!Array.isArray(references) || typeof entryUrl !== 'string' || !/^[a-f0-9]{64}$/u.test(entrySha256 ?? '')) {
    throw new TypeError('federation entry discovery requires references, entryUrl, and entrySha256');
  }
  const assignedValues = new Set();
  const registrations = [];
  const refusals = [];
  for (const reference of references) {
    if (reference.edgeKind !== 'html-inline-script' || !Buffer.isBuffer(reference.body)) continue;
    const source = reference.body.toString('utf8');
    if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
      addBounded(refusals, {
        sourceArtifactUrl: reference.url,
        reasonCode: 'federation_entry_inline_budget_exceeded',
      }, MAX_DIAGNOSTICS);
      continue;
    }
    let ast;
    try {
      ast = parse(source, {
        sourceType: 'unambiguous',
        allowAwaitOutsideFunction: true,
        errorRecovery: false,
        plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
      });
    } catch {
      addBounded(refusals, {
        sourceArtifactUrl: reference.url,
        reasonCode: 'federation_entry_inline_parse_unsupported',
      }, MAX_DIAGNOSTICS);
      continue;
    }
    let astNodes = 0;
    try {
      walk(ast, (node, _parent, ancestors) => {
        astNodes += 1;
        if (astNodes > MAX_AST_NODES) throw new RangeError('federation entry AST budget exceeded');
        const insideFunction = ancestors.some(ancestor => [
          'ArrowFunctionExpression',
          'FunctionDeclaration',
          'FunctionExpression',
          'ObjectMethod',
        ].includes(ancestor.type));
        if (node.type === 'AssignmentExpression' && node.operator === '='
          && node.right?.type === 'StringLiteral' && !insideFunction
          && /^(?:globalThis|self|window)\./u.test(runtimeKey(node.left) ?? '')) {
          assignedValues.add(node.right.value);
        }
        if (insideFunction) return;
        if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
        const callee = node.callee;
        if (callee?.type !== 'MemberExpression' && callee?.type !== 'OptionalMemberExpression') return;
        if (staticPropertyName(callee.property) !== 'register') return;
        if (node.arguments.length < 2 || node.arguments[0]?.type !== 'StringLiteral'
          || node.arguments[1]?.type === 'SpreadElement') return;
        const urls = [...new Set(nestedStaticPropertyValues(node.arguments[1], 'remoteEntryUrl'))];
        if (urls.length !== 1) {
          addBounded(refusals, {
            sourceArtifactUrl: reference.url,
            registrationName: node.arguments[0].value,
            reasonCode: urls.length === 0
              ? 'federation_remote_entry_url_missing'
              : 'federation_remote_entry_url_ambiguous',
          }, MAX_DIAGNOSTICS);
          return;
        }
        registrations.push({
          registrationName: node.arguments[0].value,
          remoteEntryUrl: urls[0],
          sourceArtifactUrl: reference.url,
        });
      });
    } catch (error) {
      addBounded(refusals, {
        sourceArtifactUrl: reference.url,
        reasonCode: 'federation_entry_ast_budget_exceeded',
        message: String(error.message ?? error).slice(0, 240),
      }, MAX_DIAGNOSTICS);
    }
  }

  const discovered = [];
  const activeNames = new Set(registrations
    .map(registration => registration.registrationName)
    .filter(name => assignedValues.has(name)));
  if (activeNames.size > 1) {
    addBounded(refusals, {
      reasonCode: 'federation_active_registration_ambiguous',
      candidateCount: activeNames.size,
    }, MAX_DIAGNOSTICS);
  }
  for (const registration of registrations) {
    try {
      discovered.push({
        url: new URL(registration.remoteEntryUrl, entryUrl).href,
        edgeKind: activeNames.size === 1 && activeNames.has(registration.registrationName)
          ? 'federation-active-remote-entry'
          : 'federation-registered-remote-entry',
        registrationName: registration.registrationName,
        sourceArtifactUrl: registration.sourceArtifactUrl,
      });
    } catch {
      addBounded(refusals, {
        sourceArtifactUrl: registration.sourceArtifactUrl,
        registrationName: registration.registrationName,
        reasonCode: 'federation_remote_entry_url_invalid',
      }, MAX_DIAGNOSTICS);
    }
  }
  const uniqueReferences = [...new Map(discovered
    .sort((left, right) => (left.edgeKind === 'federation-active-remote-entry' ? 0 : 1)
      - (right.edgeKind === 'federation-active-remote-entry' ? 0 : 1)
      || left.registrationName.localeCompare(right.registrationName)
      || left.url.localeCompare(right.url))
    .map(reference => [reference.url, reference])).values()];
  return {
    schema: 'apc-static-federation-entry-closure.v1',
    status: uniqueReferences.length > 0 ? 'discovered' : 'not_applicable',
    sourceArtifactUrl: entryUrl,
    sourceArtifactSha256: entrySha256,
    registrationCount: registrations.length,
    activeRegistrationCount: uniqueReferences
      .filter(reference => reference.edgeKind === 'federation-active-remote-entry').length,
    references: uniqueReferences,
    refusals,
    targetCodeExecuted: false,
  };
}

export function discoverWebpackFederationArtifacts({ source, artifactUrl, bodySha256 = null } = {}) {
  if (typeof source !== 'string' || typeof artifactUrl !== 'string') {
    throw new TypeError('webpack artifact discovery requires source and artifactUrl strings');
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(artifactUrl);
  } catch {
    throw new TypeError('webpack artifact discovery requires a valid artifact URL');
  }
  if (!['https:', 'http:'].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password) {
    throw new TypeError('webpack artifact discovery requires a public HTTP(S) artifact URL');
  }
  const sourceSha256 = bodySha256 ?? sha256(source);
  if (!/^[a-f0-9]{64}$/u.test(sourceSha256)) {
    throw new TypeError('webpack artifact discovery requires a SHA-256 digest when supplied');
  }

  if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
    return {
      schema: 'apc-static-webpack-artifact-closure.v1',
      status: 'budget_refused',
      sourceArtifactUrl: parsedUrl.href,
      sourceArtifactSha256: sourceSha256,
      runtimeCount: 0,
      demandCount: 0,
      references: [],
      refusals: [{ reasonCode: 'webpack_artifact_source_budget_exceeded' }],
      targetCodeExecuted: false,
    };
  }

  if (!/(?:\.u|\[['"]u['"]\])\s*=/u.test(source)
    || !/(?:\.e|\[['"]e['"]\])\s*\(/u.test(source)) {
    return {
      schema: 'apc-static-webpack-artifact-closure.v1',
      status: 'not_applicable',
      sourceArtifactUrl: parsedUrl.href,
      sourceArtifactSha256: sourceSha256,
      runtimeCount: 0,
      demandCount: 0,
      references: [],
      refusals: [],
      targetCodeExecuted: false,
    };
  }

  let ast;
  try {
    ast = parse(source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
    });
  } catch (error) {
    return {
      schema: 'apc-static-webpack-artifact-closure.v1',
      status: 'parse_refused',
      sourceArtifactUrl: parsedUrl.href,
      sourceArtifactSha256: sourceSha256,
      runtimeCount: 0,
      demandCount: 0,
      references: [],
      refusals: [{ reasonCode: 'webpack_artifact_parse_unsupported', message: String(error.message ?? error).slice(0, 240) }],
      targetCodeExecuted: false,
    };
  }

  const bindings = new Map();
  const resolvers = new Map();
  const publicPaths = new Map();
  const demands = [];
  const refusals = [];

  let astNodes = 0;
  try {
    walk(ast, (node, _parent, ancestors) => {
      astNodes += 1;
      if (astNodes > MAX_AST_NODES) throw new RangeError('webpack artifact AST budget exceeded');
      if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') {
        const value = simpleObject(node.init, bindings);
        if (value) bindings.set(node.id.name, value);
      }
      const resolverAssignment = memberAssignment(node, 'u');
      if (resolverAssignment) {
        const resolver = functionResolver(resolverAssignment.value);
        if (resolver) {
          const existing = resolvers.get(resolverAssignment.key) ?? [];
          existing.push(resolver);
          resolvers.set(resolverAssignment.key, existing);
        } else {
          addBounded(refusals, {
            runtimeKey: resolverAssignment.key,
            reasonCode: 'webpack_chunk_resolver_unsupported',
          }, MAX_DIAGNOSTICS);
        }
      }
      const publicPathAssignment = memberAssignment(node, 'p');
      if (publicPathAssignment) {
        const value = evaluateStaticString(publicPathAssignment.value, { bindings });
        if (value.ok) publicPaths.set(publicPathAssignment.key, value.value);
        else addBounded(refusals, {
          runtimeKey: publicPathAssignment.key,
          reasonCode: 'webpack_public_path_unsupported',
        }, MAX_DIAGNOSTICS);
      }
      const demand = literalChunkDemand(node, ancestors);
      if (demand) demands.push(demand);
    });
  } catch (error) {
    return {
      schema: 'apc-static-webpack-artifact-closure.v1',
      status: 'budget_refused',
      sourceArtifactUrl: parsedUrl.href,
      sourceArtifactSha256: sourceSha256,
      runtimeCount: 0,
      demandCount: 0,
      references: [],
      refusals: [{ reasonCode: 'webpack_artifact_ast_budget_exceeded', message: String(error.message ?? error).slice(0, 240) }],
      targetCodeExecuted: false,
    };
  }

  const references = [];
  for (const demand of demands.sort((left, right) => left.start - right.start)) {
    if (demand.reasonCode) {
      addBounded(refusals, { runtimeKey: demand.key, reasonCode: demand.reasonCode }, MAX_DIAGNOSTICS);
      continue;
    }
    const exactResolvers = resolvers.get(demand.key);
    const inferredRuntimeKey = exactResolvers || resolvers.size !== 1 || !demand.runtimeParameter
      ? null
      : [...resolvers.keys()][0];
    const selectedRuntimeKey = exactResolvers ? demand.key : inferredRuntimeKey;
    const resolverCandidates = selectedRuntimeKey ? resolvers.get(selectedRuntimeKey) : null;
    if (!resolverCandidates) {
      addBounded(refusals, {
        runtimeKey: demand.key,
        chunkId: demand.chunkId,
        reasonCode: 'webpack_chunk_resolver_missing',
      }, MAX_DIAGNOSTICS);
      continue;
    }
    let rendered = { ok: false, reasonCode: 'webpack_chunk_url_expression_unsupported' };
    for (const resolver of resolverCandidates) {
      const candidate = evaluateStaticString(resolver.expression, {
        parameterName: resolver.parameterName,
        parameterValue: demand.chunkId,
        bindings,
      });
      if (candidate.ok) {
        rendered = candidate;
        break;
      }
      rendered = candidate;
    }
    if (!rendered.ok) {
      addBounded(refusals, {
        runtimeKey: demand.key,
        chunkId: demand.chunkId,
        reasonCode: rendered.reasonCode,
      }, MAX_DIAGNOSTICS);
      continue;
    }
    try {
      const publicPath = publicPaths.get(selectedRuntimeKey);
      const url = new URL(rendered.value, publicPath ? new URL(publicPath, parsedUrl) : parsedUrl).href;
      addBounded(references, {
        url,
        edgeKind: demand.federationExposure
          ? 'federation-exposed-chunk'
          : 'webpack-demanded-chunk',
        runtimeKey: selectedRuntimeKey,
        observedRuntimeKey: demand.key,
        runtimeAliasMode: exactResolvers ? 'exact' : 'single-static-runtime',
        chunkId: demand.chunkId,
      }, MAX_DISCOVERIES);
    } catch {
      addBounded(refusals, {
        runtimeKey: demand.key,
        chunkId: demand.chunkId,
        reasonCode: 'webpack_chunk_url_invalid',
      }, MAX_DIAGNOSTICS);
    }
  }

  const uniqueReferences = [...new Map(
    references
      .map(reference => [reference.url, reference]),
  ).values()];
  const runtimeKeys = new Set(resolvers.keys());
  return {
    schema: 'apc-static-webpack-artifact-closure.v1',
    status: runtimeKeys.size === 0 ? 'not_applicable'
      : uniqueReferences.length > 0 ? 'discovered'
        : 'closed_without_discovery',
    sourceArtifactUrl: parsedUrl.href,
    sourceArtifactSha256: sourceSha256,
    runtimeCount: runtimeKeys.size,
    demandCount: demands.length,
    references: uniqueReferences,
    refusals: refusals.sort((left, right) => (left.runtimeKey ?? '').localeCompare(right.runtimeKey ?? '')
      || (left.chunkId ?? '').localeCompare(right.chunkId ?? '')
      || left.reasonCode.localeCompare(right.reasonCode)),
    targetCodeExecuted: false,
  };
}
