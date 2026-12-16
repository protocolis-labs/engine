import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

import {
  compileAngularClientFlowTacticProducts,
  evaluateAngularInjectedSinkTactic,
  evaluateAngularRegistrationTactic,
  validateAngularClientFlowTacticProducts,
} from './angular-client-flow-tactic-products.mjs';
import { compileAngularCandidateFrontierProduct } from './angular-candidate-frontier-products.mjs';
import {
  compileAngularCandidateResolutionProduct,
  replayAngularCandidateResolutionProduct,
} from './angular-candidate-resolution-products.mjs';
import {
  compileAngularDownstreamCompositionProduct,
  replayAngularDownstreamCompositionProduct,
} from './angular-downstream-composition-products.mjs';
import { compileAngularQueryFlowProof } from './angular-query-flow-proof.mjs';
import {
  encodeAngularHttpParam,
  normalizeApplicationUrlBindings,
} from './application-url-bindings.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { compileClientFlowSparseModuleInterfaceProduct } from './client-flow-tactic-products.mjs';
import { createDestinationProof } from './destination-proof.mjs';
import { refineApplicationRequestTemplate } from './application-request-template.mjs';
import { compileFrameworkPayloadFlowProof } from './framework-payload-flow-proof.mjs';
import { compileFrameworkHeaderFlowProof } from './framework-header-flow-proof.mjs';

const MAX_CLIENT_FLOW_AST_NODES = 1_400_000;
const MAX_CLIENT_FLOW_SNAPSHOT_ARTIFACTS = 24;
const MAX_CLIENT_FLOW_DEPENDENCY_URLS = MAX_CLIENT_FLOW_SNAPSHOT_ARTIFACTS;
const REQUEST_URL = '\u0000APC_REQUEST_URL\u0000';
const HTTP_METHODS = new Set(['get', 'head', 'post', 'put', 'patch', 'delete']);

const FUNCTION_NODE_CACHE = new WeakMap();
const CLASS_NODE_CACHE = new WeakMap();
const EVIDENCE_NODE_BINDINGS = new WeakMap();
const SEMANTIC_NODE_SHA_CACHE = new WeakMap();
const CLIENT_FLOW_SNAPSHOT_ARENAS = new WeakMap();
const SYNTAX_OMIT_KEYS = new Set([
  'loc',
  'extra',
  'comments',
  'tokens',
  'errors',
  'leadingComments',
  'trailingComments',
  'innerComments',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');

export function createClientFlowSnapshotAnalysisArena() {
  const arena = Object.freeze({
    schema: 'apc-client-flow-snapshot-analysis-arena.v1',
    authority: false,
  });
  CLIENT_FLOW_SNAPSHOT_ARENAS.set(arena, {
    records: new Map(),
    recordKeys: new WeakMap(),
    queryLeafJson: new Map(),
    parseHits: 0,
    parseMisses: 0,
    queryLeafHits: 0,
    queryLeafMisses: 0,
    ineligibleArtifacts: 0,
    capacityRefusals: 0,
  });
  return arena;
}

function clientFlowSnapshotArenaState(arena) {
  if (arena === null || arena === undefined) return null;
  const state = CLIENT_FLOW_SNAPSHOT_ARENAS.get(arena);
  if (!state) throw new TypeError('client-flow snapshot analysis arena is invalid');
  return state;
}

function exactArtifactAnalysisKey(artifact) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
    || typeof artifact.bodySha256 !== 'string') return null;
  let artifactUrl;
  try {
    artifactUrl = new URL(artifact.url).href;
  } catch {
    return null;
  }
  if (artifactUrl !== artifact.url || !['https:', 'http:'].includes(new URL(artifactUrl).protocol)) return null;
  let bodySha256;
  if (artifact.body !== undefined) {
    if (!Buffer.isBuffer(artifact.body) || artifact.source !== artifact.body.toString('utf8')) return null;
    bodySha256 = sha256(artifact.body);
  } else {
    bodySha256 = sha256(Buffer.from(artifact.source, 'utf8'));
  }
  if (artifact.bodySha256 !== bodySha256) return null;
  return `${artifactUrl}\u0000${bodySha256}`;
}

export function inspectClientFlowSnapshotAnalysisArena(arena) {
  const state = clientFlowSnapshotArenaState(arena);
  return Object.freeze({
    schema: 'apc-client-flow-snapshot-analysis-arena-metrics.v1',
    authority: false,
    maximumEntries: MAX_CLIENT_FLOW_SNAPSHOT_ARTIFACTS,
    recordEntries: state.records.size,
    queryLeafEntries: state.queryLeafJson.size,
    parseHits: state.parseHits,
    parseMisses: state.parseMisses,
    queryLeafHits: state.queryLeafHits,
    queryLeafMisses: state.queryLeafMisses,
    ineligibleArtifacts: state.ineligibleArtifacts,
    capacityRefusals: state.capacityRefusals,
  });
}

function unique(values) {
  return [...new Set(values.filter(value => value !== null && value !== undefined && value !== ''))].sort();
}

function syntaxJson(value) {
  return JSON.stringify(value, (key, child) => SYNTAX_OMIT_KEYS.has(key)
    || key === 'start' || key === 'end' ? undefined : child);
}

function semanticNodeSha256(node) {
  if (SEMANTIC_NODE_SHA_CACHE.has(node)) return SEMANTIC_NODE_SHA_CACHE.get(node);
  const digest = sha256(`APC-CLIENT-FLOW-SEMANTIC-NODE-V1\0${syntaxJson(node)}`);
  SEMANTIC_NODE_SHA_CACHE.set(node, digest);
  return digest;
}

function positionalSyntaxSha256(record) {
  const positions = record.orderedNodes.map(node => [
    node.type,
    Number.isInteger(node.start) ? node.start : null,
    Number.isInteger(node.end) ? node.end : null,
  ]);
  const hash = createHash('sha256');
  hash.update('APC-CLIENT-FLOW-POSITIONAL-SYNTAX-V1\0');
  hash.update(syntaxJson(record.ast));
  hash.update('\0');
  hash.update(JSON.stringify(positions));
  return hash.digest('hex');
}

function staticName(node) {
  if (node?.type === 'Identifier' || node?.type === 'PrivateName') return node.name ?? node.id?.name ?? null;
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberName(node) {
  return ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type) ? staticName(node.property) : null;
}

function objectProperty(object, name) {
  if (object?.type !== 'ObjectExpression') return null;
  return object.properties.find(property => property.type === 'ObjectProperty'
    && staticName(property.key) === name) ?? null;
}

function isStaticTrue(node) {
  return node?.type === 'BooleanLiteral' && node.value === true
    || node?.type === 'UnaryExpression' && node.operator === '!' && node.argument?.type === 'NumericLiteral' && node.argument.value === 0;
}

function staticStringValue(node) {
  if (node?.type === 'StringLiteral') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    return node.quasis[0].value.cooked ?? node.quasis[0].value.raw ?? '';
  }
  return null;
}

function walk(node, parent, visitor, ancestors = []) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') visitor(node, parent, ancestors);
  const nextAncestors = typeof node.type === 'string' ? [...ancestors, node] : ancestors;
  for (const [key, child] of Object.entries(node)) {
    if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
    if (Array.isArray(child)) for (const item of child) walk(item, node, visitor, nextAncestors);
    else if (child && typeof child === 'object') walk(child, node, visitor, nextAncestors);
  }
}

function descendant(node, predicate) {
  const visit = current => {
    if (!current || typeof current !== 'object') return null;
    if (typeof current.type === 'string' && predicate(current)) return current;
    for (const [key, child] of Object.entries(current)) {
      if (['loc', 'start', 'end', 'extra', 'comments', 'tokens', 'errors'].includes(key)) continue;
      if (Array.isArray(child)) {
        for (const item of child) {
          const found = visit(item);
          if (found) return found;
        }
      } else if (child && typeof child === 'object') {
        const found = visit(child);
        if (found) return found;
      }
    }
    return null;
  };
  return visit(node);
}

function descendants(node, predicate) {
  const found = [];
  walk(node, null, current => {
    if (predicate(current)) found.push(current);
  });
  return found;
}

function topLevelDeclaredBindings(ast) {
  const names = new Set();
  for (const statement of ast?.program?.body ?? []) {
    const declaration = statement.type === 'ExportNamedDeclaration' ? statement.declaration : statement;
    if (declaration?.type !== 'VariableDeclaration') continue;
    for (const item of declaration.declarations ?? []) {
      if (item.id?.type === 'Identifier') names.add(item.id.name);
    }
  }
  return names;
}

function topLevelDefinitions(ast) {
  const values = new Map();
  for (const statement of ast?.program?.body ?? []) {
    const declaration = statement.type === 'ExportNamedDeclaration' ? statement.declaration : statement;
    if (['FunctionDeclaration', 'ClassDeclaration'].includes(declaration?.type) && declaration.id?.name) {
      values.set(declaration.id.name, declaration);
    }
    if (declaration?.type !== 'VariableDeclaration') continue;
    for (const item of declaration.declarations ?? []) {
      if (item.id?.type === 'Identifier' && item.init) values.set(item.id.name, item.init);
    }
  }
  return values;
}

function indexedNodes(record, ...types) {
  const nodes = types.flatMap(type => record.nodesByType.get(type) ?? []);
  if (types.length > 1) nodes.sort((left, right) => record.nodeOrder.get(left) - record.nodeOrder.get(right));
  return nodes;
}

function indexedAncestors(record, node) {
  const ancestors = [];
  let current = record.parentByNode.get(node) ?? null;
  while (current) {
    if (typeof current.type === 'string') ancestors.push(current);
    current = record.parentByNode.get(current) ?? null;
  }
  return ancestors.reverse();
}

function parseArtifact(artifact, analysisArena = null) {
  const arenaState = clientFlowSnapshotArenaState(analysisArena);
  const analysisKey = arenaState ? exactArtifactAnalysisKey(artifact) : null;
  if (arenaState && analysisKey === null) arenaState.ineligibleArtifacts += 1;
  if (analysisKey !== null && arenaState.records.has(analysisKey)) {
    arenaState.parseHits += 1;
    return arenaState.records.get(analysisKey);
  }
  if (arenaState) arenaState.parseMisses += 1;
  const utf8ByteLength = Buffer.byteLength(artifact.source, 'utf8');
  const record = (() => {
    try {
      const ast = parse(artifact.source, {
        sourceType: 'unambiguous',
        allowAwaitOutsideFunction: true,
        errorRecovery: false,
        plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
      });
      let astNodes = 0;
      const declaredBindings = topLevelDeclaredBindings(ast);
      const moduleDefinitions = topLevelDefinitions(ast);
      const definitions = new Map();
      const assignedDefinitions = new Map();
      const imports = new Map();
      const moduleSources = new Set();
      const exports = new Map();
      const nodesByType = new Map();
      const orderedNodes = [];
      const parentByNode = new WeakMap();
      const nodeOrder = new WeakMap();
      walk(ast, null, (node, parent) => {
        astNodes += 1;
        if (astNodes > MAX_CLIENT_FLOW_AST_NODES) throw new Error('client-flow AST node budget exceeded');
        orderedNodes.push(node);
        nodeOrder.set(node, astNodes);
        const typed = nodesByType.get(node.type) ?? [];
        typed.push(node);
        nodesByType.set(node.type, typed);
        if (parent) parentByNode.set(node, parent);
        if (node.type === 'FunctionDeclaration' && node.id?.name) definitions.set(node.id.name, node);
        if (node.type === 'ClassDeclaration' && node.id?.name) definitions.set(node.id.name, node);
        if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) definitions.set(node.id.name, node.init);
        if (node.type === 'AssignmentExpression' && node.operator === '='
          && node.left?.type === 'Identifier' && declaredBindings.has(node.left.name)) {
          const candidates = assignedDefinitions.get(node.left.name) ?? [];
          candidates.push(node.right);
          assignedDefinitions.set(node.left.name, candidates);
        }
        if (node.type === 'ImportDeclaration') {
          if (typeof node.source?.value === 'string') moduleSources.add(node.source.value);
          for (const specifier of node.specifiers ?? []) {
            if (specifier.local?.type !== 'Identifier') continue;
            imports.set(specifier.local.name, {
              source: node.source.value,
              imported: specifier.type === 'ImportDefaultSpecifier' ? 'default'
                : specifier.type === 'ImportNamespaceSpecifier' ? '*'
                  : staticName(specifier.imported),
            });
          }
        }
        if (node.type === 'ExportNamedDeclaration') {
          if (typeof node.source?.value === 'string') moduleSources.add(node.source.value);
          for (const specifier of node.specifiers ?? []) {
            const exported = staticName(specifier.exported);
            const local = staticName(specifier.local);
            if (exported && local) exports.set(exported, local);
          }
          if (node.declaration?.id?.name) exports.set(node.declaration.id.name, node.declaration.id.name);
        }
        if (node.type === 'ExportAllDeclaration' && typeof node.source?.value === 'string') {
          moduleSources.add(node.source.value);
        }
        if (node.type === 'ExportDefaultDeclaration') {
          if (node.declaration?.type === 'Identifier') exports.set('default', node.declaration.name);
          else definitions.set('#default', node.declaration), exports.set('default', '#default');
        }
      });
      for (const [name, node] of moduleDefinitions) definitions.set(name, node);
      for (const [name, candidates] of assignedDefinitions) {
        if (!moduleDefinitions.has(name) && candidates.length === 1) definitions.set(name, candidates[0]);
        else if (candidates.length > 0) definitions.delete(name);
      }
      return {
        url: artifact.url,
        source: artifact.source,
        bodySha256: artifact.bodySha256,
        ast,
        astNodes,
        definitions,
        imports,
        moduleSources,
        exports,
        nodesByType,
        orderedNodes,
        parentByNode,
        nodeOrder,
        utf8Identity: utf8ByteLength === artifact.source.length,
        utf8Offsets: new Map([[0, 0], [artifact.source.length, utf8ByteLength]]),
        parseError: null,
      };
    } catch (error) {
      return {
        url: artifact.url,
        source: artifact.source,
        bodySha256: artifact.bodySha256,
        ast: null,
        astNodes: 0,
        definitions: new Map(),
        imports: new Map(),
        moduleSources: new Set(),
        exports: new Map(),
        nodesByType: new Map(),
        orderedNodes: [],
        parentByNode: new WeakMap(),
        nodeOrder: new WeakMap(),
        utf8Identity: utf8ByteLength === artifact.source.length,
        utf8Offsets: new Map([[0, 0], [artifact.source.length, utf8ByteLength]]),
        parseError: String(error.message ?? error).slice(0, 400),
      };
    }
  })();
  if (analysisKey !== null) {
    if (arenaState.records.size < MAX_CLIENT_FLOW_SNAPSHOT_ARTIFACTS) {
      arenaState.records.set(analysisKey, record);
      arenaState.recordKeys.set(record, analysisKey);
    } else {
      arenaState.capacityRefusals += 1;
    }
  }
  return record;
}

function moduleTarget(record, source, modules) {
  try {
    return modules.get(new URL(source, record.url).href) ?? null;
  } catch {
    return null;
  }
}

function resolveReference(record, name, modules, seen = new Set()) {
  const key = `${record.url}\u0000${name}`;
  if (seen.has(key)) return null;
  const nextSeen = new Set([...seen, key]);
  const imported = record.imports.get(name);
  if (imported) {
    if (imported.imported === '*') return null;
    const target = moduleTarget(record, imported.source, modules);
    if (!target) return null;
    const local = target.exports.get(imported.imported);
    if (!local) return null;
    return resolveReference(target, local, modules, nextSeen);
  }
  if (record.definitions.has(name)) return { record, name, node: record.definitions.get(name) };
  return null;
}

function referenceIdentity(reference) {
  return reference ? `${reference.record.url}#${reference.name}` : null;
}

function resolveIdentifier(record, node, modules) {
  return node?.type === 'Identifier' ? resolveReference(record, node.name, modules) : null;
}

function functionFromNode(node) {
  if (!node || typeof node !== 'object') return null;
  if (FUNCTION_NODE_CACHE.has(node)) return FUNCTION_NODE_CACHE.get(node);
  const result = ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod'].includes(node.type)
    ? node
    : descendant(node, item => ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(item.type));
  FUNCTION_NODE_CACHE.set(node, result);
  return result;
}

function functionReturnExpressions(fn) {
  if (!fn) return [];
  if (fn.type === 'ArrowFunctionExpression' && fn.body?.type !== 'BlockStatement') return [fn.body];
  const expressions = [];
  const visit = node => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'ReturnStatement') {
      if (node.argument) expressions.push(node.argument);
      return;
    }
    if (node !== fn.body
      && ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod'].includes(node.type)) return;
    for (const [key, child] of Object.entries(node)) {
      if (['loc', 'start', 'end', 'extra'].includes(key)) continue;
      if (Array.isArray(child)) child.forEach(visit);
      else visit(child);
    }
  };
  visit(fn.body);
  return expressions;
}

function returnedCallExpression(node) {
  let value = node;
  while (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression'].includes(value?.type)) {
    value = value.expression;
  }
  if (value?.type === 'SequenceExpression') return returnedCallExpression(value.expressions.at(-1));
  return value?.type === 'CallExpression' ? value : null;
}

function expressionContainsIdentifier(node, name) {
  let found = false;
  const visit = (value, root = false) => {
    if (found || !value || typeof value !== 'object') return;
    if (value.type === 'Identifier' && value.name === name) {
      found = true;
      return;
    }
    if (!root && ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod'].includes(value.type)) return;
    for (const [key, child] of Object.entries(value)) {
      if (['loc', 'start', 'end', 'extra'].includes(key)) continue;
      if (Array.isArray(child)) child.forEach(item => visit(item));
      else visit(child);
    }
  };
  visit(node, true);
  return found;
}

function classFromNode(node) {
  if (!node || typeof node !== 'object') return null;
  if (CLASS_NODE_CACHE.has(node)) return CLASS_NODE_CACHE.get(node);
  const result = ['ClassDeclaration', 'ClassExpression'].includes(node.type)
    ? node
    : descendant(node, item => ['ClassDeclaration', 'ClassExpression'].includes(item.type));
  CLASS_NODE_CACHE.set(node, result);
  return result;
}

function parameterName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'RestElement' && node.argument?.type === 'Identifier') return node.argument.name;
  if (node?.type === 'TSParameterProperty') return parameterName(node.parameter);
  return null;
}

function callbackObject(callback) {
  if (!callback) return null;
  if (callback.body?.type === 'ObjectExpression') return callback.body;
  return descendant(callback.body, node => node.type === 'ReturnStatement' && node.argument?.type === 'ObjectExpression')?.argument ?? null;
}

function recognizeInterceptorFeature(reference, modules) {
  const fn = functionFromNode(reference.node);
  const input = parameterName(fn?.params?.[0]);
  if (!fn || !input) return null;
  let match = null;
  walk(fn.body, null, node => {
    if (match || node.type !== 'CallExpression' || memberName(node.callee) !== 'map') return;
    if (node.callee.object?.type !== 'Identifier' || node.callee.object.name !== input) return;
    const callback = node.arguments?.[0];
    const item = parameterName(callback?.params?.[0]);
    const object = callbackObject(callback);
    if (!item || !object) return;
    const provide = objectProperty(object, 'provide')?.value;
    const useValue = objectProperty(object, 'useValue')?.value;
    const multi = objectProperty(object, 'multi')?.value;
    if (useValue?.type !== 'Identifier' || useValue.name !== item || !isStaticTrue(multi)) return;
    const token = resolveIdentifier(reference.record, provide, modules);
    if (!token) return;
    match = { reference, tokenIdentity: referenceIdentity(token), tokenReference: token };
  });
  return match;
}

function recognizeHttpProvider(reference, tokenIdentities, modules) {
  const fn = functionFromNode(reference.node);
  const features = parameterName(fn?.params?.[0]);
  if (!fn || fn.params?.[0]?.type !== 'RestElement' || !features) return null;
  let featureSpread = false;
  walk(fn.body, null, node => {
    if (featureSpread || node.type !== 'ForOfStatement' || node.right?.type !== 'Identifier' || node.right.name !== features) return;
    const loopName = parameterName(node.left?.declarations?.[0]?.id ?? node.left);
    if (!loopName) return;
    walk(node.body, null, candidate => {
      if (candidate.type !== 'SpreadElement' || candidate.argument?.type !== 'MemberExpression') return;
      if (candidate.argument.object?.type === 'Identifier' && candidate.argument.object.name === loopName
        && /providers$/iu.test(memberName(candidate.argument) ?? '')) featureSpread = true;
    });
  });
  if (!featureSpread) return null;
  const builtins = [];
  const matchedTokenIdentities = new Set();
  walk(fn.body, null, node => {
    if (node.type !== 'ObjectExpression') return;
    const provide = objectProperty(node, 'provide')?.value;
    const useValue = objectProperty(node, 'useValue')?.value;
    const multi = objectProperty(node, 'multi')?.value;
    if (!provide || !useValue || !isStaticTrue(multi)) return;
    const token = resolveIdentifier(reference.record, provide, modules);
    const value = resolveIdentifier(reference.record, useValue, modules);
    const tokenIdentity = referenceIdentity(token);
    if (tokenIdentities.has(tokenIdentity) && value) {
      builtins.push(value);
      matchedTokenIdentities.add(tokenIdentity);
    }
  });
  return builtins.length > 0 && matchedTokenIdentities.size === 1
    ? { reference, builtins, tokenIdentity: [...matchedTokenIdentities][0] }
    : null;
}

function inlineReference(record, node, label) {
  return { record, node, name: `${label}@${node.start ?? 0}` };
}

function resolveFunctionArgument(record, node, modules, label) {
  if (node?.type === 'Identifier') return resolveReference(record, node.name, modules);
  if (['FunctionExpression', 'ArrowFunctionExpression'].includes(node?.type)) return inlineReference(record, node, label);
  return null;
}

function recognizeClassInterceptorBridge(reference) {
  const fn = functionFromNode(reference?.node);
  const accumulator = parameterName(fn?.params?.[0]);
  const interceptor = parameterName(fn?.params?.[1]);
  if (!fn || !accumulator || !interceptor) return null;
  const interceptCalls = [];
  walk(fn.body, null, node => {
    if (node.type === 'CallExpression' && memberName(node.callee) === 'intercept'
      && node.callee.object?.type === 'Identifier' && node.callee.object.name === interceptor) interceptCalls.push(node);
  });
  if (interceptCalls.length !== 1) return null;
  const handler = interceptCalls[0].arguments?.[1];
  if (handler?.type !== 'ObjectExpression') return null;
  const handle = objectProperty(handler, 'handle')?.value;
  const handleFn = functionFromNode(handle);
  if (!handleFn) return null;
  const returns = functionReturnExpressions(handleFn);
  if (returns.length !== 1) return null;
  const forwarded = returnedCallExpression(returns[0]);
  return forwarded?.callee?.type === 'Identifier' && forwarded.callee.name === accumulator
    ? { reference }
    : null;
}

function recognizeLegacyAdapter(reference, modules) {
  const fn = functionFromNode(reference?.node);
  if (!fn) return null;
  const tokenReferences = new Map();
  const bridges = new Map();
  walk(fn.body, null, node => {
    if (node.type !== 'CallExpression') return;
    if (memberName(node.callee) === 'reduceRight' && node.arguments?.[0]?.type === 'Identifier') {
      const bridge = resolveReference(reference.record, node.arguments[0].name, modules);
      if (bridge && recognizeClassInterceptorBridge(bridge)) bridges.set(referenceIdentity(bridge), bridge);
      walk(node.callee.object, null, candidate => {
        if (candidate.type !== 'CallExpression' || candidate.callee?.type !== 'Identifier'
          || candidate.arguments?.[0]?.type !== 'Identifier') return;
        const helper = resolveReference(reference.record, candidate.callee.name, modules);
        const token = resolveIdentifier(reference.record, candidate.arguments[0], modules);
        if (injectionHelperAcceptsToken(helper) && token) tokenReferences.set(referenceIdentity(token), token);
      });
    }
  });
  if (tokenReferences.size !== 1 || bridges.size !== 1) return null;
  return {
    reference,
    legacyTokenReference: [...tokenReferences.values()][0],
    legacyTokenIdentity: [...tokenReferences.keys()][0],
    bridgeReference: [...bridges.values()][0],
  };
}

function recognizeLegacyInterceptorFeature(reference, functionalTokenIdentity, modules) {
  const fn = functionFromNode(reference?.node);
  if (!fn) return null;
  const factories = [];
  const functionalAliases = [];
  walk(fn.body, null, node => {
    if (node.type !== 'ObjectExpression') return;
    const provide = resolveIdentifier(reference.record, objectProperty(node, 'provide')?.value, modules);
    const useFactory = resolveIdentifier(reference.record, objectProperty(node, 'useFactory')?.value, modules);
    const useExisting = resolveIdentifier(reference.record, objectProperty(node, 'useExisting')?.value, modules);
    if (provide && useFactory) factories.push({ node, provide, useFactory });
    if (provide && useExisting && isStaticTrue(objectProperty(node, 'multi')?.value)
      && (!functionalTokenIdentity || referenceIdentity(provide) === functionalTokenIdentity)) {
      functionalAliases.push({ node, provide, useExisting });
    }
  });
  const matches = [];
  for (const alias of functionalAliases) {
    for (const factory of factories) {
      if (referenceIdentity(alias.useExisting) !== referenceIdentity(factory.provide)) continue;
      const adapter = recognizeLegacyAdapter(factory.useFactory, modules);
      if (adapter) matches.push({
        reference,
        adapter,
        providerNodes: [factory.node, alias.node],
        functionalTokenReference: alias.provide,
        functionalTokenIdentity: referenceIdentity(alias.provide),
      });
    }
  }
  return matches.length === 1 ? matches[0] : null;
}

function providerArraysContaining(records, registration) {
  const arrays = [];
  for (const record of records) {
    if (!record.ast) continue;
    for (const node of indexedNodes(record, 'ObjectProperty')) {
      if (node.type !== 'ObjectProperty' || node.computed || staticName(node.key) !== 'providers'
        || node.value?.type !== 'ArrayExpression' || node.value.elements.some(element => element?.type === 'SpreadElement')) continue;
      const ancestors = indexedAncestors(record, node);
      const owner = ancestors.at(-1);
      const call = ancestors.at(-2);
      if (owner?.type !== 'ObjectExpression' || call?.type !== 'CallExpression' || !call.arguments.includes(owner)) continue;
      if (record.url === registration.record.url && node.value.start <= registration.node.start
        && node.value.end >= registration.node.end) arrays.push({ record, node: node.value });
    }
  }
  return arrays;
}

function resolveLegacyClassInterceptors(records, registration, legacyFeatures, modules) {
  const arrays = providerArraysContaining(records, registration);
  if (arrays.length !== 1) return {
    interceptors: [],
    providerReferences: [],
    barriers: [arrays.length === 0 ? 'angular_legacy_root_providers_absent' : 'angular_legacy_root_providers_ambiguous'],
  };
  const candidates = [];
  walk(arrays[0].node, null, node => {
    if (node.type !== 'ObjectExpression' || !isStaticTrue(objectProperty(node, 'multi')?.value)) return;
    const token = resolveIdentifier(arrays[0].record, objectProperty(node, 'provide')?.value, modules);
    const useClass = resolveIdentifier(arrays[0].record, objectProperty(node, 'useClass')?.value, modules);
    if (!token || !useClass) return;
    const classNode = classFromNode(useClass.node);
    const methods = (classNode?.body?.body ?? []).filter(item => item.type === 'ClassMethod'
      && !item.static && !item.computed && staticName(item.key) === 'intercept');
    if (methods.length === 1) candidates.push({ node, token, useClass, method: methods[0] });
  });
  const interceptors = [];
  const providerReferences = [];
  const barriers = [];
  for (const feature of legacyFeatures) {
    const matching = candidates.filter(candidate => referenceIdentity(candidate.token) === feature.adapter.legacyTokenIdentity);
    if (matching.length !== 1) {
      barriers.push(matching.length === 0 ? 'angular_legacy_interceptor_provider_absent' : 'angular_legacy_interceptor_provider_ambiguous');
      continue;
    }
    const match = matching[0];
    interceptors.push(inlineReference(arrays[0].record, match.method, `legacy-interceptor-${interceptors.length}`));
    providerReferences.push(
      inlineReference(arrays[0].record, match.node, `legacy-provider-${providerReferences.length}`),
      match.useClass,
    );
  }
  return { interceptors, providerReferences, barriers: unique(barriers), providerArray: arrays[0] };
}

function discoverAngularRegistration(records, modules) {
  const featureHelpers = [];
  for (const record of records) {
    for (const [name, node] of record.definitions) {
      const reference = { record, name, node };
      const recognized = recognizeInterceptorFeature(reference, modules);
      if (recognized) featureHelpers.push(recognized);
    }
  }
  const featureByIdentity = new Map(featureHelpers.map(helper => [referenceIdentity(helper.reference), helper]));
  const legacyFeatureHelpers = [];
  for (const record of records) {
    for (const [name, node] of record.definitions) {
      const reference = { record, name, node };
      const recognized = recognizeLegacyInterceptorFeature(reference, null, modules);
      if (recognized) legacyFeatureHelpers.push(recognized);
    }
  }
  const legacyFeatureByIdentity = new Map(legacyFeatureHelpers
    .map(helper => [referenceIdentity(helper.reference), helper]));
  const tokenIdentities = new Set([
    ...featureHelpers.map(helper => helper.tokenIdentity),
    ...legacyFeatureHelpers.map(helper => helper.functionalTokenIdentity),
  ]);
  const providerHelpers = [];
  for (const record of records) {
    for (const [name, node] of record.definitions) {
      const reference = { record, name, node };
      const recognized = recognizeHttpProvider(reference, tokenIdentities, modules);
      if (recognized) providerHelpers.push(recognized);
    }
  }
  const providerByIdentity = new Map(providerHelpers.map(helper => [referenceIdentity(helper.reference), helper]));
  const registrations = [];
  for (const record of records) {
    if (!record.ast) continue;
    for (const node of indexedNodes(record, 'CallExpression')) {
      const providerReference = resolveIdentifier(record, node.callee, modules);
      const provider = providerByIdentity.get(referenceIdentity(providerReference));
      if (!provider) continue;
      const interceptors = [...provider.builtins];
      const barriers = [];
      const featureReferences = [];
      const legacyFeatures = [];
      let functionalFeatureCount = 0;
      for (const argument of node.arguments ?? []) {
        if (argument?.type !== 'CallExpression') {
          barriers.push('angular_provider_feature_dynamic');
          continue;
        }
        const featureReference = resolveIdentifier(record, argument.callee, modules);
        const feature = featureByIdentity.get(referenceIdentity(featureReference));
        if (!feature || feature.tokenIdentity !== provider.tokenIdentity) {
          const legacyFeature = legacyFeatureByIdentity.get(referenceIdentity(featureReference));
          if (!legacyFeature || legacyFeature.functionalTokenIdentity !== provider.tokenIdentity) {
            barriers.push('angular_provider_feature_unrecognized');
            continue;
          }
          legacyFeatures.push(legacyFeature);
          featureReferences.push(
            legacyFeature.reference,
            legacyFeature.adapter.reference,
            legacyFeature.adapter.bridgeReference,
          );
          continue;
        }
        functionalFeatureCount += 1;
        featureReferences.push(feature.reference);
        const list = argument.arguments?.[0];
        if (list?.type !== 'ArrayExpression' || list.elements.some(element => !element || element.type === 'SpreadElement')) {
          barriers.push('angular_interceptor_list_dynamic');
          continue;
        }
        for (const [index, element] of list.elements.entries()) {
          const interceptor = resolveFunctionArgument(record, element, modules, `interceptor-${index}`);
          if (!interceptor) barriers.push('angular_interceptor_unresolved');
          else interceptors.push(interceptor);
        }
      }
      if (functionalFeatureCount > 0 && legacyFeatures.length > 0) barriers.push('angular_interceptor_modes_mixed');
      const legacyResolution = legacyFeatures.length > 0
        ? resolveLegacyClassInterceptors(records, { record, node }, legacyFeatures, modules)
        : { interceptors: [], providerReferences: [], barriers: [] };
      interceptors.push(...legacyResolution.interceptors);
      barriers.push(...legacyResolution.barriers);
      registrations.push({
        record,
        node,
        provider: provider.reference,
        featureReferences,
        providerReferences: legacyResolution.providerReferences,
        interceptors,
        barriers: unique(barriers),
        tokenIdentity: provider.tokenIdentity,
        framework: legacyFeatures.length > 0 ? 'angular-di-class-interceptors' : 'angular-functional-interceptors',
        legacyTokenIdentity: legacyFeatures.length === 1 ? legacyFeatures[0].adapter.legacyTokenIdentity : null,
      });
    }
  }
  return { featureHelpers, legacyFeatureHelpers, providerHelpers, registrations };
}

function isHttpClientClass(node) {
  const classNode = classFromNode(node);
  if (!classNode) return false;
  const methods = new Set((classNode.body?.body ?? [])
    .filter(item => ['ClassMethod', 'ClassPrivateMethod'].includes(item.type))
    .map(item => staticName(item.key))
    .filter(Boolean));
  return methods.has('request') && ['get', 'post', 'put', 'patch', 'delete'].filter(name => methods.has(name)).length >= 4;
}

function httpClientMethodScore(node) {
  const classNode = classFromNode(node);
  if (!classNode) return 0;
  const methods = new Set((classNode.body?.body ?? [])
    .filter(item => ['ClassMethod', 'ClassPrivateMethod'].includes(item.type))
    .map(item => staticName(item.key))
    .filter(Boolean));
  return (methods.has('request') ? 1 : 0)
    + ['get', 'post', 'put', 'patch', 'delete'].filter(name => methods.has(name)).length;
}

function containsResolvedHttpClient(record, node, modules) {
  let found = false;
  walk(node, null, candidate => {
    if (found || candidate.type !== 'Identifier') return;
    const reference = resolveReference(record, candidate.name, modules);
    if (reference && isHttpClientClass(reference.node)) found = true;
  });
  return found;
}

function rootProvidedClass(classNode) {
  const declarations = [];
  for (const item of classNode.body?.body ?? []) {
    if (item.type !== 'StaticBlock' && !item.static) continue;
    walk(item, null, node => {
      if (node.type !== 'ObjectExpression') return;
      const providedIn = objectProperty(node, 'providedIn')?.value;
      if (providedIn) declarations.push(staticStringValue(providedIn));
    });
  }
  return declarations.length === 1 && declarations[0] === 'root';
}

function injectionHelperAcceptsToken(reference) {
  const fn = functionFromNode(reference?.node);
  const tokenName = parameterName(fn?.params?.[0]);
  if (!fn || !tokenName) return false;
  let tokenReassigned = false;
  walk(fn.body, null, node => {
    if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier' && node.left.name === tokenName) tokenReassigned = true;
    if (node.type === 'UpdateExpression' && node.argument?.type === 'Identifier' && node.argument.name === tokenName) tokenReassigned = true;
  });
  const returns = functionReturnExpressions(fn);
  const returnedCall = returns.length === 1 ? returnedCallExpression(returns[0]) : null;
  return !tokenReassigned && returnedCall !== null
    && returnedCall.arguments.some(argument => argument?.type !== 'SpreadElement'
      && expressionContainsIdentifier(argument, tokenName));
}

function injectedClientProperties(record, classNode, modules) {
  const injected = new Map();
  const constructor = (classNode.body?.body ?? []).find(item => item.type === 'ClassMethod' && item.kind === 'constructor');
  if (constructor) {
    const params = constructor.params.map(parameterName);
    const assigned = new Map();
    walk(constructor.body, null, node => {
      if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
      if (node.left?.type !== 'MemberExpression' || node.left.object?.type !== 'ThisExpression') return;
      if (node.right?.type !== 'Identifier') return;
      const index = params.indexOf(node.right.name);
      const property = memberName(node.left);
      if (index >= 0 && property) assigned.set(index, property);
    });
    const clientIndexes = new Set();
    for (const item of classNode.body?.body ?? []) {
      if (item.type !== 'StaticBlock') continue;
      walk(item, null, node => {
        if (node.type !== 'NewExpression') return;
        for (const [index, argument] of (node.arguments ?? []).entries()) {
          if (argument?.type !== 'SpreadElement' && containsResolvedHttpClient(record, argument, modules)) clientIndexes.add(index);
        }
      });
    }
    for (const index of clientIndexes) {
      const property = assigned.get(index);
      if (property) injected.set(property, { mode: 'constructor-factory', node: classNode });
    }
  }
  for (const item of classNode.body?.body ?? []) {
    if (!['ClassProperty', 'PropertyDefinition'].includes(item.type)
      || item.static || item.computed || !item.value) continue;
    const property = staticName(item.key);
    const call = item.value;
    if (!property || !['CallExpression', 'OptionalCallExpression'].includes(call.type)
      || call.optional || call.arguments?.length !== 1 || call.arguments[0]?.type === 'SpreadElement'
      || call.callee?.type !== 'Identifier') continue;
    const helperReference = resolveReference(record, call.callee.name, modules);
    const tokenReference = resolveIdentifier(record, call.arguments[0], modules);
    if (!injectionHelperAcceptsToken(helperReference) || !tokenReference || !isHttpClientClass(tokenReference.node)) continue;
    injected.set(property, {
      mode: 'class-field-inject',
      node: item,
      helperReference,
      tokenReference,
    });
  }
  return injected;
}

function discoverAngularSinks(records, modules) {
  const sinks = new Map();
  const receiverEvidence = new Map();
  const influencedRecords = new Set();
  let rootProvidedClassCount = 0;
  let fieldInjectionCandidateCount = 0;
  let fieldInjectionHelperCount = 0;
  let fieldInjectionTokenCount = 0;
  let structuralHttpClientTokenCount = 0;
  let maximumHttpClientMethodScore = 0;
  for (const record of records) {
    if (!record.ast) continue;
    for (const classNode of indexedNodes(record, 'ClassDeclaration', 'ClassExpression')) {
      if (!rootProvidedClass(classNode)) continue;
      influencedRecords.add(record);
      rootProvidedClassCount += 1;
      for (const item of classNode.body?.body ?? []) {
        if (!['ClassProperty', 'PropertyDefinition'].includes(item.type) || item.static || item.computed
          || !['CallExpression', 'OptionalCallExpression'].includes(item.value?.type)
          || item.value.optional || item.value.arguments?.length !== 1
          || item.value.arguments[0]?.type === 'SpreadElement' || item.value.callee?.type !== 'Identifier') continue;
        fieldInjectionCandidateCount += 1;
        const helper = resolveReference(record, item.value.callee.name, modules);
        const token = resolveIdentifier(record, item.value.arguments[0], modules);
        if (injectionHelperAcceptsToken(helper)) fieldInjectionHelperCount += 1;
        if (token) fieldInjectionTokenCount += 1;
        if (token) maximumHttpClientMethodScore = Math.max(maximumHttpClientMethodScore, httpClientMethodScore(token.node));
        if (token && isHttpClientClass(token.node)) structuralHttpClientTokenCount += 1;
      }
      const properties = injectedClientProperties(record, classNode, modules);
      if (properties.size === 0) continue;
      for (const method of classNode.body?.body ?? []) {
        if (!['ClassMethod', 'ClassPrivateMethod'].includes(method.type)) continue;
        walk(method.body, null, node => {
          if (!['CallExpression', 'OptionalCallExpression'].includes(node.type)) return;
          const callee = node.callee;
          if (!['MemberExpression', 'OptionalMemberExpression'].includes(callee?.type)) return;
          const methodName = memberName(callee)?.toLowerCase();
          const receiver = callee.object;
          if (!HTTP_METHODS.has(methodName)
            || receiver?.type !== 'MemberExpression'
            || receiver.object?.type !== 'ThisExpression'
            || !properties.has(memberName(receiver))) return;
          const key = `${record.url}#${node.start}`;
          sinks.set(key, {
            record,
            node,
            method: methodName,
            methodNode: method,
            receiverProperty: memberName(receiver),
            injection: properties.get(memberName(receiver)),
            classNode,
          });
          receiverEvidence.set(key, { record, node: classNode });
        });
      }
    }
  }
  return {
    sinks,
    receiverEvidence,
    influencedRecords,
    rootProvidedClassCount,
    fieldInjectionCandidateCount,
    fieldInjectionHelperCount,
    fieldInjectionTokenCount,
    structuralHttpClientTokenCount,
    maximumHttpClientMethodScore,
  };
}

function tacticReferenceProjection(reference) {
  if (!reference?.record || !reference.node) return null;
  return {
    artifactUrl: reference.record.url,
    name: reference.name ?? null,
    astPath: astPath(reference.record, reference.node),
    semanticSha256: semanticNodeSha256(reference.node),
  };
}

function angularResolutionDiscoveryProjection(registrationDiscovery, sinkDiscovery) {
  const helpers = values => values.map(item => ({
    reference: tacticReferenceProjection(item.reference),
  }));
  return {
    schema: 'apc-angular-resolution-discovery.v1',
    featureHelpers: helpers(registrationDiscovery.featureHelpers),
    legacyFeatureHelpers: helpers(registrationDiscovery.legacyFeatureHelpers),
    providerHelpers: helpers(registrationDiscovery.providerHelpers),
    registrations: registrationDiscovery.registrations.map(item => ({
      framework: item.framework,
      tokenIdentity: item.tokenIdentity,
      legacyTokenIdentity: item.legacyTokenIdentity ?? null,
      barriers: item.barriers.map(value => value),
      calleeLocalName: item.node.callee?.type === 'Identifier' ? item.node.callee.name : null,
      registration: tacticReferenceProjection({
        record: item.record,
        node: item.node,
        name: 'registration',
      }),
      provider: tacticReferenceProjection(item.provider),
      featureReferences: item.featureReferences.map(tacticReferenceProjection),
      providerReferences: (item.providerReferences ?? []).map(tacticReferenceProjection),
      interceptors: item.interceptors.map(tacticReferenceProjection),
    })),
    sinks: [...sinkDiscovery.sinks.values()].map(item => {
      const injectionCall = item.injection?.mode === 'class-field-inject'
        ? item.injection.node?.value
        : null;
      return {
        method: item.method,
        receiverProperty: item.receiverProperty,
        injectionMode: item.injection?.mode ?? null,
        helperLocalName: injectionCall?.callee?.type === 'Identifier'
          ? injectionCall.callee.name
          : null,
        tokenLocalName: injectionCall?.arguments?.[0]?.type === 'Identifier'
          ? injectionCall.arguments[0].name
          : null,
        sink: tacticReferenceProjection({ record: item.record, node: item.node, name: 'sink' }),
        methodNode: tacticReferenceProjection({ record: item.record, node: item.methodNode, name: 'method' }),
        classNode: tacticReferenceProjection({ record: item.record, node: item.classNode, name: 'class' }),
        injection: tacticReferenceProjection(item.injection ? {
          record: item.record,
          node: item.injection.node,
          name: 'injection',
        } : null),
        helperReference: tacticReferenceProjection(item.injection?.helperReference),
        tokenReference: tacticReferenceProjection(item.injection?.tokenReference),
      };
    }),
    influencedArtifactUrls: [...sinkDiscovery.influencedRecords].map(record => record.url),
    metrics: {
      rootProvidedClassCount: sinkDiscovery.rootProvidedClassCount,
      fieldInjectionCandidateCount: sinkDiscovery.fieldInjectionCandidateCount,
      fieldInjectionHelperCount: sinkDiscovery.fieldInjectionHelperCount,
      fieldInjectionTokenCount: sinkDiscovery.fieldInjectionTokenCount,
      structuralHttpClientTokenCount: sinkDiscovery.structuralHttpClientTokenCount,
      maximumHttpClientMethodScore: sinkDiscovery.maximumHttpClientMethodScore,
    },
  };
}

function materializeTacticReference(reference, records) {
  if (!reference) return null;
  const record = records.get(reference.artifactUrl);
  const node = record ? nodeAtAstPath(record.ast, reference.astPath) : null;
  if (!node || semanticNodeSha256(node) !== reference.semanticSha256) {
    throw new TypeError('Angular candidate resolution selector did not rematerialize');
  }
  return { record, node, name: reference.name };
}

function hydrateAngularResolutionDiscovery(discovery, records) {
  const helpers = values => values.map(item => ({
    reference: materializeTacticReference(item.reference, records),
  }));
  const registrations = discovery.registrations.map(item => {
    const registration = materializeTacticReference(item.registration, records);
    return {
      record: registration.record,
      node: registration.node,
      provider: materializeTacticReference(item.provider, records),
      featureReferences: item.featureReferences.map(reference =>
        materializeTacticReference(reference, records)),
      providerReferences: item.providerReferences.map(reference =>
        materializeTacticReference(reference, records)),
      interceptors: item.interceptors.map(reference => materializeTacticReference(reference, records)),
      barriers: item.barriers.map(value => value),
      tokenIdentity: item.tokenIdentity,
      framework: item.framework,
      legacyTokenIdentity: item.legacyTokenIdentity,
    };
  });
  const sinks = new Map();
  const receiverEvidence = new Map();
  for (const item of discovery.sinks) {
    const sink = materializeTacticReference(item.sink, records);
    const methodNode = materializeTacticReference(item.methodNode, records);
    const classNode = materializeTacticReference(item.classNode, records);
    const injection = item.injection ? {
      mode: item.injectionMode,
      node: materializeTacticReference(item.injection, records).node,
      helperReference: materializeTacticReference(item.helperReference, records),
      tokenReference: materializeTacticReference(item.tokenReference, records),
    } : null;
    const key = `${sink.record.url}#${sink.node.start}`;
    sinks.set(key, {
      record: sink.record,
      node: sink.node,
      method: item.method,
      methodNode: methodNode.node,
      receiverProperty: item.receiverProperty,
      injection,
      classNode: classNode.node,
    });
    receiverEvidence.set(key, { record: classNode.record, node: classNode.node });
  }
  return {
    registrationDiscovery: {
      featureHelpers: helpers(discovery.featureHelpers),
      legacyFeatureHelpers: helpers(discovery.legacyFeatureHelpers),
      providerHelpers: helpers(discovery.providerHelpers),
      registrations,
    },
    sinkDiscovery: {
      sinks,
      receiverEvidence,
      influencedRecords: new Set(discovery.influencedArtifactUrls.map(url => {
        const record = records.get(url);
        if (!record) throw new TypeError('Angular candidate resolution influenced artifact is missing');
        return record;
      })),
      ...discovery.metrics,
    },
  };
}

function angularRegistrationTacticInput(registrationDiscovery, durableProjection) {
  return {
    registrations: registrationDiscovery.registrations.map(registration => {
      const projection = durableProjection ? {
          framework: registration.framework,
          tokenIdentity: registration.tokenIdentity,
          provider: tacticReferenceProjection(registration.provider),
          featureReferences: registration.featureReferences.map(tacticReferenceProjection),
          providerReferences: (registration.providerReferences ?? []).map(tacticReferenceProjection),
          interceptors: registration.interceptors.map(tacticReferenceProjection),
          registration: tacticReferenceProjection({
            record: registration.record,
            node: registration.node,
            name: 'registration',
          }),
        } : null;
      return {
        projectionSha256: projection
          ? sha256(`APC-ANGULAR-REGISTRATION-PROJECTION-V1\0${canonicalJson(projection)}`)
          : '0'.repeat(64),
        framework: registration.framework,
        tokenIdentity: registration.tokenIdentity,
        interceptorCount: registration.interceptors.length,
        barriers: registration.barriers.map(value => value),
      };
    }),
  };
}

function sinkLookupKey(sourceUrl, nodeStart) {
  return sha256(`APC-ANGULAR-SINK-LOOKUP-V1\0${sourceUrl}\0${nodeStart}`);
}

function angularSinkTacticInput(operations, sinkDiscovery, durableProjection) {
  const sinksByLookupKey = {};
  for (const operation of operations ?? []) {
    const sink = sinkDiscovery.sinks.get(`${operation.sourceUrl}#${operation.nodeStart}`);
    if (!sink) continue;
    const lookupKey = sinkLookupKey(sink.record.url, sink.node.start);
    if (sinksByLookupKey[lookupKey]) continue;
    const projection = durableProjection ? {
        sourceUrl: sink.record.url,
        nodeStart: sink.node.start,
        method: sink.method,
        receiverProperty: sink.receiverProperty,
        sink: tacticReferenceProjection({ record: sink.record, node: sink.node, name: 'sink' }),
        methodNode: tacticReferenceProjection({ record: sink.record, node: sink.methodNode, name: 'method' }),
        classNode: tacticReferenceProjection({ record: sink.record, node: sink.classNode, name: 'class' }),
        injectionMode: sink.injection?.mode ?? null,
        injection: tacticReferenceProjection(sink.injection ? {
          record: sink.record,
          node: sink.injection.node,
          name: 'injection',
        } : null),
        helperReference: tacticReferenceProjection(sink.injection?.helperReference),
        tokenReference: tacticReferenceProjection(sink.injection?.tokenReference),
      } : null;
    sinksByLookupKey[lookupKey] = {
      projectionSha256: projection
        ? sha256(`APC-ANGULAR-SINK-PROJECTION-V1\0${canonicalJson(projection)}`)
        : '0'.repeat(64),
    };
  }
  return {
    sinkCandidateCount: sinkDiscovery.sinks.size,
    operations: (operations ?? []).map(operation => ({
      operationId: operation.id,
      lookupKey: sinkLookupKey(operation.sourceUrl, operation.nodeStart),
      reconciliationEligible: operation.destinationProof?.status !== 'proved'
        && operation.destinationProof?.sourceClass === 'framework-client-call',
    })),
    sinksByLookupKey,
  };
}

function angularTacticState({ records, modules, operations, emitProducts, reusableDiscovery = null }) {
  const hydrated = reusableDiscovery
    ? hydrateAngularResolutionDiscovery(reusableDiscovery, modules)
    : null;
  const registrationDiscovery = hydrated?.registrationDiscovery
    ?? discoverAngularRegistration(records, modules);
  const sinkDiscovery = hydrated?.sinkDiscovery ?? discoverAngularSinks(records, modules);
  const registrationInput = angularRegistrationTacticInput(registrationDiscovery, emitProducts);
  const sinkInput = angularSinkTacticInput(operations, sinkDiscovery, emitProducts);
  const registration = evaluateAngularRegistrationTactic(registrationInput);
  const injectedSink = evaluateAngularInjectedSinkTactic(sinkInput);
  return {
    registrationDiscovery,
    sinkDiscovery,
    registrationInput,
    sinkInput,
    registration,
    injectedSink,
    products: emitProducts
      ? compileAngularClientFlowTacticProducts({ registrationInput, sinkInput })
      : null,
  };
}

export function compileClosedClientFlowTacticProductAudit({
  operations,
  artifacts,
  analysisArena = null,
} = {}) {
  const records = (artifacts ?? []).map(artifact => parseArtifact(artifact, analysisArena));
  const modules = new Map(records.map(record => [record.url, record]));
  const state = angularTacticState({ records, modules, operations, emitProducts: true });
  return {
    schema: 'apc-closed-client-flow-tactic-product-audit.v1',
    registrationInput: state.registrationInput,
    sinkInput: state.sinkInput,
    registration: state.registration,
    injectedSink: state.injectedSink,
    candidateDiscovery: {
      registrations: state.registrationDiscovery.registrations.map(item => ({
        artifactUrl: item.record.url,
        nodeStart: item.node.start,
        nodeEnd: item.node.end,
        framework: item.framework,
      })),
      sinks: [...state.sinkDiscovery.sinks.values()].map(item => ({
        artifactUrl: item.record.url,
        nodeStart: item.node.start,
        nodeEnd: item.node.end,
        classStart: item.classNode.start,
        classEnd: item.classNode.end,
        method: item.method,
        receiverProperty: item.receiverProperty,
      })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl)
        || left.nodeStart - right.nodeStart),
    },
    resolutionDiscovery: angularResolutionDiscoveryProjection(
      state.registrationDiscovery,
      state.sinkDiscovery,
    ),
    products: state.products,
    artifactRootSha256: sha256(`APC-CLOSED-CLIENT-FLOW-TACTIC-AUDIT-ARTIFACTS-V1\0${canonicalJson(
      records.map(record => ({
        artifactUrl: record.url,
        artifactBodySha256: record.bodySha256 ?? sha256(Buffer.from(record.source, 'utf8')),
      })),
    )}`),
    authority: false,
  };
}

export function compileClosedClientFlowCandidateResolutionBundle({
  operations = [],
  artifacts,
  frontierProducts = null,
  moduleInterfaceProducts = null,
  analysisArena = null,
} = {}) {
  if (!Array.isArray(artifacts) || artifacts.length === 0) {
    throw new TypeError('client-flow candidate resolution requires artifacts');
  }
  const currentFrontiers = frontierProducts
    ?? artifacts.map(artifact => compileAngularCandidateFrontierProduct({ artifact }));
  const currentInterfaces = moduleInterfaceProducts
    ?? artifacts.map(artifact => compileClientFlowSparseModuleInterfaceProduct({ artifact }));
  const audit = compileClosedClientFlowTacticProductAudit({ operations, artifacts, analysisArena });
  const product = compileAngularCandidateResolutionProduct({
    artifacts,
    frontierProducts: currentFrontiers,
    moduleInterfaceProducts: currentInterfaces,
    discovery: audit.resolutionDiscovery,
  });
  return {
    schema: 'apc-closed-client-flow-candidate-resolution-bundle.v1',
    product,
    frontierProducts: currentFrontiers,
    moduleInterfaceProducts: currentInterfaces,
    authority: false,
  };
}

function transparentExpression(node) {
  let current = node;
  while (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression'].includes(current?.type)) {
    current = current.expression;
  }
  return current;
}

function exactObjectField(node, name) {
  const value = transparentExpression(node);
  if (value?.type !== 'ObjectExpression' || value.properties.some(property => property.type === 'SpreadElement')) return null;
  const matches = value.properties.filter(property => property.type === 'ObjectProperty'
    && !property.computed && !property.method && staticName(property.key) === name);
  return matches.length === 1 ? matches[0] : null;
}

function exactClassField(classNode, name) {
  const matches = (classNode?.body?.body ?? []).filter(item => ['ClassProperty', 'PropertyDefinition'].includes(item.type)
    && !item.static && !item.computed && item.value && staticName(item.key) === name);
  return matches.length === 1 ? matches[0] : null;
}

function exactMemberPath(node) {
  const value = transparentExpression(node);
  if (value?.type === 'Identifier') return [value.name];
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(value?.type) || value.computed) return null;
  const base = exactMemberPath(value.object);
  const property = memberName(value);
  return base && property ? [...base, property] : null;
}

function uniqueArgumentForPath(path, argumentNames = []) {
  if (!Array.isArray(path) || path.length < 1) return null;
  const names = unique(argumentNames);
  const tiers = [path.join('.'), path.slice(1).join('.'), path.at(-1)].filter(Boolean);
  for (const candidate of tiers) {
    const matches = names.filter(name => name === candidate || name.endsWith(`.${candidate}`));
    if (matches.length === 1) return matches[0];
    if (matches.length > 1) return null;
  }
  return null;
}

function strictLiteralChoice(node, params, argumentNames, placeholder) {
  const value = transparentExpression(node);
  const test = transparentExpression(value?.test);
  if (value?.type !== 'ConditionalExpression' || test?.type !== 'BinaryExpression'
    || !['===', '!=='].includes(test.operator)) return null;
  const leftPath = exactMemberPath(test.left);
  const rightPath = exactMemberPath(test.right);
  const leftLiteral = staticStringValue(test.left);
  const rightLiteral = staticStringValue(test.right);
  const path = leftPath && rightLiteral !== null ? leftPath
    : rightPath && leftLiteral !== null ? rightPath : null;
  const comparedValue = rightLiteral ?? leftLiteral;
  if (!path || !params.has(path[0]) || comparedValue === null) return null;
  const whenTrue = staticStringValue(value.consequent);
  const whenFalse = staticStringValue(value.alternate);
  const argumentName = uniqueArgumentForPath(path, argumentNames);
  if (whenTrue === null || whenFalse === null || !argumentName
    || Buffer.byteLength(comparedValue, 'utf8') > 256
    || Buffer.byteLength(whenTrue, 'utf8') > 2_048
    || Buffer.byteLength(whenFalse, 'utf8') > 2_048) return null;
  return {
    template: `{${placeholder}}`,
    symbols: [argumentName],
    anchors: [],
    urlBindings: [{
      kind: 'strict-equality-choice',
      placeholder,
      argumentName,
      operator: test.operator,
      comparedValue,
      whenTrue,
      whenFalse,
    }],
  };
}

function linkedStringExpression({
  record,
  node,
  modules,
  params,
  classNode = null,
  argumentNames = [],
  seenReferences = new Set(),
  seenFields = new Set(),
  depth = 0,
}) {
  const value = transparentExpression(node);
  if (!value || depth > 32) return { template: null, symbols: [], anchors: [] };
  if (value.type === 'StringLiteral' || value.type === 'NumericLiteral') {
    return { template: String(value.value), symbols: [], anchors: [] };
  }
  if (value.type === 'Identifier') {
    if (params.has(value.name)) return { template: `{${value.name}}`, symbols: [value.name], anchors: [] };
    const reference = resolveReference(record, value.name, modules);
    const identity = referenceIdentity(reference);
    if (!reference || !identity || seenReferences.has(identity)) {
      return { template: null, symbols: [value.name], anchors: [] };
    }
    const resolved = linkedStringExpression({
      record: reference.record,
      node: reference.node,
      modules,
      params,
      argumentNames,
      seenReferences: new Set([...seenReferences, identity]),
      seenFields,
      depth: depth + 1,
    });
    return { ...resolved, anchors: [{ record: reference.record, node: reference.node }, ...resolved.anchors] };
  }
  if (value.type === 'TemplateLiteral') {
    let template = '';
    const symbols = [];
    const anchors = [];
    const urlBindings = [];
    for (let index = 0; index < value.quasis.length; index += 1) {
      template += value.quasis[index].value.cooked ?? value.quasis[index].value.raw ?? '';
      if (!value.expressions[index]) continue;
      const part = linkedStringExpression({
        record,
        node: value.expressions[index],
        modules,
        params,
        classNode,
        argumentNames,
        seenReferences,
        seenFields,
        depth: depth + 1,
      });
      if (part.template === null) return { template: null, symbols: unique([...symbols, ...part.symbols]), anchors: [...anchors, ...part.anchors] };
      template += part.template;
      symbols.push(...part.symbols);
      anchors.push(...part.anchors);
      urlBindings.push(...(part.urlBindings ?? []));
    }
    return { template, symbols: unique(symbols), anchors, urlBindings };
  }
  if (value.type === 'BinaryExpression' && value.operator === '+') {
    const left = linkedStringExpression({ record, node: value.left, modules, params, classNode, argumentNames, seenReferences, seenFields, depth: depth + 1 });
    const right = linkedStringExpression({ record, node: value.right, modules, params, classNode, argumentNames, seenReferences, seenFields, depth: depth + 1 });
    return {
      template: left.template === null || right.template === null ? null : `${left.template}${right.template}`,
      symbols: unique([...left.symbols, ...right.symbols]),
      anchors: [...left.anchors, ...right.anchors],
      urlBindings: [...(left.urlBindings ?? []), ...(right.urlBindings ?? [])],
    };
  }
  if (value.type === 'ConditionalExpression') {
    return strictLiteralChoice(value, params, argumentNames, `apc_choice_${value.start ?? depth}`)
      ?? { template: null, symbols: [], anchors: [], urlBindings: [] };
  }
  if (['MemberExpression', 'OptionalMemberExpression'].includes(value.type) && !value.computed) {
    const property = memberName(value);
    if (!property) return { template: null, symbols: [], anchors: [] };
    const parameterPath = exactMemberPath(value);
    if (parameterPath && params.has(parameterPath[0])) {
      const argumentName = uniqueArgumentForPath(parameterPath, argumentNames);
      return argumentName
        ? { template: `{${argumentName}}`, symbols: [argumentName], anchors: [], urlBindings: [] }
        : { template: null, symbols: [parameterPath.join('.')], anchors: [], urlBindings: [] };
    }
    if (value.object?.type === 'ThisExpression') {
      const fieldIdentity = `${record.url}\u0000${classNode?.start ?? -1}\u0000${property}`;
      const field = exactClassField(classNode, property);
      if (!field || seenFields.has(fieldIdentity)) return { template: null, symbols: [property], anchors: [] };
      const resolved = linkedStringExpression({
        record,
        node: field.value,
        modules,
        params,
        classNode,
        argumentNames,
        seenReferences,
        seenFields: new Set([...seenFields, fieldIdentity]),
        depth: depth + 1,
      });
      return { ...resolved, anchors: [{ record, node: field }, ...resolved.anchors] };
    }
    if (value.object?.type === 'Identifier') {
      const reference = resolveReference(record, value.object.name, modules);
      const identity = referenceIdentity(reference);
      const field = exactObjectField(reference?.node, property);
      if (!reference || !identity || !field || seenReferences.has(identity)) {
        return { template: null, symbols: unique([value.object.name, property]), anchors: [] };
      }
      const resolved = linkedStringExpression({
        record: reference.record,
        node: field.value,
        modules,
        params,
        argumentNames,
        seenReferences: new Set([...seenReferences, identity]),
        seenFields,
        depth: depth + 1,
      });
      return {
        ...resolved,
        anchors: [{ record: reference.record, node: reference.node }, { record: reference.record, node: field }, ...resolved.anchors],
      };
    }
  }
  return { template: null, symbols: [], anchors: [] };
}

function directCallable(node) {
  return ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node?.type) ? node : null;
}

function unwrapSequence(node) {
  if (node?.type !== 'SequenceExpression') return node;
  return unwrapSequence(node.expressions.at(-1));
}

function webpackRequireTarget(node, requireName) {
  if (!requireName) return null;
  const value = unwrapSequence(node);
  if (value?.type !== 'CallExpression' || value.callee?.type !== 'Identifier' || value.callee.name !== requireName) return null;
  const id = staticName(value.arguments?.[0]);
  return id && value.arguments.length === 1 ? id : null;
}

function discoverWebpackModules(records) {
  const candidates = new Map();
  const candidateRecords = new Set();
  for (const record of records) {
    if (!record.ast) continue;
    for (const node of indexedNodes(record, 'ObjectProperty')) {
      const id = staticName(node.key);
      const factory = directCallable(node.value);
      if (!id || !factory || factory.params.length < 2) continue;
      const moduleName = parameterName(factory.params[0]);
      const exportsName = parameterName(factory.params[1]);
      const requireName = parameterName(factory.params[2]) ?? null;
      if (!moduleName || !exportsName) continue;
      let webpackSemantics = false;
      walk(factory.body, null, candidate => {
        if (requireName && candidate.type === 'CallExpression' && candidate.callee?.type === 'Identifier'
          && candidate.callee.name === requireName && staticName(candidate.arguments?.[0])) webpackSemantics = true;
        if (candidate.type === 'AssignmentExpression' && candidate.left?.type === 'MemberExpression'
          && candidate.left.object?.type === 'Identifier' && candidate.left.object.name === moduleName
          && memberName(candidate.left) === 'exports') webpackSemantics = true;
        if (requireName && candidate.type === 'CallExpression' && candidate.callee?.type === 'MemberExpression'
          && candidate.callee.object?.type === 'Identifier' && candidate.callee.object.name === requireName
          && ['d', 'n', 'r'].includes(memberName(candidate.callee) ?? '')) webpackSemantics = true;
      });
      if (!webpackSemantics) continue;
      candidateRecords.add(record);
      const entry = { id, record, node, factory, moduleName, exportsName, requireName };
      const list = candidates.get(id) ?? [];
      list.push(entry);
      candidates.set(id, list);
    }
  }
  const modules = new Map();
  const ambiguousIds = [];
  for (const [id, entries] of candidates) {
    const byLocation = new Map(entries.map(entry => [`${entry.record.url}#${entry.node.start}`, entry]));
    if (byLocation.size === 1) modules.set(id, [...byLocation.values()][0]);
    else ambiguousIds.push(id);
  }
  return { modules, ambiguousIds: unique(ambiguousIds), candidateRecords };
}

function webpackExportTarget(module) {
  let target = null;
  let ambiguous = false;
  walk(module.factory.body, null, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    if (node.left?.type !== 'MemberExpression' || node.left.object?.type !== 'Identifier'
      || node.left.object.name !== module.moduleName || memberName(node.left) !== 'exports') return;
    const candidate = webpackRequireTarget(node.right, module.requireName);
    if (!candidate) return;
    if (target && target !== candidate) ambiguous = true;
    target = candidate;
  });
  return ambiguous ? null : target;
}

function recognizeAxiosRoot(module) {
  const exportedProperties = new Set();
  let exportsDefault = false;
  let exportsAssigned = false;
  let constructsClient = false;
  let bindsRequestPrototype = false;
  walk(module.factory.body, null, node => {
    if (node.type === 'NewExpression') constructsClient = true;
    if (node.type === 'MemberExpression' && memberName(node) === 'request'
      && node.object?.type === 'MemberExpression' && memberName(node.object) === 'prototype') {
      bindsRequestPrototype = true;
    }
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const name = memberName(node.left);
    if (name) exportedProperties.add(name);
    if (node.left?.type === 'MemberExpression' && node.left.object?.type === 'Identifier'
      && node.left.object.name === module.moduleName && name === 'exports') exportsAssigned = true;
    if (node.left?.type === 'MemberExpression' && name === 'default'
      && node.left.object?.type === 'MemberExpression'
      && node.left.object.object?.type === 'Identifier'
      && node.left.object.object.name === module.moduleName
      && memberName(node.left.object) === 'exports') exportsDefault = true;
  });
  const signature = ['Axios', 'Cancel', 'CancelToken', 'VERSION', 'all', 'spread', 'isCancel', 'isAxiosError'];
  const matched = signature.filter(name => exportedProperties.has(name));
  return exportsAssigned && exportsDefault && exportedProperties.has('create')
    && constructsClient && bindsRequestPrototype && matched.length >= 7
    ? { module, matchedProperties: matched.sort() }
    : null;
}

function resolvedWebpackRoot(id, reexports, roots, seen = new Set()) {
  if (seen.has(id)) return null;
  if (roots.has(id)) return id;
  const target = reexports.get(id);
  if (!target) return null;
  return resolvedWebpackRoot(target, reexports, roots, new Set([...seen, id]));
}

function axiosVersion(root, webpackModules) {
  let versionModuleId = null;
  walk(root.module.factory.body, null, node => {
    if (versionModuleId || node.type !== 'AssignmentExpression' || memberName(node.left) !== 'VERSION') return;
    const right = node.right;
    if (right?.type !== 'MemberExpression' || memberName(right) !== 'version') return;
    versionModuleId = webpackRequireTarget(right.object, root.module.requireName);
  });
  const versionModule = webpackModules.get(versionModuleId);
  if (!versionModule) return null;
  let version = null;
  walk(versionModule.factory.body, null, node => {
    if (version || node.type !== 'ObjectProperty' || staticName(node.key) !== 'version') return;
    if (node.value?.type === 'StringLiteral' && /^\d+\.\d+\.\d+$/u.test(node.value.value)) version = node.value.value;
  });
  return version;
}

function axiosAliases(module, reexports, roots) {
  const direct = new Set();
  const interop = new Set();
  walk(module.factory.body, null, node => {
    if (node.type !== 'VariableDeclarator' || node.id?.type !== 'Identifier') return;
    const targetId = webpackRequireTarget(node.init, module.requireName);
    if (targetId && resolvedWebpackRoot(targetId, reexports, roots)) direct.add(node.id.name);
  });
  let changed = true;
  while (changed) {
    changed = false;
    walk(module.factory.body, null, node => {
      if (node.type !== 'VariableDeclarator' || node.id?.type !== 'Identifier') return;
      const value = unwrapSequence(node.init);
      if (value?.type === 'Identifier' && direct.has(value.name) && !direct.has(node.id.name)) {
        direct.add(node.id.name);
        changed = true;
        return;
      }
      if (value?.type === 'CallExpression' && value.callee?.type === 'MemberExpression'
        && value.callee.object?.type === 'Identifier' && value.callee.object.name === module.requireName
        && memberName(value.callee) === 'n' && value.arguments?.[0]?.type === 'Identifier'
        && direct.has(value.arguments[0].name) && !interop.has(node.id.name)) {
        interop.add(node.id.name);
        changed = true;
      }
    });
  }
  return { direct, interop };
}

function isAxiosRootExpression(node, aliases) {
  if (node?.type === 'Identifier' && aliases.direct.has(node.name)) return true;
  if (node?.type !== 'MemberExpression' || node.computed && !staticName(node.property)) return false;
  const name = memberName(node);
  return node.object?.type === 'Identifier'
    && (aliases.interop.has(node.object.name) && ['a', 'default'].includes(name)
      || aliases.direct.has(node.object.name) && name === 'default');
}

function axiosMemberPath(node, aliases) {
  if (isAxiosRootExpression(node, aliases)) return [];
  if (node?.type !== 'MemberExpression') return null;
  const prefix = axiosMemberPath(node.object, aliases);
  const name = memberName(node);
  return prefix && name ? [...prefix, name] : null;
}

function containsAxiosRoot(node, aliases) {
  let found = false;
  walk(node, null, candidate => {
    if (!found && isAxiosRootExpression(candidate, aliases)) found = true;
  });
  return found;
}

function requestOptionsClosedForAxios(sink) {
  const method = sink.method.toUpperCase();
  const optionIndex = ['POST', 'PUT', 'PATCH'].includes(method) ? 2 : 1;
  const options = sink.node.arguments?.[optionIndex];
  if (!options) return { closed: true };
  if (options.type !== 'ObjectExpression' || options.properties.some(property => property.type === 'SpreadElement')) {
    return { closed: false, reasonCode: 'axios_request_options_dynamic' };
  }
  const destinationKeys = ['adapter', 'allowAbsoluteUrls', 'baseURL', 'params', 'paramsSerializer', 'transformRequest', 'url'];
  if (options.properties.some(property => property.type === 'ObjectProperty'
    && destinationKeys.includes(staticName(property.key)))) {
    return { closed: false, reasonCode: 'axios_request_destination_options_unlowered' };
  }
  return { closed: true };
}

function discoverAxiosWebpack(records) {
  const discovery = discoverWebpackModules(records);
  const reexports = new Map();
  for (const [id, module] of discovery.modules) {
    const target = webpackExportTarget(module);
    if (target) reexports.set(id, target);
  }
  const rootEntries = [...discovery.modules.values()].map(recognizeAxiosRoot).filter(Boolean);
  const roots = new Set(rootEntries.map(root => root.module.id));
  const rootById = new Map(rootEntries.map(root => [root.module.id, root]));
  const sinks = new Map();
  const consumers = [];
  const barriers = [];
  for (const module of discovery.modules.values()) {
    if (roots.has(module.id) || reexports.has(module.id)) continue;
    const aliases = axiosAliases(module, reexports, roots);
    if (aliases.direct.size === 0) continue;
    const rootIds = unique([...aliases.direct].flatMap(alias => {
      let target = null;
      walk(module.factory.body, null, node => {
        if (target || node.type !== 'VariableDeclarator' || node.id?.type !== 'Identifier' || node.id.name !== alias) return;
        const id = webpackRequireTarget(node.init, module.requireName);
        target = id ? resolvedWebpackRoot(id, reexports, roots) : null;
      });
      return target ? [target] : [];
    }));
    if (rootIds.length !== 1) {
      barriers.push('axios_root_binding_ambiguous');
      continue;
    }
    consumers.push({ module, aliases, rootId: rootIds[0] });
    walk(module.factory.body, null, (node, parent) => {
      if (node.type === 'AssignmentExpression') {
        const path = axiosMemberPath(node.left, aliases);
        if (path) barriers.push('axios_default_state_mutated');
        if (containsAxiosRoot(node.right, aliases)
          && !(parent?.type === 'VariableDeclarator' && parent.init === node)) barriers.push('axios_instance_escapes');
      }
      if (node.type === 'UpdateExpression' && axiosMemberPath(node.argument, aliases)) barriers.push('axios_default_state_mutated');
      if (node.type !== 'CallExpression') return;
      const path = axiosMemberPath(node.callee, aliases);
      if (path?.[0] === 'interceptors' && path[1] === 'request') barriers.push('axios_request_interceptor_state_dynamic');
      if (path && HTTP_METHODS.has(path.at(-1)?.toLowerCase())) {
        const method = path.at(-1).toLowerCase();
        sinks.set(`${module.record.url}#${node.start}`, {
          module,
          root: rootById.get(rootIds[0]),
          node,
          method,
          aliases,
        });
        return;
      }
      const webpackInterop = node.callee?.type === 'MemberExpression'
        && node.callee.object?.type === 'Identifier' && node.callee.object.name === module.requireName
        && memberName(node.callee) === 'n';
      if (!webpackInterop && (node.arguments ?? []).some(argument => containsAxiosRoot(argument, aliases))) {
        barriers.push('axios_instance_escapes');
      }
    });
  }
  const versions = unique(rootEntries.map(root => axiosVersion(root, discovery.modules)));
  const core = rootEntries.length === 1 && barriers.length === 0 ? {
    framework: 'axios-webpack-default',
    frameworkVersion: versions.length === 1 ? versions[0] : null,
    rootModule: rootEntries[0].module.id,
    rootArtifact: rootEntries[0].module.record.url,
    matchedProperties: rootEntries[0].matchedProperties,
    consumerModules: consumers.map(consumer => `${consumer.module.record.url}#${consumer.module.id}`).sort(),
  } : null;
  return {
    ...discovery,
    roots: rootEntries,
    consumers,
    sinks,
    barriers: unique(barriers),
    version: versions.length === 1 ? versions[0] : null,
    chainDigest: core ? sha256(canonicalJson(core)) : null,
  };
}

function reconcileAxiosWebpack({ operations, records, runtimeBaseUrl }) {
  const discovery = discoverAxiosWebpack(records);
  const diagnostics = [];
  let upgraded = 0;
  const closed = discovery.roots.length === 1 && discovery.barriers.length === 0 && discovery.chainDigest;
  if (discovery.sinks.size > 0 && !closed) {
    diagnostics.push(publicDiagnostic('axios_request_chain_unclosed', {
      barriers: discovery.roots.length !== 1
        ? unique(['axios_root_ambiguous', ...discovery.barriers])
        : discovery.barriers,
    }));
  }
  const reconciled = operations.map(operation => {
    if (operation.destinationProof?.status === 'proved' || operation.destinationProof?.sourceClass !== 'framework-client-call') return operation;
    const sink = discovery.sinks.get(`${operation.sourceUrl}#${operation.nodeStart}`);
    if (!sink || !closed || !operation.clientUrlTemplate || !/^https:\/\//iu.test(operation.clientUrlTemplate)) return operation;
    const options = requestOptionsClosedForAxios(sink);
    if (!options.closed) {
      diagnostics.push(publicDiagnostic(options.reasonCode, { operationId: operation.id }));
      return operation;
    }
    const urlTemplate = protectedNormalize(operation.clientUrlTemplate, runtimeBaseUrl);
    if (!urlTemplate || !/^https:\/\//iu.test(urlTemplate)) return operation;
    const provenance = {
      mode: 'closed-client-flow',
      framework: 'axios-webpack-default',
      frameworkVersion: discovery.version,
      chainDigest: discovery.chainDigest,
      rootModuleId: sink.root.module.id,
      consumerModuleId: sink.module.id,
      rootReceiverClosed: true,
      requestOptionsClosed: true,
      requestInterceptorChainClosed: true,
      barriers: [],
      generatedAnchorValid: true,
      roundTripExact: null,
    };
    const evidence = [...operation.evidence,
      byteAnchor(sink.root.module.record, sink.root.module.factory, 'axios-client-runtime', provenance),
      byteAnchor(sink.module.record, sink.module.factory, 'axios-module-binding', provenance),
    ].sort((left, right) => left.sourceUrl.localeCompare(right.sourceUrl)
      || left.byteStart - right.byteStart || left.role.localeCompare(right.role));
    upgraded += 1;
    return {
      ...operation,
      urlTemplate,
      baseResolution: 'closed-client-chain',
      evidence,
      destinationProof: createDestinationProof({
        kind: 'closed-client-chain',
        transport: 'framework-client',
        urlTemplate,
        evidence,
        sourceClass: 'artifact-closed-client-chain',
      }),
    };
  });
  return { operations: reconciled, diagnostics, discovery, upgraded };
}

function localValues(fn) {
  const values = new Map();
  walk(fn.body, null, node => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const entries = values.get(node.id.name) ?? [];
      entries.push(node.init);
      values.set(node.id.name, entries);
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left?.type === 'Identifier') {
      const entries = values.get(node.left.name) ?? [];
      entries.push(node.right);
      values.set(node.left.name, entries);
    }
  });
  return values;
}

function evaluateUrlExpression(node, requestName, values, seen = new Set(), depth = 0) {
  if (!node || depth > 20) return null;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return String(node.value);
  if (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression'].includes(node.type)) {
    return evaluateUrlExpression(node.expression, requestName, values, seen, depth + 1);
  }
  if (node.type === 'Identifier') {
    if (seen.has(node.name)) return null;
    const candidates = values.get(node.name) ?? [];
    if (candidates.length !== 1) return null;
    return evaluateUrlExpression(candidates[0], requestName, values, new Set([...seen, node.name]), depth + 1);
  }
  if (node.type === 'MemberExpression' && node.object?.type === 'Identifier'
    && node.object.name === requestName && memberName(node) === 'url') return REQUEST_URL;
  if (node.type === 'TemplateLiteral') {
    let result = '';
    for (let index = 0; index < node.quasis.length; index += 1) {
      result += node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
      if (node.expressions[index]) {
        const value = evaluateUrlExpression(node.expressions[index], requestName, values, seen, depth + 1);
        if (value === null) return null;
        result += value;
      }
    }
    return result;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluateUrlExpression(node.left, requestName, values, seen, depth + 1);
    const right = evaluateUrlExpression(node.right, requestName, values, seen, depth + 1);
    return left === null || right === null ? null : `${left}${right}`;
  }
  return null;
}

function cloneUrlTransform(node, requestName, values) {
  if (node?.type !== 'CallExpression' || memberName(node.callee) !== 'clone') return null;
  if (node.callee.object?.type !== 'Identifier' || node.callee.object.name !== requestName) return null;
  const update = node.arguments?.[0];
  if (!update || update.type !== 'ObjectExpression' || update.properties.some(property => property.type !== 'ObjectProperty'
    || property.computed || property.method)) return null;
  if (objectProperty(update, 'method') || objectProperty(update, 'urlWithParams')) return null;
  const url = objectProperty(update, 'url')?.value;
  if (!url) return REQUEST_URL;
  const value = evaluateUrlExpression(url, requestName, values);
  return value && value.includes(REQUEST_URL) ? value : null;
}

function forwardedTransform(node, requestName, values, seen = new Set()) {
  if (node?.type === 'Identifier' && node.name === requestName) {
    const assignments = values.get(requestName) ?? [];
    const transforms = assignments.map(value => cloneUrlTransform(value, requestName, values));
    if (transforms.some(value => value === null)) return null;
    return unique([REQUEST_URL, ...transforms]).length === 1 ? REQUEST_URL : null;
  }
  if (node?.type === 'Identifier') {
    if (seen.has(node.name)) return null;
    const candidates = values.get(node.name) ?? [];
    if (candidates.length !== 1) return null;
    return forwardedTransform(candidates[0], requestName, values, new Set([...seen, node.name]));
  }
  return cloneUrlTransform(node, requestName, values);
}

function clonePreservesBody(node, requestName) {
  if (node?.type !== 'CallExpression' || memberName(node.callee) !== 'clone') return false;
  if (node.callee.object?.type !== 'Identifier' || node.callee.object.name !== requestName) return false;
  const update = node.arguments?.[0];
  return Boolean(update?.type === 'ObjectExpression'
    && !update.properties.some(property => property.type === 'SpreadElement')
    && !objectProperty(update, 'body'));
}

function forwardedBodyPreserved(node, requestName, values, seen = new Set()) {
  if (node?.type === 'Identifier' && node.name === requestName) {
    const assignments = values.get(requestName) ?? [];
    return assignments.every(value => clonePreservesBody(value, requestName));
  }
  if (node?.type === 'Identifier') {
    if (seen.has(node.name)) return false;
    const candidates = values.get(node.name) ?? [];
    return candidates.length === 1
      && forwardedBodyPreserved(candidates[0], requestName, values, new Set([...seen, node.name]));
  }
  return clonePreservesBody(node, requestName);
}

function memberSegments(node) {
  if (node?.type === 'Identifier') return [node.name];
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return null;
  const base = memberSegments(node.object);
  const property = memberName(node);
  return base && property ? [...base, property] : null;
}

function requestHeaders(node, requestName) {
  const path = memberSegments(node);
  return path?.length === 2 && path[0] === requestName && path[1] === 'headers';
}

function flattenedHeaderValue(node) {
  if (node?.type === 'StringLiteral') return [{ kind: 'literal', value: node.value }];
  if (node?.type === 'TemplateLiteral') {
    const parts = [];
    for (let index = 0; index < node.quasis.length; index += 1) {
      const value = node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
      if (value) parts.push({ kind: 'literal', value });
      if (node.expressions[index]) parts.push({ kind: 'dynamic' });
    }
    return parts;
  }
  if (node?.type === 'BinaryExpression' && node.operator === '+') {
    const left = flattenedHeaderValue(node.left);
    const right = flattenedHeaderValue(node.right);
    return left && right ? [...left, ...right] : null;
  }
  return node ? [{ kind: 'dynamic' }] : null;
}

function cookieReadName(node) {
  if (node?.type !== 'CallExpression' || node.arguments?.length !== 1
    || node.arguments[0]?.type !== 'StringLiteral') return null;
  const path = memberSegments(node.callee) ?? (node.callee?.type === 'Identifier' ? [node.callee.name] : null);
  if (!path || !/(?:cookie|csrf|xsrf)/iu.test(path.join('.')) || !/(?:get|read|cookie)$/iu.test(path.at(-1))) return null;
  return node.arguments[0].value;
}

function documentMetaTokenRead(node) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    || memberName(node) !== 'content') return null;
  const query = node.object;
  if (query?.type !== 'CallExpression' || query.arguments?.length !== 1
    || query.arguments[0]?.type !== 'StringLiteral'
    || memberName(query.callee) !== 'querySelector'
    || query.callee.object?.type !== 'Identifier' || query.callee.object.name !== 'document') return null;
  const match = /^meta\[name=["']([A-Za-z0-9_.:-]{1,128})["']\]$/u
    .exec(query.arguments[0].value);
  return match?.[1] ?? null;
}

function compileHeaderIntent(name, value) {
  const headerName = String(name ?? '').toLowerCase();
  if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(headerName)) return null;
  if (headerName === 'authorization') {
    const parts = flattenedHeaderValue(value);
    const prefix = parts?.[0]?.kind === 'literal' ? parts[0].value : '';
    if (!/^Bearer\s+$/iu.test(prefix) || !parts.slice(1).some(part => part.kind === 'dynamic')) return null;
    return { kind: 'broker_bearer', headerName, scheme: 'bearer' };
  }
  if (/(?:^|[-_])(?:csrf|xsrf)(?:$|[-_])/iu.test(headerName)) {
    const cookieName = cookieReadName(value);
    if (cookieName) return {
      kind: 'session_cookie_echo',
      headerName,
      cookieName,
      sameOriginOnly: true,
      methods: ['DELETE', 'PATCH', 'POST', 'PUT'],
    };
    const metaName = documentMetaTokenRead(value);
    return metaName ? {
      kind: 'session_document_token_echo',
      headerName,
      source: { kind: 'html_meta', name: metaName, attribute: 'content' },
      sameOriginOnly: true,
      methods: ['DELETE', 'PATCH', 'POST', 'PUT'],
    } : null;
  }
  if (/^(?:cookie|proxy-authorization|x-api-key)$/iu.test(headerName)
    || /(?:^|[-_])(?:api[-_]?key|auth|nonce|secret|signature|token)(?:$|[-_])/iu.test(headerName)) return null;
  if (value?.type === 'StringLiteral' && Buffer.byteLength(value.value, 'utf8') <= 8_192
    && !/[\r\n]/u.test(value.value)) {
    return { kind: 'public_literal', headerName, value: value.value };
  }
  return null;
}

function objectPropertyWriter(reference, modules) {
  const fn = functionFromNode(reference?.node);
  const target = parameterName(fn?.params?.[0]);
  const key = parameterName(fn?.params?.[1]);
  const value = parameterName(fn?.params?.[2]);
  const returned = exactReturnExpression(fn);
  if (!target || !key || !value || fn.params.length !== 3
    || returned?.type !== 'ConditionalExpression'
    || returned.test?.type !== 'BinaryExpression' || returned.test.operator !== 'in'
    || returned.test.left?.type !== 'Identifier' || returned.test.left.name !== key
    || returned.test.right?.type !== 'Identifier' || returned.test.right.name !== target) return false;
  const assignment = transparentExpression(returned.alternate);
  if (assignment?.type !== 'AssignmentExpression' || assignment.operator !== '='
    || assignment.left?.type !== 'MemberExpression' || !assignment.left.computed
    || assignment.left.object?.type !== 'Identifier' || assignment.left.object.name !== target
    || assignment.left.property?.type !== 'Identifier' || assignment.left.property.name !== key
    || assignment.right?.type !== 'Identifier' || assignment.right.name !== value) return false;
  const define = transparentExpression(returned.consequent);
  if (define?.type !== 'CallExpression' || define.callee?.type !== 'Identifier'
    || define.arguments.length !== 3 || define.arguments[0]?.type !== 'Identifier'
    || define.arguments[0].name !== target || define.arguments[1]?.type !== 'Identifier'
    || define.arguments[1].name !== key || define.arguments[2]?.type !== 'ObjectExpression') return false;
  const callee = resolveReference(reference.record, define.callee.name, modules);
  const calleePath = exactMemberPath(callee?.node);
  if (canonicalJson(calleePath) !== canonicalJson(['Object', 'defineProperty'])) return false;
  const descriptor = define.arguments[2];
  if (descriptor.properties.length !== 4) return false;
  const descriptorValue = objectProperty(descriptor, 'value')?.value;
  return descriptorValue?.type === 'Identifier' && descriptorValue.name === value
    && ['enumerable', 'configurable', 'writable'].every(name => isStaticTrue(objectProperty(descriptor, name)?.value));
}

function esbuildSpreadValuesHelper(reference, modules) {
  const fn = functionFromNode(reference?.node);
  const target = parameterName(fn?.params?.[0]);
  const source = parameterName(fn?.params?.[1]);
  const returned = exactReturnExpression(fn);
  if (!target || !source || fn.params.length !== 2
    || returned?.type !== 'Identifier' || returned.name !== target) return false;
  let writerCalls = 0;
  let sourceLoop = 0;
  let unsafeTargetUse = false;
  const approvedTargetUses = new Set([returned]);
  walk(fn.body, null, node => {
    if (node.type === 'ForInStatement') {
      const right = transparentExpression(node.right);
      if (right?.type === 'Identifier' && right.name === source
        || right?.type === 'AssignmentExpression' && right.left?.type === 'Identifier'
          && right.left.name === source) sourceLoop += 1;
    }
    if (node.type !== 'CallExpression') return;
    const targetArguments = node.arguments.filter(argument => argument?.type === 'Identifier' && argument.name === target);
    if (targetArguments.length === 0) return;
    const writer = node.callee?.type === 'Identifier'
      ? resolveReference(reference.record, node.callee.name, modules) : null;
    const key = node.arguments?.[1];
    const copied = node.arguments?.[2];
    if (!writer || !objectPropertyWriter(writer, modules) || node.arguments.length !== 3
      || key?.type !== 'Identifier' || copied?.type !== 'MemberExpression' || !copied.computed
      || copied.object?.type !== 'Identifier' || copied.object.name !== source
      || copied.property?.type !== 'Identifier' || copied.property.name !== key.name) unsafeTargetUse = true;
    else {
      writerCalls += 1;
      approvedTargetUses.add(node.arguments[0]);
    }
  });
  walk(fn.body, null, node => {
    if (node.type === 'Identifier' && node.name === target
      && !approvedTargetUses.has(node)) unsafeTargetUse = true;
  });
  return !unsafeTargetUse && sourceLoop === 1 && writerCalls >= 1;
}

function emptyObject(node) {
  return node?.type === 'ObjectExpression' && node.properties.length === 0;
}

function optionalAuthorizationObject(node, record, modules, values) {
  if (node?.type !== 'CallExpression' || node.callee?.type !== 'Identifier'
    || node.arguments.length !== 2 || !emptyObject(node.arguments[0])) return null;
  const helper = resolveReference(record, node.callee.name, modules);
  if (!helper || !esbuildSpreadValuesHelper(helper, modules)) return null;
  const conditional = transparentExpression(node.arguments[1]);
  if (conditional?.type !== 'ConditionalExpression') return null;
  const emptyTrue = emptyObject(conditional.consequent);
  const emptyFalse = emptyObject(conditional.alternate);
  if (emptyTrue === emptyFalse) return null;
  const authenticated = emptyTrue ? conditional.alternate : conditional.consequent;
  if (authenticated?.type !== 'ObjectExpression' || authenticated.properties.length !== 1) return null;
  const property = authenticated.properties[0];
  if (property?.type !== 'ObjectProperty' || property.computed || property.method
    || String(staticName(property.key)).toLowerCase() !== 'authorization') return null;
  const guardPath = exactMemberPath(conditional.test);
  if (!guardPath || guardPath.length !== 1 || (values.get(guardPath[0]) ?? []).length !== 1) return null;
  const header = property.value;
  const parts = flattenedHeaderValue(header);
  const prefix = parts?.[0]?.kind === 'literal' ? parts[0].value : null;
  const expressions = header?.type === 'TemplateLiteral' ? header.expressions
    : header?.type === 'BinaryExpression' && header.operator === '+' ? [header.right] : [];
  if (!prefix || !/^(?:Bearer|Token)\s+$/u.test(prefix) || expressions.length !== 1
    || canonicalJson(exactMemberPath(expressions[0])) !== canonicalJson(guardPath)) return null;
  return {
    intents: [{
      kind: 'optional_authorization',
      headerName: 'authorization',
      scheme: prefix.trim().toLowerCase(),
      anonymousAllowed: true,
      condition: 'dynamic-value-present',
    }],
  };
}

function cloneHeaderTransform(node, requestName, record, modules, values) {
  if (node?.type !== 'CallExpression' || memberName(node.callee) !== 'clone'
    || node.callee.object?.type !== 'Identifier' || node.callee.object.name !== requestName) return null;
  const update = node.arguments?.[0];
  if (!update) return { intents: [] };
  if (update.type !== 'ObjectExpression' || update.properties.some(property => property.type !== 'ObjectProperty'
    || property.computed || property.method)) return null;
  const headers = objectProperty(update, 'headers')?.value ?? null;
  const setHeaders = objectProperty(update, 'setHeaders')?.value ?? null;
  if (headers && setHeaders) return null;
  if (setHeaders) {
    if (setHeaders.type !== 'ObjectExpression') {
      return optionalAuthorizationObject(setHeaders, record, modules, values);
    }
    if (setHeaders.properties.some(property => property.type !== 'ObjectProperty'
      || property.computed || property.method)) return null;
    const intents = setHeaders.properties.map(property => compileHeaderIntent(staticName(property.key), property.value));
    return intents.every(Boolean) ? { intents } : null;
  }
  if (!headers) return { intents: [] };
  if (requestHeaders(headers, requestName)) return { intents: [] };
  if (headers.type === 'CallExpression' && memberName(headers.callee) === 'set'
    && requestHeaders(headers.callee.object, requestName) && headers.arguments?.length === 2) {
    const name = headers.arguments[0]?.type === 'StringLiteral' ? headers.arguments[0].value : null;
    const intent = compileHeaderIntent(name, headers.arguments[1]);
    return intent ? { intents: [intent] } : null;
  }
  return null;
}

function forwardedHeaderTransform(node, requestName, values, record, modules, seen = new Set()) {
  if (node?.type === 'Identifier' && node.name === requestName) {
    const assignments = values.get(requestName) ?? [];
    if (assignments.length === 0) return { intents: [] };
    const transforms = assignments.map(value => cloneHeaderTransform(value, requestName, record, modules, values));
    if (transforms.some(value => value === null)) return null;
    const canonical = unique(transforms.map(value => canonicalJson(value)));
    return canonical.length === 1 ? transforms[0] : null;
  }
  if (node?.type === 'Identifier') {
    if (seen.has(node.name)) return null;
    const candidates = values.get(node.name) ?? [];
    return candidates.length === 1
      ? forwardedHeaderTransform(candidates[0], requestName, values, record, modules, new Set([...seen, node.name]))
      : null;
  }
  return cloneHeaderTransform(node, requestName, record, modules, values);
}

function requestBodyReferenced(node, requestName) {
  if (!['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)) return false;
  let current = node;
  const path = [];
  while (['MemberExpression', 'OptionalMemberExpression'].includes(current?.type)) {
    const name = memberName(current);
    if (!name) return false;
    path.unshift(name);
    current = current.object;
  }
  return current?.type === 'Identifier' && current.name === requestName && path[0] === 'body';
}

function requestMethodLiteralComparison(node, requestName) {
  const value = transparentExpression(node);
  if (value?.type !== 'BinaryExpression' || !['===', '=='].includes(value.operator)) return null;
  const leftPath = exactMemberPath(value.left);
  const rightPath = exactMemberPath(value.right);
  const leftLiteral = staticStringValue(value.left);
  const rightLiteral = staticStringValue(value.right);
  if (canonicalJson(leftPath) === canonicalJson([requestName, 'method']) && rightLiteral !== null) {
    return rightLiteral.toUpperCase();
  }
  if (canonicalJson(rightPath) === canonicalJson([requestName, 'method']) && leftLiteral !== null) {
    return leftLiteral.toUpperCase();
  }
  return null;
}

function guaranteedMethodBranches(node, requestName) {
  const value = transparentExpression(node);
  if (value?.type === 'LogicalExpression' && value.operator === '||') {
    return unique([
      ...guaranteedMethodBranches(value.left, requestName),
      ...guaranteedMethodBranches(value.right, requestName),
    ]);
  }
  const method = requestMethodLiteralComparison(value, requestName);
  return method ? [method] : [];
}

function directNextRequestReturn(node, requestName, nextName) {
  const statement = node?.type === 'BlockStatement' && node.body.length === 1 ? node.body[0] : node;
  const expression = statement?.type === 'ReturnStatement' ? transparentExpression(statement.argument) : null;
  return expression?.type === 'CallExpression' && expression.callee?.type === 'Identifier'
    && expression.callee.name === nextName && expression.arguments.length === 1
    && expression.arguments[0]?.type === 'Identifier' && expression.arguments[0].name === requestName;
}

function earlyMethodHeaderBypass(fn, requestName, nextName) {
  const first = fn.body?.type === 'BlockStatement' ? fn.body.body[0] : null;
  if (first?.type !== 'IfStatement' || first.alternate || !directNextRequestReturn(first.consequent, requestName, nextName)) return [];
  return guaranteedMethodBranches(first.test, requestName).filter(method => ['GET', 'HEAD'].includes(method));
}

function analyzeInterceptor(reference, modules) {
  const fn = functionFromNode(reference.node);
  const requestName = parameterName(fn?.params?.[0]);
  const nextName = parameterName(fn?.params?.[1]);
  if (!fn || !requestName || !nextName) return { status: 'unproved', reasonCode: 'angular_interceptor_signature_unresolved' };
  const values = localValues(fn);
  const forwarded = [];
  let nextEscapes = false;
  let requestMutation = false;
  let bodyReferenced = false;
  let explicitBodyReplacement = false;
  walk(fn.body, null, (node, parent, ancestors) => {
    const functionalDispatch = parent?.type === 'CallExpression' && parent.callee === node;
    const handlerDispatch = parent?.type === 'MemberExpression' && parent.object === node
      && memberName(parent) === 'handle'
      && ancestors.at(-2)?.type === 'CallExpression' && ancestors.at(-2).callee === parent;
    if (node.type === 'Identifier' && node.name === nextName && !functionalDispatch && !handlerDispatch) nextEscapes = true;
    if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberExpression'
      && node.left.object?.type === 'Identifier' && node.left.object.name === requestName) requestMutation = true;
    if (requestBodyReferenced(node, requestName)) bodyReferenced = true;
    if (node.type === 'CallExpression' && memberName(node.callee) === 'clone'
      && node.callee.object?.type === 'Identifier' && node.callee.object.name === requestName
      && objectProperty(node.arguments?.[0], 'body')) explicitBodyReplacement = true;
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === nextName) {
      forwarded.push(node.arguments?.[0] ?? null);
    }
    if (node.type === 'CallExpression' && memberName(node.callee) === 'handle'
      && node.callee.object?.type === 'Identifier' && node.callee.object.name === nextName) {
      forwarded.push(node.arguments?.[0] ?? null);
    }
  });
  if (nextEscapes || requestMutation || forwarded.length === 0) {
    return { status: 'unproved', reasonCode: nextEscapes ? 'angular_interceptor_next_escapes'
      : requestMutation ? 'angular_interceptor_request_mutated' : 'angular_interceptor_dispatch_unresolved' };
  }
  const transforms = forwarded.map(node => forwardedTransform(node, requestName, values));
  if (transforms.some(value => value === null) || unique(transforms).length !== 1) {
    return { status: 'unproved', reasonCode: 'angular_interceptor_url_branches_unclosed' };
  }
  const forwardedBodyClosed = forwarded.every(node => forwardedBodyPreserved(node, requestName, values));
  const bodyPreserved = !bodyReferenced && !explicitBodyReplacement && forwardedBodyClosed;
  const headerTransforms = forwarded.map(node => forwardedHeaderTransform(
    node,
    requestName,
    values,
    reference.record,
    modules,
  ));
  const headerTransformClosed = headerTransforms.every(Boolean)
    && unique(headerTransforms.map(value => canonicalJson(value))).length === 1;
  return {
    status: 'proved',
    transform: transforms[0],
    forwardedCalls: forwarded.length,
    bodyPreserved,
    bodyReasonCode: bodyPreserved ? null
      : explicitBodyReplacement ? 'angular_interceptor_body_replaced'
        : bodyReferenced ? 'angular_interceptor_body_access_unclosed'
          : 'angular_interceptor_body_forwarding_unclosed',
    headerTransformClosed,
    headerIntents: headerTransformClosed ? headerTransforms[0].intents : [],
    headerBypassMethods: earlyMethodHeaderBypass(fn, requestName, nextName),
    headerReasonCode: headerTransformClosed ? null : 'angular_interceptor_header_flow_unclosed',
  };
}

function protectedNormalize(template, baseUrl) {
  try {
    const placeholders = [];
    const protectedTemplate = String(template).replace(/\{([^}]+)\}/gu, (_match, name) => {
      const token = `apcclientplaceholder${placeholders.length}x`;
      placeholders.push({ token, name });
      return token;
    });
    let href = new URL(protectedTemplate, baseUrl).href;
    for (const { token, name } of placeholders) href = href.replaceAll(token, `{${name}}`);
    return href;
  } catch {
    return null;
  }
}

function applyTransforms(initial, transforms, baseUrl) {
  let value = initial;
  for (const transform of transforms) value = transform.replaceAll(REQUEST_URL, value);
  return protectedNormalize(value, baseUrl);
}

function exactClassMethod(classNode, name) {
  const matches = (classNode?.body?.body ?? []).filter(item => item.type === 'ClassMethod'
    && !item.static && !item.computed && staticName(item.key) === name);
  return matches.length === 1 ? matches[0] : null;
}

function exactCloneUpdate(method, operation) {
  const first = parameterName(method?.params?.[0]);
  const second = parameterName(method?.params?.[1]);
  const returned = functionReturnExpressions(method);
  const call = returned.length === 1 ? returnedCallExpression(returned[0]) : null;
  const update = call?.arguments?.[0];
  if (!first || !second || call?.callee?.type !== 'MemberExpression'
    || call.callee.object?.type !== 'ThisExpression' || memberName(call.callee) !== 'clone'
    || call.arguments.length !== 1 || update?.type !== 'ObjectExpression'
    || update.properties.length !== 3 || update.properties.some(property => property.type !== 'ObjectProperty'
      || property.computed || property.method)) return false;
  const param = objectProperty(update, 'param')?.value;
  const value = objectProperty(update, 'value')?.value;
  const op = staticStringValue(objectProperty(update, 'op')?.value);
  return param?.type === 'Identifier' && param.name === first
    && value?.type === 'Identifier' && value.name === second && op === operation;
}

function exactReturnExpression(fn) {
  const returns = functionReturnExpressions(fn);
  return returns.length === 1 ? transparentExpression(returns[0]) : null;
}

function angularStandardEncoding(reference, modules) {
  const fn = functionFromNode(reference?.node);
  const input = parameterName(fn?.params?.[0]);
  const returned = exactReturnExpression(fn);
  const replace = returned?.type === 'CallExpression' && memberName(returned.callee) === 'replace'
    ? returned : null;
  const encoded = replace?.callee?.object;
  if (!fn || !input || fn.params.length !== 1 || !replace || replace.arguments.length !== 2
    || encoded?.type !== 'CallExpression' || encoded.callee?.type !== 'Identifier'
    || encoded.callee.name !== 'encodeURIComponent' || encoded.arguments.length !== 1
    || encoded.arguments[0]?.type !== 'Identifier' || encoded.arguments[0].name !== input) return false;
  const regexReference = resolveIdentifier(reference.record, replace.arguments[0], modules);
  const regex = transparentExpression(regexReference?.node ?? replace.arguments[0]);
  if (regex?.type !== 'RegExpLiteral' || regex.pattern !== '%(\\d[a-f0-9])'
    || !regex.flags.includes('g') || !regex.flags.includes('i')) return false;
  const callback = functionFromNode(replace.arguments[1]);
  const matchName = parameterName(callback?.params?.[0]);
  const codeName = parameterName(callback?.params?.[1]);
  const callbackReturn = exactReturnExpression(callback);
  if (!matchName || !codeName || callback?.params?.length !== 2
    || callbackReturn?.type !== 'LogicalExpression' || callbackReturn.operator !== '??'
    || callbackReturn.right?.type !== 'Identifier' || callbackReturn.right.name !== matchName
    || callbackReturn.left?.type !== 'MemberExpression' || !callbackReturn.left.computed
    || callbackReturn.left.property?.type !== 'Identifier' || callbackReturn.left.property.name !== codeName
    || callbackReturn.left.object?.type !== 'Identifier') return false;
  const replacementsReference = resolveReference(reference.record, callbackReturn.left.object.name, modules);
  const replacements = transparentExpression(replacementsReference?.node);
  if (replacements?.type !== 'ObjectExpression' || replacements.properties.length !== 8
    || replacements.properties.some(property => property.type !== 'ObjectProperty'
      || property.computed || property.method)) return false;
  const actual = new Map(replacements.properties.map(property => [staticName(property.key), staticStringValue(property.value)]));
  return canonicalJson([...actual].sort()) === canonicalJson([
    ['24', '$'], ['2C', ','], ['2F', '/'], ['3A', ':'],
    ['3B', ';'], ['3D', '='], ['3F', '?'], ['40', '@'],
  ]);
}

function angularDefaultCodec(reference, modules) {
  const classNode = classFromNode(reference?.node);
  if (!classNode) return false;
  const helpers = [];
  for (const name of ['encodeKey', 'encodeValue']) {
    const method = exactClassMethod(classNode, name);
    const input = parameterName(method?.params?.[0]);
    const returned = exactReturnExpression(method);
    if (!input || method.params.length !== 1 || returned?.type !== 'CallExpression'
      || returned.callee?.type !== 'Identifier' || returned.arguments.length !== 1
      || returned.arguments[0]?.type !== 'Identifier' || returned.arguments[0].name !== input) return false;
    const helper = resolveReference(reference.record, returned.callee.name, modules);
    if (!helper) return false;
    helpers.push(helper);
  }
  return referenceIdentity(helpers[0]) === referenceIdentity(helpers[1])
    && angularStandardEncoding(helpers[0], modules);
}

function angularDefaultCodecFromConstructor(reference, modules) {
  const classNode = classFromNode(reference?.node);
  const constructor = exactClassMethod(classNode, 'constructor');
  const optionPattern = constructor?.params?.[0];
  const optionName = optionPattern?.type === 'AssignmentPattern'
    && optionPattern.right?.type === 'ObjectExpression' && optionPattern.right.properties.length === 0
    ? parameterName(optionPattern.left) : parameterName(optionPattern);
  if (!constructor || !optionName) return null;
  let codec = null;
  let ambiguous = false;
  walk(constructor.body, null, node => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '='
      || node.left?.type !== 'MemberExpression' || node.left.object?.type !== 'ThisExpression'
      || memberName(node.left) !== 'encoder') return;
    const right = transparentExpression(node.right);
    if (right?.type !== 'LogicalExpression' || right.operator !== '||'
      || right.left?.type !== 'MemberExpression' || right.left.object?.type !== 'Identifier'
      || right.left.object.name !== optionName || memberName(right.left) !== 'encoder'
      || right.right?.type !== 'NewExpression' || right.right.arguments.length !== 0
      || right.right.callee?.type !== 'Identifier') {
      ambiguous = true;
      return;
    }
    const candidate = resolveReference(reference.record, right.right.callee.name, modules);
    if (codec) ambiguous = true;
    else codec = candidate;
  });
  return !ambiguous && codec && angularDefaultCodec(codec, modules) ? codec : null;
}

function angularHttpParams(reference, modules) {
  const classNode = classFromNode(reference?.node);
  if (!classNode || !exactCloneUpdate(exactClassMethod(classNode, 'set'), 's')
    || !exactCloneUpdate(exactClassMethod(classNode, 'append'), 'a')) return null;
  const toString = exactClassMethod(classNode, 'toString');
  let encodeKey = 0;
  let encodeValue = 0;
  let ampersandJoin = 0;
  let equalsLiteral = 0;
  walk(toString?.body, null, node => {
    if (node.type === 'CallExpression' && memberName(node.callee) === 'encodeKey') encodeKey += 1;
    if (node.type === 'CallExpression' && memberName(node.callee) === 'encodeValue') encodeValue += 1;
    if (node.type === 'CallExpression' && memberName(node.callee) === 'join'
      && staticStringValue(node.arguments?.[0]) === '&') ampersandJoin += 1;
    if (node.type === 'StringLiteral' && node.value === '=') equalsLiteral += 1;
  });
  const codec = angularDefaultCodecFromConstructor(reference, modules);
  return codec && encodeKey === 1 && encodeValue === 1 && ampersandJoin >= 1 && equalsLiteral >= 1
    ? { reference, codec } : null;
}

function callbackExpression(callback) {
  if (!callback) return null;
  if (callback.body?.type !== 'BlockStatement') return transparentExpression(callback.body);
  if (callback.body.body.length !== 1 || callback.body.body[0].type !== 'ExpressionStatement') return null;
  return transparentExpression(callback.body.body[0].expression);
}

function sameComputedMember(node, objectPath, keyName) {
  if (node?.type !== 'MemberExpression' || !node.computed
    || node.property?.type !== 'Identifier' || node.property.name !== keyName) return false;
  return canonicalJson(exactMemberPath(node.object)) === canonicalJson(objectPath);
}

function queryKeyForArgument(argumentName, mapPath) {
  const full = mapPath.join('.');
  const withoutRoot = mapPath.slice(1).join('.');
  const prefixes = [`${full}.`, `${withoutRoot}.`].filter(prefix => prefix !== '.');
  for (const prefix of prefixes) {
    if (argumentName.startsWith(prefix)) return argumentName.slice(prefix.length);
    const marker = `.${prefix}`;
    const index = argumentName.lastIndexOf(marker);
    if (index >= 0) return argumentName.slice(index + marker.length);
  }
  return argumentName.includes('.') ? null : argumentName;
}

function compileAngularQueryOptions({
  sink,
  paramsNode,
  modules,
  argumentNames,
  excludedArguments,
  framework,
  frameworkVersion,
  chainDigest,
}) {
  if (paramsNode?.type !== 'Identifier') return { closed: false, reasonCode: 'framework_query_parameters_unlowered' };
  const localName = paramsNode.name;
  const declarations = [];
  const assignments = [];
  const uses = [];
  walk(sink.methodNode.body, null, (node, parent) => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.id.name === localName) declarations.push(node);
    if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier' && node.left.name === localName) assignments.push(node);
    if (node.type === 'Identifier' && node.name === localName) uses.push({ node, parent });
  });
  const declaration = declarations.length === 1 ? declarations[0] : null;
  const created = transparentExpression(declaration?.init);
  const constructor = created?.type === 'NewExpression' && created.arguments.length === 0
    && created.callee?.type === 'Identifier'
    ? resolveReference(sink.record, created.callee.name, modules) : null;
  const paramsClass = angularHttpParams(constructor, modules);
  if (!declaration || assignments.length !== 1 || !paramsClass) {
    return { closed: false, reasonCode: paramsClass ? 'framework_query_update_shape_unclosed' : 'framework_query_constructor_unproved' };
  }
  const assignment = assignments[0];
  const setCall = transparentExpression(assignment.right);
  if (setCall?.type !== 'CallExpression' || memberName(setCall.callee) !== 'set'
    || setCall.callee.object?.type !== 'Identifier' || setCall.callee.object.name !== localName
    || setCall.arguments.length !== 2) {
    return { closed: false, reasonCode: 'framework_query_update_shape_unclosed' };
  }
  let loop = null;
  walk(sink.methodNode.body, null, node => {
    if (node.type !== 'CallExpression' || memberName(node.callee) !== 'forEach') return;
    const keys = node.callee.object;
    if (keys?.type !== 'CallExpression' || keys.callee?.type !== 'MemberExpression'
      || keys.callee.object?.type !== 'Identifier' || keys.callee.object.name !== 'Object'
      || memberName(keys.callee) !== 'keys' || keys.arguments.length !== 1
      || node.arguments.length !== 1) return;
    const callback = functionFromNode(node.arguments[0]);
    const keyName = parameterName(callback?.params?.[0]);
    const mapPath = exactMemberPath(keys.arguments[0]);
    const update = callbackExpression(callback);
    if (!keyName || callback.params.length !== 1 || !mapPath
      || !sink.methodNode.params.map(parameterName).includes(mapPath[0])
      || update !== assignment || setCall.arguments[0]?.type !== 'Identifier'
      || setCall.arguments[0].name !== keyName
      || !sameComputedMember(setCall.arguments[1], mapPath, keyName)) return;
    if (loop) loop = false;
    else loop = { node, mapPath };
  });
  if (!loop) return { closed: false, reasonCode: 'framework_query_loop_unproved' };
  const allowedUses = uses.every(({ node, parent }) => (
    parent === declaration && declaration.id === node
    || parent === assignment && assignment.left === node
    || parent === setCall.callee && setCall.callee.object === node
    || parent?.type === 'ObjectProperty' && parent.shorthand && parent.key === node
    || parent?.type === 'ObjectProperty' && parent.value === node && staticName(parent.key) === 'params'
  ));
  if (!allowedUses) return { closed: false, reasonCode: 'framework_query_local_escapes' };
  const excluded = new Set(excludedArguments);
  const candidates = [];
  for (const argumentName of unique(argumentNames)) {
    if (excluded.has(argumentName)) continue;
    const queryKey = queryKeyForArgument(argumentName, loop.mapPath);
    if (!queryKey) continue;
    candidates.push({ argumentName, queryKey });
  }
  candidates.sort((left, right) => left.queryKey.localeCompare(right.queryKey)
    || left.argumentName.localeCompare(right.argumentName));
  if (candidates.length < 1 || candidates.length > 32
    || new Set(candidates.map(candidate => candidate.queryKey)).size !== candidates.length) {
    return { closed: false, reasonCode: candidates.length < 1
      ? 'framework_query_arguments_unbound' : 'framework_query_arguments_ambiguous' };
  }
  const bindings = normalizeApplicationUrlBindings(candidates.map((candidate, index) => ({
    kind: 'angular-query-value',
    placeholder: `apc_query_${sink.node.start ?? 0}_${index}`,
    argumentName: candidate.argumentName,
    queryKey: candidate.queryKey,
  })));
  const proof = compileAngularQueryFlowProof({
    framework,
    frameworkVersion,
    chainDigest,
    constructorIdentity: referenceIdentity(paramsClass.reference),
    loopIdentity: `${sink.record.url}#${loop.node.start ?? 0}`,
    mapPath: loop.mapPath.join('.'),
    bindings,
  });
  const suffix = bindings.map(binding => `${encodeAngularHttpParam(binding.queryKey)}={${binding.placeholder}}`).join('&');
  return {
    closed: true,
    urlSuffix: `?${suffix}`,
    urlBindings: bindings,
    queryFlowProof: proof,
    anchors: [
      { record: sink.record, node: declaration },
      { record: sink.record, node: loop.node },
      { record: paramsClass.reference.record, node: paramsClass.reference.node },
      { record: paramsClass.codec.record, node: paramsClass.codec.node },
    ],
  };
}

function requestOptionsClosed({
  sink,
  modules,
  argumentNames,
  excludedArguments = [],
  framework,
  frameworkVersion,
  chainDigest,
}) {
  const method = sink.method.toUpperCase();
  const optionIndex = ['POST', 'PUT', 'PATCH'].includes(method) ? 2 : 1;
  const options = sink.node.arguments?.[optionIndex];
  if (!options) return { closed: true, urlSuffix: '', urlBindings: [], anchors: [] };
  if (options.type !== 'ObjectExpression' || options.properties.some(property => property.type === 'SpreadElement')) {
    return { closed: false, reasonCode: 'framework_request_options_dynamic' };
  }
  const params = objectProperty(options, 'params')?.value ?? null;
  if (!params) return { closed: true, urlSuffix: '', urlBindings: [], anchors: [] };
  return compileAngularQueryOptions({
    sink,
    paramsNode: params,
    modules,
    argumentNames,
    excludedArguments,
    framework,
    frameworkVersion,
    chainDigest,
  });
}

function bindingPatternContains(pattern, name) {
  const value = pattern?.type === 'TSParameterProperty' ? pattern.parameter : pattern;
  if (value?.type === 'Identifier') return value.name === name;
  if (value?.type === 'RestElement') return bindingPatternContains(value.argument, name);
  if (value?.type === 'AssignmentPattern') return bindingPatternContains(value.left, name);
  if (value?.type === 'ArrayPattern') return value.elements.some(item => bindingPatternContains(item, name));
  if (value?.type === 'ObjectPattern') return value.properties.some(property => (
    property.type === 'RestElement'
      ? bindingPatternContains(property.argument, name)
      : bindingPatternContains(property.value, name)
  ));
  return false;
}

function sourceJsonStringifyRootBody(sink) {
  const body = transparentExpression(sink?.node?.arguments?.[1]);
  if (!['CallExpression', 'OptionalCallExpression'].includes(body?.type)
    || body.optional || body.arguments?.length !== 1 || body.arguments[0]?.type === 'SpreadElement'
    || canonicalJson(exactMemberPath(body.callee)) !== canonicalJson(['JSON', 'stringify'])) return false;
  if (sink.record.imports.has('JSON') || sink.record.definitions.has('JSON')
    || (sink.methodNode?.params ?? []).some(parameter => bindingPatternContains(parameter, 'JSON'))) return false;
  let locallyShadowed = false;
  walk(sink.methodNode?.body, null, node => {
    if (node.type === 'VariableDeclarator' && bindingPatternContains(node.id, 'JSON')) locallyShadowed = true;
    if (node.type === 'CatchClause' && bindingPatternContains(node.param, 'JSON')) locallyShadowed = true;
    if (['FunctionDeclaration', 'ClassDeclaration'].includes(node.type) && node.id?.name === 'JSON') locallyShadowed = true;
  });
  return !locallyShadowed;
}

function sourceJsonContentType(requestTemplate) {
  const fields = requestTemplate?.headers?.kind === 'object' ? requestTemplate.headers.fields : [];
  const matches = fields.filter(field => String(field?.key ?? '').toLowerCase() === 'content-type');
  return matches.length === 1 && matches[0].value?.kind === 'literal'
    && typeof matches[0].value.value === 'string'
    && matches[0].value.value.trim().toLowerCase() === 'application/json';
}

function jsonContentTypePreserved(headerFlowProof) {
  if (!headerFlowProof) return false;
  return headerFlowProof.intents
    .filter(intent => intent.headerName === 'content-type')
    .every(intent => intent.kind === 'public_literal'
      && intent.value.trim().toLowerCase() === 'application/json');
}

function downstreamOperationKey(operation) {
  return sha256(`APC-ANGULAR-DOWNSTREAM-OPERATION-V1\0${canonicalJson(operation, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  })}`);
}

function compileAngularDownstreamState({
  registrationDiscovery,
  sinkDiscovery,
  registrationTactic,
  sinkTactic,
  operations,
  modules,
  argumentNames,
}) {
  const sinkMatches = new Set(sinkTactic.matches.map(match =>
    `${match.operationId}\0${match.lookupKey}`));
  const diagnostics = [];
  let registration = null;
  let interceptorAnalyses = [];
  const hasFrameworkCandidates = sinkTactic.sinkCandidateCount > 0;
  if (registrationTactic.selectedIndex !== null) {
    registration = registrationDiscovery.registrations[registrationTactic.selectedIndex];
    if (registrationTactic.status === 'unclosed') {
      diagnostics.push(publicDiagnostic('angular_root_chain_unclosed', {
        barriers: registrationTactic.selected.barriers,
      }));
    } else {
      interceptorAnalyses = registration.interceptors.map(reference => ({
        reference,
        analysis: analyzeInterceptor(reference, modules),
      }));
      const failures = interceptorAnalyses.filter(item => item.analysis.status !== 'proved');
      if (failures.length > 0) {
        diagnostics.push(publicDiagnostic('angular_interceptor_chain_unclosed', {
          barriers: unique(failures.map(item => item.analysis.reasonCode)),
        }));
      }
    }
  } else if (hasFrameworkCandidates) {
    diagnostics.push(publicDiagnostic(
      registrationTactic.status === 'absent' ? 'angular_root_chain_absent' : 'angular_root_chain_ambiguous',
      { registrationCount: registrationTactic.registrationCount },
    ));
  }
  const chainClosed = Boolean(registration && registration.barriers.length === 0
    && interceptorAnalyses.length > 0
    && interceptorAnalyses.every(item => item.analysis.status === 'proved'));
  const version = frameworkVersion([...modules.values()]);
  const angularFramework = registration?.framework ?? null;
  const chainCore = chainClosed ? {
    framework: angularFramework,
    frameworkVersion: version,
    tokenIdentity: registration.tokenIdentity,
    transforms: interceptorAnalyses.map(item => ({
      interceptor: referenceIdentity(item.reference),
      transform: item.analysis.transform,
      forwardedCalls: item.analysis.forwardedCalls,
      bodyPreserved: item.analysis.bodyPreserved,
      bodyReasonCode: item.analysis.bodyReasonCode,
      headerTransformClosed: item.analysis.headerTransformClosed,
      headerIntents: item.analysis.headerIntents,
      headerReasonCode: item.analysis.headerReasonCode,
    })),
  } : null;
  const chainDigest = chainCore ? sha256(canonicalJson(chainCore)) : null;
  const payloadPreservationClosed = Boolean(chainClosed
    && interceptorAnalyses.every(item => item.analysis.bodyPreserved));
  const payloadBarrierCodes = unique(interceptorAnalyses.map(item => item.analysis.bodyReasonCode));
  const headerFlowClosed = Boolean(chainClosed
    && interceptorAnalyses.every(item => item.analysis.headerTransformClosed));
  const headerBarrierCodes = unique(interceptorAnalyses.map(item => item.analysis.headerReasonCode));
  const flows = new Map();
  for (const operation of operations ?? []) {
    if (operation.destinationProof?.status === 'proved'
      || operation.destinationProof?.sourceClass !== 'framework-client-call') continue;
    const lookupKey = sinkLookupKey(operation.sourceUrl, operation.nodeStart);
    const sink = sinkMatches.has(`${operation.id}\0${lookupKey}`)
      ? sinkDiscovery.sinks.get(`${operation.sourceUrl}#${operation.nodeStart}`)
      : null;
    if (!sink || !chainClosed) continue;
    const operationKey = downstreamOperationKey(operation);
    const destination = linkedStringExpression({
      record: sink.record,
      node: sink.node.arguments?.[0],
      modules,
      params: new Set((sink.methodNode?.params ?? []).map(parameterName).filter(Boolean)),
      classNode: sink.classNode,
      argumentNames,
    });
    if (destination.template === null) {
      const diagnostic = publicDiagnostic('angular_destination_expression_unclosed', {
        operationId: operation.id,
        symbols: destination.symbols,
      });
      diagnostics.push(diagnostic);
      flows.set(operationKey, {
        operationKey,
        lookupKey,
        sink,
        status: 'unclosed',
        reasonCode: 'angular_destination_expression_unclosed',
        diagnostic,
      });
      continue;
    }
    const destinationBindings = normalizeApplicationUrlBindings(destination.urlBindings ?? []);
    const options = requestOptionsClosed({
      sink,
      modules,
      argumentNames,
      excludedArguments: destinationBindings.map(binding => binding.argumentName),
      framework: angularFramework,
      frameworkVersion: version,
      chainDigest,
    });
    if (!options.closed) {
      const diagnostic = publicDiagnostic(options.reasonCode, { operationId: operation.id });
      diagnostics.push(diagnostic);
      flows.set(operationKey, {
        operationKey,
        lookupKey,
        sink,
        status: 'unclosed',
        reasonCode: options.reasonCode,
        diagnostic,
      });
      continue;
    }
    flows.set(operationKey, {
      operationKey,
      lookupKey,
      sink,
      status: 'closed',
      destination,
      destinationBindings,
      options,
    });
  }
  return {
    registration,
    interceptorAnalyses,
    chainClosed,
    version,
    angularFramework,
    chainCore,
    chainDigest,
    payloadPreservationClosed,
    payloadBarrierCodes,
    headerFlowClosed,
    headerBarrierCodes,
    flows,
    diagnostics,
  };
}

function projectDownstreamReference(reference, name) {
  return tacticReferenceProjection(reference ? {
    record: reference.record,
    node: reference.node,
    name,
  } : null);
}

function projectAngularDownstreamState(state) {
  const chain = {
    status: state.chainClosed ? 'closed' : state.registration ? 'unclosed' : 'absent',
    framework: state.angularFramework,
    frameworkVersion: state.version,
    tokenIdentity: state.registration?.tokenIdentity ?? null,
    chainDigest: state.chainDigest,
    payloadPreservationClosed: state.payloadPreservationClosed,
    payloadBarrierCodes: state.payloadBarrierCodes,
    headerFlowClosed: state.headerFlowClosed,
    headerBarrierCodes: state.headerBarrierCodes,
    interceptors: state.interceptorAnalyses.map(item => ({
      reference: projectDownstreamReference(item.reference, item.reference.name ?? 'interceptor'),
      analysis: item.analysis,
    })),
  };
  const flows = [...state.flows.values()].map(flow => {
    const core = {
      operationKey: flow.operationKey,
      lookupKey: flow.lookupKey,
      status: flow.status,
      reasonCode: flow.reasonCode ?? null,
      sink: projectDownstreamReference({ record: flow.sink.record, node: flow.sink.node }, 'sink'),
    };
    if (flow.status !== 'closed') return core;
    return {
      ...core,
      destination: {
        template: flow.destination.template,
        symbols: flow.destination.symbols,
        urlBindings: flow.destination.urlBindings ?? [],
        anchors: flow.destination.anchors.map(anchor =>
          projectDownstreamReference(anchor, 'destination-anchor')),
      },
      options: {
        closed: true,
        urlSuffix: flow.options.urlSuffix,
        urlBindings: flow.options.urlBindings,
        queryFlowProof: flow.options.queryFlowProof ?? null,
        anchors: (flow.options.anchors ?? []).map(anchor =>
          projectDownstreamReference(anchor, 'query-flow-anchor')),
      },
    };
  });
  return {
    schema: 'apc-angular-downstream-composition-result.v1',
    chain,
    flows,
    diagnostics: state.diagnostics,
    authority: false,
  };
}

function hydrateAngularDownstreamState({
  result,
  modules,
  registrationDiscovery,
  sinkDiscovery,
  registrationTactic,
}) {
  const registration = registrationTactic.selectedIndex === null
    ? null
    : registrationDiscovery.registrations[registrationTactic.selectedIndex];
  const interceptorAnalyses = result.chain.interceptors.map((item, index) => {
    const reference = registration?.interceptors?.[index] ?? null;
    if (!reference || canonicalJson(item.reference)
      !== canonicalJson(tacticReferenceProjection(reference))) {
      throw new TypeError('Angular downstream interceptor selector left candidate resolution');
    }
    return { reference, analysis: item.analysis };
  });
  if (result.chain.status === 'closed' && (!registration
    || canonicalJson(interceptorAnalyses.map(item => referenceIdentity(item.reference)))
      !== canonicalJson(registration.interceptors.map(referenceIdentity)))) {
    throw new TypeError('Angular downstream interceptor order no longer matches candidate resolution');
  }
  const chainCore = result.chain.status === 'closed' ? {
    framework: result.chain.framework,
    frameworkVersion: result.chain.frameworkVersion,
    tokenIdentity: result.chain.tokenIdentity,
    transforms: interceptorAnalyses.map(item => ({
      interceptor: referenceIdentity(item.reference),
      transform: item.analysis.transform,
      forwardedCalls: item.analysis.forwardedCalls,
      bodyPreserved: item.analysis.bodyPreserved,
      bodyReasonCode: item.analysis.bodyReasonCode,
      headerTransformClosed: item.analysis.headerTransformClosed,
      headerIntents: item.analysis.headerIntents,
      headerReasonCode: item.analysis.headerReasonCode,
    })),
  } : null;
  const chainDigest = chainCore ? sha256(canonicalJson(chainCore)) : null;
  if (chainDigest !== result.chain.chainDigest) {
    throw new TypeError('Angular downstream chain digest did not rematerialize');
  }
  const currentSinks = new Map([...sinkDiscovery.sinks.values()].map(sink => [
    sinkLookupKey(sink.record.url, sink.node.start),
    sink,
  ]));
  const flows = new Map(result.flows.map(flow => {
    const sink = currentSinks.get(flow.lookupKey);
    if (!sink || canonicalJson(flow.sink) !== canonicalJson(tacticReferenceProjection({
      record: sink.record,
      node: sink.node,
      name: 'sink',
    }))) throw new TypeError('Angular downstream sink left the candidate frontier');
    if (sinkLookupKey(sink.record.url, sink.node.start) !== flow.lookupKey) {
      throw new TypeError('Angular downstream sink lookup did not rematerialize');
    }
    if (flow.status !== 'closed') return [flow.operationKey, { ...flow, sink }];
    return [flow.operationKey, {
      ...flow,
      sink,
      destination: {
        ...flow.destination,
        anchors: flow.destination.anchors.map(reference => {
          const current = materializeTacticReference(reference, modules);
          return { record: current.record, node: current.node };
        }),
      },
      destinationBindings: normalizeApplicationUrlBindings(flow.destination.urlBindings ?? []),
      options: {
        ...flow.options,
        anchors: flow.options.anchors.map(reference => {
          const current = materializeTacticReference(reference, modules);
          return { record: current.record, node: current.node };
        }),
      },
    }];
  }));
  return {
    registration,
    interceptorAnalyses,
    chainClosed: result.chain.status === 'closed',
    version: result.chain.frameworkVersion,
    angularFramework: result.chain.framework,
    chainCore,
    chainDigest,
    payloadPreservationClosed: result.chain.payloadPreservationClosed,
    payloadBarrierCodes: result.chain.payloadBarrierCodes,
    headerFlowClosed: result.chain.headerFlowClosed,
    headerBarrierCodes: result.chain.headerBarrierCodes,
    flows,
    diagnostics: result.diagnostics,
  };
}

export function compileClosedClientFlowDownstreamCompositionBundle({
  operations = [],
  artifacts,
  runtimeBaseUrl,
  argumentNames = [],
  angularCandidateResolution = null,
  analysisArena = null,
} = {}) {
  const candidateResolution = angularCandidateResolution
    ?? compileClosedClientFlowCandidateResolutionBundle({ operations, artifacts, analysisArena });
  const resolutionReplay = replayAngularCandidateResolutionProduct({
    product: candidateResolution.product,
    artifacts,
  });
  if (resolutionReplay.status !== 'green') {
    throw new TypeError('Angular downstream composition requires a current candidate-resolution product');
  }
  const records = (artifacts ?? []).map(artifact => parseArtifact(artifact, analysisArena));
  const modules = new Map(records.map(record => [record.url, record]));
  const tacticState = angularTacticState({
    records,
    modules,
    operations,
    emitProducts: false,
    reusableDiscovery: resolutionReplay.discovery,
  });
  const state = compileAngularDownstreamState({
    registrationDiscovery: tacticState.registrationDiscovery,
    sinkDiscovery: tacticState.sinkDiscovery,
    registrationTactic: tacticState.registration,
    sinkTactic: tacticState.injectedSink,
    operations,
    modules,
    argumentNames,
  });
  const product = compileAngularDownstreamCompositionProduct({
    artifacts,
    candidateResolutionProductSha256: resolutionReplay.productSha256,
    runtimeBaseUrl,
    argumentNames,
    operations,
    result: projectAngularDownstreamState(state),
  });
  return {
    schema: 'apc-closed-client-flow-downstream-composition-bundle.v1',
    product,
    candidateResolution,
    authority: false,
  };
}

function utf8ByteOffset(record, characterOffset) {
  if (!Number.isInteger(characterOffset) || characterOffset < 0 || characterOffset > record.source.length) return null;
  if (record.utf8Identity) return characterOffset;
  if (record.utf8Offsets.has(characterOffset)) return record.utf8Offsets.get(characterOffset);
  let lowerCharacterOffset = 0;
  let lowerByteOffset = 0;
  for (const [candidateCharacterOffset, candidateByteOffset] of record.utf8Offsets) {
    if (candidateCharacterOffset <= characterOffset && candidateCharacterOffset >= lowerCharacterOffset) {
      lowerCharacterOffset = candidateCharacterOffset;
      lowerByteOffset = candidateByteOffset;
    }
  }
  const byteOffset = lowerByteOffset
    + Buffer.byteLength(record.source.slice(lowerCharacterOffset, characterOffset), 'utf8');
  record.utf8Offsets.set(characterOffset, byteOffset);
  return byteOffset;
}

function astPath(record, node) {
  const reversed = [];
  let current = node;
  while (current && current !== record.ast) {
    const parent = record.parentByNode.get(current);
    if (!parent) return null;
    let segment = null;
    for (const [key, child] of Object.entries(parent)) {
      if (SYNTAX_OMIT_KEYS.has(key) || ['start', 'end'].includes(key)) continue;
      if (child === current) {
        segment = { key, index: null };
        break;
      }
      if (!Array.isArray(child)) continue;
      const index = child.indexOf(current);
      if (index >= 0) {
        segment = { key, index };
        break;
      }
    }
    if (!segment) return null;
    reversed.push(segment);
    current = parent;
  }
  if (current !== record.ast || reversed.length > 256) return null;
  return reversed.reverse();
}

function nodeAtAstPath(ast, path) {
  let current = ast;
  for (const segment of path ?? []) {
    if (!current || typeof current !== 'object'
      || !Object.prototype.hasOwnProperty.call(current, segment.key)) return null;
    current = current[segment.key];
    if (segment.index !== null) {
      if (!Array.isArray(current) || !Number.isInteger(segment.index)
        || segment.index < 0 || segment.index >= current.length) return null;
      current = current[segment.index];
    }
  }
  return current && typeof current.type === 'string' ? current : null;
}

function evidenceTuple(record, node, role) {
  const start = Number.isInteger(node?.start) ? node.start : 0;
  const end = Number.isInteger(node?.end) && node.end > start ? node.end : start + 1;
  const byteStart = utf8ByteOffset(record, start);
  const byteEnd = utf8ByteOffset(record, end);
  if (byteStart === null || byteEnd === null || byteEnd <= byteStart) return null;
  return {
    role,
    byteStart,
    byteEnd,
    sha256: sha256(Buffer.from(record.source.slice(start, end), 'utf8')),
  };
}

function byteAnchor(record, node, role, provenance) {
  const tuple = evidenceTuple(record, node, role);
  const evidence = {
    ...tuple,
    sourceUrl: record.url,
    representation: 'bundle',
    provenance: { ...provenance, artifactSha256: record.bodySha256 },
  };
  EVIDENCE_NODE_BINDINGS.set(evidence, { record, node });
  return evidence;
}

function frameworkVersionsForRecord(record) {
  const versions = [];
  for (const match of record.source.matchAll(/(?:ng-version["']?\s*,\s*["']|version\s*:\s*["'])(\d+\.\d+\.\d+)/gu)) versions.push(match[1]);
  return unique(versions);
}

function frameworkVersion(records) {
  const versions = unique(records.flatMap(frameworkVersionsForRecord));
  return versions.length === 1 ? versions[0] : null;
}

function publicDiagnostic(reasonCode, details = {}) {
  return { status: 'unproved', reasonCode, ...details };
}

function semanticWords(value) {
  return String(value ?? '')
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter(Boolean);
}

function directFunction(node) {
  return ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node?.type) ? node : null;
}

function enclosingFunction(ancestors) {
  for (let index = ancestors.length - 1; index >= 0; index -= 1) {
    const node = ancestors[index];
    if (['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ClassMethod', 'ObjectMethod'].includes(node.type)) return node;
  }
  return null;
}

function enclosingFunctionHint(ancestors, fallback) {
  const fn = enclosingFunction(ancestors);
  if (!fn) return fallback;
  if (fn.id?.name) return fn.id.name;
  if (staticName(fn.key)) return staticName(fn.key);
  const declarator = [...ancestors].reverse().find(node => node.type === 'VariableDeclarator' && node.id?.type === 'Identifier');
  return declarator?.id?.name ?? fallback;
}

function scopedStringExpression(record, node, params, seen = new Set(), depth = 0) {
  if (!node || depth > 20) return { template: null, symbols: [] };
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return { template: String(node.value), symbols: [] };
  if (node.type === 'Identifier') {
    if (params.has(node.name)) return { template: `{${node.name}}`, symbols: [node.name] };
    if (seen.has(node.name)) return { template: null, symbols: [node.name] };
    const value = record.definitions.get(node.name);
    if (!value) return { template: null, symbols: [node.name] };
    return scopedStringExpression(record, value, params, new Set([...seen, node.name]), depth + 1);
  }
  if (['TSAsExpression', 'TSTypeAssertion', 'ParenthesizedExpression', 'ChainExpression'].includes(node.type)) {
    return scopedStringExpression(record, node.expression, params, seen, depth + 1);
  }
  if (node.type === 'TemplateLiteral') {
    let template = '';
    const symbols = [];
    for (let index = 0; index < node.quasis.length; index += 1) {
      template += node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '';
      if (node.expressions[index]) {
        const part = scopedStringExpression(record, node.expressions[index], params, seen, depth + 1);
        if (part.template === null) return { template: null, symbols: unique([...symbols, ...part.symbols]) };
        template += part.template;
        symbols.push(...part.symbols);
      }
    }
    return { template, symbols: unique(symbols) };
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = scopedStringExpression(record, node.left, params, seen, depth + 1);
    const right = scopedStringExpression(record, node.right, params, seen, depth + 1);
    return {
      template: left.template === null || right.template === null ? null : `${left.template}${right.template}`,
      symbols: unique([...left.symbols, ...right.symbols]),
    };
  }
  return { template: null, symbols: [] };
}

function transparentWrappers(records, operations) {
  const operationBySink = new Map(operations
    .filter(operation => operation.destinationProof?.status === 'proved'
      && operation.destinationProof.kind === 'native-fetch'
      && Number.isInteger(operation.nodeStart))
    .map(operation => [`${operation.sourceUrl}#${operation.nodeStart}`, operation]));
  const wrappers = new Map();
  const influencedRecords = new Set();
  for (const record of records) {
    for (const [name, node] of record.definitions) {
      const fn = directFunction(node);
      if (!fn) continue;
      const params = fn.params.map(parameterName);
      if (params.some(value => !value) || params.length === 0) continue;
      let branch = false;
      let parameterMutation = false;
      const fetchCalls = [];
      walk(fn.body, null, (candidate, parent, ancestors) => {
        if (['IfStatement', 'ConditionalExpression', 'SwitchStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement', 'TryStatement'].includes(candidate.type)) branch = true;
        if (candidate.type === 'AssignmentExpression' && candidate.left?.type === 'Identifier' && params.includes(candidate.left.name)) parameterMutation = true;
        if (candidate.type === 'CallExpression' && candidate.callee?.type === 'Identifier' && candidate.callee.name === 'fetch') {
          fetchCalls.push({ node: candidate, parent, ancestors });
        }
      });
      if (branch || parameterMutation || fetchCalls.length !== 1) continue;
      const fetchCall = fetchCalls[0];
      const returned = fn.body === fetchCall.node || fetchCall.ancestors.some(ancestor => ancestor.type === 'ReturnStatement');
      if (!returned) continue;
      const operation = operationBySink.get(`${record.url}#${fetchCall.node.start}`);
      if (!operation?.sourceUrlTemplate || !params.some(param => operation.sourceUrlTemplate.includes(`{${param}}`))) continue;
      wrappers.set(referenceIdentity({ record, name }), { record, name, node: fn, params, operation });
      influencedRecords.add(record);
    }
  }
  return { wrappers, influencedRecords };
}

function expandTransparentFetchWrappers(records, modules, operations, runtimeBaseUrl) {
  const wrapperDiscovery = transparentWrappers(records, operations);
  const { wrappers, influencedRecords } = wrapperDiscovery;
  const expanded = [];
  const diagnostics = [];
  for (const record of records) {
    if (!record.ast) continue;
    for (const node of indexedNodes(record, 'CallExpression')) {
      if (node.callee?.type !== 'Identifier') continue;
      const reference = resolveReference(record, node.callee.name, modules);
      const wrapper = wrappers.get(referenceIdentity(reference));
      if (!wrapper || wrapper.node === node || node.arguments.some(argument => argument?.type === 'SpreadElement')) continue;
      influencedRecords.add(record);
      const ancestors = indexedAncestors(record, node);
      const caller = enclosingFunction(ancestors);
      const callerParams = new Set((caller?.params ?? []).map(parameterName).filter(Boolean));
      const substitutions = new Map();
      const symbols = [];
      let substitutionFailed = false;
      for (const [index, param] of wrapper.params.entries()) {
        const value = scopedStringExpression(record, node.arguments[index], callerParams);
        if (value.template === null) {
          diagnostics.push(publicDiagnostic('transparent_wrapper_argument_unclosed', {
            wrapper: referenceIdentity(reference),
            callUrl: record.url,
            callStart: node.start,
          }));
          substitutionFailed = true;
          break;
        }
        substitutions.set(param, value.template);
        symbols.push(...value.symbols);
      }
      if (substitutionFailed) continue;
      let composed = wrapper.operation.sourceUrlTemplate;
      for (const [param, value] of substitutions) composed = composed.replaceAll(`{${param}}`, value);
      if (wrapper.params.some(param => composed.includes(`{${param}}`))) continue;
      const urlTemplate = protectedNormalize(composed, runtimeBaseUrl);
      if (!urlTemplate || !/^https:\/\//iu.test(urlTemplate)) continue;
      const provenance = {
        mode: 'transparent-wrapper',
        wrapperIdentity: referenceIdentity(reference),
        parameterBindings: [...substitutions].map(([name, value]) => ({ name, value })),
        barriers: [],
        generatedAnchorValid: true,
        roundTripExact: null,
      };
      const evidence = [
        ...wrapper.operation.evidence,
        byteAnchor(wrapper.record, wrapper.node, 'transparent-wrapper-definition', provenance),
        byteAnchor(record, node, 'transparent-wrapper-call', provenance),
      ].sort((left, right) => left.sourceUrl.localeCompare(right.sourceUrl)
        || left.byteStart - right.byteStart || left.role.localeCompare(right.role));
      const functionHint = enclosingFunctionHint(ancestors, `${wrapper.name}Call`);
      const wrapperOperation = { ...wrapper.operation };
      if (wrapperOperation.ambientSessionTransportProof) {
        delete wrapperOperation.ambientSessionTransportProof;
        if (wrapperOperation.securityMode === 'opaque-session') delete wrapperOperation.securityMode;
        if (wrapperOperation.headerSecurityIntent?.intents?.some(
          intent => intent.kind === 'ambient_session_cookie_transport',
        )) delete wrapperOperation.headerSecurityIntent;
      }
      expanded.push({
        ...wrapperOperation,
        // Wrapper composition changes the final URL and call evidence. D1b may
        // only regain ambient-cookie transport through a fresh exact rebind.
        id: `${sha256(record.url).slice(0, 12)}:${node.start}:wrapper`,
        functionHint,
        sourceUrl: record.url,
        nodeStart: node.start,
        sourceUrlTemplate: composed,
        clientUrlTemplate: null,
        urlTemplate,
        baseResolution: 'transparent-fetch-wrapper',
        urlText: record.source.slice(node.start ?? 0, node.end ?? node.start ?? 0).slice(0, 1_024),
        urlLiterals: unique([...wrapper.operation.urlLiterals, ...substitutions.values()]),
        parameterNames: unique(symbols),
        semanticTokens: unique([
          ...wrapper.operation.semanticTokens,
          ...semanticWords(functionHint),
          ...semanticWords(urlTemplate),
          ...symbols.flatMap(semanticWords),
        ]),
        evidence,
        destinationProof: createDestinationProof({
          kind: 'transparent-fetch-wrapper',
          transport: 'browser-fetch',
          urlTemplate,
          evidence,
          sourceClass: 'artifact-transparent-fetch-wrapper',
        }),
      });
    }
  }
  return {
    operations: expanded,
    diagnostics,
    wrapperCount: wrappers.size,
    influencedRecords,
  };
}

function recordDependencyUrls(record) {
  return unique([...record.moduleSources].flatMap(source => {
    try {
      return [new URL(source, record.url).href];
    } catch {
      return [];
    }
  })).slice(0, MAX_CLIENT_FLOW_DEPENDENCY_URLS);
}

function clientFlowQueryLeaf(record, analysisArena = null) {
  const arenaState = clientFlowSnapshotArenaState(analysisArena);
  const analysisKey = arenaState?.recordKeys.get(record) ?? null;
  if (analysisKey !== null && arenaState.queryLeafJson.has(analysisKey)) {
    arenaState.queryLeafHits += 1;
    return JSON.parse(arenaState.queryLeafJson.get(analysisKey));
  }
  if (arenaState) arenaState.queryLeafMisses += 1;
  const dependencyUrls = recordDependencyUrls(record);
  const core = {
    schema: 'apc-client-flow-query-leaf-semantic.v1',
    artifactUrl: record.url,
    parseStatus: record.parseError ? 'failed' : 'parsed',
    positionalSyntaxSha256: record.parseError
      ? sha256(`APC-CLIENT-FLOW-PARSE-FAILURE-V1\0${record.bodySha256}`)
      : positionalSyntaxSha256(record),
    dependencyUrls,
    sourceFacts: {
      frameworkVersions: frameworkVersionsForRecord(record),
    },
  };
  const leaf = {
    schema: 'apc-client-flow-query-leaf.v1',
    artifactUrl: record.url,
    artifactBodySha256: record.bodySha256,
    parseStatus: core.parseStatus,
    positionalSyntaxSha256: core.positionalSyntaxSha256,
    dependencyUrls,
    sourceFacts: core.sourceFacts,
    localQuerySha256: sha256(`APC-CLIENT-FLOW-QUERY-LEAF-SEMANTIC-V1\0${canonicalJson(core)}`),
  };
  if (analysisKey !== null) arenaState.queryLeafJson.set(analysisKey, canonicalJson(leaf));
  return leaf;
}

export function compileClientFlowQueryLeaf({ artifact, analysisArena = null } = {}) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
    || !Buffer.isBuffer(artifact.body) || artifact.source !== artifact.body.toString('utf8')
    || artifact.bodySha256 !== sha256(artifact.body)) {
    throw new TypeError('client-flow query leaf requires exact current artifact bytes');
  }
  const leaf = clientFlowQueryLeaf(parseArtifact(artifact, analysisArena), analysisArena);
  if (!validateClientFlowQueryLeaf(leaf, { artifact })) {
    throw new TypeError('client-flow query leaf failed current-byte validation');
  }
  return JSON.parse(canonicalJson(leaf));
}

function generatedAnchorSelectors(records, operations) {
  const byUrl = new Map(records.map(record => [record.url, new Map()]));
  const unavailable = new Set();
  for (const operation of operations ?? []) {
    for (const evidence of operation.evidence ?? []) {
      const binding = EVIDENCE_NODE_BINDINGS.get(evidence);
      if (!binding || !byUrl.has(binding.record.url)) continue;
      const path = astPath(binding.record, binding.node);
      if (!path) {
        unavailable.add(binding.record.url);
        continue;
      }
      const priorEvidence = {
        role: evidence.role,
        byteStart: evidence.byteStart,
        byteEnd: evidence.byteEnd,
        sha256: evidence.sha256,
      };
      const core = {
        schema: 'apc-client-flow-anchor-selector-semantic.v1',
        astPath: path,
        nodeType: binding.node.type,
        nodeSemanticSha256: semanticNodeSha256(binding.node),
        role: evidence.role,
      };
      const selector = {
        ...core,
        schema: 'apc-client-flow-anchor-selector.v1',
        priorEvidence,
        selectorSha256: sha256(`APC-CLIENT-FLOW-ANCHOR-SELECTOR-SEMANTIC-V1\0${canonicalJson(core)}`),
      };
      const key = canonicalJson(selector);
      byUrl.get(binding.record.url).set(key, selector);
    }
  }
  return {
    byUrl: new Map([...byUrl].map(([url, selectors]) => [url, [...selectors.values()]
      .sort((left, right) => canonicalJson(left.astPath).localeCompare(canonicalJson(right.astPath))
        || left.role.localeCompare(right.role)
        || left.selectorSha256.localeCompare(right.selectorSha256))])),
    unavailable,
  };
}

function cycleAffectedModuleUrls(records) {
  const byUrl = new Map(records.map(record => [record.url, record]));
  const directed = new Map(records.map(record => [record.url, new Set()]));
  const undirected = new Map(records.map(record => [record.url, new Set()]));
  for (const record of records) {
    for (const dependencyUrl of recordDependencyUrls(record)) {
      if (!byUrl.has(dependencyUrl)) continue;
      directed.get(record.url).add(dependencyUrl);
      undirected.get(record.url).add(dependencyUrl);
      undirected.get(dependencyUrl).add(record.url);
    }
  }
  let index = 0;
  const indexes = new Map();
  const low = new Map();
  const stack = [];
  const stacked = new Set();
  const cyclic = new Set();
  const visit = url => {
    indexes.set(url, index);
    low.set(url, index);
    index += 1;
    stack.push(url);
    stacked.add(url);
    for (const dependencyUrl of directed.get(url)) {
      if (!indexes.has(dependencyUrl)) {
        visit(dependencyUrl);
        low.set(url, Math.min(low.get(url), low.get(dependencyUrl)));
      } else if (stacked.has(dependencyUrl)) {
        low.set(url, Math.min(low.get(url), indexes.get(dependencyUrl)));
      }
    }
    if (low.get(url) !== indexes.get(url)) return;
    const component = [];
    let member;
    do {
      member = stack.pop();
      stacked.delete(member);
      component.push(member);
    } while (member !== url);
    if (component.length > 1 || directed.get(url).has(url)) component.forEach(item => cyclic.add(item));
  };
  for (const url of [...directed.keys()].sort()) if (!indexes.has(url)) visit(url);
  const affected = new Set(cyclic);
  const queue = [...cyclic];
  while (queue.length > 0) {
    const url = queue.shift();
    for (const neighbor of undirected.get(url)) {
      if (affected.has(neighbor)) continue;
      affected.add(neighbor);
      queue.push(neighbor);
    }
  }
  return affected;
}

export function createClientFlowQueryRoot(moduleSummaries) {
  const leaves = moduleSummaries.map(summary => ({
    artifactUrl: summary.artifactUrl,
    localQuerySha256: summary.queryLeaf.localQuerySha256,
    status: summary.status,
    dependencyUrls: summary.dependencyUrls,
    reasonCodes: summary.reasonCodes,
  }));
  const semantic = {
    schema: 'apc-client-flow-query-root-semantic.v1',
    leaves,
  };
  return {
    schema: 'apc-client-flow-query-root.v1',
    leaves,
    queryRootSha256: sha256(`APC-CLIENT-FLOW-QUERY-ROOT-SEMANTIC-V1\0${canonicalJson(semantic)}`),
  };
}

function clientFlowModuleSummaries({
  records,
  operations,
  resultOperations,
  registrationDiscovery,
  sinkDiscovery,
  axiosDiscovery,
  wrapperExpansion,
  analysisArena = null,
}) {
  const byUrl = new Map(records.map(record => [record.url, record]));
  const reasons = new Map(records.map(record => [record.url, new Set()]));
  const adjacency = new Map(records.map(record => [record.url, new Set()]));
  const declaredDependencies = new Map(records.map(record => [record.url, new Set()]));
  const seed = (record, reasonCode) => {
    if (record && reasons.has(record.url)) reasons.get(record.url).add(reasonCode);
  };
  for (const record of records) {
    for (const source of record.moduleSources) {
      let targetUrl;
      try {
        targetUrl = new URL(source, record.url).href;
      } catch {
        continue;
      }
      declaredDependencies.get(record.url).add(targetUrl);
      const target = byUrl.get(targetUrl);
      if (!target) continue;
      adjacency.get(record.url).add(target.url);
      adjacency.get(target.url).add(record.url);
    }
    if (record.parseError) seed(record, 'parse_failure');
    if ([...record.source.matchAll(/(?:ng-version["']?\s*,\s*["']|version\s*:\s*["'])(\d+\.\d+\.\d+)/gu)].length > 0) {
      seed(record, 'framework_version');
    }
  }
  for (const operation of operations ?? []) seed(byUrl.get(operation.sourceUrl), 'operation_source');
  for (const helper of registrationDiscovery.featureHelpers) seed(helper.reference.record, 'angular_feature_helper');
  for (const helper of registrationDiscovery.legacyFeatureHelpers) seed(helper.reference.record, 'angular_legacy_feature_helper');
  for (const helper of registrationDiscovery.providerHelpers) seed(helper.reference.record, 'angular_provider_helper');
  for (const registration of registrationDiscovery.registrations) {
    seed(registration.record, 'angular_registration');
    seed(registration.provider?.record, 'angular_registration_dependency');
    for (const reference of registration.featureReferences ?? []) seed(reference.record, 'angular_registration_dependency');
    for (const reference of registration.providerReferences ?? []) seed(reference.record, 'angular_registration_dependency');
    for (const reference of registration.interceptors ?? []) seed(reference.record, 'angular_interceptor');
  }
  for (const record of sinkDiscovery.influencedRecords) seed(record, 'angular_sink_surface');
  for (const record of axiosDiscovery.candidateRecords) seed(record, 'webpack_module_surface');
  for (const record of wrapperExpansion.influencedRecords) seed(record, 'transparent_wrapper_surface');

  const influenced = new Set([...reasons]
    .filter(([, values]) => values.size > 0)
    .map(([url]) => url));
  const queue = [...influenced];
  while (queue.length > 0) {
    const url = queue.shift();
    for (const dependencyUrl of adjacency.get(url) ?? []) {
      if (influenced.has(dependencyUrl)) continue;
      influenced.add(dependencyUrl);
      reasons.get(dependencyUrl).add('module_dependency');
      queue.push(dependencyUrl);
    }
  }
  const selectors = generatedAnchorSelectors(records, resultOperations);
  const cycleAffected = cycleAffectedModuleUrls(records);
  return records.map(record => {
    const status = influenced.has(record.url) ? 'positive_or_connected' : 'proved_negative';
    const allDependencyUrls = [...declaredDependencies.get(record.url)].sort();
    const dependencyUrls = allDependencyUrls.slice(0, MAX_CLIENT_FLOW_DEPENDENCY_URLS);
    const reasonCodes = status === 'proved_negative'
      ? ['no_client_flow_influence']
      : [...reasons.get(record.url)].sort();
    const semantic = {
      schema: 'apc-client-flow-module-semantic.v1',
      artifactUrl: record.url,
      status,
      dependencyUrls,
      reasonCodes,
    };
    const refusalCodes = unique([
      record.parseError ? 'positive_query_parse_failure' : null,
      cycleAffected.has(record.url) ? 'positive_query_dependency_cycle' : null,
      allDependencyUrls.length > MAX_CLIENT_FLOW_DEPENDENCY_URLS
        ? 'positive_query_dependency_frontier_truncated'
        : null,
      reasonCodes.includes('operation_source') ? 'positive_query_operation_source_position_sensitive' : null,
      reasonCodes.includes('transparent_wrapper_surface') ? 'positive_query_wrapper_raw_source_sensitive' : null,
      selectors.unavailable.has(record.url) ? 'positive_query_anchor_selector_unavailable' : null,
    ]);
    const queryLeaf = clientFlowQueryLeaf(record, analysisArena);
    return {
      schema: 'apc-client-flow-module-summary.v2',
      artifactUrl: record.url,
      artifactBodySha256: record.bodySha256,
      status,
      dependencyUrls,
      reasonCodes,
      semanticSha256: sha256(`APC-CLIENT-FLOW-MODULE-SEMANTIC-V1\0${canonicalJson(semantic)}`),
      queryLeaf,
      anchorSelectors: selectors.byUrl.get(record.url),
      positiveReuse: {
        status: status === 'positive_or_connected' && refusalCodes.length === 0
          ? 'eligible_current_rebind'
          : status === 'proved_negative' && dependencyUrls.length === 0
            ? 'eligible_isolated_negative'
            : 'exact_only',
        refusalCodes,
      },
    };
  }).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
}

export function reconcileClosedClientFlows({
  operations,
  artifacts,
  runtimeBaseUrl,
  argumentNames = [],
  emitTacticQueryProducts = false,
  angularCandidateResolution = null,
  angularDownstreamComposition = null,
  analysisArena = null,
} = {}) {
  if (typeof emitTacticQueryProducts !== 'boolean') {
    throw new TypeError('emitTacticQueryProducts must be a boolean');
  }
  const records = (artifacts ?? []).map(artifact => parseArtifact(artifact, analysisArena));
  const modules = new Map(records.map(record => [record.url, record]));
  const parseFailures = records.filter(record => record.parseError).map(record => ({ artifactUrl: record.url, reasonCode: 'client_flow_parse_failed' }));
  const wrapperExpansion = expandTransparentFetchWrappers(records, modules, operations ?? [], runtimeBaseUrl);
  const resolutionBundle = angularCandidateResolution
    ?? angularDownstreamComposition?.candidateResolution
    ?? null;
  const resolutionReplay = resolutionBundle === null
    ? null
    : replayAngularCandidateResolutionProduct({
        product: resolutionBundle.product,
        artifacts,
      });
  const tacticState = angularTacticState({
    records,
    modules,
    operations,
    emitProducts: emitTacticQueryProducts,
    reusableDiscovery: resolutionReplay?.status === 'green' ? resolutionReplay.discovery : null,
  });
  const {
    registrationDiscovery,
    sinkDiscovery,
    registration: registrationTactic,
    injectedSink: sinkTactic,
    products: tacticQueryProducts,
  } = tacticState;
  let downstreamReplay = angularDownstreamComposition === null
    ? null
    : replayAngularDownstreamCompositionProduct({
        product: angularDownstreamComposition.product,
        verifiedArtifactCoverage: Array.isArray(resolutionBundle?.product?.artifactCoverage)
          ? resolutionBundle.product.artifactCoverage.map(item => ({
              artifactUrl: item.artifactUrl,
              artifactBodySha256: item.artifactBodySha256,
            }))
          : [],
        candidateResolutionProductSha256: resolutionReplay?.status === 'green'
          ? resolutionReplay.productSha256
          : '0'.repeat(64),
        runtimeBaseUrl,
        argumentNames,
        operations: operations ?? [],
      });
  let downstream = null;
  if (downstreamReplay?.status === 'green') {
    try {
      downstream = hydrateAngularDownstreamState({
        result: downstreamReplay.result,
        modules,
        registrationDiscovery,
        sinkDiscovery,
        registrationTactic,
      });
    } catch {
      downstreamReplay = {
        status: 'red',
        reasonCode: 'angular_downstream_composition_selector_unresolved',
      };
    }
  }
  downstream ??= compileAngularDownstreamState({
    registrationDiscovery,
    sinkDiscovery,
    registrationTactic,
    sinkTactic,
    operations: operations ?? [],
    modules,
    argumentNames,
  });
  const {
    registration,
    interceptorAnalyses,
    chainClosed,
    version,
    angularFramework,
    chainDigest,
    payloadPreservationClosed,
    payloadBarrierCodes,
    headerFlowClosed,
    headerBarrierCodes,
    flows: downstreamFlows,
    diagnostics,
  } = downstream;
  let upgraded = 0;
  const reconciled = (operations ?? []).map(operation => {
    if (operation.destinationProof?.status === 'proved' || operation.destinationProof?.sourceClass !== 'framework-client-call') return operation;
    const flow = downstreamFlows.get(downstreamOperationKey(operation));
    if (!flow || flow.status !== 'closed' || !chainClosed) return operation;
    const { sink, destination, destinationBindings, options } = flow;
    const transforms = interceptorAnalyses.map(item => item.analysis.transform);
    let urlTemplate = applyTransforms(destination.template, transforms, runtimeBaseUrl);
    if (options.urlSuffix) {
      if (!urlTemplate || urlTemplate.includes('?') || urlTemplate.includes('#')) {
        diagnostics.push(publicDiagnostic('framework_query_destination_conflict', { operationId: operation.id }));
        return operation;
      }
      urlTemplate += options.urlSuffix;
    }
    if (!urlTemplate || !/^https:\/\//iu.test(urlTemplate)) {
      diagnostics.push(publicDiagnostic('angular_destination_materialization_failed', { operationId: operation.id }));
      return operation;
    }
    const provenance = {
      mode: 'closed-client-flow',
      framework: angularFramework,
      frameworkVersion: version,
      chainDigest,
      interceptorCount: interceptorAnalyses.length,
      urlTransformCount: transforms.filter(transform => transform !== REQUEST_URL).length,
      providerRegistrationUrl: registration.record.url,
      rootReceiverClosed: true,
      requestOptionsClosed: true,
      ...(options.queryFlowProof ? { queryFlowProofSha256: options.queryFlowProof.proofSha256 } : {}),
      barriers: [],
      generatedAnchorValid: true,
      roundTripExact: null,
    };
    const extraEvidence = [
      byteAnchor(registration.provider.record, registration.provider.node, 'framework-http-provider', provenance),
      ...registration.featureReferences.map(reference => byteAnchor(reference.record, reference.node, 'framework-interceptor-provider', provenance)),
      ...(registration.providerReferences ?? []).map(reference => byteAnchor(reference.record, reference.node, 'framework-di-interceptor-provider', provenance)),
      byteAnchor(registration.record, registration.node, 'framework-interceptor-registration', provenance),
      byteAnchor(sink.record, sink.injection?.node ?? sink.classNode, 'framework-client-injection', provenance),
      ...(sink.injection?.helperReference ? [byteAnchor(
        sink.injection.helperReference.record,
        sink.injection.helperReference.node,
        'framework-inject-helper',
        provenance,
      )] : []),
      ...(sink.injection?.tokenReference ? [byteAnchor(
        sink.injection.tokenReference.record,
        sink.injection.tokenReference.node,
        'framework-http-client-token',
        provenance,
      )] : []),
      ...destination.anchors.map(anchor => byteAnchor(anchor.record, anchor.node, 'framework-destination-constant', provenance)),
      ...(options.anchors ?? []).map(anchor => byteAnchor(anchor.record, anchor.node, 'framework-query-flow', provenance)),
      ...interceptorAnalyses.map(item => byteAnchor(item.reference.record, item.reference.node, 'framework-interceptor', provenance)),
    ];
    const evidenceByKey = new Map();
    for (const evidence of [...operation.evidence, ...extraEvidence]) {
      evidenceByKey.set(`${evidence.sourceUrl}\u0000${evidence.byteStart}\u0000${evidence.byteEnd}\u0000${evidence.role}`, evidence);
    }
    const evidence = [...evidenceByKey.values()].sort((left, right) => left.sourceUrl.localeCompare(right.sourceUrl)
      || left.byteStart - right.byteStart || left.role.localeCompare(right.role));
    const operationMethod = operation.method.toUpperCase();
    const operationHeaderInterceptors = interceptorAnalyses.map(item => {
      if (item.analysis.headerTransformClosed) return {
        identity: referenceIdentity(item.reference),
        headerTransformClosed: true,
        forwardedCalls: item.analysis.forwardedCalls,
        intents: item.analysis.headerIntents,
      };
      if (item.analysis.headerBypassMethods.includes(operationMethod)) return {
        identity: referenceIdentity(item.reference),
        headerTransformClosed: true,
        forwardedCalls: item.analysis.forwardedCalls,
        intents: [],
        closureMode: 'exact-method-bypass',
        method: operationMethod,
      };
      return null;
    });
    const operationHeaderFlowClosed = chainClosed && operationHeaderInterceptors.every(Boolean);
    const headerFlowProof = operationHeaderFlowClosed
      ? compileFrameworkHeaderFlowProof({
          framework: angularFramework,
          frameworkVersion: version,
          chainDigest,
          interceptors: operationHeaderInterceptors,
        })
      : null;
    const bodyKind = operation.requestTemplate?.body?.kind ?? null;
    const scalarArgumentBound = bodyKind === 'argument'
      && operation.requestTemplate.boundArguments?.includes(operation.requestTemplate.body.name);
    const scalarSourceJson = bodyKind === 'argument'
      && operation.requestTemplate.bodyEncoding === 'json'
      && sourceJsonStringifyRootBody(sink);
    const scalarSourceContentType = bodyKind === 'argument'
      && sourceJsonContentType(operation.requestTemplate);
    const scalarHeaderFlowClosed = bodyKind === 'argument'
      && jsonContentTypePreserved(headerFlowProof);
    if (bodyKind === 'argument') {
      const reasonCode = !scalarArgumentBound ? 'framework_scalar_json_argument_binding_unproved'
        : !scalarSourceJson ? 'framework_scalar_json_encoding_unproved'
          : !scalarSourceContentType ? 'framework_scalar_json_content_type_unproved'
            : !headerFlowProof ? 'framework_scalar_json_header_flow_unproved'
              : !scalarHeaderFlowClosed ? 'framework_scalar_json_content_type_not_preserved'
                : null;
      if (reasonCode) diagnostics.push(publicDiagnostic(reasonCode, { operationId: operation.id }));
    }
    const scalarJsonClosed = scalarArgumentBound && scalarSourceJson
      && scalarSourceContentType && scalarHeaderFlowClosed;
    const payloadInterceptors = interceptorAnalyses.map(item => ({
      identity: referenceIdentity(item.reference),
      bodyPreserved: item.analysis.bodyPreserved,
      forwardedCalls: item.analysis.forwardedCalls,
    }));
    let payloadFlowProof = payloadPreservationClosed
      && (['object', 'array'].includes(bodyKind) || scalarJsonClosed)
      ? compileFrameworkPayloadFlowProof({
          framework: angularFramework,
          frameworkVersion: version,
          chainDigest,
          bodyKind,
          interceptors: payloadInterceptors,
          ...(bodyKind === 'argument' ? {
            encodingMode: 'source-explicit-json-stringify',
            requestTemplateSha256: operation.requestTemplate.templateSha256,
            headerFlowProofSha256: headerFlowProof.proofSha256,
            sourceContentType: 'application/json',
          } : {}),
        })
      : null;
    const bodyRefinedRequestTemplate = payloadFlowProof
      ? refineApplicationRequestTemplate({
          template: operation.requestTemplate,
          transportClosure: 'body_proved',
          implicitBodyEncoding: payloadFlowProof.implicitBodyEncoding,
        })
      : operation.requestTemplate;
    const requestTemplate = headerFlowProof
      && (bodyRefinedRequestTemplate.transportClosure === 'body_proved'
        || bodyRefinedRequestTemplate.transportClosure === 'destination_only' && bodyRefinedRequestTemplate.body === null)
      ? refineApplicationRequestTemplate({
          template: bodyRefinedRequestTemplate,
          transportClosure: 'proved',
        })
      : bodyRefinedRequestTemplate;
    if (payloadFlowProof?.schema === 'apc-framework-payload-flow-proof.v2') {
      payloadFlowProof = compileFrameworkPayloadFlowProof({
        framework: angularFramework,
        frameworkVersion: version,
        chainDigest,
        bodyKind,
        interceptors: payloadInterceptors,
        encodingMode: 'source-explicit-json-stringify',
        requestTemplateSha256: requestTemplate.templateSha256,
        headerFlowProofSha256: headerFlowProof.proofSha256,
        sourceContentType: 'application/json',
      });
    }
    const authorityIntents = headerFlowProof?.intents.filter(intent => intent.kind !== 'public_literal') ?? [];
    const urlBindings = normalizeApplicationUrlBindings([
      ...destinationBindings,
      ...(options.urlBindings ?? []),
    ]);
    upgraded += 1;
    return {
      ...operation,
      sourceUrlTemplate: destination.template,
      clientUrlTemplate: destination.template,
      urlTemplate,
      parameterNames: unique([
        ...destination.symbols,
        ...(operation.bodySymbols ?? []),
        ...(operation.requestTemplate?.boundArguments ?? []),
      ]),
      baseResolution: 'closed-client-chain',
      evidence,
      requestTemplate,
      payloadFlowProof,
      headerFlowProof,
      ...(urlBindings.length > 0 ? { urlBindings } : {}),
      ...(options.queryFlowProof ? { queryFlowProof: options.queryFlowProof } : {}),
      ...(authorityIntents.some(intent => intent.kind === 'broker_bearer') ? { securityMode: 'bearer' } : {}),
      destinationProof: createDestinationProof({
        kind: 'closed-client-chain',
        transport: 'framework-client',
        urlTemplate,
        evidence,
        sourceClass: 'artifact-closed-client-chain',
      }),
    };
  });
  const axios = reconcileAxiosWebpack({
    operations: reconciled,
    records,
    runtimeBaseUrl,
  });
  const resultOperations = [...axios.operations, ...wrapperExpansion.operations];
  const moduleSummaries = clientFlowModuleSummaries({
    records,
    operations,
    resultOperations,
    registrationDiscovery,
    sinkDiscovery,
    axiosDiscovery: axios.discovery,
    wrapperExpansion,
    analysisArena,
  });
  const frameworks = unique([
    registrationDiscovery.registrations.length > 0
      ? unique(registrationDiscovery.registrations.map(item => item.framework)).length === 1
        ? registrationDiscovery.registrations[0].framework
        : 'angular-mixed-interceptor-modes'
      : null,
    axios.discovery.roots.length > 0 ? 'axios-webpack-default' : null,
  ]);
  return {
    operations: resultOperations,
    report: {
      schema: 'apc-client-flow-report.v1',
      framework: frameworks.length === 1 ? frameworks[0] : frameworks.length > 1 ? 'mixed' : null,
      frameworkVersion: frameworks[0]?.startsWith('angular-') ? version
        : frameworks[0] === 'axios-webpack-default' ? axios.discovery.version : null,
      frameworks,
      parseFailures,
      featureHelperCount: registrationDiscovery.featureHelpers.length,
      legacyFeatureHelperCount: registrationDiscovery.legacyFeatureHelpers.length,
      providerHelperCount: registrationDiscovery.providerHelpers.length,
      registrationCount: registrationDiscovery.registrations.length,
      legacyRegistrationCount: registrationDiscovery.registrations.filter(item => item.framework === 'angular-di-class-interceptors').length,
      interceptorCount: interceptorAnalyses.length,
      injectedSinkCount: sinkDiscovery.sinks.size,
      rootProvidedClassCount: sinkDiscovery.rootProvidedClassCount,
      fieldInjectionCandidateCount: sinkDiscovery.fieldInjectionCandidateCount,
      fieldInjectionHelperCount: sinkDiscovery.fieldInjectionHelperCount,
      fieldInjectionTokenCount: sinkDiscovery.fieldInjectionTokenCount,
      structuralHttpClientTokenCount: sinkDiscovery.structuralHttpClientTokenCount,
      maximumHttpClientMethodScore: sinkDiscovery.maximumHttpClientMethodScore,
      upgradedOperationCount: upgraded + axios.upgraded,
      angularUpgradedOperationCount: upgraded,
      axiosRootCount: axios.discovery.roots.length,
      axiosConsumerModuleCount: axios.discovery.consumers.length,
      axiosSinkCount: axios.discovery.sinks.size,
      axiosUpgradedOperationCount: axios.upgraded,
      axiosChainDigest: axios.discovery.chainDigest,
      webpackModuleCount: axios.discovery.modules.size,
      webpackAmbiguousModuleIds: axios.discovery.ambiguousIds,
      transparentWrapperCount: wrapperExpansion.wrapperCount,
      expandedWrapperOperationCount: wrapperExpansion.operations.length,
      moduleSummaries,
      queryRoot: createClientFlowQueryRoot(moduleSummaries),
      ...(tacticQueryProducts ? { tacticQueryProducts } : {}),
      ...(resolutionReplay ? {
        candidateResolutionReuse: {
          status: resolutionReplay.status === 'green' ? 'reused' : 'cold_fallback',
          reasonCode: resolutionReplay.reasonCode,
          productSha256: resolutionReplay.status === 'green' ? resolutionReplay.productSha256 : null,
          bindingPathCount: resolutionReplay.status === 'green' ? resolutionReplay.bindingPathCount : 0,
          authority: false,
        },
      } : {}),
      ...(downstreamReplay ? {
        downstreamCompositionReuse: {
          status: downstreamReplay.status === 'green' ? 'reused' : 'cold_fallback',
          reasonCode: downstreamReplay.reasonCode,
          productSha256: downstreamReplay.status === 'green' ? downstreamReplay.productSha256 : null,
          flowCount: downstreamReplay.status === 'green' ? downstreamReplay.flowCount : 0,
          authority: false,
        },
      } : {}),
      chainDigest,
      payloadPreservationClosed,
      payloadBarrierCodes,
      headerFlowClosed,
      headerBarrierCodes,
      diagnostics: [...diagnostics, ...axios.diagnostics, ...wrapperExpansion.diagnostics],
    },
  };
}

export function compileClosedClientFlowModuleSummary({
  artifact,
  operations = [],
  runtimeBaseUrl,
  argumentNames = [],
  analysisArena = null,
} = {}) {
  const result = reconcileClosedClientFlows({
    operations,
    artifacts: [artifact],
    runtimeBaseUrl,
    argumentNames,
    analysisArena,
  });
  const summary = result.report.moduleSummaries.find(item => item.artifactUrl === artifact?.url);
  if (!summary) throw new TypeError('client-flow module summary was not emitted');
  return summary;
}

function anchorTupleKey(value) {
  return `${value.role}\0${value.byteStart}\0${value.byteEnd}\0${value.sha256}`;
}

function rematerializeAnchorSelector(record, selector) {
  const node = nodeAtAstPath(record.ast, selector.astPath);
  if (!node || node.type !== selector.nodeType
    || semanticNodeSha256(node) !== selector.nodeSemanticSha256) return null;
  const priorEvidence = evidenceTuple(record, node, selector.role);
  if (!priorEvidence) return null;
  return {
    ...selector,
    priorEvidence,
  };
}

export function rebindClosedClientFlowPositiveResult({
  result,
  artifacts,
  changedArtifactUrls,
  analysisArena = null,
} = {}) {
  const refuse = reasonCode => ({ status: 'refused', reasonCode });
  if (!Array.isArray(artifacts) || !Array.isArray(changedArtifactUrls)
    || changedArtifactUrls.length < 1 || new Set(changedArtifactUrls).size !== changedArtifactUrls.length) {
    return refuse('positive_query_rebind_input_invalid');
  }
  let rebound;
  try {
    rebound = validateClosedClientFlowResult(result);
  } catch {
    return refuse('positive_query_rebind_result_invalid');
  }
  const artifactsByUrl = new Map(artifacts.map(artifact => [artifact.url, artifact]));
  const summaries = new Map((rebound.report.moduleSummaries ?? [])
    .map(summary => [summary.artifactUrl, summary]));
  const rematerializedByUrl = new Map();
  const oldBodyShaByUrl = new Map();
  let anchorCount = 0;
  for (const artifactUrl of [...changedArtifactUrls].sort()) {
    const artifact = artifactsByUrl.get(artifactUrl);
    const previous = summaries.get(artifactUrl);
    if (!artifact || !previous || previous.status !== 'positive_or_connected'
      || previous.positiveReuse?.status !== 'eligible_current_rebind') {
      return refuse('positive_query_rebind_not_eligible');
    }
    const record = parseArtifact(artifact, analysisArena);
    if (record.parseError) return refuse('positive_query_rebind_parse_failed');
    const queryLeaf = clientFlowQueryLeaf(record, analysisArena);
    if (queryLeaf.localQuerySha256 !== previous.queryLeaf.localQuerySha256
      || canonicalJson(queryLeaf.dependencyUrls) !== canonicalJson(previous.dependencyUrls)) {
      return refuse('positive_query_rebind_leaf_red');
    }
    const anchorMap = new Map();
    const nextSelectors = [];
    for (const selector of previous.anchorSelectors) {
      const current = rematerializeAnchorSelector(record, selector);
      if (!current) return refuse('positive_query_rebind_anchor_unresolved');
      const oldKey = anchorTupleKey(selector.priorEvidence);
      if (anchorMap.has(oldKey)
        && canonicalJson(anchorMap.get(oldKey)) !== canonicalJson(current.priorEvidence)) {
        return refuse('positive_query_rebind_anchor_ambiguous');
      }
      anchorMap.set(oldKey, current.priorEvidence);
      nextSelectors.push(current);
    }
    nextSelectors.sort((left, right) => canonicalJson(left.astPath).localeCompare(canonicalJson(right.astPath))
      || left.role.localeCompare(right.role)
      || left.selectorSha256.localeCompare(right.selectorSha256));
    oldBodyShaByUrl.set(artifactUrl, previous.artifactBodySha256);
    rematerializedByUrl.set(artifactUrl, { artifact, queryLeaf, anchorMap, nextSelectors });
  }
  const consumed = new Map([...rematerializedByUrl.keys()].map(url => [url, new Set()]));
  let untrackedAnchor = false;
  for (const operation of rebound.operations) {
    if (!Array.isArray(operation.evidence)) continue;
    let evidenceChanged = false;
    operation.evidence = operation.evidence.map(evidence => {
      const current = rematerializedByUrl.get(evidence.sourceUrl);
      if (!current) return evidence;
      const oldKey = anchorTupleKey(evidence);
      const tuple = current.anchorMap.get(oldKey);
      if (!tuple) {
        untrackedAnchor = true;
        return evidence;
      }
      consumed.get(evidence.sourceUrl).add(oldKey);
      evidenceChanged = true;
      anchorCount += 1;
      return {
        ...evidence,
        ...tuple,
        provenance: {
          ...evidence.provenance,
          artifactSha256: current.artifact.bodySha256,
        },
      };
    });
    if (evidenceChanged && operation.destinationProof?.status === 'proved') {
      operation.destinationProof.evidenceDigest = sha256(canonicalJson(operation.evidence));
    }
  }
  if (untrackedAnchor) return refuse('positive_query_rebind_anchor_untracked');
  for (const [artifactUrl, current] of rematerializedByUrl) {
    if (current.anchorMap.size !== consumed.get(artifactUrl).size) {
      return refuse('positive_query_rebind_anchor_unconsumed');
    }
    const previous = summaries.get(artifactUrl);
    summaries.set(artifactUrl, {
      ...previous,
      artifactBodySha256: current.artifact.bodySha256,
      queryLeaf: current.queryLeaf,
      anchorSelectors: current.nextSelectors,
    });
  }
  rebound.report.moduleSummaries = [...summaries.values()]
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  rebound.report.queryRoot = createClientFlowQueryRoot(rebound.report.moduleSummaries);
  const serialized = canonicalJson(rebound, {
    maxBytes: 64 * 1024 * 1024,
    maxNodes: 2_000_000,
  });
  for (const oldBodySha of oldBodyShaByUrl.values()) {
    if (serialized.includes(oldBodySha)) return refuse('positive_query_rebind_stale_body_binding');
  }
  try {
    return {
      status: 'rebound',
      result: validateClosedClientFlowResult(rebound),
      moduleCount: rematerializedByUrl.size,
      anchorCount,
    };
  } catch {
    return refuse('positive_query_rebind_validation_failed');
  }
}

function validateClientFlowQueryLeaf(value, { artifact = null } = {}) {
  if (!value || value.schema !== 'apc-client-flow-query-leaf.v1'
    || !['parsed', 'failed'].includes(value.parseStatus)
    || !/^[a-f0-9]{64}$/u.test(value.artifactBodySha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.positionalSyntaxSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.localQuerySha256 ?? '')
    || !Array.isArray(value.dependencyUrls) || value.dependencyUrls.length > 24
    || value.dependencyUrls.some(url => typeof url !== 'string')
    || canonicalJson([...new Set(value.dependencyUrls)].sort()) !== canonicalJson(value.dependencyUrls)
    || !value.sourceFacts || Object.keys(value.sourceFacts).length !== 1
    || !Array.isArray(value.sourceFacts.frameworkVersions)
    || value.sourceFacts.frameworkVersions.length > 32
    || value.sourceFacts.frameworkVersions.some(version => typeof version !== 'string'
      || !/^\d+\.\d+\.\d+$/u.test(version))
    || canonicalJson(unique(value.sourceFacts.frameworkVersions))
      !== canonicalJson(value.sourceFacts.frameworkVersions)) return false;
  let artifactUrl;
  try {
    artifactUrl = new URL(value.artifactUrl).href;
    for (const dependencyUrl of value.dependencyUrls) new URL(dependencyUrl);
  } catch {
    return false;
  }
  if (artifactUrl !== value.artifactUrl) return false;
  const core = {
    schema: 'apc-client-flow-query-leaf-semantic.v1',
    artifactUrl,
    parseStatus: value.parseStatus,
    positionalSyntaxSha256: value.positionalSyntaxSha256,
    dependencyUrls: value.dependencyUrls,
    sourceFacts: value.sourceFacts,
  };
  if (value.localQuerySha256
    !== sha256(`APC-CLIENT-FLOW-QUERY-LEAF-SEMANTIC-V1\0${canonicalJson(core)}`)) return false;
  return !artifact || value.artifactUrl === artifact.url
    && value.artifactBodySha256 === artifact.bodySha256;
}

function validateAnchorSelectors(value) {
  if (!Array.isArray(value) || value.length > 16_384) return false;
  let previous = null;
  for (const selector of value) {
    if (!selector || selector.schema !== 'apc-client-flow-anchor-selector.v1'
      || typeof selector.nodeType !== 'string' || selector.nodeType.length < 1 || selector.nodeType.length > 128
      || typeof selector.role !== 'string' || selector.role.length < 1 || selector.role.length > 128
      || !/^[a-f0-9]{64}$/u.test(selector.nodeSemanticSha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(selector.selectorSha256 ?? '')
      || !Array.isArray(selector.astPath) || selector.astPath.length < 1 || selector.astPath.length > 256
      || selector.astPath.some(segment => !segment || typeof segment.key !== 'string'
        || segment.key.length < 1 || segment.key.length > 128
        || !(segment.index === null || Number.isInteger(segment.index)
          && segment.index >= 0 && segment.index <= 1_400_000))
      || !selector.priorEvidence || selector.priorEvidence.role !== selector.role
      || !Number.isInteger(selector.priorEvidence.byteStart) || selector.priorEvidence.byteStart < 0
      || !Number.isInteger(selector.priorEvidence.byteEnd)
      || selector.priorEvidence.byteEnd <= selector.priorEvidence.byteStart
      || !/^[a-f0-9]{64}$/u.test(selector.priorEvidence.sha256 ?? '')) return false;
    const core = {
      schema: 'apc-client-flow-anchor-selector-semantic.v1',
      astPath: selector.astPath,
      nodeType: selector.nodeType,
      nodeSemanticSha256: selector.nodeSemanticSha256,
      role: selector.role,
    };
    if (selector.selectorSha256
      !== sha256(`APC-CLIENT-FLOW-ANCHOR-SELECTOR-SEMANTIC-V1\0${canonicalJson(core)}`)) return false;
    const order = `${canonicalJson(selector.astPath)}\0${selector.role}\0${selector.selectorSha256}`;
    if (previous !== null && previous.localeCompare(order) >= 0) return false;
    previous = order;
  }
  return true;
}

function validateClientFlowModuleSummaries(value) {
  if (!Array.isArray(value) || value.length > 24) return false;
  let previousUrl = null;
  for (const summary of value) {
    if (!summary || summary.schema !== 'apc-client-flow-module-summary.v2'
      || !['proved_negative', 'positive_or_connected'].includes(summary.status)
      || !/^[a-f0-9]{64}$/u.test(summary.artifactBodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(summary.semanticSha256 ?? '')
      || !Array.isArray(summary.dependencyUrls) || summary.dependencyUrls.length > 24
      || !Array.isArray(summary.reasonCodes) || summary.reasonCodes.length < 1
      || summary.reasonCodes.length > 64
      || summary.dependencyUrls.some(url => typeof url !== 'string')
      || summary.reasonCodes.some(code => typeof code !== 'string' || code.length < 1 || code.length > 128)
      || !validateClientFlowQueryLeaf(summary.queryLeaf)
      || summary.queryLeaf.artifactUrl !== summary.artifactUrl
      || summary.queryLeaf.artifactBodySha256 !== summary.artifactBodySha256
      || canonicalJson(summary.queryLeaf.dependencyUrls) !== canonicalJson(summary.dependencyUrls)
      || !validateAnchorSelectors(summary.anchorSelectors)
      || !summary.positiveReuse
      || !['eligible_current_rebind', 'eligible_isolated_negative', 'exact_only']
        .includes(summary.positiveReuse.status)
      || !Array.isArray(summary.positiveReuse.refusalCodes)
      || summary.positiveReuse.refusalCodes.length > 16
      || summary.positiveReuse.refusalCodes.some(code => typeof code !== 'string'
        || code.length < 1 || code.length > 128)
      || canonicalJson(unique(summary.positiveReuse.refusalCodes))
        !== canonicalJson(summary.positiveReuse.refusalCodes)) return false;
    let artifactUrl;
    try {
      artifactUrl = new URL(summary.artifactUrl).href;
      for (const dependencyUrl of summary.dependencyUrls) new URL(dependencyUrl);
    } catch {
      return false;
    }
    if (artifactUrl !== summary.artifactUrl || previousUrl && previousUrl.localeCompare(artifactUrl) >= 0
      || canonicalJson([...new Set(summary.dependencyUrls)].sort()) !== canonicalJson(summary.dependencyUrls)
      || canonicalJson([...new Set(summary.reasonCodes)].sort()) !== canonicalJson(summary.reasonCodes)) return false;
    const semantic = {
      schema: 'apc-client-flow-module-semantic.v1',
      artifactUrl,
      status: summary.status,
      dependencyUrls: summary.dependencyUrls,
      reasonCodes: summary.reasonCodes,
    };
    if (summary.semanticSha256 !== sha256(`APC-CLIENT-FLOW-MODULE-SEMANTIC-V1\0${canonicalJson(semantic)}`)) return false;
    previousUrl = artifactUrl;
  }
  return true;
}

function validateClientFlowQueryRoot(value, summaries) {
  if (!value || value.schema !== 'apc-client-flow-query-root.v1'
    || !/^[a-f0-9]{64}$/u.test(value.queryRootSha256 ?? '')
    || !Array.isArray(value.leaves) || value.leaves.length !== summaries.length) return false;
  const expected = createClientFlowQueryRoot(summaries);
  return canonicalJson(value) === canonicalJson(expected);
}

export function validateClosedClientFlowModuleSummary(value, { artifact = null } = {}) {
  if (!validateClientFlowModuleSummaries([value])) {
    throw new TypeError('client-flow module summary shape is invalid');
  }
  if (artifact && (value.artifactUrl !== artifact.url
    || value.artifactBodySha256 !== artifact.bodySha256)) {
    throw new TypeError('client-flow module summary does not match current artifact bytes');
  }
  return JSON.parse(canonicalJson(value));
}

export function validateClosedClientFlowResult(value) {
  let result;
  try {
    result = JSON.parse(canonicalJson(value, {
      maxBytes: 64 * 1024 * 1024,
      maxNodes: 2_000_000,
    }));
  } catch {
    throw new TypeError('client-flow result must be bounded canonical data');
  }
  if (!result || !Array.isArray(result.operations) || result.operations.length > 100_000
    || result.operations.some(operation => !operation || typeof operation.id !== 'string'
      || typeof operation.method !== 'string' || !operation.destinationProof)
    || result.report?.schema !== 'apc-client-flow-report.v1'
    || !Array.isArray(result.report.frameworks)
    || !Array.isArray(result.report.parseFailures)
    || !Array.isArray(result.report.diagnostics)
    || result.report.moduleSummaries !== undefined
      && !validateClientFlowModuleSummaries(result.report.moduleSummaries)
    || result.report.moduleSummaries !== undefined
      && !validateClientFlowQueryRoot(result.report.queryRoot, result.report.moduleSummaries)
    || result.report.tacticQueryProducts !== undefined
      && !validateAngularClientFlowTacticProducts(result.report.tacticQueryProducts)
    || !Number.isInteger(result.report.upgradedOperationCount)
    || result.report.upgradedOperationCount < 0) {
    throw new TypeError('client-flow result shape is invalid');
  }
  return result;
}

export const clientFlowProofLimits = Object.freeze({
  maxAstNodes: MAX_CLIENT_FLOW_AST_NODES,
  maxSnapshotArtifacts: MAX_CLIENT_FLOW_SNAPSHOT_ARTIFACTS,
  maxDependencyUrls: MAX_CLIENT_FLOW_DEPENDENCY_URLS,
});
