import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateClientFlowModuleInterfaceProduct,
} from './client-flow-tactic-products.mjs';

const HTTP_METHODS = new Set(['get', 'head', 'post', 'put', 'patch', 'delete']);
const SHA256_RE = /^[a-f0-9]{64}$/u;
const OMIT_KEYS = new Set([
  'loc',
  'extra',
  'comments',
  'tokens',
  'errors',
  'leadingComments',
  'trailingComments',
  'innerComments',
  'start',
  'end',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const frontierJson = value => canonicalJson(value, {
  maxDepth: 32,
  maxNodes: 2_000_000,
  maxBytes: 64 * 1024 * 1024,
});

function artifactBodySha256(artifact) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string') {
    throw new TypeError('Angular candidate frontier artifact is invalid');
  }
  const digest = sha256(Buffer.from(artifact.source, 'utf8'));
  if (artifact.bodySha256 !== undefined && artifact.bodySha256 !== digest) {
    throw new TypeError('Angular candidate frontier artifact body digest does not match source');
  }
  return digest;
}

function staticName(node) {
  if (node?.type === 'Identifier' || node?.type === 'PrivateName') {
    return node.name ?? node.id?.name ?? null;
  }
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function memberName(node) {
  return ['MemberExpression', 'OptionalMemberExpression'].includes(node?.type)
    ? staticName(node.property)
    : null;
}

function objectProperty(object, name) {
  if (object?.type !== 'ObjectExpression') return null;
  return object.properties.find(property => property.type === 'ObjectProperty'
    && !property.computed && staticName(property.key) === name) ?? null;
}

function staticStringValue(node) {
  if (node?.type === 'StringLiteral') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    return node.quasis[0].value.cooked ?? node.quasis[0].value.raw ?? '';
  }
  return null;
}

function walk(node, parent, visitor) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.type === 'string') visitor(node, parent);
  for (const [key, child] of Object.entries(node)) {
    if (OMIT_KEYS.has(key)) continue;
    if (Array.isArray(child)) for (const item of child) walk(item, node, visitor);
    else if (child && typeof child === 'object') walk(child, node, visitor);
  }
}

function semanticNodeSha256(node) {
  return sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-NODE-V1\0${JSON.stringify(node, (key, child) =>
    OMIT_KEYS.has(key) ? undefined : child)}`);
}

function selector(node) {
  if (!node || typeof node.type !== 'string' || !Number.isInteger(node.start)
    || !Number.isInteger(node.end) || node.start < 0 || node.end < node.start) {
    throw new TypeError('Angular candidate frontier node selector is unavailable');
  }
  return {
    nodeType: node.type,
    byteStart: node.start,
    byteEnd: node.end,
    semanticSha256: semanticNodeSha256(node),
  };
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

function parseAndIndex(source) {
  const ast = parse(source, {
    sourceType: 'unambiguous',
    allowAwaitOutsideFunction: true,
    errorRecovery: false,
    plugins: [
      'typescript',
      'jsx',
      'decorators-legacy',
      'classProperties',
      'classPrivateProperties',
      'classPrivateMethods',
      'dynamicImport',
      'topLevelAwait',
      'importAttributes',
    ],
  });
  const declaredBindings = topLevelDeclaredBindings(ast);
  const moduleDefinitions = topLevelDefinitions(ast);
  const definitions = new Map();
  const assignedDefinitions = new Map();
  const calls = [];
  const providerArrays = [];
  const classes = [];
  const nodesBySelector = new Map();
  walk(ast, null, node => {
    if (Number.isInteger(node.start) && Number.isInteger(node.end)) {
      nodesBySelector.set(`${node.type}\0${node.start}\0${node.end}`, node);
    }
    if (node.type === 'FunctionDeclaration' && node.id?.name) definitions.set(node.id.name, node);
    if (node.type === 'ClassDeclaration' && node.id?.name) definitions.set(node.id.name, node);
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      definitions.set(node.id.name, node.init);
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left?.type === 'Identifier' && declaredBindings.has(node.left.name)) {
      const candidates = assignedDefinitions.get(node.left.name) ?? [];
      candidates.push(node.right);
      assignedDefinitions.set(node.left.name, candidates);
    }
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier') calls.push(node);
    if (node.type === 'ObjectProperty' && !node.computed && staticName(node.key) === 'providers'
      && node.value?.type === 'ArrayExpression') providerArrays.push(node.value);
    if (['ClassDeclaration', 'ClassExpression'].includes(node.type)) classes.push(node);
  });
  for (const [name, node] of moduleDefinitions) definitions.set(name, node);
  for (const [name, candidates] of assignedDefinitions) {
    if (!moduleDefinitions.has(name) && candidates.length === 1) definitions.set(name, candidates[0]);
    else if (candidates.length > 0) definitions.delete(name);
  }
  return { ast, definitions, calls, providerArrays, classes, nodesBySelector };
}

function localFrontier(source) {
  let indexed;
  try {
    indexed = parseAndIndex(source);
  } catch (error) {
    return {
      schema: 'apc-angular-candidate-frontier.v1',
      parseStatus: 'failed',
      parseErrorSha256: sha256(String(error?.message ?? error).slice(0, 400)),
      definitions: [],
      registrationCalls: [],
      providerArrays: [],
      rootClasses: [],
      fieldInjections: [],
      sinkCalls: [],
    };
  }
  const definitions = [...indexed.definitions]
    .map(([name, node]) => ({ name, selector: selector(node) }));
  const registrationCalls = indexed.calls.map(node => ({
    calleeLocalName: node.callee.name,
    argumentCount: node.arguments?.length ?? 0,
    selector: selector(node),
  }));
  const providerArrays = indexed.providerArrays.map(node => ({
    elementCount: node.elements?.length ?? 0,
    containsSpread: (node.elements ?? []).some(item => item?.type === 'SpreadElement'),
    selector: selector(node),
  }));
  const rootClasses = [];
  const fieldInjections = [];
  const sinkCalls = [];
  for (const classNode of indexed.classes) {
    if (!rootProvidedClass(classNode)) continue;
    const classSelector = selector(classNode);
    rootClasses.push({ selector: classSelector });
    for (const item of classNode.body?.body ?? []) {
      if (['ClassProperty', 'PropertyDefinition'].includes(item.type)
        && !item.static && !item.computed && ['CallExpression', 'OptionalCallExpression'].includes(item.value?.type)
        && !item.value.optional && item.value.arguments?.length === 1
        && item.value.arguments[0]?.type !== 'SpreadElement' && item.value.callee?.type === 'Identifier') {
        fieldInjections.push({
          classSelector,
          fieldSelector: selector(item),
          propertyName: staticName(item.key),
          helperLocalName: item.value.callee.name,
          tokenLocalName: item.value.arguments[0]?.type === 'Identifier' ? item.value.arguments[0].name : null,
        });
      }
      if (!['ClassMethod', 'ClassPrivateMethod'].includes(item.type)) continue;
      walk(item.body, null, node => {
        if (!['CallExpression', 'OptionalCallExpression'].includes(node.type)) return;
        const callee = node.callee;
        if (!['MemberExpression', 'OptionalMemberExpression'].includes(callee?.type)) return;
        const methodName = memberName(callee)?.toLowerCase();
        const receiver = callee.object;
        if (!HTTP_METHODS.has(methodName) || receiver?.type !== 'MemberExpression'
          || receiver.object?.type !== 'ThisExpression' || !memberName(receiver)) return;
        sinkCalls.push({
          classSelector,
          methodSelector: selector(item),
          callSelector: selector(node),
          method: methodName,
          receiverProperty: memberName(receiver),
        });
      });
    }
  }
  const sort = values => values.sort((left, right) => frontierJson(left).localeCompare(frontierJson(right)));
  return {
    schema: 'apc-angular-candidate-frontier.v1',
    parseStatus: 'parsed',
    parseErrorSha256: null,
    definitions: sort(definitions),
    registrationCalls: sort(registrationCalls),
    providerArrays: sort(providerArrays),
    rootClasses: sort(rootClasses),
    fieldInjections: sort(fieldInjections),
    sinkCalls: sort(sinkCalls),
  };
}

function semanticSelector(value) {
  return value && typeof value === 'object' && SHA256_RE.test(value.semanticSha256 ?? '')
    ? { nodeType: value.nodeType, semanticSha256: value.semanticSha256 }
    : value;
}

function semanticFrontier(value) {
  return JSON.parse(JSON.stringify(value, (key, child) => {
    if (key.endsWith('Selector')) return semanticSelector(child);
    if (key === 'selector') return semanticSelector(child);
    return child;
  }));
}

function registrationExistenceFrontier(semantic) {
  return {
    registrationCalls: semantic.registrationCalls.map(item => ({
      calleeLocalName: item.calleeLocalName,
      argumentCount: item.argumentCount,
    })),
    providerArrays: semantic.providerArrays.map(item => ({
      elementCount: item.elementCount,
      containsSpread: item.containsSpread,
    })),
  };
}

function sinkExistenceFrontier(semantic) {
  return {
    rootClassCount: semantic.rootClasses.length,
    fieldInjections: semantic.fieldInjections.map(item => ({
      propertyName: item.propertyName,
      helperLocalName: item.helperLocalName,
      tokenLocalName: item.tokenLocalName,
      fieldSelector: item.fieldSelector,
    })),
    sinkCalls: semantic.sinkCalls.map(item => ({
      method: item.method,
      receiverProperty: item.receiverProperty,
      callSelector: item.callSelector,
    })),
  };
}

const FRONTIER_IMPLEMENTATION_SHA256 = sha256([
  'APC-ANGULAR-CANDIDATE-FRONTIER-V1',
  localFrontier.toString(),
  registrationExistenceFrontier.toString(),
  sinkExistenceFrontier.toString(),
  rootProvidedClass.toString(),
  topLevelDeclaredBindings.toString(),
  topLevelDefinitions.toString(),
].join('\0'));

export function compileAngularCandidateFrontierProduct({ artifact, moduleInterfaceProduct = null } = {}) {
  const bodySha256 = artifactBodySha256(artifact);
  const dependency = moduleInterfaceProduct === null
    ? {
        kind: 'artifact-content-root',
        productSha256: sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-CONTENT-ROOT-V1\0${bodySha256}`),
      }
    : (() => {
        const validated = validateClientFlowModuleInterfaceProduct(moduleInterfaceProduct);
        if (validated.artifactUrl !== new URL(artifact.url).href
          || validated.artifactBodySha256 !== bodySha256) {
          throw new TypeError('Angular candidate frontier module-interface dependency is stale');
        }
        return { kind: 'client-flow-module-interface', productSha256: validated.productSha256 };
      })();
  const result = localFrontier(artifact.source);
  const semantic = semanticFrontier(result);
  const core = {
    schema: 'apc-angular-candidate-frontier-product.v1',
    implementationSha256: FRONTIER_IMPLEMENTATION_SHA256,
    artifactUrl: new URL(artifact.url).href,
    artifactBodySha256: bodySha256,
    dependencyProducts: [dependency],
    result,
    resultSha256: sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-RESULT-V1\0${frontierJson(result)}`),
    semanticFrontierSha256: sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-SEMANTIC-V1\0${frontierJson(semantic)}`),
    registrationFrontierSha256: sha256(`APC-ANGULAR-REGISTRATION-FRONTIER-V1\0${frontierJson(
      registrationExistenceFrontier(semantic),
    )}`),
    sinkFrontierSha256: sha256(`APC-ANGULAR-SINK-FRONTIER-V1\0${frontierJson(
      sinkExistenceFrontier(semantic),
    )}`),
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-PRODUCT-V1\0${frontierJson(core)}`),
  };
}

export function validateAngularCandidateFrontierProduct(product) {
  const fail = () => { throw new TypeError('Angular candidate frontier product is invalid'); };
  if (!product || product.schema !== 'apc-angular-candidate-frontier-product.v1'
    || product.implementationSha256 !== FRONTIER_IMPLEMENTATION_SHA256
    || typeof product.artifactUrl !== 'string' || !SHA256_RE.test(product.artifactBodySha256 ?? '')
    || !SHA256_RE.test(product.resultSha256 ?? '') || !SHA256_RE.test(product.semanticFrontierSha256 ?? '')
    || !SHA256_RE.test(product.registrationFrontierSha256 ?? '') || !SHA256_RE.test(product.sinkFrontierSha256 ?? '')
    || !SHA256_RE.test(product.productSha256 ?? '') || product.authority !== false
    || !Array.isArray(product.dependencyProducts) || product.dependencyProducts.length !== 1
    || !['artifact-content-root', 'client-flow-module-interface']
      .includes(product.dependencyProducts[0]?.kind)
    || !SHA256_RE.test(product.dependencyProducts[0]?.productSha256 ?? '')
    || product.result?.schema !== 'apc-angular-candidate-frontier.v1'
    || !['parsed', 'failed'].includes(product.result?.parseStatus)) fail();
  const semantic = semanticFrontier(product.result);
  const core = {
    schema: product.schema,
    implementationSha256: product.implementationSha256,
    artifactUrl: product.artifactUrl,
    artifactBodySha256: product.artifactBodySha256,
    dependencyProducts: product.dependencyProducts,
    result: product.result,
    resultSha256: product.resultSha256,
    semanticFrontierSha256: product.semanticFrontierSha256,
    registrationFrontierSha256: product.registrationFrontierSha256,
    sinkFrontierSha256: product.sinkFrontierSha256,
    authority: product.authority,
  };
  if (sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-RESULT-V1\0${frontierJson(product.result)}`)
      !== product.resultSha256
    || sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-SEMANTIC-V1\0${frontierJson(semantic)}`)
      !== product.semanticFrontierSha256
    || sha256(`APC-ANGULAR-REGISTRATION-FRONTIER-V1\0${frontierJson(
      registrationExistenceFrontier(semantic),
    )}`) !== product.registrationFrontierSha256
    || sha256(`APC-ANGULAR-SINK-FRONTIER-V1\0${frontierJson(
      sinkExistenceFrontier(semantic),
    )}`) !== product.sinkFrontierSha256
    || sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-PRODUCT-V1\0${frontierJson(core)}`)
      !== product.productSha256) fail();
  return JSON.parse(frontierJson(product));
}

export function replayAngularCandidateFrontierProduct({ product, artifact } = {}) {
  let validated;
  let currentBodySha256;
  try {
    validated = validateAngularCandidateFrontierProduct(product);
    currentBodySha256 = artifactBodySha256(artifact);
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_frontier_replay_input_invalid' };
  }
  if (new URL(artifact.url).href !== validated.artifactUrl) {
    return { status: 'red', reasonCode: 'angular_candidate_frontier_artifact_url_changed' };
  }
  if (currentBodySha256 !== validated.artifactBodySha256) {
    return { status: 'red', reasonCode: 'angular_candidate_frontier_artifact_changed' };
  }
  return {
    schema: 'apc-angular-candidate-frontier-replay.v1',
    status: 'green',
    reasonCode: null,
    productSha256: validated.productSha256,
    semanticFrontierSha256: validated.semanticFrontierSha256,
    registrationFrontierSha256: validated.registrationFrontierSha256,
    sinkFrontierSha256: validated.sinkFrontierSha256,
    result: validated.result,
    authority: false,
  };
}

export function compareAngularCandidateFrontiers({ priorProduct, currentProduct } = {}) {
  let prior;
  let current;
  try {
    prior = validateAngularCandidateFrontierProduct(priorProduct);
    current = validateAngularCandidateFrontierProduct(currentProduct);
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_frontier_comparison_invalid' };
  }
  if (prior.artifactUrl !== current.artifactUrl) {
    return { status: 'red', reasonCode: 'angular_candidate_frontier_artifact_url_changed' };
  }
  return {
    schema: 'apc-angular-candidate-frontier-comparison.v1',
    status: prior.semanticFrontierSha256 === current.semanticFrontierSha256 ? 'green' : 'red',
    reasonCode: prior.semanticFrontierSha256 === current.semanticFrontierSha256
      ? null
      : 'angular_candidate_frontier_semantics_changed',
    registrationStatus: prior.registrationFrontierSha256 === current.registrationFrontierSha256 ? 'green' : 'red',
    sinkStatus: prior.sinkFrontierSha256 === current.sinkFrontierSha256 ? 'green' : 'red',
    priorProductSha256: prior.productSha256,
    currentProductSha256: current.productSha256,
    authority: false,
  };
}

function assertSelectorList(result) {
  return [
    ...result.definitions.map(item => item.selector),
    ...result.registrationCalls.map(item => item.selector),
    ...result.providerArrays.map(item => item.selector),
    ...result.rootClasses.map(item => item.selector),
    ...result.fieldInjections.flatMap(item => [item.classSelector, item.fieldSelector]),
    ...result.sinkCalls.flatMap(item => [item.classSelector, item.methodSelector, item.callSelector]),
  ];
}

export function rematerializeAngularCandidateFrontierProduct({ product, artifact } = {}) {
  const replay = replayAngularCandidateFrontierProduct({ product, artifact });
  if (replay.status !== 'green') return replay;
  let indexed;
  try {
    indexed = parseAndIndex(artifact.source);
  } catch {
    return { status: 'red', reasonCode: 'angular_candidate_frontier_rematerialization_parse_failed' };
  }
  const selectors = assertSelectorList(replay.result);
  for (const item of selectors) {
    const node = indexed.nodesBySelector.get(`${item.nodeType}\0${item.byteStart}\0${item.byteEnd}`);
    if (!node || semanticNodeSha256(node) !== item.semanticSha256) {
      return { status: 'red', reasonCode: 'angular_candidate_frontier_selector_unresolved' };
    }
  }
  return {
    schema: 'apc-angular-candidate-frontier-rematerialization.v1',
    status: 'green',
    reasonCode: null,
    productSha256: replay.productSha256,
    selectorCount: selectors.length,
    authority: false,
  };
}

export function compileAngularCandidateFrontierIndex(products) {
  if (!Array.isArray(products) || products.length === 0) {
    throw new TypeError('Angular candidate frontier index requires products');
  }
  const validated = products.map(validateAngularCandidateFrontierProduct)
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(validated.map(item => item.artifactUrl)).size !== validated.length) {
    throw new TypeError('Angular candidate frontier index artifact URLs must be unique');
  }
  const entries = validated.map(item => ({
    artifactUrl: item.artifactUrl,
    artifactBodySha256: item.artifactBodySha256,
    productSha256: item.productSha256,
    registrationFrontierSha256: item.registrationFrontierSha256,
    sinkFrontierSha256: item.sinkFrontierSha256,
    parseStatus: item.result.parseStatus,
  }));
  const core = {
    schema: 'apc-angular-candidate-frontier-index.v1',
    coverage: entries,
    registrationIndexSha256: sha256(`APC-ANGULAR-REGISTRATION-FRONTIER-INDEX-V1\0${frontierJson(
      entries.map(item => ({ artifactUrl: item.artifactUrl, digest: item.registrationFrontierSha256 })),
    )}`),
    sinkIndexSha256: sha256(`APC-ANGULAR-SINK-FRONTIER-INDEX-V1\0${frontierJson(
      entries.map(item => ({ artifactUrl: item.artifactUrl, digest: item.sinkFrontierSha256 })),
    )}`),
    authority: false,
  };
  return {
    ...core,
    indexSha256: sha256(`APC-ANGULAR-CANDIDATE-FRONTIER-INDEX-V1\0${frontierJson(core)}`),
  };
}

export const angularCandidateFrontierProductVersions = Object.freeze({
  implementationSha256: FRONTIER_IMPLEMENTATION_SHA256,
});
