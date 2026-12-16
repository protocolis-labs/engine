import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

import { canonicalJson } from './canonical-json.mjs';
import {
  replayTacticQueryProduct,
  traceTacticQuery,
  validateTacticQueryProduct,
} from './tactic-query-trace.mjs';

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
const artifactBodySha256 = artifact => sha256(Buffer.from(artifact.source, 'utf8'));
const SHA256_RE = /^[a-f0-9]{64}$/u;
const SPARSE_INTERFACE_DOMAIN = 'APC-CLIENT-FLOW-SPARSE-MODULE-INTERFACE-V1\0';
const SPARSE_INTERFACE_RESULT_DOMAIN = 'APC-CLIENT-FLOW-SPARSE-MODULE-INTERFACE-RESULT-V1\0';
const SPARSE_INTERFACE_SEMANTIC_DOMAIN = 'APC-CLIENT-FLOW-SPARSE-MODULE-INTERFACE-SEMANTIC-V1\0';
const SPARSE_INTERFACE_INDEX_DOMAIN = 'APC-CLIENT-FLOW-SPARSE-MODULE-INTERFACE-INDEX-V1\0';

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_400_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

function assertArtifactBodyDigest(artifact) {
  const actual = artifactBodySha256(artifact);
  if (artifact.bodySha256 !== undefined && artifact.bodySha256 !== actual) {
    throw new TypeError('client-flow tactic artifact body digest does not match source');
  }
  return actual;
}

function staticName(node) {
  if (node?.type === 'Identifier' || node?.type === 'PrivateName') {
    return node.name ?? node.id?.name ?? null;
  }
  if (node?.type === 'StringLiteral' || node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function semanticDigest(node) {
  return sha256(`APC-TACTIC-MODULE-INTERFACE-DEFINITION-V1\0${canonicalJson(node, {
    maxDepth: 256,
    maxNodes: 1_400_000,
    maxBytes: 32 * 1024 * 1024,
  })}`);
}

function declarationBindings(declaration) {
  if (['FunctionDeclaration', 'ClassDeclaration'].includes(declaration?.type)
    && declaration.id?.type === 'Identifier') return [declaration.id.name];
  if (declaration?.type !== 'VariableDeclaration') return [];
  return (declaration.declarations ?? [])
    .map(item => item.id?.type === 'Identifier' ? item.id.name : null)
    .filter(Boolean);
}

function moduleInterfaceQuery(input) {
  const body = input.ast?.program?.body;
  if (!Array.isArray(body)) return {
    artifactUrl: input.artifactUrl,
    status: 'unavailable',
    imports: [],
    exports: [],
    exportedDefinitions: [],
    barriers: ['module_program_unavailable'],
  };
  const definitions = new Map();
  const importsByLocal = new Map();
  const exports = [];
  const imports = [];
  const barriers = [];
  for (const statement of body) {
    const declaration = statement.type === 'ExportNamedDeclaration' ? statement.declaration : statement;
    for (const name of declarationBindings(declaration)) definitions.set(name, declaration);
    if (statement.type === 'ImportDeclaration') {
      const source = typeof statement.source?.value === 'string' ? statement.source.value : null;
      if (!source) {
        barriers.push('module_import_source_dynamic');
        continue;
      }
      if ((statement.specifiers ?? []).length === 0) imports.push({ source, imported: null, local: null });
      for (const specifier of statement.specifiers ?? []) {
        const local = staticName(specifier.local);
        const imported = specifier.type === 'ImportDefaultSpecifier' ? 'default'
          : specifier.type === 'ImportNamespaceSpecifier' ? '*'
            : staticName(specifier.imported);
        if (!local || !imported) {
          barriers.push('module_import_binding_dynamic');
          continue;
        }
        const binding = { source, imported, local };
        imports.push(binding);
        importsByLocal.set(local, binding);
      }
      continue;
    }
    if (statement.type === 'ExportAllDeclaration') {
      const source = typeof statement.source?.value === 'string' ? statement.source.value : null;
      if (!source) barriers.push('module_export_all_source_dynamic');
      else exports.push({ exported: '*', local: null, source });
      continue;
    }
    if (statement.type === 'ExportDefaultDeclaration') {
      if (statement.declaration?.type === 'Identifier') {
        exports.push({ exported: 'default', local: statement.declaration.name, source: null });
      } else {
        definitions.set('#default', statement.declaration);
        exports.push({ exported: 'default', local: '#default', source: null });
      }
      continue;
    }
    if (statement.type !== 'ExportNamedDeclaration') continue;
    const source = typeof statement.source?.value === 'string' ? statement.source.value : null;
    for (const specifier of statement.specifiers ?? []) {
      const exported = staticName(specifier.exported);
      const local = staticName(specifier.local);
      if (!exported || !local) barriers.push('module_export_binding_dynamic');
      else exports.push({ exported, local, source });
    }
    for (const local of declarationBindings(statement.declaration)) {
      exports.push({ exported: local, local, source: null });
    }
  }
  const exportedDefinitions = [];
  for (const item of exports) {
    if (!item.local || item.local === '*' || item.source) continue;
    const definition = definitions.get(item.local);
    const imported = importsByLocal.get(item.local);
    if (definition) {
      exportedDefinitions.push({
        exported: item.exported,
        local: item.local,
        semanticSha256: semanticDigest(definition),
      });
    } else if (imported) {
      exportedDefinitions.push({
        exported: item.exported,
        local: item.local,
        imported,
        semanticSha256: null,
      });
    } else {
      barriers.push('module_export_definition_unresolved');
    }
  }
  imports.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  exports.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  exportedDefinitions.sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  return {
    artifactUrl: input.artifactUrl,
    status: barriers.length === 0 ? 'closed' : 'partial',
    imports,
    exports,
    exportedDefinitions,
    barriers: [...new Set(barriers)].sort(),
  };
}

function parseModuleAst(source) {
  return parse(source, {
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
}

function parseQueryInput(artifact) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string') {
    throw new TypeError('client-flow tactic artifact is invalid');
  }
  const ast = parseModuleAst(artifact.source);
  const semanticAst = JSON.parse(JSON.stringify(ast, (key, value) =>
    OMIT_KEYS.has(key) ? undefined : value));
  return { artifactUrl: new URL(artifact.url).href, ast: semanticAst };
}

const MODULE_INTERFACE_IMPLEMENTATION_SHA256 = sha256([
  'APC-CLIENT-FLOW-MODULE-INTERFACE-QUERY-V1',
  moduleInterfaceQuery.toString(),
  declarationBindings.toString(),
  staticName.toString(),
].join('\0'));

export function compileClientFlowModuleInterfaceProduct({ artifact } = {}) {
  const bodySha256 = assertArtifactBodyDigest(artifact);
  const queryProduct = traceTacticQuery({
    tacticId: 'client-flow-module-interface-v1',
    implementationSha256: MODULE_INTERFACE_IMPLEMENTATION_SHA256,
    input: parseQueryInput(artifact),
    query: moduleInterfaceQuery,
  });
  const core = {
    schema: 'apc-client-flow-module-interface-product.v1',
    artifactUrl: new URL(artifact.url).href,
    artifactBodySha256: bodySha256,
    queryProduct,
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-CLIENT-FLOW-MODULE-INTERFACE-PRODUCT-V1\0${canonicalJson(core, {
      maxDepth: 256,
      maxNodes: 1_400_000,
      maxBytes: 32 * 1024 * 1024,
    })}`),
  };
}

export function validateClientFlowModuleInterfaceProduct(product) {
  const fail = () => { throw new TypeError('client-flow module interface product is invalid'); };
  if (!product || product.schema !== 'apc-client-flow-module-interface-product.v1'
    || typeof product.artifactUrl !== 'string' || !/^[a-f0-9]{64}$/u.test(product.artifactBodySha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(product.productSha256 ?? '') || product.authority !== false) fail();
  validateTacticQueryProduct(product.queryProduct, {
    tacticId: 'client-flow-module-interface-v1',
    implementationSha256: MODULE_INTERFACE_IMPLEMENTATION_SHA256,
  });
  const core = {
    schema: product.schema,
    artifactUrl: product.artifactUrl,
    artifactBodySha256: product.artifactBodySha256,
    queryProduct: product.queryProduct,
    authority: product.authority,
  };
  if (sha256(`APC-CLIENT-FLOW-MODULE-INTERFACE-PRODUCT-V1\0${canonicalJson(core, {
    maxDepth: 256,
    maxNodes: 1_400_000,
    maxBytes: 32 * 1024 * 1024,
  })}`) !== product.productSha256) fail();
  return JSON.parse(canonicalJson(product, {
    maxDepth: 256,
    maxNodes: 1_400_000,
    maxBytes: 32 * 1024 * 1024,
  }));
}

export function replayClientFlowModuleInterfaceProduct({ product, artifact } = {}) {
  let validated;
  let input;
  try {
    validated = validateClientFlowModuleInterfaceProduct(product);
    assertArtifactBodyDigest(artifact);
    input = parseQueryInput(artifact);
  } catch {
    return { status: 'refused', reasonCode: 'module_interface_replay_input_invalid' };
  }
  if (input.artifactUrl !== validated.artifactUrl) {
    return { status: 'red', reasonCode: 'module_interface_artifact_url_changed' };
  }
  const replay = replayTacticQueryProduct({ product: validated.queryProduct, input });
  if (replay.status !== 'green') return replay;
  return {
    schema: 'apc-client-flow-module-interface-replay.v1',
    status: 'green',
    reasonCode: null,
    artifactUrl: validated.artifactUrl,
    priorArtifactBodySha256: validated.artifactBodySha256,
    currentArtifactBodySha256: artifactBodySha256(artifact),
    result: replay.result,
    resultSha256: replay.resultSha256,
    queryProductSha256: replay.productSha256,
    authority: false,
  };
}

const SPARSE_MODULE_INTERFACE_IMPLEMENTATION_SHA256 = sha256([
  'APC-CLIENT-FLOW-SPARSE-MODULE-INTERFACE-QUERY-V1',
  moduleInterfaceQuery.toString(),
  declarationBindings.toString(),
  staticName.toString(),
].join('\0'));

function sparseInterfaceSemantic(result) {
  return {
    status: result.status,
    imports: result.imports,
    exports: result.exports,
    exportedDefinitions: result.exportedDefinitions,
    barriers: result.barriers,
  };
}

export function compileClientFlowSparseModuleInterfaceProduct({ artifact } = {}) {
  const bodySha256 = assertArtifactBodyDigest(artifact);
  const artifactUrl = new URL(artifact.url).href;
  let result;
  try {
    result = moduleInterfaceQuery(parseQueryInput(artifact));
  } catch (error) {
    result = {
      artifactUrl,
      status: 'unavailable',
      imports: [],
      exports: [],
      exportedDefinitions: [],
      barriers: ['module_parse_failed'],
      parseErrorSha256: sha256(String(error?.message ?? error).slice(0, 400)),
    };
  }
  const core = {
    schema: 'apc-client-flow-sparse-module-interface-product.v1',
    implementationSha256: SPARSE_MODULE_INTERFACE_IMPLEMENTATION_SHA256,
    artifactUrl,
    artifactBodySha256: bodySha256,
    dependencyProducts: [{
      kind: 'artifact-content-root',
      productSha256: sha256(`APC-CLIENT-FLOW-SPARSE-MODULE-CONTENT-ROOT-V1\0${bodySha256}`),
    }],
    result,
    resultSha256: sha256(`${SPARSE_INTERFACE_RESULT_DOMAIN}${productJson(result)}`),
    semanticInterfaceSha256: sha256(`${SPARSE_INTERFACE_SEMANTIC_DOMAIN}${productJson(
      sparseInterfaceSemantic(result),
    )}`),
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`${SPARSE_INTERFACE_DOMAIN}${productJson(core)}`),
  };
}

export function validateClientFlowSparseModuleInterfaceProduct(product) {
  const fail = () => { throw new TypeError('client-flow sparse module interface product is invalid'); };
  if (!product || product.schema !== 'apc-client-flow-sparse-module-interface-product.v1'
    || product.implementationSha256 !== SPARSE_MODULE_INTERFACE_IMPLEMENTATION_SHA256
    || typeof product.artifactUrl !== 'string' || !SHA256_RE.test(product.artifactBodySha256 ?? '')
    || !SHA256_RE.test(product.resultSha256 ?? '') || !SHA256_RE.test(product.semanticInterfaceSha256 ?? '')
    || !SHA256_RE.test(product.productSha256 ?? '') || product.authority !== false
    || !Array.isArray(product.dependencyProducts) || product.dependencyProducts.length !== 1
    || product.dependencyProducts[0]?.kind !== 'artifact-content-root'
    || !SHA256_RE.test(product.dependencyProducts[0]?.productSha256 ?? '')
    || product.result?.artifactUrl !== product.artifactUrl
    || !['closed', 'partial', 'unavailable'].includes(product.result?.status)
    || !Array.isArray(product.result?.imports) || !Array.isArray(product.result?.exports)
    || !Array.isArray(product.result?.exportedDefinitions) || !Array.isArray(product.result?.barriers)) fail();
  const core = {
    schema: product.schema,
    implementationSha256: product.implementationSha256,
    artifactUrl: product.artifactUrl,
    artifactBodySha256: product.artifactBodySha256,
    dependencyProducts: product.dependencyProducts,
    result: product.result,
    resultSha256: product.resultSha256,
    semanticInterfaceSha256: product.semanticInterfaceSha256,
    authority: product.authority,
  };
  if (sha256(`${SPARSE_INTERFACE_RESULT_DOMAIN}${productJson(product.result)}`) !== product.resultSha256
    || sha256(`${SPARSE_INTERFACE_SEMANTIC_DOMAIN}${productJson(
      sparseInterfaceSemantic(product.result),
    )}`) !== product.semanticInterfaceSha256
    || sha256(`${SPARSE_INTERFACE_DOMAIN}${productJson(core)}`) !== product.productSha256) fail();
  return JSON.parse(productJson(product));
}

export function replayClientFlowSparseModuleInterfaceProduct({ product, artifact } = {}) {
  let validated;
  let currentBodySha256;
  try {
    validated = validateClientFlowSparseModuleInterfaceProduct(product);
    currentBodySha256 = assertArtifactBodyDigest(artifact);
  } catch {
    return { status: 'refused', reasonCode: 'sparse_module_interface_replay_input_invalid' };
  }
  if (new URL(artifact.url).href !== validated.artifactUrl) {
    return { status: 'red', reasonCode: 'sparse_module_interface_artifact_url_changed' };
  }
  if (currentBodySha256 !== validated.artifactBodySha256) {
    return { status: 'red', reasonCode: 'sparse_module_interface_artifact_changed' };
  }
  return {
    schema: 'apc-client-flow-sparse-module-interface-replay.v1',
    status: 'green',
    reasonCode: null,
    productSha256: validated.productSha256,
    semanticInterfaceSha256: validated.semanticInterfaceSha256,
    result: validated.result,
    authority: false,
  };
}

export function compareClientFlowSparseModuleInterfaces({ priorProduct, currentProduct } = {}) {
  let prior;
  let current;
  try {
    prior = validateClientFlowSparseModuleInterfaceProduct(priorProduct);
    current = validateClientFlowSparseModuleInterfaceProduct(currentProduct);
  } catch {
    return { status: 'refused', reasonCode: 'sparse_module_interface_comparison_invalid' };
  }
  if (prior.artifactUrl !== current.artifactUrl) {
    return { status: 'red', reasonCode: 'sparse_module_interface_artifact_url_changed' };
  }
  const green = prior.semanticInterfaceSha256 === current.semanticInterfaceSha256;
  return {
    schema: 'apc-client-flow-sparse-module-interface-comparison.v1',
    status: green ? 'green' : 'red',
    reasonCode: green ? null : 'sparse_module_interface_semantics_changed',
    priorProductSha256: prior.productSha256,
    currentProductSha256: current.productSha256,
    authority: false,
  };
}

export function compileClientFlowSparseModuleInterfaceIndex(products) {
  if (!Array.isArray(products) || products.length === 0) {
    throw new TypeError('client-flow sparse module interface index requires products');
  }
  const validated = products.map(validateClientFlowSparseModuleInterfaceProduct)
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(validated.map(item => item.artifactUrl)).size !== validated.length) {
    throw new TypeError('client-flow sparse module interface URLs must be unique');
  }
  const coverage = validated.map(item => ({
    artifactUrl: item.artifactUrl,
    artifactBodySha256: item.artifactBodySha256,
    productSha256: item.productSha256,
    semanticInterfaceSha256: item.semanticInterfaceSha256,
    status: item.result.status,
  }));
  const core = {
    schema: 'apc-client-flow-sparse-module-interface-index.v1',
    coverage,
    authority: false,
  };
  return {
    ...core,
    indexSha256: sha256(`${SPARSE_INTERFACE_INDEX_DOMAIN}${productJson(core)}`),
  };
}

export const clientFlowTacticProductVersions = Object.freeze({
  moduleInterfaceImplementationSha256: MODULE_INTERFACE_IMPLEMENTATION_SHA256,
  sparseModuleInterfaceImplementationSha256: SPARSE_MODULE_INTERFACE_IMPLEMENTATION_SHA256,
});
