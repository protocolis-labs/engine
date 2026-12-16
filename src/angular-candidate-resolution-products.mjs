import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';

import {
  compileAngularCandidateFrontierIndex,
  replayAngularCandidateFrontierProduct,
  validateAngularCandidateFrontierProduct,
} from './angular-candidate-frontier-products.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileClientFlowSparseModuleInterfaceIndex,
  replayClientFlowSparseModuleInterfaceProduct,
  validateClientFlowSparseModuleInterfaceProduct,
} from './client-flow-tactic-products.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const MAX_BINDING_DEPTH = 64;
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

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 64 * 1024 * 1024,
  });
}

function syntaxJson(value) {
  return JSON.stringify(value, (key, child) => OMIT_KEYS.has(key) ? undefined : child);
}

function semanticNodeSha256(node) {
  return sha256(`APC-CLIENT-FLOW-SEMANTIC-NODE-V1\0${syntaxJson(node)}`);
}

function artifactDigest(artifact) {
  if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string') {
    throw new TypeError('Angular candidate resolution artifact is invalid');
  }
  const digest = sha256(Buffer.from(artifact.source, 'utf8'));
  if (artifact.bodySha256 !== undefined && artifact.bodySha256 !== digest) {
    throw new TypeError('Angular candidate resolution artifact body digest does not match source');
  }
  return digest;
}

function parseArtifact(artifact) {
  const ast = parse(artifact.source, {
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
  return {
    artifact,
    url: new URL(artifact.url).href,
    ast,
    bodySha256: artifactDigest(artifact),
  };
}

function nodeAtAstPath(ast, path) {
  let current = ast;
  for (const segment of path ?? []) {
    if (!current || typeof current !== 'object'
      || typeof segment?.key !== 'string'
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

function isReference(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && typeof value.artifactUrl === 'string' && typeof value.name === 'string'
    && Array.isArray(value.astPath) && SHA256_RE.test(value.semanticSha256 ?? '');
}

function collectReferences(value, output = new Map()) {
  if (isReference(value)) {
    output.set(productJson(value), value);
    return output;
  }
  if (!value || typeof value !== 'object') return output;
  if (Array.isArray(value)) {
    for (const item of value) collectReferences(item, output);
    return output;
  }
  for (const child of Object.values(value)) collectReferences(child, output);
  return output;
}

function materializeReference(reference, records) {
  const record = records.get(reference?.artifactUrl);
  const node = record ? nodeAtAstPath(record.ast, reference.astPath) : null;
  if (!node || semanticNodeSha256(node) !== reference.semanticSha256) return null;
  return { record, node, name: reference.name };
}

function referenceIdentity(reference) {
  return reference ? `${reference.artifactUrl}#${reference.name}` : null;
}

function normalizeDiscovery(discovery) {
  if (!discovery || discovery.schema !== 'apc-angular-resolution-discovery.v1') {
    throw new TypeError('Angular candidate resolution discovery is invalid');
  }
  const arrays = [
    'featureHelpers',
    'legacyFeatureHelpers',
    'providerHelpers',
    'registrations',
    'sinks',
    'influencedArtifactUrls',
  ];
  if (arrays.some(key => !Array.isArray(discovery[key]))) {
    throw new TypeError('Angular candidate resolution discovery arrays are invalid');
  }
  const metrics = discovery.metrics;
  if (!metrics || Object.values(metrics).some(value => !Number.isInteger(value) || value < 0)) {
    throw new TypeError('Angular candidate resolution discovery metrics are invalid');
  }
  const copy = JSON.parse(productJson(discovery));
  const referenceKey = value => productJson(value.reference ?? value.sink ?? value.registration ?? value);
  for (const key of ['featureHelpers', 'legacyFeatureHelpers', 'providerHelpers', 'registrations', 'sinks']) {
    copy[key].sort((left, right) => referenceKey(left).localeCompare(referenceKey(right)));
  }
  copy.influencedArtifactUrls = [...new Set(copy.influencedArtifactUrls)].sort();
  return copy;
}

function productMaps({ artifacts, frontierProducts, moduleInterfaceProducts, allowBodyDrift = false }) {
  if (!Array.isArray(artifacts) || artifacts.length === 0
    || !Array.isArray(frontierProducts) || !Array.isArray(moduleInterfaceProducts)) {
    throw new TypeError('Angular candidate resolution dependencies are invalid');
  }
  const artifactEntries = artifacts.map(artifact => ({
    artifact,
    artifactUrl: new URL(artifact.url).href,
    artifactBodySha256: artifactDigest(artifact),
  })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(artifactEntries.map(item => item.artifactUrl)).size !== artifactEntries.length) {
    throw new TypeError('Angular candidate resolution artifact URLs must be unique');
  }
  const frontiers = frontierProducts.map(validateAngularCandidateFrontierProduct)
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  const interfaces = moduleInterfaceProducts.map(validateClientFlowSparseModuleInterfaceProduct)
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  const expectedUrls = productJson(artifactEntries.map(item => item.artifactUrl));
  for (const values of [frontiers, interfaces]) {
    if (productJson(values.map(item => item.artifactUrl)) !== expectedUrls
      || !allowBodyDrift && productJson(values.map(item => item.artifactBodySha256))
        !== productJson(artifactEntries.map(item => item.artifactBodySha256))) {
      throw new TypeError('Angular candidate resolution dependency coverage is incomplete');
    }
  }
  return {
    artifactEntries,
    frontiers,
    interfaces,
    frontierByUrl: new Map(frontiers.map(item => [item.artifactUrl, item])),
    interfaceByUrl: new Map(interfaces.map(item => [item.artifactUrl, item])),
  };
}

function moduleTarget(fromArtifactUrl, source) {
  try {
    return new URL(source, fromArtifactUrl).href;
  } catch {
    return null;
  }
}

function resolveBinding({ artifactUrl, localName, frontierByUrl, interfaceByUrl }) {
  const visitBinding = (currentUrl, currentName, path, seen) => {
    if (path.length >= MAX_BINDING_DEPTH) {
      return { status: 'unresolved', reasonCode: 'angular_resolution_depth_exceeded', path };
    }
    const key = `binding\0${currentUrl}\0${currentName}`;
    if (seen.has(key)) return { status: 'unresolved', reasonCode: 'angular_resolution_cycle', path };
    const nextSeen = new Set([...seen, key]);
    const moduleInterface = interfaceByUrl.get(currentUrl);
    const frontier = frontierByUrl.get(currentUrl);
    if (!moduleInterface || !frontier || moduleInterface.result.status === 'unavailable') {
      return { status: 'unresolved', reasonCode: 'angular_resolution_module_unavailable', path };
    }
    const imports = moduleInterface.result.imports.filter(item => item.local === currentName);
    if (imports.length > 1) {
      return { status: 'unresolved', reasonCode: 'angular_resolution_import_ambiguous', path };
    }
    if (imports.length === 1) {
      const imported = imports[0];
      if (imported.imported === '*') {
        return { status: 'unresolved', reasonCode: 'angular_resolution_namespace_import', path };
      }
      const targetUrl = moduleTarget(currentUrl, imported.source);
      if (!targetUrl || !interfaceByUrl.has(targetUrl)) {
        return { status: 'unresolved', reasonCode: 'angular_resolution_import_target_missing', path };
      }
      return visitExport(targetUrl, imported.imported, [...path, {
        kind: 'import',
        artifactUrl: currentUrl,
        localName: currentName,
        source: imported.source,
        targetArtifactUrl: targetUrl,
        importedName: imported.imported,
        interfaceProductSha256: moduleInterface.productSha256,
      }], nextSeen);
    }
    const definitions = frontier.result.definitions.filter(item => item.name === currentName);
    if (definitions.length !== 1) {
      return {
        status: 'unresolved',
        reasonCode: definitions.length === 0
          ? 'angular_resolution_definition_missing'
          : 'angular_resolution_definition_ambiguous',
        path,
      };
    }
    const definition = definitions[0];
    return {
      status: 'resolved',
      reasonCode: null,
      target: {
        artifactUrl: currentUrl,
        name: currentName,
        selector: definition.selector,
      },
      path: [...path, {
        kind: 'definition',
        artifactUrl: currentUrl,
        localName: currentName,
        selector: definition.selector,
        frontierProductSha256: frontier.productSha256,
      }],
    };
  };
  const visitExport = (currentUrl, exportedName, path, seen) => {
    if (path.length >= MAX_BINDING_DEPTH) {
      return { status: 'unresolved', reasonCode: 'angular_resolution_depth_exceeded', path };
    }
    const key = `export\0${currentUrl}\0${exportedName}`;
    if (seen.has(key)) return { status: 'unresolved', reasonCode: 'angular_resolution_cycle', path };
    const nextSeen = new Set([...seen, key]);
    const moduleInterface = interfaceByUrl.get(currentUrl);
    if (!moduleInterface || moduleInterface.result.status === 'unavailable') {
      return { status: 'unresolved', reasonCode: 'angular_resolution_module_unavailable', path };
    }
    const explicit = moduleInterface.result.exports.filter(item => item.exported === exportedName);
    if (explicit.length > 1) {
      return { status: 'unresolved', reasonCode: 'angular_resolution_export_ambiguous', path };
    }
    if (explicit.length === 1) {
      const item = explicit[0];
      if (item.source) {
        const targetUrl = moduleTarget(currentUrl, item.source);
        if (!targetUrl || !interfaceByUrl.has(targetUrl)) {
          return { status: 'unresolved', reasonCode: 'angular_resolution_reexport_target_missing', path };
        }
        return visitExport(targetUrl, item.local, [...path, {
          kind: 'reexport',
          artifactUrl: currentUrl,
          exportedName,
          source: item.source,
          targetArtifactUrl: targetUrl,
          importedName: item.local,
          interfaceProductSha256: moduleInterface.productSha256,
        }], nextSeen);
      }
      return visitBinding(currentUrl, item.local, [...path, {
        kind: 'export',
        artifactUrl: currentUrl,
        exportedName,
        localName: item.local,
        interfaceProductSha256: moduleInterface.productSha256,
      }], nextSeen);
    }
    const stars = moduleInterface.result.exports.filter(item => item.exported === '*');
    if (stars.length !== 1) {
      return {
        status: 'unresolved',
        reasonCode: stars.length === 0
          ? 'angular_resolution_export_missing'
          : 'angular_resolution_export_all_ambiguous',
        path,
      };
    }
    const targetUrl = moduleTarget(currentUrl, stars[0].source);
    if (!targetUrl || !interfaceByUrl.has(targetUrl)) {
      return { status: 'unresolved', reasonCode: 'angular_resolution_export_all_target_missing', path };
    }
    return visitExport(targetUrl, exportedName, [...path, {
      kind: 'export-all',
      artifactUrl: currentUrl,
      exportedName,
      source: stars[0].source,
      targetArtifactUrl: targetUrl,
      interfaceProductSha256: moduleInterface.productSha256,
    }], nextSeen);
  };
  return visitBinding(artifactUrl, localName, [], new Set());
}

function matchedFrontierNode({ frontier, field, selectorField, node }) {
  return frontier?.result?.[field]?.find(item => {
    const selector = item[selectorField];
    return selector?.nodeType === node.type && selector.byteStart === node.start
      && selector.byteEnd === node.end;
  }) ?? null;
}

function verifyTerminal({ resolution, expectedReference, records }) {
  if (resolution.status !== 'resolved' || !expectedReference
    || resolution.target.artifactUrl !== expectedReference.artifactUrl
    || resolution.target.name !== expectedReference.name) return false;
  const expected = materializeReference(expectedReference, records);
  const terminalRecord = records.get(resolution.target.artifactUrl);
  const selector = resolution.target.selector;
  if (!expected || !terminalRecord) return false;
  return expected.node.type === selector.nodeType
    && expected.node.start === selector.byteStart
    && expected.node.end === selector.byteEnd;
}

function compileBindingPaths({ discovery, records, frontierByUrl, interfaceByUrl }) {
  const paths = [];
  for (const registration of discovery.registrations) {
    const registrationReference = materializeReference(registration.registration, records);
    const frontier = frontierByUrl.get(registration.registration.artifactUrl);
    const candidate = registrationReference ? matchedFrontierNode({
      frontier,
      field: 'registrationCalls',
      selectorField: 'selector',
      node: registrationReference.node,
    }) : null;
    if (!candidate || candidate.calleeLocalName !== registration.calleeLocalName) {
      throw new TypeError('Angular registration is outside the complete candidate frontier');
    }
    const resolution = resolveBinding({
      artifactUrl: registration.registration.artifactUrl,
      localName: registration.calleeLocalName,
      frontierByUrl,
      interfaceByUrl,
    });
    if (!verifyTerminal({ resolution, expectedReference: registration.provider, records })) {
      throw new TypeError('Angular registration provider binding did not resolve to the cold witness');
    }
    paths.push({
      rootKind: 'registration-provider',
      rootReference: registration.registration,
      localName: registration.calleeLocalName,
      expectedReference: registration.provider,
      resolution,
    });
  }
  for (const sink of discovery.sinks) {
    const sinkReference = materializeReference(sink.sink, records);
    const frontier = frontierByUrl.get(sink.sink.artifactUrl);
    if (!sinkReference || !matchedFrontierNode({
      frontier,
      field: 'sinkCalls',
      selectorField: 'callSelector',
      node: sinkReference.node,
    })) {
      throw new TypeError('Angular sink is outside the complete candidate frontier');
    }
    for (const [rootKind, localName, expectedReference] of [
      ['field-injection-helper', sink.helperLocalName, sink.helperReference],
      ['field-injection-token', sink.tokenLocalName, sink.tokenReference],
    ]) {
      if (localName === null && expectedReference === null) continue;
      if (typeof localName !== 'string' || !expectedReference) {
        throw new TypeError('Angular sink binding root is incomplete');
      }
      const resolution = resolveBinding({
        artifactUrl: sink.sink.artifactUrl,
        localName,
        frontierByUrl,
        interfaceByUrl,
      });
      if (!verifyTerminal({ resolution, expectedReference, records })) {
        throw new TypeError('Angular sink binding did not resolve to the cold witness');
      }
      paths.push({
        rootKind,
        rootReference: sink.injection,
        localName,
        expectedReference,
        resolution,
      });
    }
  }
  return paths.sort((left, right) => productJson(left).localeCompare(productJson(right)));
}

const RESOLUTION_IMPLEMENTATION_SHA256 = sha256([
  'APC-ANGULAR-CANDIDATE-RESOLUTION-V1',
  resolveBinding.toString(),
  compileBindingPaths.toString(),
  normalizeDiscovery.toString(),
].join('\0'));

function assembleProduct({ dependencies, discovery, bindingPaths }) {
  const frontierIndex = compileAngularCandidateFrontierIndex(dependencies.frontiers);
  const interfaceIndex = compileClientFlowSparseModuleInterfaceIndex(dependencies.interfaces);
  const artifactCoverage = dependencies.artifactEntries.map(item => {
    const frontier = dependencies.frontierByUrl.get(item.artifactUrl);
    const moduleInterface = dependencies.interfaceByUrl.get(item.artifactUrl);
    return {
      artifactUrl: item.artifactUrl,
      artifactBodySha256: item.artifactBodySha256,
      frontierProductSha256: frontier.productSha256,
      frontierSemanticSha256: frontier.semanticFrontierSha256,
      registrationFrontierSha256: frontier.registrationFrontierSha256,
      sinkFrontierSha256: frontier.sinkFrontierSha256,
      interfaceProductSha256: moduleInterface.productSha256,
      interfaceSemanticSha256: moduleInterface.semanticInterfaceSha256,
    };
  });
  const result = {
    schema: 'apc-angular-candidate-resolution-result.v1',
    discovery,
    bindingPaths,
  };
  const core = {
    schema: 'apc-angular-candidate-resolution-product.v1',
    implementationSha256: RESOLUTION_IMPLEMENTATION_SHA256,
    artifactCoverage,
    dependencyProducts: [
      { kind: 'angular-candidate-frontier-index', productSha256: frontierIndex.indexSha256 },
      { kind: 'client-flow-sparse-module-interface-index', productSha256: interfaceIndex.indexSha256 },
    ],
    result,
    resultSha256: sha256(`APC-ANGULAR-CANDIDATE-RESOLUTION-RESULT-V1\0${productJson(result)}`),
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-ANGULAR-CANDIDATE-RESOLUTION-PRODUCT-V1\0${productJson(core)}`),
  };
}

function compileProduct({ artifacts, frontierProducts, moduleInterfaceProducts, discovery }) {
  const normalizedDiscovery = normalizeDiscovery(discovery);
  const dependencies = productMaps({ artifacts, frontierProducts, moduleInterfaceProducts });
  const records = new Map(dependencies.artifactEntries.map(item => {
    const record = parseArtifact(item.artifact);
    return [record.url, record];
  }));
  for (const reference of collectReferences(normalizedDiscovery).values()) {
    if (!materializeReference(reference, records)) {
      throw new TypeError('Angular candidate resolution reference did not rematerialize');
    }
  }
  const bindingPaths = compileBindingPaths({
    discovery: normalizedDiscovery,
    records,
    frontierByUrl: dependencies.frontierByUrl,
    interfaceByUrl: dependencies.interfaceByUrl,
  });
  return assembleProduct({ dependencies, discovery: normalizedDiscovery, bindingPaths });
}

export function compileAngularCandidateResolutionProduct(input = {}) {
  return compileProduct(input);
}

export function validateAngularCandidateResolutionProduct(product) {
  const fail = () => { throw new TypeError('Angular candidate resolution product is invalid'); };
  if (!product || product.schema !== 'apc-angular-candidate-resolution-product.v1'
    || product.implementationSha256 !== RESOLUTION_IMPLEMENTATION_SHA256
    || !Array.isArray(product.artifactCoverage) || product.artifactCoverage.length === 0
    || !Array.isArray(product.dependencyProducts) || product.dependencyProducts.length !== 2
    || product.result?.schema !== 'apc-angular-candidate-resolution-result.v1'
    || !SHA256_RE.test(product.resultSha256 ?? '') || !SHA256_RE.test(product.productSha256 ?? '')
    || product.authority !== false) fail();
  const coverage = product.artifactCoverage;
  if (new Set(coverage.map(item => item.artifactUrl)).size !== coverage.length
    || coverage.some(item => typeof item.artifactUrl !== 'string'
      || [
        item.artifactBodySha256,
        item.frontierProductSha256,
        item.frontierSemanticSha256,
        item.registrationFrontierSha256,
        item.sinkFrontierSha256,
        item.interfaceProductSha256,
        item.interfaceSemanticSha256,
      ].some(value => !SHA256_RE.test(value ?? '')))
    || productJson(coverage) !== productJson([...coverage].sort((left, right) =>
      left.artifactUrl.localeCompare(right.artifactUrl)))) fail();
  if (product.dependencyProducts[0]?.kind !== 'angular-candidate-frontier-index'
    || product.dependencyProducts[1]?.kind !== 'client-flow-sparse-module-interface-index'
    || product.dependencyProducts.some(item => !SHA256_RE.test(item.productSha256 ?? ''))) fail();
  try {
    if (productJson(normalizeDiscovery(product.result.discovery))
      !== productJson(product.result.discovery)) fail();
  } catch {
    fail();
  }
  if (!Array.isArray(product.result.bindingPaths)
    || productJson(product.result.bindingPaths) !== productJson([...product.result.bindingPaths]
      .sort((left, right) => productJson(left).localeCompare(productJson(right))))) fail();
  const core = {
    schema: product.schema,
    implementationSha256: product.implementationSha256,
    artifactCoverage: product.artifactCoverage,
    dependencyProducts: product.dependencyProducts,
    result: product.result,
    resultSha256: product.resultSha256,
    authority: product.authority,
  };
  if (sha256(`APC-ANGULAR-CANDIDATE-RESOLUTION-RESULT-V1\0${productJson(product.result)}`)
      !== product.resultSha256
    || sha256(`APC-ANGULAR-CANDIDATE-RESOLUTION-PRODUCT-V1\0${productJson(core)}`)
      !== product.productSha256) fail();
  return JSON.parse(productJson(product));
}

export function replayAngularCandidateResolutionProduct({
  product,
  artifacts,
  frontierProducts = null,
  moduleInterfaceProducts = null,
} = {}) {
  let validated;
  let artifactEntries;
  try {
    validated = validateAngularCandidateResolutionProduct(product);
    artifactEntries = (artifacts ?? []).map(artifact => ({
      artifactUrl: new URL(artifact.url).href,
      artifactBodySha256: artifactDigest(artifact),
    })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_replay_input_invalid' };
  }
  if (new Set(artifactEntries.map(item => item.artifactUrl)).size !== artifactEntries.length) {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_replay_input_invalid' };
  }
  const expectedCoverage = validated.artifactCoverage.map(item => ({
    artifactUrl: item.artifactUrl,
    artifactBodySha256: item.artifactBodySha256,
  }));
  if (productJson(artifactEntries) !== productJson(expectedCoverage)) {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_current_bytes_changed' };
  }
  if (frontierProducts === null && moduleInterfaceProducts === null) {
    return {
      schema: 'apc-angular-candidate-resolution-replay.v1',
      status: 'green',
      reasonCode: null,
      productSha256: validated.productSha256,
      discovery: validated.result.discovery,
      bindingPathCount: validated.result.bindingPaths.length,
      authority: false,
    };
  }
  if (!Array.isArray(frontierProducts) || !Array.isArray(moduleInterfaceProducts)) {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_replay_input_invalid' };
  }
  let dependencies;
  try {
    dependencies = productMaps({ artifacts, frontierProducts, moduleInterfaceProducts });
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_replay_input_invalid' };
  }
  const frontierIndex = compileAngularCandidateFrontierIndex(dependencies.frontiers);
  const interfaceIndex = compileClientFlowSparseModuleInterfaceIndex(dependencies.interfaces);
  if (frontierIndex.indexSha256 !== validated.dependencyProducts[0].productSha256
    || interfaceIndex.indexSha256 !== validated.dependencyProducts[1].productSha256) {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_dependency_changed' };
  }
  for (const [index, entry] of dependencies.artifactEntries.entries()) {
    if (replayAngularCandidateFrontierProduct({
      product: dependencies.frontiers[index],
      artifact: entry.artifact,
    }).status !== 'green'
      || replayClientFlowSparseModuleInterfaceProduct({
        product: dependencies.interfaces[index],
        artifact: entry.artifact,
      }).status !== 'green') {
      return { status: 'red', reasonCode: 'angular_candidate_resolution_current_bytes_changed' };
    }
  }
  return {
    schema: 'apc-angular-candidate-resolution-replay.v1',
    status: 'green',
    reasonCode: null,
    productSha256: validated.productSha256,
    discovery: validated.result.discovery,
    bindingPathCount: validated.result.bindingPaths.length,
    authority: false,
  };
}

export function rematerializeAngularCandidateResolutionProduct({ product, artifacts } = {}) {
  let validated;
  let records;
  try {
    validated = validateAngularCandidateResolutionProduct(product);
    records = new Map((artifacts ?? []).map(artifact => {
      const record = parseArtifact(artifact);
      return [record.url, record];
    }));
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_rematerialization_input_invalid' };
  }
  const currentCoverage = [...records.values()].map(record => ({
    artifactUrl: record.url,
    artifactBodySha256: record.bodySha256,
  })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  const expectedCoverage = validated.artifactCoverage.map(item => ({
    artifactUrl: item.artifactUrl,
    artifactBodySha256: item.artifactBodySha256,
  }));
  if (productJson(currentCoverage) !== productJson(expectedCoverage)) {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_artifact_coverage_changed' };
  }
  const references = [...collectReferences(validated.result.discovery).values()];
  if (references.some(reference => !materializeReference(reference, records))) {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_selector_unresolved' };
  }
  return {
    schema: 'apc-angular-candidate-resolution-rematerialization.v1',
    status: 'green',
    reasonCode: null,
    productSha256: validated.productSha256,
    selectorCount: references.length,
    authority: false,
  };
}

export function rebindAngularCandidateResolutionProduct({
  priorProduct,
  artifacts,
  frontierProducts,
  moduleInterfaceProducts,
} = {}) {
  let prior;
  let dependencies;
  try {
    prior = validateAngularCandidateResolutionProduct(priorProduct);
    dependencies = productMaps({ artifacts, frontierProducts, moduleInterfaceProducts });
  } catch {
    return { status: 'refused', reasonCode: 'angular_candidate_resolution_rebind_input_invalid' };
  }
  const currentSemantic = dependencies.artifactEntries.map(item => {
    const frontier = dependencies.frontierByUrl.get(item.artifactUrl);
    const moduleInterface = dependencies.interfaceByUrl.get(item.artifactUrl);
    return {
      artifactUrl: item.artifactUrl,
      frontierSemanticSha256: frontier.semanticFrontierSha256,
      registrationFrontierSha256: frontier.registrationFrontierSha256,
      sinkFrontierSha256: frontier.sinkFrontierSha256,
      interfaceSemanticSha256: moduleInterface.semanticInterfaceSha256,
    };
  });
  const priorSemantic = prior.artifactCoverage.map(item => ({
    artifactUrl: item.artifactUrl,
    frontierSemanticSha256: item.frontierSemanticSha256,
    registrationFrontierSha256: item.registrationFrontierSha256,
    sinkFrontierSha256: item.sinkFrontierSha256,
    interfaceSemanticSha256: item.interfaceSemanticSha256,
  }));
  if (productJson(currentSemantic) !== productJson(priorSemantic)) {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_semantic_dependency_changed' };
  }
  const priorCoverage = new Map(prior.artifactCoverage.map(item => [item.artifactUrl, item]));
  const changedArtifactUrls = dependencies.artifactEntries
    .filter(item => priorCoverage.get(item.artifactUrl)?.artifactBodySha256 !== item.artifactBodySha256)
    .map(item => item.artifactUrl);
  const changed = new Set(changedArtifactUrls);
  try {
    const changedRecords = new Map(dependencies.artifactEntries
      .filter(item => changed.has(item.artifactUrl))
      .map(item => {
        const record = parseArtifact(item.artifact);
        return [record.url, record];
      }));
    for (const reference of collectReferences(prior.result.discovery).values()) {
      if (changed.has(reference.artifactUrl)
        && !materializeReference(reference, changedRecords)) {
        throw new TypeError('changed Angular candidate resolution selector did not rematerialize');
      }
    }
    let recomputedBindingPathCount = 0;
    const bindingPaths = prior.result.bindingPaths.map(binding => {
      const affected = changed.has(binding.rootReference.artifactUrl)
        || changed.has(binding.expectedReference.artifactUrl)
        || binding.resolution.path.some(edge => changed.has(edge.artifactUrl)
          || changed.has(edge.targetArtifactUrl));
      if (!affected) return binding;
      recomputedBindingPathCount += 1;
      const resolution = resolveBinding({
        artifactUrl: binding.rootReference.artifactUrl,
        localName: binding.localName,
        frontierByUrl: dependencies.frontierByUrl,
        interfaceByUrl: dependencies.interfaceByUrl,
      });
      if (resolution.status !== 'resolved'
        || resolution.target.artifactUrl !== binding.expectedReference.artifactUrl
        || resolution.target.name !== binding.expectedReference.name) {
        throw new TypeError('changed Angular binding no longer reaches the selected reference');
      }
      if (changed.has(binding.expectedReference.artifactUrl)
        && !verifyTerminal({
          resolution,
          expectedReference: binding.expectedReference,
          records: changedRecords,
        })) {
        throw new TypeError('changed Angular binding terminal did not rematerialize');
      }
      return { ...binding, resolution };
    }).sort((left, right) => productJson(left).localeCompare(productJson(right)));
    const rebound = assembleProduct({
      dependencies,
      discovery: prior.result.discovery,
      bindingPaths,
    });
    return {
      schema: 'apc-angular-candidate-resolution-rebind.v1',
      status: 'rebound',
      reasonCode: null,
      product: rebound,
      bindingPathCount: rebound.result.bindingPaths.length,
      changedArtifactUrls,
      recomputedArtifactCount: changedArtifactUrls.length,
      recomputedBindingPathCount,
      reusedBindingPathCount: bindingPaths.length - recomputedBindingPathCount,
      authority: false,
    };
  } catch {
    return { status: 'red', reasonCode: 'angular_candidate_resolution_current_witness_changed' };
  }
}

export const angularCandidateResolutionProductVersions = Object.freeze({
  implementationSha256: RESOLUTION_IMPLEMENTATION_SHA256,
});
