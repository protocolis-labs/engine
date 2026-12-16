import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { parse as parseHtml } from 'parse5';

import { canonicalJson } from './canonical-json.mjs';
import { analyzeAmbientFetchCalls, validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import { lowerSourceTextExpression } from './source-text-expression.mjs';

const traverse = traverseModule.default;
const hash = value => createHash('sha256').update(value).digest('hex');
const SHA256 = /^[a-f0-9]{64}$/u;
const DATA_ATTRIBUTE = /^data-[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/u;
const DATASET_PROPERTY = /^[a-z][A-Za-z0-9]*$/u;
const SIMPLE_HASH_ID = /^#[A-Za-z_][A-Za-z0-9_-]*$/u;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024;
const MAX_VALUE_BYTES = 4 * 1024;
const MAX_OUTPUTS = 16;
const MAX_DOCUMENT_NODES = 10_000;
const MAX_DOCUMENT_DEPTH = 256;
const syntax = {
  sourceType: 'script',
  plugins: ['dynamicImport'],
};
const moduleSyntax = {
  sourceType: 'module',
  plugins: ['dynamicImport', 'topLevelAwait'],
};

const isId = (node, name = null) => node?.type === 'Identifier' && (name === null || node.name === name);
const string = node => node?.type === 'StringLiteral' ? node.value : null;
const property = node => node?.type === 'MemberExpression' && !node.optional
  ? node.computed ? string(node.property) : isId(node.property) ? node.property.name : null : null;
const fail = () => { throw new TypeError('application_page_data_read_flow_unclosed'); };

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

function anchor(source, node, role) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end) || node.end <= node.start) fail();
  const byteStart = Buffer.byteLength(source.slice(0, node.start), 'utf8');
  const bytes = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return { role, byteStart, byteEnd: byteStart + bytes.length, sha256: hash(bytes) };
}

function exactEntry(entry) {
  if (!entry || typeof entry.url !== 'string' || !Buffer.isBuffer(entry.body)
    || entry.body.length > MAX_DOCUMENT_BYTES || !SHA256.test(entry.bodySha256 ?? '')
    || hash(entry.body) !== entry.bodySha256) return null;
  const source = entry.body.toString('utf8');
  if (!Buffer.from(source, 'utf8').equals(entry.body)) return null;
  try {
    const url = new URL(entry.url);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) return null;
    return { url: url.href, bodySha256: entry.bodySha256, source };
  } catch { return null; }
}

function exactSourceUrl(value) {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.hash ? url.href : null;
  } catch { return null; }
}

function selectorAttribute(selector) {
  const match = /^\[([^\]\s]+)\]$/u.exec(selector ?? '');
  return match && DATA_ATTRIBUTE.test(match[1]) && Buffer.byteLength(match[1], 'utf8') <= 256 ? match[1] : null;
}

function selectorId(selector) {
  return typeof selector === 'string' && SIMPLE_HASH_ID.test(selector) ? selector.slice(1) : null;
}

function datasetAttribute(name) {
  if (!DATASET_PROPERTY.test(name ?? '') || Buffer.byteLength(name, 'utf8') > 256) return null;
  return `data-${name.replace(/[A-Z]/gu, letter => `-${letter.toLowerCase()}`)}`;
}

function parseDocument(source) {
  const errors = [];
  let tree;
  try {
    tree = parseHtml(source, {
      scriptingEnabled: true, sourceCodeLocationInfo: true,
      onParseError: error => errors.push(error),
    });
  } catch { return null; }
  // parse5 reports the absence of a doctype for otherwise normal HTML. Other
  // tree-repair errors make a byte-local witness ambiguous for this component.
  if (errors.some(error => error.code !== 'missing-doctype')) return null;
  const elements = [];
  let unsupported = false;
  const pending = [{ node: tree, parent: null, inert: false, depth: 0 }];
  let visited = 0;
  const addChildren = (nodes, parent, inert, depth) => {
    for (let index = nodes.length - 1; index >= 0; index -= 1) pending.push({ node: nodes[index], parent, inert, depth });
  };
  while (pending.length > 0) {
    const { node, parent, inert, depth } = pending.pop();
    if (++visited > MAX_DOCUMENT_NODES || depth > MAX_DOCUMENT_DEPTH) return null;
    if (!node || typeof node !== 'object') continue;
    if (node.nodeName === '#documentType' || node.nodeName === '#text' || node.nodeName === '#comment') continue;
    const tag = String(node.tagName ?? '').toLowerCase();
    if (!tag) {
      addChildren(node.childNodes ?? [], parent, inert, depth + 1);
      continue;
    }
    const namespace = node.namespaceURI;
    if (namespace !== 'http://www.w3.org/1999/xhtml') { unsupported = true; continue; }
    const location = node.sourceCodeLocation;
    if (!location?.startTag || !Number.isInteger(location.startTag.startOffset)
      || !Number.isInteger(location.startTag.endOffset)) {
      if (['html', 'head', 'body'].includes(tag)) {
        addChildren(node.childNodes ?? [], parent, inert, depth + 1);
        continue;
      }
      unsupported = true;
      continue;
    }
    const attributes = Object.fromEntries((node.attrs ?? []).map(attribute => [attribute.name, attribute.value]));
    const item = {
      tag, attributes, attributeLocations: location.attrs ?? {}, parent, inert: inert || tag === 'template',
      start: location.startTag.startOffset, openEnd: location.startTag.endOffset,
      closingStart: location.endTag?.startOffset ?? null,
      end: location.endTag?.endOffset ?? location.startTag.endOffset,
    };
    if (Object.hasOwn(attributes, 'shadowrootmode') || Object.hasOwn(attributes, 'shadowroot')) unsupported = true;
    elements.push(item);
    // template contents are parsed in a separate inert fragment; retain no
    // candidate from it, but reject foreign/unsupported nodes inside it.
    if (node.content) addChildren(node.content.childNodes ?? [], item, true, depth + 1);
    addChildren(node.childNodes ?? [], item, item.inert, depth + 1);
  }
  if (unsupported) return null;
  return { source, elements };
}

function documentMatch(document, selector, requiredAttribute = null) {
  const selectorAttributeName = selectorAttribute(selector);
  const id = selectorId(selector);
  if (!selectorAttributeName && !id) return null;
  const witnessAttribute = selectorAttributeName ?? 'id';
  const matches = document.elements.filter(element => !element.inert && (selectorAttributeName
    ? Object.hasOwn(element.attributes, selectorAttributeName)
    : element.attributes.id === id));
  // The browser's first-match behavior is intentionally not approximated across
  // duplicate/inert candidates. The descriptor needs a unique current witness.
  if (matches.length !== 1 || matches[0].inert || (requiredAttribute !== null
    && !Object.hasOwn(matches[0].attributes, requiredAttribute))) return null;
  return { element: matches[0], selectorAttribute: witnessAttribute,
    selectorKind: selectorAttributeName ? 'attribute_presence_selector' : 'element_id' };
}

function documentAttributeAnchor(document, element, attribute, role) {
  const location = element.attributeLocations?.[attribute];
  if (!location || !Number.isInteger(location.startOffset) || !Number.isInteger(location.endOffset)
    || location.endOffset <= location.startOffset) return null;
  const attributeStart = location.startOffset;
  const attributeEnd = location.endOffset;
  const byteStart = Buffer.byteLength(document.source.slice(0, attributeStart), 'utf8');
  const bytes = Buffer.from(document.source.slice(attributeStart, attributeEnd), 'utf8');
  return { role, byteStart, byteEnd: byteStart + bytes.length, sha256: hash(bytes) };
}

function documentBase(document, entryUrl) {
  const first = document.elements.find(element => !element.inert && element.tag === 'base'
    && Object.hasOwn(element.attributes, 'href'));
  if (!first) return { kind: 'entry_url', resolvedUrl: entryUrl, anchor: null, start: -1 };
  let resolvedUrl;
  try { resolvedUrl = new URL(first.attributes.href, entryUrl).href; } catch { return null; }
  if (!['http:', 'https:'].includes(new URL(resolvedUrl).protocol)) return null;
  const anchor = documentAttributeAnchor(document, first, 'href', 'document-base-href');
  return anchor ? { kind: 'first_static_base_href', resolvedUrl, anchor, start: first.start } : null;
}

function sameOrNested(left, right) {
  for (let node = left; node; node = node.parent) if (node === right) return true;
  for (let node = right; node; node = node.parent) if (node === left) return true;
  return false;
}

function moduleScriptType(value) {
  return typeof value === 'string'
    && value.replace(/^[\u0009\u000A\u000C\u000D\u0020]+|[\u0009\u000A\u000C\u000D\u0020]+$/gu, '').toLowerCase() === 'module';
}

function linkedSourceScript(document, { base, sourceUrl }) {
  const scripts = document.elements.filter(element => !element.inert && element.tag === 'script');
  if (scripts.length !== 1) return null;
  const [script] = scripts;
  if (!Object.hasOwn(script.attributes, 'src') || Object.hasOwn(script.attributes, 'async')) return null;
  let resolvedSrc;
  try { resolvedSrc = new URL(script.attributes.src, base.resolvedUrl).href; } catch { return null; }
  if (resolvedSrc !== sourceUrl || base.start > script.start) return null;
  if (!Number.isInteger(script.closingStart) || script.closingStart < script.openEnd
    || !/^\s*$/u.test(document.source.slice(script.openEnd, script.closingStart))) return null;
  const srcAnchor = documentAttributeAnchor(document, script, 'src', 'document-bound-source-script-src');
  if (!srcAnchor) return null;
  const mode = Object.hasOwn(script.attributes, 'type')
    ? moduleScriptType(script.attributes.type) ? 'module' : null
    : 'classic';
  if (!mode || (mode === 'classic' && Object.hasOwn(script.attributes, 'nomodule'))) return null;
  return { script, resolvedSrc, srcAnchor, mode };
}

function documentExecutableSurface(document, { base, sourceUrl, sourceSha256, sourceMode, pageElement = null, targetElements }) {
  if (document.elements.some(element => !element.inert && Object.keys(element.attributes).some(name => /^on/i.test(name)))) return null;
  if (document.elements.some(element => !element.inert && (
    ['iframe', 'object', 'embed'].includes(element.tag)
    || element.tag === 'meta' && /^\s*refresh\s*$/iu.test(element.attributes['http-equiv'] ?? '')
  ))) return null;
  const linked = linkedSourceScript(document, { base, sourceUrl });
  if (!linked || linked.mode !== sourceMode) return null;
  const { script, resolvedSrc, srcAnchor } = linked;
  if (sourceMode === 'module') {
    const inputAndOutputPrecedeScript = (!pageElement || pageElement.start < script.start)
      && targetElements.every(target => target.element.start < script.start);
    return {
      source: { kind: 'bound_external_module_script', url: sourceUrl, bodySha256: sourceSha256 },
      document: {
        kind: 'single_parser_inserted_module_script_after_parse', resolvedSrc,
        sourceScriptAnchor: srcAnchor,
        inputAndOutputPrecedeScript,
        modeledSyntax: 'html5_parse5_tree_only_not_native_execution_proof',
        noAdditionalActiveScriptOrInlineHandlerObserved: true,
        responsePolicyAndEncodingProof: 'absent',
        qualification: 'static_source_and_document_syntax_not_browser_execution_or_response_policy_proof',
      },
    };
  }
  if (!Object.hasOwn(script.attributes, 'defer')) {
    if ((pageElement && script.start <= pageElement.start)
      || targetElements.some(target => script.start <= target.element.start)) return null;
    return {
      source: { kind: 'bound_external_classic_script', url: sourceUrl, bodySha256: sourceSha256 },
      document: {
        kind: 'single_parser_inserted_synchronous_classic_script', resolvedSrc,
        sourceScriptAnchor: srcAnchor,
        inputAndOutputPrecedeScript: true,
        modeledSyntax: 'html5_parse5_tree_only_not_native_execution_proof',
        noAdditionalActiveScriptOrInlineHandlerObserved: true,
        responsePolicyAndEncodingProof: 'absent',
        qualification: 'static_source_and_document_syntax_not_browser_execution_or_response_policy_proof',
      },
    };
  }
  // `defer` is a boolean HTML attribute: any presence is accepted. Its
  // after-parsing characterization is static syntax only; witness placement
  // is retained as an observation rather than an execution prerequisite.
  const inputAndOutputPrecedeScript = (!pageElement || pageElement.start < script.start)
    && targetElements.every(target => target.element.start < script.start);
  return {
    source: { kind: 'bound_external_defer_classic_script', url: sourceUrl, bodySha256: sourceSha256 },
    document: {
      kind: 'single_parser_inserted_defer_classic_script_after_parse', resolvedSrc,
      sourceScriptAnchor: srcAnchor,
      inputAndOutputPrecedeScript,
      modeledSyntax: 'html5_parse5_tree_only_not_native_execution_proof',
      noAdditionalActiveScriptOrInlineHandlerObserved: true,
      responsePolicyAndEncodingProof: 'absent',
      qualification: 'static_source_and_document_syntax_not_browser_execution_or_response_policy_proof',
    },
  };
}

function globalMutation(scopePath) {
  let mutated = false;
  const globals = new Set(['document', 'fetch', 'encodeURIComponent', 'JSON']);
  scopePath.traverse({
    'AssignmentExpression|UpdateExpression|UnaryExpression'(path) {
      if (path.isUnaryExpression() && path.node.operator !== 'delete') return;
      let target = path.node.left ?? path.node.argument;
      while (target?.type === 'MemberExpression') target = target.object;
      if (isId(target) && (globals.has(target.name) || ['window', 'self', 'globalThis'].includes(target.name))) mutated = true;
    },
  });
  return mutated;
}

function unbound(path, name) {
  return !path.scope.hasBinding(name, true);
}

function querySelector(path) {
  const node = path?.node;
  if (!path?.isCallExpression?.() || node.optional || node.arguments.length !== 1
    || !isId(node.callee?.object, 'document') || !unbound(path, 'document')
    || property(node.callee) !== 'querySelector') return null;
  const selector = string(node.arguments[0]);
  return selectorAttribute(selector) || selectorId(selector) ? selector : null;
}

function constBinding(declaration, reference, { requirePrior = true } = {}) {
  if (!declaration?.isVariableDeclarator?.() || !isId(declaration.node.id)
    || declaration.parentPath?.node?.kind !== 'const' || declaration.parentPath.node.declarations.length !== 1
    || (requirePrior && declaration.node.start >= reference.node.start)) return null;
  const binding = declaration.scope.getBinding(declaration.node.id.name);
  return binding?.constant && binding.constantViolations.length === 0 ? binding : null;
}

function identifierBinding(path) {
  if (!path?.isIdentifier?.()) return null;
  return path.scope.getBinding(path.node.name) ?? null;
}

function selectorReference(path, source) {
  const direct = querySelector(path);
  if (direct) return {
    selector: direct, binding: null,
    sourceAnchors: [anchor(source, path.node, 'document-query-selector')],
  };
  const binding = identifierBinding(path);
  const declaration = constBinding(binding?.path, path);
  const selector = declaration ? querySelector(binding.path.get('init')) : null;
  return selector ? {
    selector, binding: declaration,
    sourceAnchors: [anchor(source, binding.path.node.init, 'document-query-selector')],
  } : null;
}

function pageReadDeclaration(statement, source) {
  if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const' || statement.node.declarations.length !== 1) return null;
  const declaration = statement.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'MemberExpression') return null;
  const dataset = declaration.get('init.object');
  const propertyName = property(declaration.node.init);
  if (declaration.node.init.computed || !dataset.isMemberExpression() || dataset.node.computed
    || property(dataset.node) !== 'dataset' || !DATASET_PROPERTY.test(propertyName ?? '')) return null;
  const element = dataset.get('object');
  const sourceReference = selectorReference(element, source);
  const attribute = datasetAttribute(propertyName);
  const readBinding = constBinding(declaration, declaration.get('id'), { requirePrior: false });
  if (!sourceReference || !attribute || !readBinding) return null;
  return {
    binding: readBinding, sourceBinding: sourceReference.binding, selector: sourceReference.selector, attribute, property: propertyName,
    sourceAnchors: [...sourceReference.sourceAnchors, anchor(source, declaration.node.init, 'dataset-attribute-read')],
  };
}

function encodedRequest(fetchPath, documentValue, documentUrl) {
  if (!fetchPath.isCallExpression() || fetchPath.node.optional || ![1, 2].includes(fetchPath.node.arguments.length)
    || !isId(fetchPath.node.callee, 'fetch') || !unbound(fetchPath, 'fetch')) fail();
  const value = fetchPath.get('arguments.0');
  if (!value.isBinaryExpression() || value.node.operator !== '+') fail();
  const prefix = string(value.node.left);
  const encode = value.get('right');
  if (prefix === null || !encode.isCallExpression() || encode.node.optional || encode.node.arguments.length !== 1
    || !isId(encode.node.callee, 'encodeURIComponent') || !unbound(encode, 'encodeURIComponent')) fail();
  const query = /^([^?#\r\n]+)\?([^=?&#\r\n]+)=$/u.exec(prefix);
  if (!query || !encode.get('arguments.0').isIdentifier()) fail();
  const placeholder = `apcDocumentRead${fetchPath.node.start}_0`;
  const template = `${prefix}{${placeholder}}`;
  let url;
  try { url = new URL(`${prefix}${encodeURIComponent(documentValue)}`, documentUrl); } catch { fail(); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) fail();
  return { template, url: url.href, placeholder, encodedArgument: encode.get('arguments.0') };
}

function literalRequest(fetchPath, documentUrl) {
  if (!fetchPath.isCallExpression() || fetchPath.node.optional || ![1, 2].includes(fetchPath.node.arguments.length)
    || !isId(fetchPath.node.callee, 'fetch') || !unbound(fetchPath, 'fetch')) fail();
  const literal = string(fetchPath.node.arguments[0]);
  if (literal === null || !literal || Buffer.byteLength(literal, 'utf8') > 4096 || /[\r\n]/u.test(literal)) fail();
  let url;
  try { url = new URL(literal, documentUrl); } catch { fail(); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) fail();
  return { template: literal, url: url.href };
}

function staticFailurePresentation(handler, source) {
  if (!(handler?.isArrowFunctionExpression?.() || handler?.isFunctionExpression?.()) || handler.node.async
    || handler.node.generator || handler.node.body.type !== 'BlockStatement' || handler.node.params.length > 1) fail();
  if (handler.node.params.length === 1) {
    const parameter = handler.get('params.0');
    if (!parameter.isIdentifier()) fail();
    const binding = handler.scope.getBinding(parameter.node.name);
    if (!binding?.constant || binding.constantViolations.length !== 0 || binding.referencePaths.length !== 0) fail();
  }
  const statements = handler.get('body.body');
  if (statements.length < 1 || statements.length > MAX_OUTPUTS) fail();
  const outputs = statements.map(statement => {
    if (!statement.isExpressionStatement()) fail();
    const assignment = statement.get('expression');
    if (!assignment.isAssignmentExpression() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent') fail();
    const target = selectorReference(assignment.get('left').get('object'), source);
    const text = string(assignment.node.right);
    if (!target || text === null || Buffer.byteLength(text, 'utf8') > MAX_VALUE_BYTES) fail();
    return { ...target, text, anchor: anchor(source, assignment.node, 'failure-rendered-static-text-content') };
  });
  if (new Set(outputs.map(output => output.selector)).size !== outputs.length) fail();
  return {
    outputs,
    anchor: anchor(source, handler.node, 'failure-presentation-catch-handler'),
  };
}

function directSourceTextProperties(path) {
  let direct = !(path?.isMemberExpression?.() && path.node.computed);
  path.traverse({ MemberExpression(member) {
    if (member.node.computed) direct = false;
  } });
  return direct;
}

function promiseChain(statement, source) {
  if (!statement?.isExpressionStatement?.()) fail();
  const terminal = statement.get('expression');
  let outer = terminal;
  let failurePresentation = null;
  if (terminal.isCallExpression() && !terminal.node.optional && terminal.node.arguments.length === 1
    && property(terminal.node.callee) === 'catch') {
    failurePresentation = staticFailurePresentation(terminal.get('arguments.0'), source);
    outer = terminal.get('callee.object');
  }
  if (!outer.isCallExpression() || outer.node.optional || outer.node.arguments.length !== 1 || property(outer.node.callee) !== 'then') fail();
  const first = outer.get('callee.object');
  if (!first.isCallExpression() || first.node.optional || first.node.arguments.length !== 1 || property(first.node.callee) !== 'then') fail();
  const fetchPath = first.get('callee.object');
  const responseHandler = first.get('arguments.0');
  const recordHandler = outer.get('arguments.0');
  if (!responseHandler.isArrowFunctionExpression() || responseHandler.node.async || responseHandler.node.params.length !== 1
    || !isId(responseHandler.node.params[0]) || responseHandler.node.body.type === 'BlockStatement') fail();
  const responseBinding = responseHandler.scope.getBinding(responseHandler.node.params[0].name);
  const json = responseHandler.get('body');
  if (!responseBinding || !json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
    || property(json.node.callee) !== 'json' || identifierBinding(json.get('callee').get('object')) !== responseBinding) fail();
  if (!recordHandler.isArrowFunctionExpression() || recordHandler.node.async || recordHandler.node.params.length !== 1
    || !isId(recordHandler.node.params[0]) || recordHandler.node.body.type !== 'BlockStatement') fail();
  const recordBinding = recordHandler.scope.getBinding(recordHandler.node.params[0].name);
  const assignments = recordHandler.get('body.body');
  if (!recordBinding || assignments.length < 1 || assignments.length > MAX_OUTPUTS) fail();
  const outputs = assignments.map(item => {
    if (!item.isExpressionStatement()) fail();
    const assignment = item.get('expression');
    if (!assignment.isAssignmentExpression() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent') fail();
    const target = selectorReference(assignment.get('left').get('object'), source);
    const value = assignment.get('right');
    const rendered = lowerSourceTextExpression(value, recordBinding, { allowBodyPaths: true });
    if (!target || !directSourceTextProperties(value) || !rendered || rendered.bodyReferences < 1) fail();
    return { ...target, ...rendered, anchor: anchor(source, assignment.node, 'rendered-output-text-content') };
  });
  if (new Set(outputs.map(item => item.selector)).size !== outputs.length) fail();
  return {
    fetchPath, outputs, responseBinding, recordBinding,
    statementNodes: [statement.node],
    ...(failurePresentation ? { failurePresentation } : {}),
    anchors: [anchor(source, first.node, 'response-json-chain'), anchor(source, outer.node, 'record-render-chain'),
      ...(failurePresentation ? [anchor(source, terminal.node, 'failure-presentation-catch')] : [])],
  };
}

function singlePromiseChain(statements, source) {
  const chains = [];
  for (const statement of statements) {
    try { chains.push(promiseChain(statement, source)); } catch { /* classified by the closed statement set below */ }
  }
  if (chains.length !== 1) fail();
  return chains[0];
}

function awaitFetchDeclaration(statement) {
  if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const' || statement.node.declarations.length !== 1) return null;
  const declaration = statement.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression') return null;
  const fetchPath = declaration.get('init.argument');
  if (!fetchPath.isCallExpression() || fetchPath.node.optional || ![1, 2].includes(fetchPath.node.arguments.length)
    || !isId(fetchPath.node.callee, 'fetch') || !unbound(fetchPath, 'fetch')) return null;
  const binding = constBinding(declaration, declaration.get('id'), { requirePrior: false });
  return binding ? { binding, fetchPath, statement } : null;
}

function awaitJsonDeclaration(statement, responseBinding) {
  if (!statement?.isVariableDeclaration?.() || statement.node.kind !== 'const' || statement.node.declarations.length !== 1) return null;
  const declaration = statement.get('declarations.0');
  if (!isId(declaration.node.id) || declaration.node.init?.type !== 'AwaitExpression') return null;
  const json = declaration.get('init.argument');
  if (!json.isCallExpression() || json.node.optional || json.node.arguments.length !== 0
    || property(json.node.callee) !== 'json'
    || identifierBinding(json.get('callee').get('object')) !== responseBinding) return null;
  const binding = constBinding(declaration, declaration.get('id'), { requirePrior: false });
  return binding ? { binding, json, statement } : null;
}

function renderedAwaitAssignment(statement, recordBinding, source) {
  if (!statement?.isExpressionStatement?.()) return null;
  const assignment = statement.get('expression');
  if (!assignment.isAssignmentExpression() || assignment.node.operator !== '=' || property(assignment.node.left) !== 'textContent') return null;
  const target = selectorReference(assignment.get('left').get('object'), source);
  const value = assignment.get('right');
  const rendered = lowerSourceTextExpression(value, recordBinding, { allowBodyPaths: true });
  if (!target || !directSourceTextProperties(value) || !rendered || rendered.bodyReferences < 1) return null;
  return { ...target, ...rendered, anchor: anchor(source, assignment.node, 'rendered-output-text-content'), statement };
}

function straightLineAwait(statements, source) {
  const fetches = statements.map(awaitFetchDeclaration).filter(Boolean);
  if (fetches.length !== 1) fail();
  const [fetched] = fetches;
  const jsons = statements.map(statement => awaitJsonDeclaration(statement, fetched.binding)).filter(Boolean);
  if (jsons.length !== 1) fail();
  const [decoded] = jsons;
  if (fetched.statement.node.start >= decoded.statement.node.start) fail();
  const outputs = statements.map(statement => renderedAwaitAssignment(statement, decoded.binding, source)).filter(Boolean);
  if (outputs.length < 1 || outputs.length > MAX_OUTPUTS || new Set(outputs.map(item => item.selector)).size !== outputs.length
    || outputs.some(output => decoded.statement.node.start >= output.statement.node.start)) fail();
  return {
    fetchPath: fetched.fetchPath,
    outputs,
    responseBinding: fetched.binding,
    recordBinding: decoded.binding,
    statementNodes: [fetched.statement.node, decoded.statement.node, ...outputs.map(output => output.statement.node)],
    anchors: [anchor(source, fetched.fetchPath.node, 'await-fetch-response'),
      anchor(source, decoded.json.node, 'await-response-json'),
      ...outputs.map(output => output.anchor)],
  };
}

function iife(path) {
  if (!path?.isCallExpression?.() || path.node.optional || path.node.arguments.length !== 0 || !path.get('callee').isFunction()) return null;
  const callback = path.get('callee');
  if (callback.node.params.length !== 0 || callback.node.async || callback.node.generator || callback.node.body.type !== 'BlockStatement') return null;
  const statement = path.getStatementParent();
  const program = statement?.parentPath;
  if (!statement?.isExpressionStatement?.() || statement.node.expression !== path.node || !program?.isProgram?.()) return null;
  if (program.get('body').some(item => item.node !== statement.node && !item.isEmptyStatement()
    && !(item.isExpressionStatement() && item.node.expression?.type === 'StringLiteral' && typeof item.node.directive === 'string'))) return null;
  return callback;
}

function initializationContainer(path, { sourceMode = 'classic' } = {}) {
  let call = path;
  while (call && !call.isProgram()) {
    if (call.isCallExpression() && call.get('callee').isFunction()) {
      const callback = iife(call);
      return callback ? { kind: 'closed_iife', body: callback.get('body'), anchorNode: callback.node } : null;
    }
    call = call.parentPath;
  }
  const statement = path.getStatementParent();
  const program = statement?.parentPath;
  if (!program?.isProgram?.()) return null;
  if (sourceMode === 'module') {
    return statement && statement.parentPath?.isProgram()
      ? { kind: 'top_level_module_straight_line', body: program, anchorNode: program.node } : null;
  }
  if (!statement.isExpressionStatement?.()) return null;
  const executable = program.get('body').filter(item => !item.isEmptyStatement()
    && !(item.isExpressionStatement() && item.node.expression?.type === 'StringLiteral' && typeof item.node.directive === 'string'));
  return executable.length === 1 && executable[0].node === statement.node
    ? { kind: 'top_level_spine', body: program, anchorNode: statement.node } : null;
}

function looksLikePageDataCandidate(path, sourceMode) {
  const container = initializationContainer(path, { sourceMode });
  if (!container) return false;
  let documentQuery = false;
  container.body.traverse({ CallExpression(call) {
    if (querySelector(call)) documentQuery = true;
  } });
  return documentQuery;
}

function compileFlow({ path, source, sourceUrl, current, document, base, sourceMode, ambient }) {
  const container = initializationContainer(path, { sourceMode });
  if (!container || globalMutation(container.body)) fail();
  const statements = container.kind === 'closed_iife' ? container.body.get('body') : container.body.get('body')
    .filter(item => !item.isEmptyStatement() && !(item.isExpressionStatement()
      && item.node.expression?.type === 'StringLiteral' && typeof item.node.directive === 'string'));
  const pageReadDeclarations = statements.map(statement => pageReadDeclaration(statement, source)).filter(Boolean);
  if (pageReadDeclarations.length > 1) fail();
  const [pageRead = null] = pageReadDeclarations;
  let chain;
  if (sourceMode === 'module') {
    try { chain = straightLineAwait(statements, source); }
    catch { chain = singlePromiseChain(statements, source); }
  } else {
    chain = singlePromiseChain(statements, source);
  }
  if (pageRead && pageRead.binding.path.node.start >= chain.fetchPath.node.start) fail();
  const fetchCalls = [];
  container.body.traverse({ CallExpression(call) {
    if (isId(call.node.callee, 'fetch') && unbound(call, 'fetch')) fetchCalls.push(call);
  } });
  if (fetchCalls.length !== 1 || fetchCalls[0].node !== chain.fetchPath.node) fail();
  const requestExpression = chain.fetchPath.get('arguments.0');
  const inputBinding = requestExpression.isBinaryExpression()
    ? identifierBinding(requestExpression.get('right').get('arguments.0')) : null;
  if (pageRead ? inputBinding !== pageRead.binding : !requestExpression.isStringLiteral()) fail();
  const allowedStatements = new Set(chain.statementNodes);
  if (pageRead) {
    allowedStatements.add(pageRead.binding.path.getStatementParent().node);
    if (pageRead.sourceBinding) allowedStatements.add(pageRead.sourceBinding.path.getStatementParent().node);
  }
  for (const output of chain.outputs) if (output.binding) allowedStatements.add(output.binding.path.getStatementParent().node);
  for (const output of chain.failurePresentation?.outputs ?? []) if (output.binding) {
    allowedStatements.add(output.binding.path.getStatementParent().node);
  }
  if (statements.some(statement => !allowedStatements.has(statement.node))) fail();
  const pageElement = pageRead ? documentMatch(document, pageRead.selector, pageRead.attribute) : null;
  const targetElements = chain.outputs.map(output => documentMatch(document, output.selector));
  const failureTargetElements = chain.failurePresentation?.outputs.map(output => documentMatch(document, output.selector)) ?? [];
  if ((pageRead && !pageElement) || targetElements.some(item => !item) || failureTargetElements.some(item => !item)) fail();
  const witnessedTargets = [
    ...chain.outputs.map((output, index) => ({ selector: output.selector, element: targetElements[index].element })),
    ...(chain.failurePresentation?.outputs.map((output, index) => ({ selector: output.selector, element: failureTargetElements[index].element })) ?? []),
  ];
  for (let index = 0; index < witnessedTargets.length; index += 1) {
    for (let other = index + 1; other < witnessedTargets.length; other += 1) {
      if (witnessedTargets[index].selector !== witnessedTargets[other].selector
        && sameOrNested(witnessedTargets[index].element, witnessedTargets[other].element)) fail();
    }
  }
  const executableSurface = documentExecutableSurface(document, {
    base, sourceUrl, sourceSha256: hash(Buffer.from(source, 'utf8')),
    sourceMode, pageElement: pageElement?.element ?? null, targetElements: witnessedTargets,
  });
  if (!executableSurface) fail();
  let pageReads = [];
  let request;
  if (pageRead) {
    const value = pageElement.element.attributes[pageRead.attribute];
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_VALUE_BYTES) fail();
    const documentAnchors = [
      documentAttributeAnchor(document, pageElement.element, pageElement.selectorAttribute, 'document-selector-attribute'),
      documentAttributeAnchor(document, pageElement.element, pageRead.attribute, 'document-dataset-attribute'),
    ];
    if (documentAnchors.some(item => item === null)) fail();
    request = encodedRequest(chain.fetchPath, value, base.resolvedUrl);
    const readId = `page-read:${hash(canonicalJson({ selector: pageRead.selector, attribute: pageRead.attribute,
      property: pageRead.property, fetchStart: chain.fetchPath.node.start })).slice(0, 32)}`;
    pageReads = [{
      readId, selector: pageRead.selector, attribute: pageRead.attribute, property: pageRead.property, documentValue: value,
      sourceAnchors: pageRead.sourceAnchors, documentAnchors,
    }];
  } else request = literalRequest(chain.fetchPath, base.resolvedUrl);
  const fetchAnalysis = ambient.calls.get(chain.fetchPath.node.start);
  if (!fetchAnalysis || fetchAnalysis.status !== 'analyzed' || fetchAnalysis.method !== 'GET'
    || fetchAnalysis.rawRequestTemplate?.unresolvedProofObligations?.length !== 0) fail();
  validateApplicationFetchContract(fetchAnalysis.fetchContract, { method: 'GET' });
  const allowedReferences = new Map();
  if (pageRead) {
    allowedReferences.set(pageRead.binding, 1);
    if (pageRead.sourceBinding) allowedReferences.set(pageRead.sourceBinding, 1);
  }
  for (const output of chain.outputs) if (output.binding) {
    allowedReferences.set(output.binding, (allowedReferences.get(output.binding) ?? 0) + 1);
  }
  for (const output of chain.failurePresentation?.outputs ?? []) if (output.binding) {
    allowedReferences.set(output.binding, (allowedReferences.get(output.binding) ?? 0) + 1);
  }
  for (const [binding, expected] of allowedReferences) if (binding.referencePaths.length !== expected) fail();
  const recordReferenceCount = chain.outputs.reduce((count, output) => count + output.bodyReferences, 0);
  if (chain.responseBinding.referencePaths.length !== 1 || chain.recordBinding.referencePaths.length !== recordReferenceCount) fail();
  const outputs = chain.outputs.map((output, index) => {
    const targetElement = targetElements[index];
    const targetDocumentAnchor = documentAttributeAnchor(document, targetElement.element,
      targetElement.selectorAttribute, 'document-target-selector-attribute');
    if (!targetDocumentAnchor) fail();
    return {
    target: { kind: 'document_query_selector', selector: output.selector },
    expression: output.expression,
    presentation: {
      staticContext: null,
      sourceTargetHint: { kind: targetElement.selectorKind,
        value: targetElement.selectorKind === 'element_id' ? selectorId(output.selector) : output.selector,
        qualification: 'untrusted_implementation_identifier_not_visible_label' },
      targetAttribute: targetElement.selectorAttribute,
      anchors: [...output.sourceAnchors, targetDocumentAnchor, output.anchor],
    },
    outputId: `page-output:${hash(canonicalJson(output.expression.kind === 'body_property'
      ? { fetchStart: chain.fetchPath.node.start, selector: output.selector, bodyKey: output.expression.bodyKey, index }
      : { fetchStart: chain.fetchPath.node.start, selector: output.selector, expression: output.expression, index })).slice(0, 32)}`,
  };
  });
  const failurePresentation = chain.failurePresentation ? {
    kind: 'static_text_content_catch',
    outputs: chain.failurePresentation.outputs.map((output, index) => {
      const targetElement = failureTargetElements[index];
      const targetDocumentAnchor = documentAttributeAnchor(document, targetElement.element,
        targetElement.selectorAttribute, 'document-failure-target-selector-attribute');
      if (!targetDocumentAnchor) fail();
      return {
        target: { kind: 'document_query_selector', selector: output.selector },
        text: output.text,
        sourceTargetHint: { kind: targetElement.selectorKind,
          value: targetElement.selectorKind === 'element_id' ? selectorId(output.selector) : output.selector,
          qualification: 'untrusted_implementation_identifier_not_visible_label' },
        anchors: [...output.sourceAnchors, targetDocumentAnchor, output.anchor],
      };
    }),
    anchors: [chain.failurePresentation.anchor],
  } : null;
  const core = {
    schema: 'apc-application-page-data-read-flow.v1', source: { url: sourceUrl, bodySha256: hash(Buffer.from(source, 'utf8')) },
    document: { url: current.url, bodySha256: current.bodySha256 }, documentBase: {
      kind: base.kind, resolvedUrl: base.resolvedUrl, anchor: base.anchor,
    }, nodeStartUnit: 'utf16-code-unit', fetchStart: chain.fetchPath.node.start,
    executableSurface,
    pageReads,
    request: {
      method: 'GET', template: request.template, url: request.url,
      documentBindings: pageRead ? [{ kind: 'uri-component-document-attribute', placeholder: request.placeholder,
        pageReadId: pageReads[0].readId, encoding: 'uri-component' }] : [],
      fetchContract: fetchAnalysis.fetchContract, requestTemplate: fetchAnalysis.rawRequestTemplate,
    },
    renderedOutputs: outputs,
    ...(failurePresentation ? { failurePresentation } : {}),
    anchors: [anchor(source, { start: 0, end: source.length }, 'source'),
      anchor(source, container.anchorNode, container.kind === 'closed_iife' ? 'initialization-iife'
        : container.kind === 'top_level_module_straight_line' ? 'initialization-top-level-module-straight-line'
          : 'initialization-top-level-spine'),
      anchor(source, chain.fetchPath.node, 'network-call'), ...chain.anchors],
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  return deepFreeze({ ...core, flowDigest: hash(canonicalJson(core)) });
}

// Deterministic source-plus-current-document descriptor only. It grants no
// selection, request dispatch, or application-truth claim.
export function compileApplicationPageDataReadFlows({ source, sourceUrl, entry } = {}) {
  const flows = [];
  const failures = [];
  const checkedSourceUrl = exactSourceUrl(sourceUrl);
  if (typeof source !== 'string' || typeof sourceUrl !== 'string' || Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES
    || Buffer.from(source, 'utf8').toString('utf8') !== source || !checkedSourceUrl || !exactEntry(entry)) return { flows, failures };
  const current = exactEntry(entry);
  const document = current ? parseDocument(current.source) : null;
  const base = document && current ? documentBase(document, current.url) : null;
  const linked = document && base ? linkedSourceScript(document, { base, sourceUrl: checkedSourceUrl }) : null;
  let ast;
  try { ast = parse(source, linked?.mode === 'module' ? moduleSyntax : syntax); } catch { return { flows, failures }; }
  if (linked?.mode === 'module' && ast.program.body.some(statement => /^Import|^Export/u.test(statement.type))) return { flows, failures };
  const ambient = analyzeAmbientFetchCalls({ ast, source });
  traverse(ast, { CallExpression(path) {
    if (!isId(path.node.callee, 'fetch')) return;
    if (!looksLikePageDataCandidate(path, linked?.mode ?? 'classic')) return;
    if (!current || !document || !base || !linked) {
      failures.push({ fetchStart: path.node.start, reasonCode: 'application_page_data_read_flow_unclosed' });
      return;
    }
    try { flows.push(compileFlow({ path, source, sourceUrl: checkedSourceUrl, current, document, base, sourceMode: linked.mode, ambient })); }
    catch { failures.push({ fetchStart: path.node.start, reasonCode: 'application_page_data_read_flow_unclosed' }); }
  } });
  return { flows, failures };
}
