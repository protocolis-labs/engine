import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { analyzeAmbientFetchCalls } from './application-ambient-session-transport.mjs';
import { analyzeApplicationSourceFormals } from './application-source-formals.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const traverse = traverseModule.default;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_AST_NODES = 200_000;
const MAX_EXPRESSION_DEPTH = 32;
const MAX_ARTIFACTS = 24;
const MAX_ARGUMENTS = 32;
const MAX_ARGUMENT_BYTES = 4 * 1024;
const MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_JSON_FIELDS = 64;
const MAX_JSON_ITEMS = 64;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const nativeJsonStringify = JSON.stringify;

export class ApplicationSourceFetchMaterializationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSourceFetchMaterializationError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationSourceFetchMaterializationError(code, message);
}

function snapshot(value, field, maximumBytes) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: 64,
      maxNodes: 250_000,
      maxBytes: maximumBytes,
    }));
  } catch {
    fail('source_fetch_materialization_input_invalid', `${field} is not bounded inert canonical data`);
  }
}

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function parserOptions() {
  return {
    sourceType: 'unambiguous',
    allowAwaitOutsideFunction: true,
    errorRecovery: false,
    plugins: [
      'typescript', 'jsx', 'decorators-legacy', 'classProperties',
      'classPrivateProperties', 'classPrivateMethods', 'dynamicImport',
      'topLevelAwait', 'importAttributes',
    ],
  };
}

function parseCurrentSource(source) {
  let ast;
  try {
    ast = parse(source, parserOptions());
  } catch {
    fail('source_fetch_materialization_parse_invalid', 'selected source cannot be parsed');
  }
  let nodes = 0;
  traverse(ast, {
    enter() {
      nodes += 1;
      if (nodes > MAX_AST_NODES) fail('source_fetch_materialization_ast_budget', 'selected source exceeds the AST budget');
    },
  });
  return ast;
}

function byteAnchor(source, node) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end)) return null;
  const byteStart = Buffer.byteLength(source.slice(0, node.start), 'utf8');
  const bytes = Buffer.from(source.slice(node.start, node.end), 'utf8');
  return {
    byteStart,
    byteEnd: byteStart + bytes.length,
    sha256: sha256(bytes),
  };
}

function characterOffsetForByteOffset(source, byteOffset) {
  const bytes = Buffer.from(source, 'utf8');
  if (!Number.isSafeInteger(byteOffset) || byteOffset < 0 || byteOffset > bytes.length) return null;
  const prefix = bytes.subarray(0, byteOffset).toString('utf8');
  if (Buffer.byteLength(prefix, 'utf8') !== byteOffset) return null;
  return prefix.length;
}

function consumeText(context, value) {
  const bytes = Buffer.byteLength(value, 'utf8');
  context.outputBytes += bytes;
  if (context.outputBytes > MAX_OUTPUT_BYTES) {
    fail('source_fetch_materialization_output_budget', 'materialized source expression exceeds the output budget');
  }
  return value;
}

function appendText(context, prefix, suffix) {
  const bytes = Buffer.byteLength(prefix, 'utf8') + Buffer.byteLength(suffix, 'utf8');
  if (bytes > MAX_OUTPUT_BYTES || context.outputBytes + Buffer.byteLength(suffix, 'utf8') > MAX_OUTPUT_BYTES) {
    fail('source_fetch_materialization_output_budget', 'materialized source expression exceeds the output budget');
  }
  context.outputBytes += Buffer.byteLength(suffix, 'utf8');
  return prefix + suffix;
}

function jsonUpperBound(value, seen = new Set()) {
  if (value === null) return 4;
  if (typeof value === 'boolean') return value ? 4 : 5;
  if (typeof value === 'number') return 32;
  if (typeof value === 'string') return Buffer.byteLength(value, 'utf8') * 6 + 2;
  if (!value || typeof value !== 'object' || seen.has(value)) return MAX_OUTPUT_BYTES + 1;
  seen.add(value);
  try {
    if (Array.isArray(value)) return 2 + value.reduce((total, item) => total + jsonUpperBound(item, seen) + 1, 0);
    return 2 + Object.entries(value).reduce((total, [key, item]) => (
      total + Buffer.byteLength(key, 'utf8') * 6 + 3 + jsonUpperBound(item, seen)
    ), 0);
  } finally {
    seen.delete(value);
  }
}

function safeOrigin(value, field) {
  let parsed;
  try { parsed = new URL(value); } catch { fail('source_fetch_materialization_origin_invalid', `${field} is not an HTTP(S) URL`); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    fail('source_fetch_materialization_origin_invalid', `${field} is not an HTTP(S) URL without credentials`);
  }
  return parsed;
}

function freeze(value, seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const child of Object.values(value)) freeze(child, seen);
  return Object.freeze(value);
}

function staticPropertyName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'StringLiteral') return node.value;
  return null;
}

function sourceFormalName(path, node, context) {
  if (node?.type === 'Identifier') {
    if (!context.formalNames.has(node.name)) fail('source_fetch_materialization_expression_unsupported', 'identifier is not an exact lexical formal');
    return node.name;
  }
  if (node?.type !== 'MemberExpression' || node.computed) {
    fail('source_fetch_materialization_expression_unsupported', 'dynamic member expression is unsupported');
  }
  const parts = [];
  let current = node;
  while (current?.type === 'MemberExpression' && !current.computed && current.property?.type === 'Identifier') {
    parts.unshift(current.property.name);
    current = current.object;
  }
  if (current?.type !== 'Identifier' || parts.length === 0) {
    fail('source_fetch_materialization_expression_unsupported', 'rooted formal is invalid');
  }
  const name = [current.name, ...parts].join('.');
  if (!context.formalNames.has(name)) fail('source_fetch_materialization_expression_unsupported', 'rooted member is not an exact lexical formal');
  return name;
}

function primitiveString(value, context) {
  if (typeof value === 'string') return consumeText(context, value);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return consumeText(context, String(value));
  fail('source_fetch_materialization_coercion_unsupported', 'object coercion is unsupported');
}

function evaluateJson(path, context, depth) {
  const node = path.node;
  if (depth > MAX_EXPRESSION_DEPTH) fail('source_fetch_materialization_expression_depth', 'expression depth exceeds the budget');
  if (node?.type === 'ObjectExpression') {
    if (node.properties.length > MAX_JSON_FIELDS) {
      fail('source_fetch_materialization_expression_budget', 'JSON object exceeds the field budget');
    }
    const value = Object.create(null);
    const properties = path.get('properties');
    for (let index = 0; index < node.properties.length; index += 1) {
      const property = node.properties[index];
      if (property.type !== 'ObjectProperty' || property.computed || property.method) {
        fail('source_fetch_materialization_expression_unsupported', 'JSON object must contain static data properties');
      }
      const key = staticPropertyName(property.key) ?? (property.key?.type === 'NumericLiteral' ? String(property.key.value) : null);
      if (key === null || key === '__proto__') fail('source_fetch_materialization_proto_unsupported', 'JSON object property is unsupported');
      consumeText(context, key);
      const item = evaluateJson(properties[index].get('value'), context, depth + 1);
      Object.defineProperty(value, key, { value: item, enumerable: true, configurable: true, writable: true });
    }
    return value;
  }
  if (node?.type === 'ArrayExpression') {
    if (node.elements.length > MAX_JSON_ITEMS || node.elements.some(item => !item || item.type === 'SpreadElement')) {
      fail('source_fetch_materialization_expression_unsupported', 'JSON array must contain static non-spread items');
    }
    return node.elements.map((item, index) => evaluateJson(path.get('elements')[index], context, depth + 1));
  }
  return evaluateExpression(path, context, depth + 1, true);
}

function evaluateExpression(path, context, depth = 0, jsonContext = false) {
  const node = path?.node;
  if (!node) fail('source_fetch_materialization_expression_unsupported', 'expression is missing');
  if (depth > MAX_EXPRESSION_DEPTH) fail('source_fetch_materialization_expression_depth', 'expression depth exceeds the budget');
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral'
    || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
    const value = node.type === 'NullLiteral' ? null : node.value;
    return jsonContext && typeof value === 'string' ? consumeText(context, value) : value;
  }
  if (node.type === 'Identifier' || node.type === 'MemberExpression') {
    const name = sourceFormalName(path, node, context);
    return context.arguments[name];
  }
  if (node.type === 'TemplateLiteral') {
    let value = '';
    for (let index = 0; index < node.quasis.length; index += 1) {
      value = appendText(context, value, node.quasis[index].value.cooked ?? node.quasis[index].value.raw ?? '');
      if (index < node.expressions.length) {
        value = appendText(context, value,
          primitiveString(evaluateExpression(path.get('expressions')[index], context, depth + 1), context));
      }
    }
    return value;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluateExpression(path.get('left'), context, depth + 1);
    const right = evaluateExpression(path.get('right'), context, depth + 1);
    if (![null, 'string', 'number', 'boolean'].includes(left === null ? null : typeof left)
      || ![null, 'string', 'number', 'boolean'].includes(right === null ? null : typeof right)) {
      fail('source_fetch_materialization_coercion_unsupported', 'binary addition requires primitive values');
    }
    if (typeof left === 'string' || typeof right === 'string') {
      return appendText(context, String(left), String(right));
    }
    return left + right;
  }
  if (node.type === 'CallExpression'
    && node.callee?.type === 'MemberExpression' && !node.callee.computed
    && node.callee.object?.type === 'Identifier' && node.callee.object.name === 'JSON'
    && node.callee.property?.type === 'Identifier' && node.callee.property.name === 'stringify'
    && path.scope.getBinding('JSON') === undefined
    && node.arguments.length === 1 && node.arguments[0]?.type !== 'SpreadElement') {
    const value = evaluateJson(path.get('arguments')[0], context, depth + 1);
    if (jsonUpperBound(value) > MAX_OUTPUT_BYTES - context.outputBytes) {
      fail('source_fetch_materialization_output_budget', 'JSON source expression exceeds the output budget');
    }
    const encoded = nativeJsonStringify(value);
    if (typeof encoded !== 'string') fail('source_fetch_materialization_json_unsupported', 'JSON serialization returned no string');
    return consumeText(context, encoded);
  }
  if (jsonContext && (node.type === 'ObjectExpression' || node.type === 'ArrayExpression')) return evaluateJson(path, context, depth + 1);
  fail('source_fetch_materialization_expression_unsupported', 'expression is outside the supported source subset');
}

function sourceInit(path, context, analysis) {
  const node = path.node;
  const init = node.arguments[1] ?? null;
  if (!init) return { method: 'GET', headers: new Headers(), body: null, requestInit: {}, fetchContract: analysis.fetchContract };
  if (init.type !== 'ObjectExpression') fail('source_fetch_materialization_init_unsupported', 'Fetch init must be a static object');
  const fields = new Map();
  const requestInit = {};
  const allowedKeys = new Set(analysis.fetchContract?.requestInitKeys ?? []);
  for (let index = 0; index < init.properties.length; index += 1) {
    const property = init.properties[index];
    if (property.type !== 'ObjectProperty' || property.computed || property.method) {
      fail('source_fetch_materialization_init_unsupported', 'Fetch init property is unsupported');
    }
    const name = staticPropertyName(property.key);
    if (!name || name === '__proto__' || fields.has(name)
      || !allowedKeys.has(name)) {
      fail('source_fetch_materialization_init_unsupported', 'Fetch init keys are unsupported');
    }
    const valuePath = path.get('arguments')[1].get('properties')[index].get('value');
    if (!['method', 'headers', 'body'].includes(name) && valuePath.node?.type !== 'StringLiteral') {
      fail('source_fetch_materialization_init_unsupported', 'additional Fetch init fields must be structural literals');
    }
    if (!['method', 'headers', 'body'].includes(name)) requestInit[name] = valuePath.node.value;
    fields.set(name, valuePath);
  }
  const method = fields.has('method') ? evaluateExpression(fields.get('method'), context) : 'GET';
  if (typeof method !== 'string') {
    fail('source_fetch_materialization_method_unsupported', 'Fetch method must be a supported literal');
  }
  const headers = new Headers();
  if (fields.has('headers')) {
    const headerNode = fields.get('headers').node;
    if (headerNode?.type !== 'ObjectExpression') fail('source_fetch_materialization_headers_unsupported', 'headers must be a static object');
    const headerRecord = Object.create(null);
    for (let index = 0; index < headerNode.properties.length; index += 1) {
      const property = headerNode.properties[index];
      if (property.type !== 'ObjectProperty' || property.computed || property.method) {
        fail('source_fetch_materialization_headers_unsupported', 'header property is unsupported');
      }
      const name = staticPropertyName(property.key);
      if (!name || name === '__proto__' || name.toLowerCase() === 'cookie') {
        fail('source_fetch_materialization_headers_unsupported', 'header name is unsupported');
      }
      const value = evaluateExpression(fields.get('headers').get('properties')[index].get('value'), context);
      Object.defineProperty(headerRecord, name, {
        value: primitiveString(value, context), enumerable: true, configurable: true, writable: true,
      });
    }
    try {
      for (const [name, value] of Object.entries(headerRecord)) headers.append(name, value);
    } catch {
      // Native Headers diagnostics include the offending name/value. Those
      // can contain private invocation data; never forward the native error.
      fail('source_fetch_materialization_headers_invalid', 'source request headers are invalid');
    }
  }
  let body = null;
  if (fields.has('body')) {
    const value = evaluateExpression(fields.get('body'), context);
    if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) {
      fail('source_fetch_materialization_body_unsupported', 'Fetch body must be a primitive or JSON string');
    }
    body = value === null ? null : primitiveString(value, context).toWellFormed();
  }
  if (body !== null && ['GET', 'HEAD'].includes(method)) {
    fail('source_fetch_materialization_body_unsupported', 'GET and HEAD Fetch requests cannot carry a body');
  }
  if (body !== null && !headers.has('content-type')) headers.set('content-type', 'text/plain;charset=UTF-8');
  return { method, headers, body, requestInit, fetchContract: analysis.fetchContract };
}

function selectedArtifact(artifacts, evidence) {
  const matches = artifacts.filter(artifact => artifact.url === evidence.sourceUrl);
  if (matches.length !== 1) fail('source_fetch_materialization_artifact_missing', 'network-call evidence does not identify one artifact');
  const artifact = matches[0];
  if (Buffer.byteLength(artifact.source, 'utf8') > MAX_SOURCE_BYTES
    || sha256(Buffer.from(artifact.source, 'utf8')) !== artifact.bodySha256
    || artifact.bodySha256 !== evidence.provenance.bundleSha256) {
    fail('source_fetch_materialization_artifact_stale', 'selected artifact bytes are stale or oversized');
  }
  return artifact;
}

function checkedArguments(value, names) {
  if (!exactKeys(value, Object.keys(value)) || Object.keys(value).length > MAX_ARGUMENTS
    || Object.entries(value).some(([name, item]) => !ARGUMENT_NAME.test(name)
      || typeof item !== 'string' || Buffer.byteLength(item, 'utf8') > MAX_ARGUMENT_BYTES)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...names].sort())) {
    fail('source_fetch_materialization_arguments_invalid', 'arguments must be the exact lexical-formal named strings');
  }
  return value;
}

function selectedEvidence(operation) {
  const matches = (operation.evidence ?? []).filter(item => item?.role === 'network-call'
    && item.representation === 'bundle' && item.provenance?.mode === 'direct'
    && item.provenance.bundleUrl === item.sourceUrl
    && SHA256_HEX.test(item.provenance.bundleSha256 ?? '')
    && Number.isSafeInteger(item.byteStart) && Number.isSafeInteger(item.byteEnd)
    && item.byteStart >= 0 && item.byteEnd > item.byteStart && SHA256_HEX.test(item.sha256 ?? ''));
  if (matches.length !== 1) fail('source_fetch_materialization_provenance_invalid', 'operation must have one direct bundle network-call anchor');
  return matches[0];
}

// Purely replays a deliberately tiny, source-derived Fetch expression subset.
// This is request construction only, never proof of arbitrary source effects,
// execution authority, or a substitute for the caller's artifact/ambient joins.
// It executes no acquired JavaScript and has no network, planner, or authority role.
export function materializeApplicationSourceFetch(input = {}) {
  let options;
  try {
    options = snapshotStructuredOperationOptions(input, [
      'operation', 'artifacts', 'runtimeBaseUrl', 'arguments',
    ]);
  } catch {
    fail('source_fetch_materialization_input_invalid', 'options must be an inert exact record');
  }
  const {
    operation,
    artifacts,
    runtimeBaseUrl,
    arguments: inputArguments,
  } = options;
  const checkedOperation = snapshot(operation, 'operation', 256 * 1024);
  const checkedArtifacts = snapshot(artifacts, 'artifacts', MAX_ARTIFACTS * (MAX_SOURCE_BYTES + 256));
  const checkedRuntimeBaseUrl = snapshot(runtimeBaseUrl, 'runtimeBaseUrl', 16 * 1024);
  const checkedInputArguments = snapshot(inputArguments, 'arguments', MAX_ARGUMENTS * (MAX_ARGUMENT_BYTES + 128));
  if (!checkedOperation || typeof checkedOperation !== 'object' || Array.isArray(checkedOperation)
    || checkedOperation.representation !== 'bundle'
    || typeof checkedOperation.method !== 'string'
    || typeof checkedOperation.urlTemplate !== 'string'
    || !Array.isArray(checkedOperation.parameterNames)
    || checkedOperation.destinationProof?.status !== 'proved'
    || checkedOperation.destinationProof?.kind !== 'native-fetch'
    || checkedOperation.destinationProof?.transport !== 'browser-fetch'
    || checkedOperation.destinationProof?.sourceClass !== 'artifact-native-network-sink') {
    fail('source_fetch_materialization_operation_invalid', 'operation is not an ordinary proved direct native Fetch');
  }
  if (!Array.isArray(checkedArtifacts) || checkedArtifacts.length < 1 || checkedArtifacts.length > MAX_ARTIFACTS
    || checkedArtifacts.some(artifact => !exactKeys(artifact, ['bodySha256', 'source', 'url'])
      || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
      || !SHA256_HEX.test(artifact.bodySha256 ?? ''))) {
    fail('source_fetch_materialization_artifacts_invalid', 'artifacts must be bounded exact source records');
  }
  if (typeof checkedRuntimeBaseUrl !== 'string' || !checkedInputArguments
    || typeof checkedInputArguments !== 'object' || Array.isArray(checkedInputArguments)) {
    fail('source_fetch_materialization_input_invalid', 'runtime base URL and arguments are invalid');
  }
  const evidence = selectedEvidence(checkedOperation);
  const artifact = selectedArtifact(checkedArtifacts, evidence);
  const runtime = safeOrigin(checkedRuntimeBaseUrl, 'runtimeBaseUrl');
  const expectedOrigin = safeOrigin(checkedOperation.destinationProof.targetOrigin, 'destination proof target origin');
  if (runtime.origin !== expectedOrigin.origin) {
    fail('source_fetch_materialization_origin_mismatch', 'runtime origin and proved destination origin differ');
  }
  const ast = parseCurrentSource(artifact.source);
  const formals = analyzeApplicationSourceFormals({ ast });
  const expectedNodeStart = Number.isSafeInteger(checkedOperation.nodeStart)
    ? checkedOperation.nodeStart : characterOffsetForByteOffset(artifact.source, evidence.byteStart);
  if (!Number.isSafeInteger(expectedNodeStart)) {
    fail('source_fetch_materialization_anchor_stale', 'network-call anchor does not identify a source offset');
  }
  let selectedPath = null;
  traverse(ast, {
    CallExpression(path) {
      if (selectedPath !== null || path.node.start !== expectedNodeStart
        || path.node.callee?.type !== 'Identifier' || path.node.callee.name !== 'fetch') return;
      const anchor = byteAnchor(artifact.source, path.node);
      if (anchor && anchor.byteStart === evidence.byteStart && anchor.byteEnd === evidence.byteEnd && anchor.sha256 === evidence.sha256) {
        selectedPath = path;
      }
    },
  });
  if (!selectedPath) fail('source_fetch_materialization_anchor_stale', 'network-call anchor does not join current source bytes');
  const formal = formals.get(selectedPath.node.start);
  const formalNames = formal?.argumentNames ?? null;
  const predicateNames = formal?.predicateArgumentNames;
  const hasPredicate = predicateNames !== undefined;
  const publicNames = hasPredicate
    ? [...new Set([...formalNames, ...predicateNames])].sort() : formalNames;
  if (!formal || formal.unresolvedProofObligations.length !== 0
    || canonicalJson(publicNames) !== canonicalJson(checkedOperation.parameterNames)
    || (hasPredicate
      ? canonicalJson(formalNames) !== canonicalJson(checkedOperation.requestArgumentNames ?? null)
        || canonicalJson(predicateNames) !== canonicalJson(checkedOperation.predicateArgumentNames ?? null)
      : Object.hasOwn(checkedOperation, 'requestArgumentNames')
        || Object.hasOwn(checkedOperation, 'predicateArgumentNames'))) {
    fail('source_fetch_materialization_formals_unclosed', 'selected Fetch is not closed over exact lexical formals');
  }
  const argumentsValue = checkedArguments(checkedInputArguments, new Set(formalNames));
  const ambient = analyzeAmbientFetchCalls({
    ast,
    source: artifact.source,
    argumentNames: formalNames,
  });
  const analysis = ambient.calls.get(selectedPath.node.start);
  if (analysis?.status !== 'analyzed' || analysis.method !== checkedOperation.method
    || analysis.sourceCall?.byteStart !== evidence.byteStart || analysis.sourceCall?.byteEnd !== evidence.byteEnd
    || analysis.sourceCall?.sha256 !== evidence.sha256) {
    fail('source_fetch_materialization_ambient_unclosed', 'selected Fetch does not satisfy current ambient structural analysis');
  }
  const context = { arguments: argumentsValue, formalNames: new Set(formalNames), outputBytes: 0 };
  const sourceUrl = primitiveString(evaluateExpression(selectedPath.get('arguments')[0], context), context);
  let materialized;
  try { materialized = new URL(sourceUrl, runtime.href); } catch { fail('source_fetch_materialization_url_invalid', 'source URL expression is invalid'); }
  if (!['http:', 'https:'].includes(materialized.protocol) || materialized.username || materialized.password
    || materialized.origin !== runtime.origin || materialized.origin !== expectedOrigin.origin) {
    fail('source_fetch_materialization_url_invalid', 'materialized source URL is outside the proved same origin');
  }
  const fragmentStripped = materialized.hash !== '';
  materialized.hash = '';
  const request = sourceInit(selectedPath, context, analysis);
  // The header guard for no-cors is not represented by this algebra. Retain a
  // visible coverage gap instead of treating an unguarded Headers list as it.
  if (request.requestInit.mode !== undefined && request.requestInit.mode !== 'cors') {
    fail('source_fetch_materialization_mode_unsupported', 'source request mode needs a separate header guard');
  }
  let native;
  try {
    native = new Request(materialized.href, {
      ...request.requestInit, method: request.method, headers: request.headers,
      ...(request.body === null ? {} : { body: request.body }),
    });
  } catch {
    fail('source_fetch_materialization_init_invalid', 'source request initialization is invalid');
  }
  if (native.method !== checkedOperation.method) {
    fail('source_fetch_materialization_method_mismatch', 'materialized method differs from the selected operation');
  }
  const bodyBytes = request.body === null ? 0 : Buffer.byteLength(request.body, 'utf8');
  const output = {
    method: native.method,
    url: materialized.href,
    headers: Object.fromEntries([...native.headers.entries()]),
    body: request.body,
    bodySha256: sha256(Buffer.from(request.body ?? '', 'utf8')),
    bodyBytes,
    fragmentStripped,
    requestInit: request.requestInit,
    // This is an explicit construction context, not a claim to have observed
    // document.baseURI after arbitrary application script or routing effects.
    urlResolution: { baseUrl: runtime.href, currentDocumentBaseProved: false },
    fetchContract: request.fetchContract,
    source: {
      artifactSha256: artifact.bodySha256,
      sourceUrl: artifact.url,
      fetchByteStart: evidence.byteStart,
      fetchByteEnd: evidence.byteEnd,
      fetchSha256: evidence.sha256,
    },
  };
  const copied = snapshot(output, 'materialized request', MAX_OUTPUT_BYTES);
  return freeze(copied);
}
