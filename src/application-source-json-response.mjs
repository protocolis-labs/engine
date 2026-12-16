import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationSourceFetchProgram } from './application-source-fetch-program.mjs';
import { assertApplicationSourceJsonIntrinsics } from './application-source-json-intrinsics.mjs';
import {
  directCallback,
  directThenCall,
  isDirectFunctionReturn,
  sourceByteAnchor as anchor,
  staticMember as member,
} from './application-source-json-chain.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';
import { validateSourceJsonResponseProgram } from './source-json-response-program.mjs';

const traverse = traverseModule.default;
const OPTIONS = ['operation', 'artifacts', 'runtimeBaseUrl'];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, { maxDepth: 64, maxNodes: 50_000, maxBytes: 2 * 1024 * 1024 });
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class ApplicationSourceJsonResponseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSourceJsonResponseError';
    this.code = code;
  }
}
function fail(code, message) { throw new ApplicationSourceJsonResponseError(code, message); }
function snapshot(value, maxBytes) {
  try {
    return JSON.parse(canonicalJson(value, { maxDepth: 64, maxNodes: 250_000, maxBytes }));
  } catch {
    fail('source_json_response_input_invalid', 'response source input is not bounded inert data');
  }
}
function sourceFetchPath(source, sourceBinding) {
  let ast;
  try {
    ast = parse(source, { sourceType: 'unambiguous', allowAwaitOutsideFunction: true,
      errorRecovery: false, plugins: ['typescript', 'jsx', 'decorators-legacy',
        'classProperties', 'classPrivateProperties', 'classPrivateMethods',
        'dynamicImport', 'topLevelAwait', 'importAttributes'] });
  } catch { fail('source_json_response_parse_invalid', 'response source cannot be parsed'); }
  let selected = null;
  let nodes = 0;
  const selectedStart = Buffer.from(source).subarray(0, sourceBinding.fetchByteStart).toString('utf8').length;
  traverse(ast, {
    enter() {
      if (++nodes > 200_000) fail('source_json_response_ast_budget', 'response source exceeds the AST budget');
    },
    CallExpression(path) {
      if (path.node.start !== selectedStart || path.node.callee?.type !== 'Identifier'
        || path.node.callee.name !== 'fetch') return;
      const actual = anchor(source, path.node, 'fetch');
      if (actual.fetchByteStart !== sourceBinding.fetchByteStart) return;
      if (selected || actual.fetchByteEnd !== sourceBinding.fetchByteEnd
        || actual.fetchSha256 !== sourceBinding.fetchSha256 || path.scope.getBinding('fetch')) {
        fail('source_json_response_anchor_invalid', 'response source does not match the native request anchor');
      }
      selected = path;
    },
  });
  if (!selected) fail('source_json_response_anchor_invalid', 'response request anchor is absent');
  return selected;
}
function jsonPath(path, expectedBinding) {
  const keys = [];
  let current = path;
  while (current.node?.type === 'MemberExpression' && !current.node.optional
    && !current.node.computed && current.node.property?.type === 'Identifier') {
    const key = current.node.property.name;
    if (!supportedKey(key)) fail('source_json_response_shape_unsupported', 'response member name is unsupported');
    keys.unshift(key);
    if (keys.length > 8) fail('source_json_response_shape_unsupported', 'response member path is too deep');
    current = current.get('object');
  }
  if (current.node?.type !== 'Identifier' || current.scope.getBinding(current.node.name) !== expectedBinding) {
    fail('source_json_response_shape_unsupported', 'response output must be rooted at its exact parsed response');
  }
  return keys;
}
function supportedKey(key) {
  return typeof key === 'string' && key.length > 0 && Buffer.byteLength(key) <= 256
    && !FORBIDDEN_KEYS.has(key);
}
function outputPlan(output, binding) {
  if (output.node.type !== 'ObjectExpression') {
    const path = jsonPath(output, binding);
    return path.length === 0 ? { kind: 'whole_json' } : { kind: 'json_path', path };
  }
  const properties = output.get('properties');
  if (properties.length < 1 || properties.length > 16) {
    fail('source_json_response_shape_unsupported', 'response object projection must be bounded and nonempty');
  }
  const seen = new Set();
  const fields = properties.map(property => {
    const node = property.node;
    const key = node.key?.type === 'Identifier' ? node.key.name
      : node.key?.type === 'StringLiteral' ? node.key.value : null;
    if (node.type !== 'ObjectProperty' || node.computed || node.method || !supportedKey(key) || seen.has(key)) {
      fail('source_json_response_shape_unsupported', 'response object requires static own properties');
    }
    seen.add(key);
    const path = jsonPath(property.get('value'), binding);
    if (path.length === 0) fail('source_json_response_shape_unsupported', 'response object field requires an explicit path');
    return { key, path };
  });
  return { kind: 'object_projection', fields };
}

/** Source-to-data translation, never execution of acquired code. The request
 * compiler performs the existing exact native/ambient/formal/source admission.
 * This adds only a declared JSON return representation, not a write verifier,
 * a caller schema, a dispatch permit, or proof of arbitrary JavaScript effects. */
export function compileApplicationSourceJsonResponseProgram(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = {
    operation: snapshot(top.operation, 256 * 1024),
    artifacts: snapshot(top.artifacts, 24 * (4 * 1024 * 1024 + 256)),
    runtimeBaseUrl: snapshot(top.runtimeBaseUrl, 16 * 1024),
  };
  const request = compileApplicationSourceFetchProgram(options);
  if (Buffer.byteLength(request.source.sourceUrl) > 8 * 1024) {
    fail('source_json_response_shape_unsupported', 'response source URL exceeds the program representation budget');
  }
  const nativeIntrinsics = assertApplicationSourceJsonIntrinsics({ artifacts: options.artifacts });
  const artifact = options.artifacts.find(item => item.url === request.source.sourceUrl);
  if (!artifact) fail('source_json_response_anchor_invalid', 'response source artifact is absent');
  const fetchPath = sourceFetchPath(artifact.source, request.source);
  const jsonThen = directThenCall(fetchPath);
  if (!jsonThen) fail('source_json_response_shape_unsupported', 'source does not directly decode its Fetch response');
  const json = directCallback(jsonThen);
  if (!json) fail('source_json_response_shape_unsupported', 'response callback must have one direct parameter');
  const call = json.output.node;
  const receiver = call?.type === 'CallExpression' && member(call.callee, 'json')
    ? json.output.get('callee').get('object') : null;
  if (call?.type !== 'CallExpression' || call.optional || call.arguments.length !== 0
    || !member(call.callee, 'json') || receiver?.node?.type !== 'Identifier'
    || receiver.scope.getBinding(receiver.node.name) !== json.binding) {
    fail('source_json_response_shape_unsupported', 'source must directly call json on its Fetch response');
  }
  const projectionThen = directThenCall(jsonThen);
  const projection = projectionThen ? directCallback(projectionThen) : null;
  if (projectionThen && !projection) {
    fail('source_json_response_shape_unsupported', 'response callback must have one direct parameter');
  }
  const root = projectionThen ?? jsonThen;
  if (!isDirectFunctionReturn(root, fetchPath)) {
    fail('source_json_response_shape_unsupported', 'response return has unmodeled surrounding control or effects');
  }
  const output = projection ? outputPlan(projection.output, projection.binding) : { kind: 'whole_json' };
  const core = {
    schema: 'apc-source-json-response-program.v1', compilerVersion: 'source-json-response-v1',
    operationId: options.operation.id, requestProgramSha256: request.programSha256,
    source: { ...request.source, ...anchor(artifact.source, json.output.node, 'json'),
      ...anchor(artifact.source, root.node, 'return') },
    output, nativeIntrinsics,
    authority: { dispatchAuthority: false, verificationAuthority: false, warmInstallationAuthority: false },
  };
  return validateSourceJsonResponseProgram({ ...core,
    programSha256: sha256(`APC-SOURCE-JSON-RESPONSE-PROGRAM-V1\0${encode(core)}`) });
}

/** A self-consistent digest on substituted output paths is not source proof. */
export function validateApplicationSourceJsonResponseProgram(program, input = {}) {
  const actual = validateSourceJsonResponseProgram(program);
  const expected = compileApplicationSourceJsonResponseProgram(input);
  if (encode(actual) !== encode(expected)) {
    fail('source_json_response_source_mismatch', 'response program differs from current source translation');
  }
  return expected;
}
