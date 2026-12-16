import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { materializeApplicationSourceFetch } from './application-source-fetch-materialization.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';
import {
  materializeSourceFetchRequestProgram,
  validateSourceFetchRequestProgram,
} from './source-fetch-request-program.mjs';

const traverse = traverseModule.default;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const OPTIONS = ['operation', 'artifacts', 'runtimeBaseUrl'];
const MAX_DEPTH = 32;
const MAX_NODES = 10_000;
const MAX_AST_NODES = 200_000;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const encode = value => canonicalJson(value, {
  maxDepth: 128, maxNodes: 250_000, maxBytes: 1024 * 1024,
});

export class ApplicationSourceFetchProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSourceFetchProgramError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationSourceFetchProgramError(code, message);
}

function snapshot(value, maximumBytes, maxDepth = 64) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth, maxNodes: 250_000, maxBytes: maximumBytes,
    }));
  } catch {
    fail('source_fetch_program_input_invalid', 'source program input is not bounded inert data');
  }
}

function propertyName(node) {
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'StringLiteral') return node.value;
  if (node?.type === 'NumericLiteral') return String(node.value);
  return null;
}

function formalName(node, names) {
  const parts = [];
  let current = node;
  while (current?.type === 'MemberExpression' && !current.computed
    && !current.optional && current.property?.type === 'Identifier') {
    parts.unshift(current.property.name);
    current = current.object;
  }
  if (current?.type !== 'Identifier') return null;
  const name = [current.name, ...parts].join('.');
  return names.has(name) ? name : null;
}

// This pass emits data, never JavaScript. The independent source materializer
// establishes the exact lexical/anchor contract before this translation runs.
function lowerExpression(path, context, depth = 0, jsonContext = false) {
  context.nodes += 1;
  if (depth > MAX_DEPTH || context.nodes > MAX_NODES) {
    fail('source_fetch_program_expression_budget', 'source expression exceeds the program budget');
  }
  const node = path?.node;
  if (!node) fail('source_fetch_program_expression_unsupported', 'source expression is missing');
  if (['StringLiteral', 'NumericLiteral', 'BooleanLiteral', 'NullLiteral'].includes(node.type)) {
    return { kind: 'literal', value: node.type === 'NullLiteral' ? null : node.value };
  }
  if (['Identifier', 'MemberExpression'].includes(node.type)) {
    const name = formalName(node, context.names);
    if (name === null) fail('source_fetch_program_formal_unbound', 'source expression has an unbound formal');
    return { kind: 'argument', name };
  }
  const lower = (child, inJson = false) => lowerExpression(child, context, depth + 1, inJson);
  if (node.type === 'TemplateLiteral') {
    return {
      kind: 'template',
      quasis: node.quasis.map(quasi => quasi.value.cooked ?? quasi.value.raw ?? ''),
      expressions: path.get('expressions').map(child => lower(child)),
    };
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return { kind: 'add', left: lower(path.get('left')), right: lower(path.get('right')) };
  }
  if (node.type === 'CallExpression' && node.callee?.type === 'MemberExpression'
    && !node.callee.computed && node.callee.object?.type === 'Identifier'
    && node.callee.object.name === 'JSON' && node.callee.property?.name === 'stringify'
    && path.scope.getBinding('JSON') === undefined && node.arguments.length === 1
    && node.arguments[0]?.type !== 'SpreadElement') {
    return { kind: 'json', value: lower(path.get('arguments')[0], true) };
  }
  if (jsonContext && node.type === 'ObjectExpression' && node.properties.length <= 64) {
    return {
      kind: 'object',
      fields: path.get('properties').map(property => {
        const key = propertyName(property.node.key);
        if (property.node.type !== 'ObjectProperty' || property.node.computed
          || property.node.method || key === null || key === '__proto__') {
          fail('source_fetch_program_object_unsupported', 'source JSON property is unsupported');
        }
        return { key, value: lower(property.get('value'), true) };
      }),
    };
  }
  if (jsonContext && node.type === 'ArrayExpression' && node.elements.length <= 64
    && node.elements.every(item => item && item.type !== 'SpreadElement')) {
    return { kind: 'array', items: path.get('elements').map(item => lower(item, true)) };
  }
  fail('source_fetch_program_expression_unsupported', 'source expression is outside the generated algebra');
}

function selectedPath(source, anchor) {
  let ast;
  try {
    ast = parse(source, {
      sourceType: 'unambiguous', allowAwaitOutsideFunction: true, errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties',
        'classPrivateProperties', 'classPrivateMethods', 'dynamicImport',
        'topLevelAwait', 'importAttributes'],
    });
  } catch {
    fail('source_fetch_program_source_invalid', 'source cannot be parsed for translation');
  }
  const bytes = Buffer.from(source);
  const start = bytes.subarray(0, anchor.fetchByteStart).toString('utf8').length;
  let selected = null;
  let nodes = 0;
  traverse(ast, {
    enter() {
      nodes += 1;
      if (nodes > MAX_AST_NODES) fail('source_fetch_program_source_budget', 'source AST exceeds the budget');
    },
    CallExpression(path) {
      if (path.node.start !== start || path.node.callee?.type !== 'Identifier'
        || path.node.callee.name !== 'fetch') return;
      const call = source.slice(path.node.start, path.node.end);
      if (sha256(Buffer.from(call)) !== anchor.fetchSha256
        || Buffer.byteLength(call) !== anchor.fetchByteEnd - anchor.fetchByteStart) {
        fail('source_fetch_program_anchor_invalid', 'source call does not match its exact anchor');
      }
      if (selected !== null) fail('source_fetch_program_anchor_invalid', 'source call anchor is ambiguous');
      selected = path;
    },
  });
  if (selected === null) fail('source_fetch_program_anchor_invalid', 'source call anchor is missing');
  return selected;
}

function lowerRequest(path, names) {
  const context = { names: new Set(names), nodes: 0 };
  const request = {
    url: lowerExpression(path.get('arguments')[0], context),
    method: 'GET', headers: [], body: null, init: {},
  };
  const init = path.get('arguments')[1];
  if (!init) return request;
  if (init.node.type !== 'ObjectExpression') fail('source_fetch_program_init_invalid', 'source request init is unsupported');
  const seen = new Set();
  for (const property of init.get('properties')) {
    const name = propertyName(property.node.key);
    if (property.node.type !== 'ObjectProperty' || property.node.computed || property.node.method
      || name === null || name === '__proto__' || seen.has(name)) {
      fail('source_fetch_program_init_invalid', 'source request init fields are unsupported');
    }
    seen.add(name);
    const value = property.get('value');
    if (name === 'body') request.body = lowerExpression(value, context);
    else if (name === 'headers') {
      if (value.node.type !== 'ObjectExpression') fail('source_fetch_program_headers_invalid', 'source headers are unsupported');
      request.headers = value.get('properties').map(header => {
        const headerName = propertyName(header.node.key);
        if (header.node.type !== 'ObjectProperty' || header.node.computed || header.node.method
          || headerName === null || headerName === '__proto__') {
          fail('source_fetch_program_headers_invalid', 'source header property is unsupported');
        }
        return { name: headerName, value: lowerExpression(header.get('value'), context) };
      });
    } else {
      if (value.node.type !== 'StringLiteral') fail('source_fetch_program_init_invalid', 'source init option must be a literal');
      if (name === 'method') request.method = value.node.value;
      else Object.defineProperty(request.init, name, { value: value.node.value, enumerable: true });
    }
  }
  return request;
}

/** Compile once from current exact source; never retain invocation arguments.
 * This is an unsigned translation artifact, not dispatch or warm authority. */
export function compileApplicationSourceFetchProgram(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const operation = snapshot(top.operation, 256 * 1024);
  const artifacts = snapshot(top.artifacts, 24 * (4 * 1024 * 1024 + 256));
  const runtimeBaseUrl = snapshot(top.runtimeBaseUrl, 16 * 1024);
  // The independent source materializer below re-derives the argument split;
  // an optional caller-edited request list is never accepted on its own.
  const names = operation?.requestArgumentNames ?? operation?.parameterNames;
  if (!Array.isArray(names) || names.length > 32 || new Set(names).size !== names.length
    || names.some(name => typeof name !== 'string' || !NAME.test(name))) {
    fail('source_fetch_program_arguments_invalid', 'source program requires exact lexical formal names');
  }
  // Deterministic cold-only cross-check, not a test-based proof of all values.
  // Actual invocations still use the bounded interpreter and fresh admission.
  const probeArguments = Object.fromEntries([...names].sort()
    .map((name, index) => [name, `apc_translation_probe_${index}`]));
  const reference = materializeApplicationSourceFetch({
    operation, artifacts, runtimeBaseUrl, arguments: probeArguments,
  });
  const artifact = artifacts.find(item => item.url === reference.source.sourceUrl);
  const path = selectedPath(artifact.source, reference.source);
  const core = {
    schema: 'apc-source-fetch-request-program.v1',
    compilerVersion: 'source-fetch-expression-v1',
    origin: new URL(runtimeBaseUrl).origin,
    baseUrl: reference.urlResolution.baseUrl,
    method: reference.method,
    argumentNames: [...names].sort(),
    fetchContract: reference.fetchContract,
    source: reference.source,
    request: lowerRequest(path, names),
  };
  const program = validateSourceFetchRequestProgram({
    ...core, programSha256: sha256(`APC-SOURCE-FETCH-REQUEST-PROGRAM-V1\0${encode(core)}`),
  });
  const generated = materializeSourceFetchRequestProgram(program, { arguments: probeArguments });
  if (encode(generated) !== encode(reference)) {
    fail('source_fetch_program_translation_mismatch', 'generated request differs from independent source construction');
  }
  return program;
}

/** Rebuild the complete translation from current source. A recomputed digest
 * on caller-substituted program nodes is not a source provenance proof. */
export function validateApplicationSourceFetchProgram(program, input = {}) {
  const actual = snapshot(program, 1024 * 1024, 128);
  const expected = compileApplicationSourceFetchProgram(input);
  if (encode(actual) !== encode(expected)) {
    fail('source_fetch_program_source_mismatch', 'generated program differs from current source translation');
  }
  return expected;
}
