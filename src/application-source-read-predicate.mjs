import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationSourceFetchProgram } from './application-source-fetch-program.mjs';
import { assertApplicationSourceJsonIntrinsics } from './application-source-json-intrinsics.mjs';
import {
  inspectApplicationSourceReadPredicate,
  sourceByteAnchor,
} from './application-source-json-chain.mjs';
import { validateSourceReadPredicateProgram } from './source-read-predicate-program.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const traverse = traverseModule.default;
const OPTIONS = ['operation', 'artifacts', 'runtimeBaseUrl'];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, { maxDepth: 64, maxNodes: 50_000, maxBytes: 2 * 1024 * 1024 });

export class ApplicationSourceReadPredicateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSourceReadPredicateError';
    this.code = code;
  }
}

function fail(code, message) { throw new ApplicationSourceReadPredicateError(code, message); }
function snapshot(value, maxBytes) {
  try { return JSON.parse(canonicalJson(value, { maxDepth: 64, maxNodes: 250_000, maxBytes })); } catch {
    fail('source_read_predicate_input_invalid', 'predicate source input is not bounded inert data');
  }
}

function parserOptions() {
  return {
    sourceType: 'unambiguous', allowAwaitOutsideFunction: true, errorRecovery: false,
    plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties',
      'classPrivateProperties', 'classPrivateMethods', 'dynamicImport',
      'topLevelAwait', 'importAttributes'],
  };
}

function fetchPath(source, binding) {
  let ast;
  try { ast = parse(source, parserOptions()); } catch {
    fail('source_read_predicate_parse_invalid', 'predicate source cannot be parsed');
  }
  const prefix = Buffer.from(source).subarray(0, binding.fetchByteStart).toString('utf8');
  if (Buffer.byteLength(prefix) !== binding.fetchByteStart) {
    fail('source_read_predicate_anchor_invalid', 'predicate Fetch anchor is not a UTF-8 source boundary');
  }
  let nodes = 0;
  let selected = null;
  traverse(ast, {
    enter() {
      if (++nodes > 200_000) fail('source_read_predicate_ast_budget', 'predicate source exceeds the AST budget');
    },
    CallExpression(path) {
      if (path.node.start !== prefix.length || path.node.callee?.type !== 'Identifier'
        || path.node.callee.name !== 'fetch') return;
      const actual = sourceByteAnchor(source, path.node, 'fetch');
      if (!actual || actual.fetchByteStart !== binding.fetchByteStart) return;
      if (selected || actual.fetchByteEnd !== binding.fetchByteEnd
        || actual.fetchSha256 !== binding.fetchSha256 || path.scope.getBinding('fetch')) {
        fail('source_read_predicate_anchor_invalid', 'predicate source differs from the native Fetch anchor');
      }
      selected = path;
    },
  });
  if (!selected) fail('source_read_predicate_anchor_invalid', 'predicate Fetch anchor is absent');
  return selected;
}

function compileExpected(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = {
    operation: snapshot(top.operation, 256 * 1024),
    artifacts: snapshot(top.artifacts, 24 * (4 * 1024 * 1024 + 256)),
    runtimeBaseUrl: snapshot(top.runtimeBaseUrl, 16 * 1024),
  };
  const requestArgumentNames = options.operation?.requestArgumentNames;
  const predicateArgumentNames = options.operation?.predicateArgumentNames;
  if (!Array.isArray(requestArgumentNames) || !Array.isArray(predicateArgumentNames)) {
    fail('source_read_predicate_shape_unsupported', 'operation lacks an exact closed request/predicate formal split');
  }
  const request = compileApplicationSourceFetchProgram(options);
  if (encode(requestArgumentNames) !== encode(request.argumentNames)) {
    fail('source_read_predicate_shape_unsupported', 'operation request formals differ from exact source construction');
  }
  if (request.method !== 'GET' || request.request.body !== null) {
    fail('source_read_predicate_shape_unsupported', 'source predicate read requires one bodyless GET request');
  }
  if (Buffer.byteLength(request.source.sourceUrl) > 8 * 1024) {
    fail('source_read_predicate_shape_unsupported', 'predicate source URL exceeds the bounded representation');
  }
  const nativeIntrinsics = assertApplicationSourceJsonIntrinsics({ artifacts: options.artifacts });
  const artifact = options.artifacts.find(item => item.url === request.source.sourceUrl);
  if (!artifact) fail('source_read_predicate_anchor_invalid', 'predicate source artifact is absent');
  const selected = fetchPath(artifact.source, request.source);
  const shape = inspectApplicationSourceReadPredicate(selected);
  if (!shape) {
    fail('source_read_predicate_shape_unsupported', 'source does not declare one bounded JSON Boolean predicate');
  }
  const combinedArgumentNames = [...new Set([...requestArgumentNames, ...shape.predicateArgumentNames])].sort();
  if (encode(predicateArgumentNames) !== encode(shape.predicateArgumentNames)
    || encode(options.operation.parameterNames) !== encode(combinedArgumentNames)) {
    fail('source_read_predicate_shape_unsupported', 'operation formal bindings differ from the exact source predicate');
  }
  const source = {
    ...request.source,
    ...sourceByteAnchor(artifact.source, shape.json.output.node, 'json'),
    ...sourceByteAnchor(artifact.source, shape.predicate.output.node, 'predicate'),
    ...sourceByteAnchor(artifact.source, shape.predicateThen.node, 'return'),
  };
  if (Object.values(source).some(value => value === null)) {
    fail('source_read_predicate_anchor_invalid', 'predicate source anchors are invalid');
  }
  const core = {
    schema: 'apc-source-read-predicate.v1', compilerVersion: 'source-read-predicate-v1',
    operationId: options.operation.id,
    requestProgramSha256: request.programSha256,
    source,
    clauses: shape.clauses.map(({ path, argumentName }) => ({ path: [...path], argumentName })),
    argumentNames: [...shape.predicateArgumentNames],
    nativeIntrinsics,
    authority: { dispatchAuthority: false, verificationAuthority: false, warmInstallationAuthority: false },
  };
  return validateSourceReadPredicateProgram({ ...core,
    programSha256: sha256(`APC-SOURCE-READ-PREDICATE-V1\0${encode(core)}`) });
}

/** Translate only a direct source-declared JSON equality conjunction.  This
 * compiles no acquired JavaScript and grants neither dispatch nor semantic
 * outcome authority; current source revalidation remains mandatory. */
export function compileApplicationSourceReadPredicate(input = {}) {
  return compileExpected(input);
}

/** A self-consistent program digest cannot substitute for current source. */
export function validateApplicationSourceReadPredicate(program, input = {}) {
  let actual;
  try { actual = JSON.parse(encode(program)); } catch {
    fail('source_read_predicate_input_invalid', 'predicate program is not bounded inert canonical data');
  }
  const expected = compileExpected(input);
  if (encode(actual) !== encode(expected)) {
    fail('source_read_predicate_source_mismatch', 'predicate program differs from current source translation');
  }
  return expected;
}
