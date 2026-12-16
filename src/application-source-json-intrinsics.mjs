import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';

import { canonicalJson } from './canonical-json.mjs';

const traverse = traverseModule.default;
const MAX_ARTIFACTS = 24;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES = MAX_ARTIFACTS * MAX_SOURCE_BYTES;
const MAX_SOURCE_URL_BYTES = 16 * 1024;
const MAX_AST_NODES = 200_000;
const SHA256 = /^[a-f0-9]{64}$/u;
const INTRINSIC_NAMES = new Set(['Response', 'Promise', 'Object', 'Reflect']);
const GLOBAL_ESCAPE_NAMES = new Set([
  'globalThis', 'window', 'self', 'global', 'document', 'frames', 'parent', 'top',
]);
const FORBIDDEN_MEMBER_NAMES = new Set(['__proto__', 'prototype', 'constructor']);
const FORBIDDEN_WRITE_NAMES = new Set(['then', 'json', '__proto__', 'prototype', 'constructor']);
const METAOBJECT_METHOD_NAMES = new Set([
  'defineProperty', 'defineProperties', 'setPrototypeOf', 'getPrototypeOf',
  'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationSourceJsonIntrinsicsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSourceJsonIntrinsicsError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationSourceJsonIntrinsicsError(code, message);
}

function data(value, key) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

function ownExact(value, expected) {
  if (!value || typeof value !== 'object' || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))
    || Object.getOwnPropertySymbols(value).length !== 0) return false;
  const keys = Object.getOwnPropertyNames(value);
  return keys.length === expected.length && expected.every(key => keys.includes(key)
    && Object.getOwnPropertyDescriptor(value, key)?.enumerable === true
    && Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value'));
}

function snapshotArtifacts(input) {
  if (!ownExact(input, ['artifacts'])) {
    fail('source_json_response_input_invalid', 'intrinsic scan options must be an inert exact record');
  }
  const artifacts = data(input, 'artifacts');
  if (!Array.isArray(artifacts) || types.isProxy(artifacts)
    || Object.getPrototypeOf(artifacts) !== Array.prototype
    || Object.getOwnPropertySymbols(artifacts).length !== 0
    || artifacts.length < 1 || artifacts.length > MAX_ARTIFACTS) {
    fail('source_json_response_input_invalid', 'acquired source artifacts are invalid');
  }
  const names = Object.getOwnPropertyNames(artifacts);
  if (names.length !== artifacts.length + 1 || names.some(name => name !== 'length'
    && (!/^(?:0|[1-9][0-9]*)$/u.test(name) || Number(name) >= artifacts.length))) {
    fail('source_json_response_input_invalid', 'acquired source artifacts are sparse or hidden');
  }
  let totalBytes = 0;
  const urls = new Set();
  const copy = [];
  for (let index = 0; index < artifacts.length; index += 1) {
    const artifact = data(artifacts, String(index));
    if (!ownExact(artifact, ['url', 'source', 'bodySha256'])) {
      fail('source_json_response_input_invalid', 'acquired source artifact is not an inert exact record');
    }
    const url = data(artifact, 'url');
    const source = data(artifact, 'source');
    const bodySha256 = data(artifact, 'bodySha256');
    if (typeof url !== 'string' || url.length === 0
      || typeof source !== 'string' || typeof bodySha256 !== 'string' || !SHA256.test(bodySha256)
      || urls.has(url)) {
      fail('source_json_response_input_invalid', 'acquired source artifact fields are invalid');
    }
    const bytes = Buffer.byteLength(source, 'utf8');
    totalBytes += bytes;
    if (bytes > MAX_SOURCE_BYTES || totalBytes > MAX_TOTAL_SOURCE_BYTES
      || Buffer.byteLength(url, 'utf8') > MAX_SOURCE_URL_BYTES) {
      fail('source_json_response_shape_unsupported', 'acquired source exceeds the optional intrinsic scan representation');
    }
    if (sha256(Buffer.from(source, 'utf8')) !== bodySha256) {
      fail('source_json_response_input_invalid', 'acquired source artifact bytes are stale');
    }
    urls.add(url);
    copy.push({ url, source, bodySha256 });
  }
  return copy;
}

function parserOptions() {
  return {
    sourceType: 'unambiguous', allowAwaitOutsideFunction: true, errorRecovery: false,
    plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties',
      'classPrivateProperties', 'classPrivateMethods', 'dynamicImport',
      'topLevelAwait', 'importAttributes'],
  };
}

function staticMemberName(node) {
  if (!node?.computed && node.property?.type === 'Identifier') return node.property.name;
  if (node?.computed && node.property?.type === 'StringLiteral') return node.property.value;
  return null;
}

function isWrite(path) {
  let current = path;
  // A decoder member may be buried in an assignment pattern: `[r.json] =`,
  // `({x: p.then} = ...)`, or `for (r.json of ...)`. Walk only syntactic
  // pattern wrappers until reaching the expression that owns the LHS.
  while (current.parentPath && (
    current.parentPath.isArrayPattern()
    || current.parentPath.isObjectPattern()
    || current.parentPath.isObjectProperty()
    || current.parentPath.isRestElement()
    || current.parentPath.isAssignmentPattern()
  )) current = current.parentPath;
  const parent = current.parentPath;
  return parent?.isAssignmentExpression() && parent.node.left === current.node
    || parent?.isForInStatement() && parent.node.left === current.node
    || parent?.isForOfStatement() && parent.node.left === current.node
    || (current === path && parent?.isUpdateExpression() && parent.node.argument === current.node)
    || (current === path && parent?.isUnaryExpression({ operator: 'delete' }) && parent.node.argument === current.node);
}

function assertArtifactSourceIntrinsics(artifact, state) {
  let ast;
  try {
    ast = parse(artifact.source, parserOptions());
  } catch {
    // Source bytes and their hash are valid, but this optional decoder
    // language cannot interpret malformed/unsupported syntax. Raw Fetch
    // request admission remains a separate existing path.
    fail('source_json_response_shape_unsupported', 'acquired source cannot be parsed for intrinsic admission');
  }
  traverse(ast, {
    enter() {
      state.nodes += 1;
      if (state.nodes > MAX_AST_NODES) {
        // Valid request source can exceed this optional decoder pass's budget.
        // Report unsupported interpretation, not a new byte-GET refusal.
        fail('source_json_response_shape_unsupported', 'acquired source exceeds the intrinsic scan budget');
      }
    },
    Program(path) {
      for (const name of ['Response', 'Promise']) {
        if (path.scope.hasOwnBinding(name)) {
          fail('source_json_response_shape_unsupported', 'source shadows a native response-decoder intrinsic');
        }
      }
    },
    ImportDeclaration() {
      // An imported module can execute arbitrary intrinsic mutation outside the
      // acquired byte set. This narrow v1 language admits no module loading.
      fail('source_json_response_shape_unsupported', 'source module loading is outside native decoder admission');
    },
    ImportExpression() {
      fail('source_json_response_shape_unsupported', 'dynamic source module loading is unsupported');
    },
    ExportAllDeclaration() {
      fail('source_json_response_shape_unsupported', 'source module re-export loading is unsupported');
    },
    ExportNamedDeclaration(path) {
      if (path.node.source) fail('source_json_response_shape_unsupported', 'source module re-export loading is unsupported');
    },
    ThisExpression() {
      // In a classic script `this` can expose the global object. We keep the
      // source sublanguage independent of script/module wrapper semantics.
      fail('source_json_response_shape_unsupported', 'source global-object escape is unsupported');
    },
    Identifier(path) {
      if (!path.isReferencedIdentifier()) return;
      const { name } = path.node;
      if (GLOBAL_ESCAPE_NAMES.has(name)) {
        fail('source_json_response_shape_unsupported', 'source global-object escape is unsupported');
      }
      if (INTRINSIC_NAMES.has(name) && !path.scope.getBinding(name)) {
        fail('source_json_response_shape_unsupported', 'source native-intrinsic escape is unsupported');
      }
      if ((name === 'eval' || name === 'Function' || name === 'require') && !path.scope.getBinding(name)) {
        fail('source_json_response_shape_unsupported', 'source dynamic evaluation is unsupported');
      }
    },
    MemberExpression(path) {
      const name = staticMemberName(path.node);
      if (path.node.computed && name === null) {
        fail('source_json_response_shape_unsupported', 'computed source member access is unsupported');
      }
      if (FORBIDDEN_MEMBER_NAMES.has(name) || METAOBJECT_METHOD_NAMES.has(name)
        || (isWrite(path) && FORBIDDEN_WRITE_NAMES.has(name))) {
        fail('source_json_response_shape_unsupported', 'source intrinsic prototype or decoder mutation is unsupported');
      }
    },
    OptionalMemberExpression(path) {
      const name = staticMemberName(path.node);
      if (path.node.computed && name === null || FORBIDDEN_MEMBER_NAMES.has(name)
        || METAOBJECT_METHOD_NAMES.has(name)) {
        fail('source_json_response_shape_unsupported', 'optional or computed source intrinsic access is unsupported');
      }
    },
    ObjectProperty(path) {
      // `const {defineProperty: patch} = unknown` is an alias route around a
      // member-expression-only guard. Object *expressions* remain data; only
      // destructuring patterns introduce a callable metaobject alias.
      const node = path.node;
      const name = node.computed ? (node.key?.type === 'StringLiteral' ? node.key.value : null)
        : node.key?.type === 'Identifier' ? node.key.name
          : node.key?.type === 'StringLiteral' ? node.key.value : null;
      if (path.parentPath?.isObjectPattern() && (name === null || METAOBJECT_METHOD_NAMES.has(name))) {
        fail('source_json_response_shape_unsupported', 'source metaobject destructuring is unsupported');
      }
    },
    CallExpression(path) {
      if (path.node.callee?.type === 'Import') {
        fail('source_json_response_shape_unsupported', 'dynamic source module loading is unsupported');
      }
    },
  });
}

function freeze(value) {
  return Object.freeze(value);
}

/**
 * Establishes a deliberately conservative syntax-only condition for treating
 * a direct `fetch(...).then(r => r.json())` return as native decoder syntax.
 * It scans every hash-verified acquired artifact, but does not execute it and
 * is neither an arbitrary-JavaScript sandbox nor an equivalence proof. In v1
 * any global/intrinsic escape, dynamic member access, module loading, or
 * prototype/constructor path is unsupported. Straightforward direct fetch,
 * `.then`, `.json`, and `JSON.stringify` source remain admitted.
 */
export function assertApplicationSourceJsonIntrinsics(input = {}) {
  const artifacts = snapshotArtifacts(input);
  const state = { nodes: 0 };
  for (const artifact of artifacts) assertArtifactSourceIntrinsics(artifact, state);
  const sources = artifacts.map(({ url, bodySha256 }) => ({ url, bodySha256 }))
    .sort((left, right) => left.url < right.url ? -1 : left.url > right.url ? 1 : 0);
  return freeze({
    schema: 'apc-source-json-intrinsics.v1',
    sourceSetSha256: sha256(canonicalJson(sources, {
      maxDepth: 8, maxNodes: MAX_ARTIFACTS * 4, maxBytes: MAX_ARTIFACTS * (MAX_SOURCE_URL_BYTES + 128),
    })),
    artifactCount: artifacts.length,
    scope: 'acquired-source-syntax-only',
  });
}
