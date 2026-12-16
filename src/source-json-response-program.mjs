import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const PROGRAM_SCHEMA = 'apc-source-json-response-program.v1';
const COMPILER_VERSION = 'source-json-response-v1';
const PROGRAM_DOMAIN = 'APC-SOURCE-JSON-RESPONSE-PROGRAM-V1';
const MAX_PROGRAM_BYTES = 2 * 1024 * 1024;
const MAX_PROGRAM_DEPTH = 64;
const MAX_PROGRAM_NODES = 50_000;
const MAX_OPERATION_ID_BYTES = 512;
const MAX_SOURCE_URL_BYTES = 8 * 1024;
const MAX_STATIC_KEY_BYTES = 256;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_RESPONSE_DEPTH = 32;
const MAX_RESPONSE_NODES = 50_000;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ARRAY_INDEX = /^(?:0|[1-9][0-9]*)$/u;
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const typedArrayGetters = Object.fromEntries(['buffer', 'byteOffset', 'byteLength']
  .map(name => [name, Object.getOwnPropertyDescriptor(typedArrayPrototype, name).get]));
const jsonParse = JSON.parse;
const TextDecoderConstructor = TextDecoder;
const textDecoderDecode = TextDecoder.prototype.decode;
const reflectApply = Reflect.apply;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class SourceJsonResponseProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SourceJsonResponseProgramError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new SourceJsonResponseProgramError(code, message);
}

function programJson(value) {
  return canonicalJson(value, {
    maxDepth: MAX_PROGRAM_DEPTH,
    maxNodes: MAX_PROGRAM_NODES,
    maxBytes: MAX_PROGRAM_BYTES,
  });
}

function digest(core) {
  return sha256(`${PROGRAM_DOMAIN}\0${programJson(core)}`);
}

function ownDataDescriptor(value, key) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, 'value') && descriptor.enumerable === true
    ? descriptor : null;
}

/** Copy caller-owned JSON-shaped data without consulting accessors. This is
 * deliberately stricter than JSON serialization: proxies, symbols, hidden
 * fields, sparse arrays, and custom prototypes never reach validation. */
function reserveInertBytes(state, value) {
  const bytes = Buffer.byteLength(value, 'utf8');
  if (bytes > MAX_PROGRAM_BYTES || state.bytes + bytes > MAX_PROGRAM_BYTES) {
    fail('source_json_response_program_invalid', 'program exceeds its aggregate byte budget');
  }
  state.bytes += bytes;
}

function inertSnapshot(value, state = { nodes: 0, bytes: 0 }, depth = 0) {
  if (depth > MAX_PROGRAM_DEPTH || ++state.nodes > MAX_PROGRAM_NODES) {
    fail('source_json_response_program_invalid', 'program exceeds bounded inert-data limits');
  }
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    reserveInertBytes(state, value);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('source_json_response_program_invalid', 'program contains an invalid number');
    return value;
  }
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail('source_json_response_program_invalid', 'program must be inert JSON data');
  }
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Object.getOwnPropertySymbols(value).length !== 0) {
      fail('source_json_response_program_invalid', 'program array is not inert');
    }
    const lengthDescriptor = Object.getOwnPropertyDescriptor(value, 'length');
    const length = lengthDescriptor?.value;
    // Do this before constructing any expected-index collection or looping.
    // A sparse Array with a forged/huge length must consume no allocator budget.
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_PROGRAM_NODES - state.nodes) {
      fail('source_json_response_program_invalid', 'program array exceeds bounded inert-data limits');
    }
    const names = Object.getOwnPropertyNames(value);
    if (names.length !== length + 1 || names.some(name => name !== 'length'
      && (!/^(?:0|[1-9][0-9]*)$/u.test(name) || Number(name) >= length))) {
      fail('source_json_response_program_invalid', 'program array has hidden or sparse fields');
    }
    const copy = [];
    for (let index = 0; index < length; index += 1) {
      const descriptor = ownDataDescriptor(value, String(index));
      if (!descriptor) fail('source_json_response_program_invalid', 'program array contains an accessor');
      copy.push(inertSnapshot(descriptor.value, state, depth + 1));
    }
    return copy;
  }
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value))
    || Object.getOwnPropertySymbols(value).length !== 0) {
    fail('source_json_response_program_invalid', 'program record is not inert');
  }
  const copy = Object.create(null);
  const keys = Reflect.ownKeys(value);
  if (keys.length > MAX_PROGRAM_NODES - state.nodes) {
    fail('source_json_response_program_invalid', 'program record exceeds bounded inert-data limits');
  }
  for (const key of keys) {
    if (typeof key !== 'string') fail('source_json_response_program_invalid', 'program contains a symbol field');
    reserveInertBytes(state, key);
    const descriptor = ownDataDescriptor(value, key);
    if (!descriptor) fail('source_json_response_program_invalid', 'program record contains an accessor or hidden field');
    Object.defineProperty(copy, key, {
      value: inertSnapshot(descriptor.value, state, depth + 1), enumerable: true,
    });
  }
  return copy;
}

function snapshotProgram(value) {
  try {
    // Round-tripping the already inert copy returns ordinary JSON objects while
    // retaining canonical serialization and never reading user accessors.
    return jsonParse(programJson(inertSnapshot(value)));
  } catch (error) {
    if (error instanceof SourceJsonResponseProgramError) throw error;
    fail('source_json_response_program_invalid', 'program must be bounded inert canonical data');
  }
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && programJson(Object.keys(value).sort()) === programJson([...expected].sort());
}

function boundedString(value, maximumBytes) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= maximumBytes;
}

function checkedAnchor(source, prefix) {
  const start = source[`${prefix}ByteStart`];
  const end = source[`${prefix}ByteEnd`];
  const hash = source[`${prefix}Sha256`];
  return Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 0 && end > start
    && SHA256.test(hash ?? '');
}

function validateSource(source) {
  if (!exactKeys(source, [
    'artifactSha256', 'sourceUrl',
    'fetchByteStart', 'fetchByteEnd', 'fetchSha256',
    'jsonByteStart', 'jsonByteEnd', 'jsonSha256',
    'returnByteStart', 'returnByteEnd', 'returnSha256',
  ]) || !SHA256.test(source.artifactSha256 ?? '')
    || !boundedString(source.sourceUrl, MAX_SOURCE_URL_BYTES)
    || !['fetch', 'json', 'return'].every(prefix => checkedAnchor(source, prefix))) {
    fail('source_json_response_program_invalid', 'program source anchors are invalid');
  }
}

function validKey(value) {
  return boundedString(value, MAX_STATIC_KEY_BYTES) && !FORBIDDEN_KEYS.has(value);
}

function validatePath(path) {
  if (!Array.isArray(path) || path.length < 1 || path.length > 8
    // A numeric segment could only describe array indexing, which the source
    // grammar deliberately does not admit. Numeric *projection field* names
    // remain ordinary own output names and are validated separately.
    || path.some(key => !validKey(key) || ARRAY_INDEX.test(key))) {
    fail('source_json_response_program_invalid', 'JSON output path is invalid');
  }
}

function validateOutput(output) {
  if (!output || typeof output !== 'object' || Array.isArray(output) || typeof output.kind !== 'string') {
    fail('source_json_response_program_invalid', 'program output is invalid');
  }
  if (output.kind === 'whole_json') {
    if (!exactKeys(output, ['kind'])) fail('source_json_response_program_invalid', 'whole JSON output is invalid');
    return;
  }
  if (output.kind === 'json_path') {
    if (!exactKeys(output, ['kind', 'path'])) fail('source_json_response_program_invalid', 'JSON path output is invalid');
    validatePath(output.path);
    return;
  }
  if (output.kind === 'object_projection') {
    if (!exactKeys(output, ['kind', 'fields']) || !Array.isArray(output.fields)
      || output.fields.length < 1 || output.fields.length > 16) {
      fail('source_json_response_program_invalid', 'object projection is invalid');
    }
    const keys = new Set();
    for (const field of output.fields) {
      if (!exactKeys(field, ['key', 'path']) || !validKey(field.key) || keys.has(field.key)) {
        fail('source_json_response_program_invalid', 'object projection field is invalid');
      }
      keys.add(field.key);
      validatePath(field.path);
    }
    return;
  }
  fail('source_json_response_program_invalid', 'program output kind is unsupported');
}

function validateAuthority(authority) {
  if (!exactKeys(authority, [
    'dispatchAuthority', 'verificationAuthority', 'warmInstallationAuthority',
  ]) || authority.dispatchAuthority !== false || authority.verificationAuthority !== false
    || authority.warmInstallationAuthority !== false) {
    fail('source_json_response_program_invalid', 'program authority must be explicitly false');
  }
}

function deepFreeze(value, seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) {
    if (Object.hasOwn(descriptor, 'value')) deepFreeze(descriptor.value, seen);
  }
  return Object.freeze(value);
}

/** Validates self-consistency only. Exact current-source anchoring belongs to
 * the source-owned compiler/admission layer and is intentionally not claimed
 * by this parser-free evaluator. */
export function validateSourceJsonResponseProgram(value) {
  const program = snapshotProgram(value);
  if (!exactKeys(program, [
    'schema', 'compilerVersion', 'operationId', 'requestProgramSha256', 'source',
    'output', 'nativeIntrinsics', 'authority', 'programSha256',
  ]) || program.schema !== PROGRAM_SCHEMA || program.compilerVersion !== COMPILER_VERSION
    || !boundedString(program.operationId, MAX_OPERATION_ID_BYTES)
    || !SHA256.test(program.requestProgramSha256 ?? '') || !SHA256.test(program.programSha256 ?? '')) {
    fail('source_json_response_program_invalid', 'program header is invalid');
  }
  validateSource(program.source);
  const intrinsics = program.nativeIntrinsics;
  if (!exactKeys(intrinsics, ['schema', 'sourceSetSha256', 'artifactCount', 'scope'])
    || intrinsics.schema !== 'apc-source-json-intrinsics.v1'
    || !SHA256.test(intrinsics.sourceSetSha256 ?? '')
    || !Number.isSafeInteger(intrinsics.artifactCount) || intrinsics.artifactCount < 1
    || intrinsics.artifactCount > 24 || intrinsics.scope !== 'acquired-source-syntax-only') {
    fail('source_json_response_program_invalid', 'native decoder source condition is invalid');
  }
  validateOutput(program.output);
  validateAuthority(program.authority);
  const { programSha256: supplied, ...core } = program;
  if (digest(core) !== supplied) {
    fail('source_json_response_program_digest_invalid', 'program digest is invalid');
  }
  return deepFreeze(program);
}

function boundedJson(value, state = { nodes: 0 }, depth = 0) {
  if (depth > MAX_RESPONSE_DEPTH || ++state.nodes > MAX_RESPONSE_NODES) {
    fail('source_json_response_program_body_invalid', 'JSON response exceeds bounded limits');
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('source_json_response_program_body_invalid', 'JSON response contains an invalid number');
    return value;
  }
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail('source_json_response_program_body_invalid', 'JSON response is invalid');
  }
  if (Array.isArray(value)) {
    const copy = [];
    for (let index = 0; index < value.length; index += 1) copy.push(boundedJson(value[index], state, depth + 1));
    return copy;
  }
  const copy = {};
  for (const key of Object.keys(value)) {
    Object.defineProperty(copy, key, {
      value: boundedJson(value[key], state, depth + 1), enumerable: true,
    });
  }
  return copy;
}

function snapshotNativeBody(body) {
  if (types.isProxy(body) || !Buffer.isBuffer(body)) {
    fail('source_json_response_program_body_invalid', 'response body must be a bounded Buffer');
  }
  let bytes; let buffer; let offset;
  try {
    // Do not consult caller-owned Buffer fields. These intrinsics also give a
    // stable copy for SharedArrayBuffer-backed inputs before parsing/hashing.
    bytes = reflectApply(typedArrayGetters.byteLength, body, []);
    buffer = reflectApply(typedArrayGetters.buffer, body, []);
    offset = reflectApply(typedArrayGetters.byteOffset, body, []);
  } catch {
    fail('source_json_response_program_body_invalid', 'response body must be native bytes');
  }
  if (bytes > MAX_RESPONSE_BYTES) {
    fail('source_json_response_program_body_invalid', 'response body exceeds its byte budget');
  }
  return Buffer.from(new Uint8Array(buffer, offset, bytes));
}

/** Decode a copied bounded native Buffer without evaluating acquired source.
 * The returned `body` is a detached native copy, not caller-owned storage. */
export function decodeBoundedSourceJsonResponseBody(body) {
  const bytes = snapshotNativeBody(body);
  let parsed;
  try {
    // TextDecoder follows Fetch's UTF-8 decoding behavior, including consuming
    // one initial BOM before JSON.parse receives the string.
    parsed = jsonParse(reflectApply(textDecoderDecode, new TextDecoderConstructor('utf-8'), [bytes]));
  } catch {
    fail('source_json_response_program_json_invalid', 'response body is not valid JSON');
  }
  return { body: bytes, value: boundedJson(parsed) };
}

function pathValue(body, path) {
  let current = body;
  for (const key of path) {
    if (!current || typeof current !== 'object' || Array.isArray(current)) {
      fail('source_json_response_program_path_invalid', 'JSON output path has a non-object parent');
    }
    if (!Object.hasOwn(current, key)) {
      fail('source_json_response_program_path_missing', 'JSON output path is missing');
    }
    current = current[key];
  }
  return current;
}

/** Interpret only the finite JSON representation selected by a validated
 * source program. It performs neither source validation, request dispatch, nor
 * semantic success verification. */
export function evaluateSourceJsonResponseProgram(program, input = {}) {
  const checked = validateSourceJsonResponseProgram(program);
  let body;
  try {
    // This shallow descriptor snapshot keeps Buffer opaque while refusing a
    // caller accessor/proxy before any body property is observed.
    const options = snapshotStructuredOperationOptions(input, ['body']);
    if (Object.keys(options).length !== 1 || !Object.hasOwn(options, 'body')) {
      fail('source_json_response_program_body_invalid', 'response body input is invalid');
    }
    body = options.body;
  } catch (error) {
    if (error instanceof SourceJsonResponseProgramError) throw error;
    fail('source_json_response_program_body_invalid', 'response body input is invalid');
  }
  const decoded = decodeBoundedSourceJsonResponseBody(body);
  const responseBody = decoded.value;
  let value;
  if (checked.output.kind === 'whole_json') {
    value = responseBody;
  } else if (checked.output.kind === 'json_path') {
    value = pathValue(responseBody, checked.output.path);
  } else {
    value = {};
    for (const field of checked.output.fields) {
      Object.defineProperty(value, field.key, {
        value: pathValue(responseBody, field.path), enumerable: true,
      });
    }
  }
  const result = {
    status: 'interpreted_json', value, responseBodySha256: sha256(decoded.body), responseBytes: decoded.body.length,
    programSha256: checked.programSha256, semanticOutcomeProved: false, sourceValidationRequired: true,
  };
  return deepFreeze(result);
}
