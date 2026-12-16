import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { decodeBoundedSourceJsonResponseBody } from './source-json-response-program.mjs';

const SCHEMA = 'apc-source-read-predicate.v1';
const COMPILER_VERSION = 'source-read-predicate-v1';
const DOMAIN = 'APC-SOURCE-READ-PREDICATE-V1';
const SHA256 = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/u;
const ARRAY_INDEX = /^(?:0|[1-9][0-9]*)$/u;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_PROGRAM_BYTES = 2 * 1024 * 1024;
const MAX_PROGRAM_DEPTH = 64;
const MAX_PROGRAM_NODES = 50_000;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_SOURCE_URL_BYTES = 8 * 1024;
const MAX_STRING_BYTES = 8 * 1024;
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const typedArrayGetters = Object.fromEntries(['buffer', 'byteOffset', 'byteLength']
  .map(name => [name, Object.getOwnPropertyDescriptor(typedArrayPrototype, name).get]));
// Program validation is an inert-data boundary too: retain the parser present
// when this runtime loaded rather than consulting a later mutable global.
const jsonParse = JSON.parse;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, {
  maxDepth: MAX_PROGRAM_DEPTH, maxNodes: MAX_PROGRAM_NODES, maxBytes: MAX_PROGRAM_BYTES,
});
const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class SourceReadPredicateProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SourceReadPredicateProgramError';
    this.code = code;
  }
}

function fail(code, message) { throw new SourceReadPredicateProgramError(code, message); }
function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && encode(Object.keys(value).sort(compare)) === encode([...keys].sort(compare));
}
function ownValue(value, key) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && descriptor.enumerable === true && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
}

/** Copies user-supplied descriptor data without invoking getters, coercion, or
 * proxy traps. This is only a self-hash/parser boundary, never source authority. */
function reserveInertBytes(state, value) {
  const bytes = Buffer.byteLength(value, 'utf8');
  if (bytes > MAX_PROGRAM_BYTES || state.bytes + bytes > MAX_PROGRAM_BYTES) {
    fail('source_read_predicate_program_invalid', 'predicate program exceeds its aggregate byte budget');
  }
  state.bytes += bytes;
}
function inertCopy(value, state = { nodes: 0, bytes: 0 }, depth = 0) {
  if (depth > MAX_PROGRAM_DEPTH || ++state.nodes > MAX_PROGRAM_NODES) {
    fail('source_read_predicate_program_invalid', 'predicate program exceeds bounded inert-data limits');
  }
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('source_read_predicate_program_invalid', 'predicate program number is invalid');
    return value;
  }
  if (typeof value === 'string') {
    reserveInertBytes(state, value);
    return value;
  }
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail('source_read_predicate_program_invalid', 'predicate program must be inert JSON data');
  }
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Object.getOwnPropertySymbols(value).length !== 0) {
      fail('source_read_predicate_program_invalid', 'predicate program array is not inert');
    }
    const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_PROGRAM_NODES - state.nodes) {
      fail('source_read_predicate_program_invalid', 'predicate program array exceeds bounded limits');
    }
    const names = Object.getOwnPropertyNames(value);
    if (names.length !== length + 1 || names.some(name => name !== 'length'
      && (!ARRAY_INDEX.test(name) || Number(name) >= length))) {
      fail('source_read_predicate_program_invalid', 'predicate program array is sparse or hidden');
    }
    const copy = [];
    for (let index = 0; index < length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
        fail('source_read_predicate_program_invalid', 'predicate program array contains an accessor');
      }
      copy.push(inertCopy(descriptor.value, state, depth + 1));
    }
    return copy;
  }
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Object.getOwnPropertySymbols(value).length !== 0) {
    fail('source_read_predicate_program_invalid', 'predicate program record is not inert');
  }
  const copy = Object.create(null);
  const keys = Reflect.ownKeys(value);
  if (keys.length > MAX_PROGRAM_NODES - state.nodes) {
    fail('source_read_predicate_program_invalid', 'predicate program record exceeds bounded limits');
  }
  for (const key of keys) {
    if (typeof key !== 'string') fail('source_read_predicate_program_invalid', 'predicate program has a symbol field');
    reserveInertBytes(state, key);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      fail('source_read_predicate_program_invalid', 'predicate program record contains an accessor');
    }
    Object.defineProperty(copy, key, { value: inertCopy(descriptor.value, state, depth + 1), enumerable: true });
  }
  return copy;
}
function snapshotProgram(value) {
  try { return jsonParse(encode(inertCopy(value))); } catch (error) {
    if (error instanceof SourceReadPredicateProgramError) throw error;
    fail('source_read_predicate_program_invalid', 'predicate program must be bounded inert canonical data');
  }
}
function boundedString(value, maximum = MAX_STRING_BYTES) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= maximum;
}
function validKey(value) {
  return boundedString(value, 256) && !FORBIDDEN_KEYS.has(value) && !ARRAY_INDEX.test(value);
}
function validAnchor(source, prefix) {
  const start = source[`${prefix}ByteStart`];
  const end = source[`${prefix}ByteEnd`];
  const digest = source[`${prefix}Sha256`];
  return Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 0 && end > start
    && SHA256.test(digest ?? '');
}
function validateSource(source) {
  if (!exactKeys(source, [
    'artifactSha256', 'sourceUrl',
    'fetchByteStart', 'fetchByteEnd', 'fetchSha256',
    'jsonByteStart', 'jsonByteEnd', 'jsonSha256',
    'predicateByteStart', 'predicateByteEnd', 'predicateSha256',
    'returnByteStart', 'returnByteEnd', 'returnSha256',
  ]) || !SHA256.test(source.artifactSha256 ?? '') || !boundedString(source.sourceUrl, MAX_SOURCE_URL_BYTES)
    || !['fetch', 'json', 'predicate', 'return'].every(prefix => validAnchor(source, prefix))) {
    fail('source_read_predicate_program_invalid', 'predicate source anchors are invalid');
  }
}
function validateAuthority(authority) {
  if (!exactKeys(authority, ['dispatchAuthority', 'verificationAuthority', 'warmInstallationAuthority'])
    || authority.dispatchAuthority !== false || authority.verificationAuthority !== false
    || authority.warmInstallationAuthority !== false) {
    fail('source_read_predicate_program_invalid', 'predicate authority must be explicitly false');
  }
}
function validateNativeIntrinsics(value) {
  if (!exactKeys(value, ['schema', 'sourceSetSha256', 'artifactCount', 'scope'])
    || value.schema !== 'apc-source-json-intrinsics.v1'
    || !SHA256.test(value.sourceSetSha256 ?? '')
    || !Number.isSafeInteger(value.artifactCount) || value.artifactCount < 1 || value.artifactCount > 24
    || value.scope !== 'acquired-source-syntax-only') {
    fail('source_read_predicate_program_invalid', 'predicate JSON intrinsic condition is invalid');
  }
}
function validateClauses(clauses, argumentNames) {
  if (!Array.isArray(clauses) || clauses.length < 1 || clauses.length > 8) {
    fail('source_read_predicate_program_invalid', 'predicate requires one to eight clauses');
  }
  const paths = new Set();
  const derivedNames = new Set();
  for (const clause of clauses) {
    if (!exactKeys(clause, ['path', 'argumentName']) || !NAME.test(clause.argumentName ?? '')
      || !Array.isArray(clause.path) || clause.path.length < 1 || clause.path.length > 8
      || clause.path.some(key => !validKey(key))) {
      fail('source_read_predicate_program_invalid', 'predicate clause is invalid');
    }
    const key = encode(clause.path);
    if (paths.has(key)) fail('source_read_predicate_program_invalid', 'predicate clauses repeat a response path');
    paths.add(key);
    derivedNames.add(clause.argumentName);
  }
  if (!Array.isArray(argumentNames) || argumentNames.length !== derivedNames.size
    || argumentNames.some(name => !NAME.test(name ?? ''))
    || new Set(argumentNames).size !== argumentNames.length
    || encode(argumentNames) !== encode([...derivedNames].sort(compare))) {
    fail('source_read_predicate_program_invalid', 'predicate argument names are not the exact clause union');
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

/** Validates descriptor self-consistency only. It neither reacquires source nor
 * admits authority, an independently acquired read, or an effect relationship. */
export function validateSourceReadPredicateProgram(value) {
  const program = snapshotProgram(value);
  if (!exactKeys(program, [
    'schema', 'compilerVersion', 'operationId', 'requestProgramSha256', 'source',
    'nativeIntrinsics', 'argumentNames', 'clauses', 'authority', 'programSha256',
  ]) || program.schema !== SCHEMA || program.compilerVersion !== COMPILER_VERSION
    || !boundedString(program.operationId, 512) || !SHA256.test(program.requestProgramSha256 ?? '')
    || !SHA256.test(program.programSha256 ?? '')) {
    fail('source_read_predicate_program_invalid', 'predicate program header is invalid');
  }
  validateSource(program.source);
  validateNativeIntrinsics(program.nativeIntrinsics);
  validateClauses(program.clauses, program.argumentNames);
  validateAuthority(program.authority);
  const { programSha256: supplied, ...core } = program;
  if (sha256(`${DOMAIN}\0${encode(core)}`) !== supplied) {
    fail('source_read_predicate_program_digest_invalid', 'predicate program digest is invalid');
  }
  return deepFreeze(program);
}
function snapshotArguments(value, names) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || types.isProxy(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Object.getOwnPropertySymbols(value).length !== 0) {
    fail('source_read_predicate_program_arguments_invalid', 'predicate arguments must be inert exact data');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== names.length || keys.some(key => typeof key !== 'string' || !names.includes(key))) {
    fail('source_read_predicate_program_arguments_invalid', 'predicate arguments do not match the program');
  }
  const copy = Object.create(null);
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    const candidate = descriptor && Object.hasOwn(descriptor, 'value') && descriptor.enumerable === true ? descriptor.value : undefined;
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true
      || ![null, 'boolean', 'number', 'string'].includes(candidate === null ? null : typeof candidate)
      || typeof candidate === 'number' && !Number.isFinite(candidate)
      || typeof candidate === 'string' && Buffer.byteLength(candidate, 'utf8') > MAX_STRING_BYTES) {
      fail('source_read_predicate_program_arguments_invalid', 'predicate argument value is invalid');
    }
    Object.defineProperty(copy, name, { value: candidate, enumerable: true });
  }
  return copy;
}
function snapshotInput(input, names) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || types.isProxy(input)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(input)) || Object.getOwnPropertySymbols(input).length !== 0
    || !exactKeys(input, ['status', 'body', 'arguments'])) {
    fail('source_read_predicate_program_body_invalid', 'predicate read input is invalid');
  }
  const status = ownValue(input, 'status');
  const body = ownValue(input, 'body');
  const argumentsValue = ownValue(input, 'arguments');
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    fail('source_read_predicate_program_body_invalid', 'predicate response status is invalid');
  }
  return { status, body: snapshotBytes(body), arguments: snapshotArguments(argumentsValue, names) };
}
function snapshotBytes(body) {
  if (!body || typeof body !== 'object' || types.isProxy(body)) {
    fail('source_read_predicate_program_body_invalid', 'predicate response body must be native bytes');
  }
  if (!Buffer.isBuffer(body) && !types.isUint8Array(body)) {
    fail('source_read_predicate_program_body_invalid', 'predicate response body must be bounded native bytes');
  }
  let bytes; let buffer; let offset;
  try {
    // Use captured %TypedArray% accessors so caller-owned byteLength/buffer/
    // byteOffset/length/valueOf fields cannot run during a read predicate.
    bytes = Reflect.apply(typedArrayGetters.byteLength, body, []);
    buffer = Reflect.apply(typedArrayGetters.buffer, body, []);
    offset = Reflect.apply(typedArrayGetters.byteOffset, body, []);
  } catch {
    fail('source_read_predicate_program_body_invalid', 'predicate response body must be native bytes');
  }
  if (bytes > MAX_RESPONSE_BYTES) {
    fail('source_read_predicate_program_body_invalid', 'predicate response body exceeds its byte budget');
  }
  return Buffer.from(new Uint8Array(buffer, offset, bytes));
}
function parseBody(body) {
  try { return decodeBoundedSourceJsonResponseBody(body).value; } catch (error) {
    if (error?.code === 'source_json_response_program_json_invalid') {
      fail('source_read_predicate_program_json_invalid', 'predicate response body is not valid JSON');
    }
    fail('source_read_predicate_program_body_invalid', 'predicate response body is invalid');
  }
}
function valueAtPath(response, path) {
  let current = response;
  for (const key of path) {
    if (!current || typeof current !== 'object' || Array.isArray(current)) {
      fail('source_read_predicate_program_path_invalid', 'predicate path has a non-object parent');
    }
    if (!Object.hasOwn(current, key)) {
      fail('source_read_predicate_program_path_missing', 'predicate path is missing');
    }
    current = current[key];
  }
  return current;
}

/** Evaluates finite strict-equality clauses over bytes supplied by another
 * layer. A true result is only source-declared predicate satisfaction. */
export function evaluateSourceReadPredicateProgram(program, input = {}) {
  const checked = validateSourceReadPredicateProgram(program);
  const { status, body, arguments: values } = snapshotInput(input, checked.argumentNames);
  const response = parseBody(body);
  const predicateMatches = checked.clauses.every(clause => valueAtPath(response, clause.path) === values[clause.argumentName]);
  return deepFreeze({
    schema: 'apc-source-read-predicate-observation.v1', status: 'interpreted_predicate',
    responseStatus: status, predicateMatches, sourceDeclaredPredicateSatisfied: predicateMatches,
    responseBodySha256: sha256(body), responseBytes: body.length, programSha256: checked.programSha256,
    semanticOutcomeProved: false, independentAcquisitionProved: false, effectCausalityProved: false,
    uniqueCreationProved: false, verificationAuthority: false, mutationAuthority: false, sourceValidationRequired: true,
  });
}
