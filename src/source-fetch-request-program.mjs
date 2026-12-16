import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const HTTP_METHOD = /^[A-Z]+$/u;
const MAX_PROGRAM_BYTES = 1024 * 1024;
const MAX_ARGUMENTS = 32;
const MAX_ARGUMENT_BYTES = 4096;
const MAX_EXPRESSION_DEPTH = 32;
// Expression records add object/array containers around each semantic level.
// The inert-data preflight must not truncate otherwise valid depth-32 trees.
const MAX_RECORD_DEPTH = 128;
const MAX_EXPRESSION_NODES = 10_000;
const MAX_OBJECT_FIELDS = 64;
const MAX_ARRAY_ITEMS = 64;
const MAX_HEADERS = 64;
const MAX_INIT_FIELDS = 64;
const MAX_OUTPUT_BYTES = 1024 * 1024;
const BASE_FETCH_CONTRACT_KEYS = [
  'credentialsDerivation', 'credentialsMode', 'referrer', 'referrerDerivation',
  'referrerPolicy', 'referrerPolicyDerivation', 'requestInitKeys', 'methodDerivation',
  'requestMode', 'requestModeDerivation',
];
const CACHE_FETCH_CONTRACT_KEYS = [...BASE_FETCH_CONTRACT_KEYS, 'cacheDerivation', 'cacheMode'];
const SOURCE_INIT_KEYS = new Set([
  'body', 'cache', 'credentials', 'headers', 'method', 'mode', 'referrer', 'referrerPolicy', 'redirect',
]);
const nativeJsonStringify = JSON.stringify;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class SourceFetchRequestProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SourceFetchRequestProgramError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new SourceFetchRequestProgramError(code, message);
}

function snapshot(value, field, maximumBytes = MAX_PROGRAM_BYTES) {
  try {
    return JSON.parse(canonicalJson(value, {
      maxDepth: MAX_RECORD_DEPTH,
      maxNodes: 100_000,
      maxBytes: maximumBytes,
    }));
  } catch {
    fail('source_fetch_request_program_invalid', `${field} must be bounded inert canonical data`);
  }
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
}

function freeze(value, seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const child of Object.values(value)) freeze(child, seen);
  return Object.freeze(value);
}

function checkedUrl(value, field, { originOnly = false } = {}) {
  if (typeof value !== 'string') fail('source_fetch_request_program_invalid', `${field} must be an HTTP(S) URL`);
  let parsed;
  try { parsed = new URL(value); } catch { fail('source_fetch_request_program_invalid', `${field} must be an HTTP(S) URL`); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password
    || originOnly && (parsed.origin !== value || parsed.pathname !== '/' || parsed.search || parsed.hash)) {
    fail('source_fetch_request_program_invalid', `${field} must be an HTTP(S) URL without credentials`);
  }
  return parsed;
}

function primitive(value) {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

function checkedSource(value) {
  if (!exactKeys(value, [
    'artifactSha256', 'sourceUrl', 'fetchByteStart', 'fetchByteEnd', 'fetchSha256',
  ]) || !SHA256_HEX.test(value.artifactSha256 ?? '') || !SHA256_HEX.test(value.fetchSha256 ?? '')
    || typeof value.sourceUrl !== 'string' || !Number.isSafeInteger(value.fetchByteStart)
    || !Number.isSafeInteger(value.fetchByteEnd) || value.fetchByteStart < 0
    || value.fetchByteEnd <= value.fetchByteStart) {
    fail('source_fetch_request_program_invalid', 'source anchors have an invalid exact shape');
  }
  checkedUrl(value.sourceUrl, 'source.sourceUrl');
}

function checkedArgumentNames(value) {
  if (!Array.isArray(value) || value.length > MAX_ARGUMENTS
    || value.some(name => typeof name !== 'string' || !ARGUMENT_NAME.test(name))
    || new Set(value).size !== value.length
    || canonicalJson(value) !== canonicalJson([...value].sort())) {
    fail('source_fetch_request_program_invalid', 'argumentNames must be unique bounded formal names');
  }
}

function checkedFetchContract(value, request) {
  const hasCacheMode = Object.hasOwn(value ?? {}, 'cacheMode');
  const hasCacheDerivation = Object.hasOwn(value ?? {}, 'cacheDerivation');
  const keys = hasCacheMode || hasCacheDerivation ? CACHE_FETCH_CONTRACT_KEYS : BASE_FETCH_CONTRACT_KEYS;
  if (!exactKeys(value, keys) || !Array.isArray(value.requestInitKeys)
    || value.requestInitKeys.some(key => typeof key !== 'string' || !SOURCE_INIT_KEYS.has(key))
    || new Set(value.requestInitKeys).size !== value.requestInitKeys.length
    || canonicalJson(value.requestInitKeys) !== canonicalJson([...value.requestInitKeys].sort())
    || !['default', 'explicit_literal'].includes(value.credentialsDerivation)
    || !['default', 'explicit_literal'].includes(value.methodDerivation)
    || !['default', 'explicit_literal'].includes(value.requestModeDerivation)
    || value.referrer !== 'client' || value.referrerDerivation !== 'default'
    || value.referrerPolicy !== 'inherit' || value.referrerPolicyDerivation !== 'default') {
    fail('source_fetch_request_program_fetch_contract_invalid', 'fetchContract has an invalid exact source-analysis shape');
  }
  const keysSet = new Set(value.requestInitKeys);
  const credentials = request.init.credentials ?? 'same-origin';
  const mode = request.init.mode ?? 'cors';
  const credentialsValid = value.credentialsDerivation === 'default'
    ? value.credentialsMode === 'same-origin' && !keysSet.has('credentials')
    : ['omit', 'same-origin', 'include'].includes(value.credentialsMode)
      && credentials === value.credentialsMode && keysSet.has('credentials');
  const modeValid = value.requestMode === 'cors'
    && (value.requestModeDerivation === 'default'
      ? mode === 'cors' && !keysSet.has('mode')
      : mode === 'cors' && keysSet.has('mode'));
  const methodValid = value.methodDerivation === 'default'
    ? request.method === 'GET' && !keysSet.has('method')
    : keysSet.has('method');
  const cacheValid = keysSet.has('cache')
    ? hasCacheMode && hasCacheDerivation && value.cacheMode === 'no-store'
      && value.cacheDerivation === 'explicit_literal' && request.init.cache === 'no-store'
    : !hasCacheMode && !hasCacheDerivation;
  const bodyPresent = request.body !== null;
  const headersValid = request.headers.length === 0 || keysSet.has('headers');
  const nonStructuralContractKeys = value.requestInitKeys.filter(key => !['method', 'headers', 'body'].includes(key));
  const initKeys = Object.keys(request.init).sort();
  if (!credentialsValid || !modeValid || !methodValid || !cacheValid || !headersValid
    || keysSet.has('body') !== bodyPresent
    || canonicalJson(initKeys) !== canonicalJson(nonStructuralContractKeys)) {
    fail('source_fetch_request_program_fetch_contract_invalid', 'fetchContract differs from the generated request structure');
  }
}

function expression(value, state, depth = 0) {
  state.nodes += 1;
  if (state.nodes > MAX_EXPRESSION_NODES || depth > MAX_EXPRESSION_DEPTH) {
    fail('source_fetch_request_program_expression_budget', 'request expression exceeds the bounded program budget');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.kind !== 'string') {
    fail('source_fetch_request_program_expression_invalid', 'request expression has an invalid shape');
  }
  switch (value.kind) {
    case 'literal':
      if (!exactKeys(value, ['kind', 'value']) || !primitive(value.value)) {
        fail('source_fetch_request_program_expression_invalid', 'literal expression must hold one primitive');
      }
      return;
    case 'argument':
      if (!exactKeys(value, ['kind', 'name']) || typeof value.name !== 'string' || !state.argumentNames.has(value.name)) {
        fail('source_fetch_request_program_expression_invalid', 'argument expression is not an exact declared formal');
      }
      return;
    case 'template':
      if (!exactKeys(value, ['kind', 'quasis', 'expressions']) || !Array.isArray(value.quasis)
        || !Array.isArray(value.expressions) || value.quasis.length !== value.expressions.length + 1
        || value.quasis.some(item => typeof item !== 'string')) {
        fail('source_fetch_request_program_expression_invalid', 'template expression has an invalid shape');
      }
      for (const item of value.expressions) expression(item, state, depth + 1);
      return;
    case 'add':
      if (!exactKeys(value, ['kind', 'left', 'right'])) {
        fail('source_fetch_request_program_expression_invalid', 'addition expression has an invalid shape');
      }
      expression(value.left, state, depth + 1);
      expression(value.right, state, depth + 1);
      return;
    case 'object':
      if (!exactKeys(value, ['kind', 'fields']) || !Array.isArray(value.fields)
        || value.fields.length > MAX_OBJECT_FIELDS) {
        fail('source_fetch_request_program_expression_invalid', 'object expression has an invalid shape');
      }
      for (const field of value.fields) {
        if (!exactKeys(field, ['key', 'value']) || typeof field.key !== 'string' || field.key === '__proto__') {
          fail('source_fetch_request_program_expression_invalid', 'object expression field is unsupported');
        }
        expression(field.value, state, depth + 1);
      }
      return;
    case 'array':
      if (!exactKeys(value, ['kind', 'items']) || !Array.isArray(value.items)
        || value.items.length > MAX_ARRAY_ITEMS) {
        fail('source_fetch_request_program_expression_invalid', 'array expression has an invalid shape');
      }
      for (const item of value.items) expression(item, state, depth + 1);
      return;
    case 'json':
      if (!exactKeys(value, ['kind', 'value'])) {
        fail('source_fetch_request_program_expression_invalid', 'JSON expression has an invalid shape');
      }
      expression(value.value, state, depth + 1);
      return;
    default:
      fail('source_fetch_request_program_expression_invalid', 'request expression kind is unsupported');
  }
}

function checkedInit(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length > MAX_INIT_FIELDS
    || Object.entries(value).some(([key, item]) => !key || key === '__proto__'
      || ['method', 'headers', 'body'].includes(key) || typeof item !== 'string')) {
    fail('source_fetch_request_program_invalid', 'request init must be a bounded literal-string record');
  }
  if (value.mode !== undefined && value.mode !== 'cors') {
    fail('source_fetch_request_program_mode_unsupported', 'source request mode needs a separate header guard');
  }
}

function checkedRequest(value, state) {
  if (!exactKeys(value, ['url', 'method', 'headers', 'body', 'init'])
    || typeof value.method !== 'string' || value.method.length < 1 || value.method.length > 32
    || !Array.isArray(value.headers) || value.headers.length > MAX_HEADERS
    || !(value.body === null || (value.body && typeof value.body === 'object' && !Array.isArray(value.body)))
    || !value.url || typeof value.url !== 'object' || Array.isArray(value.url)) {
    fail('source_fetch_request_program_invalid', 'request has an invalid exact shape');
  }
  expression(value.url, state);
  for (const header of value.headers) {
    if (!exactKeys(header, ['name', 'value']) || typeof header.name !== 'string' || !header.name
      || header.name === '__proto__' || header.name.toLowerCase() === 'cookie') {
      fail('source_fetch_request_program_headers_unsupported', 'source request header is unsupported');
    }
    expression(header.value, state);
  }
  if (value.body !== null) expression(value.body, state);
  checkedInit(value.init);
}

function coreOf(value) {
  const { programSha256, ...core } = value;
  return core;
}

/** Validates structural integrity and deterministic construction only. A
 * self-consistent digest is never provenance, permission, or send authority. */
export function validateSourceFetchRequestProgram(program) {
  const value = snapshot(program, 'program');
  const keys = [
    'schema', 'compilerVersion', 'origin', 'baseUrl', 'method', 'argumentNames',
    'fetchContract', 'source', 'request', 'programSha256',
  ];
  if (!exactKeys(value, keys) || value.schema !== 'apc-source-fetch-request-program.v1'
    || value.compilerVersion !== 'source-fetch-expression-v1' || typeof value.method !== 'string'
    || !HTTP_METHOD.test(value.method) || !SHA256_HEX.test(value.programSha256 ?? '')) {
    fail('source_fetch_request_program_invalid', 'program has an invalid exact envelope');
  }
  const origin = checkedUrl(value.origin, 'origin', { originOnly: true });
  const base = checkedUrl(value.baseUrl, 'baseUrl');
  if (base.origin !== origin.origin) {
    fail('source_fetch_request_program_invalid', 'baseUrl must share the declared origin');
  }
  checkedArgumentNames(value.argumentNames);
  checkedSource(value.source);
  const state = { argumentNames: new Set(value.argumentNames), nodes: 0 };
  checkedRequest(value.request, state);
  checkedFetchContract(value.fetchContract, value.request);
  const expectedDigest = sha256(`APC-SOURCE-FETCH-REQUEST-PROGRAM-V1\0${canonicalJson(coreOf(value), {
    maxDepth: MAX_RECORD_DEPTH, maxNodes: 100_000, maxBytes: MAX_PROGRAM_BYTES,
  })}`);
  if (expectedDigest !== value.programSha256) {
    fail('source_fetch_request_program_digest_invalid', 'program digest does not match its exact canonical core');
  }
  return freeze(value);
}

function reserve(state, bytes) {
  if (!Number.isSafeInteger(bytes) || bytes < 0 || state.workBytes + bytes > MAX_OUTPUT_BYTES) {
    fail('source_fetch_request_program_output_budget', 'request materialization exceeds the bounded output budget');
  }
  state.workBytes += bytes;
}

function append(state, left, right) {
  reserve(state, Buffer.byteLength(right, 'utf8'));
  if (Buffer.byteLength(left, 'utf8') + Buffer.byteLength(right, 'utf8') > MAX_OUTPUT_BYTES) {
    fail('source_fetch_request_program_output_budget', 'request materialization exceeds the bounded output budget');
  }
  return left + right;
}

function primitiveString(value, state) {
  if (!primitive(value)) fail('source_fetch_request_program_coercion_unsupported', 'source expression requires unsupported object coercion');
  const result = String(value);
  reserve(state, Buffer.byteLength(result, 'utf8'));
  return result;
}

function quotedStringBytes(value) {
  let bytes = 2;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code === 0x22 || code === 0x5c || code === 0x08 || code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d) {
      bytes += 2;
    } else if (code < 0x20) {
      bytes += 6;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return MAX_OUTPUT_BYTES + 1;
      bytes += 4;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return MAX_OUTPUT_BYTES + 1;
    } else if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else {
      bytes += 3;
    }
    if (bytes > MAX_OUTPUT_BYTES) return bytes;
  }
  return bytes;
}

function jsonBytes(value) {
  if (value === null) return 4;
  if (typeof value === 'boolean') return value ? 4 : 5;
  if (typeof value === 'number') return Buffer.byteLength(nativeJsonStringify(value), 'utf8');
  if (typeof value === 'string') return quotedStringBytes(value);
  if (Array.isArray(value)) {
    let bytes = 2;
    for (let index = 0; index < value.length; index += 1) {
      if (index > 0) bytes += 1;
      bytes += jsonBytes(value[index]);
      if (bytes > MAX_OUTPUT_BYTES) return bytes;
    }
    return bytes;
  }
  if (!value || typeof value !== 'object') return MAX_OUTPUT_BYTES + 1;
  let bytes = 2;
  const keys = Object.keys(value);
  for (let index = 0; index < keys.length; index += 1) {
    const key = keys[index];
    if (index > 0) bytes += 1;
    bytes += quotedStringBytes(key) + 1 + jsonBytes(value[key]);
    if (bytes > MAX_OUTPUT_BYTES) return bytes;
  }
  return bytes;
}

function evaluate(expressionValue, state, depth = 0, jsonContext = false) {
  if (depth > MAX_EXPRESSION_DEPTH) fail('source_fetch_request_program_expression_budget', 'request expression exceeds the bounded program budget');
  switch (expressionValue.kind) {
    case 'literal':
      return expressionValue.value;
    case 'argument':
      return state.arguments[expressionValue.name];
    case 'template': {
      let result = '';
      for (let index = 0; index < expressionValue.quasis.length; index += 1) {
        result = append(state, result, expressionValue.quasis[index]);
        if (index < expressionValue.expressions.length) {
          result = append(state, result, primitiveString(evaluate(expressionValue.expressions[index], state, depth + 1), state));
        }
      }
      return result;
    }
    case 'add': {
      const left = evaluate(expressionValue.left, state, depth + 1);
      const right = evaluate(expressionValue.right, state, depth + 1);
      if (!primitive(left) || !primitive(right)) {
        fail('source_fetch_request_program_coercion_unsupported', 'addition requires primitive operands');
      }
      if (typeof left === 'string' || typeof right === 'string') return append(state, String(left), String(right));
      return left + right;
    }
    case 'object': {
      const result = Object.create(null);
      for (const field of expressionValue.fields) {
        Object.defineProperty(result, field.key, {
          value: evaluate(field.value, state, depth + 1, true), enumerable: true, configurable: true, writable: true,
        });
      }
      return result;
    }
    case 'array':
      return expressionValue.items.map(item => evaluate(item, state, depth + 1, true));
    case 'json': {
      const value = evaluate(expressionValue.value, state, depth + 1, true);
      const bytes = jsonBytes(value);
      reserve(state, bytes);
      const result = nativeJsonStringify(value);
      if (typeof result !== 'string' || Buffer.byteLength(result, 'utf8') !== bytes) {
        fail('source_fetch_request_program_json_unsupported', 'JSON expression cannot be represented deterministically');
      }
      return result;
    }
    default:
      fail('source_fetch_request_program_expression_invalid', 'request expression kind is unsupported');
  }
}

function checkedArguments(value, names) {
  const checked = snapshot(value, 'arguments', MAX_ARGUMENTS * (MAX_ARGUMENT_BYTES + 128));
  if (!checked || typeof checked !== 'object' || Array.isArray(checked)
    || !exactKeys(checked, names) || Object.entries(checked).some(([name, item]) => !ARGUMENT_NAME.test(name)
      || typeof item !== 'string' || Buffer.byteLength(item, 'utf8') > MAX_ARGUMENT_BYTES)) {
    fail('source_fetch_request_program_arguments_invalid', 'arguments must be exact bounded named strings');
  }
  return checked;
}

/** Pure deterministic request construction from a caller-joined program. It
 * performs no source execution, I/O, dispatch, provenance admission, or grant. */
export function materializeSourceFetchRequestProgram(program, options = {}) {
  const checkedProgram = validateSourceFetchRequestProgram(program);
  let top;
  try { top = snapshotStructuredOperationOptions(options, ['arguments']); } catch {
    fail('source_fetch_request_program_input_invalid', 'options must be an inert exact record');
  }
  const argumentsValue = checkedArguments(top.arguments, checkedProgram.argumentNames);
  const state = { arguments: argumentsValue, workBytes: 0 };
  const rawUrl = primitiveString(evaluate(checkedProgram.request.url, state), state);
  let target;
  try { target = new URL(rawUrl, checkedProgram.baseUrl); } catch {
    fail('source_fetch_request_program_url_invalid', 'request URL expression is invalid');
  }
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password
    || target.origin !== checkedProgram.origin) {
    fail('source_fetch_request_program_url_invalid', 'request URL is outside the declared same origin');
  }
  const fragmentStripped = target.hash !== '';
  target.hash = '';
  const headerRecord = Object.create(null);
  for (const header of checkedProgram.request.headers) {
    Object.defineProperty(headerRecord, header.name, {
      value: primitiveString(evaluate(header.value, state), state), enumerable: true, configurable: true, writable: true,
    });
  }
  const headers = new Headers();
  try {
    for (const [name, value] of Object.entries(headerRecord)) headers.append(name, value);
  } catch {
    fail('source_fetch_request_program_headers_invalid', 'source request headers are invalid');
  }
  let body = null;
  if (checkedProgram.request.body !== null) {
    const value = evaluate(checkedProgram.request.body, state);
    body = value === null ? null : primitiveString(value, state).toWellFormed();
  }
  if (body !== null && !headers.has('content-type')) headers.set('content-type', 'text/plain;charset=UTF-8');
  let native;
  try {
    native = new Request(target.href, {
      ...checkedProgram.request.init,
      method: checkedProgram.request.method,
      headers,
      ...(body === null ? {} : { body }),
    });
  } catch {
    fail('source_fetch_request_program_init_invalid', 'source request initialization is invalid');
  }
  if (native.method !== checkedProgram.method) {
    fail('source_fetch_request_program_method_mismatch', 'native request method differs from the program');
  }
  const output = {
    method: native.method,
    url: target.href,
    headers: Object.fromEntries(native.headers.entries()),
    body,
    bodySha256: sha256(Buffer.from(body ?? '', 'utf8')),
    bodyBytes: body === null ? 0 : Buffer.byteLength(body, 'utf8'),
    fragmentStripped,
    requestInit: checkedProgram.request.init,
    urlResolution: { baseUrl: checkedProgram.baseUrl, currentDocumentBaseProved: false },
    fetchContract: checkedProgram.fetchContract,
    source: checkedProgram.source,
  };
  const copied = snapshot(output, 'materialized request', MAX_OUTPUT_BYTES);
  return freeze(copied);
}
