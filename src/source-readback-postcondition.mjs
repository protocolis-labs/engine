import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileResponseObjectWitness,
  evaluateResponseObjectWitness,
  ResponseObjectWitnessError,
  responseObjectWitnessScanPolicy,
} from './response-object-witness.mjs';
import {
  materializeSourceFetchRequestProgram,
  validateSourceFetchRequestProgram,
} from './source-fetch-request-program.mjs';
import {
  evaluateSourceJsonResponseProgram,
  validateSourceJsonResponseProgram,
} from './source-json-response-program.mjs';
import { identitySlotChange } from './pure/identity-slot-probe.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const ARGUMENT = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const SOURCE_NAME = /^[A-Za-z_$][A-Za-z0-9_$.-]{0,127}$/u;
const MAX_RECORD_NODES = 50_000;
const MAX_RECORD_DEPTH = 64;
const MAX_RECORD_BYTES = 2 * 1024 * 1024;
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const typedArrayGetters = Object.fromEntries(['buffer', 'byteOffset', 'byteLength']
  .map(name => [name, Object.getOwnPropertyDescriptor(typedArrayPrototype, name).get]));
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, {
  maxDepth: MAX_RECORD_DEPTH, maxNodes: MAX_RECORD_NODES, maxBytes: MAX_RECORD_BYTES,
});

export class SourceReadbackPostconditionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SourceReadbackPostconditionError';
    this.code = code;
  }
}

function fail(code = 'source_readback_postcondition_invalid', message = 'readback postcondition input is invalid') {
  throw new SourceReadbackPostconditionError(code, message);
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && encode(Object.keys(value).sort()) === encode([...expected].sort());
}

function reserveInertBytes(state, value) {
  const bytes = Buffer.byteLength(value, 'utf8');
  if (bytes > MAX_RECORD_BYTES || state.bytes + bytes > MAX_RECORD_BYTES) fail();
  state.bytes += bytes;
}

function inertCopy(value, state = { nodes: 0, bytes: 0 }, depth = 0) {
  if (depth > MAX_RECORD_DEPTH || ++state.nodes > MAX_RECORD_NODES) fail();
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) fail();
    return value;
  }
  if (typeof value === 'string') {
    // Account before this value can be retained in a copied record. Per-string
    // limits alone do not bound a broad aggregate caller record.
    reserveInertBytes(state, value);
    return value;
  }
  if (!value || typeof value !== 'object' || types.isProxy(value)) fail();
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Object.getOwnPropertySymbols(value).length !== 0) fail();
    const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RECORD_NODES - state.nodes) fail();
    const names = Object.getOwnPropertyNames(value);
    if (names.length !== length + 1 || names.some(name => name !== 'length'
      && (!/^(?:0|[1-9][0-9]*)$/u.test(name) || Number(name) >= length))) fail();
    const descriptors = [];
    for (let index = 0; index < length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail();
      descriptors.push(descriptor);
    }
    const result = [];
    for (const descriptor of descriptors) {
      result.push(inertCopy(descriptor.value, state, depth + 1));
    }
    return result;
  }
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Object.getOwnPropertySymbols(value).length !== 0) fail();
  const names = Object.getOwnPropertyNames(value);
  if (names.length > MAX_RECORD_NODES - state.nodes) fail();
  const descriptors = [];
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail();
    // Own keys are retained by the output record as well; charge their UTF-8
    // bytes before creating that record or descending into child values.
    reserveInertBytes(state, name);
    descriptors.push([name, descriptor]);
  }
  const result = {};
  for (const [name, descriptor] of descriptors) {
    Object.defineProperty(result, name, { value: inertCopy(descriptor.value, state, depth + 1), enumerable: true });
  }
  return result;
}

function freeze(value, seen = new Set()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) {
    if (Object.hasOwn(descriptor, 'value')) freeze(descriptor.value, seen);
  }
  return Object.freeze(value);
}

function options(input, keys) {
  try { return snapshotStructuredOperationOptions(input, keys); } catch { fail(); }
}

function checkedPrograms(input) {
  const top = options(input, ['writeRequestProgram', 'readRequestProgram', 'readResponseProgram']);
  try {
    const write = validateSourceFetchRequestProgram(top.writeRequestProgram);
    const read = validateSourceFetchRequestProgram(top.readRequestProgram);
    const response = validateSourceJsonResponseProgram(top.readResponseProgram);
    return { write, read, response };
  } catch { fail(); }
}

function argumentLeaves(expression, result = []) {
  if (!expression || typeof expression !== 'object') fail();
  if (expression.kind === 'argument') {
    result.push(expression.name);
    return result;
  }
  if (expression.kind === 'template') {
    for (const item of expression.expressions) argumentLeaves(item, result);
  } else if (expression.kind === 'add') {
    argumentLeaves(expression.left, result); argumentLeaves(expression.right, result);
  } else if (!['literal'].includes(expression.kind)) fail();
  return result;
}

function directJsonFields(write) {
  const body = write.request.body;
  if (!body || body.kind !== 'json' || body.value?.kind !== 'object') fail();
  const fields = body.value.fields;
  if (!Array.isArray(fields) || fields.length < 1 || fields.length > 7) fail();
  const keys = new Set();
  const argumentsSeen = new Set();
  return fields.map(field => {
    if (!exactKeys(field, ['key', 'value']) || typeof field.key !== 'string' || !SOURCE_NAME.test(field.key)
      || keys.has(field.key) || field.value?.kind !== 'argument' || !ARGUMENT.test(field.value.name)
      || argumentsSeen.has(field.value.name)) fail();
    keys.add(field.key); argumentsSeen.add(field.value.name);
    return { key: field.key, argument: field.value.name };
  });
}

function candidateCore({ write, read, response }) {
  if (write.request.method !== write.method || read.request.method !== read.method
    || ['GET', 'HEAD'].includes(write.method) || read.method !== 'GET' || read.request.body !== null
    || write.origin !== read.origin || write.baseUrl !== read.baseUrl
    || response.requestProgramSha256 !== read.programSha256) fail();
  const writeUrl = argumentLeaves(write.request.url);
  const readUrl = argumentLeaves(read.request.url);
  if (writeUrl.length !== 1 || readUrl.length !== 1 || !write.argumentNames.includes(writeUrl[0])
    || !read.argumentNames.includes(readUrl[0])) fail();
  const identity = { writeArgument: writeUrl[0], readArgument: readUrl[0] };
  const fields = directJsonFields(write);
  const states = fields.filter(field => field.argument !== identity.writeArgument);
  if (states.length < 1) fail();
  const witnessFields = [{
    name: 'identity_0', role: 'identity', expected: { kind: 'argument', name: 'identity_0' },
    sourceNames: [...new Set([identity.writeArgument, identity.readArgument])], valueType: 'scalar',
  }, ...states.map((field, index) => ({
    name: `state_${index}`, role: 'state', expected: { kind: 'argument', name: `state_${index}` },
    sourceNames: [...new Set([field.key, field.argument])], valueType: 'scalar',
  }))];
  let witness;
  try {
    witness = compileResponseObjectWitness({
      candidate: { schema: 'apc-response-object-witness-candidate.v1', cardinality: 'exactly_one',
        scan: responseObjectWitnessScanPolicy(), fields: witnessFields },
      argumentNames: witnessFields.map(field => field.name),
    });
  } catch { fail(); }
  return {
    schema: 'apc-source-readback-postcondition-candidate.v1',
    write: { programSha256: write.programSha256, method: write.method, source: inertCopy(write.source),
      identityArgument: identity.writeArgument },
    read: { programSha256: read.programSha256, method: read.method, source: inertCopy(read.source),
      identityArgument: identity.readArgument },
    readResponseProgramSha256: response.programSha256,
    states: states.map((field, index) => ({ name: `state_${index}`, bodyKey: field.key, writeArgument: field.argument })),
    witness,
    claims: { candidateInferenceOnly: true, sourceValidationRequired: true,
      independentAcquisitionRequired: true, effectCausalityProved: false, uniqueCreationProved: false },
    authority: { dispatchAuthority: false, verificationAuthority: false },
  };
}

function compileExpected(input = {}) {
  const checked = checkedPrograms(input);
  const core = candidateCore(checked);
  return freeze({ ...core, candidateSha256: sha256(`APC-SOURCE-READBACK-POSTCONDITION-CANDIDATE-V1\0${encode(core)}`) });
}

/** A value-free, request-derived object-witness hypothesis. Its declared
 * outcome is only a candidate relation, so it asserts neither field semantics,
 * effect causality, unique creation, nor independent acquisition. Those are
 * outside this candidate rather than universal prerequisites for other future
 * operation forms. */
export function compileSourceReadbackPostcondition(input = {}) {
  return compileExpected(input);
}

export function validateSourceReadbackPostcondition(candidate, input = {}) {
  const actual = inertCopy(candidate);
  const expected = compileExpected(input);
  if (encode(actual) !== encode(expected)) fail('source_readback_postcondition_detached', 'candidate differs from current source programs');
  return expected;
}

function exactArguments(value, names) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) fail();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== names.length || keys.some(key => typeof key !== 'string' || !names.includes(key))) fail();
  const output = {};
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')
      || typeof descriptor.value !== 'string' || Buffer.byteLength(descriptor.value, 'utf8') > 4096) fail();
    Object.defineProperty(output, name, { value: descriptor.value, enumerable: true });
  }
  return freeze(output);
}

function evaluationRecord(candidate, {
  postconditionMatches, evaluationStatus, reason, candidateCount, matchCount, response, matchedPointerSha256 = null,
}) {
  return freeze({
    schema: 'apc-source-readback-postcondition-evaluation.v1', candidateSha256: candidate.candidateSha256,
    writeRequestProgramSha256: candidate.write.programSha256, readRequestProgramSha256: candidate.read.programSha256,
    readResponseProgramSha256: candidate.readResponseProgramSha256, witnessDigest: candidate.witness.witnessDigest,
    postconditionMatches, evaluationStatus, reason, candidateCount, matchCount,
    // This digest scopes the match location to `response.value`: the exact
    // source JSON program output, not an unbounded raw HTTP response body.
    matchedPointerSha256, matchedPointerScope: 'interpreted_source_json_output',
    responseBodySha256: response?.responseBodySha256 ?? null, responseBytes: response?.responseBytes ?? null,
    sourceValidationRequired: true, independentAcquisitionRequired: true,
    semanticOutcomeProved: false, effectCausalityProved: false, uniqueCreationProved: false,
    dispatchAuthority: false, verificationAuthority: false,
  });
}

function probeMarker(values) {
  const seen = new Set(values);
  const stem = `apc_identity_probe_${sha256(encode(values.map(value => Buffer.byteLength(value, 'utf8')).sort((left, right) => left - right))).slice(0, 24)}`;
  for (let index = 0; index <= 64; index += 1) {
    const marker = `${stem}_${index}`;
    if (!seen.has(marker)) return marker;
  }
  fail();
}

function snapshotReadBody(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value)) fail();
  // Treat Buffer as opaque native bytes, not a caller's property surface. Copy
  // once so shared backing cannot change between interpretation and hashing.
  const bytes = Reflect.apply(typedArrayGetters.byteLength, value, []);
  if (bytes > MAX_RECORD_BYTES) fail();
  const buffer = Reflect.apply(typedArrayGetters.buffer, value, []);
  const offset = Reflect.apply(typedArrayGetters.byteOffset, value, []);
  return Buffer.from(new Uint8Array(buffer, offset, bytes));
}

/** Prove only a local known-identity transport slot. Source URL construction
 * still uses the native request materializer; this check neither normalizes
 * source URLs itself nor makes a general raw-fetch-fidelity claim. */
function provenIdentitySlot(original, probe, identity, marker) {
  return identitySlotChange(original, probe, identity, marker) !== null;
}

/** Evaluates an already acquired read response only. A caller-provided Buffer
 * is deliberately not treated as independent-acquisition evidence. */
export function evaluateSourceReadbackPostcondition(candidate, input = {}) {
  const top = options(input, ['writeRequestProgram', 'readRequestProgram', 'readResponseProgram',
    'writeArguments', 'readArguments', 'readResponseBody']);
  const checked = validateSourceReadbackPostcondition(candidate, {
    writeRequestProgram: top.writeRequestProgram, readRequestProgram: top.readRequestProgram,
    readResponseProgram: top.readResponseProgram,
  });
  const writeArguments = exactArguments(top.writeArguments, validateSourceFetchRequestProgram(top.writeRequestProgram).argumentNames);
  const readArguments = exactArguments(top.readArguments, validateSourceFetchRequestProgram(top.readRequestProgram).argumentNames);
  let writeRequest; let readRequest; let writeProbe; let readProbe;
  try {
    writeRequest = materializeSourceFetchRequestProgram(top.writeRequestProgram, { arguments: writeArguments });
    readRequest = materializeSourceFetchRequestProgram(top.readRequestProgram, { arguments: readArguments });
    const marker = probeMarker([...Object.values(writeArguments), ...Object.values(readArguments)]);
    writeProbe = materializeSourceFetchRequestProgram(top.writeRequestProgram, {
      arguments: { ...writeArguments, [checked.write.identityArgument]: marker },
    });
    readProbe = materializeSourceFetchRequestProgram(top.readRequestProgram, {
      arguments: { ...readArguments, [checked.read.identityArgument]: marker },
    });
    const sameIdentity = writeArguments[checked.write.identityArgument] === readArguments[checked.read.identityArgument];
    if (!sameIdentity || writeRequest.url !== readRequest.url
      || !provenIdentitySlot(writeRequest, writeProbe, writeArguments[checked.write.identityArgument], marker)
      || !provenIdentitySlot(readRequest, readProbe, readArguments[checked.read.identityArgument], marker)) {
      return evaluationRecord(checked, { postconditionMatches: false, evaluationStatus: 'unproved',
        reason: 'identity_slot_unproved', candidateCount: 0, matchCount: 0, response: null });
    }
  } catch { fail(); }
  let response;
  try { response = evaluateSourceJsonResponseProgram(top.readResponseProgram, { body: snapshotReadBody(top.readResponseBody) }); } catch {
    return evaluationRecord(checked, { postconditionMatches: null, evaluationStatus: 'read_unevaluable',
      reason: 'read_response_unevaluable', candidateCount: 0, matchCount: 0, response: null });
  }
  const witnessArguments = { identity_0: writeArguments[checked.write.identityArgument] };
  for (const state of checked.states) witnessArguments[state.name] = writeArguments[state.writeArgument];
  try {
    const observed = evaluateResponseObjectWitness({ witness: checked.witness,
      arguments: witnessArguments, responseBody: response.value });
    return evaluationRecord(checked, { postconditionMatches: true, evaluationStatus: 'matched', reason: null,
      candidateCount: observed.candidateCount, matchCount: observed.matchCount, response,
      matchedPointerSha256: observed.matchedPointerSha256 });
  } catch (error) {
    if (error instanceof ResponseObjectWitnessError && error.code === 'response_object_witness_cardinality_unproved') {
      return evaluationRecord(checked, { postconditionMatches: false, evaluationStatus: 'unproved', reason: 'response_witness_unproved',
        candidateCount: error.diagnostic?.candidateCount ?? 0, matchCount: error.diagnostic?.matchCount ?? 0, response });
    }
    return evaluationRecord(checked, { postconditionMatches: null, evaluationStatus: 'read_unevaluable',
      reason: 'read_response_unevaluable', candidateCount: 0, matchCount: 0, response: null });
  }
}
