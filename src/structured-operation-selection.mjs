import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';

const OPERATION_ID = /^apc-operation:[a-f0-9]{64}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const BINDING_KEYS = ['schema', 'selectedOperationId', 'argumentsSha256', 'executeRead'];
const SOURCE_ACTION_BINDING_KEYS = [
  'schema', 'writeOperationId', 'writeArgumentsSha256', 'readOperationId',
  'readArgumentsSha256', 'acceptedReadStatuses',
];
const digest = value => createHash('sha256').update(canonicalJson(value)).digest('hex');
const EMPTY_ARGUMENTS_SHA256 = digest({});

export class StructuredOperationSelectionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredOperationSelectionError';
    this.code = code;
  }
}

function fail(code, message) { throw new StructuredOperationSelectionError(code, message); }

/** Shallow, descriptor-only admission for API options carrying private handles.
 * This preserves the exact handle identity; it neither reads its methods nor
 * attempts to turn a capability into public/plain data. */
export function snapshotStructuredOperationOptions(value, allowedKeys) {
  const code = 'structured_operation_selection_invalid';
  if (!value || typeof value !== 'object' || types.isProxy(value)
    || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    fail(code, 'structured operation options must be an inert record');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length > allowedKeys.length || keys.some(key => typeof key !== 'string' || !allowedKeys.includes(key))) {
    fail(code, 'structured operation options contain an unknown field');
  }
  const result = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      fail(code, 'structured operation options may not contain accessors or hidden fields');
    }
    Object.defineProperty(result, key, { value: descriptor.value, enumerable: true });
  }
  return Object.freeze(result);
}

function captureArguments(value) {
  const code = 'structured_operation_arguments_invalid';
  if (!value || typeof value !== 'object' || types.isProxy(value)
    || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    fail(code, 'structured arguments must be an inert named-string record');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length > 32 || keys.some(key => typeof key !== 'string' || !ARGUMENT_NAME.test(key))) {
    fail(code, 'structured arguments require at most 32 exact valid names');
  }
  const captured = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true
      || typeof descriptor.value !== 'string' || Buffer.byteLength(descriptor.value, 'utf8') > 4096) {
      fail(code, 'structured arguments require enumerable string data of at most 4096 UTF-8 bytes');
    }
    // Define, do not assign: names such as __proto__ are ordinary exact inputs.
    Object.defineProperty(captured, key, { value: descriptor.value, enumerable: true });
  }
  Object.freeze(captured);
  try { canonicalJson(captured); } catch {
    fail(code, 'structured arguments must have a canonical Unicode representation');
  }
  return captured;
}

function validateMode(selectedOperationId, executeRead) {
  if (selectedOperationId !== null && (typeof selectedOperationId !== 'string' || !OPERATION_ID.test(selectedOperationId))) {
    fail('structured_operation_selection_invalid', 'selectedOperationId must be a current discovered operation token');
  }
  if (typeof executeRead !== 'boolean') {
    fail('structured_operation_selection_invalid', 'executeRead must be an explicit boolean');
  }
  if (executeRead && selectedOperationId === null) {
    fail('structured_operation_required', 'read execution requires an explicitly selected operation');
  }
}

function captureStatusPolicy(value, code) {
  let statuses;
  try {
    statuses = JSON.parse(canonicalJson(value, {
      maxDepth: 2, maxNodes: 64, maxBytes: 1024,
    }));
  } catch {
    fail(code, 'accepted status policy must be bounded inert data');
  }
  if (!Array.isArray(statuses) || statuses.length < 1 || statuses.length > 32
    || statuses.some((status, index) => !Number.isInteger(status) || status < 100 || status > 599
      || index > 0 && statuses[index - 1] >= status)) {
    fail(code, 'accepted status policy must be a canonical explicit HTTP status set');
  }
  return Object.freeze(statuses);
}

/** Immutable invocation data, not execution authority. The caller selects;
 * the existing compiler, signer, current claim and verifier still admit it. */
export function captureStructuredOperationSelection(value = {}) {
  const options = snapshotStructuredOperationOptions(value, ['selectedOperationId', 'arguments', 'executeRead']);
  const { selectedOperationId = null, arguments: supplied = {}, executeRead = false } = options;
  validateMode(selectedOperationId, executeRead);
  const args = captureArguments(supplied);
  if (selectedOperationId === null && Object.keys(args).length !== 0) {
    fail('structured_operation_arguments_invalid', 'discovery without a selected operation requires empty arguments');
  }
  const binding = Object.freeze({
    schema: 'apc-structured-operation-selection.v1', selectedOperationId,
    argumentsSha256: digest(args), executeRead,
  });
  return Object.freeze({
    selectedOperationId, arguments: args, executeRead,
    binding, bindingSha256: digest(binding),
  });
}

/** Canonical caller input for the source-read route. The status policy is part
 * of its durable input commitment; it never upgrades a response to application
 * semantic success or supplies a request URL. */
export function captureStructuredSourceReadOperation(value = {}) {
  const options = snapshotStructuredOperationOptions(value, [
    'selectedOperationId', 'arguments', 'acceptedStatuses',
  ]);
  const selected = captureStructuredOperationSelection({
    selectedOperationId: options.selectedOperationId ?? null,
    arguments: options.arguments ?? {}, executeRead: true,
  });
  const statuses = captureStatusPolicy(options.acceptedStatuses, 'structured_source_read_statuses_invalid');
  const sourceRead = Object.freeze({
    schema: 'apc-authenticated-source-read-operation.v1',
    structuredSelection: selected.binding, acceptedStatuses: statuses,
  });
  return Object.freeze({ ...selected, acceptedStatuses: statuses, sourceRead });
}

/** Capture the caller's two independently selected source-action operations.
 * This is only a private, immutable input commitment: it does not infer a
 * causal relationship between the write and read, lower a request, or grant
 * any execution/approval authority. */
export function captureStructuredSourceActionOperation(value = {}) {
  const options = snapshotStructuredOperationOptions(value, [
    'writeOperationId', 'writeArguments', 'readOperationId', 'readArguments',
    'acceptedReadStatuses',
  ]);
  const write = captureStructuredOperationSelection({
    selectedOperationId: options.writeOperationId ?? null,
    arguments: options.writeArguments ?? {}, executeRead: false,
  });
  const read = captureStructuredSourceReadOperation({
    selectedOperationId: options.readOperationId ?? null,
    arguments: options.readArguments ?? {}, acceptedStatuses: options.acceptedReadStatuses,
  });
  if (write.selectedOperationId === null || write.selectedOperationId === read.selectedOperationId) {
    fail('structured_source_action_selection_invalid',
      'source action requires two distinct explicit operation tokens');
  }
  const binding = Object.freeze({
    schema: 'apc-structured-source-action-selection.v1',
    writeOperationId: write.selectedOperationId,
    writeArgumentsSha256: write.binding.argumentsSha256,
    readOperationId: read.selectedOperationId,
    readArgumentsSha256: read.binding.argumentsSha256,
    acceptedReadStatuses: read.acceptedStatuses,
  });
  return Object.freeze({
    writeOperationId: write.selectedOperationId,
    writeArguments: write.arguments,
    readOperationId: read.selectedOperationId,
    readArguments: read.arguments,
    acceptedReadStatuses: read.acceptedStatuses,
    binding,
    bindingSha256: digest(binding),
  });
}

/** Validate only the non-secret selection commitment at a durable/evidence
 * boundary. This does not recover raw arguments, approve a request, or prove
 * that a token is current for acquired application source. */
export function validateStructuredOperationSelectionBinding(value) {
  const binding = snapshotStructuredOperationOptions(value, BINDING_KEYS);
  if (Object.keys(binding).length !== BINDING_KEYS.length
    || binding.schema !== 'apc-structured-operation-selection.v1'
    || typeof binding.argumentsSha256 !== 'string' || !SHA256.test(binding.argumentsSha256)) {
    fail('structured_operation_selection_invalid', 'structured selection commitment has an invalid fixed shape');
  }
  validateMode(binding.selectedOperationId, binding.executeRead);
  if (binding.selectedOperationId === null && binding.argumentsSha256 !== EMPTY_ARGUMENTS_SHA256) {
    fail('structured_operation_arguments_invalid', 'discovery commitment may not carry nonempty arguments');
  }
  return binding;
}

/** Validate only the public, digest-only two-operation source-action
 * commitment. It deliberately cannot recover either argument record, infer a
 * write/read relationship, or authorize a request. */
export function validateStructuredSourceActionSelectionBinding(value) {
  const binding = snapshotStructuredOperationOptions(value, SOURCE_ACTION_BINDING_KEYS);
  if (Object.keys(binding).length !== SOURCE_ACTION_BINDING_KEYS.length
    || binding.schema !== 'apc-structured-source-action-selection.v1'
    || typeof binding.writeOperationId !== 'string' || !OPERATION_ID.test(binding.writeOperationId)
    || typeof binding.readOperationId !== 'string' || !OPERATION_ID.test(binding.readOperationId)
    || binding.writeOperationId === binding.readOperationId) {
    fail('structured_source_action_selection_invalid',
      'source action selection commitment has an invalid fixed token shape');
  }
  if (typeof binding.writeArgumentsSha256 !== 'string' || !SHA256.test(binding.writeArgumentsSha256)
    || typeof binding.readArgumentsSha256 !== 'string' || !SHA256.test(binding.readArgumentsSha256)) {
    fail('structured_source_action_arguments_invalid',
      'source action selection commitment has an invalid argument digest');
  }
  return Object.freeze({
    schema: binding.schema,
    writeOperationId: binding.writeOperationId,
    writeArgumentsSha256: binding.writeArgumentsSha256,
    readOperationId: binding.readOperationId,
    readArgumentsSha256: binding.readArgumentsSha256,
    acceptedReadStatuses: captureStatusPolicy(
      binding.acceptedReadStatuses,
      'structured_source_action_selection_invalid',
    ),
  });
}
