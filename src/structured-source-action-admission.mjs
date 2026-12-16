import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileStructuredClientFlowOperationSelection,
  validateAuthenticatedClientFlowOperationCatalog,
} from './client-flow-operation-catalog.mjs';
import { validateAuthenticatedDeploymentWitness } from './authenticated-deployment-witness.mjs';
import {
  materializeStructuredClientFlowOperationSelection,
} from './structured-client-flow-materialization.mjs';
import {
  compileStructuredClientFlowOperationRequestProgram,
} from './structured-client-flow-request-programs.mjs';
import {
  compileStructuredClientFlowOperationPredicateProgram,
} from './structured-client-flow-predicate-program.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';
import { compileDeclaredReadPredicate } from './declared-read-predicate.mjs';

const OPTIONS = [
  'forgeInput', 'operationCatalog', 'writeOperationId', 'writeArguments',
  'readOperationId', 'readArguments', 'trustedKeyIds', 'nowMs', 'declaredPredicate',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const same = (left, right) => encode(left) === encode(right);
const digest = (domain, value) => sha256(`${domain}\0${encode(value)}`);

export class StructuredSourceActionAdmissionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredSourceActionAdmissionError';
    this.code = code;
  }
}
function fail(code, message) { throw new StructuredSourceActionAdmissionError(code, message); }
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}
function authority() {
  return {
    dispatchAuthority: false, capabilityAuthority: false, verificationAuthority: false,
    warmInstallationAuthority: false, lifecycleAuthority: false, approvalAuthority: false,
    retryAuthority: false,
  };
}

function sourceRecord(selectionSource, witness) {
  return {
    schema: 'apc-structured-source-action-admission-source.v1',
    ...clone(selectionSource),
    authenticatedEntryUrl: witness.statement.predicate.authenticatedEntry.url,
  };
}

function exactRaw(checked, binding, role) {
  const operations = checked.forgeInput.body.payload.result.operations
    .filter(operation => operation.id === binding.rawOperationId);
  if (operations.length !== 1) {
    fail('structured_source_action_operation_detached', `${role} operation is not exact-one in current source`);
  }
  return operations[0];
}

function requestFor(operation, materialized, role) {
  const request = materialized.request;
  if (request.method !== operation.method || typeof request.url !== 'string'
    || !request.headers || typeof request.headers !== 'object'
    || typeof request.bodySha256 !== 'string' || !Number.isSafeInteger(request.bodyBytes)
    || request.bodyBytes < 0) {
    fail('structured_source_action_request_invalid', `${role} source request is invalid`);
  }
  const fact = {
    nodeId: operation.id, method: request.method, url: request.url, headers: request.headers,
    bodySha256: request.bodySha256, bodyBytes: request.bodyBytes,
  };
  return freeze({
    operationId: operation.id, method: request.method, url: request.url, headers: clone(request.headers),
    body: request.body, bodySha256: request.bodySha256, bodyBytes: request.bodyBytes,
    requestDigest: sha256(canonicalJson(fact)),
  });
}

function operationRecord({ selection, requestProgram, materialized, request, predicateProgram = null }) {
  const result = {
    operationId: selection.operation.operationId,
    rawOperationId: selection.operation.rawOperationId,
    selectionSha256: selection.selectionSha256,
    argumentsSha256: selection.argumentsSha256,
    requestProgramRecordSha256: requestProgram.record.recordSha256,
    requestProgramSha256: requestProgram.program.programSha256,
    materializationSha256: materialized.record.materializationSha256,
    requestDigest: request.requestDigest,
  };
  if (predicateProgram) {
    result.predicateProgramRecordSha256 = predicateProgram.record.recordSha256;
    result.predicateProgramSha256 = predicateProgram.program.programSha256;
  }
  return result;
}

function compileSide({ role, operationId, argumentsValue, options, checked, requirePredicate }) {
  const selection = compileStructuredClientFlowOperationSelection({
    forgeInput: options.forgeInput, operationCatalog: options.operationCatalog,
    selectedOperationId: operationId, arguments: argumentsValue,
    trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const input = {
    selection, forgeInput: options.forgeInput, operationCatalog: options.operationCatalog,
    arguments: argumentsValue, trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  };
  const materialized = materializeStructuredClientFlowOperationSelection(input);
  const requestProgram = compileStructuredClientFlowOperationRequestProgram(input);
  const raw = exactRaw(checked, selection.operation, role);
  const request = requestFor(raw, materialized, role);
  if (requestProgram.record.selectionSha256 !== selection.selectionSha256
    || requestProgram.record.argumentsSha256 !== selection.argumentsSha256
    || materialized.record.selectionSha256 !== selection.selectionSha256
    || materialized.record.argumentsSha256 !== selection.argumentsSha256
    || requestProgram.record.operation.rawOperationId !== raw.id
    || materialized.record.operation.rawOperationId !== raw.id) {
    fail('structured_source_action_join_invalid', `${role} generated source products are detached`);
  }
  const predicateProgram = requirePredicate ? compileStructuredClientFlowOperationPredicateProgram(input) : null;
  if (predicateProgram && (predicateProgram.record.selectionSha256 !== selection.selectionSha256
    || predicateProgram.record.argumentsSha256 !== selection.argumentsSha256
    || predicateProgram.record.operation.rawOperationId !== raw.id
    || predicateProgram.program.requestProgramSha256 !== requestProgram.program.programSha256)) {
    fail('structured_source_action_join_invalid', 'read predicate differs from exact read source program');
  }
  return { selection, materialized, requestProgram, request, ...(predicateProgram ? { predicateProgram } : {}), raw };
}

function compileExpected(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog, {
    forgeInput: options.forgeInput, trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(checked.forgeInput.body.provenance.witness, {
    trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const write = compileSide({
    role: 'write', operationId: options.writeOperationId, argumentsValue: options.writeArguments,
    options, checked, requirePredicate: false,
  });
  // REQUEST33: on the pair route the predicate is declared ([C002]); real code declares none.
  const declared = options.declaredPredicate ?? null;
  const read = compileSide({
    role: 'read', operationId: options.readOperationId, argumentsValue: options.readArguments,
    options, checked, requirePredicate: declared === null,
  });
  if (declared !== null) read.predicateProgram = compileDeclaredReadPredicate({ clauses: declared, read });
  const proofs = declared === null ? [['native-fetch', 'browser-fetch']] : [['native-fetch', 'browser-fetch'], ['client-call', 'client-call']];
  const admitted = raw => proofs.some(([kind, transport]) => raw.destinationProof?.kind === kind && raw.destinationProof?.transport === transport);
  if (!same(write.selection.source, read.selection.source)) {
    fail('structured_source_action_source_mismatch', 'write and read must bind one exact current catalog source');
  }
  if (write.raw.effectClass !== 'mutation' || write.selection.operation.effectClass !== 'mutation'
    || ['GET', 'HEAD'].includes(write.raw.method) || ['GET', 'HEAD'].includes(write.request.method)
    || !admitted(write.raw)) {
    fail('structured_source_action_write_invalid', 'write must be one exact source-native non-read mutation');
  }
  if (read.raw.effectClass !== 'read' || read.selection.operation.effectClass !== 'read'
    || read.raw.method !== 'GET' || read.request.method !== 'GET'
    || !admitted(read.raw)
    || read.request.body !== null || read.request.bodyBytes !== 0) {
    fail('structured_source_action_read_invalid', 'read must be one exact bodyless source GET');
  }
  const source = sourceRecord(write.selection.source, witness);
  const core = {
    schema: 'apc-structured-source-action-admission.v1',
    source,
    write: operationRecord(write),
    read: operationRecord(read),
    authority: authority(),
    targetRequests: 0,
    effectCausalityProved: false,
    uniqueCreationProved: false,
    semanticOutcomeProved: false,
  };
  return freeze({
    record: { ...core, recordSha256: digest('APC-STRUCTURED-SOURCE-ACTION-ADMISSION-V1', core) },
    write: freeze({
      selection: write.selection, requestProgram: write.requestProgram,
      materialized: write.materialized, request: write.request,
    }),
    read: freeze({
      selection: read.selection, requestProgram: read.requestProgram,
      predicateProgram: read.predicateProgram, materialized: read.materialized, request: read.request,
    }),
  });
}

/** Pure current-source admission for one explicitly selected write and one
 * explicitly selected source-predicate read. It never sends either request,
 * supplies a URL/schema/callback, or claims their relationship proves an effect. */
export function compileStructuredSourceActionAdmission(input = {}) {
  return compileExpected(input);
}

/** Rebuild the complete two-operation admission from current signed source;
 * neither a self-digest nor a retained request can replace that revalidation. */
export function validateStructuredSourceActionAdmission(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_source_action_admission_invalid', 'source action admission is not bounded inert canonical data');
  }
  const expected = compileExpected(input);
  if (!same(actual, expected)) {
    fail('structured_source_action_admission_detached', 'source action admission differs from current source or selected arguments');
  }
  return expected;
}
