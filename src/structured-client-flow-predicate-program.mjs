import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationSourceReadPredicate } from './application-source-read-predicate.mjs';
import { validateAuthenticatedClientFlowOperationCatalog } from './client-flow-operation-catalog.mjs';
import { validateAuthenticatedDeploymentWitness } from './authenticated-deployment-witness.mjs';
import { compileStructuredClientFlowOperationRequestProgram } from './structured-client-flow-request-programs.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const OPTIONS = ['selection', 'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds', 'nowMs'];
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const digest = value => createHash('sha256')
  .update(`APC-STRUCTURED-CLIENT-FLOW-OPERATION-PREDICATE-PROGRAM-V1\0${encode(value)}`).digest('hex');

export class StructuredClientFlowPredicateProgramError extends Error {
  constructor(code, message) { super(message); this.name = 'StructuredClientFlowPredicateProgramError'; this.code = code; }
}
function fail(code, message) { throw new StructuredClientFlowPredicateProgramError(code, message); }
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

/** Rebuild a Boolean return from the exact selected, currently signed source.
 * This source declaration is an interpretation contract, not evidence that a
 * preceding write caused the observed state (or authority to perform a write). */
export function compileStructuredClientFlowOperationPredicateProgram(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const request = compileStructuredClientFlowOperationRequestProgram(options);
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog, {
    forgeInput: options.forgeInput, trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(checked.forgeInput.body.provenance.witness, {
    trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const binding = request.record.operation;
  const operations = checked.forgeInput.body.payload.result.operations
    .filter(operation => operation.id === binding.rawOperationId);
  if (operations.length !== 1 || operations[0].method !== 'GET' || operations[0].effectClass !== 'read') {
    fail('structured_source_predicate_operation_invalid', 'predicate requires one exact selected source GET');
  }
  const program = compileApplicationSourceReadPredicate({
    operation: operations[0],
    artifacts: checked.forgeInput.body.payload.artifacts.map(({ url, source, bodySha256 }) => ({ url, source, bodySha256 })),
    runtimeBaseUrl: witness.statement.predicate.authenticatedEntry.url,
  });
  if (program.operationId !== binding.rawOperationId
    || program.requestProgramSha256 !== request.program.programSha256) {
    fail('structured_source_predicate_program_detached', 'predicate differs from the selected source request');
  }
  const core = {
    schema: 'apc-structured-client-flow-operation-predicate-program.v1',
    selectionSha256: request.record.selectionSha256,
    argumentsSha256: request.record.argumentsSha256,
    source: clone(request.record.source),
    operation: clone(binding),
    requestProgramRecordSha256: request.record.recordSha256,
    predicateProgramSha256: program.programSha256,
    verificationScope: 'source_declared_boolean_on_read_response',
    authority: { dispatchAuthority: false, verificationAuthority: false, warmInstallationAuthority: false },
  };
  return freeze({ record: { ...core, recordSha256: digest(core) }, program });
}

/** Full current-source join; a caller-rehashed program is not a substitute. */
export function validateStructuredClientFlowOperationPredicateProgram(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_source_predicate_program_invalid', 'predicate bundle must be inert canonical data');
  }
  const expected = compileStructuredClientFlowOperationPredicateProgram(input);
  if (encode(actual) !== encode(expected)) {
    fail('structured_source_predicate_program_detached', 'predicate differs from current source, selection or arguments');
  }
  return expected;
}
