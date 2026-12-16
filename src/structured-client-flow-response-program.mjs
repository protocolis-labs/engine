import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileApplicationSourceJsonResponseProgram,
} from './application-source-json-response.mjs';
import { validateAuthenticatedClientFlowOperationCatalog } from './client-flow-operation-catalog.mjs';
import { validateAuthenticatedDeploymentWitness } from './authenticated-deployment-witness.mjs';
import {
  compileStructuredClientFlowOperationRequestProgram,
} from './structured-client-flow-request-programs.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const OPTIONS = ['selection', 'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds', 'nowMs'];
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const digest = (domain, value) => createHash('sha256')
  .update(`${domain}\0${encode(value)}`).digest('hex');

export class StructuredClientFlowResponseProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredClientFlowResponseProgramError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new StructuredClientFlowResponseProgramError(code, message);
}

function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

function authority() {
  return {
    dispatchAuthority: false,
    verificationAuthority: false,
    warmInstallationAuthority: false,
  };
}

function compileExpected(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const requestProgram = compileStructuredClientFlowOperationRequestProgram(options);
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog, {
    forgeInput: options.forgeInput,
    trustedKeyIds: options.trustedKeyIds,
    nowMs: options.nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(
    checked.forgeInput.body.provenance.witness,
    { trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs },
  );
  const binding = requestProgram.record.operation;
  const operations = checked.forgeInput.body.payload.result.operations
    .filter(operation => operation.id === binding.rawOperationId);
  if (operations.length !== 1) {
    fail('structured_source_response_operation_detached',
      'response program requires one exact raw operation from the current forge');
  }
  const artifacts = checked.forgeInput.body.payload.artifacts.map(({ url, source, bodySha256 }) => ({
    url, source, bodySha256,
  }));
  const responseProgram = compileApplicationSourceJsonResponseProgram({
    operation: operations[0],
    artifacts,
    runtimeBaseUrl: witness.statement.predicate.authenticatedEntry.url,
  });
  if (responseProgram.operationId !== binding.rawOperationId
    || responseProgram.requestProgramSha256 !== requestProgram.program.programSha256
    || typeof responseProgram.programSha256 !== 'string'
    || !/^[a-f0-9]{64}$/u.test(responseProgram.programSha256)) {
    fail('structured_source_response_program_invalid',
      'current source response program is invalid or detached');
  }
  const core = {
    schema: 'apc-structured-client-flow-operation-response-program.v1',
    selectionSha256: requestProgram.record.selectionSha256,
    argumentsSha256: requestProgram.record.argumentsSha256,
    source: clone(requestProgram.record.source),
    operation: clone(requestProgram.record.operation),
    requestProgramRecordSha256: requestProgram.record.recordSha256,
    responseProgramSha256: responseProgram.programSha256,
    authority: authority(),
  };
  return freeze({
    record: {
      ...core,
      recordSha256: digest('APC-STRUCTURED-CLIENT-FLOW-OPERATION-RESPONSE-PROGRAM-V1', core),
    },
    program: responseProgram,
  });
}

/** Compile an inert response parser from the exact currently signed source
 * operation. It is neither a dispatcher nor a response-verification grant. */
export function compileStructuredClientFlowOperationResponseProgram(input = {}) {
  return compileExpected(input);
}

/** Freshly rebuild from selection, current forge/catalog and arguments.
 * Re-digesting an old response program never substitutes for source admission. */
export function validateStructuredClientFlowOperationResponseProgram(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_source_response_program_invalid',
      'response program bundle is not inert canonical data');
  }
  const expected = compileExpected(input);
  if (encode(actual) !== encode(expected)) {
    fail('structured_source_response_program_detached',
      'response program differs from current selected source and request program');
  }
  return expected;
}
