import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileStructuredClientFlowOperationSelection } from './client-flow-operation-catalog.mjs';
import { compileStructuredClientFlowOperationRequestProgram } from './structured-client-flow-request-programs.mjs';
import { compileStructuredClientFlowOperationResponseProgram } from './structured-client-flow-response-program.mjs';
import {
  compileSourceReadbackPostcondition,
  evaluateSourceReadbackPostcondition,
} from './source-readback-postcondition.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const OPTIONS = ['forgeInput', 'operationCatalog', 'writeOperationId', 'readOperationId',
  'writeArguments', 'readArguments', 'trustedKeyIds', 'nowMs'];
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const digest = (domain, value) => createHash('sha256').update(`${domain}\0${encode(value)}`).digest('hex');

export class StructuredSourceReadbackPostconditionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredSourceReadbackPostconditionError';
    this.code = code;
  }
}
function fail(code, message) { throw new StructuredSourceReadbackPostconditionError(code, message); }
function inertOptions(input, keys) {
  try { return snapshotStructuredOperationOptions(input, keys); } catch {
    fail('structured_source_postcondition_input_invalid', 'postcondition options are not bounded inert data');
  }
}
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

function captured(input) {
  const top = inertOptions(input, OPTIONS);
  // This compiler accepts a caller-selected pair, not a task or a next-action
  // chooser. Capture all inert values before deriving either selection.
  try { return clone({ ...top, nowMs: top.nowMs ?? Date.now() }); } catch {
    fail('structured_source_postcondition_input_invalid', 'postcondition source input is not bounded inert data');
  }
}

function compileExpected(options) {
  if (options.writeOperationId === options.readOperationId) {
    fail('structured_source_postcondition_selection_invalid', 'postcondition requires two distinct selected operations');
  }
  const common = { forgeInput: options.forgeInput, operationCatalog: options.operationCatalog,
    trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs };
  const selected = (id, args) => {
    const input = { ...common, selectedOperationId: id, arguments: args ?? {} };
    const selection = compileStructuredClientFlowOperationSelection(input);
    return { ...common, selection, arguments: args ?? {} };
  };
  const writeOptions = selected(options.writeOperationId, options.writeArguments);
  const readOptions = selected(options.readOperationId, options.readArguments);
  const write = compileStructuredClientFlowOperationRequestProgram(writeOptions);
  const read = compileStructuredClientFlowOperationRequestProgram(readOptions);
  const response = compileStructuredClientFlowOperationResponseProgram(readOptions);
  if (encode(write.record.source) !== encode(read.record.source)
    || encode(read.record.source) !== encode(response.record.source)
    || response.record.requestProgramRecordSha256 !== read.record.recordSha256) {
    fail('structured_source_postcondition_source_detached', 'postcondition source or request records do not share one captured admission');
  }
  const candidate = compileSourceReadbackPostcondition({
    writeRequestProgram: write.program, readRequestProgram: read.program,
    readResponseProgram: response.program,
  });
  const core = {
    schema: 'apc-structured-source-readback-postcondition.v1', status: 'candidate_only',
    source: write.record.source,
    writeOperation: write.record.operation, readOperation: read.record.operation,
    writeSelectionSha256: write.record.selectionSha256,
    readSelectionSha256: read.record.selectionSha256,
    writeArgumentsSha256: write.record.argumentsSha256,
    readArgumentsSha256: read.record.argumentsSha256,
    writeRequestProgramRecordSha256: write.record.recordSha256,
    readRequestProgramRecordSha256: read.record.recordSha256,
    readResponseProgramRecordSha256: response.record.recordSha256,
    candidateSha256: candidate.candidateSha256,
    writeDispatchAdmissible: false,
    authority: { dispatchAuthority: false, verificationAuthority: false, warmInstallationAuthority: false },
  };
  return freeze({
    record: { ...core, recordSha256: digest('APC-STRUCTURED-SOURCE-READBACK-POSTCONDITION-V1', core) },
    candidate,
    programs: { writeRequestProgram: write.program, readRequestProgram: read.program,
      readResponseProgram: response.program },
  });
}

/** Fresh signed-source binding for a request-derived relation candidate. This
 * is not a dispatcher or a semantic verifier admission. Field-name matching
 * derives an explicit hypothesis; it does not prove a write/read relationship. */
export function compileStructuredSourceReadbackPostcondition(input = {}) {
  return compileExpected(captured(input));
}

export function validateStructuredSourceReadbackPostcondition(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_source_postcondition_bundle_invalid', 'postcondition bundle is not bounded inert data');
  }
  const expected = compileExpected(captured(input));
  if (encode(actual) !== encode(expected)) {
    fail('structured_source_postcondition_bundle_detached', 'postcondition bundle differs from current selected source');
  }
  return expected;
}

/** Evaluate bytes only as a hypothesis test. An arbitrary Buffer is not proof
 * of independent acquisition, temporal freshness, account or resource custody.
 * Production write admission must establish those outside this pure layer. */
export function evaluateStructuredSourceReadbackPostcondition(value, input = {}) {
  const top = inertOptions(input, [...OPTIONS, 'readResponseBody']);
  const { readResponseBody, ...source } = top;
  const options = captured(source);
  const current = validateStructuredSourceReadbackPostcondition(value, options);
  const observation = evaluateSourceReadbackPostcondition(current.candidate, {
    ...current.programs, writeArguments: options.writeArguments ?? {},
    readArguments: options.readArguments ?? {}, readResponseBody,
  });
  return freeze({ ...observation, recordSha256: current.record.recordSha256,
    capturedSourceRevalidated: true, independentlyAcquired: false,
    writeDispatchAdmissible: false });
}
