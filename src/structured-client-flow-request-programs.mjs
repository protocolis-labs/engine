import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationSourceFetchProgram } from './application-source-fetch-program.mjs';
import { validateAuthenticatedClientFlowOperationCatalog } from './client-flow-operation-catalog.mjs';
import { materializeSourceFetchRequestProgram } from './source-fetch-request-program.mjs';
import { callSiteArguments, compileCallSiteRequestProgram } from './application-call-site-request.mjs';
import {
  materializeStructuredClientFlowLifecycleSelection,
  materializeStructuredClientFlowOperationSelection,
} from './structured-client-flow-materialization.mjs';
import { snapshotStructuredOperationOptions } from './structured-operation-selection.mjs';

const ROLES = ['provision', 'readback', 'cleanup'];
const OPTIONS = ['selection', 'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds', 'nowMs'];
// Equality to APC's inferred constructor is not equivalence to a page's runtime invocation.
const translationStatus = bindings => bindings.some(binding => binding.inferenceStatus === 'inferred_from_client_code')
  ? { inferenceStatus: 'inferred_from_client_code', mappedRequestEquivalent: true }
  : { selectedInvocationEquivalent: true };
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const digest = (domain, value) => createHash('sha256').update(`${domain}\0${encode(value)}`).digest('hex');

export class StructuredClientFlowRequestProgramError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredClientFlowRequestProgramError';
    this.code = code;
  }
}

function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

function compileSelectedProgram(checked, binding, sourceRequest, args) {
  const callSite = checked.forgeInput.body.payload.result.operations.find(item => item.id === binding.rawOperationId);
  if (callSite?.clientCall) {
    const program = compileCallSiteRequestProgram({ operation: callSite, runtimeBaseUrl: sourceRequest.urlResolution.baseUrl });
    const request = materializeSourceFetchRequestProgram(program, { arguments: callSiteArguments(callSite, args) });
    if (encode(request) !== encode(sourceRequest)) {
      throw new StructuredClientFlowRequestProgramError('structured_source_program_translation_mismatch', 'generated request differs from current call-site construction');
    }
    return program;
  }
  const artifacts = checked.forgeInput.body.payload.artifacts.map(({ url, source, bodySha256 }) => ({
    url, source, bodySha256,
  }));
  const operation = checked.forgeInput.body.payload.result.operations
    .find(item => item.id === binding.rawOperationId);
  const program = compileApplicationSourceFetchProgram({
    operation, artifacts, runtimeBaseUrl: sourceRequest.urlResolution.baseUrl,
  });
  const request = materializeSourceFetchRequestProgram(program, {
    arguments: Object.fromEntries(program.argumentNames.map(name => [name, args[name]])),
  });
  if (encode(request) !== encode(sourceRequest)) {
    throw new StructuredClientFlowRequestProgramError(
      'structured_source_program_translation_mismatch',
      'generated request differs from current source construction',
    );
  }
  return program;
}

/** Current-source compiler boundary. The generated programs retain no argument
 * values and need no source parser at evaluation time. This record binds the
 * current invocation only; it is neither a capability nor authority to run it. */
export function compileStructuredClientFlowRequestPrograms(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const materialization = materializeStructuredClientFlowLifecycleSelection(options);
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog, {
    forgeInput: options.forgeInput, trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  // The preceding admission proved inert arguments and exact current bindings.
  // Snapshot values again before they enter the independent generated runtime.
  const args = clone(options.arguments ?? {});
  const programs = {};
  const roles = {};
  for (const role of ROLES) {
    const binding = materialization.record.roles[role];
    const program = compileSelectedProgram(checked, binding, materialization.requests[role], args);
    programs[role] = program;
    roles[role] = { ...clone(binding), programSha256: program.programSha256 };
  }
  const core = {
    schema: 'apc-structured-client-flow-request-programs.v1',
    selectionSha256: materialization.record.selectionSha256,
    argumentsSha256: materialization.record.argumentsSha256,
    source: clone(materialization.record.source),
    materializationSha256: materialization.record.materializationSha256,
    roles,
    ...translationStatus(Object.values(materialization.record.roles)),
    translationScope: 'bounded-source-fetch-expression-algebra',
    targetRequests: 0,
    authority: clone(materialization.record.authority),
  };
  return freeze({
    record: { ...core, recordSha256: digest('APC-STRUCTURED-SOURCE-REQUEST-PROGRAMS-V1', core) },
    programs,
  });
}

/** Fresh source/provenance join, not a digest-only validator. */
export function validateStructuredClientFlowRequestPrograms(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    throw new StructuredClientFlowRequestProgramError(
      'structured_source_program_invalid', 'source program bundle is not inert canonical data',
    );
  }
  const expected = compileStructuredClientFlowRequestPrograms(input);
  if (encode(actual) !== encode(expected)) {
    throw new StructuredClientFlowRequestProgramError(
      'structured_source_program_detached', 'source program bundle differs from current source and selection',
    );
  }
  return expected;
}

/** Single-operation counterpart using the same source/transport proof and
 * generated request constructor, without manufacturing lifecycle roles. */
export function compileStructuredClientFlowOperationRequestProgram(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const materialization = materializeStructuredClientFlowOperationSelection(options);
  const checked = validateAuthenticatedClientFlowOperationCatalog(options.operationCatalog, {
    forgeInput: options.forgeInput, trustedKeyIds: options.trustedKeyIds, nowMs: options.nowMs,
  });
  const binding = materialization.record.operation;
  const program = compileSelectedProgram(checked, binding, materialization.request, clone(options.arguments ?? {}));
  const core = {
    schema: 'apc-structured-client-flow-operation-request-program.v1',
    selectionSha256: materialization.record.selectionSha256,
    argumentsSha256: materialization.record.argumentsSha256,
    source: clone(materialization.record.source),
    materializationSha256: materialization.record.materializationSha256,
    operation: { ...clone(binding), programSha256: program.programSha256 },
    ...translationStatus([binding]),
    translationScope: 'bounded-source-fetch-expression-algebra',
    targetRequests: 0,
    authority: clone(materialization.record.authority),
  };
  return freeze({
    record: { ...core, recordSha256: digest('APC-STRUCTURED-SOURCE-OPERATION-REQUEST-PROGRAM-V1', core) },
    program,
  });
}

export function validateStructuredClientFlowOperationRequestProgram(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    throw new StructuredClientFlowRequestProgramError(
      'structured_source_program_invalid', 'source program is not inert canonical data',
    );
  }
  const expected = compileStructuredClientFlowOperationRequestProgram(input);
  if (encode(actual) !== encode(expected)) {
    throw new StructuredClientFlowRequestProgramError(
      'structured_source_program_detached', 'source program differs from current source and selected operation',
    );
  }
  return expected;
}
