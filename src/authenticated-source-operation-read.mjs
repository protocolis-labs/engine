import { canonicalJson } from './canonical-json.mjs';
import {
  captureStructuredSourceReadOperation,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import { captureAuthenticatedDeploymentSession } from './authenticated-deployment-session-capture.mjs';
import { compileAuthenticatedDeploymentForgeInput } from './authenticated-deployment-forge-input.mjs';
import {
  compileClientFlowAdapterPromotionProposal,
  replayClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import { compileStructuredClientFlowOperationSelection } from './client-flow-operation-catalog.mjs';
import { compileStructuredClientFlowOperationRequestProgram } from './structured-client-flow-request-programs.mjs';
import {
  compileStructuredClientFlowOperationResponseProgram,
  validateStructuredClientFlowOperationResponseProgram,
} from './structured-client-flow-response-program.mjs';
import { evaluateSourceJsonResponseProgram } from './source-json-response-program.mjs';
import { executeStructuredClientFlowOperationSourceRead } from './structured-source-fetch-read.mjs';
import { createVerifiedReadExecutionPort } from './verified-read-engine.mjs';
import { bindAuthenticatedMediatedSourceReadSession } from './web-auth.mjs';

const OPTIONS = [
  'session', 'signer', 'readEngine', 'selectedOperationId', 'arguments',
  'acceptedStatuses', 'publicArtifactClientFactory',
];
const FAILURE_CAUSES = new WeakMap();

// Internal provenance only: original exception text never becomes a property
// of the public, redacted error. Callers cannot manufacture this association.
export function authenticatedSourceReadFailureCause(error) {
  return FAILURE_CAUSES.get(error) ?? null;
}
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 32 * 1024 * 1024,
});

async function auditResponseBytes(port, bytes) {
  // The response envelope is base64, which cannot stand in for an authority
  // check on its contents. Cover common byte/text views independently of an
  // untrusted Content-Type. This is bounded reflection detection, not proof
  // against arbitrary encryption, compression or application-specific coding.
  await port.assertNoTransportAuthorityInPublicValue(bytes.toString('utf8'));
  await port.assertNoTransportAuthorityInPublicValue(bytes.toString('latin1'));
  // JSON escape sequences are decoded before a typed source return is made
  // available. Audit the entire decoded JSON, not only its selected fields.
  // Non-JSON byte observations remain supported; an audit failure is not a
  // parse failure and must never be swallowed by that compatibility path.
  let decodedJson;
  let isJson = false;
  try {
    decodedJson = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    isJson = true;
  } catch { /* The byte observation need not be JSON. */ }
  if (isJson) {
    // JSON.parse accepts -0, non-finite numeric syntax and escaped lone
    // surrogates, while the durable canonical wire format deliberately does
    // not. Audit decoded keys and string leaves directly, without forcing
    // otherwise valid raw responses through that narrower format. The input
    // is native parsed data from the already bounded response, never caller
    // objects; iterative traversal avoids a recursion overflow on nested JSON.
    const strings = [];
    const pending = [decodedJson];
    while (pending.length) {
      const value = pending.pop();
      if (typeof value === 'string') strings.push(value);
      else if (value && typeof value === 'object') {
        for (const key of Object.keys(value)) {
          if (!Array.isArray(value)) strings.push(key);
          pending.push(value[key]);
        }
      }
    }
    await port.assertNoTransportAuthorityInPublicValue(strings.join('\n'));
  }
  for (const offset of [0, 1]) {
    const length = bytes.length - offset;
    if (length < 2) continue;
    const view = bytes.subarray(offset, offset + length - length % 2);
    await port.assertNoTransportAuthorityInPublicValue(view.toString('utf16le'));
    const swapped = Buffer.from(view);
    try {
      swapped.swap16();
      await port.assertNoTransportAuthorityInPublicValue(swapped.toString('utf16le'));
    } finally {
      swapped.fill(0);
    }
  }
}

export class AuthenticatedSourceOperationReadError extends Error {
  constructor(code, stage, { dispatched = false, attemptId = null } = {}) {
    super(`authenticated source read failed during ${stage}`);
    this.name = 'AuthenticatedSourceOperationReadError';
    this.code = code;
    this.dispatched = dispatched;
    this.automaticReplay = false;
    if (attemptId !== null) this.attemptId = attemptId;
  }
}

/** Source-owned session integration. Runtime handles and an optional internal
 * public-artifact client factory are not caller IPC input. The normal source
 * capture and forge build remain inside APC; no source/route/proof is accepted
 * from the calling agent. Returned body data belongs only in the private result
 * spool, never the public operation status or authority journal. */
export async function executeAuthenticatedSourceOperationRead(input = {}) {
  let stage = 'input';
  let dispatched = false;
  let attemptId = null;
  try {
    const top = snapshotStructuredOperationOptions(input, OPTIONS);
    const selected = captureStructuredSourceReadOperation({
      selectedOperationId: top.selectedOperationId,
      arguments: top.arguments ?? {}, acceptedStatuses: top.acceptedStatuses,
    });
    const { session, signer, readEngine } = top;
    const port = bindAuthenticatedMediatedSourceReadSession(session);
    const executionPort = createVerifiedReadExecutionPort(readEngine);
    if (!signer || executionPort.signerKeyId !== signer.keyId) {
      throw new AuthenticatedSourceOperationReadError('structured_source_read_runtime_invalid', stage);
    }
    if (top.publicArtifactClientFactory !== undefined && typeof top.publicArtifactClientFactory !== 'function') {
      throw new AuthenticatedSourceOperationReadError('authenticated_source_read_client_invalid', stage);
    }
    const trustedKeyIds = Object.freeze([signer.keyId]);
    await port.assertNoTransportAuthorityInPublicValue(encode(selected));
    stage = 'source_capture';
    const capture = await captureAuthenticatedDeploymentSession({
      session, entryUrl: session.entryUrl, signer,
      selectedOperationId: selected.selectedOperationId,
      arguments: selected.arguments, executeRead: false,
      ...(top.publicArtifactClientFactory ? { publicArtifactClientFactory: top.publicArtifactClientFactory } : {}),
    });
    port.assertLive();
    stage = 'source_admission';
    const current = capture.compilerEvidence;
    const replay = replayClientFlowAdapterCandidate({
      candidate: current.candidate, artifacts: current.artifacts,
      result: current.result, seed: current.seed,
    });
    const proposal = compileClientFlowAdapterPromotionProposal({ candidate: current.candidate, replay });
    const forgeInput = compileAuthenticatedDeploymentForgeInput({
      witness: capture.witness, revalidationReceipt: capture.revalidationReceipt,
      artifacts: current.artifacts, result: current.result, seed: current.seed,
      candidate: current.candidate, proposal, signer,
    });
    const source = {
      forgeInput, operationCatalog: capture.operationCatalog,
      arguments: selected.arguments, trustedKeyIds,
    };
    const selection = compileStructuredClientFlowOperationSelection({
      ...source, selectedOperationId: selected.selectedOperationId,
    });
    const programOptions = { ...source, selection };
    const requestProgram = compileStructuredClientFlowOperationRequestProgram(programOptions);
    let responseProgram = null;
    try {
      responseProgram = compileStructuredClientFlowOperationResponseProgram(programOptions);
    } catch (error) {
      // An unmodeled source return does not invalidate an independently proved
      // byte-level GET. This is no source/authority fallback: the exact read
      // admission below still validates its own complete request and custody.
      if (error?.code !== 'source_json_response_shape_unsupported') throw error;
    }
    stage = 'journaled_read';
    // Once the exact-read path starts, only its durable attempt/receipt can
    // establish dispatch certainty. Never infer no-send from a thrown error.
    dispatched = null;
    const result = await executeStructuredClientFlowOperationSourceRead({
      ...programOptions, requestProgram, acceptedStatuses: selected.acceptedStatuses,
      session, signer, readEngine,
    });
    dispatched = true;
    attemptId = result.receipt.journalAttemptId;
    stage = 'private_result';
    let sourceResult = {
      schema: 'apc-source-return-observation.v1', status: 'not_interpreted',
      reasonCode: 'source_return_shape_unsupported', semanticOutcomeProved: false,
    };
    if (responseProgram) {
      const currentResponseProgram = validateStructuredClientFlowOperationResponseProgram(responseProgram, {
        ...programOptions, nowMs: Date.now(),
      });
      try {
        const interpreted = evaluateSourceJsonResponseProgram(currentResponseProgram.program, { body: result.response.body });
        try { encode(interpreted.value); } catch (error) {
          if (!['canonical_negative_zero', 'canonical_unicode_invalid'].includes(error?.code)) throw error;
          throw new AuthenticatedSourceOperationReadError('source_json_response_wire_value_unsupported', stage);
        }
        sourceResult = {
          schema: 'apc-source-return-observation.v1', status: interpreted.status,
          value: interpreted.value, programSha256: interpreted.programSha256,
          recordSha256: currentResponseProgram.record.recordSha256,
          responseBodySha256: interpreted.responseBodySha256,
          capturedSourceRevalidated: true, sourceRefetchedAfterResponse: false,
          semanticOutcomeProved: false,
        };
      } catch (error) {
        // Invalid JSON or a missing path means the source return could not be
        // interpreted; it never promotes HTTP observation to semantic success.
        if (!['source_json_response_program_json_invalid', 'source_json_response_program_body_invalid',
          'source_json_response_program_path_invalid', 'source_json_response_program_path_missing',
          'source_json_response_wire_value_unsupported'].includes(error?.code)) throw error;
        sourceResult = { ...sourceResult, reasonCode: error.code,
          programSha256: currentResponseProgram.program.programSha256 };
      }
    }
    const privateResult = {
      schema: 'apc-authenticated-source-operation-read.v1', status: 'observed_response',
      operationId: selected.selectedOperationId, dispatched: true, automaticReplay: false,
      freshSourceAcquiredBeforeRead: true,
      receipt: result.receipt,
      sourceResult,
      response: {
        status: result.response.status, headers: result.response.headers,
        headersAreComplete: false, bodyEncoding: 'base64',
        bodyBase64: result.response.body.toString('base64'),
        bodySha256: result.response.bodySha256, decodedBytes: result.response.decodedBytes,
      },
    };
    await auditResponseBytes(port, result.response.body);
    await port.assertNoTransportAuthorityInPublicValue(encode(privateResult));
    return privateResult;
  } catch (error) {
    const code = typeof error?.code === 'string' && /^[a-z0-9_]{1,128}$/u.test(error.code)
      ? error.code : 'authenticated_source_read_failed';
    const candidateAttemptId = error?.attemptId ?? attemptId;
    const boundedAttemptId = typeof candidateAttemptId === 'string'
      && /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu.test(candidateAttemptId)
      ? candidateAttemptId : null;
    const failure = new AuthenticatedSourceOperationReadError(code, stage, {
      dispatched, attemptId: boundedAttemptId,
    });
    FAILURE_CAUSES.set(failure, error);
    throw failure;
  }
}
