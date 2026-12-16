import { canonicalJson } from './canonical-json.mjs';
import {
  captureStructuredSourceActionOperation,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import { captureAuthenticatedDeploymentSession } from './authenticated-deployment-session-capture.mjs';
import { compileAuthenticatedDeploymentForgeInput } from './authenticated-deployment-forge-input.mjs';
import {
  compileClientFlowAdapterPromotionProposal,
  replayClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import { compileStructuredSourceActionAdmission } from './structured-source-action-admission.mjs';
import { bindAuthenticatedMediatedSourceReadSession } from './web-auth.mjs';
import { admitRequestPair } from './authenticated-request-pair.mjs';

const OPTIONS = [
  'session', 'signer', 'writeOperationId', 'writeArguments', 'readOperationId',
  'readArguments', 'acceptedReadStatuses', 'publicArtifactClientFactory', 'requestContract', 'entryUrl',
];
const ERROR_CODE = /^[a-z0-9_]{1,128}$/u;
const FAILURE_CAUSES = new WeakMap();

export function authenticatedSourceActionInputFailureCause(error) {
  return FAILURE_CAUSES.get(error) ?? null;
}
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

export class AuthenticatedSourceActionInputError extends Error {
  constructor(code, stage) {
    super(`authenticated source action input failed during ${stage}`);
    this.name = 'AuthenticatedSourceActionInputError';
    this.code = code;
    this.automaticReplay = false;
  }
}

/** Acquire current public source through an APC-owned authenticated session,
 * then bind two caller-selected tokens to the newly signed catalog. This is a
 * capture/admission adapter only: it creates no job, approval, read, write,
 * response body, request callback, or caller-supplied URL. */
export async function captureAuthenticatedSourceActionInput(input = {}) {
  let stage = 'input';
  try {
    const top = snapshotStructuredOperationOptions(input, OPTIONS);
    const selection = captureStructuredSourceActionOperation({
      writeOperationId: top.writeOperationId,
      writeArguments: top.writeArguments ?? {},
      readOperationId: top.readOperationId,
      readArguments: top.readArguments ?? {},
      acceptedReadStatuses: top.acceptedReadStatuses,
    });
    if (top.publicArtifactClientFactory !== undefined
      && typeof top.publicArtifactClientFactory !== 'function') {
      throw new AuthenticatedSourceActionInputError(
        'authenticated_source_action_input_client_invalid', stage,
      );
    }
    const port = bindAuthenticatedMediatedSourceReadSession(top.session);
    // Raw caller values remain private, but the session-owned custody boundary
    // must reject transport authority before any acquisition begins.
    await port.assertNoTransportAuthorityInPublicValue(encode(selection));
    stage = 'source_capture';
    const capture = await captureAuthenticatedDeploymentSession({
      session: top.session,
      entryUrl: top.entryUrl ?? top.session.entryUrl,
      signer: top.signer,
      selectedOperationId: null,
      arguments: {},
      executeRead: false,
      operationScope: Boolean(top.requestContract),
      ...(top.publicArtifactClientFactory === undefined
        ? {} : { publicArtifactClientFactory: top.publicArtifactClientFactory }),
    });
    port.assertLive();
    stage = 'source_admission';
    const current = capture.compilerEvidence;
    const replay = replayClientFlowAdapterCandidate({
      candidate: current.candidate,
      artifacts: current.artifacts,
      result: current.result,
      seed: current.seed,
    });
    const proposal = compileClientFlowAdapterPromotionProposal({
      candidate: current.candidate,
      replay,
    });
    const forgeInput = compileAuthenticatedDeploymentForgeInput({
      witness: capture.witness,
      revalidationReceipt: capture.revalidationReceipt,
      artifacts: current.artifacts,
      result: current.result,
      seed: current.seed,
      candidate: current.candidate,
      proposal,
      signer: top.signer,
    });
    const trustedKeyIds = Object.freeze([top.signer.keyId]);
    const engineInput = {
      sessionScopeId: capture.session.sessionScopeId,
      forgeInput,
      operationCatalog: capture.operationCatalog,
      writeOperationId: selection.writeOperationId,
      writeArguments: selection.writeArguments,
      readOperationId: selection.readOperationId,
      readArguments: selection.readArguments,
      acceptedReadStatuses: selection.acceptedReadStatuses,
      trustedKeyIds,
    };
    // REQUEST33: the pair's own admission first ([C013]); the selector decides whether this form may run.
    const pair = top.requestContract ? admitRequestPair({ forgeInput, operationCatalog: capture.operationCatalog,
      selection, contract: top.requestContract, trustedKeyIds, nowMs: Date.now() }) : null;
    if (pair) {
      engineInput.requestContract = top.requestContract;
      engineInput.requestFacts = pair.facts;
    }
    const admission = compileStructuredSourceActionAdmission({
      forgeInput: engineInput.forgeInput,
      operationCatalog: engineInput.operationCatalog,
      writeOperationId: engineInput.writeOperationId,
      writeArguments: engineInput.writeArguments,
      readOperationId: engineInput.readOperationId,
      readArguments: engineInput.readArguments,
      trustedKeyIds: engineInput.trustedKeyIds,
      ...(pair ? { declaredPredicate: top.requestContract.clauses } : {}),
      nowMs: Date.now(),
    });
    port.assertLive();
    await port.assertNoTransportAuthorityInPublicValue(encode(engineInput));
    port.assertLive();
    return deepFreeze({ engineInput, admission });
  } catch (error) {
    if (error instanceof AuthenticatedSourceActionInputError) throw error;
    const code = typeof error?.code === 'string' && ERROR_CODE.test(error.code)
      ? error.code
      : 'authenticated_source_action_input_failed';
    const failure = new AuthenticatedSourceActionInputError(code, stage);
    FAILURE_CAUSES.set(failure, error);
    throw failure;
  }
}
