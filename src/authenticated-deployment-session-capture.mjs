import { createHash } from 'node:crypto';

import { compileApplication } from './application-compiler.mjs';
import { AuthenticatedApplicationClient } from './application-session-client.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import { compileClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';
import {
  compileAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  acquireAuthenticatedDeploymentPublicArtifacts,
} from './authenticated-deployment-refetch.mjs';
import {
  captureStructuredOperationSelection,
  snapshotStructuredOperationOptions,
  validateStructuredOperationSelectionBinding,
} from './structured-operation-selection.mjs';
import {
  compileAuthenticatedClientFlowOperationCatalog,
} from './client-flow-operation-catalog.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedDeploymentSessionCaptureError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentSessionCaptureError';
    this.code = code;
  }
}

function checkedSession(session) {
  if (!session || typeof session !== 'object' || session.closed === true
    || typeof session.acquire !== 'function'
    || typeof session.sessionRef !== 'string' || session.sessionRef.length < 1
    || typeof session.sessionScopeId !== 'string' || session.sessionScopeId.length < 16
    || typeof session.origin !== 'string'
    || !session.accountBinding || typeof session.accountBinding !== 'object'
    || Array.isArray(session.accountBinding)) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_owner_invalid',
      'fresh deployment capture requires one live authenticated mediated-session owner',
    );
  }
  try {
    requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
      ],
    });
  } catch (error) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_owner_invalid',
      `fresh deployment capture owner transport is invalid: ${error.message}`,
    );
  }
  return session;
}

function checkedEntryUrl(value, origin) {
  let entry;
  try {
    entry = new URL(value);
  } catch {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_entry_invalid',
      'fresh deployment capture entry URL is invalid',
    );
  }
  if (entry.href !== value || entry.origin !== origin || entry.username
    || entry.password || entry.hash) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_entry_invalid',
      'fresh deployment capture entry must be an exact URL on the authenticated origin',
    );
  }
  return entry.href;
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    dispatchAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    lifecycleAuthority: false,
    realOriginAuthority: false,
  };
}

export async function captureAuthenticatedDeploymentSession(optionsValue = {}) {
  let options;
  try {
    options = snapshotStructuredOperationOptions(optionsValue, [
      'session', 'entryUrl', 'entryLocatorExposure', 'selectedOperationId',
      'arguments', 'executeRead', 'intent', 'signer', 'nowMs',
      'publicArtifactClientFactory', 'operationScope',
    ]);
  } catch (error) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      error.code ?? 'authenticated_deployment_session_capture_input_invalid',
      `fresh deployment capture options are invalid: ${error.message}`,
    );
  }
  if (Object.hasOwn(options, 'intent')) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_task_intent_refused',
      'fresh deployment capture accepts an explicit operation selection, never task intent',
    );
  }
  const inputSession = options.session;
  const entryLocatorExposure = options.entryLocatorExposure === undefined
    ? 'session_private' : options.entryLocatorExposure;
  const selectedOperationId = options.selectedOperationId === undefined
    ? null : options.selectedOperationId;
  const typedArguments = options.arguments === undefined ? {} : options.arguments;
  const executeRead = options.executeRead === undefined ? false : options.executeRead;
  const signer = options.signer;
  const nowMs = options.nowMs ?? Date.now();
  const publicArtifactClientFactory = options.publicArtifactClientFactory;
  if (executeRead !== false) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_execution_refused',
      'fresh deployment capture is evidence-only and cannot execute a read',
    );
  }
  let selection;
  try {
    selection = captureStructuredOperationSelection({
      selectedOperationId,
      arguments: typedArguments,
      executeRead: false,
    });
  } catch (error) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      error.code ?? 'authenticated_deployment_session_capture_selection_invalid',
      `fresh deployment capture selection is invalid: ${error.message}`,
    );
  }
  const session = checkedSession(inputSession);
  const entryUrl = options.entryUrl === undefined
    ? session.entryUrl : options.entryUrl;
  const sessionIdentity = {
    sessionRef: session.sessionRef,
    sessionScopeId: session.sessionScopeId,
    origin: session.origin,
    accountBinding: JSON.parse(canonicalJson(session.accountBinding)),
    entryUrl: session.entryUrl ?? session.origin,
  };
  const transportCapability = JSON.parse(canonicalJson(
    session.authenticatedTransportCapability,
  ));
  const transportCapabilityDigest = transportCapability.capabilityDigest;
  const exactEntryUrl = checkedEntryUrl(entryUrl, sessionIdentity.origin);
  if (!['caller_input', 'public_static', 'session_private'].includes(entryLocatorExposure)) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_entry_provenance_invalid',
      'fresh deployment capture entry locator provenance is invalid',
    );
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_time_invalid',
      'fresh deployment capture time is invalid',
    );
  }

  const client = new AuthenticatedApplicationClient({
    provider: session,
    sessionRef: sessionIdentity.sessionRef,
    targetOrigin: sessionIdentity.origin,
  });
  let compilerInput = null;
  let catalogOperations = null;
  let catalogClosedResultSha256 = null;
  let sourceSeed = null;
  const compilation = await compileApplication({
    url: exactEntryUrl,
    entryLocatorExposure,
    operationId: selection.selectedOperationId,
    arguments: selection.arguments,
    client,
    executeRead: false,
    sessionScopeId: sessionIdentity.sessionScopeId,
    operationScope: options.operationScope === true,
    operationCatalogObserver: current => {
      catalogOperations = current.operations;
      sourceSeed = current.sourceSeed;
      catalogClosedResultSha256 = current.closedClientFlowResultSha256;
    },
    clientFlowResolver: current => {
      const result = current.compile();
      compilerInput = {
        artifacts: current.artifacts,
        result,
      };
      return result;
    },
  });
  if (!compilerInput || !Array.isArray(catalogOperations)
    || compilation?.schema !== 'uwc-app-compilation.v1') {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_compiler_input_unavailable',
      'authenticated compiler did not expose one bounded current client-flow source',
    );
  }
  if (sha256(canonicalJson(compilerInput.result, {
    maxBytes: 64 * 1024 * 1024, maxNodes: 2_000_000,
  })) !== catalogClosedResultSha256) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_compiler_result_detached',
      'retained resolver evidence is not the compiler final closed result',
    );
  }
  if (selection.selectedOperationId !== null && compilation.status === 'unsupported') {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_selection_unavailable',
      'selected operation is stale, unknown, or no longer supported by the current source',
    );
  }

  const seed = sourceSeed ?? compilation.compilerByproducts
    ?.clientFlowProofReachedSeed?.candidate ?? null;
  const candidate = compileClientFlowAdapterCandidate({
    artifacts: compilerInput.artifacts,
    result: compilerInput.result,
    seed,
  });
  const witness = compileAuthenticatedDeploymentWitness({
    candidate,
    artifactAcquisitionProvenance: compilerInput.artifacts.map(artifact => ({
      url: artifact.url,
      locatorExposure: artifact.locatorExposure === 'session_private'
        ? 'session_private'
        : artifact.edgeKind === 'entry-script'
        ? entryLocatorExposure : artifact.locatorExposure,
      bodyExposure: artifact.bodyExposure,
      credentialAccess: artifact.publisherStorage?.credentialAccess,
    })),
    applicationOrigin: sessionIdentity.origin,
    entryUrl: compilation.acquisition.entry.url,
    entryBodySha256: compilation.acquisition.entry.bodySha256,
    artifactSetSha256: compilation.acquisition.artifactSetSha256,
    causalClosureSha256: sha256(canonicalJson(
      compilation.acquisition.staticArtifactClosure,
    )),
    sessionScopeId: sessionIdentity.sessionScopeId,
    accountBinding: sessionIdentity.accountBinding,
    signer,
    createdAtMs: nowMs,
  });
  const publicAcquisition = await acquireAuthenticatedDeploymentPublicArtifacts({
    witness,
    trustedKeyIds: [signer?.keyId],
    signer,
    nowMs,
    ...(publicArtifactClientFactory
      ? { clientFactory: publicArtifactClientFactory }
      : {}),
  });

  const operationCatalog = compileAuthenticatedClientFlowOperationCatalog({
    operations: catalogOperations,
    artifacts: publicAcquisition.artifacts,
    result: compilerInput.result,
    seed,
    candidate,
    witness,
    revalidationReceipt: publicAcquisition.receipt,
    signer,
    nowMs,
  });

  let currentTransportCapability = null;
  try {
    currentTransportCapability = requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
      ],
      expectedCapabilityDigest: transportCapabilityDigest,
    });
  } catch {}
  if (session.closed === true || !currentTransportCapability
    || canonicalJson(currentTransportCapability) !== canonicalJson(transportCapability)
    || session.sessionRef !== sessionIdentity.sessionRef
    || session.sessionScopeId !== sessionIdentity.sessionScopeId
    || session.origin !== sessionIdentity.origin
    || canonicalJson(session.accountBinding) !== canonicalJson(sessionIdentity.accountBinding)
    || (session.entryUrl ?? session.origin) !== sessionIdentity.entryUrl) {
    throw new AuthenticatedDeploymentSessionCaptureError(
      'authenticated_deployment_session_capture_owner_closed',
      'authenticated session owner closed or changed transport during fresh deployment capture',
    );
  }
  const result = {
    schema: 'apc-authenticated-deployment-session-capture.v3',
    status: 'fresh_capture_complete',
    capturedAtMs: nowMs,
    witness,
    revalidationReceipt: publicAcquisition.receipt,
    operationCatalog,
    compilerEvidence: {
      artifacts: publicAcquisition.artifacts,
      result: compilerInput.result,
      seed,
      candidate,
    },
    source: {
      applicationOrigin: sessionIdentity.origin,
      authenticatedEntryUrl: compilation.acquisition.entry.url,
      authenticatedEntryBodySha256: compilation.acquisition.entry.bodySha256,
      artifactSetSha256: compilation.acquisition.artifactSetSha256,
      causalClosureSha256: sha256(canonicalJson(
        compilation.acquisition.staticArtifactClosure,
      )),
      candidateSha256: candidate.candidateSha256,
      authenticatedEntryRequests: compilation.acquisition.entry.requestCount,
      authenticatedArtifactCount: compilation.acquisition.artifacts.length,
      anonymousRevalidationRequests: publicAcquisition.artifacts.length,
    },
    session: {
      transportCapability,
      sessionScopeId: sessionIdentity.sessionScopeId,
      accountBindingSha256: sha256(canonicalJson(sessionIdentity.accountBinding)),
      ownerRemainsLive: true,
    },
    selection: Object.freeze({
      binding: validateStructuredOperationSelectionBinding(selection.binding),
      bindingSha256: selection.bindingSha256,
    }),
    targetCodeExecuted: false,
    mutationRequests: 0,
    authority: authorityBoundary(),
  };
  await session.assertNoTransportAuthorityInPublicValue(canonicalJson(result));
  return result;
}
