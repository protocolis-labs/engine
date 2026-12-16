import { executeStandaloneNextEdge } from './request-standalone-relay.mjs';
import { createHash } from 'node:crypto';

import {
  compileApplicationPublicPhaseSecurityLineage,
} from './application-public-phase-security.mjs';
import {
  captureAuthenticatedDeploymentSession,
} from './authenticated-deployment-session-capture.mjs';
import {
  compileAuthenticatedFreshCaptureClosure,
  summarizeAuthenticatedFreshCapture,
  validateAuthenticatedFreshCaptureClosure,
} from './authenticated-fresh-capture-closure.mjs';
import {
  AuthenticatedSourceSandwichCoordinator,
} from './authenticated-source-sandwich.mjs';
import {
  AuthenticatedSourceSecurityClosureCoordinator,
} from './authenticated-source-security-closure.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  requireAuthenticatedSessionTransport,
} from './authenticated-session-transport-capability.mjs';
import {
  OperationGraphLifecycleRunEngine,
} from './operation-graph-lifecycle-run.mjs';
import {
  captureStructuredOperationSelection,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

function hasPublicOmitFreshCaptureTransport(session) {
  try {
    requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.PUBLIC_OMIT_LIFECYCLE,
      ],
    });
    return true;
  } catch {
    return false;
  }
}

export class AuthenticatedFreshCaptureCoordinatorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedFreshCaptureCoordinatorError';
    this.code = code;
  }
}

function checkedInputs({
  session,
  graph,
  lifecycle,
  valueFlowEntry,
  manifests,
  signer,
  journal,
  yes,
}) {
  if (!session || session.closed === true
    || !hasPublicOmitFreshCaptureTransport(session)
    || !graph || graph.origin !== session.origin
    || canonicalJson(graph.accountBinding) !== canonicalJson(session.accountBinding)
    || lifecycle?.graphDigest !== graph.graphDigest
    || !Array.isArray(lifecycle.phases) || lifecycle.phases.length < 1
    || !Array.isArray(manifests) || manifests.length !== lifecycle.phases.length
    || !valueFlowEntry || !signer || !journal || yes !== true) {
    throw new AuthenticatedFreshCaptureCoordinatorError(
      'authenticated_fresh_capture_coordinator_input_invalid',
      'D3c requires one live authenticated owner and one exact approved lifecycle evidence set',
    );
  }
}

export async function executeAuthenticatedFreshCaptureLifecycle(optionsValue = {}) {
  let options;
  try {
    options = snapshotStructuredOperationOptions(optionsValue, [
      'session', 'graph', 'lifecycle', 'valueFlowEntry', 'manifests',
      'selectedOperationId', 'arguments', 'intent', 'entryUrl',
      'entryLocatorExposure', 'signer', 'journal', 'yes', 'now',
      'publicArtifactClientFactory',
    ]);
  } catch (error) {
    throw new AuthenticatedFreshCaptureCoordinatorError(
      error.code ?? 'authenticated_fresh_capture_coordinator_input_invalid',
      `D3c coordinator options are invalid: ${error.message}`,
    );
  }
  const {
    session,
    graph,
    lifecycle,
    valueFlowEntry,
    manifests,
    selectedOperationId = null,
    arguments: typedArguments = {},
    intent = undefined,
    entryUrl = session?.entryUrl,
    entryLocatorExposure = 'session_private',
    signer,
    journal,
    yes = false,
    now = () => Date.now(),
    publicArtifactClientFactory,
  } = options;
  checkedInputs({
    session,
    graph,
    lifecycle,
    valueFlowEntry,
    manifests,
    signer,
    journal,
    yes,
  });
  if (typeof now !== 'function') {
    throw new AuthenticatedFreshCaptureCoordinatorError(
      'authenticated_fresh_capture_coordinator_clock_invalid',
      'D3c coordinator clock is invalid',
    );
  }
  if (intent !== undefined) {
    throw new AuthenticatedFreshCaptureCoordinatorError(
      'authenticated_fresh_capture_coordinator_task_intent_refused',
      'fresh capture requires an explicit structured operation selection, never task intent',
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
    throw new AuthenticatedFreshCaptureCoordinatorError(
      error.code ?? 'authenticated_fresh_capture_coordinator_selection_invalid',
      `fresh capture selection is invalid: ${error.message}`,
    );
  }

  const lifecycleSession = await session.createPublicOmitLifecycleSession();
  let parent = null;
  try {
    parent = new OperationGraphLifecycleRunEngine({ journal, signer });
    parent.registerSession(lifecycleSession);
    const started = parent.startRun({
      graph,
      lifecycle,
      url: `${graph.origin}/`,
      sessionScopeId: lifecycleSession.sessionScopeId,
      // The run engine binds this already-approved manifest contract. It is
      // not compiler task input and never comes from this API's caller.
      intent: manifests[0]?.action?.intent,
      arguments: selection.arguments,
    });
    const sourceCoordinator = new AuthenticatedSourceSandwichCoordinator({
      journal,
      signer,
    });
    const preAtMs = now();
    const preCapture = await captureAuthenticatedDeploymentSession({
      session,
      entryUrl,
      entryLocatorExposure,
      selectedOperationId: selection.selectedOperationId,
      arguments: selection.arguments,
      signer,
      nowMs: preAtMs,
      publicArtifactClientFactory,
    });
    const lineages = lifecycle.phases.map(phase => (
      compileApplicationPublicPhaseSecurityLineage({
        valueFlowEntry,
        graph,
        lifecycle,
        phaseIndex: phase.index,
        signer,
        nowMs: preAtMs,
      })
    ));
    const lineageCandidates = valueFlowEntry.entry?.sourceProofs
      ?.map(source => source.candidateSha256) ?? [];
    if (lineageCandidates.length < 2
      || lineageCandidates.some(value => value !== preCapture.source.candidateSha256)) {
      throw new AuthenticatedFreshCaptureCoordinatorError(
        'authenticated_fresh_capture_source_not_current',
        'current authenticated source differs from the independent C3 value-flow sources',
      );
    }
    sourceCoordinator.begin({
      runId: started.runId,
      witness: preCapture.witness,
      revalidationReceipt: preCapture.revalidationReceipt,
      nowMs: preAtMs,
    });

    const settled = [];
    for (const phase of lifecycle.phases) {
      const result = await executeStandaloneNextEdge({ parent,
        runId: started.runId,
        manifest: manifests[phase.index],
        applicationPublicSecurityLineage: lineages[phase.index],
        yes: true,
      });
      settled.push({
        phaseIndex: phase.index,
        phaseRole: phase.role,
        status: result.status,
        settledEffectRole: result.settledEffectRole,
      });
    }

    const chronologyBeforePost =
      journal.authenticatedSourceSandwichClosureContext(started.runId);
    const postAtMs = Math.max(now(), chronologyBeforePost.completionEvent.createdMs);
    const postCapture = await captureAuthenticatedDeploymentSession({
      session,
      entryUrl,
      entryLocatorExposure,
      selectedOperationId: selection.selectedOperationId,
      arguments: selection.arguments,
      signer,
      nowMs: postAtMs,
      publicArtifactClientFactory,
    });
    sourceCoordinator.close({
      runId: started.runId,
      witness: postCapture.witness,
      revalidationReceipt: postCapture.revalidationReceipt,
      nowMs: postAtMs,
    });
    const securityCoordinator = new AuthenticatedSourceSecurityClosureCoordinator({
      journal,
      signer,
    });
    const d3bDurable = securityCoordinator.close({
      runId: started.runId,
      nowMs: Math.max(now(), postAtMs),
    });

    const lifecycleRun = journal.readLifecycleRun(started.runId);
    const sourceSandwich = journal.readAuthenticatedSourceSandwich(started.runId);
    const chronology = journal.authenticatedSourceSandwichClosureContext(started.runId);
    const phaseEvidenceRecords = lifecycleRun.payload.settledEdges.map(edge => (
      journal.readApplicationSecurityPhaseEvidence(edge.childJobId)
    ));
    const preSummary = summarizeAuthenticatedFreshCapture({
      capture: preCapture,
      phase: 'pre',
    });
    const postSummary = summarizeAuthenticatedFreshCapture({
      capture: postCapture,
      phase: 'post',
    });
    const closure = compileAuthenticatedFreshCaptureClosure({
      lifecycleRun,
      sourceSandwich,
      chronology,
      phaseEvidenceRecords,
      d3bClosure: d3bDurable.closure,
      preCapture: preSummary,
      postCapture: postSummary,
      trustedKeyIds: [signer.keyId],
      signer,
      createdAtMs: Math.max(now(), postAtMs),
    });
    const durable = journal.closeAuthenticatedFreshCapture({
      runId: started.runId,
      preCapture: preSummary,
      postCapture: postSummary,
      closure,
    });
    validateAuthenticatedFreshCaptureClosure(closure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      phaseEvidenceRecords,
      d3bClosure: d3bDurable.closure,
      preCapture: preSummary,
      postCapture: postSummary,
      trustedKeyIds: [signer.keyId],
    });
    return {
      schema: 'apc-authenticated-fresh-capture-lifecycle-result.v1',
      status: 'complete_d3_conformance',
      runId: started.runId,
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      sourceCandidateSha256: preCapture.source.candidateSha256,
      d3aClosureSha256: sourceSandwich.closure.closureSha256,
      d3bClosureSha256: d3bDurable.closureSha256,
      d3cClosureSha256: durable.closure.closureSha256,
      chronologyCloseOrderId: durable.closeOrderId,
      settled,
      captures: {
        preCaptureSha256: preSummary.captureSha256,
        postCaptureSha256: postSummary.captureSha256,
        sameAuthenticatedOwner: true,
        authenticatedEntryRequests:
          preSummary.authenticatedEntryRequests + postSummary.authenticatedEntryRequests,
        authenticatedArtifactCount:
          preSummary.authenticatedArtifactCount + postSummary.authenticatedArtifactCount,
        anonymousRevalidationRequests:
          preSummary.anonymousRevalidationRequests
            + postSummary.anonymousRevalidationRequests,
        selectionBindingSha256: preSummary.selectionBindingSha256,
      },
      targetCodeExecuted: false,
      automaticRedispatch: false,
      boundary: closure.boundary,
      authority: closure.authority,
      resultSha256: sha256(canonicalJson({
        runId: started.runId,
        d3cClosureSha256: durable.closure.closureSha256,
        closeOrderId: durable.closeOrderId,
      })),
    };
  } finally {
    if (parent) await parent.close();
    else await lifecycleSession.close().catch(() => undefined);
  }
}
