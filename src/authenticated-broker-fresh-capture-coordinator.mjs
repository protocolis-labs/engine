import { executeStandaloneNextEdge } from './request-standalone-relay.mjs';
import { createHash } from 'node:crypto';

import {
  bindApplicationBrokerLifecycleSession,
} from './application-action-broker-session.mjs';
import {
  validateApplicationBrokerLifecycleValueFlowAttestation,
} from './application-broker-lifecycle-value-flow-attestation.mjs';
import {
  validateApplicationBrokerLifecycleAdmissionPlan,
} from './application-broker-lifecycle-admission-plan.mjs';
import {
  compileAuthenticatedBrokerFreshCaptureClosure,
  validateAuthenticatedBrokerFreshCaptureClosure,
} from './authenticated-broker-fresh-capture-closure.mjs';
import {
  captureAuthenticatedDeploymentSession,
} from './authenticated-deployment-session-capture.mjs';
import {
  summarizeAuthenticatedFreshCapture,
} from './authenticated-fresh-capture-closure.mjs';
import {
  AuthenticatedSourceBrokerSandwichCoordinator,
} from './authenticated-source-broker-sandwich.mjs';
import {
  AuthenticatedSourceBrokerSecurityClosureCoordinator,
} from './authenticated-source-broker-security-closure.mjs';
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

function hasBrokerFreshCaptureTransport(session) {
  try {
    requireAuthenticatedSessionTransport(session, {
      requiredCapabilities: [
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.APPLICATION_SECURITY,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
        AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
      ],
    });
    return true;
  } catch {
    return false;
  }
}

export class AuthenticatedBrokerFreshCaptureCoordinatorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedBrokerFreshCaptureCoordinatorError';
    this.code = code;
  }
}

function checkedInputs({
  session,
  graph,
  lifecycle,
  lifecycleValueFlowAttestation,
  lifecycleAdmissionPlan,
  manifests,
  signer,
  journal,
  yes,
}) {
  if (!session || session.closed === true
    || !hasBrokerFreshCaptureTransport(session)
    || !graph || graph.origin !== session.origin
    || canonicalJson(graph.accountBinding) !== canonicalJson(session.accountBinding)
    || lifecycle?.graphDigest !== graph.graphDigest
    || !Array.isArray(lifecycle.phases) || lifecycle.phases.length < 1
    || !Array.isArray(manifests) || manifests.length !== lifecycle.phases.length
    || lifecycleValueFlowAttestation?.schema
      !== 'apc-application-broker-lifecycle-value-flow-attestation.v1'
    || lifecycleAdmissionPlan !== null
      && lifecycleAdmissionPlan?.schema
        !== 'apc-application-broker-lifecycle-admission-plan.v1'
    || !signer || !journal || yes !== true) {
    throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
      'authenticated_broker_fresh_capture_coordinator_input_invalid',
      'broker D3c requires one live owner and one exact approved broker lifecycle evidence set',
    );
  }
}

export async function executeAuthenticatedBrokerFreshCaptureLifecycle(
  optionsValue = {},
) {
  let options;
  try {
    options = snapshotStructuredOperationOptions(optionsValue, [
      'session', 'graph', 'lifecycle', 'lifecycleValueFlowAttestation',
      'lifecycleAdmissionPlan', 'manifests', 'selectedOperationId',
      'arguments', 'intent', 'entryUrl', 'entryLocatorExposure', 'signer',
      'journal', 'yes', 'now', 'publicArtifactClientFactory',
    ]);
  } catch (error) {
    throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
      error.code
        ?? 'authenticated_broker_fresh_capture_coordinator_input_invalid',
      `broker D3c coordinator options are invalid: ${error.message}`,
    );
  }
  const {
    session,
    graph,
    lifecycle,
    lifecycleValueFlowAttestation,
    lifecycleAdmissionPlan = null,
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
    lifecycleValueFlowAttestation,
    lifecycleAdmissionPlan,
    manifests,
    signer,
    journal,
    yes,
  });
  if (typeof now !== 'function') {
    throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
      'authenticated_broker_fresh_capture_coordinator_clock_invalid',
      'broker D3c coordinator clock is invalid',
    );
  }
  if (intent !== undefined) {
    throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
      'authenticated_broker_fresh_capture_coordinator_task_intent_refused',
      'broker fresh capture requires an explicit structured operation selection, never task intent',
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
    throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
      error.code ?? 'authenticated_broker_fresh_capture_coordinator_selection_invalid',
      `broker fresh capture selection is invalid: ${error.message}`,
    );
  }

  let parent = null;
  try {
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
    let checkedAdmission = null;
    if (lifecycleAdmissionPlan !== null) {
      try {
        checkedAdmission = validateApplicationBrokerLifecycleAdmissionPlan(
          lifecycleAdmissionPlan,
          {
            coldCandidate: preCapture.compilerEvidence.candidate,
            graph,
            lifecycle,
            arguments: selection.arguments,
            trustedKeyIds: [signer.keyId],
            nowMs: preAtMs,
          },
        );
      } catch (error) {
        throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
          error.code ?? 'authenticated_broker_fresh_capture_admission_invalid',
          `fresh source differs from zero-mutation lifecycle plan: ${error.message}`,
        );
      }
      if (checkedAdmission.lifecycleAttestation.artifact.attestationSha256
          !== lifecycleValueFlowAttestation.attestationSha256) {
        throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
          'authenticated_broker_fresh_capture_admission_detached',
          'zero-mutation lifecycle plan differs from its execution attestation',
        );
      }
    }
    let lifecycleValueFlow;
    try {
      lifecycleValueFlow =
        validateApplicationBrokerLifecycleValueFlowAttestation(
          lifecycleValueFlowAttestation,
          {
            trustedKeyIds: [signer.keyId],
            nowMs: preAtMs,
            candidateSha256: preCapture.source.candidateSha256,
            graphDigest: graph.graphDigest,
            lifecycleDigest: lifecycle.lifecycleDigest,
          },
        );
    } catch (error) {
      throw new AuthenticatedBrokerFreshCaptureCoordinatorError(
        error.code ?? 'authenticated_broker_fresh_capture_value_flow_invalid',
        `current authenticated source differs from broker lifecycle proof: ${error.message}`,
      );
    }
    const bound = await bindApplicationBrokerLifecycleSession({
      coldCandidate: preCapture.compilerEvidence.candidate,
      graph,
      lifecycle,
      operationValueFlowAttestations:
        lifecycleValueFlow.proof.brokerOperationValueFlowAttestations,
      readSecurityAttestations:
        lifecycleValueFlow.proof.brokerReadSecurityAttestations ?? [],
      session,
      trustedKeyIds: [signer.keyId],
      nowMs: preAtMs,
    });
    parent = new OperationGraphLifecycleRunEngine({ journal, signer, now });
    parent.registerSession(bound.session);
    const started = parent.startRun({
      graph,
      lifecycle,
      url: `${graph.origin}/`,
      sessionScopeId: bound.session.sessionScopeId,
      // Preserve the source-approved lifecycle contract without admitting
      // caller task text into either compiler or capture selection.
      intent: manifests[0]?.action?.intent,
      arguments: selection.arguments,
    });
    const sourceCoordinator = new AuthenticatedSourceBrokerSandwichCoordinator({
      journal,
      signer,
    });
    sourceCoordinator.begin({
      runId: started.runId,
      witness: preCapture.witness,
      revalidationReceipt: preCapture.revalidationReceipt,
      lifecycleValueFlowAttestation,
      nowMs: preAtMs,
    });

    const settled = [];
    for (const phase of lifecycle.phases) {
      const result = await executeStandaloneNextEdge({ parent,
        runId: started.runId,
        manifest: manifests[phase.index],
        yes: true,
      });
      settled.push({
        phaseIndex: phase.index,
        phaseRole: phase.role,
        status: result.status,
        settledEffectRole: result.settledEffectRole,
      });
    }
    const lifecycleEvidence =
      journal.recordApplicationBrokerLifecycleValueFlowEvidence({
        runId: started.runId,
        attestation: lifecycleValueFlowAttestation,
      });
    const chronologyBeforePost =
      journal.authenticatedSourceSandwichClosureContext(started.runId);
    const postAtMs = Math.max(
      now(),
      chronologyBeforePost.completionEvent.createdMs,
      lifecycleEvidence.createdMs,
    );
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
      lifecycleValueFlowAttestation,
      nowMs: postAtMs,
    });
    const securityCoordinator =
      new AuthenticatedSourceBrokerSecurityClosureCoordinator({
        journal,
        signer,
      });
    const d3bDurable = securityCoordinator.close({
      runId: started.runId,
      nowMs: Math.max(now(), postAtMs),
    });

    const lifecycleRun = journal.readLifecycleRun(started.runId);
    const sourceSandwich = journal.readAuthenticatedSourceSandwich(started.runId);
    const chronology = journal
      .authenticatedSourceSandwichClosureContext(started.runId);
    const brokerLifecycleEvidence = journal
      .readApplicationBrokerLifecycleValueFlowEvidence(started.runId);
    const phaseEvidenceRecords = lifecycleRun.payload.settledEdges.map(edge => (
      journal.readApplicationSecurityPhaseEvidence(edge.childJobId)
    ));
    const operationEvidenceRecords = lifecycleRun.payload.settledEdges.map(edge => (
      journal.readApplicationBrokerOperationValueFlowEvidence(edge.childJobId)
    ));
    const preSummary = summarizeAuthenticatedFreshCapture({
      capture: preCapture,
      phase: 'pre',
    });
    const postSummary = summarizeAuthenticatedFreshCapture({
      capture: postCapture,
      phase: 'post',
    });
    const closure = compileAuthenticatedBrokerFreshCaptureClosure({
      lifecycleRun,
      sourceSandwich,
      chronology,
      brokerLifecycleEvidence,
      phaseEvidenceRecords,
      operationEvidenceRecords,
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
    validateAuthenticatedBrokerFreshCaptureClosure(closure, {
      lifecycleRun,
      sourceSandwich,
      chronology,
      brokerLifecycleEvidence,
      phaseEvidenceRecords,
      operationEvidenceRecords,
      d3bClosure: d3bDurable.closure,
      preCapture: preSummary,
      postCapture: postSummary,
      trustedKeyIds: [signer.keyId],
    });
    return {
      schema: 'apc-authenticated-broker-fresh-capture-lifecycle-result.v1',
      status: 'complete_broker_d3_conformance',
      runId: started.runId,
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      sourceCandidateSha256: preCapture.source.candidateSha256,
      lifecycleValueFlowAttestationSha256:
        lifecycleValueFlow.artifact.attestationSha256,
      lifecycleAdmissionPlanSha256:
        lifecycleAdmissionPlan?.planSha256 ?? null,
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
  }
}
