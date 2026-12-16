import { createHash, randomUUID } from 'node:crypto';
import { requiresRequestHumanApproval } from './request-operation-scope.mjs';

import { AttemptJournal } from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateDeclaredInvocationArguments } from './declared-invocation-contract.mjs';
import {
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';
import {
  validateAuthenticatedAdapterAdmissionClaim,
  validateAuthenticatedAdapterPhaseClaim,
} from './operation-graph-action-lowering.mjs';
import {
  openPrivateContinuationCapsule,
  sealPrivateContinuationCapsule,
  validatePrivateContinuationCapsule,
} from './private-continuation-capsule.mjs';
import { VerifiedActionEngine } from './verified-action-engine.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const MACHINE_VERSION = 'generation-guarded-parent-v1';
const DECLARED_MACHINE_VERSION = 'declared-phase-parent-v1';
const TERMINAL = new Set(['complete', 'halted_unknown']);
const sha256 = value => createHash('sha256').update(value).digest('hex');

function declaredLifecycleMode(lifecycle) {
  return lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1';
}

function lifecyclePhases(lifecycle) {
  return declaredLifecycleMode(lifecycle) ? lifecycle.phases : lifecycle.phaseContracts;
}

function lifecycleMachineVersion(lifecycle) {
  return declaredLifecycleMode(lifecycle) ? DECLARED_MACHINE_VERSION : MACHINE_VERSION;
}

function validateLifecycle(graph, lifecycle) {
  return declaredLifecycleMode(lifecycle)
    ? validateDeclaredPhaseLifecycle(graph, lifecycle)
    : validateOperationGraphLifecycle(graph, lifecycle);
}

export class OperationGraphLifecycleRunError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OperationGraphLifecycleRunError';
    this.code = code;
  }
}

function sealPayload(core) {
  return {
    ...JSON.parse(canonicalJson(core)),
    payloadDigest: sha256(canonicalJson(core)),
  };
}

function validateArguments(graph, values, lifecycle = null) {
  if (declaredLifecycleMode(lifecycle)) {
    return validateDeclaredInvocationArguments(graph, lifecycle.invocationContract, values);
  }
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)) {
    throw new OperationGraphLifecycleRunError(
      'lifecycle_run_arguments_invalid',
      'lifecycle run arguments do not match the graph contract',
    );
  }
  for (const name of graph.inputContract.names) {
    if (typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > graph.inputContract.maximumUtf8BytesEach) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_arguments_invalid', `lifecycle argument ${name} is invalid`);
    }
  }
  return JSON.parse(canonicalJson(values));
}

function runStatus(runId, status, detail = {}) {
  return {
    schema: 'apc-operation-graph-lifecycle-run.v1',
    runId,
    status,
    automaticAdvance: false,
    automaticRedispatch: false,
    ...detail,
  };
}

function projectionRecord(receipt) {
  const item = receipt?.verifiedResponseProjection;
  if (!item || item.verified !== true || !SHA256_HEX.test(item.responseSha256 ?? '')
    || !SHA256_HEX.test(item.requestDigest ?? '')
    || item.projection?.schema !== 'apc-operation-graph-response-projection.v1') {
    throw new OperationGraphLifecycleRunError(
      'lifecycle_run_projection_missing',
      'verified lifecycle child did not emit a declared response projection',
    );
  }
  return JSON.parse(canonicalJson(item));
}

function responseEnvelope(receipt) {
  const item = {
    nodeId: receipt?.readback?.operationId,
    requestDigest: receipt?.readback?.requestDigest,
    responseSha256: receipt?.readback?.responseSha256,
    status: receipt?.readback?.status,
    verified: receipt?.readback?.outcome === 'effect',
  };
  if (!NAME.test(item.nodeId ?? '') || item.verified !== true
    || !Number.isInteger(item.status) || item.status < 100 || item.status > 599
    || !SHA256_HEX.test(item.requestDigest ?? '')
    || !SHA256_HEX.test(item.responseSha256 ?? '')) {
    throw new OperationGraphLifecycleRunError(
      'lifecycle_run_response_envelope_missing',
      'verified lifecycle child did not emit an exact response envelope',
    );
  }
  return JSON.parse(canonicalJson(item));
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
}

function validateProjectionRecords(graph, projections, settledEdges, privateReferences = false) {
  const seen = new Set();
  for (const [index, item] of projections.entries()) {
    if (privateReferences) {
      if (!exactKeys(item, [
        'nodeId', 'projectionDigest', 'requestDigest', 'responseSha256', 'schema', 'verified',
      ]) || item.schema !== 'apc-private-response-projection-reference.v1'
        || item.verified !== true || !SHA256_HEX.test(item.responseSha256 ?? '')
        || !SHA256_HEX.test(item.requestDigest ?? '')
        || !SHA256_HEX.test(item.projectionDigest ?? '')
        || seen.has(item.nodeId) || item.nodeId !== settledEdges[index]?.projectionNodeId
        || item.projectionDigest !== settledEdges[index]?.projectionDigest) {
        throw new OperationGraphLifecycleRunError(
          'lifecycle_run_recovery_invalid',
          'authenticated lifecycle recovery projection reference is invalid or detached',
        );
      }
      seen.add(item.nodeId);
      continue;
    }
    if (!exactKeys(item, ['projection', 'requestDigest', 'responseSha256', 'verified'])
      || item.verified !== true || !SHA256_HEX.test(item.responseSha256 ?? '')
      || !SHA256_HEX.test(item.requestDigest ?? '')) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'lifecycle recovery projection lacks exact verified evidence',
      );
    }
    try {
      validateOperationGraphResponseProjection(graph, item.projection);
    } catch (error) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', error.message);
    }
    if (seen.has(item.projection.nodeId)
      || item.projection.nodeId !== settledEdges[index]?.projectionNodeId
      || sha256(canonicalJson(item)) !== settledEdges[index]?.projectionDigest) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'lifecycle recovery projection is duplicated or detached from its settled edge',
      );
    }
    seen.add(item.projection.nodeId);
  }
}

function validateResponseEnvelopes(envelopes, settledEdges) {
  const seen = new Set();
  for (const [index, item] of envelopes.entries()) {
    if (!exactKeys(item, ['nodeId', 'requestDigest', 'responseSha256', 'status', 'verified'])
      || item.verified !== true || !Number.isInteger(item.status)
      || item.status < 100 || item.status > 599
      || !SHA256_HEX.test(item.requestDigest ?? '')
      || !SHA256_HEX.test(item.responseSha256 ?? '')
      || seen.has(item.nodeId) || item.nodeId !== settledEdges[index]?.projectionNodeId
      || sha256(canonicalJson(item)) !== settledEdges[index]?.responseEnvelopeDigest) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'declared lifecycle response envelope is invalid, duplicated, or detached',
      );
    }
    seen.add(item.nodeId);
  }
}

function validateSettledEdges(lifecycle, settledEdges) {
  const phases = lifecyclePhases(lifecycle);
  const declared = declaredLifecycleMode(lifecycle);
  for (const [index, edge] of settledEdges.entries()) {
    const phase = phases[index];
    if (!exactKeys(edge, [
      'capabilityId', 'childJobId', 'effectNodeId', 'effectRole', 'evaluationDigest',
      'evidenceLoopRootDigest', 'phaseIndex', 'projectionDigest', 'projectionNodeId', 'settlementDigest',
      ...(declared ? ['responseEnvelopeDigest'] : []),
    ]) || edge.phaseIndex !== index || edge.effectRole !== phase?.role
      || edge.effectNodeId !== phase.effectNodeId || edge.settlementDigest !== phase.settlementDigest
      || edge.projectionNodeId !== phase.readbackNodeId || !UUID.test(edge.childJobId ?? '')
      || !CAPABILITY_ID.test(edge.capabilityId ?? '')
      || [edge.evaluationDigest, edge.evidenceLoopRootDigest, edge.projectionDigest,
        ...(declared ? [edge.responseEnvelopeDigest] : [])]
        .some(value => !SHA256_HEX.test(value ?? ''))) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'settled lifecycle edge is not exactly bound to its phase and evidence',
      );
    }
  }
}

function validateActiveChild(lifecycle, activeChild, nextPhaseIndex, rowPhase) {
  const activePhases = new Set(['edge_approval_required', 'edge_in_flight', 'reauth_required']);
  if (activeChild === null) {
    if (activePhases.has(rowPhase)) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'active lifecycle child binding is missing');
    }
    return;
  }
  const phase = lifecyclePhases(lifecycle)[nextPhaseIndex];
  if (!activePhases.has(rowPhase)
    || !exactKeys(activeChild, ['approvalChallenge', 'effectNodeId', 'effectRole', 'jobId', 'phaseIndex'])
    || !phase || activeChild.phaseIndex !== nextPhaseIndex || activeChild.effectNodeId !== phase.effectNodeId
    || activeChild.effectRole !== phase.role || !UUID.test(activeChild.jobId ?? '')
    || !SHA256_HEX.test(activeChild.approvalChallenge ?? '')) {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'active lifecycle child binding is stale');
  }
}

function privateContinuationContext(row, payload, phaseIndex, references) {
  return {
    schema: 'apc-private-continuation-context.v1',
    scopeId: row.runId,
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    accountBindingDigest: row.accountBindingSha256,
    argumentDigest: payload.argumentDigest,
    projectionReferenceDigest: sha256(canonicalJson(references)),
    phaseIndex,
  };
}

function restorePrivateProjections({ row, payload, signer }) {
  const context = privateContinuationContext(
    row,
    payload,
    payload.nextPhaseIndex,
    payload.verifiedResponseProjections,
  );
  if (canonicalJson(payload.privateContinuationContext ?? null) !== canonicalJson(context)) {
    throw new OperationGraphLifecycleRunError(
      'authenticated_adapter_private_continuation_invalid',
      'authenticated lifecycle private continuation context is stale',
    );
  }
  const state = openPrivateContinuationCapsule({
    capsule: payload.privateContinuationCapsule,
    context,
    signer,
  });
  const projections = state.responseProjections;
  validateProjectionRecords(payload.graph, projections, payload.settledEdges, false);
  if (projections.length !== payload.verifiedResponseProjections.length
    || projections.some((item, index) => (
      sha256(canonicalJson(item)) !== payload.verifiedResponseProjections[index]?.projectionDigest
    ))) {
    throw new OperationGraphLifecycleRunError(
      'authenticated_adapter_private_continuation_invalid',
      'authenticated lifecycle private continuation is detached from public projection references',
    );
  }
  return projections;
}

function validatedPayload(row) {
  const payload = row?.payload;
  if (!payload || payload.schema !== 'apc-operation-graph-lifecycle-run-recovery.v1'
    || !SHA256_HEX.test(payload.payloadDigest ?? '')) {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'lifecycle run recovery payload is invalid');
  }
  const { payloadDigest, ...core } = payload;
  if (sha256(canonicalJson(core)) !== payloadDigest || payload.graph?.graphDigest !== row.graphDigest
    || payload.lifecycle?.lifecycleDigest !== row.lifecycleDigest
    || payload.sessionScopeId !== row.sessionScopeId
    || payload.machineVersion !== lifecycleMachineVersion(payload.lifecycle)
    || !SHA256_HEX.test(payload.sessionRefDigest ?? '')) {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'lifecycle run recovery binding is stale');
  }
  validateOperationGraph(payload.graph);
  validateLifecycle(payload.graph, payload.lifecycle);
  const adapterAdmissionClaim = payload.adapterAdmissionClaim ?? null;
  const adapterPhaseClaim = payload.adapterPhaseClaim ?? adapterAdmissionClaim;
  let argumentDigest;
  if (adapterAdmissionClaim !== null) {
    if (payload.typedArguments !== null || payload.argumentDigest !== adapterAdmissionClaim.argumentDigest
      || !SHA256_HEX.test(payload.argumentDigest ?? '')) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'authenticated lifecycle recovery retained values or lost its argument digest',
      );
    }
    argumentDigest = payload.argumentDigest;
    validateAuthenticatedAdapterAdmissionClaim(adapterAdmissionClaim, {
      graph: payload.graph,
      lifecycle: payload.lifecycle,
      sessionScopeId: payload.sessionScopeId,
      accountBinding: payload.graph.accountBinding,
      argumentDigest,
      boundManifestDigest: adapterAdmissionClaim.boundManifestDigest,
    });
    if (adapterPhaseClaim !== adapterAdmissionClaim) {
      validateAuthenticatedAdapterPhaseClaim(adapterPhaseClaim, {
        graph: payload.graph,
        lifecycle: payload.lifecycle,
        sessionScopeId: payload.sessionScopeId,
        accountBinding: payload.graph.accountBinding,
        argumentDigest,
        boundManifestDigest: adapterPhaseClaim.boundManifestDigest,
        phaseIndex: adapterPhaseClaim.phaseIndex,
        projectionReferenceDigest: payload.privateContinuationContext
          ?.projectionReferenceDigest,
      });
      if (adapterPhaseClaim.lifecycleRunId !== row.runId) {
        throw new OperationGraphLifecycleRunError(
          'lifecycle_run_recovery_invalid',
          'authenticated lifecycle phase authority is detached from its run',
        );
      }
    }
  } else {
    argumentDigest = sha256(canonicalJson(validateArguments(
      payload.graph,
      payload.typedArguments,
      payload.lifecycle,
    )));
  }
  let canonicalUrl;
  try {
    canonicalUrl = new URL(payload.url).href;
  } catch {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'lifecycle run URL is invalid');
  }
  if (canonicalUrl !== payload.url || new URL(canonicalUrl).origin !== payload.graph.origin
    || sha256(canonicalJson(payload.graph.accountBinding)) !== row.accountBindingSha256
    || sha256(canonicalJson({
      machineVersion: payload.machineVersion,
      graphDigest: payload.graph.graphDigest,
      lifecycleDigest: payload.lifecycle.lifecycleDigest,
      url: canonicalUrl,
      sessionScopeId: payload.sessionScopeId,
      sessionRefDigest: payload.sessionRefDigest,
      accountBinding: payload.graph.accountBinding,
      intentDigest: sha256(payload.intent),
      argumentDigest,
      ...(adapterAdmissionClaim ? {
        adapterAdmissionClaimDigest: sha256(canonicalJson(adapterAdmissionClaim)),
      } : {}),
    })) !== row.inputSha256) {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'lifecycle run input binding is stale');
  }
  const phases = lifecyclePhases(payload.lifecycle);
  const declared = declaredLifecycleMode(payload.lifecycle);
  if (!Number.isInteger(payload.nextPhaseIndex) || payload.nextPhaseIndex < 0
    || payload.nextPhaseIndex > phases.length
    || !Array.isArray(payload.settledEdges) || payload.settledEdges.length !== payload.nextPhaseIndex
    || !Array.isArray(payload.verifiedResponseProjections)
    || payload.verifiedResponseProjections.length !== payload.nextPhaseIndex
    || (declared && (!Array.isArray(payload.verifiedResponseEnvelopes)
      || payload.verifiedResponseEnvelopes.length !== payload.nextPhaseIndex))
    || (!declared && payload.verifiedResponseEnvelopes !== undefined)
    || (row.phase === 'complete') !== (payload.nextPhaseIndex === phases.length)
    || (row.phase === 'ready' && payload.nextPhaseIndex === phases.length)) {
    throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'lifecycle cursor is structurally invalid');
  }
  validateSettledEdges(payload.lifecycle, payload.settledEdges);
  validateProjectionRecords(
    payload.graph,
    payload.verifiedResponseProjections,
    payload.settledEdges,
    adapterAdmissionClaim !== null,
  );
  if (declared) {
    validateResponseEnvelopes(payload.verifiedResponseEnvelopes, payload.settledEdges);
  }
  if (adapterAdmissionClaim !== null && payload.nextPhaseIndex > 0) {
    const context = privateContinuationContext(
      row,
      payload,
      payload.nextPhaseIndex,
      payload.verifiedResponseProjections,
    );
    if (canonicalJson(payload.privateContinuationContext ?? null) !== canonicalJson(context)) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'authenticated lifecycle private continuation context is stale',
      );
    }
    validatePrivateContinuationCapsule(payload.privateContinuationCapsule, { context });
  }
  validateActiveChild(payload.lifecycle, payload.activeChild, payload.nextPhaseIndex, row.phase);
  return payload;
}

export function validateOperationGraphLifecycleRunRecord(row) {
  return validatedPayload(row);
}

export class OperationGraphLifecycleRunEngine {
  constructor({
    journal = null,
    journalPath = null,
    signer,
    ownerGeneration = randomUUID(),
    now = () => Date.now(),
    graphFaultInjector = null,
    parentFaultInjector = null,
    allowAuthenticatedAdapterDispatch = false,
    trustedIdempotencyKeyIds = null,
  } = {}) {
    if (!signer) throw new OperationGraphLifecycleRunError('lifecycle_run_signer_required', 'lifecycle parent requires the APC signer');
    this.ownsJournal = !journal;
    this.journal = journal ?? new AttemptJournal(journalPath ?? undefined);
    this.signer = signer;
    this.ownerGeneration = ownerGeneration;
    this.parentFaultInjector = parentFaultInjector;
    if (typeof allowAuthenticatedAdapterDispatch !== 'boolean') {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_configuration_invalid',
        'authenticated adapter dispatch gate must be boolean',
      );
    }
    this.allowAuthenticatedAdapterDispatch = allowAuthenticatedAdapterDispatch;
    this.child = new VerifiedActionEngine({
      journal: this.journal,
      signer,
      ownerGeneration,
      now,
      graphFaultInjector,
      allowAuthenticatedAdapterDispatch,
      trustedIdempotencyKeyIds,
    });
    this.sessions = new Map();
    this.privateRunArguments = new Map();
    this.privateRunProjections = new Map();
  }

  registerSession(session) {
    if (!session?.sessionScopeId || !session.origin || !session.accountBinding) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_session_invalid', 'lifecycle parent requires a mediated session');
    }
    this.sessions.set(session.sessionScopeId, session);
    this.child.registerSession(session);
  }

  startRun({
    graph,
    lifecycle,
    url,
    sessionScopeId,
    intent,
    arguments: values = {},
    adapterAdmissionClaim = null,
  } = {}) {
    validateOperationGraph(graph);
    validateLifecycle(graph, lifecycle);
    const session = this.sessions.get(sessionScopeId);
    if (!session || session.origin !== graph.origin || new URL(url).origin !== graph.origin
      || canonicalJson(session.accountBinding) !== canonicalJson(graph.accountBinding)) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_session_mismatch',
        'lifecycle parent is not bound to the exact graph account, origin, and session',
      );
    }
    if (typeof intent !== 'string' || intent.length === 0 || Buffer.byteLength(intent, 'utf8') > 4_096) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_intent_invalid', 'lifecycle intent is invalid');
    }
    const typedArguments = validateArguments(graph, values, lifecycle);
    const checkedAdapterAdmissionClaim = adapterAdmissionClaim === null ? null
      : validateAuthenticatedAdapterAdmissionClaim(adapterAdmissionClaim, {
        graph,
        lifecycle,
        sessionScopeId,
        accountBinding: session.accountBinding,
        argumentDigest: sha256(canonicalJson(typedArguments)),
        boundManifestDigest: adapterAdmissionClaim.boundManifestDigest,
      });
    const core = {
      schema: 'apc-operation-graph-lifecycle-run-recovery.v1',
      machineVersion: lifecycleMachineVersion(lifecycle),
      graph: JSON.parse(canonicalJson(graph)),
      lifecycle: JSON.parse(canonicalJson(lifecycle)),
      url: new URL(url).href,
      sessionScopeId,
      sessionRefDigest: sha256(session.sessionRef),
      intent,
      typedArguments: checkedAdapterAdmissionClaim ? null : typedArguments,
      ...(checkedAdapterAdmissionClaim ? { argumentDigest: sha256(canonicalJson(typedArguments)) } : {}),
      nextPhaseIndex: 0,
      activeChild: null,
      settledEdges: [],
      verifiedResponseProjections: [],
      ...(declaredLifecycleMode(lifecycle) ? { verifiedResponseEnvelopes: [] } : {}),
      ...(checkedAdapterAdmissionClaim ? {
        adapterAdmissionClaim: checkedAdapterAdmissionClaim,
      } : {}),
    };
    const payload = sealPayload(core);
    const inputSha256 = sha256(canonicalJson({
      machineVersion: core.machineVersion,
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      url: core.url,
      sessionScopeId,
      sessionRefDigest: core.sessionRefDigest,
      accountBinding: session.accountBinding,
      intentDigest: sha256(intent),
      argumentDigest: sha256(canonicalJson(typedArguments)),
      ...(checkedAdapterAdmissionClaim ? {
        adapterAdmissionClaimDigest: sha256(canonicalJson(checkedAdapterAdmissionClaim)),
      } : {}),
    }));
    const initialPublic = runStatus(null, 'awaiting_edge_approval', {
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      nextEffectNodeId: lifecyclePhases(lifecycle)[0].effectNodeId,
      nextEffectRole: lifecyclePhases(lifecycle)[0].role,
      settledEdges: 0,
      lifecycleComplete: false,
      dispatched: false,
    });
    const runId = this.journal.startLifecycleRun({
      graphDigest: graph.graphDigest,
      lifecycleDigest: lifecycle.lifecycleDigest,
      sessionScopeId,
      accountBindingSha256: sha256(canonicalJson(session.accountBinding)),
      inputSha256,
      ownerGeneration: this.ownerGeneration,
      payload,
      publicState: initialPublic,
    });
    if (checkedAdapterAdmissionClaim) {
      this.privateRunArguments.set(runId, JSON.parse(canonicalJson(typedArguments)));
      this.privateRunProjections.set(runId, []);
    }
    return { ...initialPublic, runId };
  }

  async prepareNextEdge({
    runId,
    manifest,
    applicationPublicSecurityLineage = null,
    applicationBrokerOperationValueFlowAttestation = null,
  } = {}) {
    let row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    if (TERMINAL.has(row.phase)) return { ...row.publicState, runId };
    if (row.phase !== 'ready') {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_edge_not_ready',
        'lifecycle parent must be ready before another edge can be approved',
      );
    }
    const payload = validatedPayload(row);
    const session = this.sessions.get(row.sessionScopeId);
    if (!session) throw new OperationGraphLifecycleRunError('lifecycle_run_session_missing', 'exact lifecycle session is not registered');
    const phase = lifecyclePhases(payload.lifecycle)[payload.nextPhaseIndex];
    if (!phase) throw new OperationGraphLifecycleRunError('lifecycle_run_complete', 'lifecycle has no remaining edge');
    const executionArguments = payload.adapterAdmissionClaim
      ? this.privateRunArguments.get(runId) : payload.typedArguments;
    if (!executionArguments
      || sha256(canonicalJson(validateArguments(payload.graph, executionArguments, payload.lifecycle)))
        !== (payload.adapterAdmissionClaim?.argumentDigest
          ?? sha256(canonicalJson(payload.typedArguments)))) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_live_arguments_missing',
        'authenticated adapter admission lost its owner-held typed arguments',
      );
    }
    let executionProjections = payload.adapterAdmissionClaim
      ? this.privateRunProjections.get(runId) : payload.verifiedResponseProjections;
    if (payload.adapterAdmissionClaim && !executionProjections
      && payload.nextPhaseIndex > 0) {
      executionProjections = restorePrivateProjections({ row, payload, signer: this.signer });
      this.privateRunProjections.set(runId, executionProjections);
    }
    if (!Array.isArray(executionProjections)
      || executionProjections.length !== payload.nextPhaseIndex
      || (payload.adapterAdmissionClaim && executionProjections.some((item, index) => (
        sha256(canonicalJson(item))
          !== payload.verifiedResponseProjections[index]?.projectionDigest
      )))) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_live_projections_missing',
        'authenticated lifecycle lost its owner-held verified response projections',
      );
    }
    const adapterPhaseClaim = payload.adapterPhaseClaim ?? payload.adapterAdmissionClaim ?? null;
    let brokerPhaseBinding = null;
    if (typeof session.bindApplicationBrokerLifecyclePhase === 'function') {
      try {
        brokerPhaseBinding = await session.bindApplicationBrokerLifecyclePhase({
          phaseIndex: phase.index,
          arguments: executionArguments,
          verifiedResponseProjections: executionProjections,
        });
      } catch (error) {
        throw new OperationGraphLifecycleRunError(
          error.code ?? 'lifecycle_run_broker_phase_binding_failed',
          `lifecycle broker phase binding failed: ${error.message}`,
        );
      }
      if (applicationPublicSecurityLineage !== null) {
        throw new OperationGraphLifecycleRunError(
          'lifecycle_run_security_family_conflict',
          'one lifecycle phase cannot use both public and broker-materialized security',
        );
      }
      if (applicationBrokerOperationValueFlowAttestation !== null
        && canonicalJson(applicationBrokerOperationValueFlowAttestation)
          !== canonicalJson(brokerPhaseBinding.operationValueFlowAttestation)) {
        throw new OperationGraphLifecycleRunError(
          'lifecycle_run_broker_phase_substitution_refused',
          'caller-supplied broker operation differs from the owner-bound phase route',
        );
      }
      applicationBrokerOperationValueFlowAttestation =
        brokerPhaseBinding.operationValueFlowAttestation;
    }
    const started = await this.child.startGraphJob({
      graph: payload.graph,
      lifecycle: payload.lifecycle,
      effectNodeId: phase.effectNodeId,
      url: payload.url,
      sessionScopeId: payload.sessionScopeId,
      intent: payload.intent,
      arguments: executionArguments,
      devManifest: manifest,
      verifiedResponseProjections: executionProjections,
      adapterAdmissionClaim: adapterPhaseClaim,
      applicationBrokerOperationValueFlowAttestation,
      applicationPublicSecurityLineage,
    });
    let applicationSecurityJobAttestation = null;
    if (brokerPhaseBinding) {
      try {
        applicationSecurityJobAttestation =
          await this.child.attestJobApplicationLifecycleSecurity({
            jobId: started.jobId,
          });
      } catch (error) {
        throw new OperationGraphLifecycleRunError(
          error.code ?? 'lifecycle_run_broker_job_attestation_failed',
          `lifecycle broker D1 job attestation failed: ${error.message}`,
        );
      }
    }
    const preparedCore = {
      ...payload,
      activeChild: {
        jobId: started.jobId,
        effectNodeId: phase.effectNodeId,
        effectRole: phase.role,
        phaseIndex: phase.index,
        approvalChallenge: started.approval.challenge,
      },
    };
    delete preparedCore.payloadDigest;
    this.journal.transitionLifecycleRun(runId, 'edge_approval_required', {
      payload: sealPayload(preparedCore),
      publicState: runStatus(runId, 'edge_approval_required', {
        nextEffectNodeId: phase.effectNodeId,
        nextEffectRole: phase.role,
        childJobId: started.jobId,
        approval: started.approval,
        ...(applicationSecurityJobAttestation ? {
          applicationSecurityJobAttestationSha256:
            applicationSecurityJobAttestation.jobAttestationSha256,
          brokerPhaseSessionBindingDigest:
            brokerPhaseBinding.binding.bindingDigest,
        } : {}),
        settledEdges: payload.settledEdges.length,
        dispatched: false,
      }),
    });
    await this.#inject('after_child_prepared', { runId, childJobId: started.jobId, effectNodeId: phase.effectNodeId });
    return { ...this.journal.readLifecycleRun(runId).publicState, runId };
  }

  async executePreparedEdge({
    runId,
    challenge,
    yes = false,
    authenticatedAdapterExecutionId = null,
    humanGrant = null,
    displaySha256 = null,
  } = {}) {
    if (yes !== true) {
      throw new OperationGraphLifecycleRunError('approval_confirmation_required', 'lifecycle edge requires explicit --yes approval');
    }
    let row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    if (TERMINAL.has(row.phase)) return { ...row.publicState, runId };
    if (row.phase !== 'edge_approval_required') {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_edge_not_prepared',
        'lifecycle edge must hold one prepared approval before it can execute',
      );
    }
    const payload = validatedPayload(row);
    if (payload.adapterAdmissionClaim && !this.allowAuthenticatedAdapterDispatch) {
      const dispatch = authenticatedAdapterExecutionId === null
        ? null : this.journal.readAdapterSessionDispatchAuthorization(
          authenticatedAdapterExecutionId,
        );
      const continuation = payload.adapterPhaseClaim !== undefined
        && payload.adapterPhaseClaim !== payload.adapterAdmissionClaim;
      const exactKind = continuation ? 'continuation' : 'first_edge';
      const exactIdentity = continuation
        ? dispatch?.continuationId === payload.adapterPhaseClaim.continuationId
        : dispatch?.admissionId === payload.adapterAdmissionClaim.admissionId;
      if (!dispatch || dispatch.kind !== exactKind || dispatch.phase !== 'authorized'
        || !exactIdentity
        || dispatch.admissionId !== payload.adapterAdmissionClaim.admissionId
        || dispatch.runId !== runId
        || dispatch.childJobId !== payload.activeChild?.jobId
        || dispatch.approvalChallenge !== challenge) {
        throw new OperationGraphLifecycleRunError(
          'authenticated_adapter_dispatch_not_enabled',
          'authenticated adapter dispatch requires its exact durable one-use phase authorization',
        );
      }
    }
    const active = payload.activeChild;
    if (!active || challenge !== active.approvalChallenge) {
      throw new OperationGraphLifecycleRunError(
        'approval_challenge_mismatch',
        'approval challenge does not match the prepared lifecycle edge',
      );
    }
    const phase = lifecyclePhases(payload.lifecycle)[payload.nextPhaseIndex];
    if (!phase || active.effectNodeId !== phase.effectNodeId || active.effectRole !== phase.role) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_recovery_invalid',
        'prepared lifecycle child is detached from the current phase',
      );
    }
    const requestScoped = requiresRequestHumanApproval(this.child.jobs.get(active.jobId));
    const approval = this.child.approveJob({
      jobId: active.jobId,
      challenge,
      yes: true,
      authenticatedAdapterExecutionId,
      ...(requestScoped ? { humanGrant, displaySha256 } : {}),
    });
    if (requestScoped && approval?.status !== 'approved') {
      throw new OperationGraphLifecycleRunError(
        approval?.status === 'expired' ? 'lifecycle_run_child_approval_expired' : 'lifecycle_run_child_approval_refused',
        'lifecycle child did not hold an approved permit',
      );
    }
    this.journal.transitionLifecycleRun(runId, 'edge_in_flight', {
      payload,
      publicState: runStatus(runId, 'edge_in_flight', {
        activeEffectNodeId: phase.effectNodeId,
        activeEffectRole: phase.role,
        childJobId: active.jobId,
        settledEdges: payload.settledEdges.length,
        dispatched: false,
      }),
    });
    await this.#inject('after_child_approved', { runId, childJobId: active.jobId, effectNodeId: phase.effectNodeId });
    const receipt = await this.child.resumeJob(active.jobId);
    await this.#inject('after_child_settled_before_parent_import', {
      runId,
      childJobId: active.jobId,
      effectNodeId: phase.effectNodeId,
      childStatus: receipt.status,
    });
    row = this.journal.readLifecycleRun(runId);
    return this.#importChild(row, receipt);
  }

  async executeNextEdge({
    runId,
    manifest,
    applicationPublicSecurityLineage = null,
    applicationBrokerOperationValueFlowAttestation = null,
    yes = false,
  } = {}) {
    if (yes !== true) {
      throw new OperationGraphLifecycleRunError('approval_confirmation_required', 'lifecycle edge requires explicit --yes approval');
    }
    const prepared = await this.prepareNextEdge({
      runId,
      manifest,
      applicationPublicSecurityLineage,
      applicationBrokerOperationValueFlowAttestation,
    });
    return this.executePreparedEdge({
      runId,
      challenge: prepared.approval.challenge,
      yes: true,
    });
  }

  async resumeRun({ runId } = {}) {
    let row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    if (TERMINAL.has(row.phase) || row.phase === 'ready') return { ...row.publicState, runId };
    const payload = validatedPayload(row);
    const active = payload.activeChild;
    if (!active?.jobId) throw new OperationGraphLifecycleRunError('lifecycle_run_recovery_invalid', 'active child binding is missing');
    const childRow = this.journal.readJob(active.jobId);
    if (!childRow) throw new OperationGraphLifecycleRunError('lifecycle_run_child_missing', 'active lifecycle child is missing');

    if (payload.adapterAdmissionClaim && row.phase === 'edge_approval_required') {
      if (childRow.phase === 'approval_required' && row.ownerGeneration === this.ownerGeneration) {
        return { ...row.publicState, runId };
      }
      const status = runStatus(runId, 'reauth_required', {
        activeEffectNodeId: active.effectNodeId,
        activeEffectRole: active.effectRole,
        childJobId: active.jobId,
        settledEdges: payload.settledEdges.length,
        reasonCode: 'authenticated_pre_intent_approval_abandoned',
        dispatched: false,
      });
      this.journal.transitionLifecycleRun(runId, 'reauth_required', { payload, publicState: status });
      return status;
    }

    if (row.phase === 'edge_approval_required' || childRow.phase === 'approved') {
      const resetCore = { ...payload, activeChild: null };
      delete resetCore.payloadDigest;
      const status = runStatus(runId, 'awaiting_edge_approval', {
        nextEffectNodeId: active.effectNodeId,
        nextEffectRole: active.effectRole,
        settledEdges: payload.settledEdges.length,
        reasonCode: 'pre_intent_approval_not_reused',
        dispatched: false,
      });
      this.journal.transitionLifecycleRun(runId, 'ready', { payload: sealPayload(resetCore), publicState: status });
      return status;
    }

    let receipt = childRow.publicState;
    if (!new Set(['verified', 'unknown_outcome', 'reauth_required', 'expired', 'failed']).has(childRow.phase)) {
      const session = this.sessions.get(row.sessionScopeId);
      if (!session) {
        const status = runStatus(runId, 'reauth_required', {
          activeEffectNodeId: active.effectNodeId,
          activeEffectRole: active.effectRole,
          childJobId: active.jobId,
          settledEdges: payload.settledEdges.length,
          reasonCode: 'session_owner_lost',
          dispatched: true,
        });
        this.journal.transitionLifecycleRun(runId, 'reauth_required', { payload, publicState: status });
        return status;
      }
      receipt = await this.child.resumeJob(active.jobId);
    }
    row = this.journal.readLifecycleRun(runId);
    return this.#importChild(row, receipt);
  }

  reattachAuthenticatedRecoveryArguments({ runId, arguments: values } = {}) {
    const row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    const payload = validatedPayload(row);
    if (!payload.adapterAdmissionClaim || row.phase !== 'edge_in_flight'
      || !payload.activeChild?.jobId) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_recovery_not_allowed',
        'private recovery arguments can be attached only to an authenticated in-flight edge',
      );
    }
    const checked = validateArguments(payload.graph, values, payload.lifecycle);
    if (sha256(canonicalJson(checked)) !== payload.argumentDigest) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_recovery_arguments_mismatch',
        'private recovery arguments do not match the admitted lifecycle run',
      );
    }
    this.privateRunArguments.set(runId, checked);
    return this.child.reattachAuthenticatedRecoveryArguments({
      jobId: payload.activeChild.jobId,
      arguments: checked,
    });
  }

  reattachAuthenticatedContinuationState({ runId, arguments: values } = {}) {
    const row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    const payload = validatedPayload(row);
    if (!payload.adapterAdmissionClaim || row.phase !== 'ready'
      || payload.activeChild !== null || payload.nextPhaseIndex < 1) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_continuation_not_allowed',
        'private continuation state can be attached only at an authenticated settled phase boundary',
      );
    }
    const checked = validateArguments(payload.graph, values, payload.lifecycle);
    if (sha256(canonicalJson(checked)) !== payload.argumentDigest) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_recovery_arguments_mismatch',
        'private continuation arguments do not match the admitted lifecycle run',
      );
    }
    const projections = restorePrivateProjections({ row, payload, signer: this.signer });
    this.privateRunArguments.set(runId, checked);
    this.privateRunProjections.set(runId, projections);
    return {
      schema: 'apc-authenticated-adapter-continuation-attachment.v1',
      runId,
      nextPhaseIndex: payload.nextPhaseIndex,
      argumentDigest: payload.argumentDigest,
      projectionReferenceDigest: payload.privateContinuationContext.projectionReferenceDigest,
      authority: 'prepare_only_until_separate_phase_approval',
      dispatched: false,
    };
  }

  attachAuthenticatedPhaseClaim({ runId, claim, arguments: values } = {}) {
    const row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    const payload = validatedPayload(row);
    const session = this.sessions.get(row.sessionScopeId);
    if (!payload.adapterAdmissionClaim || row.phase !== 'ready'
      || payload.activeChild !== null || payload.nextPhaseIndex < 1 || !session) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_continuation_not_allowed',
        'authenticated lifecycle is not at a live settled phase boundary',
      );
    }
    const attachment = this.reattachAuthenticatedContinuationState({ runId, arguments: values });
    const checked = validateAuthenticatedAdapterPhaseClaim(claim, {
      graph: payload.graph,
      lifecycle: payload.lifecycle,
      sessionScopeId: payload.sessionScopeId,
      accountBinding: session.accountBinding,
      argumentDigest: payload.argumentDigest,
      boundManifestDigest: claim?.boundManifestDigest,
      phaseIndex: payload.nextPhaseIndex,
      projectionReferenceDigest: attachment.projectionReferenceDigest,
    });
    const execution = this.journal.readAdapterSessionExecution(checked.firstExecutionId);
    if (checked.lifecycleRunId !== runId
      || checked.ownerGenerationDigest !== sha256(this.ownerGeneration)
      || !execution || execution.phase !== 'settled'
      || execution.runId !== runId
      || execution.receipt?.receiptDigest !== checked.firstExecutionReceiptDigest) {
      throw new OperationGraphLifecycleRunError(
        'authenticated_adapter_continuation_durable_link_invalid',
        'authenticated phase claim is detached from the settled first execution',
      );
    }
    const nextCore = { ...payload, adapterPhaseClaim: checked };
    delete nextCore.payloadDigest;
    const phase = lifecyclePhases(payload.lifecycle)[payload.nextPhaseIndex];
    const publicState = runStatus(runId, 'awaiting_edge_approval', {
      continuationId: checked.continuationId,
      nextEffectNodeId: phase.effectNodeId,
      nextEffectRole: phase.role,
      settledEdges: payload.settledEdges.length,
      lifecycleComplete: false,
      dispatched: false,
    });
    this.journal.updateReadyLifecycleRun(runId, {
      previousOwnerGeneration: row.ownerGeneration,
      ownerGeneration: this.ownerGeneration,
      payload: sealPayload(nextCore),
      publicState,
    });
    return publicState;
  }

  status(runId) {
    const row = this.journal.readLifecycleRun(runId);
    if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
    validatedPayload(row);
    return { ...row.publicState, runId };
  }

  #importChild(row, receipt) {
    const payload = validatedPayload(row);
    const active = payload.activeChild;
    if (!active || receipt?.jobId !== active.jobId
      || receipt.graph?.graphDigest !== payload.graph.graphDigest
      || receipt.dev?.lifecycleDigest !== payload.lifecycle.lifecycleDigest
      || receipt.dev?.lifecycleEffectRole !== active.effectRole) {
      throw new OperationGraphLifecycleRunError('lifecycle_run_child_mismatch', 'child receipt is outside the active lifecycle edge');
    }
    if (receipt.status !== 'verified') {
      if (!new Set(['unknown_outcome', 'reauth_required', 'expired', 'failed', 'dispatching', 'verifying']).has(receipt.status)) {
        throw new OperationGraphLifecycleRunError('lifecycle_run_child_status_invalid', 'child emitted an invalid lifecycle status');
      }
      if (new Set(['dispatching', 'verifying']).has(receipt.status)) return { ...row.publicState, runId: row.runId };
      const haltedCore = { ...payload, activeChild: null };
      delete haltedCore.payloadDigest;
      const status = runStatus(row.runId, 'halted_unknown', {
        failedEffectNodeId: active.effectNodeId,
        failedEffectRole: active.effectRole,
        childJobId: active.jobId,
        childStatus: receipt.status,
        reasonCode: receipt.reasonCode ?? 'child_not_verified',
        settledEdges: payload.settledEdges.length,
        lifecycleComplete: false,
        dispatched: receipt.dispatched ?? false,
      });
      this.journal.transitionLifecycleRun(row.runId, 'halted_unknown', {
        payload: sealPayload(haltedCore),
        publicState: status,
      });
      return status;
    }

    const haltForProjectionRecovery = () => {
      const haltedCore = { ...payload, activeChild: null };
      delete haltedCore.payloadDigest;
      const status = runStatus(row.runId, 'halted_unknown', {
        failedEffectNodeId: active.effectNodeId,
        failedEffectRole: active.effectRole,
        childJobId: active.jobId,
        childStatus: receipt.status,
        reasonCode: 'child_projection_unavailable_after_recovery',
        settledEdges: payload.settledEdges.length,
        lifecycleComplete: false,
        dispatched: receipt.dispatched ?? true,
      });
      this.journal.transitionLifecycleRun(row.runId, 'halted_unknown', {
        payload: sealPayload(haltedCore),
        publicState: status,
      });
      return status;
    };
    if (receipt.graph?.projectionRecovery === 'historical_settlement_only') {
      return haltForProjectionRecovery();
    }
    let privateProjection = null;
    if (payload.adapterAdmissionClaim) {
      try {
        privateProjection = this.child
          .consumeAuthenticatedVerifiedResponseProjection(active.jobId);
      } catch (error) {
        if (error.code === 'authenticated_adapter_projection_unavailable') {
          return haltForProjectionRecovery();
        }
        throw error;
      }
    }
    const projection = privateProjection ?? projectionRecord(receipt);
    const envelope = declaredLifecycleMode(payload.lifecycle) ? responseEnvelope(receipt) : null;
    const privateReference = payload.adapterAdmissionClaim
      ? receipt.verifiedResponseProjection : null;
    if (privateReference && (privateReference.schema !== 'apc-private-response-projection-reference.v1'
      || privateReference.nodeId !== projection.projection.nodeId
      || privateReference.projectionDigest !== sha256(canonicalJson(projection))
      || privateReference.requestDigest !== projection.requestDigest
      || privateReference.responseSha256 !== projection.responseSha256
      || privateReference.verified !== true)) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_projection_missing',
        'authenticated child private projection is detached from its durable reference',
      );
    }
    const settledEdges = [...payload.settledEdges, {
      phaseIndex: active.phaseIndex,
      effectNodeId: active.effectNodeId,
      effectRole: active.effectRole,
      childJobId: active.jobId,
      capabilityId: receipt.capabilityId,
      settlementDigest: receipt.graph.settlementDigest,
      evaluationDigest: receipt.graph.evaluationDigest,
      evidenceLoopRootDigest: receipt.evidenceLoop.rootDigest,
      projectionNodeId: projection.projection.nodeId,
      projectionDigest: sha256(canonicalJson(projection)),
      ...(envelope ? { responseEnvelopeDigest: sha256(canonicalJson(envelope)) } : {}),
    }];
    const verifiedResponseProjections = payload.adapterAdmissionClaim
      ? payload.verifiedResponseProjections
        .filter(item => item.nodeId !== projection.projection.nodeId)
        .concat([privateReference])
      : payload.verifiedResponseProjections
        .filter(item => item.projection.nodeId !== projection.projection.nodeId)
        .concat([projection]);
    let privateContinuationProjections = null;
    if (payload.adapterAdmissionClaim) {
      const live = this.privateRunProjections.get(row.runId) ?? [];
      privateContinuationProjections = live
        .filter(item => item.projection.nodeId !== projection.projection.nodeId).concat([projection]);
      this.privateRunProjections.set(row.runId, privateContinuationProjections);
    }
    const nextPhaseIndex = payload.nextPhaseIndex + 1;
    const phases = lifecyclePhases(payload.lifecycle);
    const completed = nextPhaseIndex === phases.length;
    const terminalSettlement = payload.lifecycle.settlements.find(
      item => item.settlementDigest === receipt.graph?.settlementDigest,
    );
    const terminalBaselineRestored = terminalSettlement?.schema
      === 'apc-operation-graph-status-settlement.v1'
      && terminalSettlement.evidence.some(item =>
        item?.role === 'authenticated-live-baseline')
      && receipt.readback?.outcome === 'effect';
    const terminalAbsenceProved = terminalSettlement?.schema
      === 'apc-operation-graph-correlation-settlement.v1'
      ? projection.projection.correlationEvaluation?.correlationDigest
          === terminalSettlement.correlationDigest
        && projection.projection.correlationEvaluation?.matchCount === 0
      : terminalBaselineRestored || [404, 410].includes(receipt.readback?.status);
    if (completed && (active.effectRole !== 'cleanup' || !terminalAbsenceProved
      || receipt.readback?.outcome !== 'effect')) {
      throw new OperationGraphLifecycleRunError(
        'lifecycle_run_cleanup_absence_unproved',
        'lifecycle completion requires independently settled cleanup absence',
      );
    }
    const next = phases[nextPhaseIndex] ?? null;
    const nextCore = {
      ...payload,
      nextPhaseIndex,
      activeChild: null,
      settledEdges,
      verifiedResponseProjections,
      ...(envelope ? {
        verifiedResponseEnvelopes: payload.verifiedResponseEnvelopes
          .filter(item => item.nodeId !== envelope.nodeId)
          .concat([envelope]),
      } : {}),
    };
    if (payload.adapterAdmissionClaim) {
      const context = privateContinuationContext(
        row,
        nextCore,
        nextPhaseIndex,
        verifiedResponseProjections,
      );
      nextCore.privateContinuationContext = context;
      nextCore.privateContinuationCapsule = sealPrivateContinuationCapsule({
        state: {
          schema: 'apc-private-continuation-state.v1',
          responseProjections: privateContinuationProjections,
        },
        context,
        signer: this.signer,
      });
    }
    delete nextCore.payloadDigest;
    const status = runStatus(row.runId, completed ? 'complete' : 'awaiting_edge_approval', {
      settledEffectNodeId: active.effectNodeId,
      settledEffectRole: active.effectRole,
      settledEdges: settledEdges.length,
      evidenceLoopRootDigest: receipt.evidenceLoop.rootDigest,
      nextEffectNodeId: next?.effectNodeId ?? null,
      nextEffectRole: next?.role ?? null,
      lifecycleComplete: completed,
      cleanupAbsenceProved: completed,
      dispatched: true,
    });
    this.journal.transitionLifecycleRun(row.runId, completed ? 'complete' : 'ready', {
      payload: sealPayload(nextCore),
      publicState: status,
    });
    return status;
  }

  async #inject(phase, context) {
    if (typeof this.parentFaultInjector === 'function') await this.parentFaultInjector(phase, context);
  }

  async close() {
    await this.child.close();
    this.sessions.clear();
    this.privateRunArguments.clear();
    this.privateRunProjections.clear();
    if (this.ownsJournal) this.journal.close();
  }
}
