import { executeStandalonePreparedEdge } from './request-standalone-relay.mjs';
import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateDeclaredInvocationArguments } from './declared-invocation-contract.mjs';
import {
  OperationGraphLifecycleRunEngine,
  validateOperationGraphLifecycleRunRecord,
} from './operation-graph-lifecycle-run.mjs';
import { buildProviderEffectManifest } from './provider-preflight.mjs';
import {
  recompilePublisherSdkLifecycleCandidate,
  validatePublisherSdkLifecycleCandidate,
} from './publisher-sdk-lifecycle.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class PublisherLifecycleRunError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PublisherLifecycleRunError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_artifact_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function canonicalHttpsOrigin(value, field) {
  let origin;
  try {
    origin = new URL(value);
  } catch {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_origin_invalid',
      `${field} must be one canonical HTTPS origin`,
    );
  }
  // Address admission belongs to the selected mediated transport. This generic
  // lifecycle does not maintain a second host catalog or DNS-policy copy.
  if (origin.protocol !== 'https:' || origin.origin !== value || origin.username || origin.password
    || origin.search || origin.hash || !origin.hostname) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_origin_invalid',
      `${field} must be one canonical HTTPS origin`,
    );
  }
  return origin.origin;
}

function validateSession(session, accountBinding, expectedOrigin) {
  if (!session || session.origin !== expectedOrigin || typeof session.sessionScopeId !== 'string'
    || typeof session.sessionRef !== 'string'
    || canonicalJson(session.accountBinding) !== canonicalJson(accountBinding)) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_session_mismatch',
      'publisher lifecycle is detached from its exact broker account, origin, or session',
    );
  }
}

function validateNoExportBrokerWitness(brokerWitness, { origin, sessionScopeId }) {
  const githubWitness = brokerWitness?.schema === 'apc-github-keyring-broker-witness.v1';
  const genericWitness = brokerWitness?.schema === 'apc-no-export-credential-broker-witness.v1';
  if ((!githubWitness && !genericWitness)
    || brokerWitness.targetOrigin !== origin
    || brokerWitness.sessionScopeId !== sessionScopeId
    || brokerWitness.credentialMaterialExposed !== false
    || brokerWitness.credentialMaterialPersistedByApc !== false
    || brokerWitness.authorityReturnedToCaller !== false) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_broker_witness_invalid',
      'publisher lifecycle lacks one exact no-export credential-broker witness',
    );
  }
  return brokerWitness;
}

function sameApprovalAction(left, right) {
  return canonicalJson({
    bodySha256: left?.bodySha256,
    destinationOrigin: left?.destinationOrigin,
    destinationPath: left?.destinationPath,
    effect: left?.effect,
    method: left?.method,
  }) === canonicalJson({
    bodySha256: right?.bodySha256,
    destinationOrigin: right?.destinationOrigin,
    destinationPath: right?.destinationPath,
    effect: right?.effect,
    method: right?.method,
  });
}

function runPayload({ journal, runId, compiled, session, accountBinding }) {
  const row = journal.readLifecycleRun(runId);
  if (!row) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_run_missing',
      'publisher lifecycle run is missing from the exact journal',
    );
  }
  const payload = validateOperationGraphLifecycleRunRecord(row);
  if (row.sessionScopeId !== session.sessionScopeId
    || payload.sessionScopeId !== session.sessionScopeId
    || payload.sessionRefDigest !== sha256(session.sessionRef)
    || sha256(canonicalJson(accountBinding)) !== row.accountBindingSha256
    || canonicalJson(payload.graph.accountBinding) !== canonicalJson(accountBinding)
    || payload.graph.graphDigest !== compiled.graph.graphDigest
    || payload.lifecycle.lifecycleDigest !== compiled.lifecycle.lifecycleDigest
    || payload.lifecycle.invocationContract.contractDigest
      !== compiled.invocationContract.contractDigest) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_run_binding_mismatch',
      'publisher lifecycle run is detached from its compiler, broker account, or session roots',
    );
  }
  return { row, payload };
}

export function validatePublisherLifecyclePreflight(input) {
  exactKeys(input, [
    'accountBindingDigest', 'boundaries', 'brokerWitnessSha256', 'candidateDigest', 'graphDigest',
    'invocationContractDigest', 'lifecycleDigest', 'preflightDigest', 'preflightId',
    'run', 'schema', 'sessionRefDigest', 'sessionScopeDigest', 'status', 'targetOrigin',
  ], 'preflight');
  if (input.schema !== 'apc-publisher-lifecycle-preflight.v1'
    || input.status !== 'approval_required' || !UUID.test(input.preflightId ?? '')
    || ![
      input.accountBindingDigest,
      input.brokerWitnessSha256,
      input.candidateDigest,
      input.graphDigest,
      input.invocationContractDigest,
      input.lifecycleDigest,
      input.preflightDigest,
      input.sessionRefDigest,
      input.sessionScopeDigest,
    ].every(value => SHA256_HEX.test(value ?? ''))
    || input.run?.firstEffectNodeId !== 'provision'
    || input.run?.firstEffectRole !== 'provision'
    || !UUID.test(input.run?.runId ?? '') || !UUID.test(input.run?.childJobId ?? '')
    || !SHA256_HEX.test(input.run?.approval?.challenge ?? '')
    || input.boundaries?.mutationRequests !== 0
    || input.boundaries?.approvalConsumed !== false
    || input.boundaries?.effectDispatchAuthority !== false) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_artifact_invalid',
      'publisher lifecycle preflight envelope is invalid',
    );
  }
  canonicalHttpsOrigin(input.targetOrigin, 'preflight target origin');
  const core = JSON.parse(canonicalJson(input));
  delete core.preflightDigest;
  if (input.preflightDigest !== sha256(canonicalJson(core))) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_artifact_digest_mismatch',
      'publisher lifecycle preflight digest is invalid',
    );
  }
  return JSON.parse(canonicalJson(input));
}

export async function preparePublisherLifecyclePreflight({
  candidate,
  accountBinding,
  session,
  brokerWitness,
  signer,
  journal,
  arguments: values,
  intent,
  now = () => Date.now(),
  preflightId = randomUUID(),
} = {}) {
  const checkedCandidate = validatePublisherSdkLifecycleCandidate(candidate);
  const compiled = recompilePublisherSdkLifecycleCandidate(checkedCandidate, { accountBinding });
  const targetOrigin = canonicalHttpsOrigin(compiled.graph.origin, 'compiled candidate origin');
  validateSession(session, accountBinding, targetOrigin);
  validateNoExportBrokerWitness(brokerWitness, { origin: targetOrigin, sessionScopeId: session.sessionScopeId });
  if (session.sessionRef !== `apc-publisher-session://${preflightId}`) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_session_mismatch',
      'publisher lifecycle preflight session reference is not bound to its preflight ID',
    );
  }
  if (typeof intent !== 'string' || intent.length < 1 || Buffer.byteLength(intent, 'utf8') > 4_096) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_intent_invalid',
      'publisher lifecycle intent is invalid',
    );
  }
  validateDeclaredInvocationArguments(compiled.graph, compiled.invocationContract, values);
  const parent = new OperationGraphLifecycleRunEngine({ journal, signer, now });
  parent.registerSession(session);
  try {
    const started = parent.startRun({
      graph: compiled.graph,
      lifecycle: compiled.lifecycle,
      url: `${compiled.graph.origin}/`,
      sessionScopeId: session.sessionScopeId,
      intent,
      arguments: values,
    });
    const prepared = await parent.prepareNextEdge({
      runId: started.runId,
      manifest: buildProviderEffectManifest({
        graph: compiled.graph,
        lifecycle: compiled.lifecycle,
        effectNodeId: 'provision',
        values,
        intent,
        nowMs: now(),
      }),
    });
    if (prepared.nextEffectNodeId !== 'provision' || prepared.nextEffectRole !== 'provision'
      || !SHA256_HEX.test(prepared.approval?.challenge ?? '')) {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_preflight_invalid',
        'publisher lifecycle did not stop at one exact provision approval',
      );
    }
    const core = {
      schema: 'apc-publisher-lifecycle-preflight.v1',
      status: 'approval_required',
      preflightId,
      targetOrigin: compiled.graph.origin,
      candidateDigest: checkedCandidate.candidateDigest,
      brokerWitnessSha256: sha256(canonicalJson(brokerWitness)),
      graphDigest: compiled.graph.graphDigest,
      lifecycleDigest: compiled.lifecycle.lifecycleDigest,
      invocationContractDigest: compiled.invocationContract.contractDigest,
      accountBindingDigest: sha256(canonicalJson(accountBinding)),
      sessionScopeDigest: sha256(session.sessionScopeId),
      sessionRefDigest: sha256(session.sessionRef),
      run: {
        runId: prepared.runId,
        childJobId: prepared.childJobId,
        firstEffectNodeId: prepared.nextEffectNodeId,
        firstEffectRole: prepared.nextEffectRole,
        approval: prepared.approval,
      },
      boundaries: {
        readRequests: 1,
        mutationRequests: 0,
        approvalConsumed: false,
        effectDispatchAuthority: false,
        automaticAdvance: false,
        automaticRedispatch: false,
      },
    };
    return { ...core, preflightDigest: sha256(canonicalJson(core)) };
  } finally {
    await parent.close();
  }
}

function validateExecutionBinding({ preflight, candidate, compiled, session, accountBinding }) {
  if (preflight.candidateDigest !== candidate.candidateDigest
    || preflight.graphDigest !== compiled.graph.graphDigest
    || preflight.lifecycleDigest !== compiled.lifecycle.lifecycleDigest
    || preflight.invocationContractDigest !== compiled.invocationContract.contractDigest
    || preflight.accountBindingDigest !== sha256(canonicalJson(accountBinding))
    || preflight.sessionScopeDigest !== sha256(session.sessionScopeId)
    || preflight.sessionRefDigest !== sha256(session.sessionRef)
    || preflight.targetOrigin !== compiled.graph.origin
    || session.origin !== compiled.graph.origin
    || session.sessionRef !== `apc-publisher-session://${preflight.preflightId}`) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_run_binding_mismatch',
      'publisher lifecycle execution is detached from its exact preflight roots',
    );
  }
}

function firstEffectResult(preflight, row, payload, journal) {
  if (row.phase === 'halted_unknown') {
    const core = {
      schema: 'apc-publisher-lifecycle-first-effect.v1',
      status: 'first_effect_unknown',
      preflightDigest: preflight.preflightDigest,
      runId: row.runId,
      graphDigest: payload.graph.graphDigest,
      lifecycleDigest: payload.lifecycle.lifecycleDigest,
      reasonCode: row.publicState.reasonCode ?? 'child_not_verified',
      boundaries: {
        effectRedispatchAllowed: false,
        automaticAdvance: false,
        cleanupDispatched: false,
      },
    };
    return { ...core, resultDigest: sha256(canonicalJson(core)) };
  }
  if (row.phase !== 'ready' || payload.nextPhaseIndex !== 1 || payload.settledEdges.length !== 1) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_first_effect_unsettled',
      'publisher lifecycle provision did not reach one independent settlement',
    );
  }
  const settled = payload.settledEdges[0];
  const child = journal.readJob(settled.childJobId);
  if (settled.effectNodeId !== 'provision' || settled.effectRole !== 'provision'
    || child?.phase !== 'verified' || child.publicState?.mutationDispatchCount !== 1
    || child.publicState?.evidenceLoop?.rootDigest !== settled.evidenceLoopRootDigest) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_first_effect_evidence_invalid',
      'publisher lifecycle provision lacks one-shot dispatch and independent readback evidence',
    );
  }
  const core = {
    schema: 'apc-publisher-lifecycle-first-effect.v1',
    status: 'first_effect_verified',
    preflightDigest: preflight.preflightDigest,
    runId: row.runId,
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    settlement: {
      effectNodeId: settled.effectNodeId,
      effectRole: settled.effectRole,
      childJobId: settled.childJobId,
      settlementDigest: settled.settlementDigest,
      evaluationDigest: settled.evaluationDigest,
      evidenceLoopRootDigest: settled.evidenceLoopRootDigest,
      mutationDispatchCount: 1,
      independentReadback: true,
    },
    continuation: {
      status: 'separately_approved_cleanup_required',
      nextEffectNodeId: row.publicState.nextEffectNodeId,
      nextEffectRole: row.publicState.nextEffectRole,
      lifecycleComplete: false,
    },
    boundaries: {
      effectRedispatchAllowed: false,
      automaticAdvance: false,
      cleanupDispatched: false,
    },
  };
  return { ...core, resultDigest: sha256(canonicalJson(core)) };
}

export async function executePublisherLifecycleProvision({
  preflight,
  candidate,
  accountBinding,
  session,
  signer,
  journal,
  challenge,
  yes = false,
  now = () => Date.now(),
} = {}) {
  if (yes !== true) {
    throw new PublisherLifecycleRunError(
      'approval_confirmation_required',
      'publisher lifecycle provision requires explicit --yes approval',
    );
  }
  const checkedPreflight = validatePublisherLifecyclePreflight(preflight);
  const checkedCandidate = validatePublisherSdkLifecycleCandidate(candidate);
  const compiled = recompilePublisherSdkLifecycleCandidate(checkedCandidate, { accountBinding });
  const targetOrigin = canonicalHttpsOrigin(compiled.graph.origin, 'compiled candidate origin');
  validateSession(session, accountBinding, targetOrigin);
  validateExecutionBinding({
    preflight: checkedPreflight,
    candidate: checkedCandidate,
    compiled,
    session,
    accountBinding,
  });
  if (challenge !== checkedPreflight.run.approval.challenge
    || now() > checkedPreflight.run.approval.expiresMs) {
    throw new PublisherLifecycleRunError(
      challenge !== checkedPreflight.run.approval.challenge
        ? 'approval_challenge_mismatch' : 'publisher_lifecycle_approval_expired',
      'publisher lifecycle provision approval is invalid or expired',
    );
  }
  const parent = new OperationGraphLifecycleRunEngine({ journal, signer, now });
  parent.registerSession(session);
  try {
    let { row, payload } = runPayload({
      journal,
      runId: checkedPreflight.run.runId,
      compiled,
      session,
      accountBinding,
    });
    if ((row.phase === 'ready' && payload.nextPhaseIndex === 1)
      || row.phase === 'halted_unknown') {
      return firstEffectResult(checkedPreflight, row, payload, journal);
    }
    if (row.phase === 'edge_approval_required') {
      if (payload.activeChild?.jobId !== checkedPreflight.run.childJobId
        || !sameApprovalAction(row.publicState.approval, checkedPreflight.run.approval)) {
        throw new PublisherLifecycleRunError(
          'publisher_lifecycle_approval_drift',
          'prepared provision differs from the exact preflight approval',
        );
      }
      await parent.resumeRun({ runId: row.runId });
      ({ row, payload } = runPayload({
        journal, runId: row.runId, compiled, session, accountBinding,
      }));
    } else if (row.phase !== 'ready' || payload.nextPhaseIndex !== 0
      || payload.activeChild !== null) {
      await parent.resumeRun({ runId: row.runId });
      ({ row, payload } = runPayload({
        journal, runId: row.runId, compiled, session, accountBinding,
      }));
    }
    if (row.phase !== 'ready' || payload.nextPhaseIndex !== 0 || payload.activeChild !== null) {
      return firstEffectResult(checkedPreflight, row, payload, journal);
    }
    const prepared = await parent.prepareNextEdge({
      runId: row.runId,
      manifest: buildProviderEffectManifest({
        graph: payload.graph,
        lifecycle: payload.lifecycle,
        effectNodeId: 'provision',
        values: payload.typedArguments,
        intent: payload.intent,
        nowMs: now(),
        expiresMs: checkedPreflight.run.approval.expiresMs,
      }),
    });
    if (!sameApprovalAction(prepared.approval, checkedPreflight.run.approval)) {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_approval_drift',
        'fresh provision precondition materialized a different approved action',
      );
    }
    await executeStandalonePreparedEdge({ parent,
      runId: row.runId,
      challenge: prepared.approval.challenge,
      yes: true,
    });
    ({ row, payload } = runPayload({
      journal, runId: checkedPreflight.run.runId, compiled, session, accountBinding,
    }));
    return firstEffectResult(checkedPreflight, row, payload, journal);
  } finally {
    await parent.close();
  }
}

export function validatePublisherLifecycleFirstEffect(input) {
  if (!input || input.schema !== 'apc-publisher-lifecycle-first-effect.v1'
    || input.status !== 'first_effect_verified' || !SHA256_HEX.test(input.resultDigest ?? '')
    || !SHA256_HEX.test(input.preflightDigest ?? '') || !UUID.test(input.runId ?? '')
    || input.settlement?.effectRole !== 'provision'
    || input.settlement?.mutationDispatchCount !== 1
    || input.settlement?.independentReadback !== true
    || input.continuation?.nextEffectRole !== 'cleanup'
    || input.boundaries?.cleanupDispatched !== false) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_artifact_invalid',
      'publisher lifecycle first-effect artifact is invalid',
    );
  }
  const core = JSON.parse(canonicalJson(input));
  delete core.resultDigest;
  if (input.resultDigest !== sha256(canonicalJson(core))) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_artifact_digest_mismatch',
      'publisher lifecycle first-effect digest is invalid',
    );
  }
  return JSON.parse(canonicalJson(input));
}

export async function executePublisherLifecycleCleanup({
  preflight,
  firstEffect,
  candidate,
  accountBinding,
  session,
  signer,
  journal,
  yes = false,
  now = () => Date.now(),
} = {}) {
  if (yes !== true) {
    throw new PublisherLifecycleRunError(
      'approval_confirmation_required',
      'publisher lifecycle cleanup requires explicit --yes approval',
    );
  }
  const checkedPreflight = validatePublisherLifecyclePreflight(preflight);
  const checkedFirst = validatePublisherLifecycleFirstEffect(firstEffect);
  const checkedCandidate = validatePublisherSdkLifecycleCandidate(candidate);
  const compiled = recompilePublisherSdkLifecycleCandidate(checkedCandidate, { accountBinding });
  const targetOrigin = canonicalHttpsOrigin(compiled.graph.origin, 'compiled candidate origin');
  validateSession(session, accountBinding, targetOrigin);
  validateExecutionBinding({
    preflight: checkedPreflight,
    candidate: checkedCandidate,
    compiled,
    session,
    accountBinding,
  });
  if (checkedFirst.preflightDigest !== checkedPreflight.preflightDigest
    || checkedFirst.runId !== checkedPreflight.run.runId
    || checkedFirst.graphDigest !== compiled.graph.graphDigest
    || checkedFirst.lifecycleDigest !== compiled.lifecycle.lifecycleDigest) {
    throw new PublisherLifecycleRunError(
      'publisher_lifecycle_run_binding_mismatch',
      'publisher cleanup is detached from its independently settled provision',
    );
  }
  const parent = new OperationGraphLifecycleRunEngine({ journal, signer, now });
  parent.registerSession(session);
  try {
    let { row, payload } = runPayload({
      journal,
      runId: checkedFirst.runId,
      compiled,
      session,
      accountBinding,
    });
    if (row.phase !== 'ready' || payload.nextPhaseIndex !== 1
      || payload.settledEdges.length !== 1 || payload.activeChild !== null) {
      await parent.resumeRun({ runId: row.runId });
      ({ row, payload } = runPayload({
        journal, runId: row.runId, compiled, session, accountBinding,
      }));
    }
    if (row.phase !== 'ready' || payload.nextPhaseIndex !== 1
      || payload.settledEdges.length !== 1 || payload.activeChild !== null) {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_cleanup_state_invalid',
        'publisher lifecycle is not at its separately approved cleanup boundary',
      );
    }
    const prepared = await parent.prepareNextEdge({
      runId: row.runId,
      manifest: buildProviderEffectManifest({
        graph: payload.graph,
        lifecycle: payload.lifecycle,
        effectNodeId: 'cleanup',
        values: payload.typedArguments,
        intent: payload.intent,
        nowMs: now(),
      }),
    });
    if (prepared.nextEffectNodeId !== 'cleanup' || prepared.nextEffectRole !== 'cleanup') {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_cleanup_state_invalid',
        'publisher lifecycle did not prepare one exact cleanup action',
      );
    }
    await executeStandalonePreparedEdge({ parent,
      runId: row.runId,
      challenge: prepared.approval.challenge,
      yes: true,
    });
    ({ row, payload } = runPayload({
      journal, runId: row.runId, compiled, session, accountBinding,
    }));
    if (row.phase !== 'complete' || payload.nextPhaseIndex !== 2
      || payload.settledEdges.length !== 2) {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_cleanup_unsettled',
        'publisher lifecycle cleanup did not reach verified terminal absence',
      );
    }
    const settled = payload.settledEdges[1];
    const child = journal.readJob(settled.childJobId);
    if (settled.effectNodeId !== 'cleanup' || settled.effectRole !== 'cleanup'
      || child?.phase !== 'verified' || child.publicState?.mutationDispatchCount !== 1
      || child.publicState?.readback?.status !== 404
      || child.publicState?.evidenceLoop?.rootDigest !== settled.evidenceLoopRootDigest) {
      throw new PublisherLifecycleRunError(
        'publisher_lifecycle_cleanup_evidence_invalid',
        'publisher cleanup lacks one-shot DELETE and independent terminal-absence evidence',
      );
    }
    const core = {
      schema: 'apc-publisher-lifecycle-result.v1',
      status: 'lifecycle_verified',
      preflightDigest: checkedPreflight.preflightDigest,
      firstEffectResultDigest: checkedFirst.resultDigest,
      runId: row.runId,
      graphDigest: payload.graph.graphDigest,
      lifecycleDigest: payload.lifecycle.lifecycleDigest,
      cleanupSettlement: {
        effectNodeId: settled.effectNodeId,
        effectRole: settled.effectRole,
        childJobId: settled.childJobId,
        settlementDigest: settled.settlementDigest,
        evaluationDigest: settled.evaluationDigest,
        evidenceLoopRootDigest: settled.evidenceLoopRootDigest,
        mutationDispatchCount: 1,
        independentAbsenceReadbackStatus: 404,
      },
      lifecycle: {
        settledEdges: 2,
        lifecycleComplete: true,
        cleanupAbsenceProved: true,
      },
      boundaries: {
        cleanupRedispatchAllowed: false,
        automaticAdvance: false,
      },
    };
    return { ...core, resultDigest: sha256(canonicalJson(core)) };
  } finally {
    await parent.close();
  }
}
