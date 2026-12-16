import { executeStandalonePreparedEdge } from './request-standalone-relay.mjs';
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileColdLifecyclePlan } from './cold-lifecycle-plan.mjs';
import {
  OperationGraphLifecycleRunEngine,
  validateOperationGraphLifecycleRunRecord,
} from './operation-graph-lifecycle-run.mjs';
import {
  buildProviderEffectManifest,
  qualifyProviderAccount,
  validateProviderPreflightProfile,
} from './provider-preflight.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProviderFirstEffectError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProviderFirstEffectError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ProviderFirstEffectError(
      'provider_preflight_artifact_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

export function validateProviderPreflightArtifact(input) {
  exactKeys(input, [
    'accountBindingDigest', 'boundaries', 'descriptionRootSha256', 'graphDigest',
    'invocationContractDigest', 'lifecycleDigest', 'preflightDigest', 'preflightId',
    'profileFileSha256', 'profileId', 'qualification', 'referenceSetSha256', 'run',
    'schema', 'sessionRefDigest', 'sessionScopeDigest', 'status', 'targetOrigin',
    'providerAccountIdentityDigest',
  ], 'preflight');
  if (input.schema !== 'apc-provider-preflight.v1' || input.status !== 'approval_required'
    || !UUID.test(input.preflightId ?? '') || !SHA256_HEX.test(input.preflightDigest ?? '')
    || !SHA256_HEX.test(input.profileFileSha256 ?? '')
    || !SHA256_HEX.test(input.accountBindingDigest ?? '')
    || !SHA256_HEX.test(input.providerAccountIdentityDigest ?? '')
    || !SHA256_HEX.test(input.sessionScopeDigest ?? '')
    || !SHA256_HEX.test(input.sessionRefDigest ?? '')
    || !SHA256_HEX.test(input.descriptionRootSha256 ?? '')
    || !SHA256_HEX.test(input.referenceSetSha256 ?? '')
    || !SHA256_HEX.test(input.graphDigest ?? '')
    || !SHA256_HEX.test(input.lifecycleDigest ?? '')
    || !SHA256_HEX.test(input.invocationContractDigest ?? '')) {
    throw new ProviderFirstEffectError(
      'provider_preflight_artifact_invalid',
      'provider preflight artifact header is invalid',
    );
  }
  const core = JSON.parse(canonicalJson(input));
  delete core.preflightDigest;
  if (sha256(canonicalJson(core)) !== input.preflightDigest) {
    throw new ProviderFirstEffectError(
      'provider_preflight_artifact_digest_mismatch',
      'provider preflight artifact digest does not match its exact content',
    );
  }
  exactKeys(input.run, [
    'approval', 'childJobId', 'firstEffectNodeId', 'firstEffectRole', 'runId',
  ], 'preflight.run');
  exactKeys(input.run.approval, [
    'bodySha256', 'challenge', 'destinationOrigin', 'destinationPath', 'effect',
    'expiresMs', 'method',
  ], 'preflight.run.approval');
  if (!UUID.test(input.run.runId ?? '') || !UUID.test(input.run.childJobId ?? '')
    || !SHA256_HEX.test(input.run.approval.challenge ?? '')
    || !SHA256_HEX.test(input.run.approval.bodySha256 ?? '')
    || !Number.isSafeInteger(input.run.approval.expiresMs)
    || input.run.firstEffectRole !== 'provision') {
    throw new ProviderFirstEffectError(
      'provider_preflight_artifact_invalid',
      'provider preflight run or approval is invalid',
    );
  }
  if (input.boundaries?.mutationRequests !== 0
    || input.boundaries?.approvalConsumed !== false
    || input.boundaries?.effectDispatchAuthority !== false) {
    throw new ProviderFirstEffectError(
      'provider_preflight_artifact_invalid',
      'provider preflight artifact does not preserve its stopped-before-effect boundary',
    );
  }
  return JSON.parse(canonicalJson(input));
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

function validateRunBinding({
  row,
  compiled,
  preflight,
  profile,
  session,
  accountBinding,
  maximumPhaseIndex = 1,
  maximumSettledEdges = 1,
}) {
  const payload = validateOperationGraphLifecycleRunRecord(row);
  if (row.runId !== preflight.run.runId || row.sessionScopeId !== session.sessionScopeId
    || payload.sessionScopeId !== session.sessionScopeId
    || payload.sessionRefDigest !== sha256(session.sessionRef)
    || preflight.sessionRefDigest !== sha256(session.sessionRef)
    || preflight.sessionScopeDigest !== sha256(session.sessionScopeId)
    || preflight.accountBindingDigest !== sha256(canonicalJson(accountBinding))
    || canonicalJson(payload.graph.accountBinding) !== canonicalJson(accountBinding)
    || payload.graph.graphDigest !== compiled.graph.graphDigest
    || payload.lifecycle.lifecycleDigest !== compiled.lifecycle.lifecycleDigest
    || payload.lifecycle.invocationContract.contractDigest
      !== compiled.invocationContract.contractDigest
    || preflight.graphDigest !== compiled.graph.graphDigest
    || preflight.lifecycleDigest !== compiled.lifecycle.lifecycleDigest
    || preflight.invocationContractDigest !== compiled.invocationContract.contractDigest
    || preflight.descriptionRootSha256 !== compiled.descriptionRootSha256
    || preflight.referenceSetSha256 !== compiled.referenceSetSha256
    || preflight.run.firstEffectNodeId !== profile.firstEffectNodeId
    || payload.lifecycle.phases[0]?.effectNodeId !== profile.firstEffectNodeId
    || payload.nextPhaseIndex > maximumPhaseIndex
    || payload.settledEdges.length > maximumSettledEdges) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_binding_mismatch',
      'provider first-effect execution is detached from its exact preflight, account, or compiler roots',
    );
  }
  return payload;
}

function finalResult({ preflight, profile, row, accountRead, journal }) {
  const payload = validateOperationGraphLifecycleRunRecord(row);
  if (row.phase === 'halted_unknown') {
    const core = {
      schema: 'apc-provider-first-effect.v1',
      status: 'first_effect_unknown',
      preflightDigest: preflight.preflightDigest,
      profileId: profile.profileId,
      targetOrigin: profile.targetOrigin,
      graphDigest: payload.graph.graphDigest,
      lifecycleDigest: payload.lifecycle.lifecycleDigest,
      runId: row.runId,
      providerAccountIdentityDigest: accountRead.identityDigest,
      reasonCode: row.publicState.reasonCode ?? 'child_not_verified',
      boundaries: {
        effectRedispatchAllowed: false,
        automaticAdvance: false,
        cleanupDispatched: false,
        credentialsReturned: false,
        sessionHandleReturned: false,
      },
    };
    return { ...core, resultDigest: sha256(canonicalJson(core)) };
  }
  if (row.phase !== 'ready' || payload.nextPhaseIndex !== 1
    || payload.settledEdges.length !== 1
    || payload.settledEdges[0].effectNodeId !== profile.firstEffectNodeId
    || payload.settledEdges[0].effectRole !== 'provision') {
    throw new ProviderFirstEffectError(
      'provider_first_effect_not_settled',
      'provider first effect did not reach one independently verified settlement',
    );
  }
  const settled = payload.settledEdges[0];
  const child = journal.readJob(settled.childJobId);
  if (child?.phase !== 'verified' || child.publicState?.dispatchCount !== 1
    || child.publicState?.mutationDispatchCount !== 1
    || child.publicState?.evidenceLoop?.rootDigest !== settled.evidenceLoopRootDigest) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_evidence_invalid',
      'provider first effect lacks its exact one-shot settlement evidence',
    );
  }
  const core = {
    schema: 'apc-provider-first-effect.v1',
    status: 'first_effect_verified',
    preflightDigest: preflight.preflightDigest,
    profileId: profile.profileId,
    targetOrigin: profile.targetOrigin,
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    runId: row.runId,
    providerAccountIdentityDigest: accountRead.identityDigest,
    settlement: {
      effectNodeId: settled.effectNodeId,
      effectRole: settled.effectRole,
      childJobId: settled.childJobId,
      capabilityId: settled.capabilityId,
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
      credentialsReturned: false,
      sessionHandleReturned: false,
    },
  };
  return { ...core, resultDigest: sha256(canonicalJson(core)) };
}

export async function executeProviderFirstEffect({
  preflight,
  profile,
  inventory,
  plan,
  accountBinding,
  session,
  signer,
  journal,
  fileEvidence,
  challenge,
  yes = false,
  now = () => Date.now(),
  graphFaultInjector = null,
  parentFaultInjector = null,
} = {}) {
  if (yes !== true) {
    throw new ProviderFirstEffectError(
      'approval_confirmation_required',
      'provider first effect requires explicit --yes approval',
    );
  }
  const checkedPreflight = validateProviderPreflightArtifact(preflight);
  const checkedProfile = validateProviderPreflightProfile(profile, {
    ...fileEvidence,
    inventory,
    plan,
  });
  if (challenge !== checkedPreflight.run.approval.challenge) {
    throw new ProviderFirstEffectError(
      'approval_challenge_mismatch',
      'provider execution approval does not match the exact preflight challenge',
    );
  }
  if (now() > checkedPreflight.run.approval.expiresMs) {
    throw new ProviderFirstEffectError(
      'provider_effect_approval_expired',
      'provider preflight approval expired before first-effect execution',
    );
  }
  if (checkedPreflight.profileId !== checkedProfile.profileId
    || checkedPreflight.profileFileSha256 !== fileEvidence.profileFileSha256
    || checkedPreflight.targetOrigin !== checkedProfile.targetOrigin
    || session?.sessionRef !== `apc-bearer-session://${checkedPreflight.preflightId}`
    || session?.origin !== checkedProfile.targetOrigin
    || canonicalJson(session?.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_binding_mismatch',
      'provider execution does not match the exact broker profile, account, origin, and session',
    );
  }
  const compiled = compileColdLifecyclePlan({
    inventory,
    plan: { ...JSON.parse(canonicalJson(plan)), accountBinding: { ...accountBinding } },
  });
  let row = journal.readLifecycleRun(checkedPreflight.run.runId);
  if (!row) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_run_missing',
      'provider preflight lifecycle run is missing from the exact journal',
    );
  }
  validateRunBinding({
    row,
    compiled,
    preflight: checkedPreflight,
    profile: checkedProfile,
    session,
    accountBinding,
  });
  const accountRead = await qualifyProviderAccount({
    profile: checkedProfile,
    session,
    accountBinding,
  });
  if (accountRead.identityDigest !== checkedPreflight.providerAccountIdentityDigest) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_account_changed',
      'current broker credential resolves to a different provider account than preflight',
    );
  }

  const parent = new OperationGraphLifecycleRunEngine({
    journal,
    signer,
    now,
    graphFaultInjector,
    parentFaultInjector,
  });
  parent.registerSession(session);
  try {
    row = journal.readLifecycleRun(checkedPreflight.run.runId);
    let payload = validateRunBinding({
      row,
      compiled,
      preflight: checkedPreflight,
      profile: checkedProfile,
      session,
      accountBinding,
    });
    if (row.phase === 'ready' && payload.nextPhaseIndex === 1) {
      return finalResult({
        preflight: checkedPreflight,
        profile: checkedProfile,
        row,
        accountRead,
        journal,
      });
    }
    if (row.phase === 'halted_unknown') {
      return finalResult({
        preflight: checkedPreflight,
        profile: checkedProfile,
        row,
        accountRead,
        journal,
      });
    }
    if (row.phase !== 'ready') {
      await parent.resumeRun({ runId: row.runId });
      row = journal.readLifecycleRun(row.runId);
      payload = validateRunBinding({
        row,
        compiled,
        preflight: checkedPreflight,
        profile: checkedProfile,
        session,
        accountBinding,
      });
      if ((row.phase === 'ready' && payload.nextPhaseIndex === 1)
        || row.phase === 'halted_unknown') {
        return finalResult({
          preflight: checkedPreflight,
          profile: checkedProfile,
          row,
          accountRead,
          journal,
        });
      }
    }
    if (row.phase !== 'ready' || payload.nextPhaseIndex !== 0 || payload.activeChild !== null) {
      throw new ProviderFirstEffectError(
        'provider_first_effect_state_invalid',
        'provider lifecycle is not at a recoverable first-effect boundary',
      );
    }
    const prepared = await parent.prepareNextEdge({
      runId: row.runId,
      manifest: buildProviderEffectManifest({
        graph: payload.graph,
        lifecycle: payload.lifecycle,
        effectNodeId: checkedProfile.firstEffectNodeId,
        values: payload.typedArguments,
        intent: payload.intent,
        nowMs: now(),
        expiresMs: checkedPreflight.run.approval.expiresMs,
      }),
    });
    if (prepared.nextEffectNodeId !== checkedProfile.firstEffectNodeId
      || prepared.nextEffectRole !== 'provision'
      || !sameApprovalAction(prepared.approval, checkedPreflight.run.approval)) {
      throw new ProviderFirstEffectError(
        'provider_first_effect_approval_drift',
        'fresh precondition materialized an action different from the approved preflight',
      );
    }
    await executeStandalonePreparedEdge({ parent,
      runId: row.runId,
      challenge: prepared.approval.challenge,
      yes: true,
    });
    row = journal.readLifecycleRun(row.runId);
    return finalResult({
      preflight: checkedPreflight,
      profile: checkedProfile,
      row,
      accountRead,
      journal,
    });
  } finally {
    await parent.close();
  }
}

export function validateProviderFirstEffectArtifact(input) {
  exactKeys(input, [
    'boundaries', 'continuation', 'graphDigest', 'lifecycleDigest', 'preflightDigest',
    'profileId', 'providerAccountIdentityDigest', 'resultDigest', 'runId', 'schema',
    'settlement', 'status', 'targetOrigin',
  ], 'firstEffect');
  if (input.schema !== 'apc-provider-first-effect.v1'
    || input.status !== 'first_effect_verified' || !UUID.test(input.runId ?? '')
    || !SHA256_HEX.test(input.preflightDigest ?? '')
    || !SHA256_HEX.test(input.providerAccountIdentityDigest ?? '')
    || !SHA256_HEX.test(input.graphDigest ?? '')
    || !SHA256_HEX.test(input.lifecycleDigest ?? '')
    || !SHA256_HEX.test(input.resultDigest ?? '')
    || input.continuation?.status !== 'separately_approved_cleanup_required'
    || input.continuation?.nextEffectRole !== 'cleanup'
    || input.continuation?.lifecycleComplete !== false
    || input.boundaries?.cleanupDispatched !== false
    || input.boundaries?.automaticAdvance !== false
    || input.settlement?.effectRole !== 'provision'
    || input.settlement?.mutationDispatchCount !== 1
    || input.settlement?.independentReadback !== true) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_artifact_invalid',
      'provider first-effect artifact is invalid or does not stop before cleanup',
    );
  }
  const core = JSON.parse(canonicalJson(input));
  delete core.resultDigest;
  if (sha256(canonicalJson(core)) !== input.resultDigest) {
    throw new ProviderFirstEffectError(
      'provider_first_effect_artifact_digest_mismatch',
      'provider first-effect artifact digest does not match its exact content',
    );
  }
  return JSON.parse(canonicalJson(input));
}

function cleanupResult({ preflight, firstEffect, profile, row, accountRead, journal }) {
  const payload = validateOperationGraphLifecycleRunRecord(row);
  if (row.phase === 'halted_unknown') {
    const core = {
      schema: 'apc-provider-lifecycle-result.v1',
      status: 'cleanup_unknown',
      preflightDigest: preflight.preflightDigest,
      firstEffectResultDigest: firstEffect.resultDigest,
      profileId: profile.profileId,
      targetOrigin: profile.targetOrigin,
      graphDigest: payload.graph.graphDigest,
      lifecycleDigest: payload.lifecycle.lifecycleDigest,
      runId: row.runId,
      providerAccountIdentityDigest: accountRead.identityDigest,
      reasonCode: row.publicState.reasonCode ?? 'cleanup_not_verified',
      boundaries: {
        cleanupRedispatchAllowed: false,
        automaticAdvance: false,
        credentialsReturned: false,
        sessionHandleReturned: false,
      },
    };
    return { ...core, resultDigest: sha256(canonicalJson(core)) };
  }
  if (row.phase !== 'complete' || payload.nextPhaseIndex !== payload.lifecycle.phases.length
    || payload.settledEdges.length !== payload.lifecycle.phases.length) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_not_settled',
      'provider cleanup did not reach independently verified lifecycle completion',
    );
  }
  const settled = payload.settledEdges.at(-1);
  const child = journal.readJob(settled.childJobId);
  if (settled.effectRole !== 'cleanup' || child?.phase !== 'verified'
    || child.publicState?.dispatchCount !== 1
    || child.publicState?.mutationDispatchCount !== 1
    || child.publicState?.readback?.status !== 404
    || child.publicState?.readback?.outcome !== 'effect'
    || child.publicState?.evidenceLoop?.rootDigest !== settled.evidenceLoopRootDigest) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_evidence_invalid',
      'provider cleanup lacks one-shot mutation and independently settled absence evidence',
    );
  }
  const core = {
    schema: 'apc-provider-lifecycle-result.v1',
    status: 'lifecycle_verified',
    preflightDigest: preflight.preflightDigest,
    firstEffectResultDigest: firstEffect.resultDigest,
    profileId: profile.profileId,
    targetOrigin: profile.targetOrigin,
    graphDigest: payload.graph.graphDigest,
    lifecycleDigest: payload.lifecycle.lifecycleDigest,
    runId: row.runId,
    providerAccountIdentityDigest: accountRead.identityDigest,
    cleanupSettlement: {
      effectNodeId: settled.effectNodeId,
      effectRole: settled.effectRole,
      childJobId: settled.childJobId,
      capabilityId: settled.capabilityId,
      settlementDigest: settled.settlementDigest,
      evaluationDigest: settled.evaluationDigest,
      evidenceLoopRootDigest: settled.evidenceLoopRootDigest,
      mutationDispatchCount: 1,
      independentAbsenceReadbackStatus: 404,
    },
    lifecycle: {
      settledEdges: payload.settledEdges.length,
      lifecycleComplete: true,
      cleanupAbsenceProved: true,
    },
    boundaries: {
      cleanupRedispatchAllowed: false,
      automaticAdvance: false,
      credentialsReturned: false,
      sessionHandleReturned: false,
    },
  };
  return { ...core, resultDigest: sha256(canonicalJson(core)) };
}

export async function executeProviderCleanup({
  preflight,
  firstEffect,
  profile,
  inventory,
  plan,
  accountBinding,
  session,
  signer,
  journal,
  fileEvidence,
  yes = false,
  now = () => Date.now(),
  graphFaultInjector = null,
  parentFaultInjector = null,
} = {}) {
  if (yes !== true) {
    throw new ProviderFirstEffectError(
      'approval_confirmation_required',
      'provider cleanup requires explicit --yes approval',
    );
  }
  const checkedPreflight = validateProviderPreflightArtifact(preflight);
  const checkedFirstEffect = validateProviderFirstEffectArtifact(firstEffect);
  const checkedProfile = validateProviderPreflightProfile(profile, {
    ...fileEvidence,
    inventory,
    plan,
  });
  if (checkedFirstEffect.preflightDigest !== checkedPreflight.preflightDigest
    || checkedFirstEffect.profileId !== checkedProfile.profileId
    || checkedFirstEffect.targetOrigin !== checkedProfile.targetOrigin
    || checkedFirstEffect.runId !== checkedPreflight.run.runId
    || checkedFirstEffect.providerAccountIdentityDigest
      !== checkedPreflight.providerAccountIdentityDigest
    || checkedPreflight.profileFileSha256 !== fileEvidence.profileFileSha256
    || session?.sessionRef !== `apc-bearer-session://${checkedPreflight.preflightId}`
    || session?.origin !== checkedProfile.targetOrigin
    || canonicalJson(session?.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_binding_mismatch',
      'provider cleanup is detached from the exact preflight, first effect, account, or origin',
    );
  }
  const compiled = compileColdLifecyclePlan({
    inventory,
    plan: { ...JSON.parse(canonicalJson(plan)), accountBinding: { ...accountBinding } },
  });
  let row = journal.readLifecycleRun(checkedPreflight.run.runId);
  if (!row) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_run_missing',
      'provider lifecycle run is missing from the exact journal',
    );
  }
  let payload = validateRunBinding({
    row,
    compiled,
    preflight: checkedPreflight,
    profile: checkedProfile,
    session,
    accountBinding,
    maximumPhaseIndex: 2,
    maximumSettledEdges: 2,
  });
  const provision = payload.settledEdges[0];
  if (!provision || provision.effectRole !== 'provision'
    || provision.childJobId !== checkedFirstEffect.settlement.childJobId
    || provision.capabilityId !== checkedFirstEffect.settlement.capabilityId
    || provision.evidenceLoopRootDigest
      !== checkedFirstEffect.settlement.evidenceLoopRootDigest
    || checkedFirstEffect.graphDigest !== compiled.graph.graphDigest
    || checkedFirstEffect.lifecycleDigest !== compiled.lifecycle.lifecycleDigest) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_first_effect_mismatch',
      'provider cleanup does not follow the exact independently settled first effect',
    );
  }
  const accountRead = await qualifyProviderAccount({
    profile: checkedProfile,
    session,
    accountBinding,
  });
  if (accountRead.identityDigest !== checkedPreflight.providerAccountIdentityDigest) {
    throw new ProviderFirstEffectError(
      'provider_cleanup_account_changed',
      'current broker credential resolves to a different provider account than provision',
    );
  }
  const parent = new OperationGraphLifecycleRunEngine({
    journal,
    signer,
    now,
    graphFaultInjector,
    parentFaultInjector,
  });
  parent.registerSession(session);
  try {
    row = journal.readLifecycleRun(row.runId);
    payload = validateRunBinding({
      row,
      compiled,
      preflight: checkedPreflight,
      profile: checkedProfile,
      session,
      accountBinding,
      maximumPhaseIndex: 2,
      maximumSettledEdges: 2,
    });
    if (row.phase === 'complete' || row.phase === 'halted_unknown') {
      return cleanupResult({
        preflight: checkedPreflight,
        firstEffect: checkedFirstEffect,
        profile: checkedProfile,
        row,
        accountRead,
        journal,
      });
    }
    if (row.phase !== 'ready') {
      await parent.resumeRun({ runId: row.runId });
      row = journal.readLifecycleRun(row.runId);
      payload = validateRunBinding({
        row,
        compiled,
        preflight: checkedPreflight,
        profile: checkedProfile,
        session,
        accountBinding,
        maximumPhaseIndex: 2,
        maximumSettledEdges: 2,
      });
      if (row.phase === 'complete' || row.phase === 'halted_unknown') {
        return cleanupResult({
          preflight: checkedPreflight,
          firstEffect: checkedFirstEffect,
          profile: checkedProfile,
          row,
          accountRead,
          journal,
        });
      }
    }
    const cleanupPhase = payload.lifecycle.phases[payload.nextPhaseIndex];
    if (row.phase !== 'ready' || payload.nextPhaseIndex !== 1
      || payload.settledEdges.length !== 1 || payload.activeChild !== null
      || cleanupPhase?.role !== 'cleanup') {
      throw new ProviderFirstEffectError(
        'provider_cleanup_state_invalid',
        'provider lifecycle is not at its separately approved cleanup boundary',
      );
    }
    const prepared = await parent.prepareNextEdge({
      runId: row.runId,
      manifest: buildProviderEffectManifest({
        graph: payload.graph,
        lifecycle: payload.lifecycle,
        effectNodeId: cleanupPhase.effectNodeId,
        values: payload.typedArguments,
        intent: payload.intent,
        nowMs: now(),
      }),
    });
    if (prepared.nextEffectNodeId !== cleanupPhase.effectNodeId
      || prepared.nextEffectRole !== 'cleanup') {
      throw new ProviderFirstEffectError(
        'provider_cleanup_approval_drift',
        'fresh cleanup guard materialized an unexpected lifecycle action',
      );
    }
    await executeStandalonePreparedEdge({ parent,
      runId: row.runId,
      challenge: prepared.approval.challenge,
      yes: true,
    });
    row = journal.readLifecycleRun(row.runId);
    return cleanupResult({
      preflight: checkedPreflight,
      firstEffect: checkedFirstEffect,
      profile: checkedProfile,
      row,
      accountRead,
      journal,
    });
  } finally {
    await parent.close();
  }
}
