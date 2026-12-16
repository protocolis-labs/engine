import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { goalContractDigest } from './goal-contract.mjs';
import {
  r3CaptureAdmissionDigest,
  validateR3CaptureChain,
} from './no-auth-read-r3-capture-admission.mjs';
import {
  actionProposalDigest,
  candidateResolutionAdmissionDigest,
  contextGraphDigest,
  controllerActionIntentDigest,
  controllerProgramDigest,
  effectClassificationAdmissionDigest,
  validateActionProposal,
} from './semantic-controller-contracts.mjs';
import { buildNoAuthReadContextGraph } from './rendered-state-context-graph.mjs';

export const R3_READ_DISPATCH_PRECONDITION_SCHEMA =
  'apc-no-auth-read-r3-read-dispatch-precondition.v1';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PIN_FIELDS = Object.freeze([
  'actionAdapterSha256', 'browserExecutableSha256', 'browserKernelRuntimeSha256',
  'captureAdapterSha256', 'playwrightCorePackageSha256', 'targetManifestSha256',
  'targetServerSha256', 'teardownAdapterSha256',
]);

export class NoAuthReadR3ReadDispatchPreconditionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'NoAuthReadR3ReadDispatchPreconditionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new NoAuthReadR3ReadDispatchPreconditionError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function exactKeys(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('r3_read_dispatch_precondition_shape_invalid',
      `${field} must have one exact fixed shape`);
  }
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    fail('r3_read_dispatch_precondition_digest_invalid',
      `${field} must be a lowercase SHA-256 digest`);
  }
  return value;
}

function integer(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('r3_read_dispatch_precondition_bound_invalid',
      `${field} is outside its fixed bounds`);
  }
  return value;
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function pinSetDigest(runtimeBinding) {
  const pins = Object.fromEntries(PIN_FIELDS.map(field => [field,
    digest(runtimeBinding[field], `runtimeBinding.${field}`)]));
  return domainDigest('APC-NO-AUTH-READ-R3-PIN-SET-V1', {
    ...pins,
    browserVersion: runtimeBinding.browserVersion,
    playwrightCoreVersion: runtimeBinding.playwrightCoreVersion,
  });
}

function computedPrecondition({
  expectedPins,
  goalContract,
  runtimeBinding,
  captureChain,
  actionProposal,
  verifierPlanAdmission,
  semanticScoreSpec,
  controllerProgram,
  candidateResolutionAdmission,
  effectClassificationAdmission,
  nowMs,
}) {
  const chain = validateR3CaptureChain(captureChain, {
    expectedPins, goalContract, runtimeBinding, nowMs,
  });
  const capture = chain.lastCaptureAdmission;
  if (capture.captureClass !== 'pre_dispatch_revalidation') {
    fail('r3_read_dispatch_precondition_capture_invalid',
      'a dispatch precondition requires the current pre-dispatch revalidation capture');
  }
  const graph = buildNoAuthReadContextGraph({
    goalContract,
    observation: capture.observation,
  });
  const graphSha256 = contextGraphDigest(graph, { goalContract });
  if (graphSha256 !== capture.contextGraphSha256
    || graph.pendingNavigationClass !== 'none') {
    fail('r3_read_dispatch_precondition_graph_invalid',
      'the revalidated graph is detached or has pending navigation');
  }
  const verifierPlanExpiresAtMs = verifierPlanAdmission?.plan?.expiresAtMs;
  if (!Number.isSafeInteger(verifierPlanExpiresAtMs)
    || verifierPlanExpiresAtMs < 0
    || verifierPlanExpiresAtMs > Number.MAX_SAFE_INTEGER) {
    fail('r3_read_dispatch_precondition_verifier_invalid',
      'the verifier plan must carry one bounded expiry');
  }
  if (nowMs >= verifierPlanExpiresAtMs) {
    fail('r3_read_dispatch_precondition_verifier_expired',
      'the verifier plan expired before dispatch precondition admission');
  }
  const proposalOptions = {
    goalContract,
    verifierPlanAdmission,
    contextGraph: graph,
    semanticScoreSpec,
    controllerProgram,
    candidateResolutionAdmission,
    effectClassificationAdmission,
  };
  const proposal = validateActionProposal(actionProposal, proposalOptions);
  if (proposal.effectClass !== 'read' || proposal.privateSlotRef !== null) {
    fail('r3_read_dispatch_precondition_scope_invalid',
      'the R3 no-auth read precondition rejects non-read or private-slot actions');
  }
  const actionProposalSha256 = actionProposalDigest(proposal, proposalOptions);
  const candidateResolutionSha256 = candidateResolutionAdmissionDigest(
    candidateResolutionAdmission,
  );
  const effectClassificationSha256 = effectClassificationAdmissionDigest(
    effectClassificationAdmission,
  );
  const controllerProgramSha256 = controllerProgramDigest(controllerProgram, {
    goalContract,
    verifierPlanAdmission,
    semanticScoreSpec,
  });
  const durableIntentSha256 = controllerActionIntentDigest({
    candidateResolutionAdmission,
    actionProposal: proposal,
    effectClass: 'read',
  });
  return {
    schema: R3_READ_DISPATCH_PRECONDITION_SCHEMA,
    runtimeBindingSha256: chain.runtimeBindingSha256,
    sessionNonceSha256: chain.runtimeBinding.sessionNonceSha256,
    goalContractDigest: goalContractDigest(goalContract),
    pinSetSha256: pinSetDigest(chain.runtimeBinding),
    preDispatchCaptureSha256: r3CaptureAdmissionDigest(capture),
    captureEvidenceSha256: capture.captureEvidenceSha256,
    captureSequence: capture.captureSequence,
    expiresAtMs: Math.min(capture.expiresAtMs, verifierPlanExpiresAtMs),
    contextGraphSha256: graphSha256,
    observationEpoch: graph.observationEpoch,
    viewGeneration: graph.viewGeneration,
    actionProposalSha256,
    candidateResolutionSha256,
    candidateDigest: proposal.candidateDigest,
    effectClassificationSha256,
    effectClass: proposal.effectClass,
    actionClass: proposal.actionClass,
    controllerProgramSha256,
    verifierPlanSha256: verifierPlanAdmission.verifierPlanSha256,
    verifierPlanExpiresAtMs,
    durableIntentSha256,
    durableClaimRequired: true,
    durableClaimObserved: false,
    singleUseProven: false,
    dispatchCount: 0,
    candidateOnly: true,
    mayDispatch: false,
    grantsAuthority: false,
    browserAuthority: false,
  };
}

export function r3ReadDispatchPreconditionDigest(value) {
  return domainDigest('APC-NO-AUTH-READ-R3-READ-DISPATCH-PRECONDITION-V1', value);
}

export function deriveR3ReadDispatchPrecondition(options = {}) {
  const expected = computedPrecondition(options);
  return deepFreeze({
    ...expected,
    preconditionSha256: r3ReadDispatchPreconditionDigest(expected),
  });
}

export function admitR3ReadDispatchPrecondition(value, options = {}) {
  exactKeys(value, [
    'actionClass', 'actionProposalSha256', 'browserAuthority', 'candidateDigest',
    'candidateOnly', 'candidateResolutionSha256', 'captureEvidenceSha256',
    'captureSequence', 'contextGraphSha256', 'dispatchCount',
    'durableClaimObserved', 'durableClaimRequired', 'durableIntentSha256',
    'effectClass', 'effectClassificationSha256', 'expiresAtMs', 'goalContractDigest',
    'grantsAuthority', 'mayDispatch', 'observationEpoch', 'pinSetSha256',
    'preDispatchCaptureSha256', 'runtimeBindingSha256', 'schema', 'sessionNonceSha256',
    'singleUseProven', 'verifierPlanExpiresAtMs', 'verifierPlanSha256',
    'controllerProgramSha256', 'viewGeneration',
  ], 'read dispatch precondition');
  const expected = computedPrecondition(options);
  for (const [field, expectedValue] of Object.entries(expected)) {
    if (value[field] !== expectedValue) {
      fail('r3_read_dispatch_precondition_binding_mismatch',
        `${field} differs from the independently reconstructed precondition`);
    }
  }
  return deepFreeze({
    ...expected,
    preconditionSha256: r3ReadDispatchPreconditionDigest(expected),
  });
}
