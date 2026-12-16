import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  R3_CAPTURE_ADMISSION_SCHEMA,
  r3CaptureAdmissionDigest,
  validateR3GraphCaptureChain,
  validateR3NativeGraphCaptureChain,
} from './no-auth-read-r3-capture-admission.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import { buildNoAuthReadContextGraph } from './rendered-state-context-graph.mjs';
import {
  contextGraphDigest,
  contextSubjectEvidence,
  progressEvidenceProjection,
  readValidatedActionProposal,
} from './semantic-controller-contracts.mjs';

export const R3_INDEPENDENT_VERIFICATION_SCHEMA =
  'apc-no-auth-read-r3-independent-verification.v1';

const SHA256 = /^[a-f0-9]{64}$/u;
const ISSUED_VERIFICATION_RECEIPTS = new WeakSet();

export class NoAuthReadR3IndependentVerifierError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'NoAuthReadR3IndependentVerifierError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new NoAuthReadR3IndependentVerifierError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('r3_independent_verifier_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

export function verifyNoAuthReadR3Independently(inputValue) {
  const input = exact(inputValue, [
    'actionProposal', 'actionProposalSha256', 'afterCapture', 'beforeCapture',
    'claimRootSha256', 'goalContract', 'nowMs', 'responseWitnessSha256',
    'verifierPlanAdmission',
  ], 'independent verification input');
  if (!Number.isSafeInteger(input.nowMs) || input.nowMs < 0
    || !SHA256.test(input.actionProposalSha256 ?? '')
    || !SHA256.test(input.claimRootSha256 ?? '')
    || !SHA256.test(input.responseWitnessSha256 ?? '')
    || input.beforeCapture?.schema !== R3_CAPTURE_ADMISSION_SCHEMA
    || input.afterCapture?.schema !== R3_CAPTURE_ADMISSION_SCHEMA
    || input.afterCapture.observation?.schema !== input.beforeCapture.observation?.schema
    || input.afterCapture.runtimeBindingSha256 !== input.beforeCapture.runtimeBindingSha256
    || input.afterCapture.sessionNonceSha256 !== input.beforeCapture.sessionNonceSha256
    || input.afterCapture.captureSequence !== input.beforeCapture.captureSequence + 1
    || input.afterCapture.observationEpoch <= input.beforeCapture.observationEpoch
    || input.afterCapture.viewGeneration < input.beforeCapture.viewGeneration
    || input.nowMs < input.afterCapture.capturedAtMs
    || input.nowMs >= input.beforeCapture.expiresAtMs
    || input.nowMs >= input.afterCapture.expiresAtMs) {
    fail('r3_independent_verifier_capture_invalid',
      'independent verification requires one fresh contiguous admitted R1 capture');
  }
  const beforeGraph = buildNoAuthReadContextGraph({
    goalContract: input.goalContract,
    observation: input.beforeCapture.observation,
  });
  const afterGraph = buildNoAuthReadContextGraph({
    goalContract: input.goalContract,
    observation: input.afterCapture.observation,
  });
  return verifyGraphs(input, beforeGraph, afterGraph);
}

/** Independent predicate verification over explicit graph-only capture data.
 * The original source journal must still bind this module-issued candidate
 * receipt to its actual claim, response, captures, and native closure.
 * No control is reconstructed from readback facts or target-free graph hashes.
 */
export function verifyNoAuthReadR3GraphIndependently(inputValue) {
  if (arguments.length !== 1) {
    fail('r3_independent_verifier_shape_invalid', 'graph verification requires one exact input');
  }
  return verifyGraphChain(inputValue, false);
}

/** Native-profile counterpart using the complete lifecycle provenance record.
 * This shares predicate verification and the candidate-only receipt with the
 * legacy profile. Runtime/capture digest domains bind the exact profile; the
 * receipt cannot attest native execution or replace the original journal join.
 */
export function verifyNoAuthReadR3NativeGraphIndependently(inputValue) {
  if (arguments.length !== 1) {
    fail('r3_independent_verifier_shape_invalid', 'native graph verification requires one exact input');
  }
  return verifyGraphChain(inputValue, true);
}

function verifyGraphChain(inputValue, native) {
  const source = snapshotBrowserKernelExactShallowRecord(inputValue, [
    'actionProposal', 'actionProposalSha256', 'captureChain', 'claimRootSha256',
    'goalContract', 'nowMs', 'responseWitnessSha256', 'verifierPlanAdmission',
    ...(native ? ['runtimeProvenance'] : ['expectedPins', 'runtimeBinding']),
  ], { fail, code: 'r3_independent_verifier_shape_invalid', field: 'graph verification input' });
  // Keep both live validation identities. Cloning either would erase the
  // provenance of the exact semantic action and verifier admission.
  const { verifierPlanAdmission, actionProposal, ...candidateData } = source;
  const data = snapshotBrowserKernelPlainData(candidateData, {
    fail, code: 'r3_independent_verifier_shape_invalid', field: 'graph verification data',
  });
  const planData = snapshotBrowserKernelPlainData(verifierPlanAdmission, {
    fail, code: 'r3_independent_verifier_shape_invalid', field: 'graph verifier plan admission',
  });
  if (!Number.isSafeInteger(data.nowMs) || data.nowMs < 0
    || !SHA256.test(data.actionProposalSha256 ?? '')
    || !SHA256.test(data.claimRootSha256 ?? '')
    || !SHA256.test(data.responseWitnessSha256 ?? '')) {
    fail('r3_independent_verifier_capture_invalid', 'graph verification metadata is invalid');
  }
  if (!Number.isSafeInteger(planData?.plan?.expiresAtMs)
    || data.nowMs >= planData.plan.expiresAtMs) {
    fail('r3_independent_verifier_plan_invalid', 'graph verifier plan is missing or expired');
  }
  const action = readValidatedActionProposal(actionProposal, {
    goalContract: data.goalContract, verifierPlanAdmission,
  });
  if (action.actionProposalSha256 !== data.actionProposalSha256
    || actionProposal.effectClass !== 'read' || actionProposal.privateSlotRef !== null) {
    fail('r3_independent_verifier_action_invalid',
      'graph verification requires the exact validated public read proposal and digest');
  }
  const chain = native
    ? validateR3NativeGraphCaptureChain(data.captureChain, {
      runtimeProvenance: data.runtimeProvenance, goalContract: data.goalContract, nowMs: data.nowMs,
    })
    : validateR3GraphCaptureChain(data.captureChain, {
      expectedPins: data.expectedPins, goalContract: data.goalContract,
      runtimeBinding: data.runtimeBinding, nowMs: data.nowMs,
    });
  const beforeCapture = chain.captures.at(-2);
  const afterCapture = chain.lastCaptureAdmission;
  if (!beforeCapture || beforeCapture.captureClass !== 'pre_dispatch_revalidation'
    || afterCapture.captureClass !== 'state_observation'
    || data.nowMs >= beforeCapture.expiresAtMs) {
    fail('r3_independent_verifier_capture_invalid',
      'graph verification requires a fresh pre-dispatch and post-action pair after its root');
  }
  const beforeContext = beforeCapture.contextGraph.contexts[0];
  if (actionProposal.contextId !== beforeContext.contextId
    || actionProposal.exactOriginSha256 !== beforeContext.exactOriginSha256
    || actionProposal.documentGeneration !== beforeContext.documentGeneration
    || actionProposal.viewGeneration !== beforeContext.contextViewGeneration
    || canonicalJson(actionProposal.frameLineage) !== canonicalJson(beforeContext.frameLineage)) {
    fail('r3_independent_verifier_action_invalid',
      'validated action is detached from the pre-dispatch readback context and view');
  }
  return verifyGraphs({ ...data, actionProposal, beforeCapture, afterCapture, verifierPlanAdmission },
    beforeCapture.contextGraph, afterCapture.contextGraph);
}

function verifyGraphs(input, beforeGraph, afterGraph) {
  const predicateId = input.actionProposal.expectedProgressPredicateId;
  const processCheck = input.verifierPlanAdmission.plan.processChecks.find(
    candidate => candidate.predicateId === predicateId,
  );
  if (!processCheck || processCheck.clauses.length < 1) {
    fail('r3_independent_verifier_plan_invalid',
      'action lacks an independently admitted process-verifier clause');
  }
  const processEvidence = processCheck.clauses.map(clause => progressEvidenceProjection({
    predicateId,
    clauseId: clause.clauseId,
  }, {
    goalContract: input.goalContract,
    verifierPlanAdmission: input.verifierPlanAdmission,
    beforeContextGraph: beforeGraph,
    afterContextGraph: afterGraph,
    actionProposal: input.actionProposal,
  }));
  if (processEvidence.some(item => item.progressed !== true)) {
    fail('r3_independent_verifier_process_failed',
      'fresh R1 state did not satisfy every admitted R2 process clause');
  }
  const outcomeEvidence = input.verifierPlanAdmission.plan.outcomeChecks.map(check => {
    const predicate = input.goalContract.outcomePredicates.find(
      candidate => candidate.predicateId === check.predicateId,
    );
    if (!predicate || predicate.operator !== 'exists' || check.clauses.length < 1
      || check.clauses.some(clause => clause.verifierFeature !== 'application_readback'
        || clause.freshnessClass !== 'post_action_readback')) {
      fail('r3_independent_verifier_plan_invalid',
        'R3 outcome verification requires fresh application-readback existence clauses');
    }
    const matchingSubjectCount = contextSubjectEvidence({
      contextId: input.actionProposal.contextId, subjectSha256: predicate.subjectSha256,
    }, { contextGraph: afterGraph, goalContract: input.goalContract }).matchingFacts.length;
    if (matchingSubjectCount < 1) {
      fail('r3_independent_verifier_outcome_failed',
        'fresh post-action readback did not satisfy an admitted outcome predicate');
    }
    return {
      predicateId: predicate.predicateId,
      predicateSha256: check.predicateSha256,
      clauses: check.clauses.map(clause => ({
        clauseId: clause.clauseId,
        acquisitionSha256: clause.acquisitionSha256,
        verifierFeature: clause.verifierFeature,
        matchingSubjectCount,
      })),
    };
  });
  if (outcomeEvidence.length < 1) {
    fail('r3_independent_verifier_plan_invalid',
      'R3 verification requires at least one admitted outcome readback');
  }
  const material = {
    schema: R3_INDEPENDENT_VERIFICATION_SCHEMA,
    claimRootSha256: input.claimRootSha256,
    runtimeBindingSha256: input.beforeCapture.runtimeBindingSha256,
    actionProposalSha256: input.actionProposalSha256,
    responseWitnessSha256: input.responseWitnessSha256,
    beforeCaptureSha256: r3CaptureAdmissionDigest(input.beforeCapture),
    afterCaptureSha256: r3CaptureAdmissionDigest(input.afterCapture),
    beforeContextGraphSha256: contextGraphDigest(beforeGraph, {
      goalContract: input.goalContract,
    }),
    afterContextGraphSha256: contextGraphDigest(afterGraph, {
      goalContract: input.goalContract,
    }),
    processEvidence,
    outcomeEvidence,
    verified: true,
    actionCapability: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  };
  const receipt = frozen({
    ...material,
    verificationReceiptSha256: domainDigest(
      'APC-NO-AUTH-READ-R3-INDEPENDENT-VERIFICATION-V1', material,
    ),
  });
  ISSUED_VERIFICATION_RECEIPTS.add(receipt);
  return receipt;
}

export function validateNoAuthReadR3IndependentVerificationReceipt(value, {
  requireIssued = true,
} = {}) {
  const receipt = exact(value, [
    'actionCapability', 'actionProposalSha256', 'afterCaptureSha256',
    'afterContextGraphSha256', 'beforeCaptureSha256', 'beforeContextGraphSha256',
    'browserAuthority', 'candidateOnly', 'claimRootSha256', 'grantsAuthority',
    'outcomeEvidence', 'processEvidence', 'responseWitnessSha256',
    'runtimeBindingSha256', 'schema', 'verificationReceiptSha256', 'verified',
  ], 'independent verification receipt');
  const { verificationReceiptSha256, ...material } = receipt;
  if (receipt.schema !== R3_INDEPENDENT_VERIFICATION_SCHEMA
    || receipt.verified !== true || receipt.actionCapability !== false
    || receipt.candidateOnly !== true || receipt.grantsAuthority !== false
    || receipt.browserAuthority !== false
    || !SHA256.test(receipt.beforeContextGraphSha256 ?? '')
    || !SHA256.test(receipt.afterContextGraphSha256 ?? '')
    || ![
      receipt.actionProposalSha256, receipt.afterCaptureSha256,
      receipt.beforeCaptureSha256, receipt.claimRootSha256,
      receipt.responseWitnessSha256, receipt.runtimeBindingSha256,
    ].every(item => SHA256.test(item ?? ''))
    || !Array.isArray(receipt.processEvidence) || receipt.processEvidence.length < 1
    || !Array.isArray(receipt.outcomeEvidence) || receipt.outcomeEvidence.length < 1
    || !SHA256.test(verificationReceiptSha256 ?? '')
    || verificationReceiptSha256 !== domainDigest(
      'APC-NO-AUTH-READ-R3-INDEPENDENT-VERIFICATION-V1', material,
    )
    || (requireIssued && !ISSUED_VERIFICATION_RECEIPTS.has(receipt))) {
    fail('r3_independent_verifier_receipt_invalid',
      'independent verification receipt is malformed, drifted, or not verifier-issued');
  }
  return receipt;
}

export function noAuthReadR3IndependentVerifierVersion() {
  return 'r3-independent-verifier-v1';
}
