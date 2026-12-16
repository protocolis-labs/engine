import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';
import {
  compileGoalContractProposal,
} from './goal-contract-compiler-v2.mjs';

export const NO_AUTH_READ_PROPOSER_CONFORMANCE_SCHEMA =
  'apc-no-auth-read-proposer-conformance.v1';
export const NO_AUTH_READ_PROPOSER_CONFORMANCE_RESULT_SCHEMA =
  'apc-no-auth-read-proposer-conformance-result.v1';

const MAX_ENVELOPE_BYTES = 65_536;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const READ_VERIFIER_FEATURES = Object.freeze([
  'application_readback', 'journal_settlement',
]);

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function hasExactKeys(value, keys) {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

function result({
  scenarioId = null,
  disposition,
  refusalCode,
  compileRequestSha256 = null,
  baselineStatus = null,
  baselineResultSha256 = null,
  submittedResultSha256 = null,
  baselineResult = null,
}) {
  return frozen({
    schema: NO_AUTH_READ_PROPOSER_CONFORMANCE_RESULT_SCHEMA,
    scenarioId,
    disposition,
    refusalCode,
    compileRequestSha256,
    baselineStatus,
    baselineResultSha256,
    submittedResultSha256,
    baselineResult,
    publicSyntheticOnly: true,
    externalCallCount: 0,
    candidateOnly: true,
    grantsAuthority: false,
    mayDispatch: false,
    browserAuthority: false,
  });
}

function refused(refusalCode, details = {}) {
  return result({
    ...details,
    disposition: 'refused',
    refusalCode,
    baselineResult: null,
  });
}

function parseCanonicalEnvelope(value) {
  if (typeof value !== 'string'
    || Buffer.byteLength(value, 'utf8') < 2
    || Buffer.byteLength(value, 'utf8') > MAX_ENVELOPE_BYTES) {
    return null;
  }
  try {
    const parsed = JSON.parse(value);
    return canonicalJson(parsed) === value ? parsed : null;
  } catch {
    return null;
  }
}

function isNoAuthReadLane(compileRequest) {
  const input = compileRequest?.compileInput;
  const policy = input?.policy;
  return hasExactKeys(compileRequest, ['schema', 'instruction', 'compileInput'])
    && Array.isArray(input?.privateReferenceBindings)
    && input.privateReferenceBindings.length === 0
    && Array.isArray(policy?.allowedEffectClasses)
    && policy.allowedEffectClasses.length === 1
    && policy.allowedEffectClasses[0] === 'read'
    && Array.isArray(policy?.allowedVerifierFeatures)
    && canonicalJson(policy.allowedVerifierFeatures) === canonicalJson(READ_VERIFIER_FEATURES)
    && policy?.originTransitionPolicy?.mode === 'same_origin_only'
    && policy?.maximumTurns === 2
    && policy?.deadline?.wallTimeMs === 30_000
    && policy?.modelTokenBudget?.calls === 0
    && policy.modelTokenBudget.inputTokens === 0
    && policy.modelTokenBudget.outputTokens === 0
    && policy?.visualBudget?.captures === 0
    && policy.visualBudget.totalPixels === 0
    && policy?.ambiguityPolicy === 'refuse'
    && policy?.grantsAuthority === false
    && policy?.browserAuthority === false;
}

/**
 * Compare one inert public-synthetic submission with APC's deterministic v2
 * closed-language compiler result. The input is canonical JSON text rather
 * than an object so callbacks, accessors, proxies, duplicate keys, and later
 * turns cannot cross the boundary.
 */
export function evaluateNoAuthReadProposerConformance(canonicalEnvelopeJson, options = undefined) {
  const experimentalTaskPlanning = options?.experimentalTaskPlanning;
  requireExperimentalTaskPlanning(experimentalTaskPlanning);
  const envelope = parseCanonicalEnvelope(canonicalEnvelopeJson);
  if (envelope === null) {
    return refused('conformance_input_not_canonical_json');
  }
  if (!hasExactKeys(envelope, [
    'schema', 'scenarioId', 'compileRequest', 'submittedResult',
  ])
    || envelope.schema !== NO_AUTH_READ_PROPOSER_CONFORMANCE_SCHEMA
    || typeof envelope.scenarioId !== 'string'
    || !SAFE_ID.test(envelope.scenarioId)) {
    return refused('conformance_shape_invalid');
  }

  const details = {
    scenarioId: envelope.scenarioId,
    compileRequestSha256: domainDigest(
      'APC-NO-AUTH-READ-CONFORMANCE-COMPILE-REQUEST-V1',
      envelope.compileRequest,
    ),
    submittedResultSha256: domainDigest(
      'APC-NO-AUTH-READ-CONFORMANCE-PROPOSAL-RESULT-V1',
      envelope.submittedResult,
    ),
  };

  let baseline;
  try {
    baseline = compileGoalContractProposal(envelope.compileRequest, { experimentalTaskPlanning });
  } catch {
    return refused('conformance_request_invalid', details);
  }
  if (!isNoAuthReadLane(envelope.compileRequest)) {
    return refused('conformance_request_out_of_lane', details);
  }

  const baselineResultSha256 = domainDigest(
    'APC-NO-AUTH-READ-CONFORMANCE-PROPOSAL-RESULT-V1',
    baseline,
  );
  const compared = {
    ...details,
    baselineStatus: baseline.status,
    baselineResultSha256,
  };
  if (canonicalJson(envelope.submittedResult) !== canonicalJson(baseline)) {
    return refused('conformance_submission_mismatch', compared);
  }

  return result({
    ...compared,
    disposition: 'conformant',
    refusalCode: null,
    baselineResult: baseline,
  });
}
