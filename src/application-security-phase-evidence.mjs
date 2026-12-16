import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';
import {
  validateApplicationSecurityJobAttestation,
} from './application-security-split-join.mjs';
import {
  validateApplicationBrokerLifecycleJobAttestation,
} from './application-broker-lifecycle-security.mjs';
import {
  validateApplicationSecurityMaterializationCommitment,
} from './application-security-lease.mjs';
import {
  validateApplicationPublicPhaseSecurityLineage,
  validateApplicationPublicTransportFreshness,
} from './application-public-phase-security.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const CAPABILITY_ID = /^cap_sha256:[a-f0-9]{64}$/u;
const SESSION_SCOPE_ID = /^[a-f0-9]{24}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const INTENT_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-phase-intent.v1+json';
const INTENT_PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-phase-intent/v1';
const SETTLEMENT_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-phase-settlement.v1+json';
const SETTLEMENT_PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-phase-settlement/v1';
const PUBLIC_INTENT_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-phase-intent.v2+json';
const PUBLIC_INTENT_PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-phase-intent/v2';
const PUBLIC_SETTLEMENT_PAYLOAD_TYPE =
  'application/vnd.apc.application-security-phase-settlement.v2+json';
const PUBLIC_SETTLEMENT_PREDICATE_TYPE =
  'https://apc.local/attestation/application-security-phase-settlement/v2';
const sha256 = value => createHash('sha256').update(value).digest('hex');

function evidenceJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

export class ApplicationSecurityPhaseEvidenceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityPhaseEvidenceError';
    this.code = code;
  }
}

function clone(value, field = 'application security phase evidence') {
  try {
    return JSON.parse(evidenceJson(value));
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_evidence_invalid',
      `${field} is not bounded canonical JSON: ${error.message}`,
    );
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_evidence_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function sameJson(left, right) {
  return evidenceJson(left) === evidenceJson(right);
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    authorityValuesPresent: false,
    approvalAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    realOriginAuthority: false,
  };
}

function checkedIdentity(input) {
  const value = clone(input, 'phase identity');
  exactKeys(value, [
    'accountBindingSha256', 'approvalSha256', 'attemptId', 'capabilityId',
    'effectKey', 'effectNodeId', 'effectRole', 'graphDigest', 'jobId',
    'lifecycleDigest', 'lifecyclePhaseIndex', 'requestDigest', 'sessionScopeId',
    'settlementDigest',
  ], 'phase identity');
  if (!UUID.test(value.jobId ?? '') || !UUID.test(value.attemptId ?? '')
    || !CAPABILITY_ID.test(value.capabilityId ?? '')
    || !SESSION_SCOPE_ID.test(value.sessionScopeId ?? '')
    || [
      value.accountBindingSha256, value.approvalSha256, value.effectKey,
      value.graphDigest, value.requestDigest, value.settlementDigest,
    ].some(digest => !SHA256_HEX.test(digest ?? ''))
    || typeof value.effectNodeId !== 'string' || value.effectNodeId.length < 1
    || value.effectNodeId.length > 256
    || !(value.lifecycleDigest === null
      ? value.lifecyclePhaseIndex === null && value.effectRole === null
      : SHA256_HEX.test(value.lifecycleDigest)
        && Number.isSafeInteger(value.lifecyclePhaseIndex)
        && value.lifecyclePhaseIndex >= 0 && value.lifecyclePhaseIndex < 8
        && typeof value.effectRole === 'string' && value.effectRole.length >= 1
        && value.effectRole.length <= 64)) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_identity_invalid',
      'application security phase identity is invalid or incomplete',
    );
  }
  return value;
}

function validateFreshness(input, receipt) {
  const value = clone(input, 'application security freshness receipt');
  const d1a = value?.schema === 'apc-application-security-freshness.v1';
  const d1b = value?.schema === 'apc-application-security-freshness.v2';
  if (!(d1a || d1b)) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_freshness_invalid',
      'application security phase freshness version is unsupported',
    );
  }
  exactKeys(value, d1b ? [
    'authorityValuesPresent', 'bindingReceiptSha256', 'dispatchAuthority',
    'dispatchSnapshotReads', 'exactDispatchLeaseReserved', 'fresh',
    'materialSetReprojected', 'materialSourceReads', 'schema', 'targetRequests',
  ] : [
    'bindingReceiptSha256', 'fresh', 'materialSourceReads', 'schema',
  ], 'application security freshness receipt');
  if (value.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || value.fresh !== true || !Number.isSafeInteger(value.materialSourceReads)
    || value.materialSourceReads < 0 || value.materialSourceReads > 8
    || d1a && (receipt.schema !== 'apc-application-security-binding-receipt.v1'
      || value.materialSourceReads !== receipt.materialSourceReads)
    || d1b && (receipt.schema !== 'apc-application-security-binding-receipt.v2'
      || value.materialSourceReads !== 0 || value.dispatchSnapshotReads !== 1
      || value.materialSetReprojected !== true
      || value.exactDispatchLeaseReserved !== true
      || value.authorityValuesPresent !== false || value.targetRequests !== 0
      || value.dispatchAuthority !== false)) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_freshness_invalid',
      'application security freshness is detached, incomplete, or authoritative',
    );
  }
  return value;
}

function recipeProofs(receipt) {
  return receipt.recipes.map(recipe => ({
    recipeKind: recipe.kind,
    recipeSha256: sha256(canonicalJson(recipe)),
    proof: recipe.kind === 'session_document_token_echo'
      ? 'request_bound_materialization_commitment_and_live_freshness'
      : recipe.kind === 'ambient_session_cookie_transport'
        ? 'signed_aggregate_join_and_exact_snapshot_one_use_lease'
        : 'signed_binding_receipt_and_live_session_ownership',
  })).sort((left, right) => left.recipeSha256.localeCompare(right.recipeSha256));
}

function validateBrokerJobAttestation(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  if (input?.schema
      === 'apc-application-security-lifecycle-job-attestation-envelope.v1') {
    return validateApplicationBrokerLifecycleJobAttestation(input, {
      trustedKeyIds,
      nowMs,
      allowExpiredOperation: allowExpired,
    });
  }
  return validateApplicationSecurityJobAttestation(input, { trustedKeyIds });
}

function jobExecutionRequest(job) {
  return job.attestation.request ?? job.attestation.executionRequest;
}

function checkedMaterialization(input, { receipt, attestation }) {
  const documentRecipes = receipt.recipes
    .filter(recipe => recipe.kind === 'session_document_token_echo');
  if (documentRecipes.length === 0) {
    if (input !== null) {
      throw new ApplicationSecurityPhaseEvidenceError(
        'application_security_phase_materialization_unexpected',
        'application security phase carries a document commitment without a document recipe',
      );
    }
    return null;
  }
  let materialization;
  try {
    materialization = validateApplicationSecurityMaterializationCommitment(input);
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_materialization_invalid',
      `document-token phase materialization commitment is invalid: ${error.message}`,
    );
  }
  const execution = attestation.request ?? attestation.executionRequest;
  if (materialization.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || materialization.sessionScopeId !== receipt.sessionScopeId
    || materialization.method !== execution.method
    || materialization.targetUrlSha256 !== execution.targetUrlSha256
    || materialization.headersDigest !== execution.publicHeadersSha256
    || materialization.bodySha256 !== execution.bodySha256
    || materialization.requestDigest !== execution.requestDigest
    || materialization.materialEpochDigest
      !== sha256(canonicalJson(receipt.materialEpochs))) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_materialization_invalid',
      'document-token materialization commitment is detached from the exact request',
    );
  }
  return materialization;
}

function intentStatement({
  identity,
  job,
  applicationSecurityJoinSha256,
  materialization,
  freshness,
  createdAtMs,
  expiresAtMs,
}) {
  const receipt = job.receipt;
  const freshnessSha256 = sha256(canonicalJson(freshness));
  const durableAttemptSha256 = sha256(canonicalJson({
    jobId: identity.jobId,
    attemptId: identity.attemptId,
    effectKey: identity.effectKey,
  }));
  return {
    _type: STATEMENT_TYPE,
    subject: [
      { name: 'materialized-effect-request', digest: { sha256: identity.requestDigest } },
      { name: 'd1-job-security-attestation', digest: { sha256: job.artifact.jobAttestationSha256 } },
      { name: 'broker-security-binding-receipt', digest: { sha256: receipt.bindingReceiptSha256 } },
      { name: 'live-security-freshness', digest: { sha256: freshnessSha256 } },
      { name: 'durable-effect-attempt', digest: { sha256: durableAttemptSha256 } },
    ],
    predicateType: INTENT_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-security-phase-intent-predicate.v1',
      status: 'durable_pre_dispatch_security_bound',
      createdAtMs,
      expiresAtMs,
      identity,
      security: {
        family: receipt.schema === 'apc-application-security-binding-receipt.v2'
          ? 'd1b_ambient_cookie' : 'd1a_explicit_or_echo',
        jobAttestation: job.artifact,
        jobAttestationSha256: job.artifact.jobAttestationSha256,
        bindingReceiptSha256: receipt.bindingReceiptSha256,
        securityPreflightSha256: job.security.preflightSha256,
        applicationSecurityJoinSha256,
        materializationCommitment: materialization,
        recipeProofs: recipeProofs(receipt),
        freshnessReceipt: freshness,
        freshnessSha256,
      },
      materialSourceReads: freshness.materialSourceReads,
      mutationDispatches: 0,
      authority: authorityBoundary(),
    },
  };
}

export function compileApplicationSecurityPhaseIntent({
  identity,
  jobAttestation,
  applicationSecurityJoinSha256 = null,
  materializationCommitment = null,
  freshnessReceipt,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs,
} = {}) {
  const checked = checkedIdentity(identity);
  let job;
  try {
    job = validateBrokerJobAttestation(jobAttestation, {
      trustedKeyIds: [signer?.keyId],
      nowMs: createdAtMs,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_job_attestation_invalid',
      `D2 phase job attestation is invalid: ${error.message}`,
    );
  }
  const d1b = job.receipt.schema === 'apc-application-security-binding-receipt.v2';
  if (job.attestation.jobId !== checked.jobId
    || job.attestation.sessionScopeId !== checked.sessionScopeId
    || job.attestation.accountBindingSha256 !== checked.accountBindingSha256
    || jobExecutionRequest(job).requestDigest !== checked.requestDigest
    || (d1b ? !SHA256_HEX.test(applicationSecurityJoinSha256 ?? '')
      : applicationSecurityJoinSha256 !== null)
    || !Number.isSafeInteger(createdAtMs) || !Number.isSafeInteger(expiresAtMs)
    || createdAtMs < 0 || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > 10 * 60 * 1_000) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_binding_invalid',
      'D2 phase job evidence is detached from its request, session, join, or lifetime',
    );
  }
  const freshness = validateFreshness(freshnessReceipt, job.receipt);
  const materialization = checkedMaterialization(materializationCommitment, job);
  const statement = intentStatement({
    identity: checked,
    job,
    applicationSecurityJoinSha256,
    materialization,
    freshness,
    createdAtMs,
    expiresAtMs,
  });
  const artifact = {
    schema: 'apc-application-security-phase-intent.v1',
    status: 'durable_pre_dispatch_security_bound',
    envelope: signCanonicalJsonDsse({
      payloadType: INTENT_PAYLOAD_TYPE,
      value: statement,
      signer,
    }),
    phaseIntentSha256: sha256(canonicalJson(statement)),
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  validateApplicationSecurityPhaseIntent(artifact, {
    trustedKeyIds: [signer?.keyId],
    nowMs: createdAtMs,
  });
  return artifact;
}

function validateApplicationSecurityPhaseIntentV1(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input, 'application security phase intent');
  exactKeys(value, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope',
    'phaseIntentSha256', 'schema', 'status',
  ], 'application security phase intent');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: INTENT_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 8 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_signature_invalid',
      `D2 phase-intent signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'], 'phase-intent statement');
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== INTENT_PREDICATE_TYPE
    || !Array.isArray(statement.subject) || statement.subject.length !== 5) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_statement_invalid',
      'D2 phase-intent in-toto statement is invalid',
    );
  }
  for (const subject of statement.subject) {
    exactKeys(subject, ['digest', 'name'], 'phase-intent subject');
    exactKeys(subject.digest, ['sha256'], 'phase-intent subject digest');
  }
  const subjectNames = [
    'broker-security-binding-receipt', 'd1-job-security-attestation',
    'durable-effect-attempt', 'live-security-freshness',
    'materialized-effect-request',
  ];
  if (!sameJson(statement.subject.map(item => item.name).sort(), subjectNames)
    || new Set(statement.subject.map(item => item.name)).size !== subjectNames.length
    || statement.subject.some(item => !SHA256_HEX.test(item.digest.sha256 ?? ''))) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_subject_invalid',
      'D2 phase-intent subjects are invalid, missing, or duplicated',
    );
  }
  const predicate = statement.predicate;
  exactKeys(predicate, [
    'authority', 'createdAtMs', 'expiresAtMs', 'identity',
    'materialSourceReads', 'mutationDispatches', 'schema', 'security', 'status',
  ], 'phase-intent predicate');
  exactKeys(predicate.security, [
    'applicationSecurityJoinSha256', 'bindingReceiptSha256', 'family',
    'freshnessReceipt', 'freshnessSha256', 'jobAttestation',
    'jobAttestationSha256', 'materializationCommitment', 'recipeProofs',
    'securityPreflightSha256',
  ], 'phase-intent security evidence');
  const identity = checkedIdentity(predicate.identity);
  let job;
  try {
    job = validateBrokerJobAttestation(predicate.security.jobAttestation, {
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_job_attestation_invalid',
      `D2 embedded job attestation is invalid: ${error.message}`,
    );
  }
  const receipt = job.receipt;
  const d1b = receipt.schema === 'apc-application-security-binding-receipt.v2';
  const freshness = validateFreshness(predicate.security.freshnessReceipt, receipt);
  const materialization = checkedMaterialization(
    predicate.security.materializationCommitment,
    job,
  );
  const expected = intentStatement({
    identity,
    job,
    applicationSecurityJoinSha256: predicate.security.applicationSecurityJoinSha256,
    materialization,
    freshness,
    createdAtMs: predicate.createdAtMs,
    expiresAtMs: predicate.expiresAtMs,
  });
  const subjectByName = new Map(statement.subject
    .map(item => [item.name, item.digest.sha256]));
  if (predicate.schema !== 'apc-application-security-phase-intent-predicate.v1'
    || predicate.status !== 'durable_pre_dispatch_security_bound'
    || !Number.isSafeInteger(predicate.createdAtMs) || predicate.createdAtMs < 0
    || !Number.isSafeInteger(predicate.expiresAtMs)
    || predicate.expiresAtMs <= predicate.createdAtMs
    || predicate.expiresAtMs - predicate.createdAtMs > 10 * 60 * 1_000
    || !Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs
    || (!allowExpired && nowMs > predicate.expiresAtMs)
    || job.attestation.jobId !== identity.jobId
    || job.attestation.sessionScopeId !== identity.sessionScopeId
    || job.attestation.accountBindingSha256 !== identity.accountBindingSha256
    || jobExecutionRequest(job).requestDigest !== identity.requestDigest
    || predicate.security.jobAttestationSha256 !== job.artifact.jobAttestationSha256
    || predicate.security.bindingReceiptSha256 !== receipt.bindingReceiptSha256
    || predicate.security.securityPreflightSha256 !== job.security.preflightSha256
    || predicate.security.freshnessSha256 !== sha256(canonicalJson(freshness))
    || !sameJson(predicate.security.recipeProofs, recipeProofs(receipt))
    || predicate.security.family !== (d1b
      ? 'd1b_ambient_cookie' : 'd1a_explicit_or_echo')
    || (d1b ? !SHA256_HEX.test(predicate.security.applicationSecurityJoinSha256 ?? '')
      : predicate.security.applicationSecurityJoinSha256 !== null)
    || predicate.materialSourceReads !== freshness.materialSourceReads
    || predicate.mutationDispatches !== 0
    || !sameJson(predicate.authority, authorityBoundary())
    || subjectByName.get('materialized-effect-request') !== identity.requestDigest
    || subjectByName.get('d1-job-security-attestation')
      !== job.artifact.jobAttestationSha256
    || subjectByName.get('broker-security-binding-receipt')
      !== receipt.bindingReceiptSha256
    || subjectByName.get('live-security-freshness')
      !== sha256(canonicalJson(freshness))
    || subjectByName.get('durable-effect-attempt') !== sha256(canonicalJson({
      jobId: identity.jobId,
      attemptId: identity.attemptId,
      effectKey: identity.effectKey,
    }))
    || !sameJson(statement, expected)
    || value.schema !== 'apc-application-security-phase-intent.v1'
    || value.status !== 'durable_pre_dispatch_security_bound'
    || value.phaseIntentSha256 !== verified.payloadSha256
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_evidence_invalid',
      'D2 phase-intent content, bindings, lifetime, or authority boundary is invalid',
    );
  }
  return {
    artifact: value,
    statement,
    predicate,
    identity,
    job,
    freshness,
    signerKeyId: verified.keyId,
  };
}

function settlementStatement({ intent, evidenceLoopRootDigest, terminalStatus, createdAtMs }) {
  const identity = intent.identity;
  return {
    _type: STATEMENT_TYPE,
    subject: [
      {
        name: 'durable-phase-security-intent',
        digest: { sha256: intent.artifact.phaseIntentSha256 },
      },
      {
        name: 'action-evidence-loop',
        digest: { sha256: evidenceLoopRootDigest },
      },
    ],
    predicateType: SETTLEMENT_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-security-phase-settlement-predicate.v1',
      status: 'durable_phase_security_settled',
      createdAtMs,
      terminalStatus,
      identity,
      phaseIntentSha256: intent.artifact.phaseIntentSha256,
      evidenceLoopRootDigest,
      mutationDispatches: 1,
      automaticRedispatch: false,
      authority: authorityBoundary(),
    },
  };
}

function compileApplicationSecurityPhaseSettlementV1({
  phaseIntent,
  evidenceLoopRootDigest,
  terminalStatus,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  const intent = validateApplicationSecurityPhaseIntent(phaseIntent, {
    trustedKeyIds: [signer?.keyId],
    nowMs: createdAtMs,
    allowExpired: true,
  });
  if (!SHA256_HEX.test(evidenceLoopRootDigest ?? '')
    || !['verified', 'unknown_outcome'].includes(terminalStatus)
    || !Number.isSafeInteger(createdAtMs)
    || createdAtMs < intent.predicate.createdAtMs) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_settlement_invalid',
      'D2 phase settlement identity, verdict, or time is invalid',
    );
  }
  const statement = settlementStatement({
    intent,
    evidenceLoopRootDigest,
    terminalStatus,
    createdAtMs,
  });
  const artifact = {
    schema: 'apc-application-security-phase-settlement.v1',
    status: 'durable_phase_security_settled',
    envelope: signCanonicalJsonDsse({
      payloadType: SETTLEMENT_PAYLOAD_TYPE,
      value: statement,
      signer,
    }),
    phaseSettlementSha256: sha256(canonicalJson(statement)),
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  validateApplicationSecurityPhaseSettlement(artifact, {
    phaseIntent,
    trustedKeyIds: [signer?.keyId],
  });
  return artifact;
}

function validateApplicationSecurityPhaseSettlementV1(input, {
  phaseIntent,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'application security phase settlement');
  exactKeys(value, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope',
    'phaseSettlementSha256', 'schema', 'status',
  ], 'application security phase settlement');
  const intent = validateApplicationSecurityPhaseIntent(phaseIntent, {
    trustedKeyIds,
    nowMs: Number.MAX_SAFE_INTEGER,
    allowExpired: true,
  });
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: SETTLEMENT_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 2 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_signature_invalid',
      `D2 phase-settlement signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'], 'phase-settlement statement');
  exactKeys(statement.predicate, [
    'authority', 'automaticRedispatch', 'createdAtMs', 'evidenceLoopRootDigest',
    'identity', 'mutationDispatches', 'phaseIntentSha256', 'schema', 'status',
    'terminalStatus',
  ], 'phase-settlement predicate');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 2) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_subject_invalid',
      'D2 phase-settlement subjects are invalid',
    );
  }
  for (const subject of statement.subject) {
    exactKeys(subject, ['digest', 'name'], 'phase-settlement subject');
    exactKeys(subject.digest, ['sha256'], 'phase-settlement subject digest');
  }
  const predicate = statement.predicate;
  const expected = settlementStatement({
    intent,
    evidenceLoopRootDigest: predicate.evidenceLoopRootDigest,
    terminalStatus: predicate.terminalStatus,
    createdAtMs: predicate.createdAtMs,
  });
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== SETTLEMENT_PREDICATE_TYPE
    || predicate.schema !== 'apc-application-security-phase-settlement-predicate.v1'
    || predicate.status !== 'durable_phase_security_settled'
    || !Number.isSafeInteger(predicate.createdAtMs)
    || predicate.createdAtMs < intent.predicate.createdAtMs
    || !['verified', 'unknown_outcome'].includes(predicate.terminalStatus)
    || !SHA256_HEX.test(predicate.evidenceLoopRootDigest ?? '')
    || predicate.phaseIntentSha256 !== intent.artifact.phaseIntentSha256
    || !sameJson(predicate.identity, intent.identity)
    || predicate.mutationDispatches !== 1
    || predicate.automaticRedispatch !== false
    || !sameJson(predicate.authority, authorityBoundary())
    || !sameJson(statement, expected)
    || value.schema !== 'apc-application-security-phase-settlement.v1'
    || value.status !== 'durable_phase_security_settled'
    || value.phaseSettlementSha256 !== verified.payloadSha256
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_settlement_invalid',
      'D2 phase settlement is detached, contradictory, or authoritative',
    );
  }
  return {
    artifact: value,
    statement,
    predicate,
    identity: intent.identity,
    intent,
    signerKeyId: verified.keyId,
  };
}

function publicIntentStatement({
  identity,
  lineage,
  freshness,
  createdAtMs,
  expiresAtMs,
}) {
  const freshnessSha256 = sha256(canonicalJson(freshness));
  const durableAttemptSha256 = sha256(canonicalJson({
    jobId: identity.jobId,
    attemptId: identity.attemptId,
    effectKey: identity.effectKey,
  }));
  return {
    _type: STATEMENT_TYPE,
    subject: [
      { name: 'materialized-effect-request', digest: { sha256: identity.requestDigest } },
      { name: 'c3-public-phase-lineage', digest: { sha256: lineage.lineageSha256 } },
      { name: 'public-transport-freshness', digest: { sha256: freshnessSha256 } },
      { name: 'durable-effect-attempt', digest: { sha256: durableAttemptSha256 } },
    ],
    predicateType: PUBLIC_INTENT_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-security-phase-intent-predicate.v2',
      status: 'durable_pre_dispatch_security_bound',
      createdAtMs,
      expiresAtMs,
      identity,
      security: {
        family: 'public_authority_absent',
        publicPhaseLineage: lineage,
        publicPhaseLineageSha256: lineage.lineageSha256,
        phaseProjectionSha256: lineage.core.phaseProjectionSha256,
        valueFlowAttestationSha256: lineage.core.valueFlowAttestationSha256,
        freshnessReceipt: freshness,
        freshnessSha256,
        explicitAuthorityFieldsComparedAbsent: true,
        implicitTransportAuthorityComparedAbsent: true,
      },
      materialSourceReads: 0,
      mutationDispatches: 0,
      authority: authorityBoundary(),
    },
  };
}

export function compileApplicationPublicSecurityPhaseIntent({
  identity,
  publicPhaseLineage,
  freshnessReceipt,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs,
} = {}) {
  const checked = checkedIdentity(identity);
  const lineage = validateApplicationPublicPhaseSecurityLineage(publicPhaseLineage, {
    trustedKeyIds: [signer?.keyId],
    nowMs: createdAtMs,
  });
  const freshness = validateApplicationPublicTransportFreshness(freshnessReceipt, {
    lineage,
    identity: checked,
    trustedKeyIds: [signer?.keyId],
    nowMs: createdAtMs,
  });
  if (checked.lifecycleDigest !== lineage.core.lifecycleDigest
    || checked.graphDigest !== lineage.core.graphDigest
    || checked.lifecyclePhaseIndex !== lineage.core.phaseIndex
    || checked.effectRole !== lineage.core.phaseRole
    || checked.effectNodeId !== lineage.core.phaseProjection.effectNodeId
    || !Number.isSafeInteger(createdAtMs) || createdAtMs < lineage.core.createdAtMs
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs > lineage.core.expiresAtMs
    || lineage.envelope.signatures?.[0]?.keyid !== signer?.keyId) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_public_phase_binding_invalid',
      'public D2 phase identity, lineage, freshness, or lifetime is detached',
    );
  }
  const statement = publicIntentStatement({
    identity: checked,
    lineage,
    freshness,
    createdAtMs,
    expiresAtMs,
  });
  const artifact = {
    schema: 'apc-application-security-phase-intent.v2',
    status: 'durable_pre_dispatch_security_bound',
    envelope: signCanonicalJsonDsse({
      payloadType: PUBLIC_INTENT_PAYLOAD_TYPE,
      value: statement,
      signer,
    }),
    phaseIntentSha256: sha256(evidenceJson(statement)),
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
  validateApplicationSecurityPhaseIntent(artifact, {
    trustedKeyIds: [signer.keyId],
    nowMs: createdAtMs,
  });
  return artifact;
}

function validateApplicationSecurityPhaseIntentV2(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(input, 'public application security phase intent');
  exactKeys(value, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope',
    'phaseIntentSha256', 'schema', 'status',
  ], 'public application security phase intent');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PUBLIC_INTENT_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_signature_invalid',
      `public D2 phase-intent signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'public phase-intent statement');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 4) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_subject_invalid',
      'public D2 phase-intent subjects are invalid',
    );
  }
  for (const subject of statement.subject) {
    exactKeys(subject, ['digest', 'name'], 'public phase-intent subject');
    exactKeys(subject.digest, ['sha256'], 'public phase-intent subject digest');
  }
  const subjectNames = [
    'c3-public-phase-lineage', 'durable-effect-attempt',
    'materialized-effect-request', 'public-transport-freshness',
  ];
  const predicate = statement.predicate;
  exactKeys(predicate, [
    'authority', 'createdAtMs', 'expiresAtMs', 'identity',
    'materialSourceReads', 'mutationDispatches', 'schema', 'security', 'status',
  ], 'public phase-intent predicate');
  exactKeys(predicate.security, [
    'explicitAuthorityFieldsComparedAbsent', 'family', 'freshnessReceipt',
    'freshnessSha256', 'implicitTransportAuthorityComparedAbsent',
    'phaseProjectionSha256', 'publicPhaseLineage',
    'publicPhaseLineageSha256', 'valueFlowAttestationSha256',
  ], 'public phase-intent security evidence');
  const identity = checkedIdentity(predicate.identity);
  const lineage = validateApplicationPublicPhaseSecurityLineage(
    predicate.security.publicPhaseLineage,
    { trustedKeyIds, nowMs, allowExpired },
  );
  const freshness = validateApplicationPublicTransportFreshness(
    predicate.security.freshnessReceipt,
    { lineage, identity, trustedKeyIds, nowMs, allowExpired },
  );
  const expected = publicIntentStatement({
    identity,
    lineage,
    freshness,
    createdAtMs: predicate.createdAtMs,
    expiresAtMs: predicate.expiresAtMs,
  });
  const subjectByName = new Map(statement.subject
    .map(item => [item.name, item.digest.sha256]));
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== PUBLIC_INTENT_PREDICATE_TYPE
    || !sameJson(statement.subject.map(item => item.name).sort(), subjectNames)
    || new Set(statement.subject.map(item => item.name)).size !== subjectNames.length
    || statement.subject.some(item => !SHA256_HEX.test(item.digest.sha256 ?? ''))
    || predicate.schema !== 'apc-application-security-phase-intent-predicate.v2'
    || predicate.status !== 'durable_pre_dispatch_security_bound'
    || !Number.isSafeInteger(predicate.createdAtMs)
    || predicate.createdAtMs < lineage.core.createdAtMs
    || !Number.isSafeInteger(predicate.expiresAtMs)
    || predicate.expiresAtMs <= predicate.createdAtMs
    || predicate.expiresAtMs > lineage.core.expiresAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs
    || (!allowExpired && nowMs > predicate.expiresAtMs)
    || identity.graphDigest !== lineage.core.graphDigest
    || identity.lifecycleDigest !== lineage.core.lifecycleDigest
    || identity.lifecyclePhaseIndex !== lineage.core.phaseIndex
    || identity.effectRole !== lineage.core.phaseRole
    || identity.effectNodeId !== lineage.core.phaseProjection.effectNodeId
    || predicate.security.family !== 'public_authority_absent'
    || predicate.security.publicPhaseLineageSha256 !== lineage.lineageSha256
    || predicate.security.phaseProjectionSha256
      !== lineage.core.phaseProjectionSha256
    || predicate.security.valueFlowAttestationSha256
      !== lineage.core.valueFlowAttestationSha256
    || predicate.security.freshnessSha256 !== sha256(canonicalJson(freshness))
    || predicate.security.explicitAuthorityFieldsComparedAbsent !== true
    || predicate.security.implicitTransportAuthorityComparedAbsent !== true
    || predicate.materialSourceReads !== 0 || predicate.mutationDispatches !== 0
    || !sameJson(predicate.authority, authorityBoundary())
    || subjectByName.get('materialized-effect-request') !== identity.requestDigest
    || subjectByName.get('c3-public-phase-lineage') !== lineage.lineageSha256
    || subjectByName.get('public-transport-freshness')
      !== sha256(canonicalJson(freshness))
    || subjectByName.get('durable-effect-attempt') !== sha256(canonicalJson({
      jobId: identity.jobId,
      attemptId: identity.attemptId,
      effectKey: identity.effectKey,
    }))
    || !sameJson(statement, expected)
    || value.schema !== 'apc-application-security-phase-intent.v2'
    || value.status !== 'durable_pre_dispatch_security_bound'
    || value.phaseIntentSha256 !== verified.payloadSha256
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false
    || verified.keyId !== lineage.envelope.signatures?.[0]?.keyid) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_evidence_invalid',
      'public D2 phase-intent content, bindings, lifetime, or authority is invalid',
    );
  }
  return {
    artifact: value,
    statement,
    predicate,
    identity,
    publicLineage: lineage,
    freshness,
    signerKeyId: verified.keyId,
  };
}

function publicSettlementStatement({ intent, evidenceLoopRootDigest, terminalStatus, createdAtMs }) {
  return {
    _type: STATEMENT_TYPE,
    subject: [{
      name: 'durable-phase-security-intent',
      digest: { sha256: intent.artifact.phaseIntentSha256 },
    }, {
      name: 'action-evidence-loop',
      digest: { sha256: evidenceLoopRootDigest },
    }],
    predicateType: PUBLIC_SETTLEMENT_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-application-security-phase-settlement-predicate.v2',
      status: 'durable_phase_security_settled',
      createdAtMs,
      terminalStatus,
      identity: intent.identity,
      phaseIntentSha256: intent.artifact.phaseIntentSha256,
      evidenceLoopRootDigest,
      mutationDispatches: 1,
      automaticRedispatch: false,
      authority: authorityBoundary(),
    },
  };
}

function compileApplicationSecurityPhaseSettlementV2({
  phaseIntent,
  evidenceLoopRootDigest,
  terminalStatus,
  signer,
  createdAtMs = Date.now(),
} = {}) {
  const intent = validateApplicationSecurityPhaseIntentV2(phaseIntent, {
    trustedKeyIds: [signer?.keyId],
    nowMs: createdAtMs,
    allowExpired: true,
  });
  if (!SHA256_HEX.test(evidenceLoopRootDigest ?? '')
    || !['verified', 'unknown_outcome'].includes(terminalStatus)
    || !Number.isSafeInteger(createdAtMs)
    || createdAtMs < intent.predicate.createdAtMs) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_settlement_invalid',
      'public D2 phase settlement identity, verdict, or time is invalid',
    );
  }
  const statement = publicSettlementStatement({
    intent,
    evidenceLoopRootDigest,
    terminalStatus,
    createdAtMs,
  });
  return {
    schema: 'apc-application-security-phase-settlement.v2',
    status: 'durable_phase_security_settled',
    envelope: signCanonicalJsonDsse({
      payloadType: PUBLIC_SETTLEMENT_PAYLOAD_TYPE,
      value: statement,
      signer,
    }),
    phaseSettlementSha256: sha256(evidenceJson(statement)),
    authorityValuesPresent: false,
    dispatchAuthority: false,
  };
}

function validateApplicationSecurityPhaseSettlementV2(input, {
  phaseIntent,
  trustedKeyIds,
} = {}) {
  const value = clone(input, 'public application security phase settlement');
  exactKeys(value, [
    'authorityValuesPresent', 'dispatchAuthority', 'envelope',
    'phaseSettlementSha256', 'schema', 'status',
  ], 'public application security phase settlement');
  const intent = validateApplicationSecurityPhaseIntentV2(phaseIntent, {
    trustedKeyIds,
    nowMs: Number.MAX_SAFE_INTEGER,
    allowExpired: true,
  });
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PUBLIC_SETTLEMENT_PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 128 * 1024 * 1024,
    });
  } catch (error) {
    throw new ApplicationSecurityPhaseEvidenceError(
      error.code ?? 'application_security_phase_signature_invalid',
      `public D2 phase-settlement signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'public phase-settlement statement');
  exactKeys(statement.predicate, [
    'authority', 'automaticRedispatch', 'createdAtMs', 'evidenceLoopRootDigest',
    'identity', 'mutationDispatches', 'phaseIntentSha256', 'schema', 'status',
    'terminalStatus',
  ], 'public phase-settlement predicate');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 2) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_subject_invalid',
      'public D2 phase-settlement subjects are invalid',
    );
  }
  const predicate = statement.predicate;
  const expected = publicSettlementStatement({
    intent,
    evidenceLoopRootDigest: predicate.evidenceLoopRootDigest,
    terminalStatus: predicate.terminalStatus,
    createdAtMs: predicate.createdAtMs,
  });
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== PUBLIC_SETTLEMENT_PREDICATE_TYPE
    || predicate.schema !== 'apc-application-security-phase-settlement-predicate.v2'
    || predicate.status !== 'durable_phase_security_settled'
    || !Number.isSafeInteger(predicate.createdAtMs)
    || predicate.createdAtMs < intent.predicate.createdAtMs
    || !['verified', 'unknown_outcome'].includes(predicate.terminalStatus)
    || !SHA256_HEX.test(predicate.evidenceLoopRootDigest ?? '')
    || predicate.phaseIntentSha256 !== intent.artifact.phaseIntentSha256
    || !sameJson(predicate.identity, intent.identity)
    || predicate.mutationDispatches !== 1
    || predicate.automaticRedispatch !== false
    || !sameJson(predicate.authority, authorityBoundary())
    || !sameJson(statement, expected)
    || value.schema !== 'apc-application-security-phase-settlement.v2'
    || value.status !== 'durable_phase_security_settled'
    || value.phaseSettlementSha256 !== verified.payloadSha256
    || value.authorityValuesPresent !== false || value.dispatchAuthority !== false
    || verified.keyId !== intent.signerKeyId) {
    throw new ApplicationSecurityPhaseEvidenceError(
      'application_security_phase_settlement_invalid',
      'public D2 phase settlement is detached, contradictory, or authoritative',
    );
  }
  return {
    artifact: value,
    statement,
    predicate,
    identity: intent.identity,
    intent,
    signerKeyId: verified.keyId,
  };
}

export function validateApplicationSecurityPhaseIntent(input, options = {}) {
  if (input?.schema === 'apc-application-security-phase-intent.v1') {
    return validateApplicationSecurityPhaseIntentV1(input, options);
  }
  if (input?.schema === 'apc-application-security-phase-intent.v2') {
    return validateApplicationSecurityPhaseIntentV2(input, options);
  }
  throw new ApplicationSecurityPhaseEvidenceError(
    'application_security_phase_evidence_version_unsupported',
    'application security phase-intent version is unsupported',
  );
}

export function compileApplicationSecurityPhaseSettlement(options = {}) {
  if (options.phaseIntent?.schema === 'apc-application-security-phase-intent.v2') {
    return compileApplicationSecurityPhaseSettlementV2(options);
  }
  return compileApplicationSecurityPhaseSettlementV1(options);
}

export function validateApplicationSecurityPhaseSettlement(input, options = {}) {
  if (input?.schema === 'apc-application-security-phase-settlement.v1') {
    return validateApplicationSecurityPhaseSettlementV1(input, options);
  }
  if (input?.schema === 'apc-application-security-phase-settlement.v2') {
    return validateApplicationSecurityPhaseSettlementV2(input, options);
  }
  throw new ApplicationSecurityPhaseEvidenceError(
    'application_security_phase_settlement_version_unsupported',
    'application security phase-settlement version is unsupported',
  );
}

export const applicationSecurityPhaseEvidenceConstants = Object.freeze({
  intentPayloadType: INTENT_PAYLOAD_TYPE,
  intentPredicateType: INTENT_PREDICATE_TYPE,
  settlementPayloadType: SETTLEMENT_PAYLOAD_TYPE,
  settlementPredicateType: SETTLEMENT_PREDICATE_TYPE,
  publicIntentPayloadType: PUBLIC_INTENT_PAYLOAD_TYPE,
  publicIntentPredicateType: PUBLIC_INTENT_PREDICATE_TYPE,
  publicSettlementPayloadType: PUBLIC_SETTLEMENT_PAYLOAD_TYPE,
  publicSettlementPredicateType: PUBLIC_SETTLEMENT_PREDICATE_TYPE,
});
