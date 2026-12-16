import {
  createHash,
  timingSafeEqual,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const ARTIFACT_SCHEMA = 'apc-broker-account-equivalence-attestation.v1';
const PREDICATE_SCHEMA = 'apc-broker-account-equivalence-predicate.v1';
const PAYLOAD_TYPE =
  'application/vnd.apc.broker-account-equivalence-attestation.v1+json';
const PREDICATE_TYPE =
  'https://apc.local/attestation/broker-account-equivalence/v1';
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const STATUS = 'broker_attested_pairwise_account_equivalence';
const PREDICATE_STATUS = 'broker_private_principal_bytes_equivalence_attested';
const PRINCIPAL_NAMESPACE = /^[a-z][a-z0-9.-]{0,63}:[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAXIMUM_PRINCIPAL_BYTES = 512;
const MAXIMUM_LIFETIME_MS = 10 * 60 * 1_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function clone(value) {
  return JSON.parse(canonicalJson(value, {
    maxDepth: 64,
    maxNodes: 20_000,
    maxBytes: 2 * 1024 * 1024,
  }));
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    liveShadowAuthority: false,
    realOriginQualificationAuthority: false,
  };
}

function canonicalOrigin(input, field) {
  let value;
  try {
    value = new URL(input);
  } catch {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_origin_invalid',
      `${field} is not a canonical HTTP(S) origin`,
    );
  }
  const conformanceLoopback = value.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(value.hostname);
  if (!(value.protocol === 'https:' || conformanceLoopback)
    || value.origin !== input || value.href !== `${input}/`
    || value.username || value.password || value.search || value.hash) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_origin_invalid',
      `${field} is not a canonical HTTP(S) origin`,
    );
  }
  return value.origin;
}

function checkedPublicMember(member, role) {
  if (!member || typeof member !== 'object' || Array.isArray(member)) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_member_invalid',
      `${role} account-equivalence member is invalid`,
    );
  }
  const origin = canonicalOrigin(member.origin, `${role} origin`);
  if (![member.accountBindingSha256, member.sessionBindingSha256,
    member.identityObservationSha256].every(value => SHA256_HEX.test(value ?? ''))) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_member_invalid',
      `${role} account-equivalence member lacks exact evidence digests`,
    );
  }
  return {
    role,
    origin,
    accountBindingSha256: member.accountBindingSha256,
    sessionBindingSha256: member.sessionBindingSha256,
    identityObservationSha256: member.identityObservationSha256,
  };
}

function checkedPrivatePrincipal(value, field) {
  if (!Buffer.isBuffer(value) || value.length < 1
    || value.length > MAXIMUM_PRINCIPAL_BYTES) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_principal_invalid',
      `${field} must be bounded broker-private bytes`,
    );
  }
  return Buffer.from(value);
}

function validateLifetime(createdAtMs, expiresAtMs) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > MAXIMUM_LIFETIME_MS) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_lifetime_invalid',
      'broker account-equivalence lifetime is invalid or too broad',
    );
  }
}

function statementFor({
  principalNamespace,
  authenticatedApplication,
  lifecycleOperation,
  createdAtMs,
  expiresAtMs,
}) {
  return {
    _type: STATEMENT_TYPE,
    subject: [
      {
        name: 'authenticated-application-account-binding',
        digest: { sha256: authenticatedApplication.accountBindingSha256 },
      },
      {
        name: 'lifecycle-operation-account-binding',
        digest: { sha256: lifecycleOperation.accountBindingSha256 },
      },
    ],
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: PREDICATE_SCHEMA,
      status: PREDICATE_STATUS,
      relation: 'same_provider_account',
      principalNamespace,
      commitmentDomain: 'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
      authenticatedApplication,
      lifecycleOperation,
      proofBasis: 'issuer_received_private_exact_principal_bytes_match',
      createdAtMs,
      expiresAtMs,
      directPairOnly: true,
      transitiveClosureUsed: false,
      identityObservationRequests: 0,
      identityObservationDigestsIncluded: true,
      principalAcquisitionReceiptsVerified: false,
      issuerOwnedPrincipalCopiesZeroed: true,
      callerOwnedPrincipalZeroizationVerified: false,
      credentialValuesIncluded: false,
      principalValuesIncluded: false,
      sessionValuesIncluded: false,
      privateEvidenceCommitmentIncluded: false,
      targetRequests: 0,
      authority: authorityBoundary(),
    },
  };
}

export class BrokerAccountEquivalenceAttestationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrokerAccountEquivalenceAttestationError';
    this.code = code;
  }
}

export function compileBrokerAccountEquivalenceAttestation({
  principalNamespace,
  authenticatedApplication: applicationInput,
  lifecycleOperation: lifecycleInput,
  authenticatedApplicationPrincipal,
  lifecycleOperationPrincipal,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = createdAtMs + 5 * 60 * 1_000,
} = {}) {
  if (!PRINCIPAL_NAMESPACE.test(principalNamespace ?? '')) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_namespace_invalid',
      'broker account-equivalence principal namespace is invalid',
    );
  }
  const authenticatedApplication = checkedPublicMember(
    applicationInput,
    'authenticated_application',
  );
  const lifecycleOperation = checkedPublicMember(
    lifecycleInput,
    'lifecycle_operation',
  );
  if (authenticatedApplication.accountBindingSha256
      === lifecycleOperation.accountBindingSha256
    || authenticatedApplication.sessionBindingSha256
      === lifecycleOperation.sessionBindingSha256) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_pair_not_distinct',
      'exact account equality uses the legacy path and independent sessions are required',
    );
  }
  validateLifetime(createdAtMs, expiresAtMs);
  const left = checkedPrivatePrincipal(
    authenticatedApplicationPrincipal,
    'authenticated application principal',
  );
  const right = checkedPrivatePrincipal(
    lifecycleOperationPrincipal,
    'lifecycle operation principal',
  );
  try {
    if (left.length !== right.length || !timingSafeEqual(left, right)) {
      throw new BrokerAccountEquivalenceAttestationError(
        'broker_account_equivalence_principal_mismatch',
        'broker-private provider principals do not match',
      );
    }
    const statement = statementFor({
      principalNamespace,
      authenticatedApplication,
      lifecycleOperation,
      createdAtMs,
      expiresAtMs,
    });
    const envelope = signCanonicalJsonDsse({
      payloadType: PAYLOAD_TYPE,
      value: statement,
      signer,
    });
    const artifact = {
      schema: ARTIFACT_SCHEMA,
      status: STATUS,
      envelope,
      attestationSha256: sha256(Buffer.from(canonicalJson(statement), 'utf8')),
      targetRequests: 0,
      authority: authorityBoundary(),
    };
    validateBrokerAccountEquivalenceAttestation(artifact, {
      trustedBrokerKeyIds: [signer?.keyId],
      nowMs: createdAtMs,
    });
    return artifact;
  } finally {
    left.fill(0);
    right.fill(0);
  }
}

export function validateBrokerAccountEquivalenceAttestation(input, {
  trustedBrokerKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
  expectedAuthenticatedApplication = null,
  expectedLifecycleOperation = null,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_invalid',
      `broker account-equivalence attestation is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'attestationSha256', 'authority', 'envelope', 'schema', 'status',
    'targetRequests',
  ], 'broker account-equivalence attestation');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds: trustedBrokerKeyIds,
      maximumPayloadBytes: 64 * 1024,
    });
  } catch (error) {
    throw new BrokerAccountEquivalenceAttestationError(
      error.code ?? 'broker_account_equivalence_signature_invalid',
      `broker account-equivalence signature is invalid: ${error.message}`,
    );
  }
  const statement = verified.value;
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'broker account-equivalence in-toto statement');
  if (!Array.isArray(statement.subject) || statement.subject.length !== 2) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_subject_invalid',
      'broker account-equivalence requires exactly two fixed-role subjects',
    );
  }
  for (const [index, subject] of statement.subject.entries()) {
    exactKeys(subject, ['digest', 'name'], `broker account-equivalence subject ${index}`);
    exactKeys(subject.digest, ['sha256'], `broker account-equivalence subject ${index} digest`);
  }
  const predicate = statement.predicate;
  exactKeys(predicate, [
    'authenticatedApplication', 'authority', 'commitmentDomain', 'createdAtMs',
    'callerOwnedPrincipalZeroizationVerified', 'credentialValuesIncluded',
    'directPairOnly', 'expiresAtMs', 'identityObservationDigestsIncluded',
    'identityObservationRequests', 'issuerOwnedPrincipalCopiesZeroed',
    'lifecycleOperation', 'principalAcquisitionReceiptsVerified',
    'principalNamespace', 'principalValuesIncluded',
    'privateEvidenceCommitmentIncluded', 'proofBasis', 'relation', 'schema',
    'sessionValuesIncluded', 'status', 'targetRequests', 'transitiveClosureUsed',
  ], 'broker account-equivalence predicate');
  exactKeys(predicate.authenticatedApplication, [
    'accountBindingSha256', 'identityObservationSha256', 'origin', 'role',
    'sessionBindingSha256',
  ], 'authenticated application member');
  exactKeys(predicate.lifecycleOperation, [
    'accountBindingSha256', 'identityObservationSha256', 'origin', 'role',
    'sessionBindingSha256',
  ], 'lifecycle operation member');
  const authenticatedApplication = checkedPublicMember(
    predicate.authenticatedApplication,
    'authenticated_application',
  );
  const lifecycleOperation = checkedPublicMember(
    predicate.lifecycleOperation,
    'lifecycle_operation',
  );
  const expectedApplication = expectedAuthenticatedApplication === null
    ? null : checkedPublicMember(
      expectedAuthenticatedApplication,
      'authenticated_application',
    );
  const expectedLifecycle = expectedLifecycleOperation === null
    ? null : checkedPublicMember(expectedLifecycleOperation, 'lifecycle_operation');
  validateLifetime(predicate.createdAtMs, predicate.expiresAtMs);
  if (!Number.isSafeInteger(nowMs) || nowMs < predicate.createdAtMs) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_not_current',
      'broker account-equivalence attestation is not current yet',
    );
  }
  if (!allowExpired && nowMs > predicate.expiresAtMs) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_expired',
      'broker account-equivalence attestation expired',
    );
  }
  if (value.schema !== ARTIFACT_SCHEMA || value.status !== STATUS
    || value.attestationSha256 !== verified.payloadSha256
    || value.targetRequests !== 0 || !sameJson(value.authority, authorityBoundary())
    || statement._type !== STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE
    || statement.subject[0].name !== 'authenticated-application-account-binding'
    || statement.subject[0].digest.sha256
      !== authenticatedApplication.accountBindingSha256
    || statement.subject[1].name !== 'lifecycle-operation-account-binding'
    || statement.subject[1].digest.sha256 !== lifecycleOperation.accountBindingSha256
    || !sameJson(predicate.authenticatedApplication, authenticatedApplication)
    || !sameJson(predicate.lifecycleOperation, lifecycleOperation)
    || expectedApplication !== null
      && !sameJson(authenticatedApplication, expectedApplication)
    || expectedLifecycle !== null
      && !sameJson(lifecycleOperation, expectedLifecycle)
    || predicate.schema !== PREDICATE_SCHEMA || predicate.status !== PREDICATE_STATUS
    || predicate.relation !== 'same_provider_account'
    || !PRINCIPAL_NAMESPACE.test(predicate.principalNamespace ?? '')
    || predicate.commitmentDomain
      !== 'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1'
    || predicate.proofBasis !== 'issuer_received_private_exact_principal_bytes_match'
    || predicate.directPairOnly !== true || predicate.transitiveClosureUsed !== false
    || predicate.identityObservationRequests !== 0
    || predicate.identityObservationDigestsIncluded !== true
    || predicate.principalAcquisitionReceiptsVerified !== false
    || predicate.issuerOwnedPrincipalCopiesZeroed !== true
    || predicate.callerOwnedPrincipalZeroizationVerified !== false
    || predicate.credentialValuesIncluded !== false
    || predicate.principalValuesIncluded !== false
    || predicate.sessionValuesIncluded !== false
    || predicate.privateEvidenceCommitmentIncluded !== false
    || predicate.targetRequests !== 0
    || !sameJson(predicate.authority, authorityBoundary())
    || authenticatedApplication.accountBindingSha256
      === lifecycleOperation.accountBindingSha256
    || authenticatedApplication.sessionBindingSha256
      === lifecycleOperation.sessionBindingSha256) {
    throw new BrokerAccountEquivalenceAttestationError(
      'broker_account_equivalence_invalid',
      'broker account-equivalence attestation is invalid, detached, or authoritative',
    );
  }
  return {
    artifact: value,
    statement,
    predicate,
    keyId: verified.keyId,
    attestationSha256: value.attestationSha256,
  };
}

export const brokerAccountEquivalenceAttestationConstants = Object.freeze({
  artifactSchema: ARTIFACT_SCHEMA,
  predicateSchema: PREDICATE_SCHEMA,
  payloadType: PAYLOAD_TYPE,
  predicateType: PREDICATE_TYPE,
  maximumLifetimeMs: MAXIMUM_LIFETIME_MS,
});
