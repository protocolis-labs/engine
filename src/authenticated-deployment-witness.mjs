import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateClientFlowAdapterCandidate } from './client-flow-adapter-forge.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const PREDICATE_TYPE = 'https://apc.local/attestation/authenticated-deployment/v2';
const REVALIDATION_PREDICATE_TYPE =
  'https://apc.local/attestation/authenticated-deployment-revalidation/v2';
const PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const MAX_LIFETIME_MS = 24 * 60 * 60 * 1_000;
const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || productJson(Object.keys(value).sort()) !== productJson([...expected].sort())) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function canonicalHttpsUrl(value, field) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_url_invalid',
      `${field} is not a URL`,
    );
  }
  const loopback = url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !loopback) || url.href !== value
    || url.username || url.password || url.hash || url.search) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_url_invalid',
      `${field} must be a canonical query-free HTTPS or numeric-loopback URL`,
    );
  }
  return url;
}

// REQUEST33: a query is part of a script's public address (`app.js?v=4`). The refusal is the authority-bearing
// parameter, the rule the session client applies to every locator. Entry and origin stay query-free.
const AUTHORITY_PARAMETER = /(?:^|[_-])(?:auth|code|csrf|xsrf|nonce|otp|secret|sig|signature|signed|token|key|state|relaystate|samlresponse|requestverificationtoken|ticket|assertion)(?:$|[_-])/iu;
function canonicalArtifactUrl(value, field) {
  let url;
  try { url = new URL(value); } catch { return canonicalHttpsUrl(value, field); }
  if (!url.search || url.hash || url.href !== value
    || [...url.searchParams.keys()].some(name => AUTHORITY_PARAMETER.test(name))) return canonicalHttpsUrl(value, field);
  const queryFree = `${url.origin}${url.pathname}`;
  canonicalHttpsUrl(queryFree, field);
  return url;
}

/** True for a query-free artifact address, or one whose query names no authority. */
export function deploymentArtifactUrlAdmitted(value) {
  try { canonicalArtifactUrl(value, 'deployment artifact URL'); return true; } catch { return false; }
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_signer_invalid',
      'authenticated deployment witness signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  if (signer.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_signer_invalid',
      'authenticated deployment witness signer identity is stale',
    );
  }
  return signer;
}

function dssePae(payloadType, payload) {
  const typeBytes = Buffer.from(payloadType, 'utf8');
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, 'utf8'),
    typeBytes,
    Buffer.from(` ${payload.length} `, 'utf8'),
    payload,
  ]);
}

function signedEnvelope(statement, signer) {
  const checked = checkedSigner(signer);
  const payload = Buffer.from(productJson(statement), 'utf8');
  return {
    envelope: {
      payloadType: PAYLOAD_TYPE,
      payload: payload.toString('base64'),
      signatures: [{
        keyid: checked.keyId,
        publicKeySpki: checked.publicKeySpki,
        sig: sign(null, dssePae(PAYLOAD_TYPE, payload), checked.privateKey).toString('base64'),
      }],
    },
    payload,
    keyId: checked.keyId,
  };
}

function verifiedEnvelope(envelope, trustedKeyIds, field) {
  exactKeys(envelope, ['payload', 'payloadType', 'signatures'], `${field} DSSE envelope`);
  if (envelope.payloadType !== PAYLOAD_TYPE || typeof envelope.payload !== 'string'
    || !Array.isArray(envelope.signatures) || envelope.signatures.length !== 1
    || !Array.isArray(trustedKeyIds) || trustedKeyIds.length < 1) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_signature_invalid',
      `${field} DSSE envelope is invalid`,
    );
  }
  const signature = envelope.signatures[0];
  exactKeys(signature, ['keyid', 'publicKeySpki', 'sig'], `${field} DSSE signature`);
  let payload;
  let publicDer;
  let signatureBytes;
  let publicKey;
  try {
    payload = Buffer.from(envelope.payload, 'base64');
    publicDer = Buffer.from(signature.publicKeySpki, 'base64');
    signatureBytes = Buffer.from(signature.sig, 'base64');
    if (payload.length === 0 || payload.toString('base64') !== envelope.payload
      || publicDer.length === 0 || publicDer.toString('base64') !== signature.publicKeySpki
      || signatureBytes.length !== 64 || signatureBytes.toString('base64') !== signature.sig) {
      throw new Error('noncanonical base64');
    }
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  } catch {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_signature_invalid',
      `${field} signature material is invalid`,
    );
  }
  if (!KEY_ID_RE.test(signature.keyid ?? '') || !trustedKeyIds.includes(signature.keyid)
    || publicKey.asymmetricKeyType !== 'ed25519'
    || !publicKey.export({ format: 'der', type: 'spki' }).equals(publicDer)
    || signature.keyid !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || !verify(null, dssePae(PAYLOAD_TYPE, payload), publicKey, signatureBytes)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_signature_invalid',
      `${field} signature is invalid or untrusted`,
    );
  }
  let statement;
  try {
    statement = JSON.parse(payload.toString('utf8'));
  } catch {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_invalid',
      `${field} payload is not JSON`,
    );
  }
  if (Buffer.from(productJson(statement), 'utf8').compare(payload) !== 0) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_noncanonical',
      `${field} payload is not canonical`,
    );
  }
  return { keyId: signature.keyid, payload, statement };
}

function bindingDigest(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

export function authenticatedDeploymentAccountBindingSha256(accountBinding) {
  if (!accountBinding || typeof accountBinding !== 'object'
    || Array.isArray(accountBinding)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_context_invalid',
      'authenticated deployment account binding is invalid',
    );
  }
  return bindingDigest(
    'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
    accountBinding,
  );
}

export function authenticatedDeploymentSessionBindingSha256(sessionScopeId) {
  if (typeof sessionScopeId !== 'string' || sessionScopeId.length < 16) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_context_invalid',
      'authenticated deployment session scope is invalid',
    );
  }
  return bindingDigest(
    'APC-AUTHENTICATED-DEPLOYMENT-SESSION-BINDING-V1',
    sessionScopeId,
  );
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    lifecycleAuthority: false,
  };
}

function artifactAcquisitionProvenance(input, candidate) {
  const expected = candidate.source.artifactSet;
  if (!Array.isArray(input) || input.length !== expected.length
    || input.length < 1 || input.length > 24) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_artifact_provenance_invalid',
      'authenticated deployment witness requires one explicit acquisition provenance record per artifact',
    );
  }
  const expectedByUrl = new Map(expected.map(item => [item.artifactUrl, item]));
  const seen = new Set();
  const result = input.map((item, index) => {
    exactKeys(item, [
      'bodyExposure', 'credentialAccess', 'locatorExposure', 'url',
    ], `authenticated deployment artifact provenance ${index}`);
    const artifact = expectedByUrl.get(item?.url);
    if (!artifact || seen.has(item.url)
      || !['caller_input', 'public_static', 'session_private'].includes(item.locatorExposure)
      || !['public_static', 'session_private'].includes(item.bodyExposure)
      || ![true, false].includes(item.credentialAccess)
      || (item.credentialAccess === true && item.bodyExposure !== 'session_private')
      || (item.locatorExposure === 'session_private'
        && item.bodyExposure !== 'session_private')) {
      throw new AuthenticatedDeploymentWitnessError(
        'authenticated_deployment_witness_artifact_provenance_invalid',
        'authenticated deployment artifact provenance is missing, stale, or non-monotonic',
      );
    }
    canonicalArtifactUrl(item.url, 'authenticated deployment artifact provenance URL');
    seen.add(item.url);
    return clone(item);
  }).sort((left, right) => left.url.localeCompare(right.url));
  if (result.some((item, index) => item.url !== expected[index].artifactUrl)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_artifact_provenance_invalid',
      'authenticated deployment artifact provenance does not cover the exact candidate artifact set',
    );
  }
  return result;
}

function subjects(candidate) {
  return candidate.source.artifactSet.map(item => {
    canonicalArtifactUrl(item.artifactUrl, 'deployment subject URL');
    return {
      name: item.artifactUrl,
      digest: { sha256: item.artifactBodySha256 },
    };
  }).sort((left, right) => left.name.localeCompare(right.name));
}

function candidateProtocolProjection(candidate) {
  return candidate.protocolPrograms.map(program => ({
    programSha256: program.programSha256,
    effectClass: program.effectClass,
    destinationProof: clone(program.destinationProof),
    aliases: program.aliases.map(alias => ({
      operationId: alias.operationId,
      operationProjectionSha256: alias.operationProjectionSha256,
      closureSha256s: [...alias.closureSha256s],
    })),
  }));
}

function validateLifetime(createdAtMs, expiresAtMs) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > MAX_LIFETIME_MS) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_lifetime_invalid',
      'authenticated deployment witness lifetime is invalid',
    );
  }
}

function statementCore({
  candidate,
  artifactAcquisitionProvenance: inputArtifactAcquisitionProvenance,
  applicationOrigin,
  entryUrl,
  entryBodySha256,
  artifactSetSha256,
  causalClosureSha256,
  sessionScopeId,
  accountBinding,
  createdAtMs,
  expiresAtMs,
}) {
  const origin = canonicalHttpsUrl(`${applicationOrigin}/`, 'application origin');
  const entry = canonicalHttpsUrl(entryUrl, 'authenticated entry URL');
  if (origin.origin !== applicationOrigin || entry.origin !== applicationOrigin
    || !SHA256_RE.test(entryBodySha256 ?? '') || !SHA256_RE.test(artifactSetSha256 ?? '')
    || !SHA256_RE.test(causalClosureSha256 ?? '')
    || typeof sessionScopeId !== 'string' || sessionScopeId.length < 16
    || !accountBinding || typeof accountBinding !== 'object' || Array.isArray(accountBinding)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_context_invalid',
      'authenticated deployment witness context is incomplete',
    );
  }
  validateLifetime(createdAtMs, expiresAtMs);
  const checkedArtifactAcquisitionProvenance = artifactAcquisitionProvenance(
    inputArtifactAcquisitionProvenance,
    candidate,
  );
  const protocolPrograms = candidateProtocolProjection(candidate);
  const protocolProjectionSha256 = bindingDigest(
    'APC-AUTHENTICATED-DEPLOYMENT-PROTOCOL-PROJECTION-V1',
    protocolPrograms,
  );
  return {
    _type: STATEMENT_TYPE,
    subject: subjects(candidate),
    predicateType: PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-deployment-predicate.v2',
      status: 'authenticated_deployment_observed',
      sourceClass: 'authenticated_deployed_application_artifact',
      applicationOrigin,
      artifactAcquisitionProvenance: checkedArtifactAcquisitionProvenance,
      authenticatedEntry: {
        url: entryUrl,
        bodySha256: entryBodySha256,
      },
      artifactSetSha256,
      causalClosureSha256,
      sessionBindingSha256: authenticatedDeploymentSessionBindingSha256(sessionScopeId),
      accountBindingSha256: authenticatedDeploymentAccountBindingSha256(accountBinding),
      candidateSha256: candidate.candidateSha256,
      candidateSourceSha256: candidate.source.sourceSha256,
      protocolProjectionSha256,
      protocolPrograms,
      createdAtMs,
      expiresAtMs,
      rawAuthenticatedTranscriptIncluded: false,
      credentialValuesIncluded: false,
      sessionValuesIncluded: false,
      publicRefetchRequiredBeforeReuse: true,
      authority: authorityBoundary(),
    },
  };
}

export class AuthenticatedDeploymentWitnessError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentWitnessError';
    this.code = code;
  }
}

export function compileAuthenticatedDeploymentWitness({
  candidate: inputCandidate,
  artifactAcquisitionProvenance,
  applicationOrigin,
  entryUrl,
  entryBodySha256,
  artifactSetSha256,
  causalClosureSha256,
  sessionScopeId,
  accountBinding,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = createdAtMs + 60 * 60 * 1_000,
} = {}) {
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(inputCandidate);
  } catch (error) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_candidate_invalid',
      `authenticated deployment candidate is invalid: ${error.message}`,
    );
  }
  const statement = statementCore({
    candidate,
    artifactAcquisitionProvenance,
    applicationOrigin,
    entryUrl,
    entryBodySha256,
    artifactSetSha256,
    causalClosureSha256,
    sessionScopeId,
    accountBinding,
    createdAtMs,
    expiresAtMs,
  });
  const { envelope, payload } = signedEnvelope(statement, signer);
  return {
    schema: 'apc-authenticated-deployment-witness.v1',
    status: 'attested',
    envelope,
    candidate,
    witnessSha256: sha256(payload),
    targetRequests: 0,
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedDeploymentWitness(input, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_invalid',
      `authenticated deployment witness is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'authority', 'candidate', 'envelope', 'schema', 'status', 'targetRequests',
    'witnessSha256',
  ], 'authenticated deployment witness');
  if (value.schema !== 'apc-authenticated-deployment-witness.v1'
    || value.status !== 'attested' || value.targetRequests !== 0
    || productJson(value.authority) !== productJson(authorityBoundary())) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_invalid',
      'authenticated deployment witness envelope is invalid',
    );
  }
  const { keyId, payload, statement } = verifiedEnvelope(
    value.envelope,
    trustedKeyIds,
    'authenticated deployment witness',
  );
  if (value.witnessSha256 !== sha256(payload)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_noncanonical',
      'authenticated deployment witness digest is stale',
    );
  }
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'], 'in-toto statement');
  exactKeys(statement.predicate, [
    'accountBindingSha256', 'applicationOrigin', 'artifactAcquisitionProvenance',
    'artifactSetSha256', 'authenticatedEntry', 'authority', 'candidateSha256',
    'candidateSourceSha256', 'causalClosureSha256',
    'createdAtMs', 'credentialValuesIncluded', 'expiresAtMs', 'protocolPrograms',
    'protocolProjectionSha256', 'publicRefetchRequiredBeforeReuse',
    'rawAuthenticatedTranscriptIncluded', 'schema', 'sessionBindingSha256',
    'sessionValuesIncluded', 'sourceClass', 'status',
  ], 'authenticated deployment predicate');
  exactKeys(statement.predicate.authenticatedEntry, ['bodySha256', 'url'],
    'authenticated deployment entry');
  exactKeys(statement.predicate.authority, [
    'capabilityAuthority', 'dispatchAuthority', 'lifecycleAuthority', 'promotionAuthority',
    'warmInstallationAuthority',
  ], 'authenticated deployment authority');
  let candidate;
  try {
    candidate = validateClientFlowAdapterCandidate(value.candidate);
  } catch (error) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_candidate_invalid',
      `authenticated deployment candidate is invalid: ${error.message}`,
    );
  }
  validateLifetime(statement.predicate.createdAtMs, statement.predicate.expiresAtMs);
  if (!Number.isSafeInteger(nowMs) || nowMs < statement.predicate.createdAtMs) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_not_current',
      'authenticated deployment witness is not current yet',
    );
  }
  if (!allowExpired && nowMs > statement.predicate.expiresAtMs) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_expired',
      'authenticated deployment witness expired',
    );
  }
  const expectedSubjects = subjects(candidate);
  const expectedArtifactAcquisitionProvenance = artifactAcquisitionProvenance(
    statement.predicate.artifactAcquisitionProvenance,
    candidate,
  );
  const expectedPrograms = candidateProtocolProjection(candidate);
  canonicalHttpsUrl(`${statement.predicate.applicationOrigin}/`, 'application origin');
  canonicalHttpsUrl(statement.predicate.authenticatedEntry.url, 'authenticated entry URL');
  if (statement._type !== STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE
    || statement.predicate.schema !== 'apc-authenticated-deployment-predicate.v2'
    || statement.predicate.status !== 'authenticated_deployment_observed'
    || statement.predicate.sourceClass !== 'authenticated_deployed_application_artifact'
    || statement.predicate.candidateSha256 !== candidate.candidateSha256
    || statement.predicate.candidateSourceSha256 !== candidate.source.sourceSha256
    || productJson(statement.predicate.artifactAcquisitionProvenance)
      !== productJson(expectedArtifactAcquisitionProvenance)
    || productJson(statement.subject) !== productJson(expectedSubjects)
    || productJson(statement.predicate.protocolPrograms) !== productJson(expectedPrograms)
    || statement.predicate.protocolProjectionSha256 !== bindingDigest(
      'APC-AUTHENTICATED-DEPLOYMENT-PROTOCOL-PROJECTION-V1',
      expectedPrograms,
    )
    || !SHA256_RE.test(statement.predicate.artifactSetSha256 ?? '')
    || !SHA256_RE.test(statement.predicate.causalClosureSha256 ?? '')
    || !SHA256_RE.test(statement.predicate.sessionBindingSha256 ?? '')
    || !SHA256_RE.test(statement.predicate.accountBindingSha256 ?? '')
    || !SHA256_RE.test(statement.predicate.authenticatedEntry.bodySha256 ?? '')
    || statement.predicate.rawAuthenticatedTranscriptIncluded !== false
    || statement.predicate.credentialValuesIncluded !== false
    || statement.predicate.sessionValuesIncluded !== false
    || statement.predicate.publicRefetchRequiredBeforeReuse !== true
    || productJson(statement.predicate.authority) !== productJson(authorityBoundary())) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_witness_predicate_invalid',
      'authenticated deployment witness predicate is invalid or detached',
    );
  }
  return {
    witness: value,
    statement,
    candidate,
    keyId,
    witnessSha256: value.witnessSha256,
  };
}

function revalidationObservations(
  input,
  expectedSubjects,
  expectedArtifactProvenance,
  applicationOrigin,
) {
  if (!Array.isArray(input) || input.length !== expectedSubjects.length
    || input.length < 1 || input.length > 24) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_observations_invalid',
      'deployment revalidation requires one exact observation per attested subject',
    );
  }
  const expectedByUrl = new Map(expectedSubjects.map(subject => [subject.name, subject]));
  const provenanceByUrl = new Map(expectedArtifactProvenance
    .map(item => [item.url, item]));
  const seen = new Set();
  const observations = input.map((item, index) => {
    exactKeys(item, [
      'bodyExposure', 'bodySha256', 'contentType', 'credentialAccess', 'decodedBytes',
      'finalUrl', 'locatorExposure', 'publisherNoStore', 'publisherVaryStar',
      'redirectCount', 'requestCookieCount', 'requestCount', 'schema', 'url',
    ], `deployment revalidation observation ${index}`);
    const subject = expectedByUrl.get(item?.url);
    const provenance = provenanceByUrl.get(item?.url);
    if (!subject || !provenance || seen.has(item.url)) {
      throw new AuthenticatedDeploymentWitnessError(
        'authenticated_deployment_revalidation_subject_mismatch',
        'deployment revalidation observation is duplicated or unattested',
      );
    }
    canonicalArtifactUrl(item.url, 'deployment revalidation URL');
    canonicalArtifactUrl(item.finalUrl, 'deployment revalidation final URL');
    const privateLocatorCorroboration = provenance.locatorExposure === 'session_private'
      && item.locatorExposure === 'public_static'
      && new URL(item.url).origin === applicationOrigin
      && new URL(item.url).hash === '';
    if (item.schema !== 'apc-authenticated-deployment-public-observation.v3'
      || item.finalUrl !== item.url || item.bodySha256 !== subject.digest.sha256
      || !SHA256_RE.test(item.bodySha256 ?? '')
      || !Number.isSafeInteger(item.decodedBytes) || item.decodedBytes < 1
      || item.decodedBytes > MAX_ARTIFACT_BYTES
      || typeof item.contentType !== 'string' || item.contentType.length < 1
      || Buffer.byteLength(item.contentType, 'utf8') > 256 || /[\r\n]/u.test(item.contentType)
      || item.requestCount !== 1 || item.redirectCount !== 0
      || item.requestCookieCount !== 0 || item.credentialAccess !== false
      || (item.locatorExposure !== provenance.locatorExposure
        && !privateLocatorCorroboration)
      || !['caller_input', 'public_static'].includes(item.locatorExposure)
      || item.bodyExposure !== 'public_static'
      || typeof item.publisherNoStore !== 'boolean'
      || typeof item.publisherVaryStar !== 'boolean') {
      throw new AuthenticatedDeploymentWitnessError(
        'authenticated_deployment_revalidation_observation_invalid',
        'deployment revalidation observation does not prove one anonymous exact-byte fetch',
      );
    }
    seen.add(item.url);
    return clone(item);
  }).sort((left, right) => left.url.localeCompare(right.url));
  if (observations.some((item, index) => item.url !== expectedSubjects[index].name)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_subject_mismatch',
      'deployment revalidation does not cover the complete attested artifact set',
    );
  }
  const totalDecodedBytes = observations.reduce((total, item) => total + item.decodedBytes, 0);
  if (totalDecodedBytes > 32 * 1024 * 1024) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_budget_exceeded',
      'deployment revalidation exceeded the aggregate artifact byte budget',
    );
  }
  return { observations, totalDecodedBytes };
}

function revalidationStatement({ source, observations, totalDecodedBytes, revalidatedAtMs, expiresAtMs }) {
  validateLifetime(revalidatedAtMs, expiresAtMs);
  if (revalidatedAtMs < source.statement.predicate.createdAtMs
    || expiresAtMs > source.statement.predicate.expiresAtMs) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_lifetime_invalid',
      'deployment revalidation must remain inside its authenticated source-witness lifetime',
    );
  }
  const observationSetSha256 = bindingDigest(
    'APC-AUTHENTICATED-DEPLOYMENT-PUBLIC-OBSERVATIONS-V2',
    observations,
  );
  return {
    _type: STATEMENT_TYPE,
    subject: clone(source.statement.subject),
    predicateType: REVALIDATION_PREDICATE_TYPE,
    predicate: {
      schema: 'apc-authenticated-deployment-revalidation-predicate.v2',
      status: 'exact_public_bytes_revalidated',
      sourceWitnessSha256: source.witnessSha256,
      sourceWitnessKeyId: source.keyId,
      candidateSha256: source.candidate.candidateSha256,
      applicationOrigin: source.statement.predicate.applicationOrigin,
      observations,
      observationSetSha256,
      totalDecodedBytes,
      revalidatedAtMs,
      expiresAtMs,
      credentialAccess: false,
      rawArtifactBytesIncluded: false,
      reuseEligibility: 'candidate_input_only',
      authority: authorityBoundary(),
    },
  };
}

export function compileAuthenticatedDeploymentRevalidationReceipt({
  witness,
  trustedKeyIds,
  observations: inputObservations,
  signer,
  revalidatedAtMs = Date.now(),
  expiresAtMs = null,
} = {}) {
  const source = validateAuthenticatedDeploymentWitness(witness, {
    trustedKeyIds,
    nowMs: revalidatedAtMs,
  });
  const { observations, totalDecodedBytes } = revalidationObservations(
    inputObservations,
    source.statement.subject,
    source.statement.predicate.artifactAcquisitionProvenance,
    source.statement.predicate.applicationOrigin,
  );
  const boundedExpiry = expiresAtMs ?? Math.min(
    source.statement.predicate.expiresAtMs,
    revalidatedAtMs + 60 * 60 * 1_000,
  );
  const statement = revalidationStatement({
    source,
    observations,
    totalDecodedBytes,
    revalidatedAtMs,
    expiresAtMs: boundedExpiry,
  });
  const { envelope, payload } = signedEnvelope(statement, signer);
  return {
    schema: 'apc-authenticated-deployment-revalidation.v1',
    status: 'revalidated',
    envelope,
    sourceWitnessSha256: source.witnessSha256,
    receiptSha256: sha256(payload),
    targetRequests: observations.length,
    credentialAccess: false,
    targetCodeExecuted: false,
    dispatched: false,
    authority: authorityBoundary(),
  };
}

export function validateAuthenticatedDeploymentRevalidationReceipt(input, {
  witness,
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_invalid',
      `deployment revalidation receipt is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'authority', 'credentialAccess', 'dispatched', 'envelope', 'receiptSha256',
    'schema', 'sourceWitnessSha256', 'status', 'targetCodeExecuted', 'targetRequests',
  ], 'deployment revalidation receipt');
  const source = validateAuthenticatedDeploymentWitness(witness, {
    trustedKeyIds,
    nowMs,
    allowExpired,
  });
  if (value.schema !== 'apc-authenticated-deployment-revalidation.v1'
    || value.status !== 'revalidated' || !Number.isSafeInteger(value.targetRequests)
    || value.targetRequests !== source.statement.subject.length
    || value.credentialAccess !== false || value.targetCodeExecuted !== false
    || value.dispatched !== false || value.sourceWitnessSha256 !== source.witnessSha256
    || productJson(value.authority) !== productJson(authorityBoundary())) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_invalid',
      'deployment revalidation receipt header is invalid',
    );
  }
  const { keyId, payload, statement } = verifiedEnvelope(
    value.envelope,
    trustedKeyIds,
    'deployment revalidation receipt',
  );
  if (value.receiptSha256 !== sha256(payload)) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_noncanonical',
      'deployment revalidation receipt digest is stale',
    );
  }
  exactKeys(statement, ['_type', 'predicate', 'predicateType', 'subject'],
    'deployment revalidation in-toto statement');
  exactKeys(statement.predicate, [
    'applicationOrigin', 'authority', 'candidateSha256', 'credentialAccess',
    'expiresAtMs', 'observationSetSha256', 'observations', 'rawArtifactBytesIncluded',
    'revalidatedAtMs', 'reuseEligibility', 'schema', 'sourceWitnessKeyId',
    'sourceWitnessSha256', 'status', 'totalDecodedBytes',
  ], 'deployment revalidation predicate');
  const checked = revalidationObservations(
    statement.predicate.observations,
    source.statement.subject,
    source.statement.predicate.artifactAcquisitionProvenance,
    source.statement.predicate.applicationOrigin,
  );
  validateLifetime(statement.predicate.revalidatedAtMs, statement.predicate.expiresAtMs);
  if (!Number.isSafeInteger(nowMs) || nowMs < statement.predicate.revalidatedAtMs) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_not_current',
      'deployment revalidation receipt is not current yet',
    );
  }
  if (!allowExpired && nowMs > statement.predicate.expiresAtMs) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_expired',
      'deployment revalidation receipt expired',
    );
  }
  if (statement._type !== STATEMENT_TYPE
    || statement.predicateType !== REVALIDATION_PREDICATE_TYPE
    || productJson(statement.subject) !== productJson(source.statement.subject)
    || statement.predicate.schema !== 'apc-authenticated-deployment-revalidation-predicate.v2'
    || statement.predicate.status !== 'exact_public_bytes_revalidated'
    || statement.predicate.sourceWitnessSha256 !== source.witnessSha256
    || statement.predicate.sourceWitnessKeyId !== source.keyId
    || statement.predicate.candidateSha256 !== source.candidate.candidateSha256
    || statement.predicate.applicationOrigin !== source.statement.predicate.applicationOrigin
    || statement.predicate.observationSetSha256 !== bindingDigest(
      'APC-AUTHENTICATED-DEPLOYMENT-PUBLIC-OBSERVATIONS-V2',
      checked.observations,
    )
    || statement.predicate.totalDecodedBytes !== checked.totalDecodedBytes
    || statement.predicate.revalidatedAtMs < source.statement.predicate.createdAtMs
    || statement.predicate.expiresAtMs > source.statement.predicate.expiresAtMs
    || statement.predicate.credentialAccess !== false
    || statement.predicate.rawArtifactBytesIncluded !== false
    || statement.predicate.reuseEligibility !== 'candidate_input_only'
    || productJson(statement.predicate.authority) !== productJson(authorityBoundary())) {
    throw new AuthenticatedDeploymentWitnessError(
      'authenticated_deployment_revalidation_predicate_invalid',
      'deployment revalidation receipt is invalid or detached from its source witness',
    );
  }
  return {
    receipt: value,
    statement,
    source,
    keyId,
    receiptSha256: value.receiptSha256,
  };
}

export const authenticatedDeploymentWitnessConstants = Object.freeze({
  statementType: STATEMENT_TYPE,
  predicateType: PREDICATE_TYPE,
  revalidationPredicateType: REVALIDATION_PREDICATE_TYPE,
  payloadType: PAYLOAD_TYPE,
  maximumLifetimeMs: MAX_LIFETIME_MS,
});
