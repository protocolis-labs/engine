import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const PROOF_DOMAIN = Buffer.from('APC-IDEMPOTENCY-CONTRACT-PROOF-V1\0', 'utf8');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]{1,128}$/u;
const TRANSPORT_RESERVED_HEADERS = new Set([
  'accept',
  'authorization',
  'connection',
  'content-length',
  'content-type',
  'cookie',
  'host',
  'keep-alive',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);
const MAX_PROOF_LIFETIME_MS = 24 * 60 * 60 * 1_000;
const MAX_SOURCE_AGE_MS = 7 * 24 * 60 * 60 * 1_000;
const FINGERPRINT_FIELDS = [
  'account_binding',
  'body_sha256',
  'content_type',
  'method',
  'url',
];
const VERIFIED_IDEMPOTENCY_PROOFS = new WeakMap();
const PROOF_BOUND_IDEMPOTENCY_AUGMENTATIONS = new WeakMap();

export class IdempotencyContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'IdempotencyContractError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function verifiedProofCommitment(verifiedProof) {
  if (!verifiedProof || typeof verifiedProof !== 'object' || Array.isArray(verifiedProof)) return null;
  try {
    return sha256(canonicalJson({
      schema: 'apc-verified-idempotency-proof-commitment.v1',
      envelope: verifiedProof.envelope ?? null,
      body: verifiedProof.body ?? null,
      proofId: verifiedProof.proofId ?? null,
      contractDigest: verifiedProof.contractDigest ?? null,
    }));
  } catch {
    return null;
  }
}

function isOriginalVerifiedProof(verifiedProof) {
  const commitment = VERIFIED_IDEMPOTENCY_PROOFS.get(verifiedProof);
  return commitment !== undefined && commitment === verifiedProofCommitment(verifiedProof);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new IdempotencyContractError('idempotency_contract_invalid', `${field} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (canonicalJson(actual) !== canonicalJson(wanted)) {
    throw new IdempotencyContractError(
      'idempotency_contract_invalid',
      `${field} fields must be exactly: ${wanted.join(', ')}`,
    );
  }
}

function boundedString(value, field, maximum = 2_048) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new IdempotencyContractError('idempotency_contract_invalid', `${field} must be a bounded nonempty string`);
  }
  return value;
}

function canonicalOrigin(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new IdempotencyContractError('idempotency_contract_origin_invalid', `${field} is not a URL origin`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== value
    || parsed.username || parsed.password || parsed.hash) {
    throw new IdempotencyContractError('idempotency_contract_origin_invalid', `${field} must be a canonical HTTP(S) origin`);
  }
  return parsed.origin;
}

function canonicalSourceUrl(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new IdempotencyContractError('idempotency_source_invalid', `${field} is not a URL`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
    throw new IdempotencyContractError('idempotency_source_invalid', `${field} must be a credential-free HTTP(S) URL`);
  }
  return parsed.href;
}

function validatePathTemplate(value) {
  boundedString(value, 'contract.operation.pathTemplate', 2_048);
  if (!value.startsWith('/') || value.includes('?') || value.includes('#') || value.includes('..')) {
    throw new IdempotencyContractError(
      'idempotency_contract_path_invalid',
      'operation path template must be an absolute path without query, fragment, or dot traversal',
    );
  }
  const names = new Set();
  for (const segment of value.split('/')) {
    if (!segment.includes('{') && !segment.includes('}')) continue;
    const match = /^\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}$/u.exec(segment);
    if (!match || names.has(match[1])) {
      throw new IdempotencyContractError(
        'idempotency_contract_path_invalid',
        'path placeholders must occupy one segment and have unique bounded names',
      );
    }
    names.add(match[1]);
  }
  if (names.size > 8) {
    throw new IdempotencyContractError('idempotency_contract_path_invalid', 'path template has too many placeholders');
  }
  return value;
}

function pathMatchesTemplate(pathname, template) {
  const actual = pathname.split('/');
  const expected = template.split('/');
  if (actual.length !== expected.length) return false;
  return expected.every((segment, index) => {
    if (/^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$/u.test(segment)) {
      return actual[index].length > 0 && !actual[index].includes('/');
    }
    return segment === actual[index];
  });
}

function validateAccountBinding(value) {
  exactKeys(value, ['kind', 'opaqueId'], 'scope.accountBinding');
  if (!['public_credential_free', 'opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(value.kind)) {
    throw new IdempotencyContractError(
      'idempotency_contract_account_invalid',
      'D2 proof scope requires an exact public credential-free, opaque, opaque test, or conformance account',
    );
  }
  boundedString(value.opaqueId, 'scope.accountBinding.opaqueId', 256);
  return { kind: value.kind, opaqueId: value.opaqueId };
}

export function validateIdempotencyContract(input) {
  exactKeys(input, ['fingerprint', 'key', 'lifecycle', 'operation', 'recovery', 'schema'], 'contract');
  if (input.schema !== 'apc-server-idempotency-contract.v1') {
    throw new IdempotencyContractError('idempotency_contract_schema_invalid', 'unsupported idempotency contract schema');
  }
  exactKeys(input.operation, ['method', 'origin', 'pathTemplate', 'resourceClass'], 'contract.operation');
  const method = boundedString(input.operation.method, 'contract.operation.method', 16).toUpperCase();
  if (!['POST', 'PATCH'].includes(method)) {
    throw new IdempotencyContractError(
      'idempotency_contract_method_invalid',
      'provider-key D2 currently supports POST and PATCH only',
    );
  }
  const origin = canonicalOrigin(input.operation.origin, 'contract.operation.origin');
  const pathTemplate = validatePathTemplate(input.operation.pathTemplate);
  const resourceClass = boundedString(input.operation.resourceClass, 'contract.operation.resourceClass', 256);

  exactKeys(input.key, ['format', 'maximumBytes', 'name', 'placement'], 'contract.key');
  if (input.key.placement !== 'header' || input.key.format !== 'uuid_v5') {
    throw new IdempotencyContractError(
      'idempotency_contract_key_invalid',
      'R24 requires a provider key in an HTTP header with deterministic UUID format',
    );
  }
  const name = boundedString(input.key.name, 'contract.key.name', 128).toLowerCase();
  if (!HEADER_NAME.test(name) || TRANSPORT_RESERVED_HEADERS.has(name)) {
    throw new IdempotencyContractError('idempotency_contract_key_invalid', 'idempotency header name is invalid or forbidden');
  }
  if (!Number.isInteger(input.key.maximumBytes) || input.key.maximumBytes < 36 || input.key.maximumBytes > 8_192) {
    throw new IdempotencyContractError('idempotency_contract_key_invalid', 'idempotency key maximum must admit a UUID and be bounded');
  }

  exactKeys(input.fingerprint, ['fields', 'mismatchBehavior'], 'contract.fingerprint');
  if (canonicalJson(input.fingerprint.fields) !== canonicalJson(FINGERPRINT_FIELDS)
    || input.fingerprint.mismatchBehavior !== 'reject') {
    throw new IdempotencyContractError(
      'idempotency_contract_fingerprint_invalid',
      'D2 requires the complete APC request fingerprint and same-key mismatch rejection',
    );
  }

  exactKeys(input.lifecycle, [
    'completedBehavior',
    'concurrentBehavior',
    'failureBehavior',
    'minimumRetentionMs',
  ], 'contract.lifecycle');
  if (!Number.isSafeInteger(input.lifecycle.minimumRetentionMs)
    || input.lifecycle.minimumRetentionMs < 60_000
    || input.lifecycle.minimumRetentionMs > 90 * 24 * 60 * 60 * 1_000) {
    throw new IdempotencyContractError('idempotency_contract_retention_invalid', 'retention must be 1 minute to 90 days');
  }
  if (!['reject_in_progress', 'coalesce', 'serialize'].includes(input.lifecycle.concurrentBehavior)
    || !['original_response', 'latest_resource_state', 'current_resource_state', 'stable_resource_identity'].includes(input.lifecycle.completedBehavior)
    || !['all_started_results', 'successful_results', 'execution_started_only', 'provider_specific'].includes(input.lifecycle.failureBehavior)) {
    throw new IdempotencyContractError('idempotency_contract_lifecycle_invalid', 'provider lifecycle behavior is unsupported');
  }

  exactKeys(input.recovery, ['automaticRedispatch', 'mode', 'unknownOutcome'], 'contract.recovery');
  if (input.recovery.automaticRedispatch !== false
    || input.recovery.mode !== 'same_key_same_request'
    || input.recovery.unknownOutcome !== 'independent_readback_only') {
    throw new IdempotencyContractError(
      'idempotency_contract_recovery_invalid',
      'R24 D2 forbids automatic redispatch and resolves ambiguity only through independent readback',
    );
  }

  return {
    schema: input.schema,
    operation: { method, origin, pathTemplate, resourceClass },
    key: { placement: 'header', name, format: 'uuid_v5', maximumBytes: input.key.maximumBytes },
    fingerprint: { fields: [...FINGERPRINT_FIELDS], mismatchBehavior: 'reject' },
    lifecycle: { ...input.lifecycle },
    recovery: { ...input.recovery },
  };
}

function validateSourceArtifact(item, index, { nowMs }) {
  exactKeys(item, ['bodySha256', 'kind', 'retrievedAtMs', 'sourceUrl'], `evidence.sourceArtifacts[${index}]`);
  if (!['publisher_documentation', 'current_api_description'].includes(item.kind)
    || !SHA256_HEX.test(item.bodySha256 ?? '')
    || !Number.isSafeInteger(item.retrievedAtMs)
    || item.retrievedAtMs > nowMs + 5 * 60_000
    || nowMs - item.retrievedAtMs > MAX_SOURCE_AGE_MS) {
    throw new IdempotencyContractError('idempotency_source_invalid', 'idempotency source evidence is invalid or stale');
  }
  return {
    kind: item.kind,
    sourceUrl: canonicalSourceUrl(item.sourceUrl, `evidence.sourceArtifacts[${index}].sourceUrl`),
    bodySha256: item.bodySha256,
    retrievedAtMs: item.retrievedAtMs,
  };
}

export function createIdempotencyObservation({
  contract,
  observedAtMs = Date.now(),
  sameKeyRequestFingerprint,
  duplicateRequestFingerprint,
  mismatchRequestFingerprint,
  initialResourceIdentitySha256,
  duplicateResourceIdentitySha256,
  effectCardinality,
  sameKeySameRequestNoAdditionalEffect,
  sameKeyDifferentRequestRejected,
  concurrentDuplicateRefusedOrCoalesced,
  timeoutAfterEffectRecoveredByReadback,
  independentReadbackIdentityComplete,
} = {}) {
  const canonicalContract = validateIdempotencyContract(contract);
  const contractDigest = sha256(canonicalJson(canonicalContract));
  const body = {
    schema: 'apc-idempotency-observation.v1',
    contractDigest,
    observedAtMs,
    sameKeyRequestFingerprint,
    duplicateRequestFingerprint,
    mismatchRequestFingerprint,
    initialResourceIdentitySha256,
    duplicateResourceIdentitySha256,
    effectCardinality,
    sameKeySameRequestNoAdditionalEffect,
    sameKeyDifferentRequestRejected,
    concurrentDuplicateRefusedOrCoalesced,
    timeoutAfterEffectRecoveredByReadback,
    independentReadbackIdentityComplete,
  };
  const observation = { ...body, observationRootDigest: sha256(canonicalJson(body)) };
  validateObservation(observation, { contractDigest, nowMs: observedAtMs });
  return observation;
}

function validateObservation(input, { contractDigest, nowMs }) {
  exactKeys(input, [
    'concurrentDuplicateRefusedOrCoalesced',
    'contractDigest',
    'duplicateRequestFingerprint',
    'duplicateResourceIdentitySha256',
    'effectCardinality',
    'independentReadbackIdentityComplete',
    'initialResourceIdentitySha256',
    'mismatchRequestFingerprint',
    'observationRootDigest',
    'observedAtMs',
    'sameKeyDifferentRequestRejected',
    'sameKeyRequestFingerprint',
    'sameKeySameRequestNoAdditionalEffect',
    'schema',
    'timeoutAfterEffectRecoveredByReadback',
  ], 'evidence.observation');
  if (input.schema !== 'apc-idempotency-observation.v1' || input.contractDigest !== contractDigest
    || !Number.isSafeInteger(input.observedAtMs) || input.observedAtMs > nowMs + 5 * 60_000
    || nowMs - input.observedAtMs > MAX_SOURCE_AGE_MS) {
    throw new IdempotencyContractError('idempotency_observation_invalid', 'idempotency observation is invalid or stale');
  }
  for (const field of [
    'sameKeyRequestFingerprint',
    'duplicateRequestFingerprint',
    'mismatchRequestFingerprint',
    'initialResourceIdentitySha256',
    'duplicateResourceIdentitySha256',
  ]) {
    if (!SHA256_HEX.test(input[field] ?? '')) {
      throw new IdempotencyContractError('idempotency_observation_invalid', `${field} must be SHA-256 hex`);
    }
  }
  if (input.sameKeyRequestFingerprint !== input.duplicateRequestFingerprint
    || input.sameKeyRequestFingerprint === input.mismatchRequestFingerprint
    || input.initialResourceIdentitySha256 !== input.duplicateResourceIdentitySha256
    || input.effectCardinality !== 1
    || input.sameKeySameRequestNoAdditionalEffect !== true
    || input.sameKeyDifferentRequestRejected !== true
    || input.concurrentDuplicateRefusedOrCoalesced !== true
    || input.timeoutAfterEffectRecoveredByReadback !== true
    || input.independentReadbackIdentityComplete !== true) {
    throw new IdempotencyContractError(
      'idempotency_observation_incomplete',
      'observation does not close duplicate, mismatch, concurrency, timeout, identity, and cardinality obligations',
    );
  }
  const { observationRootDigest, ...body } = input;
  if (!SHA256_HEX.test(observationRootDigest ?? '')
    || observationRootDigest !== sha256(canonicalJson(body))) {
    throw new IdempotencyContractError('idempotency_observation_root_invalid', 'observation root digest is invalid');
  }
  return input;
}

function validateProofBody(body, { nowMs }) {
  exactKeys(body, [
    'contract',
    'evidence',
    'expiresMs',
    'issuedAtGeneration',
    'issuedAtMs',
    'schema',
    'scope',
  ], 'proof.body');
  if (body.schema !== 'apc-idempotency-contract-proof-body.v1') {
    throw new IdempotencyContractError('idempotency_proof_schema_invalid', 'unsupported idempotency proof body schema');
  }
  if (!Number.isSafeInteger(body.issuedAtMs) || body.issuedAtMs > nowMs + 5 * 60_000
    || !Number.isSafeInteger(body.expiresMs) || body.expiresMs <= nowMs
    || body.expiresMs - body.issuedAtMs > MAX_PROOF_LIFETIME_MS
    || !Number.isInteger(body.issuedAtGeneration) || body.issuedAtGeneration < 1) {
    throw new IdempotencyContractError('idempotency_proof_expiry_invalid', 'proof must be current and expire within 24 hours');
  }
  const contract = validateIdempotencyContract(body.contract);
  const contractDigest = sha256(canonicalJson(contract));
  if (contract.lifecycle.minimumRetentionMs < body.expiresMs - body.issuedAtMs) {
    throw new IdempotencyContractError('idempotency_contract_retention_invalid', 'provider retention does not cover the proof lifetime');
  }
  exactKeys(body.scope, ['accountBinding', 'sessionClass'], 'proof.body.scope');
  const accountBinding = validateAccountBinding(body.scope.accountBinding);
  if (accountBinding.kind === 'public_credential_free'
    && (new URL(contract.operation.origin).protocol !== 'https:'
      || accountBinding.opaqueId !== `public:${contract.operation.origin}`)) {
    throw new IdempotencyContractError(
      'idempotency_contract_account_invalid',
      'public credential-free proof scope must name the exact HTTPS contract origin',
    );
  }
  const sessionClass = boundedString(body.scope.sessionClass, 'proof.body.scope.sessionClass', 128);
  exactKeys(body.evidence, ['observation', 'sourceArtifacts'], 'proof.body.evidence');
  if (!Array.isArray(body.evidence.sourceArtifacts) || body.evidence.sourceArtifacts.length < 1
    || body.evidence.sourceArtifacts.length > 8) {
    throw new IdempotencyContractError('idempotency_source_invalid', 'proof requires 1-8 current publisher sources');
  }
  const sourceArtifacts = body.evidence.sourceArtifacts
    .map((item, index) => validateSourceArtifact(item, index, { nowMs }))
    .sort((left, right) => left.sourceUrl.localeCompare(right.sourceUrl));
  if (!sourceArtifacts.some(item => item.kind === 'publisher_documentation' || item.kind === 'current_api_description')) {
    throw new IdempotencyContractError('idempotency_source_invalid', 'proof lacks target-published idempotency evidence');
  }
  validateObservation(body.evidence.observation, { contractDigest, nowMs });
  if (body.evidence.observation.observedAtMs < body.issuedAtMs - MAX_SOURCE_AGE_MS) {
    throw new IdempotencyContractError('idempotency_observation_invalid', 'observation is too old for this proof');
  }
  return {
    schema: body.schema,
    contract,
    scope: { accountBinding, sessionClass },
    evidence: { sourceArtifacts, observation: body.evidence.observation },
    issuedAtMs: body.issuedAtMs,
    expiresMs: body.expiresMs,
    issuedAtGeneration: body.issuedAtGeneration,
  };
}

function proofBytes(body) {
  return Buffer.concat([PROOF_DOMAIN, Buffer.from(canonicalJson(body), 'utf8')]);
}

export function issueIdempotencyContractProof({
  contract,
  scope,
  evidence,
  issuedAtMs = Date.now(),
  expiresMs,
} = {}, signer) {
  if (!signer?.privateKey || !signer?.publicKey || !KEY_ID.test(signer.keyId ?? '')
    || !Number.isInteger(signer.generation) || signer.generation < 1) {
    throw new IdempotencyContractError('idempotency_proof_signer_invalid', 'proof signer is invalid');
  }
  const body = validateProofBody({
    schema: 'apc-idempotency-contract-proof-body.v1',
    contract,
    scope,
    evidence,
    issuedAtMs,
    expiresMs,
    issuedAtGeneration: signer.generation,
  }, { nowMs: issuedAtMs });
  const bytes = proofBytes(body);
  const proofId = `idem_sha256:${sha256(bytes)}`;
  return {
    schema: 'apc-idempotency-contract-proof.v1',
    proofId,
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: signer.keyId,
      publicKeySpki: signer.publicKeySpki,
      value: sign(null, bytes, signer.privateKey).toString('base64'),
    },
  };
}

export function verifyIdempotencyContractProof(envelope, {
  trustedKeyIds = null,
  nowMs = Date.now(),
} = {}) {
  exactKeys(envelope, ['body', 'proofId', 'schema', 'signature'], 'proof');
  if (envelope.schema !== 'apc-idempotency-contract-proof.v1'
    || !/^idem_sha256:[a-f0-9]{64}$/u.test(envelope.proofId ?? '')) {
    throw new IdempotencyContractError('idempotency_proof_invalid', 'idempotency proof envelope is invalid');
  }
  exactKeys(envelope.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'], 'proof.signature');
  if (envelope.signature.algorithm !== 'Ed25519' || !KEY_ID.test(envelope.signature.keyId ?? '')
    || (trustedKeyIds && !new Set(trustedKeyIds).has(envelope.signature.keyId))) {
    throw new IdempotencyContractError('idempotency_proof_untrusted', 'idempotency proof key is not trusted');
  }
  const body = validateProofBody(envelope.body, { nowMs });
  const bytes = proofBytes(body);
  if (envelope.proofId !== `idem_sha256:${sha256(bytes)}`) {
    throw new IdempotencyContractError('idempotency_proof_identity_mismatch', 'proof identity does not match its body');
  }
  let publicKey;
  let signature;
  try {
    publicKey = createPublicKey({
      key: Buffer.from(envelope.signature.publicKeySpki, 'base64'),
      format: 'der',
      type: 'spki',
    });
    signature = Buffer.from(envelope.signature.value, 'base64');
  } catch {
    throw new IdempotencyContractError('idempotency_proof_signature_invalid', 'proof signature encoding is invalid');
  }
  const derivedKeyId = `uwc-ed25519:${sha256(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32)}`;
  if (derivedKeyId !== envelope.signature.keyId || !verify(null, bytes, publicKey, signature)) {
    throw new IdempotencyContractError('idempotency_proof_signature_invalid', 'proof signature did not verify');
  }
  const verifiedProof = {
    envelope,
    body,
    proofId: envelope.proofId,
    contractDigest: sha256(canonicalJson(body.contract)),
  };
  const commitment = verifiedProofCommitment(verifiedProof);
  if (!commitment) {
    throw new IdempotencyContractError('idempotency_proof_invalid', 'verified proof commitment could not be formed');
  }
  VERIFIED_IDEMPOTENCY_PROOFS.set(verifiedProof, commitment);
  return verifiedProof;
}

export function idempotencyRequestFingerprint({ request, accountBinding }) {
  return sha256(canonicalJson({
    schema: 'apc-idempotency-request-fingerprint.v1',
    method: request.method,
    url: request.url,
    contentType: request.headers['content-type'] ?? null,
    bodySha256: request.bodySha256,
    accountBinding,
  }));
}

function uuidFromDigest(digest) {
  const bytes = Buffer.from(digest.slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function requestCommitment(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request)
    || !(request.body === null || Buffer.isBuffer(request.body))) {
    return null;
  }
  try {
    return sha256(canonicalJson({
      schema: 'apc-idempotency-transport-request-commitment.v1',
      operationId: request.operationId ?? null,
      method: request.method ?? null,
      url: request.url ?? null,
      headers: request.headers ?? null,
      bodySha256: request.bodySha256 ?? null,
      bodyBytes: request.bodyBytes ?? null,
      requestDigest: request.requestDigest ?? null,
      maxResponseBytes: request.maxResponseBytes ?? null,
      actualBodySha256: sha256(request.body ?? Buffer.alloc(0)),
    }));
  } catch {
    return null;
  }
}

function recordProofBoundIdempotencyAugmentation({
  verifiedProof, originalRequest, boundRequest, headerName, headerValue,
}) {
  const originalCommitment = requestCommitment(originalRequest);
  const boundCommitment = requestCommitment(boundRequest);
  if (!originalCommitment || !boundCommitment) {
    throw new IdempotencyContractError(
      'idempotency_binding_invalid',
      'proof-owned idempotency request commitment could not be formed',
    );
  }
  PROOF_BOUND_IDEMPOTENCY_AUGMENTATIONS.set(boundRequest, Object.freeze({
    verifiedProof,
    originalRequest,
    originalCommitment,
    boundCommitment,
    headerName,
    headerValue,
    baseHeadersCanonical: canonicalJson(originalRequest.headers),
  }));
}

// Read-only transport inspector. It recognizes only request identities created
// by bindIdempotencyProof and rejects any mutation of either request commitment.
export function inspectProofBoundIdempotencyAugmentation(request) {
  const recorded = PROOF_BOUND_IDEMPOTENCY_AUGMENTATIONS.get(request);
  if (!recorded || !isOriginalVerifiedProof(recorded.verifiedProof)
    || requestCommitment(request) !== recorded.boundCommitment
    || requestCommitment(recorded.originalRequest) !== recorded.originalCommitment
    || request?.headers?.[recorded.headerName] !== recorded.headerValue) {
    return null;
  }
  const baseHeaders = { ...request.headers };
  delete baseHeaders[recorded.headerName];
  if (canonicalJson(baseHeaders) !== recorded.baseHeadersCanonical) return null;
  return Object.freeze({
    schema: 'apc-proof-owned-idempotency-augmentation.v1',
    headerName: recorded.headerName,
    baseHeaders: Object.freeze({ ...baseHeaders }),
  });
}

export function bindIdempotencyProof({
  verifiedProof,
  manifestDigest,
  capabilityId,
  operationId,
  resourceClass,
  request,
  accountBinding,
} = {}) {
  if (!isOriginalVerifiedProof(verifiedProof)
    || !verifiedProof?.body || !/^idem_sha256:[a-f0-9]{64}$/u.test(verifiedProof.proofId ?? '')
    || !SHA256_HEX.test(manifestDigest ?? '') || typeof capabilityId !== 'string'
    || typeof operationId !== 'string') {
    throw new IdempotencyContractError('idempotency_binding_invalid', 'idempotency binding inputs are incomplete');
  }
  const { contract, scope } = verifiedProof.body;
  let target;
  try {
    target = new URL(request.url);
  } catch {
    throw new IdempotencyContractError('idempotency_binding_target_invalid', 'mutation request URL is invalid');
  }
  if (request.method !== contract.operation.method || target.origin !== contract.operation.origin
    || target.search !== '' || !pathMatchesTemplate(target.pathname, contract.operation.pathTemplate)
    || resourceClass !== contract.operation.resourceClass) {
    throw new IdempotencyContractError(
      'idempotency_binding_operation_mismatch',
      'compiled mutation does not match the proof-scoped operation family',
    );
  }
  if (canonicalJson(accountBinding) !== canonicalJson(scope.accountBinding)) {
    throw new IdempotencyContractError('idempotency_binding_account_mismatch', 'mutation account is outside the proof scope');
  }
  const existingNames = Object.keys(request.headers).map(name => name.toLowerCase());
  if (existingNames.includes(contract.key.name)) {
    throw new IdempotencyContractError(
      'idempotency_binding_header_conflict',
      'compiled request already contains the proof-owned idempotency header',
    );
  }
  const fingerprint = idempotencyRequestFingerprint({ request, accountBinding });
  const identitySeed = sha256(canonicalJson({
    schema: 'apc-idempotency-identity-seed.v1',
    proofId: verifiedProof.proofId,
    contractDigest: verifiedProof.contractDigest,
    manifestDigest,
    capabilityId,
    operationId,
    requestFingerprint: fingerprint,
    accountBinding,
  }));
  const key = uuidFromDigest(identitySeed);
  if (Buffer.byteLength(key, 'utf8') > contract.key.maximumBytes) {
    throw new IdempotencyContractError('idempotency_binding_key_too_long', 'derived idempotency key exceeds provider limit');
  }
  const headers = { ...request.headers, [contract.key.name]: key };
  const requestFact = {
    operationId: request.operationId,
    method: request.method,
    url: request.url,
    headers,
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
  };
  const boundRequest = {
    ...requestFact,
    body: request.body,
    requestDigest: sha256(canonicalJson(requestFact)),
  };
  recordProofBoundIdempotencyAugmentation({
    verifiedProof,
    originalRequest: request,
    boundRequest,
    headerName: contract.key.name,
    headerValue: key,
  });
  return {
    request: boundRequest,
    identity: {
      schema: 'apc-idempotency-identity.v1',
      proofId: verifiedProof.proofId,
      contractDigest: verifiedProof.contractDigest,
      mechanism: 'provider_key',
      placement: 'header',
      fieldName: contract.key.name,
      keyDigest: sha256(key),
      requestFingerprint: fingerprint,
      identityId: `idem_identity_sha256:${identitySeed}`,
      automaticRedispatch: false,
      proofExpiresMs: verifiedProof.body.expiresMs,
    },
  };
}
