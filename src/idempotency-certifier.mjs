import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  createIdempotencyObservation,
  idempotencyRequestFingerprint,
  issueIdempotencyContractProof,
  validateIdempotencyContract,
} from './idempotency-contract.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const AUTHORITY_HEADER = /(?:^|[-_])(?:authorization|cookie|credential|password|secret|token|api[-_]?key)(?:$|[-_])/iu;
const AUTHORITY_QUERY = /(?:^|[-_])(?:auth|csrf|credential|key|nonce|password|secret|signature|token)(?:$|[-_])/iu;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_RESPONSE_BYTES = 256 * 1024;
const MAX_CERTIFICATION_LIFETIME_MS = 10 * 60 * 1000;
const MAX_PROOF_LIFETIME_MS = 24 * 60 * 60 * 1000;
const MAX_SOURCE_AGE_MS = 7 * 24 * 60 * 60 * 1_000;
const MAX_SOURCE_FUTURE_SKEW_MS = 5 * 60 * 1_000;
const CERTIFIED_IDEMPOTENCY_AUGMENTATIONS = new WeakMap();

export class IdempotencyCertificationError extends Error {
  constructor(code, message, { ambiguousOutcome = false } = {}) {
    super(message);
    this.name = 'IdempotencyCertificationError';
    this.code = code;
    this.ambiguousOutcome = ambiguousOutcome;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new IdempotencyCertificationError('certification_manifest_invalid', `${field} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (canonicalJson(actual) !== canonicalJson(wanted)) {
    throw new IdempotencyCertificationError(
      'certification_manifest_invalid',
      `${field} fields must be exactly: ${wanted.join(', ')}`,
    );
  }
}

function boundedString(value, field, maximum = 2_048) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new IdempotencyCertificationError('certification_manifest_invalid', `${field} must be a bounded nonempty string`);
  }
  return value;
}

function canonicalOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new IdempotencyCertificationError('certification_origin_invalid', 'target origin is invalid');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.origin !== value
    || url.username || url.password || url.hash) {
    throw new IdempotencyCertificationError('certification_origin_invalid', 'target must be one canonical HTTP(S) origin');
  }
  return url.origin;
}

function pathMatches(pathname, template) {
  const actual = pathname.split('/');
  const expected = template.split('/');
  return actual.length === expected.length && expected.every((segment, index) => (
    /^\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}$/u.test(segment)
      ? actual[index].length > 0
      : segment === actual[index]
  ));
}

function normalizedHeaders(input, { idempotencyHeader, field }) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length > 16) {
    throw new IdempotencyCertificationError('certification_request_invalid', `${field} headers are invalid`);
  }
  const headers = {};
  for (const [rawName, rawValue] of Object.entries(input)) {
    const name = boundedString(rawName, `${field} header name`, 128).toLowerCase();
    const value = boundedString(rawValue, `${field} header value`, 4_096);
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/u.test(name) || Object.hasOwn(headers, name)
      || name === idempotencyHeader || AUTHORITY_HEADER.test(name)
      || ['connection', 'content-length', 'host', 'proxy-authorization', 'transfer-encoding'].includes(name)) {
      throw new IdempotencyCertificationError(
        'certification_request_header_refused',
        `${field} contains a duplicated, authority-bearing, hop-by-hop, or certifier-owned header`,
      );
    }
    headers[name] = value;
  }
  return Object.fromEntries(Object.entries(headers).sort(([left], [right]) => left.localeCompare(right)));
}

function normalizedMutationRequest(input, { contract, origin, field }) {
  exactKeys(input, ['body', 'headers', 'method', 'url'], field);
  let url;
  try {
    url = new URL(input.url);
  } catch {
    throw new IdempotencyCertificationError('certification_request_invalid', `${field} URL is invalid`);
  }
  if (url.origin !== origin || url.username || url.password || url.hash || url.search
    || input.method !== contract.operation.method
    || !pathMatches(url.pathname, contract.operation.pathTemplate)) {
    throw new IdempotencyCertificationError(
      'certification_operation_mismatch',
      `${field} is outside the exact idempotency-contract operation family`,
    );
  }
  const headers = normalizedHeaders(input.headers, { idempotencyHeader: contract.key.name, field });
  if (headers['content-type'] !== 'application/json') {
    throw new IdempotencyCertificationError('certification_request_invalid', `${field} requires content-type application/json`);
  }
  let encoded;
  try {
    encoded = Buffer.from(canonicalJson(input.body), 'utf8');
  } catch {
    throw new IdempotencyCertificationError('certification_request_invalid', `${field} body must be strict canonical JSON`);
  }
  if (encoded.length === 0 || encoded.length > MAX_BODY_BYTES) {
    throw new IdempotencyCertificationError('certification_request_invalid', `${field} body exceeds 64 KiB`);
  }
  const normalized = {
    method: contract.operation.method,
    url: url.href,
    headers,
    body: JSON.parse(encoded.toString('utf8')),
    bodySha256: sha256(encoded),
    bodyBytes: encoded.length,
  };
  return normalized;
}

function normalizedReadback(input, { origin, field }) {
  exactKeys(input, ['headers', 'method', 'url'], field);
  let url;
  try {
    url = new URL(input.url);
  } catch {
    throw new IdempotencyCertificationError('certification_readback_invalid', `${field} URL is invalid`);
  }
  if (input.method !== 'GET' || url.origin !== origin || url.username || url.password || url.hash
    || [...url.searchParams.keys()].some(name => AUTHORITY_QUERY.test(name))) {
    throw new IdempotencyCertificationError(
      'certification_readback_invalid',
      `${field} must be a credential-free same-origin GET description`,
    );
  }
  const headers = normalizedHeaders(input.headers, { idempotencyHeader: '__none__', field });
  return { method: 'GET', url: url.href, headers, body: null, maxResponseBytes: MAX_RESPONSE_BYTES };
}

function validatePointer(value, field) {
  boundedString(value, field, 512);
  if (!value.startsWith('/') || value.split('/').length > 32
    || /~(?![01])/u.test(value)) {
    throw new IdempotencyCertificationError('certification_verifier_invalid', `${field} must be a bounded RFC 6901 JSON Pointer`);
  }
  return value;
}

function resolvePointer(value, pointer) {
  let current = value;
  for (const encoded of pointer.slice(1).split('/')) {
    const part = encoded.replace(/~1/gu, '/').replace(/~0/gu, '~');
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, part)) {
      throw new IdempotencyCertificationError('certification_readback_projection_missing', `readback lacks ${pointer}`);
    }
    current = current[part];
  }
  return current;
}

function validateAccountBinding(value) {
  exactKeys(value, ['kind', 'opaqueId'], 'scope.accountBinding');
  if (!['public_credential_free', 'opaque_account', 'opaque_test_account', 'conformance_loopback'].includes(value.kind)) {
    throw new IdempotencyCertificationError('certification_account_invalid', 'certification requires an exact public credential-free, opaque, opaque test, or conformance account');
  }
  return {
    kind: value.kind,
    opaqueId: boundedString(value.opaqueId, 'scope.accountBinding.opaqueId', 256),
  };
}

function validateSourceArtifacts(items) {
  if (!Array.isArray(items) || items.length < 1 || items.length > 8) {
    throw new IdempotencyCertificationError('certification_source_invalid', 'certification requires 1-8 publisher artifacts');
  }
  return items.map((item, index) => {
    exactKeys(item, ['bodySha256', 'kind', 'retrievedAtMs', 'sourceUrl'], `sourceArtifacts[${index}]`);
    if (!['publisher_documentation', 'current_api_description'].includes(item.kind)
      || !SHA256_HEX.test(item.bodySha256 ?? '') || !Number.isSafeInteger(item.retrievedAtMs)) {
      throw new IdempotencyCertificationError('certification_source_invalid', `sourceArtifacts[${index}] is invalid`);
    }
    let url;
    try {
      url = new URL(item.sourceUrl);
    } catch {
      throw new IdempotencyCertificationError('certification_source_invalid', `sourceArtifacts[${index}] URL is invalid`);
    }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) {
      throw new IdempotencyCertificationError('certification_source_invalid', `sourceArtifacts[${index}] URL is not credential-free HTTP(S)`);
    }
    return { ...item, sourceUrl: url.href };
  });
}

function normalizedProbe(input, { contract, origin, field, mismatch = false }) {
  exactKeys(input, mismatch ? ['mismatchRequest', 'readback', 'request'] : ['readback', 'request'], field);
  const request = normalizedMutationRequest(input.request, { contract, origin, field: `${field}.request` });
  const readback = normalizedReadback(input.readback, { origin, field: `${field}.readback` });
  if (!mismatch) return { request, readback };
  const mismatchRequest = normalizedMutationRequest(input.mismatchRequest, {
    contract,
    origin,
    field: `${field}.mismatchRequest`,
  });
  if (mismatchRequest.url !== request.url || mismatchRequest.method !== request.method
    || mismatchRequest.bodySha256 === request.bodySha256) {
    throw new IdempotencyCertificationError(
      'certification_mismatch_probe_invalid',
      'mismatch request must keep method/URL and change the canonical body',
    );
  }
  return { request, mismatchRequest, readback };
}

export function validateIdempotencyCertificationManifest(input, {
  nowMs = Date.now(),
  session = null,
} = {}) {
  exactKeys(input, [
    'approval',
    'contract',
    'expiresMs',
    'limits',
    'probes',
    'proofLifetimeMs',
    'schema',
    'scope',
    'sourceArtifacts',
    'target',
    'verification',
  ], 'manifest');
  if (input.schema !== 'apc-idempotency-certification-manifest.v1') {
    throw new IdempotencyCertificationError('certification_manifest_schema_invalid', 'unsupported certification manifest schema');
  }
  const contract = validateIdempotencyContract(input.contract);
  exactKeys(input.target, ['origin'], 'target');
  const origin = canonicalOrigin(input.target.origin);
  if (origin !== contract.operation.origin) {
    throw new IdempotencyCertificationError('certification_origin_mismatch', 'target origin does not match the idempotency contract');
  }
  exactKeys(input.scope, ['accountBinding', 'sessionClass'], 'scope');
  const accountBinding = validateAccountBinding(input.scope.accountBinding);
  if (accountBinding.kind === 'public_credential_free'
    && (new URL(origin).protocol !== 'https:' || accountBinding.opaqueId !== `public:${origin}`)) {
    throw new IdempotencyCertificationError(
      'certification_account_invalid',
      'public credential-free certification scope must name the exact HTTPS target origin',
    );
  }
  const sessionClass = boundedString(input.scope.sessionClass, 'scope.sessionClass', 128);
  if (!Number.isSafeInteger(input.expiresMs) || input.expiresMs <= nowMs
    || input.expiresMs - nowMs > MAX_CERTIFICATION_LIFETIME_MS) {
    throw new IdempotencyCertificationError('certification_manifest_expired', 'certification must expire within ten minutes');
  }
  if (!Number.isSafeInteger(input.proofLifetimeMs) || input.proofLifetimeMs < 60_000
    || input.proofLifetimeMs > MAX_PROOF_LIFETIME_MS
    || input.proofLifetimeMs > contract.lifecycle.minimumRetentionMs) {
    throw new IdempotencyCertificationError(
      'certification_proof_lifetime_invalid',
      'proof lifetime must be 1 minute to 24 hours and fit provider retention',
    );
  }
  exactKeys(input.limits, ['maximumEffects', 'maximumMutationDispatches'], 'limits');
  if (input.limits.maximumMutationDispatches !== 6 || input.limits.maximumEffects !== 3) {
    throw new IdempotencyCertificationError(
      'certification_budget_invalid',
      'v1 requires exactly six bounded mutation dispatches and at most three effects',
    );
  }
  exactKeys(input.approval, ['mode', 'required'], 'approval');
  if (input.approval.required !== true || input.approval.mode !== 'explicit_yes') {
    throw new IdempotencyCertificationError('certification_approval_invalid', 'certification requires explicit one-run approval');
  }
  exactKeys(input.probes, ['concurrency', 'sameKey', 'timeout'], 'probes');
  const probes = {
    sameKey: normalizedProbe(input.probes.sameKey, { contract, origin, field: 'probes.sameKey', mismatch: true }),
    concurrency: normalizedProbe(input.probes.concurrency, { contract, origin, field: 'probes.concurrency' }),
    timeout: normalizedProbe(input.probes.timeout, { contract, origin, field: 'probes.timeout' }),
  };
  const requestUrls = Object.values(probes).map(probe => probe.request.url);
  if (new Set(requestUrls).size !== 3 || new Set(Object.values(probes).map(probe => probe.readback.url)).size !== 3) {
    throw new IdempotencyCertificationError(
      'certification_resource_isolation_invalid',
      'same-key, concurrency, and timeout probes require three distinct disposable resources',
    );
  }
  exactKeys(input.verification, [
    'afterCardinality',
    'beforeCardinality',
    'cardinalityPointer',
    'expectedState',
    'identityPointer',
    'statePointer',
  ], 'verification');
  if (input.verification.beforeCardinality !== 0 || input.verification.afterCardinality !== 1) {
    throw new IdempotencyCertificationError('certification_verifier_invalid', 'v1 cardinality must transition from zero to one');
  }
  const verification = {
    identityPointer: validatePointer(input.verification.identityPointer, 'verification.identityPointer'),
    statePointer: validatePointer(input.verification.statePointer, 'verification.statePointer'),
    cardinalityPointer: validatePointer(input.verification.cardinalityPointer, 'verification.cardinalityPointer'),
    expectedState: JSON.parse(canonicalJson(input.verification.expectedState)),
    beforeCardinality: 0,
    afterCardinality: 1,
  };
  const sourceArtifacts = validateSourceArtifacts(input.sourceArtifacts);
  if (session) {
    if (session.origin !== origin || typeof session.dispatch !== 'function'
      || typeof session.sessionScopeId !== 'string'
      || canonicalJson(session.accountBinding) !== canonicalJson(accountBinding)) {
      throw new IdempotencyCertificationError('certification_session_mismatch', 'mediated session is outside certification scope');
    }
    if (!Number.isInteger(session.maximumConnections) || session.maximumConnections < 2) {
      throw new IdempotencyCertificationError('certification_concurrency_unavailable', 'session cannot prove two-request concurrency');
    }
  }
  const body = {
    schema: input.schema,
    target: { origin },
    contract,
    scope: { accountBinding, sessionClass },
    sourceArtifacts,
    probes,
    verification,
    limits: { maximumMutationDispatches: 6, maximumEffects: 3 },
    approval: { required: true, mode: 'explicit_yes' },
    proofLifetimeMs: input.proofLifetimeMs,
    expiresMs: input.expiresMs,
  };
  return { body, manifestDigest: sha256(canonicalJson(body)) };
}

function uuidFromSeed(seed) {
  const bytes = Buffer.from(sha256(seed).slice(0, 32), 'hex');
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

function recordCertifiedIdempotencyAugmentation({ originalRequest, boundRequest, headerName, headerValue }) {
  const originalCommitment = requestCommitment(originalRequest);
  const boundCommitment = requestCommitment(boundRequest);
  if (!originalCommitment || !boundCommitment) {
    throw new IdempotencyCertificationError(
      'certification_request_invalid',
      'validated idempotency materialization could not form its transport commitment',
    );
  }
  CERTIFIED_IDEMPOTENCY_AUGMENTATIONS.set(boundRequest, Object.freeze({
    originalRequest,
    originalCommitment,
    boundCommitment,
    headerName,
    headerValue,
    baseHeadersCanonical: canonicalJson(originalRequest.headers),
  }));
}

// Read-only transport inspector. It recognizes only requests created by this
// validated certifier materialization and rejects commitment drift.
export function inspectCertifiedIdempotencyAugmentation(request) {
  const recorded = CERTIFIED_IDEMPOTENCY_AUGMENTATIONS.get(request);
  if (!recorded || requestCommitment(request) !== recorded.boundCommitment
    || requestCommitment(recorded.originalRequest) !== recorded.originalCommitment
    || request?.headers?.[recorded.headerName] !== recorded.headerValue) {
    return null;
  }
  const baseHeaders = { ...request.headers };
  delete baseHeaders[recorded.headerName];
  if (canonicalJson(baseHeaders) !== recorded.baseHeadersCanonical) return null;
  return Object.freeze({
    schema: 'apc-certified-idempotency-augmentation.v1',
    headerName: recorded.headerName,
    baseHeaders: Object.freeze({ ...baseHeaders }),
  });
}

function materializeRequest(request, contract, key) {
  const body = Buffer.from(canonicalJson(request.body), 'utf8');
  const originalRequestFact = {
    method: request.method,
    url: request.url,
    headers: { ...request.headers },
    bodySha256: request.bodySha256,
    bodyBytes: request.bodyBytes,
  };
  const originalRequest = {
    ...originalRequestFact,
    body,
    maxResponseBytes: MAX_RESPONSE_BYTES,
    requestDigest: sha256(canonicalJson(originalRequestFact)),
  };
  const headers = { ...originalRequest.headers, [contract.key.name]: key };
  const requestFact = { ...originalRequestFact, headers };
  const boundRequest = {
    ...requestFact,
    body,
    maxResponseBytes: MAX_RESPONSE_BYTES,
    requestDigest: sha256(canonicalJson(requestFact)),
  };
  recordCertifiedIdempotencyAugmentation({
    originalRequest,
    boundRequest,
    headerName: contract.key.name,
    headerValue: key,
  });
  return boundRequest;
}

function publicResponse(response) {
  return {
    transport: 'response_received',
    status: response.status,
    responseSha256: response.bodySha256,
    responseBytes: response.decodedBytes,
    redirect: response.redirect !== null,
  };
}

function assertSuccessfulResponse(response, field) {
  if (response.redirect || response.status < 200 || response.status >= 300) {
    throw new IdempotencyCertificationError('certification_probe_response_refused', `${field} did not return a direct 2xx response`);
  }
}

function projectedReadback(response, verification, { before = false, field }) {
  assertSuccessfulResponse(response, field);
  let decoded;
  try {
    decoded = JSON.parse(response.body.toString('utf8'));
  } catch {
    throw new IdempotencyCertificationError('certification_readback_invalid', `${field} did not return bounded JSON`);
  }
  const identity = resolvePointer(decoded, verification.identityPointer);
  const state = resolvePointer(decoded, verification.statePointer);
  const cardinality = resolvePointer(decoded, verification.cardinalityPointer);
  const expectedCardinality = before ? verification.beforeCardinality : verification.afterCardinality;
  if (!Number.isSafeInteger(cardinality) || cardinality !== expectedCardinality) {
    throw new IdempotencyCertificationError(
      'certification_cardinality_unproved',
      `${field} cardinality was not ${expectedCardinality}`,
    );
  }
  if (!before) {
    if (!['string', 'number'].includes(typeof identity)
      || canonicalJson(state) !== canonicalJson(verification.expectedState)) {
      throw new IdempotencyCertificationError('certification_state_unproved', `${field} did not prove identity and intended state`);
    }
  }
  const projectionDigest = sha256(canonicalJson({ identity, state, cardinality }));
  return {
    identity,
    identitySha256: sha256(canonicalJson(identity)),
    stateSha256: sha256(canonicalJson(state)),
    cardinality,
    projectionDigest,
    responseSha256: response.bodySha256,
  };
}

function requestFingerprint(request, accountBinding) {
  return idempotencyRequestFingerprint({ request, accountBinding });
}

async function readback({ session, journal, certificationId, probeId, stage, request, verification, before = false }) {
  const requestDigest = sha256(canonicalJson({ method: request.method, url: request.url, headers: request.headers }));
  journal.recordIdempotencyCertificationEvent(certificationId, 'readback_intent', {
    probeId,
    stage,
    requestDigest,
  });
  const response = await session.dispatch(request);
  const projection = projectedReadback(response, verification, { before, field: `${probeId}.${stage}` });
  journal.recordIdempotencyCertificationEvent(certificationId, 'readback_observed', {
    probeId,
    stage,
    requestDigest,
    status: response.status,
    responseSha256: response.bodySha256,
    projectionDigest: projection.projectionDigest,
    cardinality: projection.cardinality,
  });
  return projection;
}

function publicFaultWitness(input) {
  if (!input || input.schema !== 'apc-destination-fault-witness.v1') return null;
  return {
    schema: input.schema,
    targetOrigin: input.targetOrigin,
    resolvedAddressSha256: input.resolvedAddressSha256,
    mechanism: input.mechanism,
    relayBoundToNumericLoopback: input.relayBoundToNumericLoopback === true,
    oneConnectionAccepted: input.oneConnectionAccepted === true,
    armPoint: input.armPoint,
    clientBytesForwarded: input.clientBytesForwarded,
    postArmClientBytesForwarded: input.postArmClientBytesForwarded,
    downstreamBytesObserved: input.downstreamBytesObserved,
    resetTriggered: input.resetTriggered === true,
    automaticRedispatch: input.automaticRedispatch === true,
  };
}

async function dispatch({ session, journal, certificationId, probeId, stage, request, contract, key, ambiguityProbe = false }) {
  const bound = materializeRequest(request, contract, key);
  journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_intent', {
    probeId,
    stage,
    requestDigest: bound.requestDigest,
    keyDigest: sha256(key),
  });
  try {
    const response = ambiguityProbe && typeof session.dispatchAmbiguous === 'function'
      ? await session.dispatchAmbiguous(bound)
      : await session.dispatch(bound);
    const evidence = publicResponse(response);
    journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_observed', {
      probeId,
      stage,
      requestDigest: bound.requestDigest,
      keyDigest: sha256(key),
      ...evidence,
    });
    return { response, evidence, request: bound };
  } catch (error) {
    const faultWitness = publicFaultWitness(error.faultWitness);
    const evidence = {
      transport: 'ambiguous_error',
      reasonCode: error.code ?? 'transport_failed',
      ambiguous: error.ambiguous === true,
      ...(faultWitness ? { faultWitness } : {}),
    };
    journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_observed', {
      probeId,
      stage,
      requestDigest: bound.requestDigest,
      keyDigest: sha256(key),
      ...evidence,
    });
    return { error, evidence, request: bound };
  }
}

function sameProjection(left, right, field) {
  if (left.projectionDigest !== right.projectionDigest) {
    throw new IdempotencyCertificationError('certification_additional_effect_observed', `${field} changed after a duplicate or mismatch`);
  }
}

function publicDispatchResult(result) {
  return {
    requestDigest: result.request.requestDigest,
    requestFingerprint: result.requestFingerprint,
    keyDigest: result.keyDigest,
    ...result.evidence,
  };
}

export async function certifyIdempotency({
  manifest,
  session,
  journal,
  signer,
  sourceArtifacts = null,
  approved = false,
  now = () => Date.now(),
} = {}) {
  const startedAtMs = now();
  const validated = validateIdempotencyCertificationManifest(manifest, { nowMs: startedAtMs, session });
  if (approved !== true) {
    throw new IdempotencyCertificationError('certification_approval_required', 'certification requires explicit --yes approval');
  }
  if (!journal || typeof journal.startIdempotencyCertification !== 'function'
    || typeof journal.recordIdempotencyCertificationEvent !== 'function') {
    throw new IdempotencyCertificationError('certification_journal_required', 'certification requires the durable APC journal');
  }
  const currentSources = validateSourceArtifacts(sourceArtifacts ?? validated.body.sourceArtifacts);
  const assertedSources = validated.body.sourceArtifacts.map(({ retrievedAtMs: _retrievedAtMs, ...item }) => item);
  const reacquiredSources = currentSources.map(({ retrievedAtMs: _retrievedAtMs, ...item }) => item);
  if (canonicalJson(assertedSources) !== canonicalJson(reacquiredSources)) {
    throw new IdempotencyCertificationError(
      'certification_source_binding_mismatch',
      'reacquired publisher sources do not match the certification manifest',
    );
  }
  if (currentSources.some(item => item.retrievedAtMs > startedAtMs + MAX_SOURCE_FUTURE_SKEW_MS
    || startedAtMs - item.retrievedAtMs > MAX_SOURCE_AGE_MS)) {
    throw new IdempotencyCertificationError(
      'certification_source_stale',
      'reacquired publisher sources must be current before certification dispatch begins',
    );
  }
  if (!signer?.privateKey || !signer?.publicKey
    || !/^uwc-ed25519:[a-f0-9]{32}$/u.test(signer.keyId ?? '')
    || !Number.isInteger(signer.generation) || signer.generation < 1) {
    throw new IdempotencyCertificationError('certification_signer_invalid', 'certification proof signer is invalid');
  }
  const certificationId = journal.startIdempotencyCertification({
    inputSha256: validated.manifestDigest,
    sessionScopeId: session.sessionScopeId,
    publicState: {
      schema: 'apc-idempotency-certification-status.v1',
      status: 'planned',
      manifestDigest: validated.manifestDigest,
      dispatched: false,
    },
  });
  journal.transitionIdempotencyCertification(certificationId, 'approved', {
    schema: 'apc-idempotency-certification-status.v1',
    status: 'approved',
    manifestDigest: validated.manifestDigest,
    dispatched: false,
  });
  journal.transitionIdempotencyCertification(certificationId, 'running', {
    schema: 'apc-idempotency-certification-status.v1',
    status: 'running',
    manifestDigest: validated.manifestDigest,
    dispatched: true,
  });

  const { body } = validated;
  const contract = body.contract;
  const accountBinding = body.scope.accountBinding;
  const keys = Object.fromEntries(['sameKey', 'concurrency', 'timeout'].map(probeId => [
    probeId,
    uuidFromSeed(canonicalJson({
      schema: 'apc-idempotency-certification-key-seed.v1',
      certificationId,
      manifestDigest: validated.manifestDigest,
      probeId,
    })),
  ]));
  const probes = body.probes;

  try {
    const sameBefore = await readback({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'before',
      request: probes.sameKey.readback,
      verification: body.verification,
      before: true,
    });
    const primary = await dispatch({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'primary',
      request: probes.sameKey.request,
      contract,
      key: keys.sameKey,
    });
    if (primary.error) {
      throw new IdempotencyCertificationError(
        'certification_primary_ambiguous',
        'primary same-key probe had an ambiguous outcome',
        { ambiguousOutcome: true },
      );
    }
    assertSuccessfulResponse(primary.response, 'same-key primary');
    const sameAfterPrimary = await readback({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'after_primary',
      request: probes.sameKey.readback,
      verification: body.verification,
    });
    const duplicate = await dispatch({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'duplicate',
      request: probes.sameKey.request,
      contract,
      key: keys.sameKey,
    });
    if (duplicate.error) {
      throw new IdempotencyCertificationError('certification_duplicate_ambiguous', 'same-key duplicate transport was ambiguous');
    }
    assertSuccessfulResponse(duplicate.response, 'same-key duplicate');
    const sameAfterDuplicate = await readback({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'after_duplicate',
      request: probes.sameKey.readback,
      verification: body.verification,
    });
    sameProjection(sameAfterPrimary, sameAfterDuplicate, 'same-key duplicate readback');

    const mismatch = await dispatch({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'mismatch',
      request: probes.sameKey.mismatchRequest,
      contract,
      key: keys.sameKey,
    });
    if (mismatch.error || mismatch.response.redirect
      || mismatch.response.status < 400 || mismatch.response.status >= 500) {
      throw new IdempotencyCertificationError('certification_mismatch_not_rejected', 'same-key changed request was not directly rejected');
    }
    const sameAfterMismatch = await readback({
      session,
      journal,
      certificationId,
      probeId: 'same_key',
      stage: 'after_mismatch',
      request: probes.sameKey.readback,
      verification: body.verification,
    });
    sameProjection(sameAfterDuplicate, sameAfterMismatch, 'same-key mismatch readback');

    const concurrencyBefore = await readback({
      session,
      journal,
      certificationId,
      probeId: 'concurrency',
      stage: 'before',
      request: probes.concurrency.readback,
      verification: body.verification,
      before: true,
    });
    const concurrencyRequest = materializeRequest(probes.concurrency.request, contract, keys.concurrency);
    const concurrencyFingerprint = requestFingerprint(probes.concurrency.request, accountBinding);
    const concurrencyIntent = index => journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_intent', {
      probeId: 'concurrency',
      stage: `request_${index}`,
      requestDigest: concurrencyRequest.requestDigest,
      keyDigest: sha256(keys.concurrency),
    });
    concurrencyIntent(1);
    concurrencyIntent(2);
    const concurrentSettled = await Promise.allSettled([
      session.dispatch(concurrencyRequest),
      session.dispatch(concurrencyRequest),
    ]);
    const concurrent = concurrentSettled.map((settled, index) => {
      if (settled.status === 'rejected') {
        const evidence = {
          transport: 'ambiguous_error',
          reasonCode: settled.reason?.code ?? 'transport_failed',
          ambiguous: settled.reason?.ambiguous === true,
        };
        journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_observed', {
          probeId: 'concurrency',
          stage: `request_${index + 1}`,
          requestDigest: concurrencyRequest.requestDigest,
          keyDigest: sha256(keys.concurrency),
          ...evidence,
        });
        return { evidence, error: settled.reason };
      }
      const evidence = publicResponse(settled.value);
      journal.recordIdempotencyCertificationEvent(certificationId, 'dispatch_observed', {
        probeId: 'concurrency',
        stage: `request_${index + 1}`,
        requestDigest: concurrencyRequest.requestDigest,
        keyDigest: sha256(keys.concurrency),
        ...evidence,
      });
      return { response: settled.value, evidence };
    });
    if (concurrent.some(item => item.error || item.response.redirect)) {
      throw new IdempotencyCertificationError('certification_concurrency_ambiguous', 'concurrent probe transport was ambiguous');
    }
    const concurrentStatuses = concurrent.map(item => item.response.status);
    const successCount = concurrentStatuses.filter(status => status >= 200 && status < 300).length;
    const rejectedCount = concurrentStatuses.filter(status => status >= 400 && status < 500).length;
    const concurrencyClosed = contract.lifecycle.concurrentBehavior === 'reject_in_progress'
      ? successCount === 1 && rejectedCount === 1
      : successCount === 2;
    if (!concurrencyClosed) {
      throw new IdempotencyCertificationError('certification_concurrency_behavior_mismatch', 'concurrent responses did not match the declared lifecycle');
    }
    const concurrencyAfter = await readback({
      session,
      journal,
      certificationId,
      probeId: 'concurrency',
      stage: 'after',
      request: probes.concurrency.readback,
      verification: body.verification,
    });

    const timeoutBefore = await readback({
      session,
      journal,
      certificationId,
      probeId: 'timeout',
      stage: 'before',
      request: probes.timeout.readback,
      verification: body.verification,
      before: true,
    });
    const timeout = await dispatch({
      session,
      journal,
      certificationId,
      probeId: 'timeout',
      stage: 'single_attempt',
      request: probes.timeout.request,
      contract,
      key: keys.timeout,
      ambiguityProbe: true,
    });
    if (!timeout.error || timeout.evidence.ambiguous !== true) {
      throw new IdempotencyCertificationError('certification_timeout_not_observed', 'timeout probe did not produce an ambiguous transport outcome');
    }
    const timeoutAfter = await readback({
      session,
      journal,
      certificationId,
      probeId: 'timeout',
      stage: 'after_ambiguous_transport',
      request: probes.timeout.readback,
      verification: body.verification,
    });

    const primaryFingerprint = requestFingerprint(probes.sameKey.request, accountBinding);
    const duplicateFingerprint = requestFingerprint(probes.sameKey.request, accountBinding);
    const mismatchFingerprint = requestFingerprint(probes.sameKey.mismatchRequest, accountBinding);
    const observedAtMs = now();
    if (observedAtMs >= body.expiresMs) {
      throw new IdempotencyCertificationError('certification_manifest_expired', 'certification expired while probes were running');
    }
    const observation = createIdempotencyObservation({
      contract,
      observedAtMs,
      sameKeyRequestFingerprint: primaryFingerprint,
      duplicateRequestFingerprint: duplicateFingerprint,
      mismatchRequestFingerprint: mismatchFingerprint,
      initialResourceIdentitySha256: sameAfterPrimary.identitySha256,
      duplicateResourceIdentitySha256: sameAfterDuplicate.identitySha256,
      effectCardinality: sameAfterDuplicate.cardinality,
      sameKeySameRequestNoAdditionalEffect: sameAfterPrimary.projectionDigest === sameAfterDuplicate.projectionDigest,
      sameKeyDifferentRequestRejected: mismatch.response.status >= 400
        && mismatch.response.status < 500
        && sameAfterDuplicate.projectionDigest === sameAfterMismatch.projectionDigest,
      concurrentDuplicateRefusedOrCoalesced: concurrencyClosed && concurrencyAfter.cardinality === 1,
      timeoutAfterEffectRecoveredByReadback: timeout.evidence.ambiguous === true && timeoutAfter.cardinality === 1,
      independentReadbackIdentityComplete: [sameAfterPrimary, sameAfterDuplicate, concurrencyAfter, timeoutAfter]
        .every(item => ['string', 'number'].includes(typeof item.identity)),
    });
    const evidenceBody = {
      schema: 'apc-idempotency-certification-evidence.v1',
      certificationId,
      manifestDigest: validated.manifestDigest,
      contractDigest: sha256(canonicalJson(contract)),
      accountBinding,
      ...(session.destinationTransportWitness
        ? { destinationTransportWitness: JSON.parse(canonicalJson(session.destinationTransportWitness)) }
        : {}),
      observedAtMs,
      probes: {
        sameKey: {
          before: { projectionDigest: sameBefore.projectionDigest, cardinality: sameBefore.cardinality },
          primary: publicDispatchResult({
            ...primary,
            requestFingerprint: primaryFingerprint,
            keyDigest: sha256(keys.sameKey),
          }),
          afterPrimary: { projectionDigest: sameAfterPrimary.projectionDigest, cardinality: sameAfterPrimary.cardinality, identitySha256: sameAfterPrimary.identitySha256 },
          duplicate: publicDispatchResult({
            ...duplicate,
            requestFingerprint: duplicateFingerprint,
            keyDigest: sha256(keys.sameKey),
          }),
          afterDuplicate: { projectionDigest: sameAfterDuplicate.projectionDigest, cardinality: sameAfterDuplicate.cardinality, identitySha256: sameAfterDuplicate.identitySha256 },
          mismatch: publicDispatchResult({
            ...mismatch,
            requestFingerprint: mismatchFingerprint,
            keyDigest: sha256(keys.sameKey),
          }),
          afterMismatch: { projectionDigest: sameAfterMismatch.projectionDigest, cardinality: sameAfterMismatch.cardinality, identitySha256: sameAfterMismatch.identitySha256 },
        },
        concurrency: {
          before: { projectionDigest: concurrencyBefore.projectionDigest, cardinality: concurrencyBefore.cardinality },
          requestFingerprint: concurrencyFingerprint,
          keyDigest: sha256(keys.concurrency),
          responses: concurrent.map(item => item.evidence),
          after: { projectionDigest: concurrencyAfter.projectionDigest, cardinality: concurrencyAfter.cardinality, identitySha256: concurrencyAfter.identitySha256 },
        },
        timeout: {
          before: { projectionDigest: timeoutBefore.projectionDigest, cardinality: timeoutBefore.cardinality },
          requestFingerprint: requestFingerprint(probes.timeout.request, accountBinding),
          keyDigest: sha256(keys.timeout),
          transport: timeout.evidence,
          after: { projectionDigest: timeoutAfter.projectionDigest, cardinality: timeoutAfter.cardinality, identitySha256: timeoutAfter.identitySha256 },
          automaticRedispatch: false,
        },
      },
      observation,
      dispatchCount: 6,
      maximumObservedEffects: 3,
      automaticRedispatch: false,
    };
    const evidence = { ...evidenceBody, evidenceRootDigest: sha256(canonicalJson(evidenceBody)) };
    const proof = issueIdempotencyContractProof({
      contract,
      scope: body.scope,
      evidence: { sourceArtifacts: currentSources, observation },
      issuedAtMs: observedAtMs,
      expiresMs: observedAtMs + body.proofLifetimeMs,
    }, signer);
    journal.transitionIdempotencyCertification(certificationId, 'certified', {
      schema: 'apc-idempotency-certification-status.v1',
      status: 'certified',
      manifestDigest: validated.manifestDigest,
      evidenceRootDigest: evidence.evidenceRootDigest,
      proofId: proof.proofId,
      dispatchCount: 6,
      maximumObservedEffects: 3,
      automaticRedispatch: false,
    });
    return { validated, evidence, proof };
  } catch (error) {
    const ambiguousOutcome = error?.ambiguousOutcome === true;
    journal.transitionIdempotencyCertification(
      certificationId,
      ambiguousOutcome ? 'unknown_outcome' : 'refused',
      {
        schema: 'apc-idempotency-certification-status.v1',
        status: ambiguousOutcome ? 'unknown_outcome' : 'refused',
        manifestDigest: validated.manifestDigest,
        reasonCode: error.code ?? 'certification_failed',
        dispatched: true,
        automaticRedispatch: false,
      },
    );
    throw error;
  }
}
