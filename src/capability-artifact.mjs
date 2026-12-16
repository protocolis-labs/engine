import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { canonicalJson, CanonicalJsonError } from './canonical-json.mjs';
import { validApplicationPublicQueryEvidence } from './application-public-query-evidence.mjs';

const CAPABILITY_DOMAIN = Buffer.from('UWC-CAPABILITY-V1\0', 'utf8');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;

export class CapabilityArtifactError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CapabilityArtifactError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function domainBytes(body) {
  return Buffer.concat([CAPABILITY_DOMAIN, Buffer.from(canonicalJson(body), 'utf8')]);
}

function assertNonemptyString(value, field, maxBytes = 4096) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maxBytes) {
    throw new CapabilityArtifactError('capability_body_invalid', `${field} must be a bounded nonempty string`);
  }
}

export function validateCapabilityBody(body) {
  try {
    canonicalJson(body);
  } catch (error) {
    if (error instanceof CanonicalJsonError) {
      throw new CapabilityArtifactError(error.code, error.message);
    }
    throw error;
  }
  if (!body || body.schema !== 'uwc-capability-body.v1') {
    throw new CapabilityArtifactError('capability_body_invalid', 'expected uwc-capability-body.v1');
  }
  for (const field of [
    'compilerVersion',
    'securityPolicyVersion',
    'origin',
    'sessionScopeId',
    'artifactDigest',
    'candidateDigest',
  ]) assertNonemptyString(body[field], field);
  let origin;
  try {
    origin = new URL(body.origin);
  } catch {
    throw new CapabilityArtifactError('capability_origin_invalid', 'capability origin is invalid');
  }
  if (origin.origin !== body.origin || origin.username || origin.password || origin.hash) {
    throw new CapabilityArtifactError('capability_origin_invalid', 'capability origin must be a canonical origin');
  }
  if (!SHA256_HEX.test(body.artifactDigest) || !SHA256_HEX.test(body.candidateDigest)) {
    throw new CapabilityArtifactError('capability_digest_invalid', 'artifact and candidate digests must be SHA-256 hex');
  }
  if (!Number.isInteger(body.issuedAtGeneration) || body.issuedAtGeneration < 1) {
    throw new CapabilityArtifactError('capability_generation_invalid', 'issuedAtGeneration must be a positive integer');
  }
  if (body.capabilityClass === 'effect_graph') {
    const settlementSchema = body.settlementPlan?.schema;
    const verifierStatus = settlementSchema === 'apc-operation-graph-status-settlement.v1'
      ? 'compiled_graph_status_settlement'
      : settlementSchema === 'apc-operation-graph-correlation-settlement.v1'
        ? 'compiled_graph_correlation_settlement'
        : 'compiled_graph_settlement';
    if (!body.operationGraph || body.operationGraph.schema !== 'apc-operation-graph.v1'
      || !Array.isArray(body.operationGraph.nodes) || body.operationGraph.dispatchAuthority !== false
      || !new Set([
        'apc-operation-graph-settlement.v1',
        'apc-operation-graph-status-settlement.v1',
        'apc-operation-graph-correlation-settlement.v1',
      ]).has(settlementSchema)
      || body.settlementPlan.dispatchAuthority !== false) {
      throw new CapabilityArtifactError('capability_effect_graph_invalid', 'effect-graph capability requires a compiled graph and settlement plan');
    }
    if (!body.argumentContract || body.argumentContract.schema !== 'apc-named-arguments.v1'
      || !Array.isArray(body.argumentContract.names) || body.argumentContract.valueType !== 'string'
      || body.argumentContract.maximumUtf8BytesEach !== 4096) {
      throw new CapabilityArtifactError('capability_arguments_invalid', 'effect-graph capability argument contract is invalid');
    }
    if (body.effectModel?.classification !== 'candidate_mutation'
      || body.effectModel?.automaticRedispatch !== false
      || body.verifierPlan?.status !== verifierStatus
      || body.verifierPlan?.independentOfMutationResponse !== true) {
      throw new CapabilityArtifactError('capability_effect_graph_invalid', 'effect-graph capability lacks a bounded effect and independent verifier');
    }
    return body;
  }
  if (!body.operationGraph || body.operationGraph.schema !== 'uwc-operation-graph.v1' || !Array.isArray(body.operationGraph.operations)) {
    if (body.capabilityClass !== 'public_query') {
      throw new CapabilityArtifactError('capability_graph_invalid', 'capability operation graph is invalid');
    }
  }
  if (body.capabilityClass === 'public_query') {
    const applicationDerived = body.provenance?.schema === 'apc-application-public-query-evidence.v1';
    const operation = body.operationGraph?.operations?.[0];
    const fetchContext = operation?.fetchContext;
    let target;
    let entry;
    try {
      target = new URL(operation?.url);
      entry = new URL(fetchContext?.entryUrl);
    } catch {
      throw new CapabilityArtifactError('capability_public_query_invalid', 'public-query URL is invalid');
    }
    const { contextSha256: declaredContextSha256, ...unsignedFetchContext } = fetchContext ?? {};
    if (body.operationGraph?.schema !== 'apc-public-query-operation.v1'
      || body.operationGraph.operations.length !== 1
      || operation.index !== 0 || operation.role !== 'public_query'
      || operation.method !== 'POST' || target.protocol !== 'https:'
      || target.origin !== body.origin || target.username || target.password || target.hash
      || typeof operation.id !== 'string' || operation.id.length === 0
      || typeof operation.bodyUtf8 !== 'string' || operation.bodyUtf8.length === 0
      || !SHA256_HEX.test(operation.bodySha256 ?? '')
      || !SHA256_HEX.test(operation.requestDigest ?? '')
      || !UUID.test(body.authorizationInstanceId ?? '')
      || fetchContext?.schema !== 'apc-public-fetch-envelope.v1'
      || !SHA256_HEX.test(fetchContext?.contextSha256 ?? '')
      || sha256(canonicalJson(unsignedFetchContext)) !== declaredContextSha256
      || entry.protocol !== 'https:' || entry.origin !== body.origin
      || entry.username || entry.password || entry.hash
      || fetchContext?.entryUrl !== body.provenance?.entryUrl
      || fetchContext?.targetUrl !== operation.url
      || fetchContext?.originHeader !== body.origin
      || !(fetchContext?.refererHeader === null || typeof fetchContext?.refererHeader === 'string')
      || fetchContext?.source?.schema !== 'apc-source-fetch-contract.v1'
      || fetchContext?.source?.credentialsMode !== 'same-origin'
      || fetchContext?.source?.requestMode !== 'cors'
      || fetchContext?.source?.referrer !== 'client'
      || fetchContext?.source?.referrerPolicy !== 'inherit'
      || !Array.isArray(fetchContext?.source?.unsupportedInitKeys)
      || fetchContext.source.unsupportedInitKeys.length !== 0
      || fetchContext?.fetchMetadata?.site !== 'same-origin'
      || fetchContext?.fetchMetadata?.mode !== 'cors'
      || fetchContext?.fetchMetadata?.destination !== 'empty'
      || fetchContext?.userAgentPolicy !== 'apc-public-fetch-v1'
      || !SHA256_HEX.test(fetchContext?.userAgentSha256 ?? '')
      || typeof fetchContext?.anonymousCookieState?.present !== 'boolean'
      || !Number.isInteger(fetchContext?.anonymousCookieState?.count)
      || fetchContext.anonymousCookieState.count < 0 || fetchContext.anonymousCookieState.count > 128
      || fetchContext.anonymousCookieState.present !== (fetchContext.anonymousCookieState.count > 0)
      || !SHA256_HEX.test(fetchContext?.anonymousCookieState?.headerSha256 ?? '')
      || !Number.isInteger(operation.maximumResponseBytes)
      || operation.maximumResponseBytes < 1 || operation.maximumResponseBytes > 4 * 1024 * 1024
      || body.effectModel?.classification !== 'public_query_post'
      || body.effectModel?.httpMethodSafety !== 'unsafe_by_method'
      || body.effectModel?.applicationMutationProved !== false
      || body.effectModel?.manualApprovalRequired !== true
      || body.effectModel?.automaticRedispatch !== false
      || body.effectModel?.externalConsequenceAuthority !== false
      || body.verifierPlan?.status !== 'returned_representation'
      || body.verifierPlan?.decoder !== 'json'
      || !Array.isArray(body.verifierPlan?.projections)
      || body.verifierPlan.projections.length === 0
      || body.verifierPlan?.requestDigestBound !== true
      || body.verifierPlan?.bodyDigestVerified !== true
      || body.verifierPlan?.redirectsRefused !== true
      || body.verifierPlan?.applicationTruthProved !== false
      || !SHA256_HEX.test(body.provenance?.argumentConstraintDigest ?? '')
      || (applicationDerived ? !validApplicationPublicQueryEvidence(body) : (
      body.provenance?.hypothesisSetSchema !== 'apc-public-protocol-hypothesis-set.v1'
      || !SHA256_HEX.test(body.provenance?.hypothesisSetSha256 ?? '')
      || !SHA256_HEX.test(body.provenance?.selectedHypothesisSha256 ?? '')
      || body.invalidationKeys?.hypothesisSetSha256 !== body.provenance.hypothesisSetSha256
      || !Array.isArray(body.provenance?.argumentConstraints)
      || body.provenance.argumentConstraints.length === 0
      || body.provenance.argumentConstraints.some(constraint =>
        constraint?.schema !== 'apc-public-control-constraint.v1' || constraint.status !== 'satisfied')
      || sha256(canonicalJson(body.provenance.argumentConstraints)) !== body.provenance.argumentConstraintDigest
      || !Array.isArray(body.provenance?.equivalentArtifactDerivations)
      || body.provenance.equivalentArtifactDerivations.length < 2))) {
      throw new CapabilityArtifactError(
        'capability_public_query_invalid',
        'public-query capability lacks its exact one-shot request and representation verifier',
      );
    }
    return body;
  }
  if (body.capabilityClass === 'read') {
    if (body.effectModel?.classification !== 'read_only'
      || body.operationGraph.operations.length < 1
      || body.operationGraph.operations.length > 4
      || body.operationGraph.operations.some((operation, index) => operation.method !== 'GET'
        || operation.role !== 'read'
        || operation.index !== index
        || typeof operation.urlTemplate !== 'string'
        || !Array.isArray(operation.bindings))) {
      throw new CapabilityArtifactError('capability_read_graph_invalid', 'read capability requires one to four ordered GET operations');
    }
    if (!body.argumentContract || body.argumentContract.schema !== 'apc-named-arguments.v1'
      || !Array.isArray(body.argumentContract.names)
      || body.argumentContract.valueType !== 'string'
      || body.argumentContract.maximumUtf8BytesEach !== 4096) {
      throw new CapabilityArtifactError('capability_arguments_invalid', 'read capability argument contract is invalid');
    }
    if (body.verifierPlan?.status !== 'response_evidence'
      || body.verifierPlan?.requestDigestBound !== true
      || body.verifierPlan?.bodyDigestVerified !== true
      || body.verifierPlan?.redirectsRefused !== true) {
      throw new CapabilityArtifactError('capability_verifier_invalid', 'read capability requires exact response-evidence verification');
    }
    return body;
  }
  if (!body.effectModel || body.effectModel.classification !== 'candidate_mutation') {
    throw new CapabilityArtifactError('capability_effect_invalid', 'v1 requires a compiler-derived candidate mutation');
  }
  if (!body.verifierPlan || body.verifierPlan.status !== 'candidate' || body.verifierPlan.independentOfMutationResponse !== true) {
    throw new CapabilityArtifactError('capability_verifier_invalid', 'v1 requires an independent verifier candidate');
  }
  if (!Array.isArray(body.verifierPlan.identityBindings) || body.verifierPlan.identityBindings.length < 1
    || !Array.isArray(body.verifierPlan.stateAssertions) || body.verifierPlan.stateAssertions.length < 1) {
    throw new CapabilityArtifactError('capability_verifier_incomplete', 'verifier requires identity and state assertions');
  }
  return body;
}

export function defaultCapabilityKeyPath() {
  return join(homedir(), '.local', 'state', 'uwc', 'capability-ed25519.json');
}

function decodeKeyRecord(record) {
  if (!record || record.schema !== 'uwc-capability-key.v1' || !KEY_ID.test(record.keyId)
    || !Number.isInteger(record.generation) || record.generation < 1) {
    throw new CapabilityArtifactError('capability_key_invalid', 'capability key record is invalid');
  }
  let privateKey;
  let publicKey;
  try {
    privateKey = createPrivateKey({ key: Buffer.from(record.privateKeyPkcs8, 'base64'), format: 'der', type: 'pkcs8' });
    publicKey = createPublicKey({ key: Buffer.from(record.publicKeySpki, 'base64'), format: 'der', type: 'spki' });
  } catch {
    throw new CapabilityArtifactError('capability_key_invalid', 'capability key material could not be decoded');
  }
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  const expectedId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (record.keyId !== expectedId || !createPublicKey(privateKey).equals(publicKey)) {
    throw new CapabilityArtifactError('capability_key_mismatch', 'capability public/private key binding is invalid');
  }
  return { keyId: record.keyId, generation: record.generation, privateKey, publicKey, publicKeySpki: record.publicKeySpki };
}

function readKeyRecord(keyPath) {
  let record;
  try {
    record = JSON.parse(readFileSync(keyPath, 'utf8'));
  } catch {
    throw new CapabilityArtifactError('capability_key_unreadable', 'capability signing key is unreadable');
  }
  chmodSync(keyPath, 0o600);
  return decodeKeyRecord(record);
}

export function loadOrCreateCapabilitySigner(keyPath = defaultCapabilityKeyPath()) {
  const absolute = resolve(keyPath);
  const parent = dirname(absolute);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  chmodSync(parent, 0o700);
  try {
    return readKeyRecord(absolute);
  } catch (error) {
    if (!(error instanceof CapabilityArtifactError) || error.code !== 'capability_key_unreadable') throw error;
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  const record = {
    schema: 'uwc-capability-key.v1',
    generation: 1,
    keyId: `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`,
    publicKeySpki: publicDer.toString('base64'),
    privateKeyPkcs8: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  };
  try {
    writeFileSync(absolute, `${JSON.stringify(record)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error?.code !== 'EEXIST') {
      throw new CapabilityArtifactError('capability_key_write_failed', 'capability signing key could not be created');
    }
  }
  return readKeyRecord(absolute);
}

export function loadCapabilitySigner(keyPath = defaultCapabilityKeyPath()) {
  return readKeyRecord(resolve(keyPath));
}

export function signCapability(body, signer) {
  validateCapabilityBody(body);
  if (!signer?.privateKey || !signer?.publicKey || !KEY_ID.test(signer.keyId)) {
    throw new CapabilityArtifactError('capability_signer_invalid', 'capability signer is invalid');
  }
  const bytes = domainBytes(body);
  const capabilityId = `cap_sha256:${sha256(bytes)}`;
  const signature = sign(null, bytes, signer.privateKey).toString('base64');
  return {
    schema: 'uwc-capability.v1',
    capabilityId,
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: signer.keyId,
      publicKeySpki: signer.publicKeySpki,
      value: signature,
    },
  };
}

export function verifyCapability(envelope, { trustedKeyIds = null } = {}) {
  try {
    canonicalJson(envelope);
  } catch (error) {
    throw new CapabilityArtifactError(error.code ?? 'capability_shape_invalid', error.message);
  }
  if (!envelope || envelope.schema !== 'uwc-capability.v1' || !envelope.signature
    || envelope.signature.algorithm !== 'Ed25519' || !KEY_ID.test(envelope.signature.keyId)) {
    throw new CapabilityArtifactError('capability_envelope_invalid', 'capability envelope is invalid');
  }
  if (trustedKeyIds && !new Set(trustedKeyIds).has(envelope.signature.keyId)) {
    throw new CapabilityArtifactError('capability_key_untrusted', 'capability signing key is not trusted');
  }
  validateCapabilityBody(envelope.body);
  const bytes = domainBytes(envelope.body);
  const expectedId = `cap_sha256:${sha256(bytes)}`;
  if (envelope.capabilityId !== expectedId) {
    throw new CapabilityArtifactError('capability_identity_mismatch', 'capability identity does not match its canonical body');
  }
  let publicKey;
  let signature;
  try {
    publicKey = createPublicKey({ key: Buffer.from(envelope.signature.publicKeySpki, 'base64'), format: 'der', type: 'spki' });
    signature = Buffer.from(envelope.signature.value, 'base64');
  } catch {
    throw new CapabilityArtifactError('capability_signature_invalid', 'capability signature encoding is invalid');
  }
  const derivedKeyId = `uwc-ed25519:${sha256(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32)}`;
  if (derivedKeyId !== envelope.signature.keyId || !verify(null, bytes, publicKey, signature)) {
    throw new CapabilityArtifactError('capability_signature_invalid', 'capability signature did not verify');
  }
  return envelope.body;
}
