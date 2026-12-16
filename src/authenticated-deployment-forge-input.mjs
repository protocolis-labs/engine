import {
  createHash,
  createPublicKey,
  randomUUID,
  sign,
  verify,
} from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import {
  link,
  lstat,
  mkdir,
  open,
  readFile,
  unlink,
} from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';

import { canonicalJson } from './canonical-json.mjs';
import {
  replayClientFlowAdapterCandidate,
  validateClientFlowAdapterCandidate,
  validateClientFlowAdapterPromotionProposal,
} from './client-flow-adapter-forge.mjs';
import { validateClosedClientFlowResult } from './client-flow-proof.mjs';
import {
  validateClientFlowProofReachedSeed,
  verifyClientFlowProofReachedSeedSource,
} from './client-flow-proof-reached-seed.mjs';
import {
  deploymentArtifactUrlAdmitted,
  validateAuthenticatedDeploymentRevalidationReceipt,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const SIGNING_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DEPLOYMENT-FORGE-INPUT-SIGNATURE-V1\0',
  'utf8',
);
const RECORD_DOMAIN = 'APC-AUTHENTICATED-DEPLOYMENT-FORGE-INPUT-V1';
const RECEIPT_DOMAIN = 'APC-AUTHENTICATED-DEPLOYMENT-FORGE-STORE-RECEIPT-V1';
const MAX_ARTIFACTS = 24;
const MAX_RECORD_BYTES = 128 * 1024 * 1024;
const MAX_LIFETIME_MS = 24 * 60 * 60 * 1_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: MAX_RECORD_BYTES,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function digestRecord(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function authorityPolicy() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    lifecycleAuthority: false,
  };
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_signer_invalid',
      'authenticated deployment forge-input signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  if (signer.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_signer_invalid',
      'authenticated deployment forge-input signer identity is stale',
    );
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function canonicalOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_origin_invalid',
      'authenticated deployment forge input origin is invalid',
    );
  }
  const loopback = url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !loopback) || url.origin !== value
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_origin_invalid',
      'authenticated deployment forge input requires one canonical origin',
    );
  }
  return url.origin;
}

function sourceMapReference(source, bundleUrl) {
  const matches = [...source.matchAll(
    /(?:\/\/[#@]|\/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)(?:\s*\*\/)?/gu,
  )];
  const value = matches.at(-1)?.[1]?.trim() ?? null;
  if (!value) return null;
  if (value.startsWith('data:')) {
    return { kind: 'inline', url: `${bundleUrl}#uwc-inline-source-map`, value };
  }
  try {
    return { kind: 'external', url: new URL(value, bundleUrl).href, value: null };
  } catch {
    return null;
  }
}

function normalizedPublicArtifacts(artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length < 1 || artifacts.length > MAX_ARTIFACTS) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_artifacts_invalid',
      'authenticated deployment forge input artifact set is invalid',
    );
  }
  const normalized = artifacts.map((artifact, index) => {
    exactKeys(artifact, [
      'bodyExposure', 'bodySha256', 'credentialAccess', 'locatorExposure',
      'publisherStorage', 'source', 'sourceMap', 'url',
    ], `authenticated deployment public artifact ${index}`);
    exactKeys(artifact.publisherStorage, [
      'credentialAccess', 'noStore', 'varyStar',
    ], `authenticated deployment public artifact storage ${index}`);
    let url;
    try {
      url = new URL(artifact.url).href;
    } catch {
      url = null;
    }
    const bytes = typeof artifact.source === 'string'
      ? Buffer.from(artifact.source, 'utf8') : null;
    if (!url || url !== artifact.url || !deploymentArtifactUrlAdmitted(url) || new URL(url).hash
      || !bytes || bytes.length < 1 || !SHA256_RE.test(artifact.bodySha256 ?? '')
      || sha256(bytes) !== artifact.bodySha256
      || !sameJson(artifact.sourceMap, sourceMapReference(artifact.source, artifact.url))
      || artifact.credentialAccess !== false
      || !['caller_input', 'public_static'].includes(artifact.locatorExposure)
      || artifact.bodyExposure !== 'public_static'
      || artifact.publisherStorage.credentialAccess !== false
      || typeof artifact.publisherStorage.noStore !== 'boolean'
      || typeof artifact.publisherStorage.varyStar !== 'boolean') {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_artifacts_invalid',
        'authenticated deployment forge input artifact is stale or not publicly derived',
      );
    }
    return {
      url,
      source: artifact.source,
      bodySha256: artifact.bodySha256,
      credentialAccess: false,
      locatorExposure: artifact.locatorExposure,
      bodyExposure: 'public_static',
      sourceMap: clone(artifact.sourceMap),
      publisherStorage: clone(artifact.publisherStorage),
    };
  }).sort((left, right) => left.url.localeCompare(right.url));
  if (new Set(normalized.map(item => item.url)).size !== normalized.length) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_artifacts_invalid',
      'authenticated deployment forge input artifact URLs are duplicated',
    );
  }
  return normalized;
}

function persistedArtifacts(artifacts) {
  return artifacts.map(({ publisherStorage: _publisherStorage, ...artifact }) => artifact);
}

function restoredArtifacts(artifacts, storageDisposition) {
  return artifacts.map(artifact => ({
    ...clone(artifact),
    publisherStorage: {
      noStore: storageDisposition.publisherNoStore,
      varyStar: storageDisposition.publisherVaryStar,
      credentialAccess: false,
    },
  }));
}

function storageDisposition(artifacts) {
  const publisherNoStore = artifacts.some(item => item.publisherStorage.noStore);
  const publisherVaryStar = artifacts.some(item => item.publisherStorage.varyStar);
  return {
    schema: 'apc-client-flow-forge-storage-disposition.v1',
    sourceClass: 'authenticated_deployment_public_refetch',
    storageAllowed: !publisherNoStore && !publisherVaryStar,
    reasonCode: publisherNoStore
      ? 'publisher_no_store'
      : publisherVaryStar ? 'publisher_vary_star' : null,
    credentialAccess: false,
    publisherNoStore,
    publisherVaryStar,
  };
}

function validateStorageDisposition(value) {
  exactKeys(value, [
    'credentialAccess', 'publisherNoStore', 'publisherVaryStar', 'reasonCode',
    'schema', 'sourceClass', 'storageAllowed',
  ], 'authenticated deployment forge storage disposition');
  if (value.schema !== 'apc-client-flow-forge-storage-disposition.v1'
    || value.sourceClass !== 'authenticated_deployment_public_refetch'
    || value.storageAllowed !== true || value.reasonCode !== null
    || value.credentialAccess !== false || value.publisherNoStore !== false
    || value.publisherVaryStar !== false) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_storage_refused',
      value?.reasonCode ?? 'authenticated deployment public bytes are not storage-eligible',
    );
  }
  return clone(value);
}

function validatePayload(payload) {
  exactKeys(payload, ['artifacts', 'candidate', 'proposal', 'result', 'seed'],
    'authenticated deployment forge payload');
  const artifacts = normalizedPublicArtifacts(restoredArtifacts(
    payload.artifacts,
    {
      publisherNoStore: false,
      publisherVaryStar: false,
    },
  ));
  let result;
  let seed = null;
  let candidate;
  let proposal;
  try {
    result = validateClosedClientFlowResult(payload.result);
    if (payload.seed !== null) seed = validateClientFlowProofReachedSeed(payload.seed);
    candidate = validateClientFlowAdapterCandidate(payload.candidate);
    proposal = validateClientFlowAdapterPromotionProposal(payload.proposal);
  } catch (error) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_product_invalid',
      `authenticated deployment compiler product is invalid: ${error.message}`,
    );
  }
  if (seed) {
    const sourceVerification = verifyClientFlowProofReachedSeedSource({
      seed,
      artifacts,
      result,
    });
    if (sourceVerification.status !== 'verified'
      || sourceVerification.promotionEligible !== true) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_source_invalid',
        'authenticated deployment proof-reached seed is detached from public bytes',
      );
    }
  }
  const replay = replayClientFlowAdapterCandidate({ candidate, artifacts, result, seed });
  if (replay.status !== 'green' || replay.fullColdOracleEquivalent !== true
    || replay.targetRequests !== 0 || replay.authority !== false
    || proposal.candidateSha256 !== candidate.candidateSha256
    || proposal.adapterSha256 !== candidate.adapterSha256) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_replay_failed',
      'authenticated deployment candidate does not reproduce from public bytes',
    );
  }
  return {
    artifacts,
    result,
    seed,
    candidate,
    proposal,
    replay,
  };
}

function validateProvenance({
  witness,
  revalidationReceipt,
  payload,
  trustedKeyIds,
  nowMs,
  allowExpired = false,
}) {
  let source;
  let revalidation;
  try {
    source = validateAuthenticatedDeploymentWitness(witness, {
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
    revalidation = validateAuthenticatedDeploymentRevalidationReceipt(revalidationReceipt, {
      witness,
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
  } catch (error) {
    throw new AuthenticatedDeploymentForgeInputError(
      error.code ?? 'authenticated_deployment_forge_input_provenance_invalid',
      `authenticated deployment provenance is invalid: ${error.message}`,
    );
  }
  const artifactSubjects = payload.artifacts.map(item => ({
    name: item.url,
    digest: { sha256: item.bodySha256 },
  }));
  const observations = revalidation.statement.predicate.observations;
  if (!sameJson(source.candidate, payload.candidate)
    || !sameJson(source.statement.subject, artifactSubjects)
    || observations.some(item => item.publisherNoStore || item.publisherVaryStar)
    || observations.some((item, index) => item.url !== artifactSubjects[index].name
      || item.bodySha256 !== artifactSubjects[index].digest.sha256
      || item.credentialAccess !== payload.artifacts[index].credentialAccess
      || item.locatorExposure !== payload.artifacts[index].locatorExposure
      || item.bodyExposure !== payload.artifacts[index].bodyExposure)) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_provenance_detached',
      'authenticated deployment witness, public receipt, and cold payload are detached',
    );
  }
  return {
    record: {
      schema: 'apc-authenticated-deployment-forge-provenance.v1',
      sourceClass: 'authenticated_deployment_public_refetch',
      witness: clone(witness),
      revalidationReceipt: clone(revalidationReceipt),
      witnessSha256: source.witnessSha256,
      revalidationReceiptSha256: revalidation.receiptSha256,
      witnessSignerKeyId: source.keyId,
      revalidationSignerKeyId: revalidation.keyId,
      exactPublicBytes: true,
      rawAuthenticatedTranscriptIncluded: false,
      credentialValuesIncluded: false,
      sessionValuesIncluded: false,
    },
    source,
    revalidation,
  };
}

function validateLifetime(createdAtMs, expiresAtMs) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > MAX_LIFETIME_MS) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_lifetime_invalid',
      'authenticated deployment forge-input lifetime is invalid',
    );
  }
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_store_path_invalid',
      'authenticated deployment forge store path must be a real directory',
    );
  }
  chmodSync(path, 0o700);
}

function assertExistingPrivateDirectory(path, field) {
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    throw new AuthenticatedDeploymentForgeInputError(
      error?.code === 'ENOENT'
        ? 'authenticated_deployment_forge_store_missing'
        : 'authenticated_deployment_forge_store_path_invalid',
      `${field} is unavailable`,
    );
  }
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (!stat.isDirectory() || stat.isSymbolicLink()
    || (stat.mode & 0o077) !== 0
    || (currentUid !== null && stat.uid !== currentUid)) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_store_path_invalid',
      `${field} must be an owner-private real directory`,
    );
  }
}

export class AuthenticatedDeploymentForgeInputError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentForgeInputError';
    this.code = code;
  }
}

export function compileAuthenticatedDeploymentForgeInput({
  witness,
  revalidationReceipt,
  artifacts: inputArtifacts,
  result,
  seed = null,
  candidate,
  proposal,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = null,
} = {}) {
  const checkedSignerValue = checkedSigner(signer);
  const publicArtifacts = normalizedPublicArtifacts(inputArtifacts);
  const disposition = validateStorageDisposition(storageDisposition(publicArtifacts));
  const payload = validatePayload({
    artifacts: persistedArtifacts(publicArtifacts),
    result,
    seed,
    candidate,
    proposal,
  });
  const checkedProvenance = validateProvenance({
    witness,
    revalidationReceipt,
    payload,
    trustedKeyIds: [checkedSignerValue.keyId],
    nowMs: createdAtMs,
  });
  const provenance = checkedProvenance.record;
  const receiptExpiry = checkedProvenance.revalidation.statement.predicate.expiresAtMs;
  const receiptStart = checkedProvenance.revalidation.statement.predicate.revalidatedAtMs;
  const boundedExpiry = expiresAtMs ?? Math.min(receiptExpiry, createdAtMs + 60 * 60 * 1_000);
  validateLifetime(createdAtMs, boundedExpiry);
  if (createdAtMs < receiptStart || boundedExpiry > receiptExpiry) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_lifetime_invalid',
      'authenticated deployment forge input cannot outlive public revalidation',
    );
  }
  const core = {
    schema: 'apc-authenticated-deployment-forge-input.v1',
    status: 'public_refetch_cold_oracle_sealed',
    applicationOrigin: canonicalOrigin(
      checkedProvenance.source.statement.predicate.applicationOrigin,
    ),
    createdAtMs,
    expiresAtMs: boundedExpiry,
    storageDisposition: disposition,
    provenance,
    artifactSetSha256: payload.candidate.source.artifactSetSha256,
    candidateSha256: payload.candidate.candidateSha256,
    proposalSha256: payload.proposal.proposalSha256,
    payload: {
      artifacts: persistedArtifacts(payload.artifacts),
      result: payload.result,
      seed: payload.seed,
      candidate: payload.candidate,
      proposal: payload.proposal,
    },
    rawPublicSourceIncluded: true,
    rawAuthenticatedTranscriptIncluded: false,
    credentialValuesIncluded: false,
    sessionValuesIncluded: false,
    sourceRevalidationRequests: revalidationReceipt.targetRequests,
    targetRequests: 0,
    authority: authorityPolicy(),
  };
  const body = { ...core, inputId: digestRecord(RECORD_DOMAIN, core) };
  const envelope = {
    schema: 'apc-authenticated-deployment-forge-input-envelope.v1',
    payloadType: 'application/vnd.apc.authenticated-deployment-forge-input.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checkedSignerValue.keyId,
      publicKeySpki: checkedSignerValue.publicKeySpki,
      value: sign(null, signatureBytes(body), checkedSignerValue.privateKey).toString('base64'),
    },
  };
  return validateAuthenticatedDeploymentForgeInput(envelope, {
    trustedKeyIds: [checkedSignerValue.keyId],
    nowMs: createdAtMs,
  });
}

export function validateAuthenticatedDeploymentForgeInput(envelope, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  let value;
  try {
    value = clone(envelope);
  } catch (error) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_invalid',
      `authenticated deployment forge input is not bounded JSON: ${error.message}`,
    );
  }
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'authenticated deployment forge-input envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'authenticated deployment forge-input signature');
  const body = value.body;
  exactKeys(body, [
    'applicationOrigin', 'artifactSetSha256', 'authority', 'candidateSha256',
    'createdAtMs', 'credentialValuesIncluded', 'expiresAtMs', 'inputId', 'payload',
    'proposalSha256', 'provenance', 'rawAuthenticatedTranscriptIncluded',
    'rawPublicSourceIncluded', 'schema', 'sessionValuesIncluded',
    'sourceRevalidationRequests', 'status', 'storageDisposition', 'targetRequests',
  ], 'authenticated deployment forge input');
  exactKeys(body.authority, [
    'capabilityAuthority', 'dispatchAuthority', 'lifecycleAuthority',
    'promotionAuthority', 'warmInstallationAuthority',
  ], 'authenticated deployment forge-input authority');
  exactKeys(body.provenance, [
    'credentialValuesIncluded', 'exactPublicBytes', 'rawAuthenticatedTranscriptIncluded',
    'revalidationReceipt', 'revalidationReceiptSha256', 'revalidationSignerKeyId',
    'schema', 'sessionValuesIncluded', 'sourceClass', 'witness', 'witnessSha256',
    'witnessSignerKeyId',
  ], 'authenticated deployment forge-input provenance');
  const disposition = validateStorageDisposition(body.storageDisposition);
  const payload = validatePayload(body.payload);
  const checkedProvenance = validateProvenance({
    witness: body.provenance.witness,
    revalidationReceipt: body.provenance.revalidationReceipt,
    payload,
    trustedKeyIds,
    nowMs,
    allowExpired,
  });
  validateLifetime(body.createdAtMs, body.expiresAtMs);
  const provenance = checkedProvenance.record;
  const receiptExpiry = checkedProvenance.revalidation.statement.predicate.expiresAtMs;
  const receiptStart = checkedProvenance.revalidation.statement.predicate.revalidatedAtMs;
  const core = { ...body };
  delete core.inputId;
  if (value.schema !== 'apc-authenticated-deployment-forge-input-envelope.v1'
    || value.payloadType
      !== 'application/vnd.apc.authenticated-deployment-forge-input.v1+json'
    || body.schema !== 'apc-authenticated-deployment-forge-input.v1'
    || body.status !== 'public_refetch_cold_oracle_sealed'
    || canonicalOrigin(body.applicationOrigin) !== body.applicationOrigin
    || body.applicationOrigin
      !== checkedProvenance.source.statement.predicate.applicationOrigin
    || !Number.isSafeInteger(nowMs) || nowMs < body.createdAtMs
    || !allowExpired && nowMs > body.expiresAtMs
    || body.createdAtMs < receiptStart || body.expiresAtMs > receiptExpiry
    || !SHA256_RE.test(body.inputId ?? '') || body.inputId !== digestRecord(RECORD_DOMAIN, core)
    || body.artifactSetSha256 !== payload.candidate.source.artifactSetSha256
    || body.candidateSha256 !== payload.candidate.candidateSha256
    || body.proposalSha256 !== payload.proposal.proposalSha256
    || body.rawPublicSourceIncluded !== true
    || body.rawAuthenticatedTranscriptIncluded !== false
    || body.credentialValuesIncluded !== false || body.sessionValuesIncluded !== false
    || body.sourceRevalidationRequests !== body.provenance.revalidationReceipt.targetRequests
    || body.targetRequests !== 0 || !sameJson(body.authority, authorityPolicy())
    || !sameJson(body.storageDisposition, disposition)
    || !sameJson(body.provenance, provenance)) {
    throw new AuthenticatedDeploymentForgeInputError(
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated_deployment_forge_input_expired'
        : 'authenticated_deployment_forge_input_invalid',
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated deployment forge input expired'
        : 'authenticated deployment forge input policy or digest is invalid',
    );
  }
  if (!Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)
    || value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_signature_untrusted',
      'authenticated deployment forge-input signature is untrusted',
    );
  }
  let publicDer;
  let publicKey;
  let signature;
  try {
    publicDer = Buffer.from(value.signature.publicKeySpki, 'base64');
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
    signature = Buffer.from(value.signature.value, 'base64');
  } catch {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_signature_invalid',
      'authenticated deployment forge-input signature encoding is invalid',
    );
  }
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || !publicKey.export({ format: 'der', type: 'spki' }).equals(publicDer)
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || signature.toString('base64') !== value.signature.value
    || value.signature.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || !verify(null, signatureBytes(body), publicKey, signature)) {
    throw new AuthenticatedDeploymentForgeInputError(
      'authenticated_deployment_forge_input_signature_invalid',
      'authenticated deployment forge-input signature is invalid',
    );
  }
  return value;
}

export class AuthenticatedDeploymentForgeInputStore {
  constructor(root, {
    maximumRecordBytes = MAX_RECORD_BYTES,
    access = 'initialize',
  } = {}) {
    if (!Number.isSafeInteger(maximumRecordBytes) || maximumRecordBytes < 1
      || maximumRecordBytes > MAX_RECORD_BYTES) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_store_limit_invalid',
        'authenticated deployment forge-store record limit is invalid',
      );
    }
    this.root = resolve(root);
    this.recordsRoot = join(this.root, 'records', 'sha256');
    this.maximumRecordBytes = maximumRecordBytes;
    if (access === 'initialize') {
      ensurePrivateDirectory(this.root);
      ensurePrivateDirectory(join(this.root, 'records'));
      ensurePrivateDirectory(this.recordsRoot);
    } else if (access === 'existing-read-only') {
      assertExistingPrivateDirectory(this.root, 'authenticated deployment forge store');
      assertExistingPrivateDirectory(
        join(this.root, 'records'),
        'authenticated deployment forge-store records directory',
      );
      assertExistingPrivateDirectory(
        this.recordsRoot,
        'authenticated deployment forge-store digest directory',
      );
    } else {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_store_mode_invalid',
        'authenticated deployment forge-store access mode is invalid',
      );
    }
  }

  recordPath(inputId) {
    if (!SHA256_RE.test(inputId ?? '')) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_id_invalid',
        'authenticated deployment forge input ID must be a SHA-256 digest',
      );
    }
    return join(this.recordsRoot, inputId.slice(0, 2), inputId.slice(2));
  }

  async put(envelope, { trustedKeyIds, nowMs = Date.now() } = {}) {
    const checked = validateAuthenticatedDeploymentForgeInput(envelope, {
      trustedKeyIds,
      nowMs,
    });
    const bytes = Buffer.from(productJson(checked), 'utf8');
    if (bytes.length > this.maximumRecordBytes) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_too_large',
        'authenticated deployment forge input exceeds the private record limit',
      );
    }
    const inputId = checked.body.inputId;
    const target = this.recordPath(inputId);
    const shard = dirname(target);
    await mkdir(shard, { recursive: true, mode: 0o700 });
    const shardStat = await lstat(shard);
    if (!shardStat.isDirectory() || shardStat.isSymbolicLink()) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_store_path_invalid',
        'authenticated deployment forge-store shard must be a real directory',
      );
    }
    const verifyExisting = async () => {
      const stat = await lstat(target);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > this.maximumRecordBytes) {
        throw new AuthenticatedDeploymentForgeInputError(
          'authenticated_deployment_forge_input_corrupt',
          'stored authenticated deployment forge input is not a bounded regular file',
        );
      }
      const existing = await readFile(target);
      if (!existing.equals(bytes)) {
        throw new AuthenticatedDeploymentForgeInputError(
          'authenticated_deployment_forge_input_corrupt',
          'stored authenticated deployment forge input differs from its content address',
        );
      }
    };
    try {
      await verifyExisting();
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
      const temporary = join(shard, `.tmp-${randomUUID()}`);
      const handle = await open(temporary, 'wx', 0o600);
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        await link(temporary, target);
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        await verifyExisting();
      } finally {
        await unlink(temporary).catch(() => {});
      }
    }
    const core = {
      schema: 'apc-authenticated-deployment-forge-store-receipt.v1',
      status: 'stored',
      inputId,
      recordBytes: bytes.length,
      signerKeyId: checked.signature.keyId,
      applicationOrigin: checked.body.applicationOrigin,
      artifactSetSha256: checked.body.artifactSetSha256,
      candidateSha256: checked.body.candidateSha256,
      expiresAtMs: checked.body.expiresAtMs,
      targetRequests: 0,
      authority: authorityPolicy(),
    };
    return { ...core, receiptSha256: digestRecord(RECEIPT_DOMAIN, core) };
  }

  async get(inputId, { trustedKeyIds, nowMs = Date.now(), allowExpired = false } = {}) {
    const target = this.recordPath(inputId);
    const shard = dirname(target);
    let stat;
    let bytes;
    try {
      const shardStat = await lstat(shard);
      const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
      if (!shardStat.isDirectory() || shardStat.isSymbolicLink()
        || (shardStat.mode & 0o077) !== 0
        || (currentUid !== null && shardStat.uid !== currentUid)) {
        throw new AuthenticatedDeploymentForgeInputError(
          'authenticated_deployment_forge_store_path_invalid',
          'authenticated deployment forge-store shard must be an owner-private real directory',
        );
      }
      stat = await lstat(target);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > this.maximumRecordBytes
        || (stat.mode & 0o077) !== 0
        || (currentUid !== null && stat.uid !== currentUid)) {
        throw new AuthenticatedDeploymentForgeInputError(
          'authenticated_deployment_forge_input_corrupt',
          'stored authenticated deployment forge input is not a bounded regular file',
        );
      }
      bytes = await readFile(target);
    } catch (error) {
      if (error?.code === 'ENOENT') {
        throw new AuthenticatedDeploymentForgeInputError(
          'authenticated_deployment_forge_input_missing',
          'authenticated deployment forge input is not present in the private store',
        );
      }
      throw error;
    }
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_corrupt',
        'stored authenticated deployment forge input is not JSON',
      );
    }
    const checked = validateAuthenticatedDeploymentForgeInput(parsed, {
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
    if (checked.body.inputId !== inputId) {
      throw new AuthenticatedDeploymentForgeInputError(
        'authenticated_deployment_forge_input_corrupt',
        'stored authenticated deployment forge input is detached from its content address',
      );
    }
    return checked;
  }
}

export const authenticatedDeploymentForgeInputLimits = Object.freeze({
  maximumArtifacts: MAX_ARTIFACTS,
  maximumRecordBytes: MAX_RECORD_BYTES,
  maximumLifetimeMs: MAX_LIFETIME_MS,
});
