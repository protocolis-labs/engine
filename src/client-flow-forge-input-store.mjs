import {
  createHash,
  createPublicKey,
  randomUUID,
  sign,
  verify,
} from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
} from 'node:fs';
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
import { validateClosedClientFlowResult } from './client-flow-proof.mjs';
import {
  replayClientFlowAdapterCandidate,
  validateClientFlowAdapterCandidate,
  validateClientFlowAdapterPromotionProposal,
} from './client-flow-adapter-forge.mjs';
import {
  validateClientFlowProofReachedSeed,
  verifyClientFlowProofReachedSeedSource,
} from './client-flow-proof-reached-seed.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const SIGNING_DOMAIN = Buffer.from('APC-CLIENT-FLOW-FORGE-INPUT-SIGNATURE-V1\0', 'utf8');
const RECORD_DOMAIN = 'APC-CLIENT-FLOW-FORGE-INPUT-V1';
const RECEIPT_DOMAIN = 'APC-CLIENT-FLOW-FORGE-INPUT-RECEIPT-V1';
const MAX_ARTIFACTS = 24;
const MAX_RECORD_BYTES = 128 * 1024 * 1024;
const MAX_LIFETIME_MS = 7 * 24 * 60 * 60 * 1_000;
const DEFAULT_LIFETIME_MS = 24 * 60 * 60 * 1_000;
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

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || productJson(Object.keys(value).sort()) !== productJson([...expected].sort())) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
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
  };
}

function canonicalOrigin(value) {
  let target;
  try {
    target = new URL(value);
  } catch {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      'forge input application origin is invalid',
    );
  }
  const numericLoopback = target.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(target.hostname);
  if ((target.protocol !== 'https:' && !numericLoopback) || target.origin !== value
    || target.username || target.password || target.pathname !== '/' || target.search || target.hash) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      'forge input requires one canonical HTTPS or numeric-loopback origin',
    );
  }
  return target.origin;
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_signer_invalid',
      'forge input signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (signer.keyId !== expectedKeyId || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_signer_invalid',
      'forge input signer identity is stale',
    );
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function normalizedArtifacts(artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length < 1 || artifacts.length > MAX_ARTIFACTS) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      'forge input artifact set is invalid',
    );
  }
  const result = artifacts.map(artifact => {
    if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string'
      || !SHA256_RE.test(artifact.bodySha256 ?? '')) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_invalid',
        'forge input artifact is invalid',
      );
    }
    let url;
    try {
      url = new URL(artifact.url).href;
    } catch {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_invalid',
        'forge input artifact URL is invalid',
      );
    }
    if (url !== artifact.url || sha256(Buffer.from(artifact.source, 'utf8')) !== artifact.bodySha256) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_invalid',
        'forge input artifact source is stale',
      );
    }
    return {
      url,
      source: artifact.source,
      bodySha256: artifact.bodySha256,
      sourceMap: artifact.sourceMap ?? null,
    };
  }).sort((left, right) => left.url.localeCompare(right.url));
  if (new Set(result.map(item => item.url)).size !== result.length) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      'forge input artifact URLs must be unique',
    );
  }
  return result;
}

function validateStorageDisposition(value) {
  exactKeys(value, [
    'credentialAccess', 'publisherNoStore', 'publisherVaryStar', 'reasonCode',
    'schema', 'sourceClass', 'storageAllowed',
  ], 'forge input storage disposition');
  if (value.schema !== 'apc-client-flow-forge-storage-disposition.v1'
    || value.sourceClass !== 'public_cold_application_compiler'
    || value.storageAllowed !== true || value.reasonCode !== null
    || value.credentialAccess !== false || value.publisherNoStore !== false
    || value.publisherVaryStar !== false) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_storage_refused',
      value?.reasonCode ?? 'forge input storage policy refused this compiler transcript',
    );
  }
  return clone(value);
}

function validatePayload(payload) {
  exactKeys(payload, ['artifacts', 'candidate', 'proposal', 'result', 'seed'],
    'forge input payload');
  const artifacts = normalizedArtifacts(payload.artifacts);
  let result;
  let seed;
  let candidate;
  let proposal;
  try {
    result = validateClosedClientFlowResult(payload.result);
    seed = validateClientFlowProofReachedSeed(payload.seed);
    candidate = validateClientFlowAdapterCandidate(payload.candidate);
    proposal = validateClientFlowAdapterPromotionProposal(payload.proposal);
  } catch (error) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      `forge input compiler product is invalid: ${error.message}`,
    );
  }
  const sourceVerification = verifyClientFlowProofReachedSeedSource({ seed, artifacts, result });
  const replay = replayClientFlowAdapterCandidate({ candidate, artifacts, result, seed });
  if (sourceVerification.status !== 'verified' || sourceVerification.promotionEligible !== true
    || replay.status !== 'green' || replay.fullColdOracleEquivalent !== true
    || replay.targetRequests !== 0 || replay.authority !== false
    || proposal.candidateSha256 !== candidate.candidateSha256
    || proposal.adapterSha256 !== candidate.adapterSha256) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_replay_failed',
      'forge input no longer reproduces its strict source and full-cold candidate',
    );
  }
  return { artifacts, result, seed, candidate, proposal };
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_store_path_invalid',
      'forge input store path must be a real directory',
    );
  }
  chmodSync(path, 0o700);
}

export class ClientFlowForgeInputStoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowForgeInputStoreError';
    this.code = code;
  }
}

export function compileClientFlowForgeInput({
  applicationOrigin,
  artifacts,
  result,
  seed,
  candidate,
  proposal,
  storageDisposition,
  signer,
  createdAtMs = Date.now(),
  expiresAtMs = createdAtMs + DEFAULT_LIFETIME_MS,
} = {}) {
  const checked = checkedSigner(signer);
  const disposition = validateStorageDisposition(storageDisposition);
  const payload = validatePayload({ artifacts, result, seed, candidate, proposal });
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > MAX_LIFETIME_MS) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_lifetime_invalid',
      'forge input lifetime is invalid',
    );
  }
  const core = {
    schema: 'apc-client-flow-forge-input.v1',
    status: 'strict_cold_input_sealed',
    applicationOrigin: canonicalOrigin(applicationOrigin),
    createdAtMs,
    expiresAtMs,
    storageDisposition: disposition,
    artifactSetSha256: payload.candidate.source.artifactSetSha256,
    candidateSha256: payload.candidate.candidateSha256,
    proposalSha256: payload.proposal.proposalSha256,
    payload,
    rawSourceIncluded: true,
    credentialValuesIncluded: false,
    targetRequests: 0,
    authority: authorityPolicy(),
  };
  const body = { ...core, inputId: digestRecord(RECORD_DOMAIN, core) };
  const envelope = {
    schema: 'apc-client-flow-forge-input-envelope.v1',
    payloadType: 'application/vnd.apc.client-flow-forge-input.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytes(body), checked.privateKey).toString('base64'),
    },
  };
  return validateClientFlowForgeInput(envelope, {
    trustedKeyIds: [checked.keyId],
    nowMs: createdAtMs,
  });
}

export function validateClientFlowForgeInput(envelope, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  let value;
  try {
    value = clone(envelope);
  } catch (error) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_invalid',
      `forge input is not bounded canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'], 'forge input envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'forge input signature');
  const body = value.body;
  exactKeys(body, [
    'applicationOrigin', 'artifactSetSha256', 'authority', 'candidateSha256',
    'createdAtMs', 'credentialValuesIncluded', 'expiresAtMs', 'inputId', 'payload',
    'proposalSha256', 'rawSourceIncluded', 'schema', 'status', 'storageDisposition',
    'targetRequests',
  ], 'forge input');
  exactKeys(body.authority, [
    'capabilityAuthority', 'dispatchAuthority', 'promotionAuthority',
    'warmInstallationAuthority',
  ], 'forge input authority');
  const disposition = validateStorageDisposition(body.storageDisposition);
  const payload = validatePayload(body.payload);
  const core = { ...body };
  delete core.inputId;
  if (value.schema !== 'apc-client-flow-forge-input-envelope.v1'
    || value.payloadType !== 'application/vnd.apc.client-flow-forge-input.v1+json'
    || body.schema !== 'apc-client-flow-forge-input.v1'
    || body.status !== 'strict_cold_input_sealed'
    || canonicalOrigin(body.applicationOrigin) !== body.applicationOrigin
    || !Number.isSafeInteger(body.createdAtMs) || body.createdAtMs < 0
    || !Number.isSafeInteger(body.expiresAtMs) || body.expiresAtMs <= body.createdAtMs
    || body.expiresAtMs - body.createdAtMs > MAX_LIFETIME_MS
    || !Number.isSafeInteger(nowMs) || nowMs < 0
    || nowMs < body.createdAtMs
    || !allowExpired && nowMs > body.expiresAtMs
    || !SHA256_RE.test(body.inputId ?? '') || body.inputId !== digestRecord(RECORD_DOMAIN, core)
    || body.artifactSetSha256 !== payload.candidate.source.artifactSetSha256
    || body.candidateSha256 !== payload.candidate.candidateSha256
    || body.proposalSha256 !== payload.proposal.proposalSha256
    || body.rawSourceIncluded !== true || body.credentialValuesIncluded !== false
    || body.targetRequests !== 0
    || productJson(body.authority) !== productJson(authorityPolicy())
    || productJson(disposition) !== productJson(body.storageDisposition)) {
    throw new ClientFlowForgeInputStoreError(
      !allowExpired && nowMs > body.expiresAtMs
        ? 'client_flow_forge_input_expired' : 'client_flow_forge_input_invalid',
      !allowExpired && nowMs > body.expiresAtMs
        ? 'forge input has expired' : 'forge input policy or digest is invalid',
    );
  }
  if (value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')
    || !Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_signature_untrusted',
      'forge input signature is untrusted',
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
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_signature_invalid',
      'forge input signature encoding is invalid',
    );
  }
  const expectedKeyId = `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`;
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || signature.toString('base64') !== value.signature.value
    || value.signature.keyId !== expectedKeyId
    || !verify(null, signatureBytes(body), publicKey, signature)) {
    throw new ClientFlowForgeInputStoreError(
      'client_flow_forge_input_signature_invalid',
      'forge input signature is invalid',
    );
  }
  return value;
}

export class ClientFlowForgeInputStore {
  constructor(root, { maximumRecordBytes = MAX_RECORD_BYTES } = {}) {
    if (!Number.isSafeInteger(maximumRecordBytes) || maximumRecordBytes < 1
      || maximumRecordBytes > MAX_RECORD_BYTES) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_store_limit_invalid',
        'forge input record byte limit is invalid',
      );
    }
    this.root = resolve(root);
    this.recordsRoot = join(this.root, 'records', 'sha256');
    this.maximumRecordBytes = maximumRecordBytes;
    ensurePrivateDirectory(this.root);
    ensurePrivateDirectory(join(this.root, 'records'));
    ensurePrivateDirectory(this.recordsRoot);
  }

  recordPath(inputId) {
    if (!SHA256_RE.test(inputId ?? '')) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_id_invalid',
        'forge input ID must be a SHA-256 digest',
      );
    }
    return join(this.recordsRoot, inputId.slice(0, 2), inputId.slice(2));
  }

  async put(envelope, { trustedKeyIds, nowMs = Date.now() } = {}) {
    const checked = validateClientFlowForgeInput(envelope, { trustedKeyIds, nowMs });
    const bytes = Buffer.from(productJson(checked), 'utf8');
    if (bytes.length > this.maximumRecordBytes) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_too_large',
        'forge input exceeds the private record byte limit',
      );
    }
    const inputId = checked.body.inputId;
    const target = this.recordPath(inputId);
    const shard = dirname(target);
    await mkdir(shard, { recursive: true, mode: 0o700 });
    const shardStat = await lstat(shard);
    if (!shardStat.isDirectory() || shardStat.isSymbolicLink()) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_store_path_invalid',
        'forge input shard must be a real directory',
      );
    }
    const verifyExisting = async () => {
      const stat = await lstat(target);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > this.maximumRecordBytes) {
        throw new ClientFlowForgeInputStoreError(
          'client_flow_forge_input_corrupt',
          'stored forge input is not a bounded regular file',
        );
      }
      const existing = await readFile(target);
      if (!existing.equals(bytes)) {
        throw new ClientFlowForgeInputStoreError(
          'client_flow_forge_input_corrupt',
          'stored forge input differs from its content address',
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
      schema: 'apc-client-flow-forge-input-store-receipt.v1',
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
    let stat;
    let bytes;
    try {
      stat = await lstat(target);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > this.maximumRecordBytes) {
        throw new ClientFlowForgeInputStoreError(
          'client_flow_forge_input_corrupt',
          'stored forge input is not a bounded regular file',
        );
      }
      bytes = await readFile(target);
    } catch (error) {
      if (error?.code === 'ENOENT') {
        throw new ClientFlowForgeInputStoreError(
          'client_flow_forge_input_missing',
          'forge input is not present in the private store',
        );
      }
      throw error;
    }
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_corrupt',
        'stored forge input is not JSON',
      );
    }
    const checked = validateClientFlowForgeInput(parsed, {
      trustedKeyIds,
      nowMs,
      allowExpired,
    });
    if (checked.body.inputId !== inputId) {
      throw new ClientFlowForgeInputStoreError(
        'client_flow_forge_input_corrupt',
        'stored forge input is detached from its content address',
      );
    }
    return checked;
  }
}

export const clientFlowForgeInputStoreLimits = Object.freeze({
  maximumArtifacts: MAX_ARTIFACTS,
  maximumRecordBytes: MAX_RECORD_BYTES,
  maximumLifetimeMs: MAX_LIFETIME_MS,
  defaultLifetimeMs: DEFAULT_LIFETIME_MS,
});
