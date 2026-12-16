import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { lstat, open, readdir, readFile, rename, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';

import {
  validateApplicationArtifactFact,
} from './application-compiler.mjs';
import { canonicalJson } from './canonical-json.mjs';

const DOMAIN = Buffer.from('APC-PROOF-CAUSAL-ARTIFACT-CAPSULE-V1\0', 'utf8');
const INPUT_DOMAIN = 'APC-PROOF-CAUSAL-ARTIFACT-INPUT-V1\0';
const FACT_COMPILER_VERSION = 'r44g-a-direct-artifact-fact-v1';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const MAX_CAPSULE_BYTES = 8 * 1024 * 1024;
const DEFAULT_LIFETIME_MS = 24 * 60 * 60 * 1_000;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProofCausalArtifactFactError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProofCausalArtifactFactError';
    this.code = code;
  }
}

function canonicalClone(value) {
  return JSON.parse(canonicalJson(value, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: 1_000_000,
  }));
}

function checkedDigest(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_binding_invalid',
      `${field} must be a SHA-256 digest`,
    );
  }
  return value;
}

function checkedHttpUrl(value, field, { allowInlineFragment = false } = {}) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new ProofCausalArtifactFactError('proof_causal_binding_invalid', `${field} is invalid`);
  }
  const inline = allowInlineFragment && /^#uwc-inline-[1-9][0-9]*$/u.test(parsed.hash);
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password
    || (parsed.hash && !inline)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_binding_invalid',
      `${field} must be a plain HTTP(S) compiler input URL`,
    );
  }
  return parsed.href;
}

function checkedArgumentNames(value) {
  if (!Array.isArray(value) || value.length > 1_024
    || value.some(name => typeof name !== 'string' || name.length < 1 || Buffer.byteLength(name, 'utf8') > 512)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_binding_invalid',
      'artifact fact argument names are invalid',
    );
  }
  const normalized = [...new Set(value)].sort();
  if (canonicalJson(normalized) !== canonicalJson(value)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_binding_invalid',
      'artifact fact argument names must be unique and sorted',
    );
  }
  return normalized;
}

function validateArtifactBytes(artifact) {
  if (!artifact || typeof artifact.source !== 'string' || !Buffer.isBuffer(artifact.body)
    || artifact.source !== artifact.body.toString('utf8')
    || artifact.bodySha256 !== sha256(artifact.body)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_current_bytes_invalid',
      'artifact fact input does not match its exact current bytes',
    );
  }
}

export function createProofCausalArtifactInput({
  artifact,
  runtimeBaseUrl,
  argumentNames = [],
  sourceFormalArguments = false,
  tacticCatalogDigest,
} = {}) {
  validateArtifactBytes(artifact);
  if (typeof sourceFormalArguments !== 'boolean') {
    throw new ProofCausalArtifactFactError(
      'proof_causal_binding_invalid',
      'artifact fact source-formal-arguments mode must be boolean',
    );
  }
  const normalizedArgumentNames = checkedArgumentNames(sourceFormalArguments
    ? [] : [...new Set(argumentNames)].sort());
  const core = {
    schema: 'apc-proof-causal-artifact-input.v1',
    factCompilerVersion: FACT_COMPILER_VERSION,
    artifactUrl: checkedHttpUrl(artifact.url, 'artifactUrl', { allowInlineFragment: true }),
    artifactBodySha256: checkedDigest(artifact.bodySha256, 'artifactBodySha256'),
    runtimeBaseUrl: checkedHttpUrl(runtimeBaseUrl, 'runtimeBaseUrl'),
    argumentNames: normalizedArgumentNames,
    ...(sourceFormalArguments ? { sourceFormalArguments: true } : {}),
    tacticCatalogDigest: checkedDigest(tacticCatalogDigest, 'tacticCatalogDigest'),
  };
  return {
    ...core,
    inputDigest: sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`),
  };
}

function validateInput(value) {
  if (!value || value.schema !== 'apc-proof-causal-artifact-input.v1'
    || value.factCompilerVersion !== FACT_COMPILER_VERSION) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_input_invalid',
      'artifact fact input schema is invalid',
    );
  }
  const { inputDigest, ...core } = value;
  checkedHttpUrl(core.artifactUrl, 'artifactUrl', { allowInlineFragment: true });
  checkedHttpUrl(core.runtimeBaseUrl, 'runtimeBaseUrl');
  checkedDigest(core.artifactBodySha256, 'artifactBodySha256');
  checkedDigest(core.tacticCatalogDigest, 'tacticCatalogDigest');
  const argumentNames = checkedArgumentNames(core.argumentNames);
  if (Object.hasOwn(core, 'sourceFormalArguments') && core.sourceFormalArguments !== true) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_input_invalid',
      'artifact fact source-formal-arguments mode is invalid',
    );
  }
  if (core.sourceFormalArguments === true && argumentNames.length !== 0) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_input_invalid',
      'source-formal artifact facts must not retain caller argument names',
    );
  }
  if (inputDigest !== sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_input_invalid',
      'artifact fact input digest is invalid',
    );
  }
  return canonicalClone(value);
}

function containsAuthorityMaterial(value, key = null) {
  const forbidden = new Set([
    'authorization', 'cookie', 'credential', 'privateKey', 'permit', 'executionCapability',
  ]);
  if (forbidden.has(key) && value !== null && value !== false) return true;
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(item => containsAuthorityMaterial(item));
  return Object.entries(value).some(([name, child]) => containsAuthorityMaterial(child, name));
}

function validateFact(value, input) {
  const artifact = {
    url: input.artifactUrl,
    bodySha256: input.artifactBodySha256,
  };
  let checked;
  try {
    checked = validateApplicationArtifactFact(value, {
      artifact,
      runtimeBaseUrl: input.runtimeBaseUrl,
      argumentNames: input.argumentNames,
      ...(input.sourceFormalArguments ? { sourceFormalArguments: true } : {}),
    });
  } catch {
    throw new ProofCausalArtifactFactError(
      'proof_causal_fact_invalid',
      'artifact fact did not match its signed input',
    );
  }
  if (containsAuthorityMaterial(checked)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_fact_authority_forbidden',
      'artifact fact contains private or execution authority material',
    );
  }
  return checked;
}

function signingBytes(body) {
  return Buffer.concat([DOMAIN, Buffer.from(canonicalJson(body, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: 1_000_000,
  }), 'utf8')]);
}

export function signProofCausalArtifactCapsule({
  input,
  fact,
  signer,
  createdMs = Date.now(),
  lifetimeMs = DEFAULT_LIFETIME_MS,
} = {}) {
  if (!signer?.privateKey || !signer?.publicKey || !KEY_ID.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !Number.isInteger(signer.generation) || signer.generation < 1) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_signer_invalid',
      'artifact fact signer is invalid',
    );
  }
  if (!Number.isInteger(createdMs) || createdMs < 0 || !Number.isInteger(lifetimeMs)
    || lifetimeMs < 1_000 || lifetimeMs > 7 * 24 * 60 * 60 * 1_000) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_lifetime_invalid',
      'artifact fact lifetime is invalid',
    );
  }
  const checkedInput = validateInput(input);
  const checkedFact = validateFact(fact, checkedInput);
  const body = {
    schema: 'apc-proof-causal-artifact-capsule-body.v1',
    input: checkedInput,
    fact: checkedFact,
    factDigest: sha256(canonicalJson(checkedFact, {
      maxBytes: MAX_CAPSULE_BYTES,
      maxNodes: 1_000_000,
    })),
    createdMs,
    expiresMs: createdMs + lifetimeMs,
    signerGeneration: signer.generation,
    authority: false,
    dispatchAuthority: false,
    executionCapability: null,
  };
  const bytes = signingBytes(body);
  return {
    schema: 'apc-proof-causal-artifact-capsule.v1',
    capsuleId: `apc_fact_sha256:${sha256(bytes)}`,
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: signer.keyId,
      publicKeySpki: signer.publicKeySpki,
      value: sign(null, bytes, signer.privateKey).toString('base64'),
    },
  };
}

export function verifyProofCausalArtifactCapsule(envelope, {
  expectedInput,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  if (!envelope || envelope.schema !== 'apc-proof-causal-artifact-capsule.v1'
    || envelope.body?.schema !== 'apc-proof-causal-artifact-capsule-body.v1'
    || envelope.signature?.algorithm !== 'Ed25519'
    || !KEY_ID.test(envelope.signature?.keyId ?? '')
    || !Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(envelope.signature.keyId)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_envelope_invalid',
      'artifact fact envelope or trust is invalid',
    );
  }
  const activeInput = validateInput(expectedInput);
  const storedInput = validateInput(envelope.body.input);
  if (canonicalJson(activeInput) !== canonicalJson(storedInput)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_input_drift',
      'artifact fact input binding changed',
    );
  }
  const fact = validateFact(envelope.body.fact, activeInput);
  if (envelope.body.factDigest !== sha256(canonicalJson(fact, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: 1_000_000,
  })) || !Number.isInteger(envelope.body.createdMs) || !Number.isInteger(envelope.body.expiresMs)
    || !Number.isInteger(nowMs) || nowMs < envelope.body.createdMs || nowMs > envelope.body.expiresMs
    || envelope.body.expiresMs <= envelope.body.createdMs
    || envelope.body.authority !== false || envelope.body.dispatchAuthority !== false
    || envelope.body.executionCapability !== null) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_capsule_stale',
      'artifact fact capsule is stale or authoritative',
    );
  }
  const bytes = signingBytes(envelope.body);
  if (envelope.capsuleId !== `apc_fact_sha256:${sha256(bytes)}`) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_identity_invalid',
      'artifact fact capsule identity is invalid',
    );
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
    throw new ProofCausalArtifactFactError(
      'proof_causal_signature_invalid',
      'artifact fact signature encoding is invalid',
    );
  }
  const keyId = `uwc-ed25519:${sha256(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32)}`;
  if (keyId !== envelope.signature.keyId || !verify(null, bytes, publicKey, signature)) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_signature_invalid',
      'artifact fact signature did not verify',
    );
  }
  return canonicalClone(envelope.body);
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new ProofCausalArtifactFactError(
      'proof_causal_store_invalid',
      'artifact fact store must be a real directory',
    );
  }
  chmodSync(path, 0o700);
}

export class ProofCausalArtifactFactStore {
  constructor(root, { maximumCapsules = 512 } = {}) {
    if (!Number.isInteger(maximumCapsules) || maximumCapsules < 1 || maximumCapsules > 8_192) {
      throw new ProofCausalArtifactFactError(
        'proof_causal_store_limit_invalid',
        'artifact fact retention limit is invalid',
      );
    }
    this.root = resolve(root);
    this.capsulesRoot = join(this.root, 'fact-capsules');
    this.maximumCapsules = maximumCapsules;
    ensurePrivateDirectory(this.root);
    ensurePrivateDirectory(this.capsulesRoot);
  }

  pathFor(inputDigest) {
    return join(this.capsulesRoot, `${checkedDigest(inputDigest, 'inputDigest')}.json`);
  }

  async load(inputDigest) {
    const path = this.pathFor(inputDigest);
    try {
      const stat = await lstat(path);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 2 || stat.size > MAX_CAPSULE_BYTES) {
        throw new ProofCausalArtifactFactError(
          'proof_causal_store_invalid',
          'artifact fact capsule file is invalid',
        );
      }
      return JSON.parse(await readFile(path, 'utf8'));
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      if (error instanceof ProofCausalArtifactFactError) throw error;
      throw new ProofCausalArtifactFactError(
        'proof_causal_store_invalid',
        'artifact fact capsule could not be read',
      );
    }
  }

  async save(inputDigest, capsule) {
    const target = this.pathFor(inputDigest);
    const serialized = `${canonicalJson(capsule, {
      maxBytes: MAX_CAPSULE_BYTES,
      maxNodes: 1_000_000,
    })}\n`;
    const temporary = join(this.capsulesRoot, `.${inputDigest}.${process.pid}.${Date.now()}.tmp`);
    const handle = await open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(serialized, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await rename(temporary, target);
      chmodSync(target, 0o600);
    } finally {
      await unlink(temporary).catch(() => {});
    }
    await this.#retainBounded();
    return target;
  }

  async quarantine(inputDigest) {
    const target = this.pathFor(inputDigest);
    const quarantine = join(
      this.capsulesRoot,
      `.${inputDigest}.${process.pid}.${Date.now()}.quarantine`,
    );
    try {
      await rename(target, quarantine);
      chmodSync(quarantine, 0o600);
      return quarantine;
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      throw new ProofCausalArtifactFactError(
        'proof_causal_store_invalid',
        'invalid artifact fact capsule could not be quarantined',
      );
    }
  }

  async #retainBounded() {
    const entries = [];
    for (const name of await readdir(this.capsulesRoot)) {
      if (!/^[a-f0-9]{64}\.json$/u.test(name)) continue;
      const path = join(this.capsulesRoot, name);
      const stat = await lstat(path);
      if (stat.isFile() && !stat.isSymbolicLink()) entries.push({ path, mtimeMs: stat.mtimeMs });
    }
    entries.sort((left, right) => right.mtimeMs - left.mtimeMs || left.path.localeCompare(right.path));
    for (const entry of entries.slice(this.maximumCapsules)) await unlink(entry.path);
  }
}

export class ProofCausalArtifactFactCache {
  constructor({
    root,
    signer,
    tacticCatalogDigest,
    nowMs = Date.now(),
    maximumCapsules = 512,
  } = {}) {
    if (!signer || !Number.isInteger(nowMs) || nowMs < 0) {
      throw new ProofCausalArtifactFactError(
        'proof_causal_cache_configuration_invalid',
        'artifact fact cache requires a signer and current time',
      );
    }
    this.store = new ProofCausalArtifactFactStore(root, { maximumCapsules });
    this.signer = signer;
    this.tacticCatalogDigest = checkedDigest(tacticCatalogDigest, 'tacticCatalogDigest');
    this.nowMs = nowMs;
    this.requests = 0;
    this.hits = 0;
    this.misses = 0;
    this.recomputed = 0;
    this.quarantined = 0;
    this.storageRefusals = 0;
    this.writes = 0;
    this.nodes = [];
  }

  async resolve({
    artifact,
    runtimeBaseUrl,
    argumentNames = [],
    sourceFormalArguments = false,
    compile,
    storageAllowed = true,
    storageReasonCode = null,
  } = {}) {
    if (typeof compile !== 'function') {
      throw new ProofCausalArtifactFactError(
        'proof_causal_compiler_invalid',
        'artifact fact cache requires the current fact compiler',
      );
    }
    this.requests += 1;
    const input = createProofCausalArtifactInput({
      artifact,
      runtimeBaseUrl,
      argumentNames,
      sourceFormalArguments,
      tacticCatalogDigest: this.tacticCatalogDigest,
    });
    let fact = null;
    let status = 'recomputed';
    let refusalCode = null;
    if (storageAllowed) {
      let cached = null;
      try {
        cached = await this.store.load(input.inputDigest);
        if (cached) {
          fact = verifyProofCausalArtifactCapsule(cached, {
            expectedInput: input,
            trustedKeyIds: [this.signer.keyId],
            nowMs: this.nowMs,
          }).fact;
          this.hits += 1;
          status = 'reused';
        } else {
          this.misses += 1;
        }
      } catch (error) {
        if (!(error instanceof ProofCausalArtifactFactError)) throw error;
        refusalCode = error.code;
        await this.store.quarantine(input.inputDigest);
        this.quarantined += 1;
        this.misses += 1;
      }
    } else {
      this.storageRefusals += 1;
      refusalCode = storageReasonCode ?? 'publisher_storage_refused';
    }
    if (!fact) {
      fact = validateFact(await compile({
        artifact,
        runtimeBaseUrl,
        argumentNames: input.argumentNames,
        ...(input.sourceFormalArguments ? { sourceFormalArguments: true } : {}),
      }), input);
      this.recomputed += 1;
      if (storageAllowed) {
        const capsule = signProofCausalArtifactCapsule({
          input,
          fact,
          signer: this.signer,
          createdMs: this.nowMs,
        });
        await this.store.save(input.inputDigest, capsule);
        this.writes += 1;
      }
    }
    this.nodes.push({
      inputDigest: input.inputDigest,
      artifactUrl: input.artifactUrl,
      artifactBodySha256: input.artifactBodySha256,
      status,
      refusalCode,
      moduleDependencies: fact.dependencies.moduleImports.map(item => item.url),
      sourceMapDependency: fact.dependencies.sourceMap?.url ?? null,
      directInfluence: fact.influence.directExtraction,
    });
    return fact;
  }

  metrics() {
    return canonicalClone({
      schema: 'apc-proof-causal-artifact-fact-metrics.v1',
      slice: 'direct_artifact_facts',
      requests: this.requests,
      hits: this.hits,
      misses: this.misses,
      recomputed: this.recomputed,
      quarantined: this.quarantined,
      storageRefusals: this.storageRefusals,
      capsulesWritten: this.writes,
      nodes: this.nodes,
      sourceMapFactsReused: false,
      clientFlowFactsReused: false,
      descriptionFactsReused: false,
      globalReconciliationReused: false,
      rankingReused: false,
      transitionFactsReused: false,
      responseVerificationFactsReused: false,
      materializationFactsReused: false,
      planningAuthorityReused: false,
      executionCapabilityReused: false,
      executionPermitReused: false,
      credentialMaterialExposed: false,
      mutationAuthority: false,
      dispatchAuthority: false,
      browserUsed: false,
      domUsed: false,
      targetCodeExecuted: false,
    });
  }
}

export const proofCausalArtifactFactVersion = () => FACT_COMPILER_VERSION;
