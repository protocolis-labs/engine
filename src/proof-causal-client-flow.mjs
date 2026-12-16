import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { lstat, open, readdir, readFile, rename, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileClosedClientFlowModuleSummary,
  createClientFlowQueryRoot,
  rebindClosedClientFlowPositiveResult,
  validateClosedClientFlowModuleSummary,
  validateClosedClientFlowResult,
} from './client-flow-proof.mjs';

const DOMAIN = Buffer.from('APC-PROOF-CAUSAL-CLIENT-FLOW-CAPSULE-V1\0', 'utf8');
const INPUT_DOMAIN = 'APC-PROOF-CAUSAL-CLIENT-FLOW-INPUT-V1\0';
const COMPILER_VERSION = 'r44g-e-dependency-sensitive-positive-query-v1';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const MAX_CAPSULE_BYTES = 64 * 1024 * 1024;
const MAX_CAPSULE_NODES = 2_000_000;
const DEFAULT_LIFETIME_MS = 24 * 60 * 60 * 1_000;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ProofCausalClientFlowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProofCausalClientFlowError';
    this.code = code;
  }
}

function canonicalClone(value) {
  return JSON.parse(canonicalJson(value, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: MAX_CAPSULE_NODES,
  }));
}

function checkedDigest(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new ProofCausalClientFlowError('proof_causal_client_flow_binding_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function checkedHttpUrl(value, field, { allowInlineFragment = false } = {}) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new ProofCausalClientFlowError('proof_causal_client_flow_binding_invalid', `${field} is invalid`);
  }
  const inline = allowInlineFragment && /^#uwc-inline-[1-9][0-9]*$/u.test(parsed.hash);
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password
    || (parsed.hash && !inline)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_binding_invalid',
      `${field} must be a plain HTTP(S) compiler input URL`,
    );
  }
  return parsed.href;
}

function checkedArgumentNames(value) {
  if (!Array.isArray(value) || value.length > 1_024
    || value.some(name => typeof name !== 'string' || name.length < 1 || Buffer.byteLength(name, 'utf8') > 512)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_binding_invalid',
      'client-flow argument names are invalid',
    );
  }
  const normalized = [...new Set(value)].sort();
  if (canonicalJson(value) !== canonicalJson(normalized)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_binding_invalid',
      'client-flow argument names must be unique and sorted',
    );
  }
  return normalized;
}

function artifactRoot(artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length < 1 || artifacts.length > 24) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_binding_invalid',
      'client-flow artifact root is invalid',
    );
  }
  const values = artifacts.map(artifact => {
    if (!artifact || typeof artifact.source !== 'string' || !Buffer.isBuffer(artifact.body)
      || artifact.source !== artifact.body.toString('utf8')
      || artifact.bodySha256 !== sha256(artifact.body)) {
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_current_bytes_invalid',
        'client-flow input does not match exact current artifact bytes',
      );
    }
    return {
      url: checkedHttpUrl(artifact.url, 'artifact.url', { allowInlineFragment: true }),
      bodySha256: checkedDigest(artifact.bodySha256, 'artifact.bodySha256'),
    };
  }).sort((left, right) => left.url.localeCompare(right.url));
  if (new Set(values.map(value => value.url)).size !== values.length) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_binding_invalid',
      'client-flow artifact URLs must be unique',
    );
  }
  return values;
}

export function createProofCausalClientFlowInput({
  artifacts,
  operations,
  runtimeBaseUrl,
  argumentNames = [],
  tacticCatalogDigest,
} = {}) {
  const core = {
    schema: 'apc-proof-causal-client-flow-input.v1',
    compilerVersion: COMPILER_VERSION,
    artifacts: artifactRoot(artifacts),
    operationSetSha256: checkedDigest(
      sha256(canonicalJson(operations, { maxBytes: 32 * 1024 * 1024, maxNodes: 1_000_000 })),
      'operationSetSha256',
    ),
    runtimeBaseUrl: checkedHttpUrl(runtimeBaseUrl, 'runtimeBaseUrl'),
    argumentNames: checkedArgumentNames([...new Set(argumentNames)].sort()),
    tacticCatalogDigest: checkedDigest(tacticCatalogDigest, 'tacticCatalogDigest'),
  };
  return {
    ...core,
    inputDigest: sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`),
  };
}

function validateInput(value) {
  if (!value || value.schema !== 'apc-proof-causal-client-flow-input.v1'
    || value.compilerVersion !== COMPILER_VERSION || !Array.isArray(value.artifacts)
    || value.artifacts.length < 1 || value.artifacts.length > 24) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_input_invalid',
      'client-flow input schema is invalid',
    );
  }
  const { inputDigest, ...core } = value;
  const normalizedArtifacts = value.artifacts.map(artifact => ({
    url: checkedHttpUrl(artifact.url, 'artifact.url', { allowInlineFragment: true }),
    bodySha256: checkedDigest(artifact.bodySha256, 'artifact.bodySha256'),
  })).sort((left, right) => left.url.localeCompare(right.url));
  if (canonicalJson(normalizedArtifacts) !== canonicalJson(value.artifacts)
    || new Set(normalizedArtifacts.map(artifact => artifact.url)).size !== normalizedArtifacts.length) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_input_invalid',
      'client-flow artifact root is not canonical',
    );
  }
  checkedDigest(core.operationSetSha256, 'operationSetSha256');
  checkedDigest(core.tacticCatalogDigest, 'tacticCatalogDigest');
  checkedHttpUrl(core.runtimeBaseUrl, 'runtimeBaseUrl');
  checkedArgumentNames(core.argumentNames);
  if (inputDigest !== sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_input_invalid',
      'client-flow input digest is invalid',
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

function validateResult(value, input = null) {
  let result;
  try {
    result = validateClosedClientFlowResult(value);
  } catch {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_result_invalid',
      'client-flow result is invalid',
    );
  }
  if (containsAuthorityMaterial(result)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_authority_forbidden',
      'client-flow result contains private or execution authority material',
    );
  }
  if (input && result.report.moduleSummaries !== undefined) {
    const actual = result.report.moduleSummaries.map(summary => ({
      artifactUrl: summary.artifactUrl,
      artifactBodySha256: summary.artifactBodySha256,
    }));
    const expected = input.artifacts.map(artifact => ({
      artifactUrl: artifact.url,
      artifactBodySha256: artifact.bodySha256,
    }));
    if (canonicalJson(actual) !== canonicalJson(expected)) {
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_module_binding_invalid',
        'client-flow module summaries do not match the signed artifact root',
      );
    }
  }
  return result;
}

function signingBytes(body) {
  return Buffer.concat([DOMAIN, Buffer.from(canonicalJson(body, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: MAX_CAPSULE_NODES,
  }), 'utf8')]);
}

export function signProofCausalClientFlowCapsule({
  input,
  result,
  signer,
  createdMs = Date.now(),
  lifetimeMs = DEFAULT_LIFETIME_MS,
} = {}) {
  if (!signer?.privateKey || !signer?.publicKey || !KEY_ID.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !Number.isInteger(signer.generation) || signer.generation < 1) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_signer_invalid',
      'client-flow signer is invalid',
    );
  }
  if (!Number.isInteger(createdMs) || createdMs < 0 || !Number.isInteger(lifetimeMs)
    || lifetimeMs < 1_000 || lifetimeMs > 7 * 24 * 60 * 60 * 1_000) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_lifetime_invalid',
      'client-flow capsule lifetime is invalid',
    );
  }
  const checkedInput = validateInput(input);
  const checkedResult = validateResult(result, checkedInput);
  const body = {
    schema: 'apc-proof-causal-client-flow-capsule-body.v1',
    input: checkedInput,
    result: checkedResult,
    resultDigest: sha256(canonicalJson(checkedResult, {
      maxBytes: MAX_CAPSULE_BYTES,
      maxNodes: MAX_CAPSULE_NODES,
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
    schema: 'apc-proof-causal-client-flow-capsule.v1',
    capsuleId: `apc_client_flow_sha256:${sha256(bytes)}`,
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: signer.keyId,
      publicKeySpki: signer.publicKeySpki,
      value: sign(null, bytes, signer.privateKey).toString('base64'),
    },
  };
}

export function verifyProofCausalClientFlowCapsule(envelope, {
  expectedInput,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  if (!envelope || envelope.schema !== 'apc-proof-causal-client-flow-capsule.v1'
    || envelope.body?.schema !== 'apc-proof-causal-client-flow-capsule-body.v1'
    || envelope.signature?.algorithm !== 'Ed25519'
    || !KEY_ID.test(envelope.signature?.keyId ?? '')
    || !Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(envelope.signature.keyId)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_envelope_invalid',
      'client-flow envelope or trust is invalid',
    );
  }
  const activeInput = validateInput(expectedInput);
  const storedInput = validateInput(envelope.body.input);
  if (canonicalJson(activeInput) !== canonicalJson(storedInput)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_input_drift',
      'client-flow input binding changed',
    );
  }
  const result = validateResult(envelope.body.result, storedInput);
  if (envelope.body.resultDigest !== sha256(canonicalJson(result, {
    maxBytes: MAX_CAPSULE_BYTES,
    maxNodes: MAX_CAPSULE_NODES,
  })) || !Number.isInteger(envelope.body.createdMs) || !Number.isInteger(envelope.body.expiresMs)
    || !Number.isInteger(nowMs) || nowMs < envelope.body.createdMs || nowMs > envelope.body.expiresMs
    || envelope.body.expiresMs <= envelope.body.createdMs || envelope.body.authority !== false
    || envelope.body.dispatchAuthority !== false || envelope.body.executionCapability !== null) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_capsule_stale',
      'client-flow capsule is stale or authoritative',
    );
  }
  const bytes = signingBytes(envelope.body);
  if (envelope.capsuleId !== `apc_client_flow_sha256:${sha256(bytes)}`) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_identity_invalid',
      'client-flow capsule identity is invalid',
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
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_signature_invalid',
      'client-flow signature encoding is invalid',
    );
  }
  const keyId = `uwc-ed25519:${sha256(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32)}`;
  if (keyId !== envelope.signature.keyId || !verify(null, bytes, publicKey, signature)) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_signature_invalid',
      'client-flow signature did not verify',
    );
  }
  return canonicalClone(envelope.body);
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new ProofCausalClientFlowError(
      'proof_causal_client_flow_store_invalid',
      'client-flow store must be a real directory',
    );
  }
  chmodSync(path, 0o700);
}

class ProofCausalClientFlowStore {
  constructor(root, { maximumCapsules = 64 } = {}) {
    if (!Number.isInteger(maximumCapsules) || maximumCapsules < 1 || maximumCapsules > 1_024) {
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_store_limit_invalid',
        'client-flow retention limit is invalid',
      );
    }
    this.root = resolve(root);
    this.capsulesRoot = join(this.root, 'client-flow-capsules');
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
        throw new ProofCausalClientFlowError(
          'proof_causal_client_flow_store_invalid',
          'client-flow capsule file is invalid',
        );
      }
      return JSON.parse(await readFile(path, 'utf8'));
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      if (error instanceof ProofCausalClientFlowError) throw error;
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_store_invalid',
        'client-flow capsule could not be read',
      );
    }
  }

  async newest() {
    const entries = [];
    for (const name of await readdir(this.capsulesRoot)) {
      const match = /^([a-f0-9]{64})\.json$/u.exec(name);
      if (!match) continue;
      const path = join(this.capsulesRoot, name);
      const stat = await lstat(path);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 2 || stat.size > MAX_CAPSULE_BYTES) continue;
      entries.push({ inputDigest: match[1], mtimeMs: stat.mtimeMs });
    }
    entries.sort((left, right) => right.mtimeMs - left.mtimeMs
      || left.inputDigest.localeCompare(right.inputDigest));
    return entries;
  }

  async save(inputDigest, capsule) {
    const target = this.pathFor(inputDigest);
    const serialized = `${canonicalJson(capsule, {
      maxBytes: MAX_CAPSULE_BYTES,
      maxNodes: MAX_CAPSULE_NODES,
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

  async quarantine(inputDigest) {
    const target = this.pathFor(inputDigest);
    const quarantine = join(this.capsulesRoot, `.${inputDigest}.${process.pid}.${Date.now()}.quarantine`);
    try {
      await rename(target, quarantine);
      chmodSync(quarantine, 0o600);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_store_invalid',
        'invalid client-flow capsule could not be quarantined',
      );
    }
  }
}

function sameSelectiveContext(current, previous) {
  if (!current || !previous || current.schema !== previous.schema
    || current.compilerVersion !== previous.compilerVersion
    || current.operationSetSha256 !== previous.operationSetSha256
    || current.runtimeBaseUrl !== previous.runtimeBaseUrl
    || current.tacticCatalogDigest !== previous.tacticCatalogDigest
    || canonicalJson(current.argumentNames) !== canonicalJson(previous.argumentNames)) return false;
  return canonicalJson(current.artifacts.map(artifact => artifact.url))
    === canonicalJson(previous.artifacts.map(artifact => artifact.url));
}

export class ProofCausalClientFlowCache {
  constructor({
    root,
    signer,
    tacticCatalogDigest,
    nowMs = Date.now(),
    maximumCapsules = 64,
    auditReuse = false,
  } = {}) {
    if (!signer || !Number.isInteger(nowMs) || nowMs < 0 || typeof auditReuse !== 'boolean') {
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_cache_configuration_invalid',
        'client-flow cache requires a signer and current time',
      );
    }
    this.store = new ProofCausalClientFlowStore(root, { maximumCapsules });
    this.signer = signer;
    this.tacticCatalogDigest = checkedDigest(tacticCatalogDigest, 'tacticCatalogDigest');
    this.nowMs = nowMs;
    this.auditReuse = auditReuse;
    this.requests = 0;
    this.hits = 0;
    this.exactHits = 0;
    this.selectiveHits = 0;
    this.positiveQueryHits = 0;
    this.positiveQueryAnchorsRematerialized = 0;
    this.misses = 0;
    this.recomputed = 0;
    this.moduleSummariesRecomputed = 0;
    this.auditedReuses = 0;
    this.quarantined = 0;
    this.storageRefusals = 0;
    this.writes = 0;
    this.roots = [];
  }

  async trySelectiveReuse({
    input,
    artifacts,
    operations,
    runtimeBaseUrl,
    argumentNames,
    analysisArena = null,
  }) {
    const artifactsByUrl = new Map(artifacts.map(artifact => [new URL(artifact.url).href, artifact]));
    const currentSummaryCache = new Map();
    for (const entry of await this.store.newest()) {
      if (entry.inputDigest === input.inputDigest) continue;
      let body;
      try {
        const capsule = await this.store.load(entry.inputDigest);
        body = verifyProofCausalClientFlowCapsule(capsule, {
          expectedInput: capsule?.body?.input,
          trustedKeyIds: [this.signer.keyId],
          nowMs: this.nowMs,
        });
      } catch (error) {
        if (!(error instanceof ProofCausalClientFlowError)) throw error;
        await this.store.quarantine(entry.inputDigest);
        this.quarantined += 1;
        continue;
      }
      if (!sameSelectiveContext(input, body.input)
        || !Array.isArray(body.result.report.moduleSummaries)) continue;
      const previousArtifacts = new Map(body.input.artifacts.map(artifact => [artifact.url, artifact]));
      const previousSummaries = new Map(body.result.report.moduleSummaries
        .map(summary => [summary.artifactUrl, summary]));
      const changed = input.artifacts.filter(artifact =>
        previousArtifacts.get(artifact.url)?.bodySha256 !== artifact.bodySha256);
      if (changed.length === 0) continue;
      const isolatedNegative = changed.every(artifact => {
        const summary = previousSummaries.get(artifact.url);
        return summary?.status === 'proved_negative' && summary.dependencyUrls.length === 0;
      });
      if (isolatedNegative) {
        const replacements = new Map();
        let green = true;
        for (const changedArtifact of changed) {
          const cacheKey = `${changedArtifact.url}\0${changedArtifact.bodySha256}`;
          let summary = currentSummaryCache.get(cacheKey);
          if (!summary) {
            const artifact = artifactsByUrl.get(changedArtifact.url);
            summary = validateClosedClientFlowModuleSummary(
              compileClosedClientFlowModuleSummary({
                artifact,
                operations,
                runtimeBaseUrl,
                argumentNames,
                analysisArena,
              }),
              { artifact },
            );
            currentSummaryCache.set(cacheKey, summary);
            this.moduleSummariesRecomputed += 1;
          }
          const previous = previousSummaries.get(changedArtifact.url);
          if (summary.status !== 'proved_negative' || summary.dependencyUrls.length !== 0
            || summary.semanticSha256 !== previous.semanticSha256) {
            green = false;
            break;
          }
          replacements.set(changedArtifact.url, summary);
        }
        if (!green) continue;
        const moduleSummaries = input.artifacts.map(artifact =>
          replacements.get(artifact.url) ?? previousSummaries.get(artifact.url));
        if (moduleSummaries.some(summary => !summary)) continue;
        const result = canonicalClone(body.result);
        result.report.moduleSummaries = moduleSummaries;
        result.report.queryRoot = createClientFlowQueryRoot(moduleSummaries);
        return {
          kind: 'isolated_negative',
          result: validateResult(result, input),
          priorInputDigest: body.input.inputDigest,
          changedArtifactUrls: changed.map(artifact => artifact.url),
        };
      }
      const positiveEligible = changed.every(artifact => {
        const summary = previousSummaries.get(artifact.url);
        return summary?.status === 'positive_or_connected'
          && summary.positiveReuse?.status === 'eligible_current_rebind';
      });
      if (!positiveEligible) continue;
      const rebound = rebindClosedClientFlowPositiveResult({
        result: body.result,
        artifacts,
        changedArtifactUrls: changed.map(artifact => artifact.url),
        analysisArena,
      });
      this.moduleSummariesRecomputed += changed.length;
      if (rebound.status !== 'rebound') continue;
      return {
        kind: 'positive_query',
        result: validateResult(rebound.result, input),
        priorInputDigest: body.input.inputDigest,
        changedArtifactUrls: changed.map(artifact => artifact.url),
        anchorCount: rebound.anchorCount,
      };
    }
    return null;
  }

  async resolve({
    artifacts,
    operations,
    runtimeBaseUrl,
    argumentNames = [],
    analysisArena = null,
    compile,
    storageAllowed = true,
    storageReasonCode = null,
  } = {}) {
    if (typeof compile !== 'function') {
      throw new ProofCausalClientFlowError(
        'proof_causal_client_flow_compiler_invalid',
        'client-flow cache requires the current compiler',
      );
    }
    this.requests += 1;
    const input = createProofCausalClientFlowInput({
      artifacts,
      operations,
      runtimeBaseUrl,
      argumentNames,
      tacticCatalogDigest: this.tacticCatalogDigest,
    });
    let result = null;
    let status = 'recomputed';
    let refusalCode = null;
    if (storageAllowed) {
      try {
        const cached = await this.store.load(input.inputDigest);
        if (cached) {
          result = verifyProofCausalClientFlowCapsule(cached, {
            expectedInput: input,
            trustedKeyIds: [this.signer.keyId],
            nowMs: this.nowMs,
          }).result;
          this.hits += 1;
          this.exactHits += 1;
          status = 'reused';
        } else {
          this.misses += 1;
        }
      } catch (error) {
        if (!(error instanceof ProofCausalClientFlowError)) throw error;
        refusalCode = error.code;
        await this.store.quarantine(input.inputDigest);
        this.quarantined += 1;
        this.misses += 1;
      }
    } else {
      this.storageRefusals += 1;
      refusalCode = storageReasonCode ?? 'publisher_storage_refused';
    }
    let selective = null;
    if (!result && storageAllowed) {
      selective = await this.trySelectiveReuse({
        input,
        artifacts,
        operations,
        runtimeBaseUrl,
        argumentNames,
        analysisArena,
      });
      if (selective) {
        result = selective.result;
        this.hits += 1;
        this.selectiveHits += 1;
        if (selective.kind === 'positive_query') {
          this.positiveQueryHits += 1;
          this.positiveQueryAnchorsRematerialized += selective.anchorCount;
          status = 'reused_positive_queries';
        } else {
          status = 'reused_selective_modules';
        }
      }
    }
    if (!result) {
      result = validateResult(await compile(), input);
      this.recomputed += 1;
    }
    if (result && this.auditReuse
      && ['reused', 'reused_selective_modules', 'reused_positive_queries'].includes(status)) {
      const oracle = validateResult(await compile(), input);
      this.auditedReuses += 1;
      if (canonicalJson(result, {
        maxBytes: MAX_CAPSULE_BYTES,
        maxNodes: MAX_CAPSULE_NODES,
      }) !== canonicalJson(oracle, {
        maxBytes: MAX_CAPSULE_BYTES,
        maxNodes: MAX_CAPSULE_NODES,
      })) {
        throw new ProofCausalClientFlowError(
          'proof_causal_client_flow_oracle_mismatch',
          'reused client-flow result did not match the current clean compiler oracle',
        );
      }
    }
    if (storageAllowed && status !== 'reused') {
      const capsule = signProofCausalClientFlowCapsule({
        input,
        result,
        signer: this.signer,
        createdMs: this.nowMs,
      });
      await this.store.save(input.inputDigest, capsule);
      this.writes += 1;
    }
    this.roots.push({
      inputDigest: input.inputDigest,
      artifactCount: input.artifacts.length,
      operationSetSha256: input.operationSetSha256,
      status,
      refusalCode,
      ...(selective ? {
        priorInputDigest: selective.priorInputDigest,
        selectivelyRecomputedArtifacts: selective.changedArtifactUrls,
      } : {}),
    });
    return result;
  }

  metrics() {
    return canonicalClone({
      schema: 'apc-proof-causal-client-flow-metrics.v1',
      slice: 'dependency_sensitive_positive_client_flow_query_rebind',
      requests: this.requests,
      hits: this.hits,
      exactHits: this.exactHits,
      selectiveHits: this.selectiveHits,
      positiveQueryHits: this.positiveQueryHits,
      positiveQueryAnchorsRematerialized: this.positiveQueryAnchorsRematerialized,
      misses: this.misses,
      recomputed: this.recomputed,
      moduleSummariesRecomputed: this.moduleSummariesRecomputed,
      auditedReuses: this.auditedReuses,
      quarantined: this.quarantined,
      storageRefusals: this.storageRefusals,
      capsulesWritten: this.writes,
      roots: this.roots,
      exactArtifactRootRequired: false,
      exactCurrentArtifactBindingRequired: true,
      exactOperationSetRequired: true,
      selectiveArtifactReuse: this.selectiveHits > 0,
      moduleSummaryReuse: this.selectiveHits > 0,
      globalEvidenceReconciliationReused: this.positiveQueryHits > 0,
      rankingReused: false,
      transitionFactsReused: false,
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

export const proofCausalClientFlowVersion = () => COMPILER_VERSION;
