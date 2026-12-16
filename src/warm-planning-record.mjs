import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
} from 'node:fs';
import { lstat, open, readdir, readFile, rename, unlink } from 'node:fs/promises';
import {
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse } from '@babel/parser';

import { canonicalJson } from './canonical-json.mjs';

const DOMAIN_V1 = Buffer.from('APC-WARM-PLANNING-RECORD-V1\0', 'utf8');
const DOMAIN_V2 = Buffer.from('APC-WARM-PLANNING-RECORD-V2\0', 'utf8');
const INPUT_DOMAIN = 'APC-WARM-PLANNING-INPUT-V1\0';
const BUILD_DOMAIN = 'APC-WARM-COMPILER-BUILD-V1\0';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const MAX_RECORD_BYTES = 16 * 1024 * 1024;
const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..');
const PACKAGE_MANIFESTS = ['package.json', 'package-lock.json'];
const BUILD_ROOTS = [
  'src/warm-application-compiler.mjs',
];
const TACTIC_ROOTS = [
  'src/application-compiler.mjs',
];
const VERIFIER_ROOTS = [
  'src/verified-read-engine.mjs',
  'src/application-public-query-execution.mjs',
];
const POLICY_ROOTS = [
  'src/application-session-client.mjs',
  'src/public-interaction.mjs',
  'src/read-capability.mjs',
  'src/warm-evidence-store.mjs',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class WarmPlanningRecordError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmPlanningRecordError';
    this.code = code;
  }
}

function checkedDigest(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new WarmPlanningRecordError('warm_planning_binding_invalid', `${field} must be a SHA-256 digest`);
  }
  return value;
}

function checkedHttpsUrl(value, field) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new WarmPlanningRecordError('warm_planning_binding_invalid', `${field} is invalid`);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new WarmPlanningRecordError('warm_planning_binding_invalid', `${field} must be plain HTTPS`);
  }
  return url;
}

function canonicalClone(value) {
  return JSON.parse(canonicalJson(value));
}

function checkedRepositoryPath(repoRoot, path, field) {
  if (typeof path !== 'string' || path.length === 0 || isAbsolute(path)
    || path.split(/[\\/]/u).includes('..')) {
    throw new WarmPlanningRecordError(
      'warm_build_path_invalid',
      `${field} must be a repository-relative path`,
    );
  }
  const target = resolve(repoRoot, path);
  const relation = relative(repoRoot, target);
  if (relation === '..' || relation.startsWith(`..${sep}`) || isAbsolute(relation)) {
    throw new WarmPlanningRecordError('warm_build_path_invalid', `${field} escapes the repository`);
  }
  let actual;
  try {
    const stat = lstatSync(target);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new WarmPlanningRecordError(
        'warm_build_path_invalid',
        `${field} must resolve to a regular non-symbolic-link file`,
      );
    }
    actual = realpathSync(target);
  } catch (error) {
    if (error instanceof WarmPlanningRecordError) throw error;
    throw new WarmPlanningRecordError('warm_build_path_missing', `${field} does not exist`);
  }
  if (actual !== target) {
    throw new WarmPlanningRecordError(
      'warm_build_path_invalid',
      `${field} traverses a symbolic-link path`,
    );
  }
  return target;
}

function relativeModuleSpecifiers(source, path) {
  let ast;
  try {
    ast = parse(source, { sourceType: 'module' });
  } catch (error) {
    throw new WarmPlanningRecordError(
      'warm_build_source_invalid',
      `could not parse ${path}: ${error.message}`,
    );
  }
  const specifiers = new Set();
  const inspectSource = value => {
    if (typeof value === 'string' && value.startsWith('.')) specifiers.add(value);
  };
  const visit = node => {
    if (!node || typeof node !== 'object') return;
    if (['ImportDeclaration', 'ExportNamedDeclaration', 'ExportAllDeclaration'].includes(node.type)) {
      inspectSource(node.source?.value);
    }
    if (node.type === 'ImportExpression') {
      if (node.source?.type !== 'StringLiteral') {
        throw new WarmPlanningRecordError(
          'warm_build_dynamic_import_unresolved',
          `${path} contains a non-literal dynamic import`,
        );
      }
      inspectSource(node.source.value);
    }
    if (node.type === 'CallExpression' && node.callee?.type === 'Import') {
      if (node.arguments?.length !== 1 || node.arguments[0]?.type !== 'StringLiteral') {
        throw new WarmPlanningRecordError(
          'warm_build_dynamic_import_unresolved',
          `${path} contains a non-literal dynamic import`,
        );
      }
      inspectSource(node.arguments[0].value);
    }
    for (const [key, value] of Object.entries(node)) {
      if (['loc', 'start', 'end', 'extra'].includes(key)) continue;
      if (Array.isArray(value)) {
        for (const child of value) visit(child);
      } else if (value && typeof value === 'object') {
        visit(value);
      }
    }
  };
  visit(ast.program);
  return [...specifiers].sort();
}

export function resolveWarmBuildClosure({ repoRoot = REPO, roots } = {}) {
  if (!Array.isArray(roots) || roots.length === 0) {
    throw new WarmPlanningRecordError('warm_build_roots_invalid', 'warm build roots are required');
  }
  const normalizedRoot = realpathSync(resolve(repoRoot));
  const pending = [...new Set(roots)].sort();
  const visited = new Set();
  while (pending.length > 0) {
    const path = pending.shift();
    if (visited.has(path)) continue;
    const target = checkedRepositoryPath(normalizedRoot, path, path);
    if (!/\.(?:c|m)?js$/u.test(path)) {
      throw new WarmPlanningRecordError(
        'warm_build_source_invalid',
        `reachable module ${path} has an unsupported source extension`,
      );
    }
    visited.add(path);
    const source = readFileSync(target, 'utf8');
    for (const specifier of relativeModuleSpecifiers(source, path)) {
      if (!/\.(?:c|m)?js$/u.test(specifier)) {
        throw new WarmPlanningRecordError(
          'warm_build_dependency_extension_required',
          `${path} imports a relative module without an explicit JavaScript extension`,
        );
      }
      const dependency = relative(normalizedRoot, resolve(dirname(target), specifier));
      if (dependency === '..' || dependency.startsWith(`..${sep}`) || isAbsolute(dependency)) {
        throw new WarmPlanningRecordError(
          'warm_build_dependency_escape',
          `${path} imports outside the repository`,
        );
      }
      if (!pending.includes(dependency) && !visited.has(dependency)) pending.push(dependency);
    }
    pending.sort();
  }
  return [...visited].sort();
}

function fileManifest(repoRoot, paths) {
  return [...new Set(paths)].sort().map(path => {
    const bytes = readFileSync(checkedRepositoryPath(repoRoot, path, path));
    return { path, bytes: bytes.length, sha256: sha256(bytes) };
  });
}

function manifestDigest(domain, manifest) {
  return sha256(`${domain}\0${canonicalJson(manifest)}`);
}

export function computeWarmCompilerBuild({
  repoRoot = REPO,
  packageManifests = PACKAGE_MANIFESTS,
  buildRoots = BUILD_ROOTS,
  tacticRoots = TACTIC_ROOTS,
  verifierRoots = VERIFIER_ROOTS,
  policyRoots = POLICY_ROOTS,
} = {}) {
  const normalizedRoot = realpathSync(resolve(repoRoot));
  const buildClosure = resolveWarmBuildClosure({ repoRoot: normalizedRoot, roots: buildRoots });
  const tacticClosure = resolveWarmBuildClosure({ repoRoot: normalizedRoot, roots: tacticRoots });
  const verifierClosure = resolveWarmBuildClosure({ repoRoot: normalizedRoot, roots: verifierRoots });
  const policyClosure = resolveWarmBuildClosure({ repoRoot: normalizedRoot, roots: policyRoots });
  const files = fileManifest(normalizedRoot, [...packageManifests, ...buildClosure]);
  const tacticFiles = fileManifest(normalizedRoot, [...packageManifests, ...tacticClosure]);
  const verifierFiles = fileManifest(normalizedRoot, [...packageManifests, ...verifierClosure]);
  const policyFiles = fileManifest(normalizedRoot, [...packageManifests, ...policyClosure]);
  const core = {
    resolution: 'transitive-relative-esm-closure.v1',
    nodeMajor: Number(process.versions.node.split('.')[0]),
    files,
  };
  return {
    schema: 'apc-warm-compiler-build.v2',
    ...core,
    buildDigest: sha256(`${BUILD_DOMAIN}${canonicalJson(core)}`),
    tacticCatalogDigest: manifestDigest('APC-WARM-TACTIC-CLOSURE-V1', tacticFiles),
    verifierDigest: manifestDigest('APC-WARM-VERIFIER-CLOSURE-V1', verifierFiles),
    policyRoot: manifestDigest('APC-WARM-POLICY-CLOSURE-V1', policyFiles),
    closures: {
      build: buildClosure,
      tactics: tacticClosure,
      verifier: verifierClosure,
      policy: policyClosure,
    },
  };
}

export function currentWarmCompilerBuild() {
  return computeWarmCompilerBuild();
}

export function createWarmPlanningInput({
  entryUrl,
  intent,
  arguments: typedArguments = {},
  accountBinding,
  build = currentWarmCompilerBuild(),
  inputBindingMode = null,
  outputBindingMode = null,
} = {}) {
  const entry = checkedHttpsUrl(entryUrl, 'entryUrl');
  if (typeof intent !== 'string' || intent.trim().length === 0
    || Buffer.byteLength(intent, 'utf8') > 16_384
    || !typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)
    || !accountBinding || typeof accountBinding !== 'object' || Array.isArray(accountBinding)) {
    throw new WarmPlanningRecordError('warm_planning_input_invalid', 'warm planning input is invalid');
  }
  const core = {
    schema: 'apc-warm-planning-input.v1',
    ...(inputBindingMode === null ? {} : { inputBindingMode }),
    ...(outputBindingMode === null ? {} : { outputBindingMode }),
    exactOrigin: entry.origin,
    entryUrl: entry.href,
    intent: intent.trim(),
    argumentsDigest: sha256(canonicalJson(typedArguments)),
    intentSchemaDigest: sha256(canonicalJson({
      intent: intent.trim(),
      argumentNames: Object.keys(typedArguments).sort(),
      argumentValueType: 'string',
    })),
    accountBindingDigest: sha256(canonicalJson(accountBinding)),
    compilerBuildDigest: checkedDigest(build.buildDigest, 'compilerBuildDigest'),
    tacticCatalogDigest: checkedDigest(build.tacticCatalogDigest, 'tacticCatalogDigest'),
    verifierDigest: checkedDigest(build.verifierDigest, 'verifierDigest'),
    policyRoot: checkedDigest(build.policyRoot, 'policyRoot'),
  };
  return { ...core, inputDigest: sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`) };
}

function validatePlanningInput(input) {
  if (!input || input.schema !== 'apc-warm-planning-input.v1') {
    throw new WarmPlanningRecordError('warm_planning_input_invalid', 'warm planning input schema is invalid');
  }
  const { inputDigest, ...core } = input;
  const entry = checkedHttpsUrl(core.entryUrl, 'entryUrl');
  if (entry.origin !== core.exactOrigin || typeof core.intent !== 'string'
    || core.intent.length === 0 || Buffer.byteLength(core.intent, 'utf8') > 16_384) {
    throw new WarmPlanningRecordError('warm_planning_input_invalid', 'warm planning input identity is invalid');
  }
  for (const field of [
    'argumentsDigest', 'intentSchemaDigest', 'accountBindingDigest',
    'compilerBuildDigest', 'tacticCatalogDigest', 'verifierDigest', 'policyRoot',
  ]) checkedDigest(core[field], field);
  if (sha256(`${INPUT_DOMAIN}${canonicalJson(core)}`) !== inputDigest) {
    throw new WarmPlanningRecordError('warm_planning_input_invalid', 'warm planning input digest is invalid');
  }
  return canonicalClone(input);
}

function validateTranscript(value, { legacy = false } = {}) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 128) {
    throw new WarmPlanningRecordError('warm_planning_transcript_invalid', 'planning transcript is empty or exceeds its request budget');
  }
  // V1 committed neither request kind/referrer nor the exact acquisition
  // variant. Its reuse-scope digest is deliberately not promoted to a variant
  // claim, so no v1 transcript is reconstructible for safe reuse.
  if (legacy) {
    throw new WarmPlanningRecordError('warm_planning_record_stale', 'legacy planning transcript lacks exact transport context');
  }
  const normalized = [];
  for (const item of value) {
    checkedHttpsUrl(item?.requestUrl, 'transcript requestUrl');
    checkedHttpsUrl(item?.finalUrl, 'transcript finalUrl');
    checkedDigest(item?.reuseScopeSha256, 'transcript reuseScopeSha256');
    checkedDigest(item?.compilerInputSha256, 'transcript compilerInputSha256');
    checkedDigest(item?.redirectSha256, 'transcript redirectSha256');
    if (!['evidence_cas', 'fresh_no_store'].includes(item.sourceRetention ?? 'evidence_cas')
      || (item.sourceRetention === 'fresh_no_store' && (
        item.compilerInputKind !== 'decoded-body'
        || canonicalJson(Object.keys(item).sort()) !== canonicalJson([
          'requestUrl', 'requestKind', 'referrer', 'finalUrl', 'requestVariantSha256',
          'reuseScopeSha256', 'effectiveStatus', 'compilerInputKind', 'compilerInputSha256',
          'contentType', 'redirectSha256', 'locatorExposure', 'bodyExposure', 'sourceRetention',
        ].sort())
      ))) {
      throw new WarmPlanningRecordError('warm_planning_transcript_invalid', 'fresh source commitment has an invalid retention mode or contains non-commitment fields');
    }
    if (item.effectiveStatus !== 200
      || !['entry-script-surface', 'decoded-body'].includes(item.compilerInputKind)
      || !['caller_input', 'public_static'].includes(item.locatorExposure)
      || item.bodyExposure !== 'public_static') {
      throw new WarmPlanningRecordError('warm_planning_transcript_invalid', 'planning transcript contains an unsupported response projection');
    }
    if (!['document', 'script', 'asset'].includes(item.requestKind)
      || !SHA256_HEX.test(item.requestVariantSha256 ?? '')) {
      throw new WarmPlanningRecordError('warm_planning_transcript_invalid', 'planning transcript request context is invalid');
    }
    if (item.requestKind === 'document' ? item.referrer !== null : (() => {
      try { return checkedHttpsUrl(item.referrer, 'transcript referrer').href !== item.referrer; } catch { return true; }
    })()) {
      throw new WarmPlanningRecordError('warm_planning_transcript_invalid', 'planning transcript referrer is invalid');
    }
    normalized.push(canonicalClone(item));
  }
  return normalized;
}

function validatePlanningProduct(value, artifactSetSha256) {
  if (!value || value.schema !== 'uwc-app-compilation.v1'
    || !['compiled', 'unsupported'].includes(value.status)
    || value.execution !== null || value.mutationAuthority !== false
    || value.reusableProtocolAuthority !== true
    || value.authorityProvenance?.status !== 'public_static_closed'
    || value.authorityProvenance?.reusableProtocolAuthority !== true
    || value.browserUsed !== false || value.domUsed !== false || value.targetCodeExecuted !== false
    || value.acquisition?.artifactSetSha256 !== artifactSetSha256
    || (value.publicQueryPlan != null && (
      value.publicQueryPlan.schema !== 'apc-application-public-query-plan.v1'
      || value.publicQueryPlan.dispatchAuthority !== false
      || value.publicQueryPlan.applicationTruthProved !== false
      || value.publicQueryPlan.candidate?.artifactSetSha256 !== artifactSetSha256))
    || (value.proposal !== null && (value.proposal?.dispatchAuthority !== false
      || value.proposal?.reusableProtocolAuthority !== true
      || value.proposal?.artifactSetSha256 !== artifactSetSha256))) {
    throw new WarmPlanningRecordError('warm_planning_product_invalid', 'planning product contains authority or does not match its artifact root');
  }
  const serialized = canonicalJson(value);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_RECORD_BYTES
    || /"(?:permit|privateKey|authorization|cookie|credential|executionCapability)"\s*:/iu.test(serialized)) {
    throw new WarmPlanningRecordError('warm_planning_product_invalid', 'planning product contains forbidden private or authority material');
  }
  return JSON.parse(serialized);
}

function signingBytes(body, domain = DOMAIN_V2) {
  return Buffer.concat([domain, Buffer.from(canonicalJson(body), 'utf8')]);
}

export function signWarmPlanningRecord({
  input,
  transcript,
  artifactSetSha256,
  planningProduct,
  signer,
  createdMs = Date.now(),
  lifetimeMs = 24 * 60 * 60 * 1_000,
} = {}) {
  if (!signer?.privateKey || !signer?.publicKey || !KEY_ID.test(signer.keyId ?? '')
    || !Number.isInteger(signer.generation) || signer.generation < 1) {
    throw new WarmPlanningRecordError('warm_planning_signer_invalid', 'warm planning signer is invalid');
  }
  const checkedInput = validatePlanningInput(input);
  if (!Number.isInteger(createdMs) || !Number.isInteger(lifetimeMs)
    || createdMs < 0 || lifetimeMs < 1_000 || lifetimeMs > 7 * 24 * 60 * 60 * 1_000) {
    throw new WarmPlanningRecordError('warm_planning_lifetime_invalid', 'warm planning record lifetime is invalid');
  }
  const artifact = checkedDigest(artifactSetSha256, 'artifactSetSha256');
  const product = validatePlanningProduct(planningProduct, artifact);
  const body = {
    schema: 'apc-warm-planning-record-body.v2',
    input: checkedInput,
    transcript: validateTranscript(transcript),
    transcriptDigest: sha256(canonicalJson(validateTranscript(transcript))),
    artifactSetSha256: artifact,
    planningProduct: product,
    planningProductDigest: sha256(canonicalJson(product)),
    createdMs,
    expiresMs: createdMs + lifetimeMs,
    signerGeneration: signer.generation,
    authority: false,
    dispatchAuthority: false,
    executionCapability: null,
  };
  const bytes = signingBytes(body);
  return {
    schema: 'apc-warm-planning-record.v2',
    recordId: `warm_plan_sha256:${sha256(bytes)}`,
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: signer.keyId,
      publicKeySpki: signer.publicKeySpki,
      value: sign(null, bytes, signer.privateKey).toString('base64'),
    },
  };
}

export function verifyWarmPlanningRecord(envelope, {
  expectedInput,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  const legacy = envelope?.schema === 'apc-warm-planning-record.v1'
    && envelope?.body?.schema === 'apc-warm-planning-record-body.v1';
  const current = envelope?.schema === 'apc-warm-planning-record.v2'
    && envelope?.body?.schema === 'apc-warm-planning-record-body.v2';
  if (!envelope || (!legacy && !current)
    || envelope.signature?.algorithm !== 'Ed25519'
    || !KEY_ID.test(envelope.signature?.keyId ?? '')
    || !Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(envelope.signature.keyId)) {
    throw new WarmPlanningRecordError('warm_planning_envelope_invalid', 'warm planning envelope or trust is invalid');
  }
  const body = envelope.body;
  const activeInput = validatePlanningInput(expectedInput);
  const storedInput = validatePlanningInput(body.input);
  if (canonicalJson(storedInput) !== canonicalJson(activeInput)
    || storedInput.inputDigest !== activeInput.inputDigest) {
    throw new WarmPlanningRecordError('warm_planning_input_drift', 'warm planning input binding changed');
  }
  const transcript = validateTranscript(body.transcript, { legacy });
  if (sha256(canonicalJson(body.transcript)) !== body.transcriptDigest
    || !Number.isInteger(body.createdMs) || !Number.isInteger(body.expiresMs)
    || body.expiresMs <= body.createdMs
    || !Number.isInteger(nowMs) || nowMs < body.createdMs || nowMs > body.expiresMs
    || body.authority !== false || body.dispatchAuthority !== false
    || body.executionCapability !== null) {
    throw new WarmPlanningRecordError('warm_planning_record_stale', 'warm planning record is stale or authoritative');
  }
  const product = validatePlanningProduct(body.planningProduct, body.artifactSetSha256);
  if (sha256(canonicalJson(product)) !== body.planningProductDigest) {
    throw new WarmPlanningRecordError('warm_planning_product_invalid', 'warm planning product digest is invalid');
  }
  const bytes = signingBytes(body, legacy ? DOMAIN_V1 : DOMAIN_V2);
  if (envelope.recordId !== `warm_plan_sha256:${sha256(bytes)}`) {
    throw new WarmPlanningRecordError('warm_planning_identity_invalid', 'warm planning record identity is invalid');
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
    throw new WarmPlanningRecordError('warm_planning_signature_invalid', 'warm planning signature encoding is invalid');
  }
  const keyId = `uwc-ed25519:${sha256(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32)}`;
  if (keyId !== envelope.signature.keyId || !verify(null, bytes, publicKey, signature)) {
    throw new WarmPlanningRecordError('warm_planning_signature_invalid', 'warm planning signature did not verify');
  }
  return legacy ? { ...body, transcript } : body;
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new WarmPlanningRecordError('warm_planning_store_invalid', 'warm planning store must be a real directory');
  }
  chmodSync(path, 0o700);
}

export class WarmPlanningStore {
  constructor(root, { maximumRecords = 64 } = {}) {
    if (!Number.isInteger(maximumRecords) || maximumRecords < 1 || maximumRecords > 1_024) {
      throw new WarmPlanningRecordError('warm_planning_store_limit_invalid', 'warm planning retention limit is invalid');
    }
    this.root = resolve(root);
    this.plansRoot = join(this.root, 'plans');
    this.maximumRecords = maximumRecords;
    ensurePrivateDirectory(this.root);
    ensurePrivateDirectory(this.plansRoot);
  }

  pathFor(inputDigest) {
    return join(this.plansRoot, `${checkedDigest(inputDigest, 'inputDigest')}.json`);
  }

  async load(inputDigest) {
    const path = this.pathFor(inputDigest);
    try {
      const stat = await lstat(path);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_RECORD_BYTES) {
        throw new WarmPlanningRecordError('warm_planning_store_invalid', 'warm planning record file is invalid');
      }
      return JSON.parse(await readFile(path, 'utf8'));
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      if (error instanceof WarmPlanningRecordError) throw error;
      throw new WarmPlanningRecordError('warm_planning_store_invalid', 'warm planning record could not be read');
    }
  }

  async save(inputDigest, record) {
    const target = this.pathFor(inputDigest);
    const serialized = `${canonicalJson(record)}\n`;
    if (Buffer.byteLength(serialized, 'utf8') > MAX_RECORD_BYTES) {
      throw new WarmPlanningRecordError('warm_planning_store_invalid', 'warm planning record exceeds its byte limit');
    }
    const temporary = join(this.plansRoot, `.${inputDigest}.${process.pid}.${Date.now()}.tmp`);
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

  async #retainBounded() {
    const entries = [];
    for (const name of await readdir(this.plansRoot)) {
      if (!/^[a-f0-9]{64}\.json$/u.test(name)) continue;
      const path = join(this.plansRoot, name);
      const stat = await lstat(path);
      if (stat.isFile() && !stat.isSymbolicLink()) entries.push({ path, mtimeMs: stat.mtimeMs });
    }
    entries.sort((left, right) => right.mtimeMs - left.mtimeMs || left.path.localeCompare(right.path));
    for (const entry of entries.slice(this.maximumRecords)) await unlink(entry.path);
  }
}
