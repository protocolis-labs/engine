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

import { adapterCandidateAccountSlot } from './adapter-candidate.mjs';
import {
  checkAdapterCurrentEvidence,
  validateAdapterCurrentEvidenceCheck,
} from './adapter-current-evidence.mjs';
import {
  proposeAdapterPromotionFromVerifiedEvidence,
  verifyAdapterIndependentTrial,
} from './adapter-independent-trial.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateDeploymentWitnessTrust } from './deployment-witness.mjs';
import { validateDeclaredPhaseLifecycle } from './declared-phase-lifecycle.mjs';
import { applicationActionProgramTopologyDigest } from './application-action-live-shadow-evidence.mjs';
import { operationGraphLifecycleTopologyDigest } from './operation-graph-lifecycle-recompile.mjs';
import { validateOperationGraph } from './operation-graph.mjs';
import { validateOperationGraphActionProgram } from './operation-graph-action-program.mjs';
import { validateOperationGraphLifecycle } from './operation-graph-lifecycle.mjs';

const SIGNING_DOMAIN = Buffer.from('APC-ADAPTER-PROMOTION-V1\0', 'utf8');
const ID_DOMAIN = Buffer.from('APC-ADAPTER-PROMOTION-ID-V1\0', 'utf8');
const VERIFIER_VERSION = 'r39-cartesian-promotion-v1';
const DECLARED_VERIFIER_VERSION = 'r43f6-declared-cartesian-promotion-v1';
const ACTION_VERIFIER_VERSION = 'r43f31-action-cartesian-promotion-v1';
const DECLARED_LIFECYCLE_SHADOW_VERSION =
  'r43f4-declared-mixed-settlement-lifecycle-shadow-v1';
const ACTION_SHADOW_VERSION = 'r43f30-action-shadow-trial-v1';
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PROMOTION_ID = /^apc_adapter_promotion_sha256:[a-f0-9]{64}$/u;
const KEY_ID = /^apc_promotion_key_sha256:[a-f0-9]{64}$/u;
const ISSUER_ID = /^apc_deployment_issuer_sha256:[a-f0-9]{64}$/u;
const WITNESS_ID = /^apc_deployment_witness_sha256:[a-f0-9]{64}$/u;
const MAX_GENERATION_SPAN = 1_000_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class AdapterPromotionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AdapterPromotionError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new AdapterPromotionError(
      'adapter_promotion_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function requireSha256(value, field) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new AdapterPromotionError(
      'adapter_promotion_digest_invalid',
      `${field} is not a SHA-256 digest`,
    );
  }
}

function decodePublicKey(publicKeySpki, code = 'adapter_promotion_public_key_invalid') {
  if (typeof publicKeySpki !== 'string' || publicKeySpki.length === 0
    || Buffer.byteLength(publicKeySpki, 'utf8') > 4096) {
    throw new AdapterPromotionError(code, 'promotion public key is invalid');
  }
  try {
    const der = Buffer.from(publicKeySpki, 'base64');
    if (der.length === 0 || der.toString('base64') !== publicKeySpki) {
      throw new Error('non-canonical base64');
    }
    const publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('not Ed25519');
    if (!publicKey.export({ format: 'der', type: 'spki' }).equals(der)) {
      throw new Error('non-canonical SPKI');
    }
    return { publicKey, der };
  } catch {
    throw new AdapterPromotionError(code, 'promotion public key is not canonical Ed25519 SPKI');
  }
}

function keyIdForDer(der) {
  return `apc_promotion_key_sha256:${sha256(der)}`;
}

function bodyBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(canonicalJson(body), 'utf8')]);
}

function promotionIdForBody(body) {
  return `apc_adapter_promotion_sha256:${sha256(Buffer.concat([
    ID_DOMAIN,
    Buffer.from(canonicalJson(body), 'utf8'),
  ]))}`;
}

export function createAdapterPromotionSigner({ privateKey, publicKey } = {}) {
  if (!privateKey || !publicKey || privateKey.asymmetricKeyType !== 'ed25519'
    || publicKey.asymmetricKeyType !== 'ed25519'
    || !createPublicKey(privateKey).equals(publicKey)) {
    throw new AdapterPromotionError(
      'adapter_promotion_signer_invalid',
      'promotion signer requires one matching Ed25519 key pair',
    );
  }
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return {
    keyId: keyIdForDer(der),
    privateKey,
    publicKey,
    publicKeySpki: der.toString('base64'),
  };
}

export function createAdapterPromotionTrust(signers) {
  if (!Array.isArray(signers) || signers.length < 1 || signers.length > 16) {
    throw new AdapterPromotionError(
      'adapter_promotion_trust_invalid',
      'promotion trust requires one to sixteen promotion keys',
    );
  }
  const trust = {
    schema: 'apc-adapter-promotion-trust.v1',
    keys: signers.map(item => ({
      keyId: item.keyId,
      algorithm: 'Ed25519',
      publicKeySpki: item.publicKeySpki,
    })),
  };
  validateAdapterPromotionTrust(trust);
  return trust;
}

export function validateAdapterPromotionTrust(trust) {
  exactKeys(trust, ['keys', 'schema'], 'promotion trust');
  if (trust.schema !== 'apc-adapter-promotion-trust.v1'
    || !Array.isArray(trust.keys) || trust.keys.length < 1 || trust.keys.length > 16) {
    throw new AdapterPromotionError(
      'adapter_promotion_trust_invalid',
      'promotion trust header is invalid',
    );
  }
  const ids = new Set();
  const spkis = new Set();
  for (const [index, key] of trust.keys.entries()) {
    exactKeys(key, ['algorithm', 'keyId', 'publicKeySpki'], `promotion trust key ${index}`);
    const { der } = decodePublicKey(key.publicKeySpki, 'adapter_promotion_trust_invalid');
    if (key.algorithm !== 'Ed25519' || !KEY_ID.test(key.keyId ?? '')
      || key.keyId !== keyIdForDer(der) || ids.has(key.keyId) || spkis.has(key.publicKeySpki)) {
      throw new AdapterPromotionError(
        'adapter_promotion_trust_invalid',
        `promotion trust key ${index} is invalid or duplicated`,
      );
    }
    ids.add(key.keyId);
    spkis.add(key.publicKeySpki);
  }
  canonicalJson(trust, { maxBytes: 128 * 1024 });
  return trust;
}

export function defaultAdapterPromotionKeyPath() {
  return join(homedir(), '.local', 'state', 'uwc', 'adapter-promotion-ed25519.json');
}

function decodeKeyRecord(record) {
  if (!record || record.schema !== 'apc-adapter-promotion-key.v1'
    || record.generation !== 1 || !KEY_ID.test(record.keyId ?? '')) {
    throw new AdapterPromotionError(
      'adapter_promotion_key_invalid',
      'promotion key record is invalid',
    );
  }
  try {
    const privateDer = Buffer.from(record.privateKeyPkcs8, 'base64');
    const publicDer = Buffer.from(record.publicKeySpki, 'base64');
    if (privateDer.length === 0 || publicDer.length === 0
      || privateDer.toString('base64') !== record.privateKeyPkcs8
      || publicDer.toString('base64') !== record.publicKeySpki) {
      throw new Error('non-canonical base64');
    }
    const privateKey = createPrivateKey({ key: privateDer, format: 'der', type: 'pkcs8' });
    const publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
    const signer = createAdapterPromotionSigner({ privateKey, publicKey });
    if (record.keyId !== signer.keyId || record.publicKeySpki !== signer.publicKeySpki) {
      throw new Error('key binding mismatch');
    }
    return signer;
  } catch (error) {
    if (error instanceof AdapterPromotionError) throw error;
    throw new AdapterPromotionError(
      'adapter_promotion_key_invalid',
      'promotion key material could not be decoded or did not match',
    );
  }
}

function readKeyRecord(keyPath) {
  let record;
  try {
    record = JSON.parse(readFileSync(keyPath, 'utf8'));
  } catch {
    throw new AdapterPromotionError(
      'adapter_promotion_key_unreadable',
      'promotion signing key is unreadable',
    );
  }
  chmodSync(keyPath, 0o600);
  return decodeKeyRecord(record);
}

export function loadAdapterPromotionSigner(keyPath = defaultAdapterPromotionKeyPath()) {
  return readKeyRecord(resolve(keyPath));
}

export function loadOrCreateAdapterPromotionSigner(
  keyPath = defaultAdapterPromotionKeyPath(),
) {
  const absolute = resolve(keyPath);
  const parent = dirname(absolute);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  chmodSync(parent, 0o700);
  try {
    return readKeyRecord(absolute);
  } catch (error) {
    if (!(error instanceof AdapterPromotionError)
      || error.code !== 'adapter_promotion_key_unreadable') throw error;
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const signer = createAdapterPromotionSigner({ privateKey, publicKey });
  const record = {
    schema: 'apc-adapter-promotion-key.v1',
    generation: 1,
    keyId: signer.keyId,
    publicKeySpki: signer.publicKeySpki,
    privateKeyPkcs8: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  };
  try {
    writeFileSync(absolute, `${canonicalJson(record)}\n`, {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
  } catch (error) {
    if (error?.code !== 'EEXIST') {
      throw new AdapterPromotionError(
        'adapter_promotion_key_write_failed',
        'promotion signing key could not be created',
      );
    }
  }
  return readKeyRecord(absolute);
}

export function validateAdapterPromotionPolicy(policy) {
  exactKeys(policy, [
    'authority', 'decision', 'freshness', 'negativeControl', 'previousPromotionId',
    'promotionGeneration', 'promotionSignerKeyId', 'requiredGrid', 'schema',
  ], 'promotion policy');
  exactKeys(policy.requiredGrid, [
    'cells', 'deploymentSnapshots', 'inputPartitions', 'sessions',
  ], 'promotion policy required grid');
  exactKeys(policy.freshness, [
    'durableRollbackProtection', 'maximumGenerationSpan', 'minimumWitnessGeneration',
  ], 'promotion policy freshness');
  exactKeys(policy.negativeControl, [
    'category', 'mismatchCount', 'required',
  ], 'promotion policy negative control');
  exactKeys(policy.authority, [
    'effectDispatchAuthority', 'mayEnterWarmValidation', 'mayIssueCapability',
    'mayPromoteAdapter', 'maySignPromotedAdapter', 'warmReuseAuthority',
  ], 'promotion policy authority');
  if (policy.schema !== 'apc-adapter-promotion-policy.v1' || policy.decision !== 'approve'
    || !Number.isInteger(policy.promotionGeneration) || policy.promotionGeneration < 1
    || !KEY_ID.test(policy.promotionSignerKeyId ?? '')
    || !(policy.previousPromotionId === null || PROMOTION_ID.test(policy.previousPromotionId ?? ''))
    || (policy.promotionGeneration === 1) !== (policy.previousPromotionId === null)
    || canonicalJson(policy.requiredGrid) !== canonicalJson({
      inputPartitions: 3,
      deploymentSnapshots: 3,
      sessions: 9,
      cells: 9,
    })
    || !Number.isInteger(policy.freshness.minimumWitnessGeneration)
    || policy.freshness.minimumWitnessGeneration < 1
    || !Number.isInteger(policy.freshness.maximumGenerationSpan)
    || policy.freshness.maximumGenerationSpan < 0
    || policy.freshness.maximumGenerationSpan > MAX_GENERATION_SPAN
    || policy.freshness.durableRollbackProtection !== true
    || canonicalJson(policy.negativeControl) !== canonicalJson({
      required: true,
      category: 'artifact_identity',
      mismatchCount: 1,
    })
    || canonicalJson(policy.authority) !== canonicalJson({
      mayPromoteAdapter: true,
      maySignPromotedAdapter: true,
      mayEnterWarmValidation: true,
      mayIssueCapability: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
    })) {
    throw new AdapterPromotionError(
      'adapter_promotion_policy_invalid',
      'promotion policy does not authorize the exact bounded R39 gate',
    );
  }
  canonicalJson(policy, { maxBytes: 64 * 1024 });
  return policy;
}

export function validateAdapterPromotionDriftDescriptor(descriptor) {
  exactKeys(descriptor, [
    'currentGraph', 'currentLifecycle', 'falsification', 'schema',
  ], 'promotion drift descriptor');
  if (descriptor.schema !== 'apc-adapter-promotion-drift-input.v1') {
    throw new AdapterPromotionError(
      'adapter_promotion_drift_descriptor_invalid',
      'promotion drift descriptor schema is invalid',
    );
  }
  for (const field of ['falsification', 'currentGraph', 'currentLifecycle']) {
    if (typeof descriptor[field] !== 'string' || descriptor[field].length === 0
      || Buffer.byteLength(descriptor[field], 'utf8') > 4096) {
      throw new AdapterPromotionError(
        'adapter_promotion_drift_descriptor_invalid',
        `promotion drift descriptor ${field} is invalid`,
      );
    }
  }
  return descriptor;
}

function validatePortableProgram(program, expectedDigest = null) {
  exactKeys(program, ['graph', 'lifecycle', 'portableProgramDigest', 'schema'], 'portable program');
  if (program.schema !== 'apc-adapter-portable-program.v1') {
    throw new AdapterPromotionError(
      'adapter_promotion_program_invalid',
      'promoted portable program schema is invalid',
    );
  }
  try {
    validateOperationGraph(program.graph);
    if (program.lifecycle?.schema === 'apc-operation-graph-action-program.v1') {
      validateOperationGraphActionProgram(program.graph, program.lifecycle);
    } else if (program.lifecycle?.schema === 'apc-operation-graph-declared-lifecycle.v1') {
      validateDeclaredPhaseLifecycle(program.graph, program.lifecycle);
    } else {
      validateOperationGraphLifecycle(program.graph, program.lifecycle);
    }
  } catch (error) {
    throw new AdapterPromotionError('adapter_promotion_program_invalid', error.message);
  }
  const core = { schema: program.schema, graph: program.graph, lifecycle: program.lifecycle };
  if (program.portableProgramDigest !== sha256(canonicalJson(core))
    || (expectedDigest !== null && program.portableProgramDigest !== expectedDigest)
    || program.graph.accountBinding.opaqueId !== adapterCandidateAccountSlot()
    || program.graph.dispatchAuthority !== false || program.lifecycle.dispatchAuthority !== false) {
    throw new AdapterPromotionError(
      'adapter_promotion_program_invalid',
      'promoted portable program is stale or authoritative',
    );
  }
  return program;
}

function proofModel(row) {
  if (row?.actionShadowVerifierVersion !== undefined) return 'action';
  if (row?.lifecycleShadowVerifierVersion !== undefined) return 'declared';
  return 'legacy';
}

function proofDigestField(model) {
  return model === 'action' ? 'actionShadowDigest' : 'lifecycleShadowDigest';
}

function counts(values) {
  const result = new Map();
  for (const value of values) result.set(value, (result.get(value) ?? 0) + 1);
  return result;
}

function requireDistinct(rows, field, expected) {
  if (new Set(rows.map(row => row[field])).size !== expected) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_independence_invalid',
      `promotion grid requires ${expected} distinct ${field} values`,
    );
  }
}

function verifyGrid(verifiedTrials) {
  if (!Array.isArray(verifiedTrials) || verifiedTrials.length !== 9) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_count_invalid',
      'promotion requires exactly nine journal-backed independent trials',
    );
  }
  const model = proofModel(verifiedTrials[0]);
  if (verifiedTrials.some(row => proofModel(row) !== model)) {
    throw new AdapterPromotionError(
      'adapter_promotion_proof_model_mismatch',
      'promotion trials mix lifecycle and action proof models',
    );
  }
  for (const field of [
    'runId', proofDigestField(model), 'sessionPartitionDigest', 'trialEvidenceDigest',
  ]) requireDistinct(verifiedTrials, field, 9);
  requireDistinct(verifiedTrials, 'inputPartitionDigest', 3);
  requireDistinct(verifiedTrials, 'deploymentIdentityDigest', 3);

  const inputCounts = counts(verifiedTrials.map(row => row.inputPartitionDigest));
  const deploymentCounts = counts(verifiedTrials.map(row => row.deploymentIdentityDigest));
  if ([...inputCounts.values()].some(value => value !== 3)
    || [...deploymentCounts.values()].some(value => value !== 3)) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_balance_invalid',
      'every input and deployment must occur in exactly three cells',
    );
  }
  const pairs = new Set(verifiedTrials.map(row => (
    `${row.inputPartitionDigest}:${row.deploymentIdentityDigest}`
  )));
  if (pairs.size !== 9) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_cartesian_invalid',
      'promotion trials do not cover the complete input by deployment Cartesian product',
    );
  }

  const inputs = [...inputCounts.keys()].sort();
  const deploymentIds = [...deploymentCounts.keys()].sort();
  const deployments = deploymentIds.map(deploymentIdentityDigest => {
    const rows = verifiedTrials.filter(row => row.deploymentIdentityDigest === deploymentIdentityDigest);
    const witnessIds = new Set(rows.map(row => row.deploymentWitnessId));
    const issuerIds = new Set(rows.map(row => row.deploymentIssuerId));
    const generations = new Set(rows.map(row => row.deploymentGeneration));
    if (witnessIds.size !== 1 || issuerIds.size !== 1 || generations.size !== 1) {
      throw new AdapterPromotionError(
        'adapter_promotion_deployment_snapshot_inconsistent',
        'all three inputs must use one exact witness snapshot for each deployment',
      );
    }
    return {
      deploymentIdentityDigest,
      deploymentIssuerId: rows[0].deploymentIssuerId,
      deploymentWitnessId: rows[0].deploymentWitnessId,
      deploymentGeneration: rows[0].deploymentGeneration,
      matchedInputs: 3,
    };
  });

  const cellFor = (input, deployment) => verifiedTrials.find(row => (
    row.inputPartitionDigest === input
      && row.deploymentIdentityDigest === deployment
  ));
  const batches = [0, 1, 2].map(offset => inputs.map((input, index) => (
    cellFor(input, deploymentIds[(index + offset) % deploymentIds.length])
  )));
  const proposals = batches.map(batch => proposeAdapterPromotionFromVerifiedEvidence(batch));
  const cells = inputs.flatMap(input => deploymentIds.map(deploymentIdentityDigest => {
    const row = cellFor(input, deploymentIdentityDigest);
    return {
      inputPartitionDigest: row.inputPartitionDigest,
      deploymentIdentityDigest: row.deploymentIdentityDigest,
      sessionPartitionDigest: row.sessionPartitionDigest,
      trialEvidenceDigest: row.trialEvidenceDigest,
      deploymentWitnessId: row.deploymentWitnessId,
      ...(model === 'action' ? {
        actionShadowDigest: row.actionShadowDigest,
        actionEvidenceRootDigest: row.actionEvidenceRootDigest,
      } : {
        lifecycleShadowDigest: row.lifecycleShadowDigest,
      }),
      ...(model === 'declared' ? {
        responseEnvelopeEvidenceRootDigest: row.responseEnvelopeEvidenceRootDigest,
      } : {}),
    };
  }));
  return {
    inputs,
    deployments,
    cells,
    proposals,
    observedShadowTargetRequests: verifiedTrials.reduce(
      (sum, row) => sum + row.observedShadowTargetRequests,
      0,
    ),
  };
}

function commonSubject(verifiedTrials) {
  const first = verifiedTrials[0];
  const model = proofModel(first);
  if (verifiedTrials.some(row => proofModel(row) !== model)) {
    throw new AdapterPromotionError(
      'adapter_promotion_proof_model_mismatch',
      'promotion trials mix lifecycle and action proof models',
    );
  }
  const fields = [
    'adapterDigest', 'falsificationDigest', 'portableProgramDigest', 'currentArtifactDigest',
    'currentOriginDigest', 'retainedSemanticRootsDigest',
    ...(model === 'declared'
      ? ['lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest'] : []),
    ...(model === 'action'
      ? ['actionShadowVerifierVersion', 'actionTopologyDigest'] : []),
  ];
  const mismatches = fields.filter(field => verifiedTrials.some(row => row[field] !== first[field]));
  if (mismatches.length > 0) {
    throw new AdapterPromotionError(
      'adapter_promotion_subject_mismatch',
      `promotion trials differ at ${mismatches.join(', ')}`,
    );
  }
  return {
    schema: 'apc-adapter-promotion-subject.v1',
    adapterDigest: first.adapterDigest,
    falsificationDigest: first.falsificationDigest,
    portableProgramDigest: first.portableProgramDigest,
    currentArtifactDigest: first.currentArtifactDigest,
    currentOriginDigest: first.currentOriginDigest,
    retainedSemanticRootsDigest: first.retainedSemanticRootsDigest,
    ...(model === 'declared' ? {
      lifecycleShadowVerifierVersion: first.lifecycleShadowVerifierVersion,
      lifecycleTopologyDigest: first.lifecycleTopologyDigest,
    } : {}),
    ...(model === 'action' ? {
      actionShadowVerifierVersion: first.actionShadowVerifierVersion,
      actionTopologyDigest: first.actionTopologyDigest,
    } : {}),
  };
}

function verifyNegativeControl(negativeControl, subject) {
  const checked = checkAdapterCurrentEvidence(negativeControl);
  validateAdapterCurrentEvidenceCheck(checked);
  const source = checked.sourceFalsification;
  const adapter = source.sourceMinimization.sourceReconciliation.adapter;
  const program = source.sourceMinimization.portableProgram;
  const mismatches = checked.comparison.mismatches;
  if (checked.status !== 'invalidated_current_evidence'
    || checked.decision.status !== 'invalidated'
    || canonicalJson(checked.decision.reasonCodes) !== canonicalJson(['artifact_identity'])
    || !Array.isArray(mismatches) || mismatches.length !== 1
    || mismatches[0].category !== 'artifact_identity'
    || mismatches[0].path !== 'graph.artifactDigest'
    || adapter.adapterDigest !== subject.adapterDigest
    || source.falsificationDigest !== subject.falsificationDigest
    || program.portableProgramDigest !== subject.portableProgramDigest
    || checked.currentSnapshot.currentOriginDigest !== subject.currentOriginDigest
    || checked.currentSnapshot.currentArtifactDigest === subject.currentArtifactDigest) {
    throw new AdapterPromotionError(
      'adapter_promotion_negative_control_invalid',
      'negative control did not independently isolate one current artifact-identity drift',
    );
  }
  const core = {
    schema: 'apc-adapter-promotion-negative-control.v1',
    status: 'invalidated_current_evidence',
    currentEvidenceCheckDigest: checked.currentEvidenceCheckDigest,
    mismatchCategories: ['artifact_identity'],
    mismatchCount: 1,
    currentArtifactDigest: checked.currentSnapshot.currentArtifactDigest,
  };
  return { ...core, negativeControlDigest: sha256(canonicalJson(core)) };
}

function validateSubject(subject, model = 'legacy') {
  exactKeys(subject, [
    'adapterDigest', 'currentArtifactDigest', 'currentOriginDigest', 'falsificationDigest',
    'portableProgramDigest', 'retainedSemanticRootsDigest', 'schema',
    ...(model === 'declared'
      ? ['lifecycleShadowVerifierVersion', 'lifecycleTopologyDigest'] : []),
    ...(model === 'action'
      ? ['actionShadowVerifierVersion', 'actionTopologyDigest'] : []),
  ], 'promotion subject');
  if (subject.schema !== 'apc-adapter-promotion-subject.v1'
    || (model === 'declared'
      && subject.lifecycleShadowVerifierVersion !== DECLARED_LIFECYCLE_SHADOW_VERSION)
    || (model === 'action'
      && subject.actionShadowVerifierVersion !== ACTION_SHADOW_VERSION)) {
    throw new AdapterPromotionError('adapter_promotion_subject_invalid', 'promotion subject is invalid');
  }
  for (const [field, value] of Object.entries(subject)) {
    if (!['schema', 'lifecycleShadowVerifierVersion', 'actionShadowVerifierVersion']
      .includes(field)) {
      requireSha256(value, `promotion subject ${field}`);
    }
  }
}

function validateGrid(grid, model = 'legacy') {
  exactKeys(grid, [
    'cellEvidenceRootDigest', 'cells', 'deploymentSnapshots', 'deployments',
    'inputPartitionDigests', 'inputPartitions', 'latinBatchProposalDigests',
    'latinBatchRootDigest', 'schema', 'sessions',
  ], 'promotion grid');
  if (grid.schema !== 'apc-adapter-promotion-grid.v1'
    || grid.inputPartitions !== 3 || grid.deploymentSnapshots !== 3 || grid.sessions !== 9
    || !Array.isArray(grid.inputPartitionDigests) || grid.inputPartitionDigests.length !== 3
    || !Array.isArray(grid.deployments) || grid.deployments.length !== 3
    || !Array.isArray(grid.cells) || grid.cells.length !== 9
    || !Array.isArray(grid.latinBatchProposalDigests)
    || grid.latinBatchProposalDigests.length !== 3) {
    throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion grid header is invalid');
  }
  if (canonicalJson(grid.inputPartitionDigests) !== canonicalJson([...grid.inputPartitionDigests].sort())
    || new Set(grid.inputPartitionDigests).size !== 3) {
    throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion inputs are not canonical');
  }
  grid.inputPartitionDigests.forEach((value, index) => requireSha256(value, `grid input ${index}`));
  const deploymentIds = [];
  for (const [index, deployment] of grid.deployments.entries()) {
    exactKeys(deployment, [
      'deploymentGeneration', 'deploymentIdentityDigest', 'deploymentIssuerId',
      'deploymentWitnessId', 'matchedInputs',
    ], `promotion deployment ${index}`);
    requireSha256(deployment.deploymentIdentityDigest, `deployment ${index} identity`);
    if (!ISSUER_ID.test(deployment.deploymentIssuerId ?? '')
      || !WITNESS_ID.test(deployment.deploymentWitnessId ?? '')
      || !Number.isInteger(deployment.deploymentGeneration)
      || deployment.deploymentGeneration < 1 || deployment.matchedInputs !== 3) {
      throw new AdapterPromotionError(
        'adapter_promotion_grid_invalid',
        `promotion deployment ${index} is invalid`,
      );
    }
    deploymentIds.push(deployment.deploymentIdentityDigest);
  }
  if (canonicalJson(deploymentIds) !== canonicalJson([...deploymentIds].sort())
    || new Set(deploymentIds).size !== 3) {
    throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion deployments are not canonical');
  }
  const sessions = new Set();
  const pairs = new Set();
  for (const [index, cell] of grid.cells.entries()) {
    exactKeys(cell, [
      'deploymentIdentityDigest', 'deploymentWitnessId', 'inputPartitionDigest',
      'sessionPartitionDigest', 'trialEvidenceDigest',
      ...(model === 'action'
        ? ['actionEvidenceRootDigest', 'actionShadowDigest']
        : ['lifecycleShadowDigest']),
      ...(model === 'declared' ? ['responseEnvelopeEvidenceRootDigest'] : []),
    ], `promotion grid cell ${index}`);
    for (const field of [
      'deploymentIdentityDigest', 'inputPartitionDigest', 'sessionPartitionDigest',
      'trialEvidenceDigest',
      ...(model === 'action'
        ? ['actionEvidenceRootDigest', 'actionShadowDigest']
        : ['lifecycleShadowDigest']),
      ...(model === 'declared' ? ['responseEnvelopeEvidenceRootDigest'] : []),
    ]) requireSha256(cell[field], `promotion grid cell ${index} ${field}`);
    if (!WITNESS_ID.test(cell.deploymentWitnessId ?? '')
      || !grid.inputPartitionDigests.includes(cell.inputPartitionDigest)
      || !deploymentIds.includes(cell.deploymentIdentityDigest)) {
      throw new AdapterPromotionError(
        'adapter_promotion_grid_invalid',
        `promotion grid cell ${index} is detached`,
      );
    }
    const deployment = grid.deployments.find(item => (
      item.deploymentIdentityDigest === cell.deploymentIdentityDigest
    ));
    if (deployment.deploymentWitnessId !== cell.deploymentWitnessId) {
      throw new AdapterPromotionError(
        'adapter_promotion_grid_invalid',
        `promotion grid cell ${index} uses the wrong deployment witness`,
      );
    }
    sessions.add(cell.sessionPartitionDigest);
    pairs.add(`${cell.inputPartitionDigest}:${cell.deploymentIdentityDigest}`);
  }
  const expectedCellOrder = [...grid.cells].sort((left, right) => (
    left.inputPartitionDigest.localeCompare(right.inputPartitionDigest)
      || left.deploymentIdentityDigest.localeCompare(right.deploymentIdentityDigest)
  ));
  if (canonicalJson(expectedCellOrder) !== canonicalJson(grid.cells)
    || sessions.size !== 9 || pairs.size !== 9) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_invalid',
      'promotion grid is not one canonical complete Cartesian product',
    );
  }
  for (const input of grid.inputPartitionDigests) {
    if (grid.cells.filter(cell => cell.inputPartitionDigest === input).length !== 3) {
      throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion input coverage is incomplete');
    }
  }
  for (const deploymentId of deploymentIds) {
    if (grid.cells.filter(cell => cell.deploymentIdentityDigest === deploymentId).length !== 3) {
      throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion deployment coverage is incomplete');
    }
  }
  grid.latinBatchProposalDigests.forEach((value, index) => (
    requireSha256(value, `Latin-batch proposal ${index}`)
  ));
  requireSha256(grid.cellEvidenceRootDigest, 'promotion grid cell root');
  requireSha256(grid.latinBatchRootDigest, 'promotion grid Latin-batch root');
  if (grid.cellEvidenceRootDigest !== sha256(canonicalJson(grid.cells))
    || grid.latinBatchRootDigest !== sha256(canonicalJson(grid.latinBatchProposalDigests))) {
    throw new AdapterPromotionError('adapter_promotion_grid_invalid', 'promotion grid roots are stale');
  }
}

function validateNegativeRecord(record) {
  exactKeys(record, [
    'currentArtifactDigest', 'currentEvidenceCheckDigest', 'mismatchCategories',
    'mismatchCount', 'negativeControlDigest', 'schema', 'status',
  ], 'promotion negative control');
  if (record.schema !== 'apc-adapter-promotion-negative-control.v1'
    || record.status !== 'invalidated_current_evidence'
    || canonicalJson(record.mismatchCategories) !== canonicalJson(['artifact_identity'])
    || record.mismatchCount !== 1) {
    throw new AdapterPromotionError(
      'adapter_promotion_negative_control_invalid',
      'promotion negative-control record is invalid',
    );
  }
  requireSha256(record.currentEvidenceCheckDigest, 'negative current-evidence check');
  requireSha256(record.currentArtifactDigest, 'negative current artifact');
  requireSha256(record.negativeControlDigest, 'negative-control digest');
  const core = clone(record);
  delete core.negativeControlDigest;
  if (record.negativeControlDigest !== sha256(canonicalJson(core))) {
    throw new AdapterPromotionError(
      'adapter_promotion_negative_control_invalid',
      'promotion negative-control digest is stale',
    );
  }
}

export function validatePromotedAdapterBody(body) {
  const model = body?.verifierVersion === ACTION_VERIFIER_VERSION
    ? 'action'
    : body?.verifierVersion === DECLARED_VERIFIER_VERSION ? 'declared' : 'legacy';
  exactKeys(body, [
    'decision', 'evidence', 'grid', 'negativeControl', 'policy', 'policyDigest',
    'portableProgram', 'previousPromotionId', 'promotionGeneration', 'schema', 'status',
    'subject', 'verifierVersion',
  ], 'promoted adapter body');
  if (body.schema !== 'apc-promoted-adapter-body.v1' || body.status !== 'adapter_promoted'
    || !new Set([
      VERIFIER_VERSION,
      DECLARED_VERIFIER_VERSION,
      ACTION_VERIFIER_VERSION,
    ]).has(body.verifierVersion)) {
    throw new AdapterPromotionError('adapter_promotion_body_invalid', 'promoted adapter header is invalid');
  }
  validateSubject(body.subject, model);
  validatePortableProgram(body.portableProgram, body.subject.portableProgramDigest);
  if (model === 'declared' && (body.portableProgram.lifecycle.schema
      !== 'apc-operation-graph-declared-lifecycle.v1'
    || operationGraphLifecycleTopologyDigest(body.portableProgram.lifecycle)
      !== body.subject.lifecycleTopologyDigest)) {
    throw new AdapterPromotionError(
      'adapter_promotion_program_topology_mismatch',
      'declared promoted program does not reproduce the signed lifecycle topology',
    );
  }
  if (model === 'action' && (body.portableProgram.lifecycle.schema
      !== 'apc-operation-graph-action-program.v1'
    || applicationActionProgramTopologyDigest(body.portableProgram.lifecycle)
      !== body.subject.actionTopologyDigest)) {
    throw new AdapterPromotionError(
      'adapter_promotion_program_topology_mismatch',
      'action promoted program does not reproduce the signed action topology',
    );
  }
  if ((model === 'legacy'
      && new Set([
        'apc-operation-graph-declared-lifecycle.v1',
        'apc-operation-graph-action-program.v1',
      ]).has(body.portableProgram.lifecycle.schema))
    || (model === 'declared'
      && body.portableProgram.lifecycle.schema === 'apc-operation-graph-action-program.v1')
    || (model === 'action'
      && body.portableProgram.lifecycle.schema !== 'apc-operation-graph-action-program.v1')) {
    throw new AdapterPromotionError(
      'adapter_promotion_proof_model_mismatch',
      'portable program cannot be relabeled under another promotion proof model',
    );
  }
  validateAdapterPromotionPolicy(body.policy);
  requireSha256(body.policyDigest, 'promotion policy digest');
  if (body.policyDigest !== sha256(canonicalJson(body.policy))
    || body.promotionGeneration !== body.policy.promotionGeneration
    || body.previousPromotionId !== body.policy.previousPromotionId) {
    throw new AdapterPromotionError('adapter_promotion_policy_invalid', 'signed promotion policy binding is invalid');
  }
  validateGrid(body.grid, model);
  validateNegativeRecord(body.negativeControl);
  if (body.negativeControl.currentArtifactDigest === body.subject.currentArtifactDigest) {
    throw new AdapterPromotionError(
      'adapter_promotion_negative_control_invalid',
      'negative control does not use a distinct artifact',
    );
  }
  const generations = body.grid.deployments.map(item => item.deploymentGeneration);
  if (Math.min(...generations) < body.policy.freshness.minimumWitnessGeneration
    || Math.max(...generations) - Math.min(...generations)
      > body.policy.freshness.maximumGenerationSpan) {
    throw new AdapterPromotionError(
      'adapter_promotion_freshness_invalid',
      'deployment witness generations fail the signed freshness policy',
    );
  }
  exactKeys(body.evidence, [
    'deploymentIdentitiesIncluded', 'materializedRequestsIncluded',
    'promotionMutationRequests', 'promotionTargetRequests', 'rawObservedValuesIncluded',
    'sessionReferencesIncluded', 'trialDescriptorPathsIncluded',
    'verifiedShadowTargetRequests',
  ], 'promotion evidence summary');
  const expectedShadowRequests = model === 'action'
    ? body.grid.cells.length
    : model === 'declared' ? body.grid.cells.length
      * body.portableProgram.lifecycle.phases.length : 36;
  if (canonicalJson(body.evidence) !== canonicalJson({
    verifiedShadowTargetRequests: expectedShadowRequests,
    promotionTargetRequests: 0,
    promotionMutationRequests: 0,
    rawObservedValuesIncluded: false,
    materializedRequestsIncluded: false,
    sessionReferencesIncluded: false,
    deploymentIdentitiesIncluded: false,
    trialDescriptorPathsIncluded: false,
  })) {
    throw new AdapterPromotionError(
      'adapter_promotion_evidence_invalid',
      'promotion evidence summary exceeds its non-authoritative boundary',
    );
  }
  exactKeys(body.decision, [
    'candidatePromoted', 'cartesianGridVerified', 'durableRollbackProtection',
    'effectDispatchAuthority', 'explicitOperatorApproval', 'freshnessPolicyPassed',
    'mayEnterWarmValidation', 'mayIssueCapability', 'negativeControlInvalidated',
    'policyDecision', 'promotedAdapterSigned', 'warmReuseAuthority',
  ], 'promotion decision');
  if (canonicalJson(body.decision) !== canonicalJson({
    explicitOperatorApproval: true,
    policyDecision: 'approve',
    cartesianGridVerified: true,
    negativeControlInvalidated: true,
    freshnessPolicyPassed: true,
    durableRollbackProtection: true,
    candidatePromoted: true,
    promotedAdapterSigned: true,
    mayEnterWarmValidation: true,
    mayIssueCapability: false,
    warmReuseAuthority: false,
    effectDispatchAuthority: false,
  })) {
    throw new AdapterPromotionError(
      'adapter_promotion_authority_invalid',
      'promoted adapter decision exceeds the R39 authority boundary',
    );
  }
  canonicalJson(body, { maxBytes: 768 * 1024 });
  return body;
}

export function signPromotedAdapter(body, signer) {
  validatePromotedAdapterBody(body);
  const checkedSigner = createAdapterPromotionSigner(signer);
  if (body.policy.promotionSignerKeyId !== checkedSigner.keyId) {
    throw new AdapterPromotionError(
      'adapter_promotion_signer_policy_mismatch',
      'promotion signer does not match the signed policy',
    );
  }
  return {
    schema: 'apc-promoted-adapter.v1',
    promotionId: promotionIdForBody(body),
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checkedSigner.keyId,
      publicKeySpki: checkedSigner.publicKeySpki,
      value: sign(null, bodyBytes(body), checkedSigner.privateKey).toString('base64'),
    },
  };
}

export function verifyPromotedAdapter(envelope, trust) {
  validateAdapterPromotionTrust(trust);
  exactKeys(envelope, ['body', 'promotionId', 'schema', 'signature'], 'promoted adapter');
  exactKeys(envelope.signature, [
    'algorithm', 'keyId', 'publicKeySpki', 'value',
  ], 'promoted adapter signature');
  validatePromotedAdapterBody(envelope.body);
  if (envelope.schema !== 'apc-promoted-adapter.v1'
    || !PROMOTION_ID.test(envelope.promotionId ?? '')
    || envelope.promotionId !== promotionIdForBody(envelope.body)
    || envelope.signature.algorithm !== 'Ed25519'
    || !KEY_ID.test(envelope.signature.keyId ?? '')
    || envelope.signature.keyId !== envelope.body.policy.promotionSignerKeyId) {
    throw new AdapterPromotionError(
      'adapter_promotion_envelope_invalid',
      'promoted adapter envelope is invalid',
    );
  }
  const trusted = trust.keys.find(item => item.keyId === envelope.signature.keyId);
  if (!trusted || trusted.publicKeySpki !== envelope.signature.publicKeySpki) {
    throw new AdapterPromotionError(
      'adapter_promotion_key_untrusted',
      'promoted adapter key is not explicitly trusted',
    );
  }
  const { publicKey } = decodePublicKey(trusted.publicKeySpki);
  let signature;
  try {
    signature = Buffer.from(envelope.signature.value, 'base64');
    if (signature.length !== 64 || signature.toString('base64') !== envelope.signature.value) {
      throw new Error('non-canonical signature');
    }
  } catch {
    throw new AdapterPromotionError(
      'adapter_promotion_signature_invalid',
      'promoted adapter signature encoding is invalid',
    );
  }
  if (!verify(null, bodyBytes(envelope.body), publicKey, signature)) {
    throw new AdapterPromotionError(
      'adapter_promotion_signature_invalid',
      'promoted adapter signature did not verify',
    );
  }
  canonicalJson(envelope, { maxBytes: 1024 * 1024 });
  return envelope.body;
}

export function promoteAdapter({
  trials,
  deploymentTrust,
  negativeControl,
  policy,
  signer,
  promotionTrust,
  capabilityPublicKeySpki,
  journal,
  explicitApproval = false,
} = {}) {
  if (explicitApproval !== true) {
    throw new AdapterPromotionError(
      'adapter_promotion_approval_required',
      'adapter promotion requires explicit operator approval',
    );
  }
  validateDeploymentWitnessTrust(deploymentTrust);
  validateAdapterPromotionPolicy(policy);
  const checkedSigner = createAdapterPromotionSigner(signer);
  validateAdapterPromotionTrust(promotionTrust);
  if (policy.promotionSignerKeyId !== checkedSigner.keyId) {
    throw new AdapterPromotionError(
      'adapter_promotion_signer_policy_mismatch',
      'configured promotion signer does not match the promotion policy',
    );
  }
  if (!promotionTrust.keys.some(item => (
    item.keyId === checkedSigner.keyId && item.publicKeySpki === checkedSigner.publicKeySpki
  ))) {
    throw new AdapterPromotionError(
      'adapter_promotion_key_untrusted',
      'configured promotion signer is absent from explicit promotion trust',
    );
  }
  decodePublicKey(capabilityPublicKeySpki, 'adapter_promotion_capability_key_invalid');
  if (capabilityPublicKeySpki === checkedSigner.publicKeySpki
    || deploymentTrust.issuers.some(item => item.publicKeySpki === checkedSigner.publicKeySpki)) {
    throw new AdapterPromotionError(
      'adapter_promotion_key_role_collision',
      'promotion key must be distinct from capability and deployment-witness issuer keys',
    );
  }
  if (!Array.isArray(trials) || trials.length !== 9) {
    throw new AdapterPromotionError(
      'adapter_promotion_grid_count_invalid',
      'adapter promotion requires exactly nine trial inputs',
    );
  }
  const verifiedTrials = trials.map(trial => verifyAdapterIndependentTrial({
    ...trial,
    deploymentTrust,
  }));
  const subject = commonSubject(verifiedTrials);
  const model = proofModel(verifiedTrials[0]);
  const {
    inputs,
    deployments,
    cells,
    proposals,
    observedShadowTargetRequests,
  } = verifyGrid(verifiedTrials);
  const generations = deployments.map(item => item.deploymentGeneration);
  if (Math.min(...generations) < policy.freshness.minimumWitnessGeneration
    || Math.max(...generations) - Math.min(...generations)
      > policy.freshness.maximumGenerationSpan) {
    throw new AdapterPromotionError(
      'adapter_promotion_freshness_invalid',
      'verified deployment witnesses fail the explicit generation freshness policy',
    );
  }
  const portableProgram = clone(
    trials[0].currentEvidenceCheck.sourceFalsification.sourceMinimization.portableProgram,
  );
  validatePortableProgram(portableProgram, subject.portableProgramDigest);
  const negativeRecord = verifyNegativeControl(negativeControl, subject);
  const latinBatchProposalDigests = proposals.map(item => item.promotionProposalDigest);
  const grid = {
    schema: 'apc-adapter-promotion-grid.v1',
    inputPartitions: 3,
    deploymentSnapshots: 3,
    sessions: 9,
    inputPartitionDigests: inputs,
    deployments,
    cells,
    latinBatchProposalDigests,
    cellEvidenceRootDigest: sha256(canonicalJson(cells)),
    latinBatchRootDigest: sha256(canonicalJson(latinBatchProposalDigests)),
  };
  const body = {
    schema: 'apc-promoted-adapter-body.v1',
    status: 'adapter_promoted',
    verifierVersion: model === 'action'
      ? ACTION_VERIFIER_VERSION
      : model === 'declared' ? DECLARED_VERIFIER_VERSION : VERIFIER_VERSION,
    subject,
    portableProgram,
    promotionGeneration: policy.promotionGeneration,
    previousPromotionId: policy.previousPromotionId,
    policy: clone(policy),
    policyDigest: sha256(canonicalJson(policy)),
    grid,
    negativeControl: negativeRecord,
    evidence: {
      verifiedShadowTargetRequests: observedShadowTargetRequests,
      promotionTargetRequests: 0,
      promotionMutationRequests: 0,
      rawObservedValuesIncluded: false,
      materializedRequestsIncluded: false,
      sessionReferencesIncluded: false,
      deploymentIdentitiesIncluded: false,
      trialDescriptorPathsIncluded: false,
    },
    decision: {
      explicitOperatorApproval: true,
      policyDecision: 'approve',
      cartesianGridVerified: true,
      negativeControlInvalidated: true,
      freshnessPolicyPassed: true,
      durableRollbackProtection: true,
      candidatePromoted: true,
      promotedAdapterSigned: true,
      mayEnterWarmValidation: true,
      mayIssueCapability: false,
      warmReuseAuthority: false,
      effectDispatchAuthority: false,
    },
  };
  const promotion = signPromotedAdapter(body, checkedSigner);
  verifyPromotedAdapter(promotion, promotionTrust);
  if (!journal || typeof journal.recordAdapterPromotion !== 'function') {
    throw new AdapterPromotionError(
      'adapter_promotion_journal_invalid',
      'adapter promotion requires an APC attempt journal',
    );
  }
  const durable = journal.recordAdapterPromotion(promotion);
  verifyPromotedAdapter(durable.promotion, promotionTrust);
  return {
    promotion: durable.promotion,
    recorded: durable.recorded,
    replayed: durable.replayed,
  };
}

export const adapterPromotionVerifierVersion = () => VERIFIER_VERSION;
export const declaredAdapterPromotionVerifierVersion = () => DECLARED_VERIFIER_VERSION;
export const applicationActionAdapterPromotionVerifierVersion = () => ACTION_VERIFIER_VERSION;
