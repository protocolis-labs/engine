import { isClientCallSiteInference } from './application-call-site-inference.mjs';
import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { requestContextMatchesWitness } from './application-request-artifact-context.mjs';
import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import {
  validateAuthenticatedDeploymentRevalidationReceipt,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  compileClientFlowAdapterCandidate,
  validateClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import { validateClosedClientFlowResult } from './client-flow-proof.mjs';
import {
  applicationOperationId,
  publicApplicationOperation,
} from './application-operation-selection.mjs';
import {
  captureStructuredOperationSelection,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import {
  signCanonicalJsonDsse,
  verifyCanonicalJsonDsse,
} from './dsse-ed25519.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const TOKEN = /^apc-operation:[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const CATALOG_SCHEMA = 'apc-authenticated-client-flow-operation-catalog.v1';
const ENVELOPE_SCHEMA = 'apc-authenticated-client-flow-operation-catalog-envelope.v1';
const OPERATION_SELECTION_SCHEMA = 'apc-structured-client-flow-operation-selection.v1';
const PAYLOAD_TYPE = 'application/vnd.apc.authenticated-client-flow-operation-catalog.v1+json';
const MAX_LIFETIME_MS = 60 * 60 * 1_000;
const DESTINATION_CONTEXT_KEYS = [
  'baseResolution', 'formRequestBaseUrl', 'interactionRequestBaseUrl', 'pageDataReadBaseUrl',
];
const REQUEST_SEMANTIC_KEYS = [
  'method', 'urlTemplate', 'sourceUrlTemplate', 'clientUrlTemplate', 'parameterNames',
  'requestArgumentNames', 'predicateArgumentNames',
  'requestTemplate', 'urlBindings', 'queryFlowProof', 'payloadFlowProof',
  'headerFlowProof', 'fetchContract', 'ambientSessionTransportProof',
  'headerSecurityIntent', 'securityMode', 'clientCall', 'sourceBinding', 'inferenceStatus', 'artifactSet', 'publicUrlTemplate',
];
const EXECUTION_PUBLIC_KEYS = [
  ...DESTINATION_CONTEXT_KEYS,
  'id', 'protocol', 'method', 'effectClass', 'urlTemplate', 'destinationProof',
  'evidence', 'parameterNames', 'requestTemplate', 'payloadFlowProof', 'headerFlowProof',
  'requestArgumentNames', 'predicateArgumentNames',
  'urlBindings', 'queryFlowProof', 'fetchContract', 'ambientSessionTransportProof',
  'headerSecurityIntent', 'securityMode', 'clientCall', 'sourceBinding', 'inferenceStatus', 'artifactSet', 'publicUrlTemplate',
];
const UNMAPPED_REASONS = new Set([
  'closed_raw_operation_missing', 'closed_raw_operation_ambiguous',
  'forge_alias_missing', 'forge_alias_ambiguous', 'request_semantics_mismatch',
  'destination_proof_mismatch', 'source_evidence_mismatch',
  'public_operation_token_ambiguous',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ClientFlowOperationCatalogError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowOperationCatalogError';
    this.code = code;
  }
}

function fail(code, message) { throw new ClientFlowOperationCatalogError(code, message); }
function productJson(value) {
  return canonicalJson(value, { maxDepth: 256, maxNodes: 2_000_000, maxBytes: 64 * 1024 * 1024 });
}
function clone(value) { return JSON.parse(productJson(value)); }
function same(left, right) { return productJson(left) === productJson(right); }
function digest(domain, value) { return sha256(`${domain}\0${productJson(value)}`); }
function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !same(Object.keys(value).sort(), [...expected].sort())) {
    fail('client_flow_operation_catalog_shape_invalid', `${field} has an invalid fixed shape`);
  }
}
/** Copy trust policy without consulting caller-owned array methods or values.
 * Downstream signature validators are therefore given only an inert array. */
function snapshotTrustedKeyIds(value) {
  if (!Array.isArray(value) || types.isProxy(value)
    || Object.getPrototypeOf(value) !== Array.prototype) {
    fail('client_flow_operation_catalog_trust_invalid', 'trusted key IDs must be an inert array');
  }
  const length = Object.getOwnPropertyDescriptor(value, 'length');
  if (!length || !Object.hasOwn(length, 'value') || !Number.isSafeInteger(length.value)
    || length.value < 1 || length.value > 128) {
    fail('client_flow_operation_catalog_trust_invalid', 'trusted key IDs are invalid');
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length.value + 1
    || keys.some(key => key !== 'length' && (typeof key !== 'string'
      || !/^(?:0|[1-9][0-9]*)$/u.test(key) || Number(key) >= length.value))) {
    fail('client_flow_operation_catalog_trust_invalid', 'trusted key IDs contain hidden fields');
  }
  const copied = [];
  for (let index = 0; index < length.value; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true
      || typeof descriptor.value !== 'string' || !KEY_ID.test(descriptor.value)) {
      fail('client_flow_operation_catalog_trust_invalid', 'trusted key IDs must be exact Ed25519 identifiers');
    }
    copied.push(descriptor.value);
  }
  if (new Set(copied).size !== copied.length) {
    fail('client_flow_operation_catalog_trust_invalid', 'trusted key IDs must be unique');
  }
  // Reparse the canonical representation so no caller-owned array/object
  // identity reaches validators that use membership checks.
  return Object.freeze(JSON.parse(canonicalJson(copied)));
}
function authority() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    lifecycleAuthority: false,
  };
}
function requestSemantics(operation) {
  const value = {};
  for (const key of REQUEST_SEMANTIC_KEYS) {
    if (operation[key] !== undefined) value[key] = clone(operation[key]);
  }
  return value;
}
function catalogJoinRequestSemantics(operation) {
  // Public reconciliation materializes an absent security mode as null.
  // Both mean no selected mode; this normalization belongs only to the
  // final-to-closed join. Raw forge digests and aliases remain byte-exact.
  return { ...requestSemantics(operation), securityMode: operation.securityMode ?? null };
}
function destinationSemantics(operation) {
  const proof = operation?.destinationProof;
  if (!proof || !(proof.status === 'proved' && !operation.clientCall || isClientCallSiteInference(operation))) return null;
  return { kind: proof.kind, transport: proof.transport, sourceClass: proof.sourceClass };
}
function destinationContext(operation) {
  return Object.fromEntries(DESTINATION_CONTEXT_KEYS
    .filter(key => operation[key] !== undefined)
    .map(key => [key, clone(operation[key])]));
}
function rawEvidenceDigest(operation) {
  return digest('APC-CLIENT-FLOW-OPERATION-CATALOG-RAW-EVIDENCE-V1', operation.evidence);
}
function rawDestinationDigest(operation) {
  return digest('APC-CLIENT-FLOW-OPERATION-CATALOG-RAW-DESTINATION-V1', operation.destinationProof);
}
function rawRequestDigest(operation) {
  return digest('APC-CLIENT-FLOW-OPERATION-CATALOG-RAW-REQUEST-V1', requestSemantics(operation));
}
function publicDigest(operation) {
  return digest('APC-CLIENT-FLOW-OPERATION-CATALOG-PUBLIC-OPERATION-V1', operation);
}
function executionPublicProjection(operation) {
  const result = {};
  for (const key of EXECUTION_PUBLIC_KEYS) {
    if (Object.hasOwn(operation, key)) result[key] = clone(operation[key]);
  }
  return result;
}
function ensureLifetime(createdAtMs, expiresAtMs) {
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= createdAtMs
    || expiresAtMs - createdAtMs > MAX_LIFETIME_MS) {
    fail('client_flow_operation_catalog_lifetime_invalid', 'catalog lifetime is invalid');
  }
}
function aliasIndex(candidate) {
  const result = new Map();
  for (const program of candidate.protocolPrograms) {
    for (const alias of program.aliases) {
      const entries = result.get(alias.operationId) ?? [];
      entries.push({
        operationId: alias.operationId,
        operationProjectionSha256: alias.operationProjectionSha256,
        programSha256: alias.programSha256,
        closureSha256s: clone(alias.closureSha256s),
        requestSemantics: clone(program.requestSemantics),
        destinationProof: clone(program.destinationProof),
      });
      result.set(alias.operationId, entries);
    }
  }
  return result;
}
function unmapped(publicOperation, reasonCode) {
  const operationId = applicationOperationId(publicOperation);
  return {
    status: 'unmapped', reasonCode, operationId, publicOperation,
    publicOperationSha256: publicDigest(publicOperation),
  };
}
function mapped(publicOperation, rawOperation, alias) {
  return {
    status: 'mapped',
    operationId: applicationOperationId(publicOperation),
    publicOperation,
    publicOperationSha256: publicDigest(publicOperation),
    rawOperationId: rawOperation.id,
    alias: {
      operationId: alias.operationId,
      operationProjectionSha256: alias.operationProjectionSha256,
      programSha256: alias.programSha256,
      closureSha256s: clone(alias.closureSha256s),
    },
    rawRequestSemanticsSha256: rawRequestDigest(rawOperation),
    rawDestinationProofSha256: rawDestinationDigest(rawOperation),
    rawEvidenceSha256: rawEvidenceDigest(rawOperation),
  };
}
function deriveOperations(operations, candidate, closedOperations) {
  if (!Array.isArray(operations) || operations.length < 1 || operations.length > 100_000) {
    fail('client_flow_operation_catalog_operations_invalid', 'catalog requires a bounded final operation list');
  }
  if (!Array.isArray(closedOperations) || closedOperations.length < 1 || closedOperations.length > 100_000) {
    fail('client_flow_operation_catalog_operations_invalid', 'catalog requires a bounded closed operation list');
  }
  const aliases = aliasIndex(candidate);
  const ids = new Map();
  for (const operation of closedOperations) {
    if (!operation || typeof operation.id !== 'string') {
      fail('client_flow_operation_catalog_operations_invalid', 'final operation list is malformed');
    }
    const entries = ids.get(operation.id) ?? [];
    entries.push(operation);
    ids.set(operation.id, entries);
  }
  const publicTokens = new Map();
  const records = operations.map(rawOperation => {
    const publicOperation = publicApplicationOperation(rawOperation);
    const token = applicationOperationId(publicOperation);
    const colliding = publicTokens.get(token) ?? 0;
    publicTokens.set(token, colliding + 1);
    const rawMatches = ids.get(rawOperation.id) ?? [];
    if (rawMatches.length === 0) return unmapped(publicOperation, 'closed_raw_operation_missing');
    if (rawMatches.length !== 1) return unmapped(publicOperation, 'closed_raw_operation_ambiguous');
    const closedOperation = rawMatches[0];
    if (!same(catalogJoinRequestSemantics(rawOperation), catalogJoinRequestSemantics(closedOperation))
      || rawOperation.protocol !== closedOperation.protocol
      || rawOperation.effectClass !== closedOperation.effectClass) {
      return unmapped(publicOperation, 'request_semantics_mismatch');
    }
    if (!same(rawOperation.destinationProof, closedOperation.destinationProof)
      || !same(destinationContext(rawOperation), destinationContext(closedOperation))) {
      return unmapped(publicOperation, 'destination_proof_mismatch');
    }
    if (!same(rawOperation.evidence, closedOperation.evidence)) {
      return unmapped(publicOperation, 'source_evidence_mismatch');
    }
    const candidates = aliases.get(rawOperation.id) ?? [];
    if (candidates.length === 0) return unmapped(publicOperation, 'forge_alias_missing');
    if (candidates.length !== 1) return unmapped(publicOperation, 'forge_alias_ambiguous');
    const alias = candidates[0];
    if (!same(requestSemantics(closedOperation), alias.requestSemantics)) {
      return unmapped(publicOperation, 'request_semantics_mismatch');
    }
    if (!same(destinationSemantics(closedOperation), alias.destinationProof)) {
      return unmapped(publicOperation, 'destination_proof_mismatch');
    }
    if (!Array.isArray(closedOperation.evidence) || closedOperation.evidence.length < 1
      || alias.closureSha256s.length < 1) {
      return unmapped(publicOperation, 'source_evidence_mismatch');
    }
    return mapped(publicOperation, closedOperation, alias);
  });
  const disambiguated = records.map(record => publicTokens.get(record.operationId) === 1
    ? record : unmapped(record.publicOperation, 'public_operation_token_ambiguous'));
  // A public token is the invocation identity. Preserve one explicit refusal
  // rather than emitting two records the caller could not distinguish.
  return [...new Map(disambiguated.map(record => [record.operationId, record])).values()]
    .sort((left, right) => compare(left.operationId, right.operationId));
}
function sourceRecord({
  candidate, witness, revalidationReceipt, createdAtMs, expiresAtMs,
  forgeInputId = null, catalogSignerKeyId,
}) {
  const predicate = witness.statement.predicate;
  return {
    schema: 'apc-authenticated-client-flow-operation-catalog-source.v1',
    applicationOrigin: predicate.applicationOrigin,
    artifactSetSha256: candidate.source.artifactSetSha256,
    coldResultSha256: candidate.source.coldResultSha256,
    candidateSha256: candidate.candidateSha256,
    candidateSourceSha256: candidate.source.sourceSha256,
    queryRootSha256: candidate.source.queryRootSha256,
    witnessSha256: witness.witnessSha256,
    revalidationReceiptSha256: revalidationReceipt.receiptSha256,
    accountBindingSha256: predicate.accountBindingSha256,
    sessionBindingSha256: predicate.sessionBindingSha256,
    witnessSignerKeyId: witness.keyId,
    revalidationSignerKeyId: revalidationReceipt.keyId,
    catalogSignerKeyId,
    forgeInputId,
    createdAtMs,
    expiresAtMs,
  };
}
function coreCatalog({
  operations, candidate, witness, revalidationReceipt, createdAtMs, expiresAtMs,
  forgeInputId = null, catalogSignerKeyId, closedOperations,
}) {
  return {
    schema: CATALOG_SCHEMA,
    status: 'bound',
    source: sourceRecord({
      candidate, witness, revalidationReceipt, createdAtMs, expiresAtMs, forgeInputId,
      catalogSignerKeyId,
    }),
    operations: deriveOperations(operations, candidate, closedOperations),
    targetRequests: 0,
    authority: authority(),
  };
}
function envelopeFromCore(core, signer) {
  const catalogSha256 = digest('APC-CLIENT-FLOW-OPERATION-CATALOG-V1', core);
  return {
    schema: ENVELOPE_SCHEMA,
    status: 'bound',
    envelope: signCanonicalJsonDsse({
      payloadType: PAYLOAD_TYPE,
      value: { ...core, catalogSha256 },
      signer,
    }),
    catalogSha256,
    targetRequests: 0,
    authority: authority(),
  };
}

/** Source-owned authenticated capture only. This attests catalog provenance,
 * never an execution or promotion authority. */
export function compileAuthenticatedClientFlowOperationCatalog(input = {}) {
  const options = snapshotStructuredOperationOptions(input, [
    'operations', 'artifacts', 'result', 'seed', 'candidate', 'witness',
    'revalidationReceipt', 'signer', 'nowMs',
  ]);
  const operations = clone(options.operations);
  const artifacts = options.artifacts;
  const result = options.result;
  const seed = options.seed ?? null;
  const candidate = options.candidate;
  const witness = options.witness;
  const revalidationReceipt = options.revalidationReceipt;
  const signer = options.signer;
  const nowMs = options.nowMs ?? Date.now();
  let checkedResult;
  let checkedCandidate;
  let checkedWitness;
  let checkedReceipt;
  try {
    checkedResult = validateClosedClientFlowResult(result);
    checkedCandidate = validateClientFlowAdapterCandidate(candidate);
    const rebuilt = compileClientFlowAdapterCandidate({ artifacts, result: checkedResult, seed });
    if (rebuilt.candidateSha256 !== checkedCandidate.candidateSha256) {
      fail('client_flow_operation_catalog_candidate_detached', 'candidate does not exactly reproject final source');
    }
    checkedWitness = validateAuthenticatedDeploymentWitness(witness, {
      trustedKeyIds: [signer?.keyId], nowMs,
    });
    checkedReceipt = validateAuthenticatedDeploymentRevalidationReceipt(revalidationReceipt, {
      witness, trustedKeyIds: [signer?.keyId], nowMs,
    });
  } catch (error) {
    if (error instanceof ClientFlowOperationCatalogError) throw error;
    fail(error.code ?? 'client_flow_operation_catalog_source_invalid',
      `catalog source is invalid: ${error.message}`);
  }
  if (checkedWitness.candidate.candidateSha256 !== checkedCandidate.candidateSha256
    || checkedReceipt.source.candidate.candidateSha256 !== checkedCandidate.candidateSha256) {
    fail('client_flow_operation_catalog_provenance_detached', 'witness or revalidation is detached from candidate');
  }
  if (![...operations, ...checkedResult.operations].every(operation => requestContextMatchesWitness(operation, checkedWitness))) {
    fail('client_flow_operation_catalog_request_context_detached', 'request context does not bind the signed entry and complete script set');
  }
  const expiresAtMs = Math.min(
    checkedWitness.statement.predicate.expiresAtMs,
    checkedReceipt.statement.predicate.expiresAtMs,
    nowMs + MAX_LIFETIME_MS,
  );
  ensureLifetime(nowMs, expiresAtMs);
  return envelopeFromCore(coreCatalog({
    operations, candidate: checkedCandidate, witness: checkedWitness,
    revalidationReceipt: checkedReceipt, createdAtMs: nowMs, expiresAtMs,
    catalogSignerKeyId: signer?.keyId, closedOperations: checkedResult.operations,
  }), signer);
}

function checkedCatalogEnvelope(value, trustedKeyIds) {
  try { value = clone(value); } catch (error) {
    fail('client_flow_operation_catalog_invalid', `operation catalog is not bounded canonical data: ${error.message}`);
  }
  exactKeys(value, ['authority', 'catalogSha256', 'envelope', 'schema', 'status', 'targetRequests'],
    'operation catalog envelope');
  if (value.schema !== ENVELOPE_SCHEMA || value.status !== 'bound' || value.targetRequests !== 0
    || !SHA256.test(value.catalogSha256 ?? '') || !same(value.authority, authority())) {
    fail('client_flow_operation_catalog_invalid', 'operation catalog envelope is invalid');
  }
  let signed;
  try {
    signed = verifyCanonicalJsonDsse({ envelope: value.envelope, payloadType: PAYLOAD_TYPE, trustedKeyIds });
  } catch (error) {
    fail(error.code ?? 'client_flow_operation_catalog_signature_invalid',
      `operation catalog signature is invalid: ${error.message}`);
  }
  const body = signed.value;
  if (!body || typeof body !== 'object' || Array.isArray(body) || body.catalogSha256 !== value.catalogSha256) {
    fail('client_flow_operation_catalog_invalid', 'operation catalog payload is detached');
  }
  const core = { ...body };
  delete core.catalogSha256;
  if (body.catalogSha256 !== digest('APC-CLIENT-FLOW-OPERATION-CATALOG-V1', core)) {
    fail('client_flow_operation_catalog_digest_invalid', 'operation catalog digest is stale');
  }
  return { wrapper: clone(value), body: clone(body), core, keyId: signed.keyId };
}

export function validateAuthenticatedClientFlowOperationCatalog(value, input = {}) {
  const options = snapshotStructuredOperationOptions(input, [
    'forgeInput', 'trustedKeyIds', 'nowMs',
  ]);
  const forgeInput = options.forgeInput;
  const trustedKeyIds = snapshotTrustedKeyIds(options.trustedKeyIds);
  const nowMs = options.nowMs ?? Date.now();
  let envelope;
  try { envelope = clone(value); } catch (error) {
    fail('client_flow_operation_catalog_invalid', `operation catalog is not bounded canonical data: ${error.message}`);
  }
  let forge;
  try {
    forge = validateAuthenticatedDeploymentForgeInput(forgeInput, { trustedKeyIds, nowMs });
  } catch (error) {
    fail(error.code ?? 'client_flow_operation_catalog_forge_invalid',
      `validated forge input is required: ${error.message}`);
  }
  const catalog = checkedCatalogEnvelope(envelope, trustedKeyIds);
  const body = catalog.body;
  exactKeys(body, ['authority', 'catalogSha256', 'operations', 'schema', 'source', 'status', 'targetRequests'],
    'operation catalog');
  if (body.schema !== CATALOG_SCHEMA || body.status !== 'bound' || body.targetRequests !== 0
    || !Array.isArray(body.operations) || body.operations.length < 1 || !same(body.authority, authority())) {
    fail('client_flow_operation_catalog_invalid', 'operation catalog body is invalid');
  }
  const provenance = forge.body.provenance;
  const witness = validateAuthenticatedDeploymentWitness(provenance.witness, { trustedKeyIds, nowMs });
  const receipt = validateAuthenticatedDeploymentRevalidationReceipt(provenance.revalidationReceipt, {
    witness: provenance.witness, trustedKeyIds, nowMs,
  });
  const source = body.source;
  exactKeys(source, [
    'accountBindingSha256', 'applicationOrigin', 'artifactSetSha256', 'candidateSha256',
    'catalogSignerKeyId',
    'candidateSourceSha256', 'coldResultSha256', 'createdAtMs', 'expiresAtMs', 'forgeInputId',
    'queryRootSha256', 'revalidationReceiptSha256', 'revalidationSignerKeyId', 'schema',
    'sessionBindingSha256', 'witnessSha256', 'witnessSignerKeyId',
  ], 'operation catalog source');
  ensureLifetime(source.createdAtMs, source.expiresAtMs);
  if (!Number.isSafeInteger(nowMs) || nowMs < source.createdAtMs || nowMs > source.expiresAtMs
    || catalog.keyId !== source.catalogSignerKeyId
    || source.forgeInputId !== null
    || source.createdAtMs < witness.statement.predicate.createdAtMs
    || source.createdAtMs < receipt.statement.predicate.revalidatedAtMs
    || source.expiresAtMs > witness.statement.predicate.expiresAtMs
    || source.expiresAtMs > receipt.statement.predicate.expiresAtMs) {
    fail('client_flow_operation_catalog_not_current', 'operation catalog is not current for forge source');
  }
  const expectedSource = sourceRecord({
    candidate: forge.body.payload.candidate, witness, revalidationReceipt: receipt,
    createdAtMs: source.createdAtMs, expiresAtMs: source.expiresAtMs,
    catalogSignerKeyId: catalog.keyId,
  });
  if (!same(source, expectedSource)) {
    fail('client_flow_operation_catalog_join_invalid', 'operation catalog source does not exactly bind the validated forge');
  }
  if (!forge.body.payload.result.operations.every(operation => requestContextMatchesWitness(operation, witness))) {
    fail('client_flow_operation_catalog_request_context_detached', 'request context does not bind the signed entry and complete script set');
  }
  const rawById = new Map();
  for (const raw of forge.body.payload.result.operations) {
    const values = rawById.get(raw.id) ?? [];
    values.push(raw);
    rawById.set(raw.id, values);
  }
  const candidateAliases = aliasIndex(forge.body.payload.candidate);
  const seen = new Set();
  let previousToken = null;
  for (const operation of body.operations) {
    if (!operation || typeof operation !== 'object' || seen.has(operation.operationId)
      || !TOKEN.test(operation.operationId ?? '')
      || previousToken !== null && compare(previousToken, operation.operationId) >= 0) {
      fail('client_flow_operation_catalog_join_invalid', 'operation catalog records are duplicate or malformed');
    }
    seen.add(operation.operationId);
    previousToken = operation.operationId;
    if (operation.status === 'mapped') {
      exactKeys(operation, [
        'alias', 'operationId', 'publicOperation', 'publicOperationSha256', 'rawDestinationProofSha256',
        'rawEvidenceSha256', 'rawOperationId', 'rawRequestSemanticsSha256', 'status',
      ], 'mapped catalog operation');
      const raw = rawById.get(operation.rawOperationId) ?? [];
      const aliases = candidateAliases.get(operation.rawOperationId) ?? [];
      if (raw.length !== 1 || aliases.length !== 1
        || !same(operation.alias, {
          operationId: aliases[0].operationId,
          operationProjectionSha256: aliases[0].operationProjectionSha256,
          programSha256: aliases[0].programSha256,
          closureSha256s: aliases[0].closureSha256s,
        })
        || rawRequestDigest(raw[0]) !== operation.rawRequestSemanticsSha256
        || rawDestinationDigest(raw[0]) !== operation.rawDestinationProofSha256
        || rawEvidenceDigest(raw[0]) !== operation.rawEvidenceSha256
        || !same(requestSemantics(raw[0]), aliases[0].requestSemantics)
        || !same(destinationSemantics(raw[0]), aliases[0].destinationProof)
        || !Array.isArray(raw[0].evidence) || raw[0].evidence.length < 1
        || aliases[0].closureSha256s.length < 1
        || !same(publicApplicationOperation(operation.publicOperation), operation.publicOperation)
        || !same(
          executionPublicProjection(operation.publicOperation),
          executionPublicProjection(publicApplicationOperation(raw[0])),
        )
        || applicationOperationId(operation.publicOperation) !== operation.operationId
        || publicDigest(operation.publicOperation) !== operation.publicOperationSha256) {
        fail('client_flow_operation_catalog_join_invalid', 'mapped operation is detached from validated forge');
      }
    } else if (operation.status === 'unmapped') {
      exactKeys(operation, ['operationId', 'publicOperation', 'publicOperationSha256', 'reasonCode', 'status'],
        'unmapped catalog operation');
      if (!UNMAPPED_REASONS.has(operation.reasonCode)) {
        fail('client_flow_operation_catalog_join_invalid', 'unmapped operation reason is invalid');
      }
      const snapshot = publicApplicationOperation(operation.publicOperation);
      if (!same(snapshot, operation.publicOperation)
        || applicationOperationId(snapshot) !== operation.operationId
        || publicDigest(snapshot) !== operation.publicOperationSha256) {
        fail('client_flow_operation_catalog_join_invalid', 'unmapped public operation is not token-bound');
      }
    } else {
      fail('client_flow_operation_catalog_join_invalid', 'operation catalog status is invalid');
    }
  }
  const mappedOperations = body.operations.filter(item => item.status === 'mapped').map(clone);
  const unmappedReasons = {};
  for (const operation of body.operations.filter(item => item.status === 'unmapped')) {
    unmappedReasons[operation.reasonCode] = (unmappedReasons[operation.reasonCode] ?? 0) + 1;
  }
  return deepFreeze({
    catalog: clone(body), forgeInput: forge, keyId: catalog.keyId, mappedOperations,
    mappingSummary: {
      total: body.operations.length,
      mapped: mappedOperations.length,
      unmapped: body.operations.length - mappedOperations.length,
      mappingStatus: mappedOperations.length === 0 ? 'none_mapped'
        : mappedOperations.length === body.operations.length ? 'all_mapped' : 'partially_mapped',
      unmappedReasons,
    },
  });
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

function structuredSelectionSource(checked) {
  return {
    catalogSha256: checked.catalog.catalogSha256,
    candidateSha256: checked.catalog.source.candidateSha256,
    candidateSourceSha256: checked.catalog.source.candidateSourceSha256,
    applicationOrigin: checked.catalog.source.applicationOrigin,
    accountBindingSha256: checked.catalog.source.accountBindingSha256,
    sessionBindingSha256: checked.catalog.source.sessionBindingSha256,
    witnessSha256: checked.catalog.source.witnessSha256,
    revalidationReceiptSha256: checked.catalog.source.revalidationReceiptSha256,
    forgeInputId: checked.forgeInput.body.inputId,
    catalogSignerKeyId: checked.catalog.source.catalogSignerKeyId,
    catalogExpiresAtMs: checked.catalog.source.expiresAtMs,
    forgeExpiresAtMs: checked.forgeInput.body.expiresAtMs,
  };
}

function structuredOperationBinding(operation) {
  return {
    operationId: operation.operationId,
    publicOperationSha256: operation.publicOperationSha256,
    rawOperationId: operation.rawOperationId,
    operationProjectionSha256: operation.alias.operationProjectionSha256,
    programSha256: operation.alias.programSha256,
    closureSha256s: [...operation.alias.closureSha256s],
    effectClass: operation.publicOperation.effectClass,
    argumentNames: [...new Set(operation.publicOperation.parameterNames ?? [])].sort(compare),
    ...(operation.publicOperation.requestArgumentNames !== undefined ? {
      requestArgumentNames: clone(operation.publicOperation.requestArgumentNames),
      predicateArgumentNames: clone(operation.publicOperation.predicateArgumentNames),
    } : {}),
  };
}

/** Bind exactly one caller-selected public token to its current signed source
 * projection. This is an inert admission record: it neither creates a graph
 * nor grants dispatch, lifecycle, or promotion authority. */
export function compileStructuredClientFlowOperationSelection(input = {}) {
  const top = snapshotStructuredOperationOptions(input, [
    'forgeInput', 'operationCatalog', 'selectedOperationId', 'arguments', 'trustedKeyIds', 'nowMs',
  ]);
  const nowMs = top.nowMs ?? Date.now();
  const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, {
    forgeInput: top.forgeInput, trustedKeyIds: top.trustedKeyIds, nowMs,
  });
  const captured = captureStructuredOperationSelection({
    selectedOperationId: top.selectedOperationId,
    arguments: top.arguments ?? {},
    executeRead: false,
  });
  const operation = checked.catalog.operations.find(item => item.operationId === captured.selectedOperationId);
  if (!operation || operation.status !== 'mapped') {
    fail('client_flow_operation_selection_operation_unmapped',
      'selected operation must be one exact mapped public token');
  }
  const binding = { ...structuredOperationBinding(operation), method: operation.publicOperation.method };
  const supplied = Object.keys(captured.arguments).sort(compare);
  if (!same(binding.argumentNames, supplied)) {
    fail('client_flow_operation_selection_contract_invalid',
      'selected operation requires exactly its public argument names');
  }
  const core = {
    schema: OPERATION_SELECTION_SCHEMA,
    source: structuredSelectionSource(checked),
    operation: binding,
    argumentNames: supplied,
    argumentsSha256: captured.binding.argumentsSha256,
    authority: authority(),
  };
  return deepFreeze({
    ...core,
    selectionSha256: digest('APC-STRUCTURED-CLIENT-FLOW-OPERATION-SELECTION-V1', core),
  });
}

/** Rebuild an inert single-operation selection from current signed source and
 * supplied exact arguments. The retained digest is only a commitment; it is
 * never accepted as a substitute for this fresh source join. */
export function validateStructuredClientFlowOperationSelection(value, input = {}) {
  const top = snapshotStructuredOperationOptions(input, [
    'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds', 'nowMs',
  ]);
  let selection;
  try { selection = clone(value); } catch (error) {
    fail('client_flow_operation_selection_invalid',
      `selected operation record is not bounded canonical data: ${error.message}`);
  }
  exactKeys(selection, [
    'argumentNames', 'argumentsSha256', 'authority', 'operation', 'schema', 'selectionSha256', 'source',
  ], 'selected operation record');
  if (selection.schema !== OPERATION_SELECTION_SCHEMA || !same(selection.authority, authority())) {
    fail('client_flow_operation_selection_invalid', 'selected operation record is invalid');
  }
  exactKeys(selection.operation, [
    'argumentNames', 'closureSha256s', 'effectClass', 'method', 'operationId',
    'operationProjectionSha256', 'programSha256', 'publicOperationSha256', 'rawOperationId',
    ...(selection.operation && Object.hasOwn(selection.operation, 'requestArgumentNames')
      ? ['requestArgumentNames', 'predicateArgumentNames'] : []),
  ], 'selected operation binding');
  if (typeof selection.operation.operationId !== 'string' || !TOKEN.test(selection.operation.operationId)) {
    fail('client_flow_operation_selection_invalid', 'selected operation token is invalid');
  }
  const rebuilt = compileStructuredClientFlowOperationSelection({
    forgeInput: top.forgeInput,
    operationCatalog: top.operationCatalog,
    selectedOperationId: selection.operation.operationId,
    arguments: top.arguments ?? {},
    trustedKeyIds: top.trustedKeyIds,
    nowMs: top.nowMs ?? Date.now(),
  });
  if (!same(selection, rebuilt)) {
    fail('client_flow_operation_selection_invalid',
      'selected operation record is detached from current signed source or supplied arguments');
  }
  return rebuilt;
}

/** Explicit three-role structured selection. It contains no authority and does
 * not lower or execute a lifecycle; a later component must make that decision. */
export function compileStructuredClientFlowLifecycleSelection(input = {}) {
  const top = snapshotStructuredOperationOptions(input, [
    'forgeInput', 'operationCatalog', 'selectedOperations', 'arguments', 'trustedKeyIds', 'nowMs',
  ]);
  const nowMs = top.nowMs ?? Date.now();
  const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, {
    forgeInput: top.forgeInput, trustedKeyIds: top.trustedKeyIds, nowMs,
  });
  const roles = snapshotStructuredOperationOptions(top.selectedOperations, ['provision', 'readback', 'cleanup']);
  if (['provision', 'readback', 'cleanup'].some(role =>
    typeof roles[role] !== 'string' || !TOKEN.test(roles[role]))
    || new Set([roles.provision, roles.readback, roles.cleanup]).size !== 3) {
    fail('client_flow_lifecycle_selection_roles_invalid', 'lifecycle roles require three distinct exact public tokens');
  }
  const captured = captureStructuredOperationSelection({
    selectedOperationId: roles.provision, arguments: top.arguments ?? {}, executeRead: false,
  });
  const byToken = new Map(checked.catalog.operations.map(item => [item.operationId, item]));
  const selected = ['provision', 'readback', 'cleanup'].map(role => {
    const operation = byToken.get(roles[role]);
    if (!operation || operation.status !== 'mapped') {
      fail('client_flow_lifecycle_selection_operation_unmapped', `${role} must select one mapped public operation`);
    }
    return { role, operation };
  });
  const requiredMethods = { provision: new Set(['POST', 'PUT']), readback: new Set(['GET']), cleanup: new Set(['DELETE']) };
  // This resolver's v1 lifecycle grammar is not an inference of caller intent
  // or effect authority. Both the explicit role and proved effect must agree;
  // the later lifecycle admission still has to establish actual compatibility.
  const requiredEffects = { provision: 'mutation', readback: 'read', cleanup: 'mutation' };
  const union = [...new Set(selected.flatMap(({ operation }) => operation.publicOperation.parameterNames ?? []))]
    .sort(compare);
  const supplied = Object.keys(captured.arguments).sort(compare);
  if (selected.some(({ role, operation }) => !requiredMethods[role].has(operation.publicOperation.method)
      || operation.publicOperation.effectClass !== requiredEffects[role])
    || new Set(selected.map(({ operation }) => operation.rawOperationId)).size !== selected.length
    || !same(union, supplied)) {
    fail('client_flow_lifecycle_selection_contract_invalid',
      'lifecycle roles or exact argument-name union do not match mapped public operations');
  }
  const rolesBinding = Object.fromEntries(selected.map(({ role, operation }) => [role,
    structuredOperationBinding(operation),
  ]));
  const core = {
    schema: 'apc-structured-client-flow-lifecycle-selection.v1',
    source: structuredSelectionSource(checked),
    roles: rolesBinding,
    argumentNames: supplied,
    argumentsSha256: captured.binding.argumentsSha256,
    authority: authority(),
  };
  return deepFreeze({ ...core, selectionSha256: digest('APC-STRUCTURED-CLIENT-FLOW-LIFECYCLE-SELECTION-V1', core) });
}
