import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { verifyCanonicalJsonDsse } from './dsse-ed25519.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PAYLOAD_TYPE =
  'application/vnd.apc.client-flow-lifecycle-baseline-receipt.v1+json';
const ABSENCE_BASELINE_STATUS = new Set([404, 410]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ClientFlowLifecycleBaselineError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleBaselineError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 64 * 1024 * 1024,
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
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

export function clientFlowLifecycleBaselineAuthorityBoundary() {
  return {
    evidenceOnly: true,
    approvalAuthority: false,
    applyAuthority: false,
    mutationAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    lifecycleAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function jsonShape(value, budget, depth = 0) {
  budget.nodes += 1;
  if (depth > 32 || budget.nodes > 10_000) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_response_shape_budget',
      'baseline JSON response exceeded its structural shape budget',
    );
  }
  if (value === null) return { type: 'null' };
  if (Array.isArray(value)) {
    const itemDigests = [...new Set(value.map(item =>
      sha256(productJson(jsonShape(item, budget, depth + 1)))))]
      .sort();
    return { type: 'array', itemShapeDigests: itemDigests };
  }
  if (typeof value === 'object') {
    return {
      type: 'object',
      fields: Object.entries(value).sort(([left], [right]) =>
        left.localeCompare(right)).map(([key, item]) => ({
        keySha256: sha256(key),
        shape: jsonShape(item, budget, depth + 1),
      })),
    };
  }
  if (['boolean', 'number', 'string'].includes(typeof value)) {
    return { type: typeof value };
  }
  throw new ClientFlowLifecycleBaselineError(
    'client_flow_lifecycle_baseline_response_shape_invalid',
    'baseline JSON response contains an unsupported value',
  );
}

export function fingerprintClientFlowLifecycleOutcome({
  status,
  body,
  headers = {},
} = {}) {
  const bytes = Buffer.isBuffer(body) ? body : null;
  if (!Number.isInteger(status) || status < 100 || status > 599 || bytes === null
    || !headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_outcome_invalid',
      'lifecycle outcome fingerprint requires one exact HTTP response',
    );
  }
  const contentType = String(headers['content-type'] ?? '')
    .split(';', 1)[0].trim().toLowerCase();
  let representation;
  let shape;
  if (bytes.length === 0) {
    representation = 'empty';
    shape = { type: 'empty' };
  } else if (/^(?:application|text)\/(?:[^+]+\+)?json$/u.test(contentType)) {
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new ClientFlowLifecycleBaselineError(
        'client_flow_lifecycle_baseline_json_invalid',
        'baseline response declared JSON but its exact bytes do not parse',
      );
    }
    representation = 'json';
    shape = jsonShape(parsed, { nodes: 0 });
  } else {
    representation = bytes.includes(0) ? 'binary' : 'text';
    shape = { type: representation };
  }
  const fingerprint = {
    status,
    representation,
    representationShapeSha256: sha256(productJson(shape)),
    contentTypeSha256: sha256(contentType),
  };
  return {
    status,
    observedRepresentation: representation,
    bodySha256: sha256(bytes),
    decodedBytes: bytes.length,
    contentTypeSha256: fingerprint.contentTypeSha256,
    representationShapeSha256: fingerprint.representationShapeSha256,
    outcomeFingerprintSha256: sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-OUTCOME-V1\0${productJson(fingerprint)}`,
    ),
    rawBodyIncluded: false,
  };
}

function validateOutcome(value) {
  exactKeys(value, [
    'bodySha256', 'contentTypeSha256', 'declarationDisposition',
    'declaredRepresentations', 'decodedBytes', 'observedRepresentation',
    'outcomeFingerprintSha256', 'rawBodyIncluded',
    'representationShapeSha256', 'status',
  ], 'baseline outcome');
  if (!Number.isInteger(value.status) || value.status < 400 || value.status > 499
    || !ABSENCE_BASELINE_STATUS.has(value.status)
    || !['binary', 'empty', 'json', 'text'].includes(value.observedRepresentation)
    || !Array.isArray(value.declaredRepresentations)
    || value.declaredRepresentations.some(item => !['empty', 'json'].includes(item))
    || !sameJson(value.declaredRepresentations,
      [...new Set(value.declaredRepresentations)].sort())
    || !['matched_current_declaration',
      'live_representation_quarantines_weaker_declaration']
      .includes(value.declarationDisposition)
    || !Number.isSafeInteger(value.decodedBytes) || value.decodedBytes < 0
    || !SHA256_HEX.test(value.bodySha256 ?? '')
    || !SHA256_HEX.test(value.contentTypeSha256 ?? '')
    || !SHA256_HEX.test(value.representationShapeSha256 ?? '')
    || !SHA256_HEX.test(value.outcomeFingerprintSha256 ?? '')
    || value.rawBodyIncluded !== false) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_outcome_invalid',
      'baseline outcome is invalid or contains unproved semantics',
    );
  }
}

export function validateAuthenticatedClientFlowLifecycleBaselineReceipt(input, {
  trustedKeyIds,
} = {}) {
  const value = clone(input);
  exactKeys(value, [
    'authority', 'envelope', 'mutationRequests', 'receiptSha256', 'schema',
    'status', 'targetRequests',
  ], 'baseline receipt');
  let verified;
  try {
    verified = verifyCanonicalJsonDsse({
      envelope: value.envelope,
      payloadType: PAYLOAD_TYPE,
      trustedKeyIds,
      maximumPayloadBytes: 2 * 1024 * 1024,
    });
  } catch (error) {
    throw new ClientFlowLifecycleBaselineError(
      error.code ?? 'client_flow_lifecycle_baseline_signature_invalid',
      `baseline receipt signature is invalid: ${error.message}`,
    );
  }
  const payload = verified.value;
  exactKeys(payload, [
    'accountBindingSha256', 'argumentDigest', 'authority', 'automaticRedispatch',
    'baselineProbeDigest', 'bindingDigest', 'capabilityId',
    'credentialsMode', 'declarationPrecedence', 'forgeInputId',
    'journalAttemptId', 'motifCandidateId', 'motifSetSha256',
    'mutationRequests', 'observedAtMs', 'operationId', 'outcome',
    'payloadDigest', 'rawArgumentValuesIncluded', 'rawResponseBodyIncluded',
    'relation', 'requestDigest', 'schema', 'sessionScopeId', 'status',
    'targetRequests', 'targetUrlSha256', 'witnessSha256',
  ], 'baseline receipt payload');
  validateOutcome(payload.outcome);
  const core = clone(payload);
  delete core.payloadDigest;
  if (value.schema !== 'apc-client-flow-lifecycle-baseline-receipt.v1'
    || value.status !== 'observed_pre_effect_baseline'
    || payload.schema !== 'apc-client-flow-lifecycle-baseline-receipt-payload.v1'
    || payload.status !== value.status
    || value.receiptSha256 !== verified.payloadSha256
    || !SHA256_HEX.test(value.receiptSha256 ?? '')
    || !SHA256_HEX.test(payload.payloadDigest ?? '')
    || payload.payloadDigest !== sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-RECEIPT-V1\0${productJson(core)}`,
    )
    || !SHA256_HEX.test(payload.forgeInputId ?? '')
    || !SHA256_HEX.test(payload.witnessSha256 ?? '')
    || !SHA256_HEX.test(payload.motifSetSha256 ?? '')
    || typeof payload.motifCandidateId !== 'string'
    || !SHA256_HEX.test(payload.baselineProbeDigest ?? '')
    || !SHA256_HEX.test(payload.bindingDigest ?? '')
    || !SHA256_HEX.test(payload.accountBindingSha256 ?? '')
    || typeof payload.sessionScopeId !== 'string' || payload.sessionScopeId.length < 16
    || !SHA256_HEX.test(payload.argumentDigest ?? '')
    || typeof payload.operationId !== 'string' || payload.operationId.length < 1
    || !SHA256_HEX.test(payload.requestDigest ?? '')
    || !SHA256_HEX.test(payload.targetUrlSha256 ?? '')
    || !/^cap_sha256:[a-f0-9]{64}$/u.test(payload.capabilityId ?? '')
    || typeof payload.journalAttemptId !== 'string'
    || !['same-origin', 'include'].includes(payload.credentialsMode)
    || payload.relation
      !== 'non_success_baseline_then_verified_requested_state_then_restore_same_outcome'
    || payload.declarationPrecedence
      !== 'verified_live_behavior_over_shipped_artifact_over_current_description_over_inference'
    || !Number.isSafeInteger(payload.observedAtMs) || payload.observedAtMs < 0
    || payload.targetRequests !== 1 || payload.mutationRequests !== 0
    || payload.automaticRedispatch !== false
    || payload.rawArgumentValuesIncluded !== false
    || payload.rawResponseBodyIncluded !== false
    || !sameJson(payload.authority, clientFlowLifecycleBaselineAuthorityBoundary())
    || value.targetRequests !== 1 || value.mutationRequests !== 0
    || !sameJson(value.authority, clientFlowLifecycleBaselineAuthorityBoundary())) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_receipt_invalid',
      'baseline receipt is invalid, detached, or authoritative',
    );
  }
  return value;
}

export function compileClientFlowLifecycleBaselineEvidence(receiptInput, {
  trustedKeyIds,
} = {}) {
  const receipt = validateAuthenticatedClientFlowLifecycleBaselineReceipt(
    receiptInput,
    { trustedKeyIds },
  );
  const payload = JSON.parse(Buffer.from(receipt.envelope.payload, 'base64'));
  const core = {
    role: 'authenticated-live-baseline',
    sha256: receipt.receiptSha256,
    sourceUrl: `apc-evidence://lifecycle-baseline/${receipt.receiptSha256}`,
    representation: 'signed-value-free-outcome',
    provenance: {
      mode: 'broker-bound-exact-read',
      generatedAnchorValid: true,
      signerKeyId: receipt.envelope.signatures[0].keyid,
      motifSetSha256: payload.motifSetSha256,
      motifCandidateId: payload.motifCandidateId,
      accountBindingSha256: payload.accountBindingSha256,
      argumentDigest: payload.argumentDigest,
      requestDigest: payload.requestDigest,
      targetUrlSha256: payload.targetUrlSha256,
      status: payload.outcome.status,
      observedRepresentation: payload.outcome.observedRepresentation,
      contentTypeSha256: payload.outcome.contentTypeSha256,
      representationShapeSha256: payload.outcome.representationShapeSha256,
      outcomeFingerprintSha256: payload.outcome.outcomeFingerprintSha256,
    },
  };
  return validateClientFlowLifecycleBaselineEvidence(core);
}

export function validateClientFlowLifecycleBaselineEvidence(input) {
  const value = clone(input);
  exactKeys(value, ['provenance', 'representation', 'role', 'sha256', 'sourceUrl'],
    'lifecycle baseline evidence');
  exactKeys(value.provenance, [
    'accountBindingSha256', 'argumentDigest', 'contentTypeSha256',
    'generatedAnchorValid', 'mode', 'motifCandidateId', 'motifSetSha256',
    'observedRepresentation', 'outcomeFingerprintSha256', 'requestDigest',
    'representationShapeSha256', 'signerKeyId', 'status', 'targetUrlSha256',
  ], 'lifecycle baseline evidence provenance');
  const provenance = value.provenance;
  if (value.role !== 'authenticated-live-baseline'
    || value.representation !== 'signed-value-free-outcome'
    || value.sourceUrl !== `apc-evidence://lifecycle-baseline/${value.sha256}`
    || !SHA256_HEX.test(value.sha256 ?? '')
    || provenance.mode !== 'broker-bound-exact-read'
    || provenance.generatedAnchorValid !== true
    || !/^uwc-ed25519:[a-f0-9]{32}$/u.test(provenance.signerKeyId ?? '')
    || !SHA256_HEX.test(provenance.motifSetSha256 ?? '')
    || typeof provenance.motifCandidateId !== 'string'
    || provenance.motifCandidateId.length < 1
    || !SHA256_HEX.test(provenance.accountBindingSha256 ?? '')
    || !SHA256_HEX.test(provenance.argumentDigest ?? '')
    || !SHA256_HEX.test(provenance.requestDigest ?? '')
    || !SHA256_HEX.test(provenance.targetUrlSha256 ?? '')
    || !Number.isInteger(provenance.status)
    || !ABSENCE_BASELINE_STATUS.has(provenance.status)
    || !['binary', 'empty', 'json', 'text'].includes(
      provenance.observedRepresentation,
    )
    || !SHA256_HEX.test(provenance.contentTypeSha256 ?? '')
    || !SHA256_HEX.test(provenance.representationShapeSha256 ?? '')
    || !SHA256_HEX.test(provenance.outcomeFingerprintSha256 ?? '')) {
    throw new ClientFlowLifecycleBaselineError(
      'client_flow_lifecycle_baseline_evidence_invalid',
      'lifecycle baseline evidence is invalid or detached',
    );
  }
  return value;
}

export const clientFlowLifecycleBaselineConstants = Object.freeze({
  payloadType: PAYLOAD_TYPE,
  acceptedBaselineStatuses: Object.freeze([...ABSENCE_BASELINE_STATUS].sort()),
});
