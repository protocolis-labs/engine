import { isClientCallSiteInference } from './application-call-site-inference.mjs';
import { createHash } from 'node:crypto';

import { signCapability } from './capability-artifact.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  MAX_VERIFIED_READ_RESPONSE_BYTES,
  VERIFIED_READ_SECURITY_POLICY_VERSION,
} from './read-policy.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/u;
const COMPILER_VERSION = '0.8.0';
const PROOF_BINDING_FIELDS = new Set(['baselineBinding', 'shadowBinding', 'sourceFetchBinding']);
const REQUEST_KEYS = [
  'operationId', 'method', 'url', 'headers', 'body', 'bodySha256', 'bodyBytes', 'requestDigest',
];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

export class ExactReadCapabilityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ExactReadCapabilityError';
    this.code = code;
  }
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
}

function checkedOrigin(input) {
  let origin;
  try {
    origin = new URL(input);
  } catch {
    origin = null;
  }
  if (!origin || origin.origin !== input || origin.username || origin.password
    || origin.hash || !['http:', 'https:'].includes(origin.protocol)) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_origin_invalid',
      'exact-read capability requires one canonical HTTP(S) origin',
    );
  }
  return origin.origin;
}

function checkedStatuses(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 32
    || input.some(status => !Number.isInteger(status) || status < 100 || status > 599)) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_statuses_invalid',
      'exact-read capability requires a bounded exact response-status set',
    );
  }
  const values = [...new Set(input)].sort((left, right) => left - right);
  if (canonicalJson(values) !== canonicalJson(input)) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_statuses_invalid',
      'exact-read response statuses must be unique and canonical',
    );
  }
  return values;
}

function checkedRequest(input, origin, operationId) {
  if (!exactKeys(input, REQUEST_KEYS)
    || input.operationId !== operationId || input.method !== 'GET'
    || input.body !== null || input.bodyBytes !== 0
    || input.bodySha256 !== sha256(Buffer.alloc(0))
    || !input.headers || typeof input.headers !== 'object'
    || Array.isArray(input.headers) || !SHA256_HEX.test(input.requestDigest ?? '')) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_request_invalid',
      'exact-read capability request is malformed or not one bodyless GET',
    );
  }
  let url;
  try {
    url = new URL(input.url);
  } catch {
    url = null;
  }
  const requestFact = {
    nodeId: input.operationId,
    method: input.method,
    url: input.url,
    headers: input.headers,
    bodySha256: input.bodySha256,
    bodyBytes: input.bodyBytes,
  };
  if (!url || url.href !== input.url || url.origin !== origin
    || url.username || url.password || url.hash
    || sha256(canonicalJson(requestFact)) !== input.requestDigest) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_request_invalid',
      'exact-read capability request left its origin or has a stale digest',
    );
  }
  return clone(input);
}

function checkedSourceOperation(input, origin, operationId) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || input.id !== operationId || input.method !== 'GET'
    || input.effectClass !== 'read' || typeof input.baseResolution !== 'string'
    || !(input.destinationProof?.status === 'proved' && !input.clientCall || isClientCallSiteInference(input))
    || input.destinationProof?.targetOrigin !== origin
    || !SHA256_HEX.test(input.destinationProof?.evidenceDigest ?? '')) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_source_invalid',
      'exact-read capability lacks one exact current read operation',
    );
  }
  return input;
}

export function compileExactReadCapability({
  sourceOperation,
  request: requestInput,
  acceptedStatuses: statusInput,
  origin: originInput,
  sessionScopeId,
  artifactDigest,
  proposalDigest,
  proofStateSchema,
  proofBinding,
  bindingField,
  signer,
} = {}) {
  const origin = checkedOrigin(originInput);
  const operationId = sourceOperation?.id;
  if (!NAME.test(operationId ?? '') || typeof sessionScopeId !== 'string'
    || sessionScopeId.length < 16 || !SHA256_HEX.test(artifactDigest ?? '')
    || !SHA256_HEX.test(proposalDigest ?? '')
    || typeof proofStateSchema !== 'string' || proofStateSchema.length < 1
    || !proofBinding || typeof proofBinding !== 'object' || Array.isArray(proofBinding)
    || !PROOF_BINDING_FIELDS.has(bindingField)
    || !signer) {
    throw new ExactReadCapabilityError(
      'exact_read_capability_input_invalid',
      'exact-read capability identity or proof binding is invalid',
    );
  }
  const source = checkedSourceOperation(sourceOperation, origin, operationId);
  const request = checkedRequest(requestInput, origin, operationId);
  const acceptedStatuses = checkedStatuses(statusInput);
  const operation = {
    id: source.id,
    index: 0,
    role: 'read',
    method: 'GET',
    urlTemplate: request.url,
    baseResolution: source.baseResolution,
    ...(isClientCallSiteInference(source) ? { inferenceStatus: 'inferred_from_client_code' } : {}),
    destinationProof: clone(source.destinationProof),
    bindings: [],
    representation: source.representation ?? 'bundle',
    response: clone(source.response ?? { decoder: 'unknown', projections: [] }),
    evidenceDigest: source.destinationProof.evidenceDigest,
  };
  const argumentContract = {
    schema: 'apc-named-arguments.v1',
    names: [],
    valueType: 'string',
    maximumUtf8BytesEach: 4_096,
  };
  const candidateCore = {
    proposalDigest,
    argumentContract,
    operations: [operation],
    transitions: [],
  };
  const exactReadBinding = {
    schema: 'apc-exact-read-binding.v1',
    operationId,
    requestDigest: request.requestDigest,
    successStatuses: acceptedStatuses,
    maximumResponseBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
    automaticRedispatch: false,
  };
  const candidateDigest = sha256(canonicalJson(candidateCore));
  const binding = clone(proofBinding);
  const body = {
    schema: 'uwc-capability-body.v1',
    capabilityClass: 'read',
    compilerVersion: COMPILER_VERSION,
    securityPolicyVersion: VERIFIED_READ_SECURITY_POLICY_VERSION,
    origin,
    sessionScopeId,
    artifactDigest,
    candidateDigest,
    issuedAtGeneration: signer.generation,
    argumentContract,
    operationGraph: {
      schema: 'uwc-operation-graph.v1',
      operations: [operation],
      transitions: [],
      mutationOperationId: null,
      readbackOperationId: null,
    },
    effectModel: {
      classification: 'read_only',
      permittedMethods: ['GET'],
      maximumOperations: 1,
      bodyAuthority: false,
    },
    verifierPlan: {
      status: 'response_evidence',
      requestDigestBound: true,
      bodyDigestVerified: true,
      redirectsRefused: true,
      transitionScalarsUnique: true,
      maximumResponseBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
    },
    provenance: {
      proofStateSchema,
      proofStateDigest: sha256(canonicalJson(binding)),
      proposalDigest,
      exactOperationEvidenceDigests: [operation.evidenceDigest],
    },
    invalidationKeys: {
      artifactDigest,
      candidateDigest,
      origin,
      sessionScopeId,
      securityPolicyVersion: VERIFIED_READ_SECURITY_POLICY_VERSION,
    },
    exactReadBinding,
    [bindingField]: binding,
  };
  return signCapability(body, signer);
}

export const exactReadCapabilityConstants = Object.freeze({
  compilerVersion: COMPILER_VERSION,
  maximumResponseBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
});
