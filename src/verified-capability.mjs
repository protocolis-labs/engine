import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { signCapability, verifyCapability } from './capability-artifact.mjs';

const READ_METHODS = new Set(['GET', 'HEAD']);
const FORBIDDEN_REQUEST_HEADERS = new Set([
  'authorization',
  'cookie',
  'connection',
  'content-length',
  'host',
  'proxy-authorization',
  'transfer-encoding',
]);
const MAX_REQUESTS = 8;
const MAX_VALUE_DEPTH = 64;

export class VerifiedCapabilityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VerifiedCapabilityError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function assertString(value, field, maximum = 4096) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new VerifiedCapabilityError('capability_lowering_invalid', `${field} must be a bounded nonempty string`);
  }
}

function responseReferences(value, result = new Set(), depth = 0) {
  if (!value || typeof value !== 'object') return result;
  if (depth > MAX_VALUE_DEPTH) throw new VerifiedCapabilityError('value_depth_exceeded', 'public value graph depth exceeded');
  if (value.kind === 'response') result.add(value.requestId);
  if (Array.isArray(value)) {
    for (const child of value) responseReferences(child, result, depth + 1);
  } else {
    for (const child of Object.values(value)) responseReferences(child, result, depth + 1);
  }
  return result;
}

function validateCandidate(candidate) {
  if (!candidate || candidate.complete !== true || !Array.isArray(candidate.requests)
    || candidate.requests.length < 3 || candidate.requests.length > MAX_REQUESTS) {
    throw new VerifiedCapabilityError('candidate_incomplete', 'v1 requires a complete bounded request graph');
  }
  if (candidate.effectModel?.classification !== 'candidate_mutation') {
    throw new VerifiedCapabilityError('candidate_effect_unproved', 'candidate does not carry the required mutation classification');
  }
  const ids = new Set();
  for (const request of candidate.requests) {
    assertString(request?.id, 'request.id', 128);
    if (ids.has(request.id)) throw new VerifiedCapabilityError('candidate_request_duplicate', 'candidate request IDs must be unique');
    ids.add(request.id);
    if (request.complete !== true || !/^[A-Z]+$/u.test(request.method ?? '') || !request.urlValue) {
      throw new VerifiedCapabilityError('candidate_request_incomplete', `request ${request.id} is incomplete`);
    }
  }
  const mutationIndexes = candidate.requests
    .map((request, index) => READ_METHODS.has(request.method) ? -1 : index)
    .filter(index => index >= 0);
  if (mutationIndexes.length !== 1) {
    throw new VerifiedCapabilityError('candidate_mutation_count', 'v1 requires exactly one non-read request');
  }
  const mutationIndex = mutationIndexes[0];
  if (mutationIndex === 0 || mutationIndex !== candidate.requests.length - 2) {
    throw new VerifiedCapabilityError('candidate_graph_shape', 'v1 requires safe prerequisites, one mutation, then one readback');
  }
  if (!candidate.requests.slice(0, mutationIndex).every(request => READ_METHODS.has(request.method))
    || !READ_METHODS.has(candidate.requests.at(-1).method)) {
    throw new VerifiedCapabilityError('candidate_graph_shape', 'v1 prerequisite and readback operations must be reads');
  }

  const verifier = candidate.verifierPlan;
  if (verifier?.status !== 'candidate' || verifier.independentOfMutationResponse !== true
    || !Array.isArray(verifier.identityBindings) || verifier.identityBindings.length < 1
    || !Array.isArray(verifier.stateAssertions) || verifier.stateAssertions.length < 1) {
    throw new VerifiedCapabilityError('candidate_verifier_incomplete', 'candidate lacks an independent identity/state verifier');
  }
  const mutationId = candidate.requests[mutationIndex].id;
  const readbackId = candidate.requests.at(-1).id;
  if (!verifier.mutationRequestIds?.includes(mutationId) || !verifier.postMutationResponseIds?.includes(readbackId)) {
    throw new VerifiedCapabilityError('candidate_verifier_binding', 'verifier is not bound to the mutation and final readback');
  }
  const resultRefs = responseReferences(candidate.resultValue);
  if (resultRefs.has(mutationId) || !resultRefs.has(readbackId)) {
    throw new VerifiedCapabilityError('candidate_verifier_self_attestation', 'verifier must use readback and exclude the mutation response');
  }
  if (!Array.isArray(candidate.primitiveEvidence) || candidate.primitiveEvidence.length === 0
    || candidate.primitiveEvidence.some(item => item.status !== 'exact')) {
    throw new VerifiedCapabilityError('candidate_provenance_inexact', 'every emitted primitive requires exact source provenance');
  }
  return { mutationIndex, mutationId, readbackId };
}

function clonePublic(value) {
  return JSON.parse(canonicalJson(value));
}

export function lowerVerifiedCapability({
  candidate,
  origin,
  sessionScopeId,
  artifactDigest,
  signer,
  compilerVersion = '0.7.0',
  securityPolicyVersion = 'verified-action-v1',
} = {}) {
  const shape = validateCandidate(candidate);
  let parsedOrigin;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    throw new VerifiedCapabilityError('capability_origin_invalid', 'capability origin is invalid');
  }
  if (parsedOrigin.origin !== origin || parsedOrigin.username || parsedOrigin.password || parsedOrigin.hash) {
    throw new VerifiedCapabilityError('capability_origin_invalid', 'capability origin must be canonical');
  }
  assertString(sessionScopeId, 'sessionScopeId', 256);
  if (!/^[a-f0-9]{64}$/u.test(artifactDigest ?? '')) {
    throw new VerifiedCapabilityError('capability_artifact_digest_invalid', 'artifactDigest must be SHA-256 hex');
  }
  const candidateCore = {
    requests: candidate.requests,
    resultValue: candidate.resultValue,
    effectModel: candidate.effectModel,
    verifierPlan: candidate.verifierPlan,
    evidenceCoverage: candidate.evidenceCoverage,
  };
  const candidateDigest = sha256(canonicalJson(candidateCore));
  const operations = candidate.requests.map((request, index) => ({
    id: request.id,
    index,
    role: index < shape.mutationIndex ? 'prerequisite_read' : index === shape.mutationIndex ? 'mutation' : 'independent_readback',
    method: request.method,
    urlValue: clonePublic(request.urlValue),
    headersValue: request.headersValue === null ? null : clonePublic(request.headersValue),
    bodyValue: request.bodyValue === null ? null : clonePublic(request.bodyValue),
    bodyEncoding: request.bodyEncoding,
    responseDependencies: clonePublic(request.responseDependencies ?? []),
  }));
  const body = {
    schema: 'uwc-capability-body.v1',
    compilerVersion,
    securityPolicyVersion,
    origin,
    sessionScopeId,
    artifactDigest,
    candidateDigest,
    issuedAtGeneration: signer.generation,
    argumentContract: {
      schema: 'uwc-positional-arguments.v1',
      names: Array.from({ length: candidate.argumentCount }, (_, index) => `arg${index}`),
      valueType: 'string',
      maximumUtf8BytesEach: 4096,
    },
    operationGraph: {
      schema: 'uwc-operation-graph.v1',
      operations,
      resultValue: clonePublic(candidate.resultValue),
      mutationOperationId: shape.mutationId,
      readbackOperationId: shape.readbackId,
    },
    effectModel: clonePublic(candidate.effectModel),
    verifierPlan: clonePublic(candidate.verifierPlan),
    provenance: {
      exactPrimitiveCount: candidate.primitiveEvidence.length,
      primitiveEvidenceDigest: sha256(canonicalJson(candidate.primitiveEvidence)),
    },
    invalidationKeys: {
      artifactDigest,
      candidateDigest,
      origin,
      sessionScopeId,
      securityPolicyVersion,
    },
  };
  return signCapability(body, signer);
}

function selectionValue(array, selection, args) {
  if (!selection || selection.comparator !== '===' || !Number.isInteger(selection.argumentIndex)) {
    throw new VerifiedCapabilityError('response_selection_invalid', 'response array selection is invalid');
  }
  const marker = selection.path.indexOf('[].');
  if (marker < 0 || selection.path.indexOf('[]', marker + 2) >= 0) {
    throw new VerifiedCapabilityError('response_selection_invalid', 'v1 supports one selected response array');
  }
  const propertyPath = selection.path.slice(marker + 3).split('.').filter(Boolean);
  if (propertyPath.length === 0) throw new VerifiedCapabilityError('response_selection_invalid', 'selection property path is empty');
  const expected = args[selection.argumentIndex];
  const matches = array.filter(item => {
    let current = item;
    for (const part of propertyPath) current = current?.[part];
    return current === expected;
  });
  if (matches.length !== 1) {
    throw new VerifiedCapabilityError('response_selection_ambiguous', 'response selection must resolve exactly one item');
  }
  return matches[0];
}

function resolveResponseValue(value, responses, args) {
  if (typeof value.requestId !== 'string' || !Array.isArray(value.path) || !responses.has(value.requestId)) {
    throw new VerifiedCapabilityError('response_reference_unresolved', 'response reference is unavailable');
  }
  let current = responses.get(value.requestId);
  for (const part of value.path) {
    if (part === '[]') {
      if (!Array.isArray(current)) throw new VerifiedCapabilityError('response_selection_invalid', 'selected response value is not an array');
      current = selectionValue(current, value.selection, args);
    } else {
      if (typeof part !== 'string' || part.length === 0) throw new VerifiedCapabilityError('response_path_invalid', 'response path is invalid');
      current = current?.[part];
    }
  }
  if (current === undefined) throw new VerifiedCapabilityError('response_reference_unresolved', 'response path is unavailable');
  return current;
}

export function evaluateCapabilityValue(value, { responses, arguments: args, depth = 0 } = {}) {
  if (!value || typeof value !== 'object' || depth > MAX_VALUE_DEPTH) {
    throw new VerifiedCapabilityError('value_invalid', 'capability value node is invalid');
  }
  if (!Array.isArray(args) || !(responses instanceof Map)) {
    throw new VerifiedCapabilityError('value_environment_invalid', 'capability value environment is invalid');
  }
  const next = child => evaluateCapabilityValue(child, { responses, arguments: args, depth: depth + 1 });
  switch (value.kind) {
    case 'literal':
      return value.value;
    case 'argument':
      if (!Number.isInteger(value.index) || value.index < 0 || value.index >= args.length) {
        throw new VerifiedCapabilityError('argument_reference_invalid', 'argument reference is out of bounds');
      }
      return args[value.index];
    case 'concat':
      if (!Array.isArray(value.parts)) throw new VerifiedCapabilityError('value_invalid', 'concat parts are invalid');
      return value.parts.map(next).join('');
    case 'encode': {
      const input = next(value.input);
      if (typeof input !== 'string') throw new VerifiedCapabilityError('value_type_invalid', 'encoding input must be a string');
      if (value.codec === 'encodeURIComponent') return encodeURIComponent(input);
      if (value.codec === 'encodeURI') return encodeURI(input);
      throw new VerifiedCapabilityError('value_codec_unsupported', `unsupported codec: ${value.codec}`);
    }
    case 'response':
      return resolveResponseValue(value, responses, args);
    case 'object': {
      if (!Array.isArray(value.fields)) throw new VerifiedCapabilityError('value_invalid', 'object fields are invalid');
      const result = {};
      for (const field of value.fields) {
        if (!field || typeof field.key !== 'string' || Object.hasOwn(result, field.key)) {
          throw new VerifiedCapabilityError('value_object_invalid', 'object field is invalid or duplicated');
        }
        result[field.key] = next(field.value);
      }
      return result;
    }
    case 'compare': {
      const left = next(value.left);
      const right = next(value.right);
      if (value.operator === '===') return left === right;
      if (value.operator === '!==') return left !== right;
      throw new VerifiedCapabilityError('value_operator_unsupported', `unsupported comparator: ${value.operator}`);
    }
    case 'logical':
      if (value.operator === '&&') return Boolean(next(value.left) && next(value.right));
      if (value.operator === '||') return Boolean(next(value.left) || next(value.right));
      throw new VerifiedCapabilityError('value_operator_unsupported', `unsupported logical operator: ${value.operator}`);
    default:
      throw new VerifiedCapabilityError('value_kind_unsupported', `unsupported public value kind: ${value.kind}`);
  }
}

function normalizeHeaders(value) {
  if (value === null) return {};
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new VerifiedCapabilityError('request_headers_invalid', 'request headers must evaluate to an object');
  }
  const result = {};
  for (const [rawName, rawValue] of Object.entries(value)) {
    const name = rawName.toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]{1,128}$/u.test(name) || FORBIDDEN_REQUEST_HEADERS.has(name)) {
      throw new VerifiedCapabilityError('request_header_forbidden', `request header is forbidden: ${rawName}`);
    }
    if (typeof rawValue !== 'string' || /[\r\n]/u.test(rawValue) || Buffer.byteLength(rawValue, 'utf8') > 8192) {
      throw new VerifiedCapabilityError('request_header_value_invalid', `request header value is invalid: ${rawName}`);
    }
    result[name] = rawValue;
  }
  return result;
}

export function materializeOperation(operation, capabilityBody, args, responses) {
  const rawUrl = evaluateCapabilityValue(operation.urlValue, { responses, arguments: args });
  if (typeof rawUrl !== 'string' || Buffer.byteLength(rawUrl, 'utf8') > 8192) {
    throw new VerifiedCapabilityError('request_url_invalid', 'request URL must be a bounded string');
  }
  let url;
  try {
    url = new URL(rawUrl, capabilityBody.origin);
  } catch {
    throw new VerifiedCapabilityError('request_url_invalid', 'request URL is invalid');
  }
  if (url.origin !== capabilityBody.origin || url.username || url.password || url.hash) {
    throw new VerifiedCapabilityError('request_origin_escape', 'request attempted to leave its capability origin');
  }
  const headers = normalizeHeaders(operation.headersValue === null
    ? null
    : evaluateCapabilityValue(operation.headersValue, { responses, arguments: args }));
  let body = null;
  if (operation.bodyValue !== null) {
    if (operation.bodyEncoding !== 'json') throw new VerifiedCapabilityError('request_body_encoding_unsupported', 'v1 supports JSON request bodies only');
    const bodyValue = evaluateCapabilityValue(operation.bodyValue, { responses, arguments: args });
    body = Buffer.from(canonicalJson(bodyValue, { maxBytes: 64 * 1024 }), 'utf8');
    if (headers['content-type'] && !headers['content-type'].toLowerCase().startsWith('application/json')) {
      throw new VerifiedCapabilityError('request_content_type_mismatch', 'JSON body requires an application/json content type');
    }
    headers['content-type'] ??= 'application/json';
  }
  const requestFact = {
    operationId: operation.id,
    method: operation.method,
    url: url.href,
    headers,
    bodySha256: body === null ? sha256(Buffer.alloc(0)) : sha256(body),
    bodyBytes: body?.length ?? 0,
  };
  return { ...requestFact, body, requestDigest: sha256(canonicalJson(requestFact)) };
}

function valueFromPlanReference(reference) {
  if (!reference || typeof reference.requestId !== 'string' || typeof reference.path !== 'string') {
    throw new VerifiedCapabilityError('verifier_reference_invalid', 'verifier reference is invalid');
  }
  const path = [];
  for (const segment of reference.path.split('.').filter(Boolean)) {
    if (segment.endsWith('[]')) {
      path.push(segment.slice(0, -2), '[]');
    } else path.push(segment);
  }
  return { kind: 'response', requestId: reference.requestId, path, selection: reference.selection ?? null };
}

export function evaluateVerifier(capabilityBody, args, responses) {
  const identityResults = capabilityBody.verifierPlan.identityBindings.map(binding => {
    if (binding.comparator !== '===') return false;
    return evaluateCapabilityValue(valueFromPlanReference(binding.observed), { responses, arguments: args })
      === evaluateCapabilityValue(valueFromPlanReference(binding.expected), { responses, arguments: args });
  });
  const stateResults = capabilityBody.verifierPlan.stateAssertions.map(assertion => {
    if (assertion.comparator !== '===') return false;
    return evaluateCapabilityValue(valueFromPlanReference(assertion), { responses, arguments: args }) === assertion.literal;
  });
  const predicate = Boolean(evaluateCapabilityValue(capabilityBody.operationGraph.resultValue, { responses, arguments: args }));
  return {
    identityComplete: identityResults.every(Boolean),
    stateSatisfied: stateResults.every(Boolean),
    predicate,
    verified: predicate && identityResults.every(Boolean) && stateResults.every(Boolean),
  };
}

export function validateCapabilityForExecution(envelope, {
  trustedKeyIds,
  origin,
  sessionScopeId,
  securityPolicyVersion = 'verified-action-v1',
} = {}) {
  const body = verifyCapability(envelope, { trustedKeyIds });
  if (body.origin !== origin) throw new VerifiedCapabilityError('capability_origin_stale', 'capability origin is stale');
  if (body.sessionScopeId !== sessionScopeId) throw new VerifiedCapabilityError('capability_session_stale', 'capability session scope is stale');
  if (body.securityPolicyVersion !== securityPolicyVersion) {
    throw new VerifiedCapabilityError('capability_policy_stale', 'capability security policy is stale');
  }
  return body;
}

export function positionalArguments(contract, values) {
  if (!contract || contract.schema !== 'uwc-positional-arguments.v1' || !Array.isArray(contract.names)
    || !values || typeof values !== 'object' || Array.isArray(values)) {
    throw new VerifiedCapabilityError('arguments_invalid', 'typed arguments are invalid');
  }
  const supplied = Object.keys(values).sort();
  const expected = [...contract.names].sort();
  if (canonicalJson(supplied) !== canonicalJson(expected)) {
    throw new VerifiedCapabilityError('arguments_shape_mismatch', `expected exactly: ${contract.names.join(', ')}`);
  }
  return contract.names.map(name => {
    const value = values[name];
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > contract.maximumUtf8BytesEach) {
      throw new VerifiedCapabilityError('argument_value_invalid', `argument ${name} must be a bounded string`);
    }
    return value;
  });
}

export function capabilitySummary(envelope) {
  const body = verifyCapability(envelope);
  return {
    capabilityId: envelope.capabilityId,
    origin: body.origin,
    sessionScopeId: body.sessionScopeId,
    operations: body.operationGraph.operations.map(({ id, role, method }) => ({ id, role, method })),
    effect: body.effectModel.classification,
    verifier: {
      independent: body.verifierPlan.independentOfMutationResponse,
      identityBindings: body.verifierPlan.identityBindings.length,
      stateAssertions: body.verifierPlan.stateAssertions.length,
    },
  };
}
