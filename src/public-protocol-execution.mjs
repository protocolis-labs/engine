import { createHash, randomUUID } from 'node:crypto';

import { AttemptJournal, AttemptJournalError } from './attempt-journal.mjs';
import {
  loadOrCreateCapabilitySigner,
  signCapability,
  verifyCapability,
} from './capability-artifact.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileSameOriginFetchEnvelope,
  PublicHttpsClient,
  PublicInteractionError,
} from './public-interaction.mjs';
import {
  runPublicProtocolDerivation,
  validatePublicProtocolHypothesisSet,
} from './public-protocol.mjs';

const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PROJECTION = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.(?:[A-Za-z_$][A-Za-z0-9_$]*|[0-9]+))*$/u;
const AUTHORITY_NAME = /(?:^|[_-])(?:api[_-]?key|auth|authorization|csrf|key|nonce|otp|password|secret|signature|token|xsrf)(?:$|[_-])/iu;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const FORBIDDEN_RESPONSE_PATH_PART = new Set(['__proto__', 'prototype', 'constructor']);

export class PublicProtocolExecutionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PublicProtocolExecutionError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactPublicOrigin(value, field) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new PublicProtocolExecutionError('public_query_url_invalid', `${field} is invalid`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    throw new PublicProtocolExecutionError(
      'public_query_url_invalid',
      `${field} must be credential-free HTTPS without a fragment`,
    );
  }
  return parsed;
}

function inspectAuthorityNames(value, path = '$', depth = 0) {
  if (depth > 32) {
    throw new PublicProtocolExecutionError('public_query_body_depth_exceeded', 'public-query body exceeds its depth budget');
  }
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      inspectAuthorityNames(value[index], `${path}[${index}]`, depth + 1);
    }
    return;
  }
  for (const [name, child] of Object.entries(value)) {
    if (AUTHORITY_NAME.test(name)) {
      throw new PublicProtocolExecutionError(
        'public_query_authority_material_refused',
        `public-query body contains an authority-bearing field at ${path}.${name}`,
      );
    }
    inspectAuthorityNames(child, `${path}.${name}`, depth + 1);
  }
}

function normalizeJsonHeaders(headers) {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new PublicProtocolExecutionError('public_query_headers_invalid', 'public-query headers are invalid');
  }
  const entries = Object.entries(headers);
  if (entries.length !== 1 || entries[0][0].toLowerCase() !== 'content-type'
    || String(entries[0][1]).trim().toLowerCase() !== 'application/json') {
    throw new PublicProtocolExecutionError(
      'public_query_headers_invalid',
      'public-query v1 admits exactly Content-Type: application/json',
    );
  }
  return { 'content-type': 'application/json' };
}

function semanticEvidence(report) {
  const evidence = report?.formEvidence?.semanticEvidence;
  if (evidence?.schema !== 'apc-public-form-semantic-evidence.v1'
    || !SHA256_HEX.test(evidence.publisherDescriptorSha256 ?? '')
    || !Array.isArray(evidence.intentQuerySignals)
    || !Array.isArray(evidence.intentConsequenceSignals)
    || !Array.isArray(evidence.publisherQuerySignals)
    || !Array.isArray(evidence.publisherConsequenceSignals)
    || evidence.intentQuerySignals.length === 0
    || evidence.publisherQuerySignals.length === 0
    || evidence.intentConsequenceSignals.length !== 0
    || evidence.publisherConsequenceSignals.length !== 0) {
    throw new PublicProtocolExecutionError(
      'public_query_semantics_unproved',
      'current intent and publisher form evidence do not independently establish consequence-free query semantics',
    );
  }
  return JSON.parse(canonicalJson(evidence));
}

function artifactEvidence(report) {
  const derivations = report?.derivation?.equivalentArtifactDerivations;
  if (!Array.isArray(derivations) || derivations.length < 2) {
    throw new PublicProtocolExecutionError(
      'public_query_independent_derivation_missing',
      'public-query execution requires two equivalent current artifact derivations',
    );
  }
  const normalized = derivations.map(item => ({
    artifactUrl: exactPublicOrigin(item?.artifactUrl, 'artifact URL').href,
    artifactSha256: String(item?.artifactSha256 ?? ''),
  })).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl)
    || left.artifactSha256.localeCompare(right.artifactSha256));
  if (normalized.some(item => !SHA256_HEX.test(item.artifactSha256 ?? ''))
    || new Set(normalized.map(item => item.artifactSha256)).size < 2) {
    throw new PublicProtocolExecutionError(
      'public_query_independent_derivation_missing',
      'equivalent public-query derivations must come from two distinct artifact hashes',
    );
  }
  return normalized;
}

function hypothesisEvidence(report) {
  let hypothesisSet;
  try {
    hypothesisSet = validatePublicProtocolHypothesisSet(report?.derivation?.hypothesisSet);
  } catch (error) {
    throw new PublicProtocolExecutionError(
      'public_query_hypothesis_evidence_invalid',
      `public-query finite hypothesis evidence is invalid: ${error.message}`,
    );
  }
  const selected = hypothesisSet.candidates.find(candidate => candidate.selected);
  if (hypothesisSet.entrySha256 !== report.acquisition?.entry?.bodySha256
    || hypothesisSet.formFingerprint !== report.formEvidence?.selectedFormFingerprint
    || hypothesisSet.selectedCandidateId !== report.derivation?.selectedCandidateId
    || !selected
    || selected.templateSha256 !== sha256(canonicalJson({
      method: report.capability?.operation?.method,
      url: report.capability?.operation?.url,
      headers: report.capability?.operation?.headers,
      bodyEncoding: report.capability?.operation?.bodyEncoding,
      bodyTemplate: report.capability?.operation?.bodyTemplate,
      boundArguments: report.capability?.operation?.boundArguments,
      fetchContract: report.capability?.operation?.fetchContract,
      response: report.capability?.response,
    }))) {
    throw new PublicProtocolExecutionError(
      'public_query_hypothesis_evidence_invalid',
      'public-query hypothesis set is detached from the selected current derivation',
    );
  }
  return { hypothesisSet, selected };
}

function projectionContract(response) {
  if (response?.decoder !== 'json' || !Array.isArray(response.projections)
    || response.projections.length === 0
    || response.projections.length > 32
    || response.projections.some(value => typeof value !== 'string' || !PROJECTION.test(value))) {
    throw new PublicProtocolExecutionError(
      'public_query_response_contract_invalid',
      'public-query response requires bounded static JSON projections',
    );
  }
  return [...new Set(response.projections)].sort();
}

function ownStringPathPart(value) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= 256
    && !FORBIDDEN_RESPONSE_PATH_PART.has(value);
}

function applicationOwnStringProjectionContract(response) {
  if (response?.projectionValueType !== 'string' || !Array.isArray(response.projections)
    || response.projections.length === 0 || response.projections.length > 32) {
    throw new PublicProtocolExecutionError(
      'public_query_response_contract_invalid',
      'application public-query response requires bounded own string projections',
    );
  }
  if (response.projectionEncoding === 'own_string_key') {
    if (response.projections.some(key => !ownStringPathPart(key))
      || new Set(response.projections).size !== response.projections.length) {
      throw new PublicProtocolExecutionError(
        'public_query_response_contract_invalid',
        'application public-query response requires distinct bounded own string keys',
      );
    }
    return { encoding: 'own_string_key', paths: response.projections.map(key => [key]) };
  }
  if (response.projectionEncoding !== 'own_string_path'
    || response.projections.some(path => !Array.isArray(path) || path.length < 1 || path.length > 8
      || path.some(part => !ownStringPathPart(part)))
    || new Set(response.projections.map(path => canonicalJson(path))).size !== response.projections.length) {
    throw new PublicProtocolExecutionError(
      'public_query_response_contract_invalid',
      'application public-query response requires distinct bounded own string paths',
    );
  }
  return { encoding: 'own_string_path', paths: response.projections.map(path => [...path]) };
}

function plainJsonObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value));
}

function ownDataPathValue(root, path) {
  let current = root;
  for (const part of path) {
    if (!plainJsonObject(current)) return { present: false, value: undefined };
    const descriptor = Object.getOwnPropertyDescriptor(current, part);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) return { present: false, value: undefined };
    current = descriptor.value;
  }
  return { present: true, value: current };
}

function normalizeFetchEnvelope(report, entry, target, requestContext) {
  let expected;
  try {
    expected = compileSameOriginFetchEnvelope({
      entryUrl: entry.href,
      targetUrl: target.href,
      sourceFetchContract: report.capability.operation.fetchContract,
      responseReferrerPolicy: report.acquisition.entry.referrerPolicy,
      anonymousCookieCount: requestContext?.anonymousCookieState?.count,
      anonymousCookieHeaderSha256: requestContext?.anonymousCookieState?.headerSha256,
    });
  } catch (error) {
    if (error instanceof PublicInteractionError) {
      throw new PublicProtocolExecutionError(error.code, error.message);
    }
    throw error;
  }
  if (canonicalJson(requestContext) !== canonicalJson(expected)) {
    throw new PublicProtocolExecutionError(
      'public_fetch_context_binding_invalid',
      'public Fetch context is detached from the current source, entry response, or target',
    );
  }
  return expected;
}

function prepareExactRequest(report, requestContext) {
  if (report?.schema !== 'uwc-public-protocol-derivation.v1' || report.status !== 'derived'
    || report.dispatched !== false || report.credentialAccess !== false
    || report.targetCodeExecuted !== false || report.browserUsed !== false || report.domUsed !== false
    || report.capability?.schema !== 'uwc-static-public-protocol.v1'
    || report.capability.dispatchAuthority !== false
    || !SHA256_HEX.test(report.capability.capabilitySha256 ?? '')) {
    throw new PublicProtocolExecutionError(
      'public_query_derivation_invalid',
      'public-query execution requires one current non-dispatching static derivation',
    );
  }
  const entry = exactPublicOrigin(report.acquisition?.entry?.url, 'entry URL');
  const operation = report.capability.operation;
  const target = exactPublicOrigin(operation?.url, 'operation URL');
  if (operation?.method !== 'POST' || operation.bodyEncoding !== 'json'
    || target.origin !== entry.origin || [...target.searchParams.keys()].some(name => AUTHORITY_NAME.test(name))) {
    throw new PublicProtocolExecutionError(
      'public_query_operation_refused',
      'public-query v1 requires one same-origin authority-free JSON POST',
    );
  }
  const headers = normalizeJsonHeaders(operation.headers);
  const fetchContext = normalizeFetchEnvelope(report, entry, target, requestContext);
  inspectAuthorityNames(operation.body);
  canonicalJson(operation.body, { maxBytes: MAX_REQUEST_BYTES });
  const bodyUtf8 = JSON.stringify(operation.body);
  const bodyBytes = Buffer.from(bodyUtf8, 'utf8');
  if (bodyBytes.length === 0 || bodyBytes.length > MAX_REQUEST_BYTES) {
    throw new PublicProtocolExecutionError('public_query_body_invalid', 'public-query JSON body exceeds its byte budget');
  }
  const request = {
    method: 'POST',
    url: target.href,
    headers,
    bodyUtf8,
    bodySha256: sha256(bodyBytes),
    bodyBytes: bodyBytes.length,
    fetchContext,
  };
  const requestDigest = sha256(canonicalJson(request));
  return { entry, request: { ...request, requestDigest }, bodyBytes };
}

export function compilePublicQueryCapability({
  derivation,
  signer,
  requestContext,
  authorizationInstanceId = randomUUID(),
} = {}) {
  if (!signer?.keyId || !Number.isInteger(signer.generation)) {
    throw new PublicProtocolExecutionError('public_query_signer_invalid', 'public-query signer is invalid');
  }
  if (!UUID.test(authorizationInstanceId)) {
    throw new PublicProtocolExecutionError(
      'public_query_authorization_instance_invalid',
      'public-query authorization instance is invalid',
    );
  }
  const semantics = semanticEvidence(derivation);
  const derivations = artifactEvidence(derivation);
  const hypotheses = hypothesisEvidence(derivation);
  const projections = projectionContract(derivation.capability.response);
  const exact = prepareExactRequest(derivation, requestContext);
  const argumentConstraints = (derivation.formEvidence.argumentBindings ?? []).map(binding => binding.constraint);
  if (argumentConstraints.length === 0 || argumentConstraints.some(constraint =>
    constraint?.schema !== 'apc-public-control-constraint.v1' || constraint.status !== 'satisfied')) {
    throw new PublicProtocolExecutionError(
      'public_query_constraint_evidence_invalid',
      'public-query execution requires satisfied current publisher control constraints',
    );
  }
  const artifactSet = {
    entrySha256: derivation.acquisition.entry.bodySha256,
    formFingerprint: derivation.formEvidence.selectedFormFingerprint,
    artifacts: (derivation.acquisition.selectedArtifacts ?? []).map(item => ({
      url: item.url,
      bodySha256: item.bodySha256,
    })).sort((left, right) => left.url.localeCompare(right.url)),
  };
  if (!SHA256_HEX.test(artifactSet.entrySha256 ?? '')
    || !SHA256_HEX.test(artifactSet.formFingerprint ?? '')
    || artifactSet.artifacts.length < 2
    || artifactSet.artifacts.some(item => !SHA256_HEX.test(item.bodySha256 ?? ''))) {
    throw new PublicProtocolExecutionError('public_query_artifact_evidence_invalid', 'current artifact evidence is invalid');
  }
  const artifactDigest = sha256(canonicalJson(artifactSet));
  const semanticEvidenceDigest = sha256(canonicalJson(semantics));
  const publicScopeId = `public_anonymous_sha256:${sha256(exact.entry.origin)}`;
  const body = {
    schema: 'uwc-capability-body.v1',
    compilerVersion: '0.8.0',
    securityPolicyVersion: 'r43f14-public-query-hypothesis-ledger-v1',
    capabilityClass: 'public_query',
    origin: exact.entry.origin,
    sessionScopeId: publicScopeId,
    artifactDigest,
    candidateDigest: derivation.capability.capabilitySha256,
    issuedAtGeneration: signer.generation,
    authorizationInstanceId,
    operationGraph: {
      schema: 'apc-public-query-operation.v1',
      operations: [{
        id: derivation.derivation.selectedCandidateId,
        index: 0,
        role: 'public_query',
        ...exact.request,
        maximumResponseBytes: MAX_RESPONSE_BYTES,
      }],
    },
    effectModel: {
      classification: 'public_query_post',
      httpMethodSafety: 'unsafe_by_method',
      applicationMutationProved: false,
      manualApprovalRequired: true,
      automaticRedispatch: false,
      externalConsequenceAuthority: false,
    },
    verifierPlan: {
      status: 'returned_representation',
      decoder: 'json',
      projections,
      successStatusMinimum: 200,
      successStatusMaximum: 299,
      requestDigestBound: true,
      bodyDigestVerified: true,
      redirectsRefused: true,
      applicationTruthProved: false,
    },
    provenance: {
      entryUrl: exact.request.fetchContext.entryUrl,
      entrySha256: artifactSet.entrySha256,
      formFingerprint: artifactSet.formFingerprint,
      artifactSetDigest: artifactDigest,
      staticCapabilitySha256: derivation.capability.capabilitySha256,
      semanticEvidence: semantics,
      semanticEvidenceDigest,
      argumentConstraints,
      argumentConstraintDigest: sha256(canonicalJson(argumentConstraints)),
      hypothesisSetSchema: hypotheses.hypothesisSet.schema,
      hypothesisSetSha256: hypotheses.hypothesisSet.hypothesisSetSha256,
      selectedHypothesisSha256: hypotheses.selected.hypothesisSha256,
      equivalentArtifactDerivations: derivations,
    },
    invalidationKeys: {
      origin: exact.entry.origin,
      artifactDigest,
      candidateDigest: derivation.capability.capabilitySha256,
      authorizationInstanceId,
      formFingerprint: artifactSet.formFingerprint,
      fetchContextSha256: exact.request.fetchContext.contextSha256,
      hypothesisSetSha256: hypotheses.hypothesisSet.hypothesisSetSha256,
      securityPolicyVersion: 'r43f14-public-query-hypothesis-ledger-v1',
    },
  };
  const capability = signCapability(body, signer);
  const approvalSha256 = sha256(canonicalJson({
    capabilityId: capability.capabilityId,
    requestDigest: exact.request.requestDigest,
    semanticEvidenceDigest,
    decision: 'approved_exact_public_query',
  }));
  return {
    capability,
    request: exact.request,
    bodyBytes: exact.bodyBytes,
    publicScopeId,
    approvalSha256,
  };
}

function projectionValue(root, path) {
  let current = root;
  for (const part of path.split('.')) {
    if (current === null || typeof current !== 'object' || !Object.hasOwn(current, part)) {
      return { present: false, value: undefined };
    }
    current = current[part];
  }
  return { present: true, value: current };
}

function valueType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

function verifyReturnedRepresentation(response, capabilityBody) {
  const operation = capabilityBody.operationGraph.operations[0];
  const redirect = response?.status >= 300 && response?.status < 400;
  const observedDigest = Buffer.isBuffer(response?.body) ? sha256(response.body) : null;
  const contentType = String(response?.headers?.['content-type'] ?? '').toLowerCase();
  const jsonMediaType = /^(?:application\/json|application\/[a-z0-9!#$&^_.+-]+\+json)(?:\s*;|$)/u.test(contentType.trim());
  if (response?.schema !== 'apc-public-json-response.v1'
    || response.finalUrl !== operation.url
    || !Array.isArray(response.redirects) || response.redirects.length !== 0
    || response.requestCount !== 1 || response.requestMethod !== 'POST'
    || !Number.isInteger(response.status) || response.status < 100 || response.status > 599
    || !observedDigest || response.bodySha256 !== observedDigest
    || response.credentialAccess !== false
    || response.userCredentialAccess !== false
    || response.anonymousCookieStateUsed !== operation.fetchContext.anonymousCookieState.present
    || response.fetchContextSha256 !== operation.fetchContext.contextSha256
    || response.decodedBytes !== response.body.length
    || !Number.isInteger(response.compressedBytes) || response.compressedBytes < 0
    || response.body.length > operation.maximumResponseBytes
    || redirect
    || !jsonMediaType) {
    return {
      verified: false,
      reasonCode: redirect ? 'public_query_redirect_refused' : 'public_query_response_envelope_invalid',
      observedDigest,
    };
  }
  let result;
  try {
    result = JSON.parse(response.body.toString('utf8'));
    canonicalJson(result, { maxBytes: operation.maximumResponseBytes });
  } catch {
    return { verified: false, reasonCode: 'public_query_json_invalid', observedDigest };
  }
  const applicationOwnStringProjection = capabilityBody.provenance?.schema === 'apc-application-public-query-evidence.v1';
  if (applicationOwnStringProjection && !plainJsonObject(result)) {
    return { verified: false, reasonCode: 'public_query_projection_missing', observedDigest, result, projections: [] };
  }
  let projections;
  try {
    const contract = applicationOwnStringProjection
      ? applicationOwnStringProjectionContract(capabilityBody.verifierPlan)
      : { encoding: 'generic', paths: projectionContract(capabilityBody.verifierPlan) };
    projections = applicationOwnStringProjection
      ? contract.paths.map(path => ({ path: contract.encoding === 'own_string_key' ? path[0] : path,
        ...ownDataPathValue(result, path) }))
      : contract.paths.map(path => ({ path, ...projectionValue(result, path) }));
  } catch (error) {
    return { verified: false, reasonCode: error.code ?? 'public_query_response_contract_invalid', observedDigest };
  }
  if (response.status < 200 || response.status > 299) {
    return {
      verified: false,
      reasonCode: 'public_query_application_refused',
      observedDigest,
      result,
      projections,
      applicationRefused: true,
    };
  }
  if ((applicationOwnStringProjection && !projections.every(item => item.present))
    || (!applicationOwnStringProjection && !projections.some(item => item.present))) {
    return { verified: false, reasonCode: 'public_query_projection_missing', observedDigest, result, projections };
  }
  if (applicationOwnStringProjection && !projections.every(item => typeof item.value === 'string')) {
    return { verified: false, reasonCode: 'public_query_projection_value_invalid', observedDigest, result, projections };
  }
  if (!applicationOwnStringProjection) {
    const success = projections.find(item => item.path === 'success');
    if (success && (!success.present || success.value !== true)) {
      return {
        verified: false,
        reasonCode: 'public_query_application_refused',
        observedDigest,
        result,
        projections,
        applicationRefused: true,
      };
    }
    const data = projections.find(item => item.path === 'data');
    if (data && (!data.present || data.value === null)) {
      return { verified: false, reasonCode: 'public_query_data_missing', observedDigest, result, projections };
    }
  }
  return {
    verified: true,
    observedDigest,
    result,
    projectionSummary: projections.map(item => ({
      path: item.path,
      present: item.present,
      type: item.present ? valueType(item.value) : null,
      ...(item.present && Array.isArray(item.value) ? { count: item.value.length } : {}),
    })),
  };
}

const DIAGNOSTIC_TOKENS = [
  'access', 'address', 'challenge', 'cloudflare', 'cookie', 'country', 'csrf', 'error', 'forbidden', 'invalid',
  'method', 'missing', 'nonce', 'origin', 'package', 'postal', 'rate', 'referer', 'required', 'unit', 'weight', 'zip',
];
const DIAGNOSTIC_PROJECTION = /(?:^|\.)(?:detail|error|message|reason|title)$/iu;

function jsonShape(value, depth = 0) {
  if (depth > 4) return 'depth_limit';
  if (value === null) return 'null';
  if (Array.isArray(value)) {
    return { type: 'array', count: value.length, items: value.slice(0, 4).map(item => jsonShape(item, depth + 1)) };
  }
  if (typeof value !== 'object') return typeof value;
  return Object.fromEntries(Object.keys(value).sort().slice(0, 32).map(key => [key, jsonShape(value[key], depth + 1)]));
}

function requestScalarStrings(value, output = new Set()) {
  if (value === null || value === undefined) return output;
  if (Array.isArray(value)) {
    for (const item of value) requestScalarStrings(item, output);
  } else if (typeof value === 'object') {
    for (const item of Object.values(value)) requestScalarStrings(item, output);
  } else {
    const text = String(value);
    if (text.length > 0) output.add(text);
  }
  return output;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function truncateUtf8(value, maximumBytes) {
  let output = value;
  while (Buffer.byteLength(output, 'utf8') > maximumBytes) output = output.slice(0, -1);
  return output;
}

function sanitizeDiagnostic(value, requestBody) {
  const raw = String(value);
  let sanitized = raw.slice(0, 4096).normalize('NFKC')
    .replace(/[\u0000-\u001f\u007f]/gu, ' ')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu, '<email>')
    .replace(/https?:\/\/[^\s"'<>]+/giu, '<url>')
    .replace(/\b[a-f0-9]{24,}\b/giu, '<opaque>')
    .replace(/\b(?=[A-Za-z0-9_-]{32,}\b)(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]+\b/gu, '<opaque>')
    .replace(/\s+/gu, ' ')
    .trim();
  for (const input of [...requestScalarStrings(requestBody)].sort((left, right) => right.length - left.length)) {
    if (input.length >= 3) {
      sanitized = sanitized.split(input).join('<input>');
    } else {
      sanitized = sanitized.replace(
        new RegExp(`(^|[^\\p{L}\\p{N}])${escapeRegExp(input)}(?=$|[^\\p{L}\\p{N}])`, 'gu'),
        '$1<input>',
      );
    }
  }
  return {
    valueSha256: sha256(raw),
    sanitized: truncateUtf8(sanitized, 512),
    rawValuePersisted: false,
  };
}

function boundedFailureEvidence(response, verification, capability) {
  const body = Buffer.isBuffer(response?.body) ? response.body : Buffer.alloc(0);
  const text = body.length <= 64 * 1024 ? body.toString('utf8').toLowerCase() : '';
  const operation = capability.body.operationGraph.operations[0];
  let requestBody = null;
  try {
    requestBody = JSON.parse(operation.bodyUtf8);
  } catch {}
  const projectionObservations = (verification.projections ?? []).map(item => ({
    path: item.path,
    present: item.present,
    type: item.present ? valueType(item.value) : null,
    ...(item.present && typeof item.value === 'string' && typeof item.path === 'string'
      && DIAGNOSTIC_PROJECTION.test(item.path)
      ? { diagnostic: sanitizeDiagnostic(item.value, requestBody) } : {}),
  }));
  let counterexample = null;
  if (verification.result !== undefined) {
    const contentType = String(response?.headers?.['content-type'] ?? '').toLowerCase();
    const falsifiedBindings = {
      capabilityId: capability.capabilityId,
      requestDigest: operation.requestDigest,
      artifactDigest: capability.body.artifactDigest,
      candidateDigest: capability.body.candidateDigest,
      fetchContextSha256: operation.fetchContext.contextSha256,
      ...(capability.body.provenance?.schema === 'apc-application-public-query-evidence.v1'
        ? { sourceEvidenceDigest: capability.body.provenance.sourceEvidenceDigest }
        : {
          formFingerprint: capability.body.provenance.formFingerprint,
          hypothesisSetSha256: capability.body.provenance.hypothesisSetSha256,
        }),
    };
    const value = {
      schema: 'apc-public-response-counterexample.v1',
      classification: verification.applicationRefused ? 'application_refused' : 'response_contract_mismatch',
      responseStatus: response.status,
      responseBodySha256: verification.observedDigest,
      responseBodyBytes: body.length,
      jsonShape: jsonShape(verification.result),
      projectionObservations,
      standardProblemMembers: contentType.includes('application/problem+json')
        ? Object.fromEntries(['type', 'title', 'status', 'detail', 'instance', 'errors']
          .map(name => [name, verification.result !== null && typeof verification.result === 'object'
            && Object.hasOwn(verification.result, name)]))
        : null,
      falsifiedBindings,
      refinementAuthority: 'eliminate_or_narrow_only',
      automaticRedispatch: false,
      rawBodyPersisted: false,
    };
    counterexample = { ...value, counterexampleSha256: sha256(canonicalJson(value)) };
  }
  return {
    schema: 'apc-public-response-failure-evidence.v2',
    status: response?.status ?? null,
    contentType: String(response?.headers?.['content-type'] ?? '').slice(0, 256),
    bodySha256: Buffer.isBuffer(response?.body) ? sha256(response.body) : null,
    bodyBytes: body.length,
    jsonShape: verification.result === undefined ? null : jsonShape(verification.result),
    diagnosticTokens: DIAGNOSTIC_TOKENS.filter(token => text.includes(token)),
    counterexample,
    rawBodyPersisted: false,
  };
}

function requireTrustedExecutionSigner(signer) {
  if (!signer?.keyId || !Number.isInteger(signer.generation)
    || !signer.publicKey || typeof signer.publicKeySpki !== 'string') {
    throw new PublicProtocolExecutionError(
      'public_query_signer_invalid',
      'precompiled public-query execution requires the trusted capability signer',
    );
  }
  return signer;
}

function exactSignedRequest(operation) {
  if (!operation || typeof operation !== 'object' || operation.method !== 'POST'
    || typeof operation.id !== 'string' || operation.id.length === 0 || Buffer.byteLength(operation.id, 'utf8') > 256
    || typeof operation.url !== 'string' || typeof operation.bodyUtf8 !== 'string'
    || !Number.isInteger(operation.bodyBytes) || !SHA256_HEX.test(operation.bodySha256 ?? '')
    || !SHA256_HEX.test(operation.requestDigest ?? '')
    || !operation.fetchContext || typeof operation.fetchContext !== 'object'
    || !SHA256_HEX.test(operation.fetchContext.contextSha256 ?? '')
    || typeof operation.fetchContext.anonymousCookieState?.present !== 'boolean') {
    throw new PublicProtocolExecutionError(
      'public_query_capability_binding_invalid',
      'signed public-query capability does not contain one exact request',
    );
  }
  const target = exactPublicOrigin(operation.url, 'signed operation URL');
  const headers = normalizeJsonHeaders(operation.headers);
  const bytes = Buffer.from(operation.bodyUtf8, 'utf8');
  if (bytes.length === 0 || bytes.length > MAX_REQUEST_BYTES || operation.bodyBytes !== bytes.length
    || operation.bodySha256 !== sha256(bytes)) {
    throw new PublicProtocolExecutionError(
      'public_query_capability_binding_invalid',
      'signed public-query capability body bytes are invalid',
    );
  }
  const request = {
    method: 'POST',
    url: target.href,
    headers,
    bodyUtf8: operation.bodyUtf8,
    bodySha256: operation.bodySha256,
    bodyBytes: operation.bodyBytes,
    fetchContext: operation.fetchContext,
  };
  const requestDigest = sha256(canonicalJson(request));
  if (operation.requestDigest !== requestDigest) {
    throw new PublicProtocolExecutionError(
      'public_query_capability_binding_invalid',
      'signed public-query request digest is invalid',
    );
  }
  return { request: { ...request, requestDigest }, bodyBytes: bytes, target };
}

function validateOptionalDerivation(derivation, capabilityBody, operation, signedRequest) {
  if (derivation === null || derivation === undefined) return;
  let prepared;
  try {
    prepared = prepareExactRequest(derivation, operation.fetchContext);
  } catch (error) {
    if (error instanceof PublicProtocolExecutionError) {
      throw new PublicProtocolExecutionError('public_query_derivation_binding_invalid', error.message);
    }
    throw error;
  }
  if (derivation.capability?.capabilitySha256 !== capabilityBody.candidateDigest
    || derivation.acquisition?.entry?.bodySha256 !== capabilityBody.provenance?.entrySha256
    || derivation.formEvidence?.selectedFormFingerprint !== capabilityBody.provenance?.formFingerprint
    || canonicalJson(prepared.request) !== canonicalJson(signedRequest)) {
    throw new PublicProtocolExecutionError(
      'public_query_derivation_binding_invalid',
      'provided derivation is detached from the signed public-query capability',
    );
  }
}

function validateCompiledPublicQuery({ compiled, derivation, signer }) {
  const activeSigner = requireTrustedExecutionSigner(signer);
  if (!compiled || typeof compiled !== 'object' || !compiled.capability || !compiled.request
    || !Buffer.isBuffer(compiled.bodyBytes) || typeof compiled.publicScopeId !== 'string'
    || !SHA256_HEX.test(compiled.approvalSha256 ?? '')) {
    throw new PublicProtocolExecutionError(
      'public_query_compiled_invalid',
      'precompiled public-query envelope is invalid',
    );
  }
  let capabilityBody;
  try {
    capabilityBody = verifyCapability(compiled.capability, { trustedKeyIds: [activeSigner.keyId] });
  } catch (error) {
    throw new PublicProtocolExecutionError(
      'public_query_capability_invalid',
      `precompiled public-query capability is not trusted: ${error.message}`,
    );
  }
  if (capabilityBody.capabilityClass !== 'public_query'
    || capabilityBody.operationGraph?.schema !== 'apc-public-query-operation.v1'
    || !Array.isArray(capabilityBody.operationGraph.operations)
    || capabilityBody.operationGraph.operations.length !== 1
    || capabilityBody.effectModel?.classification !== 'public_query_post'
    || capabilityBody.effectModel.manualApprovalRequired !== true
    || capabilityBody.effectModel.automaticRedispatch !== false
    || capabilityBody.effectModel.externalConsequenceAuthority !== false
    || capabilityBody.verifierPlan?.status !== 'returned_representation'
    || capabilityBody.verifierPlan.decoder !== 'json'
    || capabilityBody.verifierPlan.requestDigestBound !== true
    || capabilityBody.verifierPlan.bodyDigestVerified !== true
    || capabilityBody.verifierPlan.redirectsRefused !== true) {
    throw new PublicProtocolExecutionError(
      'public_query_capability_invalid',
      'signed capability is not a current executable public-query capability',
    );
  }
  const operation = capabilityBody.operationGraph.operations[0];
  const signed = exactSignedRequest(operation);
  const origin = exactPublicOrigin(capabilityBody.origin, 'signed capability origin');
  const expectedScopeId = `public_anonymous_sha256:${sha256(origin.origin)}`;
  if (signed.target.origin !== origin.origin || capabilityBody.sessionScopeId !== expectedScopeId
    || compiled.publicScopeId !== expectedScopeId
    || capabilityBody.invalidationKeys?.origin !== origin.origin
    || capabilityBody.invalidationKeys?.fetchContextSha256 !== operation.fetchContext.contextSha256) {
    throw new PublicProtocolExecutionError(
      'public_query_scope_binding_invalid',
      'signed public-query capability scope is detached from its exact request context',
    );
  }
  if (canonicalJson(compiled.request) !== canonicalJson(signed.request)
    || !compiled.bodyBytes.equals(signed.bodyBytes)) {
    throw new PublicProtocolExecutionError(
      'public_query_capability_binding_invalid',
      'precompiled public-query wrapper is detached from signed request bytes',
    );
  }
  const provenanceSchema = capabilityBody.provenance?.schema;
  let approvalEvidenceDigest;
  let approvalDecision;
  if (provenanceSchema === undefined) {
    if (!SHA256_HEX.test(capabilityBody.provenance?.semanticEvidenceDigest ?? '')) {
      throw new PublicProtocolExecutionError(
        'public_query_capability_invalid',
        'legacy public-query capability semantic evidence is invalid',
      );
    }
    approvalEvidenceDigest = capabilityBody.provenance.semanticEvidenceDigest;
    approvalDecision = 'approved_exact_public_query';
  } else if (provenanceSchema === 'apc-application-public-query-evidence.v1') {
    if (!SHA256_HEX.test(capabilityBody.provenance?.sourceEvidenceDigest ?? '')) {
      throw new PublicProtocolExecutionError(
        'public_query_capability_invalid',
        'application public-query capability source evidence is invalid',
      );
    }
    applicationOwnStringProjectionContract(capabilityBody.verifierPlan);
    approvalEvidenceDigest = capabilityBody.provenance.sourceEvidenceDigest;
    approvalDecision = 'approved_exact_application_public_query';
  } else {
    throw new PublicProtocolExecutionError(
      'public_query_capability_invalid',
      'public-query capability provenance schema is not executable',
    );
  }
  const approvalEvidenceKey = provenanceSchema === undefined ? 'semanticEvidenceDigest' : 'sourceEvidenceDigest';
  const expectedApprovalSha256 = sha256(canonicalJson({
    capabilityId: compiled.capability.capabilityId,
    requestDigest: operation.requestDigest,
    [approvalEvidenceKey]: approvalEvidenceDigest,
    decision: approvalDecision,
  }));
  if (compiled.approvalSha256 !== expectedApprovalSha256) {
    throw new PublicProtocolExecutionError(
      'public_query_approval_binding_invalid',
      'precompiled public-query approval is detached from the signed exact request',
    );
  }
  validateOptionalDerivation(derivation, capabilityBody, operation, signed.request);
  return { capabilityBody, operation, activeSigner };
}

export async function executeCompiledPublicQuery({
  compiled,
  derivation = null,
  approved = false,
  client,
  journal = null,
  journalPath = null,
  signer,
} = {}) {
  if (approved !== true) {
    throw new PublicProtocolExecutionError(
      'public_query_approval_required',
      'public-query POST execution requires explicit approval for the exact request',
    );
  }
  const activeClient = client ?? new PublicHttpsClient();
  if (typeof activeClient.postJson !== 'function') {
    throw new PublicProtocolExecutionError(
      'public_query_client_invalid',
      'public-query execution requires the mediated public JSON transport',
    );
  }
  const { capabilityBody, operation } = validateCompiledPublicQuery({ compiled, derivation, signer });
  const ownsJournal = !journal;
  const activeJournal = journal ?? new AttemptJournal(journalPath ?? undefined);
  let attemptId = null;
  try {
    attemptId = activeJournal.start('interaction', 'planned', operation.requestDigest);
    activeJournal.bindPublicQuery(attemptId, {
      capabilityId: compiled.capability.capabilityId,
      operationId: operation.id,
      resolvedRequestSha256: operation.requestDigest,
      approvalSha256: compiled.approvalSha256,
      publicScopeId: compiled.publicScopeId,
    });
    try {
      activeJournal.reserveOneShotPublicQueryAuthorization(attemptId);
    } catch (error) {
      activeJournal.transition(attemptId, 'failed', {
        operationId: operation.id,
        reasonCode: error.code ?? 'one_shot_public_query_authorization_failed',
        automaticRedispatch: false,
      });
      if (error instanceof AttemptJournalError) {
        throw new PublicProtocolExecutionError(error.code, error.message);
      }
      throw error;
    }
    activeJournal.transition(attemptId, 'approval_durable', {
      capabilityId: compiled.capability.capabilityId,
      operationId: operation.id,
      requestDigest: operation.requestDigest,
      approvalSha256: compiled.approvalSha256,
      httpMethodSafety: 'unsafe_by_method',
      automaticRedispatch: false,
    });
    activeJournal.transition(attemptId, 'dispatch_intent_durable', {
      capabilityId: compiled.capability.capabilityId,
      operationId: operation.id,
      requestDigest: operation.requestDigest,
      automaticRedispatch: false,
    });
    activeJournal.transition(attemptId, 'dispatching', {
      operationId: operation.id,
      requestDigest: operation.requestDigest,
      automaticRedispatch: false,
    });
    let response;
    try {
      response = await activeClient.postJson(operation.url, compiled.bodyBytes, {
        fetchContextSha256: operation.fetchContext.contextSha256,
      });
    } catch (error) {
      activeJournal.transition(attemptId, 'unknown_outcome', {
        operationId: operation.id,
        requestDigest: operation.requestDigest,
        reasonCode: error.code ?? 'public_query_transport_failed',
        automaticRedispatch: false,
      });
      return {
        schema: 'apc-public-protocol-query-execution.v1',
        status: 'unknown_outcome',
        derivation,
        capability: compiled.capability,
        attemptId,
        requestDigest: operation.requestDigest,
        dispatchCount: 1,
        automaticRedispatch: false,
        credentialAccess: false,
        userCredentialAccess: false,
        anonymousCookieStateUsed: operation.fetchContext.anonymousCookieState.present,
        fetchContextSha256: operation.fetchContext.contextSha256,
        mutationAuthority: false,
        productionEffectAuthority: false,
        reasonCode: error.code ?? 'public_query_transport_failed',
        verificationBoundary: 'Durable intent preceded one POST, but no verifiable response was obtained. The request is terminal and will not be retried automatically.',
      };
    }
    const verification = verifyReturnedRepresentation(response, capabilityBody);
    activeJournal.transition(attemptId, 'response_recorded', {
      operationId: operation.id,
      requestDigest: operation.requestDigest,
      status: response?.status ?? null,
      bodySha256: verification.observedDigest,
      decodedBytes: response?.body?.length ?? null,
    });
    if (!verification.verified) {
      activeJournal.transition(attemptId, 'failed', {
        operationId: operation.id,
        requestDigest: operation.requestDigest,
        reasonCode: verification.reasonCode,
        automaticRedispatch: false,
      });
      return {
        schema: 'apc-public-protocol-query-execution.v1',
        status: 'verification_failed',
        derivation,
        capability: compiled.capability,
        attemptId,
        requestDigest: operation.requestDigest,
        responseStatus: response?.status ?? null,
        responseSha256: verification.observedDigest,
        responseBytes: response?.body?.length ?? null,
        dispatchCount: 1,
        automaticRedispatch: false,
        credentialAccess: false,
        userCredentialAccess: false,
        anonymousCookieStateUsed: operation.fetchContext.anonymousCookieState.present,
        fetchContextSha256: operation.fetchContext.contextSha256,
        mutationAuthority: false,
        productionEffectAuthority: false,
        reasonCode: verification.reasonCode,
        failureEvidence: boundedFailureEvidence(response, verification, compiled.capability),
        verificationBoundary: 'One exact public-query POST was dispatched, but the returned representation did not satisfy its compiled response contract. No retry is permitted.',
      };
    }
    activeJournal.transition(attemptId, 'verified', {
      operationId: operation.id,
      requestDigest: operation.requestDigest,
      bodySha256: verification.observedDigest,
      automaticRedispatch: false,
    });
    return {
      schema: 'apc-public-protocol-query-execution.v1',
      status: 'verified_public_query',
      derivation,
      capability: compiled.capability,
      attemptId,
      requestDigest: operation.requestDigest,
      responseStatus: response.status,
      responseSha256: verification.observedDigest,
      responseBytes: response.body.length,
      projectionSummary: verification.projectionSummary,
      result: verification.result,
      resultSha256: sha256(canonicalJson(verification.result)),
      dispatchCount: 1,
      automaticRedispatch: false,
      credentialAccess: false,
      userCredentialAccess: false,
      anonymousCookieStateUsed: operation.fetchContext.anonymousCookieState.present,
      fetchContextSha256: operation.fetchContext.contextSha256,
      targetCodeExecuted: false,
      browserUsed: false,
      domUsed: false,
      mutationAuthority: false,
      productionEffectAuthority: false,
      verificationBoundary: 'APC verified the signed exact request, one-use approval, durable intent, response bytes, HTTP success, JSON decode, and compiled projections. It did not prove quote accuracy, final price, application-level non-mutation, or absence of server logging.',
    };
  } finally {
    if (ownsJournal) activeJournal.close();
  }
}

export async function runPublicProtocolQueryExecution({
  url,
  intent,
  arguments: typedArguments = {},
  approved = false,
  client = null,
  journal = null,
  journalPath = null,
  signer = null,
  keyPath = null,
  authorizationInstanceId = null,
} = {}) {
  if (approved !== true) {
    throw new PublicProtocolExecutionError(
      'public_query_approval_required',
      'public-query POST execution requires explicit approval for the exact request',
    );
  }
  const activeClient = client ?? new PublicHttpsClient();
  if (typeof activeClient.postJson !== 'function'
    || typeof activeClient.describeSameOriginRequestContext !== 'function') {
    throw new PublicProtocolExecutionError(
      'public_query_client_invalid',
      'public-query execution requires the mediated public JSON transport',
    );
  }
  const derivation = await runPublicProtocolDerivation({
    url,
    intent,
    arguments: typedArguments,
    client: activeClient,
  });
  const derivedOperation = derivation.capability.operation;
  const requestContext = await activeClient.describeSameOriginRequestContext({
    entryUrl: derivation.acquisition.entry.url,
    targetUrl: derivedOperation.url,
    sourceFetchContract: derivedOperation.fetchContract,
    responseReferrerPolicy: derivation.acquisition.entry.referrerPolicy,
  });
  const activeSigner = signer ?? loadOrCreateCapabilitySigner(keyPath ?? undefined);
  const compiled = compilePublicQueryCapability({
    derivation,
    signer: activeSigner,
    requestContext,
    ...(authorizationInstanceId ? { authorizationInstanceId } : {}),
  });
  return executeCompiledPublicQuery({
    compiled,
    derivation,
    approved: true,
    client: activeClient,
    journal,
    journalPath,
    signer: activeSigner,
  });
}
