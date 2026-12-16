import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { compileAuthenticationResponseAssessment, snapshotAuthenticationResponseAssessment } from './authentication-response-assessment.mjs';

const BOUNDARIES = new Set(['response_media', 'response_json', 'factor_or_continuation', 'factor_prompt_shape']);
const MEDIA = new Set(['application/json', 'text/json', 'application/problem+json', 'text/html',
  'application/xhtml+xml', 'text/plain', 'application/octet-stream']);
const KINDS = ['array', 'object', 'string', 'number', 'boolean', 'null'];
const MAX_NODES = 512;
const MAX_DEPTH = 16;
const hash = value => createHash('sha256').update(value).digest('hex');

function ownRecord(input, names) {
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input)) return null;
  const descriptors = Object.getOwnPropertyDescriptors(input);
  if (Reflect.ownKeys(descriptors).length !== names.length || names.some(name =>
    !Object.hasOwn(descriptors, name) || !Object.hasOwn(descriptors[name], 'value'))) return null;
  return Object.fromEntries(names.map(name => [name, descriptors[name].value]));
}

function structuralCounts(payload) {
  const counts = Object.fromEntries(KINDS.map(kind => [kind, 0]));
  const queue = [{ value: payload, depth: 0 }];
  let visitedNodes = 0, maximumDepth = 0, truncated = false;
  const kind = value => value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  while (queue.length && visitedNodes < MAX_NODES) {
    const { value, depth } = queue.shift();
    const currentKind = kind(value);
    if (!KINDS.includes(currentKind)) return null;
    counts[currentKind] += 1;
    visitedNodes += 1;
    maximumDepth = Math.max(maximumDepth, depth);
    if (currentKind !== 'object' && currentKind !== 'array') continue;
    if (types.isProxy(value)) return null;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    for (const name of Reflect.ownKeys(descriptors)) {
      if (currentKind === 'array' && name === 'length') continue;
      const descriptor = descriptors[name];
      if (!Object.hasOwn(descriptor, 'value')) return null;
      if (depth >= MAX_DEPTH || queue.length + visitedNodes >= MAX_NODES) { truncated = true; continue; }
      queue.push({ value: descriptor.value, depth: depth + 1 });
    }
  }
  return { rootType: kind(payload), counts, visitedNodes, maximumDepth, truncated: truncated || queue.length > 0 };
}

// Called only after the supported credential submission path and a compiled
// bootstrap POST response. No property names, response values, URLs, fields,
// cookies, factor text, or credential material enter this public observation.
export function compileAuthenticationFailureObservation({ boundary, response, jsonDecoded = false,
  payload = null, navigationCandidates = 0, formCandidates = 0, assessmentInput = null } = {}) {
  if (!BOUNDARIES.has(boundary) || !Buffer.isBuffer(response?.body)
    || response.body.length > 2 * 1024 * 1024 || !Number.isInteger(response.status)
    || response.status < 100 || response.status > 599 || typeof jsonDecoded !== 'boolean'
    || [navigationCandidates, formCandidates].some(value => !Number.isSafeInteger(value) || value < 0 || value > 65536)) return null;
  const rawMedia = String(response.contentType ?? '').split(';', 1)[0].trim().toLowerCase();
  let assessment = null;
  if (assessmentInput !== null) {
    if (!assessmentInput || typeof assessmentInput !== 'object' || Array.isArray(assessmentInput)
      || types.isProxy(assessmentInput)) return null;
    const descriptors = Object.getOwnPropertyDescriptors(assessmentInput);
    const keys = Reflect.ownKeys(descriptors);
    const allowed = new Set(['factorEnvelope', 'producerBinding', 'navigationAnalysis', 'formAnalysis']);
    if (keys.some(key => !allowed.has(key) || !Object.hasOwn(descriptors[key], 'value'))) return null;
    assessment = compileAuthenticationResponseAssessment({
      ...Object.fromEntries(keys.map(key => [key, descriptors[key].value])),
      boundary, navigationCandidates, formCandidates,
    });
    if (!assessment) return null;
  }
  const result = {
    schema: assessment ? 'apc-authentication-failure-observation.v2' : 'apc-authentication-failure-observation.v1', boundary,
    loginFormSubmission: 'submitted', providerAcceptance: 'unverified',
    authenticationResponseObserved: true, applicationDispatched: false, automaticRetry: false,
    response: { status: response.status, mediaType: MEDIA.has(rawMedia) ? rawMedia : 'other',
      decodedBytes: response.body.length, bodySha256: hash(response.body), jsonDecoded },
    structure: jsonDecoded ? structuralCounts(payload) : null,
    continuationCandidates: { navigation: navigationCandidates, derivedForm: formCandidates },
    ...(assessment ? { assessment } : {}),
  };
  return snapshotAuthenticationFailureObservation(result);
}

// The coordinator only forwards this exact finite schema, never an arbitrary
// internal error diagnostic. Invalid, accessor-bearing or extra data is omitted.
export function snapshotAuthenticationFailureObservation(input) {
  if (!input || typeof input !== 'object' || types.isProxy(input)) return null;
  const schemaDescriptor = Object.getOwnPropertyDescriptor(input, 'schema');
  if (!schemaDescriptor || !Object.hasOwn(schemaDescriptor, 'value')) return null;
  const v2 = schemaDescriptor.value === 'apc-authentication-failure-observation.v2';
  const value = ownRecord(input, ['schema', 'boundary', 'loginFormSubmission', 'providerAcceptance',
    'authenticationResponseObserved', 'applicationDispatched', 'automaticRetry', 'response', 'structure', 'continuationCandidates',
    ...(v2 ? ['assessment'] : [])]);
  if (!value || !['apc-authentication-failure-observation.v1', 'apc-authentication-failure-observation.v2'].includes(value.schema) || !BOUNDARIES.has(value.boundary)
    || value.loginFormSubmission !== 'submitted' || value.providerAcceptance !== 'unverified'
    || value.authenticationResponseObserved !== true || value.applicationDispatched !== false || value.automaticRetry !== false) return null;
  const response = ownRecord(value.response, ['status', 'mediaType', 'decodedBytes', 'bodySha256', 'jsonDecoded']);
  if (!response || !Number.isInteger(response.status) || response.status < 100 || response.status > 599
    || ![...MEDIA, 'other'].includes(response.mediaType) || !Number.isSafeInteger(response.decodedBytes)
    || response.decodedBytes < 0 || response.decodedBytes > 2 * 1024 * 1024
    || typeof response.bodySha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(response.bodySha256)
    || typeof response.jsonDecoded !== 'boolean') return null;
  const candidates = ownRecord(value.continuationCandidates, ['navigation', 'derivedForm']);
  if (!candidates || Object.values(candidates).some(count => !Number.isSafeInteger(count) || count < 0 || count > 65536)) return null;
  const assessment = v2 ? snapshotAuthenticationResponseAssessment(value.assessment) : null;
  if (v2) {
    if (!assessment) return null;
    if ((value.boundary === 'response_json' && response.jsonDecoded !== false)
      || (['factor_or_continuation', 'factor_prompt_shape'].includes(value.boundary) && response.jsonDecoded !== true)) return null;
    const expected = compileAuthenticationResponseAssessment({ boundary: value.boundary,
      navigationCandidates: candidates.navigation, formCandidates: candidates.derivedForm,
      factorEnvelope: assessment.factorEnvelope, producerBinding: assessment.producerBinding,
      navigationAnalysis: assessment.sourceAnalysis.navigation, formAnalysis: assessment.sourceAnalysis.form });
    if (!expected || expected.diagnosticCode !== assessment.diagnosticCode
      || expected.continuation !== assessment.continuation) return null;
  }
  let structure = null;
  if (response.jsonDecoded) {
    structure = ownRecord(value.structure, ['rootType', 'counts', 'visitedNodes', 'maximumDepth', 'truncated']);
    const counts = structure && ownRecord(structure.counts, KINDS);
    if (!structure || !counts || !KINDS.includes(structure.rootType)
      || !Number.isSafeInteger(structure.visitedNodes) || structure.visitedNodes < 1 || structure.visitedNodes > MAX_NODES
      || !Number.isSafeInteger(structure.maximumDepth) || structure.maximumDepth < 0 || structure.maximumDepth > MAX_DEPTH
      || typeof structure.truncated !== 'boolean' || Object.values(counts).some(n => !Number.isSafeInteger(n) || n < 0)
      || Object.values(counts).reduce((sum, n) => sum + n, 0) !== structure.visitedNodes) return null;
    structure = Object.freeze({ ...structure, counts: Object.freeze(counts) });
  } else if (value.structure !== null) return null;
  return Object.freeze({ ...value, response: Object.freeze(response), structure,
    continuationCandidates: Object.freeze(candidates), ...(v2 ? { assessment } : {}) });
}

export function authenticationFailureObservationFromError(error) {
  if (!error || typeof error !== 'object' || types.isProxy(error)) return null;
  const descriptor = Object.getOwnPropertyDescriptor(error, 'authenticationFailureObservation');
  if (!descriptor || !Object.hasOwn(descriptor, 'value')) return null;
  return snapshotAuthenticationFailureObservation(descriptor.value);
}
