import { types } from 'node:util';

const SCHEMA = 'apc-authentication-response-assessment.v1';
const FACTORS = new Set(['not_examined', 'missing', 'wrong_type', 'empty', 'oversized', 'invalid_prompts']);
const BINDINGS = new Set(['not_examined', 'none', 'named_candidates']);
const CONTINUATIONS = new Set(['not_examined', 'none_compiled', 'ambiguous']);
const CODES = new Set(['unsupported_response_media', 'invalid_response_json', 'unsupported_factor_prompts',
  'continuation_ambiguous', 'source_analysis_incomplete', 'producer_binding_unresolved', 'response_shape_unsupported']);
const COUNTS = ['examined', 'parseFailures', 'parseRecoveries', 'nodeBudgetExceeded', 'bindingRefusals'];

function record(value, keys) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== keys.length || keys.some(key =>
    !Object.hasOwn(descriptors, key) || !Object.hasOwn(descriptors[key], 'value'))) return null;
  return Object.fromEntries(keys.map(key => [key, descriptors[key].value]));
}

function snapshotCounts(value) {
  const copy = record(value, COUNTS);
  if (!copy || Object.values(copy).some(n => !Number.isSafeInteger(n) || n < 0 || n > 64)
    || COUNTS.slice(1).some(key => copy[key] > copy.examined)) return null;
  return Object.freeze(copy);
}

export function emptyAuthenticationSourceAnalysis() {
  return Object.fromEntries(COUNTS.map(key => [key, 0]));
}

// These are parser/coverage observations, not provider semantics. In particular,
// source-controlled predicates must never be evaluated against private response
// values to turn a diagnostic into an exfiltration or retry-authority channel.
export function compileAuthenticationResponseAssessment({ boundary, factorEnvelope = 'not_examined',
  producerBinding = 'not_examined', navigationCandidates = 0, formCandidates = 0,
  navigationAnalysis = emptyAuthenticationSourceAnalysis(), formAnalysis = emptyAuthenticationSourceAnalysis() } = {}) {
  const navigation = snapshotCounts(navigationAnalysis);
  const form = snapshotCounts(formAnalysis);
  if (!navigation || !form || !FACTORS.has(factorEnvelope) || !BINDINGS.has(producerBinding)
    || [navigationCandidates, formCandidates].some(n => !Number.isSafeInteger(n) || n < 0 || n > 65536)) return null;
  if (boundary === 'factor_or_continuation') {
    if (!['missing', 'wrong_type', 'empty', 'oversized'].includes(factorEnvelope)
      || producerBinding === 'not_examined') return null;
    if (producerBinding === 'none' && navigationCandidates + formCandidates !== 0) return null;
  } else if (producerBinding !== 'not_examined' || navigationCandidates !== 0 || formCandidates !== 0
    || navigation.examined !== 0 || form.examined !== 0
    || factorEnvelope !== (boundary === 'factor_prompt_shape' ? 'invalid_prompts' : 'not_examined')) return null;
  const continuation = boundary === 'factor_or_continuation'
    ? navigationCandidates + formCandidates > 1 ? 'ambiguous' : 'none_compiled'
    : 'not_examined';
  // A single compiled continuation is handled by execution, never this failure
  // assessment. Refuse a fabricated failure record rather than relabeling it.
  if (boundary === 'factor_or_continuation' && navigationCandidates + formCandidates === 1) return null;
  let diagnosticCode;
  if (boundary === 'response_media') diagnosticCode = 'unsupported_response_media';
  else if (boundary === 'response_json') diagnosticCode = 'invalid_response_json';
  else if (boundary === 'factor_prompt_shape') diagnosticCode = 'unsupported_factor_prompts';
  else if (boundary === 'factor_or_continuation') {
    const incomplete = [navigation, form].some(pass => COUNTS.slice(1).some(key => pass[key] !== 0));
    diagnosticCode = continuation === 'ambiguous' ? 'continuation_ambiguous'
      : incomplete ? 'source_analysis_incomplete'
      : producerBinding === 'none' ? 'producer_binding_unresolved' : 'response_shape_unsupported';
  } else return null;
  return snapshotAuthenticationResponseAssessment({ schema: SCHEMA,
    stage: 'post_credential_bootstrap', authenticationOutcome: 'unverified',
    diagnosticCode, factorEnvelope, producerBinding, continuation,
    sourceAnalysis: { coverage: 'bounded_subset', navigation, form } });
}

export function snapshotAuthenticationResponseAssessment(input) {
  const value = record(input, ['schema', 'stage', 'authenticationOutcome', 'diagnosticCode',
    'factorEnvelope', 'producerBinding', 'continuation', 'sourceAnalysis']);
  if (!value || value.schema !== SCHEMA || value.stage !== 'post_credential_bootstrap'
    || value.authenticationOutcome !== 'unverified' || !CODES.has(value.diagnosticCode)
    || !FACTORS.has(value.factorEnvelope) || !BINDINGS.has(value.producerBinding)
    || !CONTINUATIONS.has(value.continuation)) return null;
  if (value.producerBinding === 'none' && value.continuation === 'ambiguous') return null;
  const analysis = record(value.sourceAnalysis, ['coverage', 'navigation', 'form']);
  const navigation = analysis && snapshotCounts(analysis.navigation);
  const form = analysis && snapshotCounts(analysis.form);
  if (!analysis || analysis.coverage !== 'bounded_subset' || !navigation || !form) return null;
  return Object.freeze({ ...value, sourceAnalysis: Object.freeze({ ...analysis, navigation, form }) });
}

export function authenticationResponseAssessmentMessage(input) {
  const assessment = snapshotAuthenticationResponseAssessment(input);
  if (!assessment) return null;
  return {
    unsupported_response_media: 'Sign-in could not be completed: the continuation response had an unsupported status or media type.',
    invalid_response_json: 'Sign-in could not be completed: the continuation response was not valid JSON.',
    unsupported_factor_prompts: 'Sign-in could not be completed: the factor response used an unsupported prompt structure.',
    continuation_ambiguous: 'Sign-in could not be completed: more than one possible continuation was compiled.',
    source_analysis_incomplete: 'Sign-in could not be completed: no supported continuation was compiled and some source analysis was incomplete.',
    producer_binding_unresolved: 'Sign-in could not be completed: the continuation compiler could not bind a named response producer.',
    response_shape_unsupported: 'Sign-in could not be completed: the response did not match a supported factor format and no supported continuation was compiled.',
  }[assessment.diagnosticCode];
}
