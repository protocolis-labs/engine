import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { validateApplicationSecurityPreflight } from './application-security-materialization.mjs';
import { validateApplicationProviderEffectPolicy } from './application-provider-effect-policy.mjs';
import { compileOperationGraphCandidate, validateOperationGraph } from './operation-graph.mjs';
import {
  compileOperationGraphSettlementCandidate,
  validateOperationGraphSettlement,
} from './operation-graph-settlement.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const PLACEHOLDER = /\{([^}]+)\}/gu;
const RFC_9110_IDEMPOTENCY = 'https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2';
const AUTHORITY_HEADER = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf).*)$/iu;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationHypothesisLoweringError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationHypothesisLoweringError';
    this.code = code;
  }
}

function uniqueSorted(values) {
  return [...new Set(values.filter(value => typeof value === 'string' && value.length > 0))].sort();
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationHypothesisLoweringError(
      'application_lowering_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function selectedCandidate(ledger, candidateId) {
  const candidate = ledger.candidates.find(item => item.id === candidateId);
  if (!candidate || candidate.selected !== true) {
    throw new ApplicationHypothesisLoweringError(
      'application_lowering_candidate_invalid',
      'lowering requires one selected application protocol hypothesis',
    );
  }
  return candidate;
}

function canonicalEvidence(...groups) {
  const byDigest = new Map();
  for (const item of groups.flat()) {
    if (!SHA256_HEX.test(item?.sha256 ?? '') || item?.provenance?.generatedAnchorValid !== true) {
      throw new ApplicationHypothesisLoweringError(
        'application_effect_policy_evidence_unproved',
        'effect-policy evidence is not an exact current anchor',
      );
    }
    byDigest.set(canonicalJson(item), JSON.parse(canonicalJson(item)));
  }
  const evidence = [...byDigest.entries()].sort(([left], [right]) => left.localeCompare(right))
    .map(([, item]) => item);
  if (evidence.length < 2 || evidence.length > 32) {
    throw new ApplicationHypothesisLoweringError(
      'application_effect_policy_evidence_invalid',
      'effect policy requires 2-32 exact anchors from distinct operations',
    );
  }
  return evidence;
}

function placeholders(urlTemplate) {
  return uniqueSorted([...urlTemplate.matchAll(PLACEHOLDER)].map(match => match[1]));
}

function pointerTail(pointer) {
  return String(pointer).split('/').at(-1)?.replaceAll('~1', '/').replaceAll('~0', '~') ?? null;
}

function exactStringField(contract, argumentName) {
  const matches = contract.declaredFields.filter(field => pointerTail(field.pointer) === argumentName
    && field.requiredInEverySuccessResponse === true
    && canonicalJson(field.types) === canonicalJson(['string']));
  return matches.length === 1 ? matches[0] : null;
}

function bodyArgumentFields(candidate) {
  const body = candidate.template?.request?.body;
  if (candidate.template?.request?.bodyEncoding !== 'json' || body?.kind !== 'object') return [];
  return body.fields.filter(field => field.value?.kind === 'argument')
    .map(field => ({ field: field.key, argument: field.value.name }))
    .sort((left, right) => left.field.localeCompare(right.field));
}

export function compileApplicationEffectPolicy({
  hypothesisSet,
  effectCandidateId,
  readbackCandidateId,
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  const effect = selectedCandidate(ledger, effectCandidateId);
  const readback = ledger.candidates.find(item => item.id === readbackCandidateId);
  if (!readback || readback.id === effect.id || effect.effectClass !== 'mutation'
    || effect.template?.method !== 'PUT' || readback.effectClass !== 'read'
    || readback.template?.method !== 'GET'
    || effect.template.urlTemplate !== readback.template.urlTemplate
    || effect.graphSource.destinationProof.targetOrigin !== readback.graphSource.destinationProof.targetOrigin
    || !effect.template.publisherResponseContract || !readback.template.publisherResponseContract) {
    throw new ApplicationHypothesisLoweringError(
      'application_effect_policy_pair_unproved',
      'the exact subset requires a publisher-corroborated PUT and a distinct same-resource GET',
    );
  }
  const identityArguments = placeholders(effect.template.urlTemplate);
  const bodyFields = bodyArgumentFields(effect);
  const identityAssertions = identityArguments.map(argument => {
    const field = exactStringField(readback.template.publisherResponseContract, argument);
    return field ? { observedPointer: field.pointer, expectedArgument: argument } : null;
  }).filter(Boolean);
  const identityNames = new Set(identityAssertions.map(item => item.expectedArgument));
  const stateAssertions = bodyFields.filter(item => !identityNames.has(item.argument)).map(item => {
    const field = exactStringField(readback.template.publisherResponseContract, item.field);
    return field ? { observedPointer: field.pointer, expectedArgument: item.argument } : null;
  }).filter(Boolean);
  if (identityAssertions.length < 1 || stateAssertions.length < 1
    || identityAssertions.length !== identityArguments.length
    || stateAssertions.length !== bodyFields.filter(item => !identityNames.has(item.argument)).length) {
    throw new ApplicationHypothesisLoweringError(
      'application_effect_policy_settlement_unproved',
      'same-resource GET lacks one exact required string identity or state field for every PUT argument',
    );
  }
  const evidence = canonicalEvidence(
    effect.graphSource.evidence,
    readback.graphSource.evidence,
    [effect.template.publisherResponseContract.evidence, readback.template.publisherResponseContract.evidence],
  );
  const core = {
    schema: 'apc-application-effect-policy.v1',
    status: 'compiled',
    effectCandidateId: effect.id,
    effectHypothesisSha256: effect.hypothesisSha256,
    readbackCandidateId: readback.id,
    readbackHypothesisSha256: readback.hypothesisSha256,
    method: 'PUT',
    effectClass: 'idempotent_write',
    role: 'mutate',
    resourceClass: 'application_resource',
    semantics: {
      basis: 'rfc9110_idempotent_method',
      reference: RFC_9110_IDEMPOTENCY,
      automaticRedispatch: false,
    },
    identityAssertions,
    stateAssertions,
    evidence,
    evidenceDigest: sha256(canonicalJson(evidence)),
    mutationResponseMaySettleEffect: false,
    dispatchAuthority: false,
  };
  return { ...core, policySha256: sha256(canonicalJson(core)) };
}

export function validateApplicationEffectPolicy(hypothesisSet, input) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationHypothesisLoweringError(
      'application_effect_policy_invalid',
      `effect policy is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'dispatchAuthority', 'effectCandidateId', 'effectClass', 'effectHypothesisSha256', 'evidence',
    'evidenceDigest', 'identityAssertions', 'method', 'mutationResponseMaySettleEffect', 'policySha256',
    'readbackCandidateId', 'readbackHypothesisSha256', 'resourceClass', 'role', 'schema', 'semantics',
    'stateAssertions', 'status',
  ], 'effectPolicy');
  if (value.schema !== 'apc-application-effect-policy.v1' || value.status !== 'compiled'
    || value.method !== 'PUT' || value.effectClass !== 'idempotent_write' || value.role !== 'mutate'
    || !NAME.test(value.resourceClass ?? '') || value.mutationResponseMaySettleEffect !== false
    || value.dispatchAuthority !== false || !SHA256_HEX.test(value.policySha256 ?? '')
    || !SHA256_HEX.test(value.evidenceDigest ?? '') || !Array.isArray(value.evidence)
    || !Array.isArray(value.identityAssertions) || value.identityAssertions.length < 1
    || !Array.isArray(value.stateAssertions) || value.stateAssertions.length < 1) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_invalid', 'effect policy envelope is invalid');
  }
  exactKeys(value.semantics, ['automaticRedispatch', 'basis', 'reference'], 'effectPolicy.semantics');
  if (value.semantics.basis !== 'rfc9110_idempotent_method'
    || value.semantics.reference !== RFC_9110_IDEMPOTENCY
    || value.semantics.automaticRedispatch !== false) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_semantics_invalid', 'effect semantics are invalid');
  }
  for (const [field, assertions] of [['identity', value.identityAssertions], ['state', value.stateAssertions]]) {
    const seen = new Set();
    for (const assertion of assertions) {
      exactKeys(assertion, ['expectedArgument', 'observedPointer'], `${field}Assertion`);
      if (!NAME.test(assertion.expectedArgument ?? '') || typeof assertion.observedPointer !== 'string'
        || !assertion.observedPointer.startsWith('/') || seen.has(assertion.observedPointer)) {
        throw new ApplicationHypothesisLoweringError('application_effect_policy_assertion_invalid', `${field} assertion is invalid`);
      }
      seen.add(assertion.observedPointer);
    }
  }
  const effect = ledger.candidates.find(item => item.id === value.effectCandidateId);
  const readback = ledger.candidates.find(item => item.id === value.readbackCandidateId);
  if (!effect || !readback || effect.hypothesisSha256 !== value.effectHypothesisSha256
    || readback.hypothesisSha256 !== value.readbackHypothesisSha256
    || sha256(canonicalJson(value.evidence)) !== value.evidenceDigest) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_binding_invalid', 'effect policy is detached from its hypotheses');
  }
  const { policySha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== policySha256) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_digest_invalid', 'effect policy digest is invalid');
  }
  const reconstructed = compileApplicationEffectPolicy({
    hypothesisSet: ledger,
    effectCandidateId: value.effectCandidateId,
    readbackCandidateId: value.readbackCandidateId,
  });
  if (canonicalJson(reconstructed) !== canonicalJson(value)) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_noncanonical', 'effect policy is not the canonical derivation');
  }
  return value;
}

function preflightMap(ledger, preflights) {
  if (!Array.isArray(preflights)) {
    throw new ApplicationHypothesisLoweringError('application_lowering_preflight_invalid', 'security preflights must be an array');
  }
  const result = new Map();
  for (const input of preflights) {
    const value = validateApplicationSecurityPreflight(input);
    const candidate = ledger.candidates.find(item => item.id === value.candidateId);
    if (!candidate || value.hypothesisSetSha256 !== ledger.hypothesisSetSha256
      || value.hypothesisSha256 !== candidate.hypothesisSha256 || result.has(value.candidateId)) {
      throw new ApplicationHypothesisLoweringError(
        'application_lowering_preflight_detached',
        'security preflight is duplicated or detached from the hypothesis set',
      );
    }
    result.set(value.candidateId, value);
  }
  return result;
}

function remainingObligations(candidate, preflights, resolved = []) {
  const removed = new Set(resolved);
  if (preflights.has(candidate.id)) removed.add('request_security_materializer_unbound');
  return candidate.proofObligations.filter(item => !removed.has(item));
}

function graphArguments(argumentNames) {
  if (!Array.isArray(argumentNames) || new Set(argumentNames).size !== argumentNames.length
    || argumentNames.some(name => !NAME.test(name ?? ''))) {
    throw new ApplicationHypothesisLoweringError('application_lowering_arguments_invalid', 'argument names are invalid');
  }
  return [...argumentNames].sort();
}

function authorityHeaders(candidate) {
  return new Set((candidate.template.headerSecurityIntent?.intents ?? [])
    .map(intent => String(intent.headerName).toLowerCase()));
}

function requestHeaders(candidate) {
  const headers = candidate.template.request.headers;
  if (headers?.kind !== 'object') {
    throw new ApplicationHypothesisLoweringError('application_lowering_headers_invalid', 'request headers are not one closed object');
  }
  const owned = authorityHeaders(candidate);
  const output = {};
  for (const field of headers.fields) {
    const name = String(field.key).toLowerCase();
    if (owned.has(name) || AUTHORITY_HEADER.test(name)) continue;
    output[name] = JSON.parse(canonicalJson(field.value));
  }
  return output;
}

function urlBindings(candidate, argumentNames) {
  return placeholders(candidate.template.urlTemplate).map(placeholder => {
    if (!argumentNames.includes(placeholder)) {
      throw new ApplicationHypothesisLoweringError(
        'application_lowering_url_argument_unbound',
        `URL placeholder ${placeholder} is not a declared graph argument`,
      );
    }
    return {
      placeholder,
      value: { kind: 'encode', codec: 'uri_component', input: { kind: 'argument', name: placeholder } },
    };
  });
}

function nodeRequest(candidate) {
  return {
    headers: requestHeaders(candidate),
    body: candidate.template.request.body === null
      ? null : JSON.parse(canonicalJson(candidate.template.request.body)),
  };
}

function responseContract(candidate) {
  const contract = candidate.template.publisherResponseContract;
  if (!contract) {
    throw new ApplicationHypothesisLoweringError(
      'application_lowering_response_contract_unproved',
      'graph lowering requires one publisher-corroborated response contract',
    );
  }
  return contract;
}

function graphSource(candidate) {
  return {
    baseResolution: candidate.graphSource.baseResolution,
    destinationProof: JSON.parse(canonicalJson(candidate.graphSource.destinationProof)),
    evidence: JSON.parse(canonicalJson(candidate.graphSource.evidence)),
  };
}

function readGraph({ ledger, candidate, accountBinding, argumentNames }) {
  const contract = responseContract(candidate);
  const source = graphSource(candidate);
  return compileOperationGraphCandidate({
    schema: 'apc-operation-graph-candidate.v1',
    origin: candidate.graphSource.destinationProof.targetOrigin,
    accountBinding,
    artifactDigest: ledger.artifactSetSha256,
    inputContract: { names: argumentNames, maximumUtf8BytesEach: 4_096 },
    maximumEffects: 0,
    resources: [],
    nodes: [{
      id: 'application_read',
      role: 'read',
      method: candidate.template.method,
      urlTemplate: candidate.template.urlTemplate,
      ...source,
      dependencies: [],
      bindings: urlBindings(candidate, argumentNames),
      request: nodeRequest(candidate),
      response: {
        representation: 'json',
        successStatuses: contract.successStatuses,
        outputs: [{ name: 'result', selector: '$response.body#', valueType: 'json' }],
      },
      effect: { class: 'read', resourceClass: null, retry: 'recorded_response', settlementNodeId: null },
    }],
    result: { nodeId: 'application_read', output: 'result' },
  });
}

function assertionOutputs(policy) {
  const identities = policy.identityAssertions.map((assertion, index) => ({
    name: `identity_${index}`,
    selector: `$response.body#${assertion.observedPointer}`,
    valueType: 'scalar',
  }));
  const states = policy.stateAssertions.map((assertion, index) => ({
    name: `state_${index}`,
    selector: `$response.body#${assertion.observedPointer}`,
    valueType: 'scalar',
  }));
  return { identities, states };
}

function readbackUrlBindings(policy, readback, argumentNames) {
  if (policy.schema !== 'apc-application-provider-effect-policy.v1') {
    return urlBindings(readback, argumentNames);
  }
  const byPlaceholder = new Map(policy.identityAssertions
    .map(assertion => [assertion.targetPlaceholder, assertion.expectedArgument]));
  return placeholders(readback.template.urlTemplate).map(placeholder => {
    const argument = byPlaceholder.get(placeholder);
    if (!argument || !argumentNames.includes(argument)) {
      throw new ApplicationHypothesisLoweringError(
        'application_lowering_relationship_argument_unbound',
        `publisher relationship does not bind readback placeholder ${placeholder}`,
      );
    }
    return {
      placeholder,
      value: { kind: 'encode', codec: 'uri_component', input: { kind: 'argument', name: argument } },
    };
  });
}

function effectGraph({ ledger, effect, readback, policy, accountBinding, argumentNames }) {
  const effectResponse = responseContract(effect);
  const readbackResponse = responseContract(readback);
  const effectSource = graphSource(effect);
  const readbackSource = graphSource(readback);
  const outputs = assertionOutputs(policy);
  const graph = compileOperationGraphCandidate({
    schema: 'apc-operation-graph-candidate.v1',
    origin: effect.graphSource.destinationProof.targetOrigin,
    accountBinding,
    artifactDigest: ledger.artifactSetSha256,
    inputContract: { names: argumentNames, maximumUtf8BytesEach: 4_096 },
    maximumEffects: 1,
    resources: [{
      class: policy.resourceClass,
      producerNodeId: 'application_effect',
      identityNodeId: 'application_readback',
      identityOutput: outputs.identities[0].name,
      readbackNodeIds: ['application_readback'],
      compensationNodeId: null,
      cleanupNodeId: null,
    }],
    nodes: [{
      id: 'application_effect',
      role: policy.role,
      method: effect.template.method,
      urlTemplate: effect.template.urlTemplate,
      ...effectSource,
      dependencies: [],
      bindings: urlBindings(effect, argumentNames),
      request: nodeRequest(effect),
      response: { representation: 'json', successStatuses: effectResponse.successStatuses, outputs: [] },
      effect: {
        class: policy.effectClass,
        resourceClass: policy.resourceClass,
        retry: 'never_automatic',
        settlementNodeId: 'application_readback',
      },
    }, {
      id: 'application_readback',
      role: 'readback',
      method: readback.template.method,
      urlTemplate: readback.template.urlTemplate,
      ...readbackSource,
      dependencies: ['application_effect'],
      bindings: readbackUrlBindings(policy, readback, argumentNames),
      request: nodeRequest(readback),
      response: {
        representation: 'json',
        successStatuses: readbackResponse.successStatuses,
        outputs: [...outputs.identities, ...outputs.states],
      },
      effect: { class: 'read', resourceClass: policy.resourceClass, retry: 'recorded_response', settlementNodeId: null },
    }],
    result: { nodeId: 'application_readback', output: outputs.states[0].name },
  });
  const settlement = compileOperationGraphSettlementCandidate({
    graph,
    candidate: {
      schema: 'apc-operation-graph-settlement-candidate.v1',
      graphDigest: graph.graphDigest,
      effectNodeId: 'application_effect',
      readbackNodeId: 'application_readback',
      resourceClass: policy.resourceClass,
      identityAssertions: policy.identityAssertions.map((assertion, index) => ({
        comparator: 'strict_equal',
        observed: { nodeId: 'application_readback', output: outputs.identities[index].name },
        expected: { kind: 'argument', name: assertion.expectedArgument },
      })),
      stateAssertions: policy.stateAssertions.map((assertion, index) => ({
        comparator: 'strict_equal',
        observed: { nodeId: 'application_readback', output: outputs.states[index].name },
        expected: { kind: 'argument', name: assertion.expectedArgument },
      })),
      outcomes: { allAssertions: 'effect', otherwise: 'unknown' },
      evidence: policy.evidence,
    },
  });
  return { graph, settlement };
}

function awaitingReport({ ledger, candidate, obligations, preflights }) {
  const remaining = uniqueSorted(obligations);
  const core = {
    schema: 'apc-application-hypothesis-lowering.v1',
    status: 'awaiting_proof',
    candidateId: candidate.id,
    hypothesisSha256: candidate.hypothesisSha256,
    hypothesisSetSha256: ledger.hypothesisSetSha256,
    graph: null,
    effectPolicy: null,
    settlement: null,
    securityPreflightDigests: [...preflights.values()].map(item => item.preflightSha256).sort(),
    resolvedProofObligations: candidate.proofObligations.filter(item => !remaining.includes(item)),
    remainingProofObligations: remaining,
    requestConstructabilityIsEffectTruth: false,
    dispatchAuthority: false,
  };
  return { ...core, loweringSha256: sha256(canonicalJson(core)) };
}

export function lowerApplicationProtocolHypothesis({
  hypothesisSet,
  candidateId,
  accountBinding,
  argumentNames = [],
  securityPreflights = [],
  effectPolicy = null,
  operationRelationshipSet = null,
  trustedIdempotencyKeyIds = null,
  nowMs = Date.now(),
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  const candidate = selectedCandidate(ledger, candidateId);
  const names = graphArguments(argumentNames);
  const preflights = preflightMap(ledger, securityPreflights);
  if (candidate.effectClass === 'read') {
    const remaining = remainingObligations(candidate, preflights);
    if (remaining.length > 0) return awaitingReport({ ledger, candidate, obligations: remaining, preflights });
    const graph = readGraph({ ledger, candidate, accountBinding, argumentNames: names });
    const core = {
      schema: 'apc-application-hypothesis-lowering.v1',
      status: 'lowered',
      candidateId: candidate.id,
      hypothesisSha256: candidate.hypothesisSha256,
      hypothesisSetSha256: ledger.hypothesisSetSha256,
      graph,
      effectPolicy: null,
      settlement: null,
      securityPreflightDigests: [...preflights.values()].map(item => item.preflightSha256).sort(),
      resolvedProofObligations: candidate.proofObligations,
      remainingProofObligations: [],
      requestConstructabilityIsEffectTruth: false,
      dispatchAuthority: false,
    };
    return { ...core, loweringSha256: sha256(canonicalJson(core)) };
  }
  if (effectPolicy === null) {
    return awaitingReport({
      ledger,
      candidate,
      obligations: remainingObligations(candidate, preflights),
      preflights,
    });
  }
  const policy = effectPolicy?.schema === 'apc-application-provider-effect-policy.v1'
    ? validateApplicationProviderEffectPolicy(effectPolicy, {
        hypothesisSet: ledger,
        relationshipSet: operationRelationshipSet,
        trustedKeyIds: trustedIdempotencyKeyIds,
        nowMs,
      })
    : validateApplicationEffectPolicy(ledger, effectPolicy);
  if (policy.effectCandidateId !== candidate.id) {
    throw new ApplicationHypothesisLoweringError('application_effect_policy_binding_invalid', 'effect policy targets another candidate');
  }
  if (policy.schema === 'apc-application-provider-effect-policy.v1'
    && canonicalJson(policy.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ApplicationHypothesisLoweringError(
      'application_effect_policy_account_mismatch',
      'provider effect policy and operation graph must bind the same opaque account',
    );
  }
  const readback = ledger.candidates.find(item => item.id === policy.readbackCandidateId);
  const effectRemaining = remainingObligations(candidate, preflights, [
    'effect_semantics_unproved',
    'independent_settlement_unproved',
  ]);
  const readbackRemaining = remainingObligations(readback, preflights)
    .map(item => `readback:${readback.id}:${item}`);
  const remaining = uniqueSorted([...effectRemaining, ...readbackRemaining]);
  if (remaining.length > 0) return awaitingReport({ ledger, candidate, obligations: remaining, preflights });
  const { graph, settlement } = effectGraph({
    ledger,
    effect: candidate,
    readback,
    policy,
    accountBinding,
    argumentNames: names,
  });
  const core = {
    schema: 'apc-application-hypothesis-lowering.v1',
    status: 'lowered',
    candidateId: candidate.id,
    hypothesisSha256: candidate.hypothesisSha256,
    hypothesisSetSha256: ledger.hypothesisSetSha256,
    graph,
    effectPolicy: policy,
    settlement,
    securityPreflightDigests: [...preflights.values()].map(item => item.preflightSha256).sort(),
    resolvedProofObligations: uniqueSorted(candidate.proofObligations),
    remainingProofObligations: [],
    requestConstructabilityIsEffectTruth: false,
    dispatchAuthority: false,
  };
  return { ...core, loweringSha256: sha256(canonicalJson(core)) };
}

export function validateApplicationHypothesisLowering(input, {
  hypothesisSet,
  operationRelationshipSet = null,
  trustedIdempotencyKeyIds = null,
  nowMs = Date.now(),
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationHypothesisLoweringError(
      'application_lowering_invalid',
      `application lowering is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'candidateId', 'dispatchAuthority', 'effectPolicy', 'graph', 'hypothesisSetSha256',
    'hypothesisSha256', 'loweringSha256', 'remainingProofObligations',
    'requestConstructabilityIsEffectTruth', 'resolvedProofObligations', 'schema',
    'securityPreflightDigests', 'settlement', 'status',
  ], 'lowering');
  if (value.schema !== 'apc-application-hypothesis-lowering.v1'
    || !['awaiting_proof', 'lowered'].includes(value.status)
    || !SHA256_HEX.test(value.hypothesisSha256 ?? '') || !SHA256_HEX.test(value.hypothesisSetSha256 ?? '')
    || !SHA256_HEX.test(value.loweringSha256 ?? '') || !Array.isArray(value.securityPreflightDigests)
    || !Array.isArray(value.resolvedProofObligations) || !Array.isArray(value.remainingProofObligations)
    || value.requestConstructabilityIsEffectTruth !== false || value.dispatchAuthority !== false) {
    throw new ApplicationHypothesisLoweringError('application_lowering_invalid', 'application lowering envelope is invalid');
  }
  const candidate = ledger.candidates.find(item => item.id === value.candidateId);
  if (!candidate || candidate.selected !== true
    || value.hypothesisSha256 !== candidate.hypothesisSha256
    || value.hypothesisSetSha256 !== ledger.hypothesisSetSha256) {
    throw new ApplicationHypothesisLoweringError(
      'application_lowering_hypothesis_detached',
      'application lowering is detached from its selected hypothesis',
    );
  }
  if (value.status === 'awaiting_proof') {
    if (value.graph !== null || value.effectPolicy !== null || value.settlement !== null
      || value.remainingProofObligations.length < 1) {
      throw new ApplicationHypothesisLoweringError('application_lowering_invalid', 'awaiting lowering has invalid products');
    }
  } else {
    validateOperationGraph(value.graph);
    if (value.remainingProofObligations.length !== 0
      || (value.effectPolicy === null) !== (value.settlement === null)) {
      throw new ApplicationHypothesisLoweringError('application_lowering_invalid', 'lowered products are inconsistent');
    }
    if (value.settlement !== null) {
      const policy = value.effectPolicy?.schema === 'apc-application-provider-effect-policy.v1'
        ? validateApplicationProviderEffectPolicy(value.effectPolicy, {
            hypothesisSet: ledger,
            relationshipSet: operationRelationshipSet,
            trustedKeyIds: trustedIdempotencyKeyIds,
            nowMs,
          })
        : validateApplicationEffectPolicy(ledger, value.effectPolicy);
      if (policy.effectCandidateId !== candidate.id
        || value.graph.artifactDigest !== ledger.artifactSetSha256
        || value.graph.nodes.find(node => node.id === 'application_effect')?.effect.resourceClass !== policy.resourceClass
        || (policy.schema === 'apc-application-provider-effect-policy.v1'
          && canonicalJson(policy.accountBinding) !== canonicalJson(value.graph.accountBinding))
        || value.settlement.evidenceDigest !== policy.evidenceDigest) {
        throw new ApplicationHypothesisLoweringError(
          'application_lowering_effect_detached',
          'application graph, effect policy, or settlement is detached',
        );
      }
      validateOperationGraphSettlement(value.graph, value.settlement);
    } else if (candidate.effectClass !== 'read' || value.graph.effectCount !== 0) {
      throw new ApplicationHypothesisLoweringError(
        'application_lowering_effect_missing',
        'mutation lowering lacks its effect policy and settlement',
      );
    }
  }
  const { loweringSha256, ...core } = value;
  if (sha256(canonicalJson(core)) !== loweringSha256) {
    throw new ApplicationHypothesisLoweringError('application_lowering_digest_invalid', 'application lowering digest is invalid');
  }
  return value;
}
