import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateApplicationOperationRelationshipSet } from './application-operation-relationship.mjs';
import { validateApplicationProtocolHypothesisSet } from './application-protocol-hypotheses.mjs';
import { verifyIdempotencyContractProof } from './idempotency-contract.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationProviderEffectPolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationProviderEffectPolicyError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationProviderEffectPolicyError(
      'application_provider_policy_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function pointerTail(pointer) {
  if (!/^\/(?:[^/~]|~[01])+$/u.test(pointer ?? '')) return null;
  return pointer.slice(1).replaceAll('~1', '/').replaceAll('~0', '~');
}

function exactStringField(contract, name) {
  const matches = contract?.declaredFields?.filter(field => pointerTail(field.pointer) === name
    && field.requiredInEverySuccessResponse === true
    && canonicalJson(field.types) === canonicalJson(['string'])) ?? [];
  return matches.length === 1 ? matches[0] : null;
}

function bodyArgumentFields(candidate) {
  const body = candidate.template?.request?.body;
  if (candidate.template?.request?.bodyEncoding !== 'json' || body?.kind !== 'object') return [];
  return body.fields.filter(field => field.value?.kind === 'argument')
    .map(field => ({ field: field.key, argument: field.value.name }))
    .sort((left, right) => left.field.localeCompare(right.field));
}

function pathTemplate(candidate) {
  const origin = candidate.graphSource?.destinationProof?.targetOrigin;
  const template = candidate.template?.urlTemplate;
  if (typeof origin !== 'string' || typeof template !== 'string' || !template.startsWith(`${origin}/`)) return null;
  const relative = template.slice(origin.length);
  if (relative.includes('?') || relative.includes('#')) return null;
  return relative;
}

function candidateById(ledger, id) {
  return ledger.candidates.find(candidate => candidate.id === id) ?? null;
}

function sourceArgument(effect, binding) {
  if (binding.source.kind === 'producer_request_parameter') {
    if (!['path', 'query'].includes(binding.source.in) || !NAME.test(binding.source.name ?? '')) return null;
    return binding.source.name;
  }
  if (binding.source.kind === 'workflow_input') {
    return NAME.test(binding.source.name ?? '') ? binding.source.name : null;
  }
  if (binding.source.kind !== 'producer_request_body') return null;
  const fieldName = pointerTail(binding.source.pointer);
  const matches = bodyArgumentFields(effect).filter(field => field.field === fieldName);
  return matches.length === 1 ? matches[0].argument : null;
}

function canonicalEvidence(effect, readback, relation, proof) {
  const entries = [
    ...(effect.graphSource?.evidence ?? []),
    ...(readback.graphSource?.evidence ?? []),
    effect.template?.publisherResponseContract?.evidence,
    readback.template?.publisherResponseContract?.evidence,
    {
      role: 'publisher-operation-relationship',
      sha256: relation.relationshipDigest,
      sourceUrl: relation.source.descriptionUrl,
      representation: relation.sourceKind,
      provenance: {
        mode: relation.sourceKind,
        descriptionSha256: relation.source.descriptionSha256,
        relationshipLocation: relation.source.location,
        generatedAnchorValid: true,
      },
    },
    ...proof.body.evidence.sourceArtifacts.map(item => ({
      role: 'publisher-idempotency-contract',
      sha256: item.bodySha256,
      sourceUrl: item.sourceUrl,
      representation: item.kind,
      provenance: {
        mode: 'signed-provider-idempotency-proof',
        proofId: proof.proofId,
        retrievedAtMs: item.retrievedAtMs,
        generatedAnchorValid: true,
      },
    })),
  ].filter(Boolean);
  const byValue = new Map();
  for (const item of entries) {
    if (!SHA256_HEX.test(item?.sha256 ?? '') || item?.provenance?.generatedAnchorValid !== true) {
      throw new ApplicationProviderEffectPolicyError(
        'application_provider_policy_evidence_invalid',
        'provider policy evidence is not an exact current anchor',
      );
    }
    byValue.set(canonicalJson(item), JSON.parse(canonicalJson(item)));
  }
  return [...byValue.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, item]) => item);
}

function assertions(effect, readback, relation) {
  const identityAssertions = [];
  for (const binding of relation.bindings.filter(item => item.target.in === 'path')) {
    const expectedArgument = sourceArgument(effect, binding);
    const observed = exactStringField(readback.template.publisherResponseContract, binding.target.name);
    if (!expectedArgument || !observed
      || !readback.template.urlTemplate.includes(`{${binding.target.name}}`)) {
      throw new ApplicationProviderEffectPolicyError(
        'application_provider_policy_identity_unproved',
        'publisher relationship does not close one request-derived readback identity',
      );
    }
    identityAssertions.push({
      targetPlaceholder: binding.target.name,
      observedPointer: observed.pointer,
      expectedArgument,
    });
  }
  const identityNames = new Set(identityAssertions.map(item => item.expectedArgument));
  const stateAssertions = bodyArgumentFields(effect).filter(item => !identityNames.has(item.argument)).map(item => {
    const field = exactStringField(readback.template.publisherResponseContract, item.field);
    return field ? { observedPointer: field.pointer, expectedArgument: item.argument } : null;
  }).filter(Boolean);
  if (identityAssertions.length < 1 || stateAssertions.length < 1
    || stateAssertions.length !== bodyArgumentFields(effect).filter(item => !identityNames.has(item.argument)).length) {
    throw new ApplicationProviderEffectPolicyError(
      'application_provider_policy_settlement_unproved',
      'provider relationship lacks complete independent identity and state readback assertions',
    );
  }
  return {
    identityAssertions: identityAssertions.sort((left, right) => left.targetPlaceholder.localeCompare(right.targetPlaceholder)),
    stateAssertions,
  };
}

export function compileApplicationProviderEffectPolicy({
  hypothesisSet,
  relationshipSet,
  relationshipId,
  accountBinding,
  idempotencyProof,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  const relations = validateApplicationOperationRelationshipSet(relationshipSet, { hypothesisSet: ledger });
  const relationshipCandidate = relations.candidates.find(candidate => candidate.id === relationshipId);
  if (!relationshipCandidate) {
    throw new ApplicationProviderEffectPolicyError(
      'application_provider_policy_relationship_missing',
      'provider policy requires one hypothesis-bound publisher relationship',
    );
  }
  const effect = candidateById(ledger, relationshipCandidate.producerCandidateId);
  const readback = candidateById(ledger, relationshipCandidate.consumerCandidateId);
  const relation = relationshipCandidate.relationship;
  if (!effect || !readback || effect.selected !== true || effect.effectClass !== 'mutation'
    || !['POST', 'PATCH'].includes(effect.template?.method) || readback.effectClass !== 'read'
    || readback.template?.method !== 'GET'
    || relation.recoveryClass !== 'request_derived'
    || relation.recoveryIndependentOfMutationResponse !== true
    || effect.graphSource.destinationProof.targetOrigin !== readback.graphSource.destinationProof.targetOrigin
    || !effect.template.publisherRequestContract || !effect.template.publisherResponseContract
    || !readback.template.publisherResponseContract) {
    throw new ApplicationProviderEffectPolicyError(
      'application_provider_policy_pair_unproved',
      'the exact provider subset requires a selected POST/PATCH, a related GET, and request-derived recovery identity',
    );
  }
  const verified = verifyIdempotencyContractProof(idempotencyProof, { trustedKeyIds, nowMs });
  const contract = verified.body.contract;
  const origin = effect.graphSource.destinationProof.targetOrigin;
  if (contract.operation.method !== effect.template.method || contract.operation.origin !== origin
    || contract.operation.pathTemplate !== pathTemplate(effect)
    || !NAME.test(contract.operation.resourceClass ?? '')
    || canonicalJson(verified.body.scope.accountBinding) !== canonicalJson(accountBinding)) {
    throw new ApplicationProviderEffectPolicyError(
      'application_provider_policy_idempotency_detached',
      'signed idempotency proof does not cover this operation, resource, origin, path, and account',
    );
  }
  const { identityAssertions, stateAssertions } = assertions(effect, readback, relation);
  const evidence = canonicalEvidence(effect, readback, relation, verified);
  const proofSha256 = sha256(canonicalJson(idempotencyProof));
  const core = {
    schema: 'apc-application-provider-effect-policy.v1',
    status: 'compiled',
    effectCandidateId: effect.id,
    effectHypothesisSha256: effect.hypothesisSha256,
    readbackCandidateId: readback.id,
    readbackHypothesisSha256: readback.hypothesisSha256,
    relationshipId: relation.id,
    relationshipDigest: relation.relationshipDigest,
    relationshipSetSha256: relations.relationshipSetSha256,
    method: effect.template.method,
    effectClass: 'idempotent_write',
    role: effect.template.method === 'POST' ? 'provision' : 'mutate',
    resourceClass: contract.operation.resourceClass,
    accountBinding: JSON.parse(canonicalJson(accountBinding)),
    semantics: {
      basis: 'signed_provider_idempotency_contract',
      proofId: verified.proofId,
      contractDigest: verified.contractDigest,
      automaticRedispatch: false,
      unknownOutcome: 'independent_readback_only',
    },
    idempotencyProof: JSON.parse(canonicalJson(idempotencyProof)),
    idempotencyProofSha256: proofSha256,
    identityAssertions,
    stateAssertions,
    evidence,
    evidenceDigest: sha256(canonicalJson(evidence)),
    mutationResponseMaySettleEffect: false,
    dispatchAuthority: false,
  };
  return { ...core, policySha256: sha256(canonicalJson(core)) };
}

export function validateApplicationProviderEffectPolicy(input, {
  hypothesisSet,
  relationshipSet,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  const ledger = validateApplicationProtocolHypothesisSet(hypothesisSet);
  const relations = validateApplicationOperationRelationshipSet(relationshipSet, { hypothesisSet: ledger });
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_invalid', error.message);
  }
  exactKeys(value, [
    'accountBinding', 'dispatchAuthority', 'effectCandidateId', 'effectClass', 'effectHypothesisSha256',
    'evidence', 'evidenceDigest', 'idempotencyProof', 'idempotencyProofSha256', 'identityAssertions',
    'method', 'mutationResponseMaySettleEffect', 'policySha256', 'readbackCandidateId',
    'readbackHypothesisSha256', 'relationshipDigest', 'relationshipId', 'relationshipSetSha256',
    'resourceClass', 'role', 'schema', 'semantics', 'stateAssertions', 'status',
  ], 'providerPolicy');
  if (value.schema !== 'apc-application-provider-effect-policy.v1' || value.status !== 'compiled'
    || !['POST', 'PATCH'].includes(value.method)
    || value.role !== (value.method === 'POST' ? 'provision' : 'mutate')
    || value.effectClass !== 'idempotent_write' || !NAME.test(value.resourceClass ?? '')
    || value.mutationResponseMaySettleEffect !== false || value.dispatchAuthority !== false
    || !SHA256_HEX.test(value.policySha256 ?? '') || !SHA256_HEX.test(value.evidenceDigest ?? '')
    || !SHA256_HEX.test(value.idempotencyProofSha256 ?? '') || !Array.isArray(value.evidence)
    || !Array.isArray(value.identityAssertions) || value.identityAssertions.length < 1
    || !Array.isArray(value.stateAssertions) || value.stateAssertions.length < 1) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_invalid', 'provider policy envelope is invalid');
  }
  exactKeys(value.semantics, [
    'automaticRedispatch', 'basis', 'contractDigest', 'proofId', 'unknownOutcome',
  ], 'providerPolicy.semantics');
  if (value.semantics.basis !== 'signed_provider_idempotency_contract'
    || value.semantics.automaticRedispatch !== false
    || value.semantics.unknownOutcome !== 'independent_readback_only') {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_invalid', 'provider semantics are invalid');
  }
  const verified = verifyIdempotencyContractProof(value.idempotencyProof, { trustedKeyIds, nowMs });
  if (verified.proofId !== value.semantics.proofId
    || verified.contractDigest !== value.semantics.contractDigest
    || sha256(canonicalJson(value.idempotencyProof)) !== value.idempotencyProofSha256) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_idempotency_detached', 'provider proof binding is invalid');
  }
  const relation = relations.candidates.find(candidate => candidate.id === value.relationshipId);
  const effect = candidateById(ledger, value.effectCandidateId);
  const readback = candidateById(ledger, value.readbackCandidateId);
  if (!relation || relation.relationshipDigest !== value.relationshipDigest
    || relations.relationshipSetSha256 !== value.relationshipSetSha256
    || effect?.hypothesisSha256 !== value.effectHypothesisSha256
    || readback?.hypothesisSha256 !== value.readbackHypothesisSha256
    || sha256(canonicalJson(value.evidence)) !== value.evidenceDigest) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_binding_invalid', 'provider policy is detached');
  }
  for (const assertion of value.identityAssertions) {
    exactKeys(assertion, ['expectedArgument', 'observedPointer', 'targetPlaceholder'], 'providerPolicy.identityAssertion');
    if (!NAME.test(assertion.expectedArgument ?? '') || !NAME.test(assertion.targetPlaceholder ?? '')
      || typeof assertion.observedPointer !== 'string') {
      throw new ApplicationProviderEffectPolicyError('application_provider_policy_invalid', 'identity assertion is invalid');
    }
  }
  for (const assertion of value.stateAssertions) {
    exactKeys(assertion, ['expectedArgument', 'observedPointer'], 'providerPolicy.stateAssertion');
    if (!NAME.test(assertion.expectedArgument ?? '') || typeof assertion.observedPointer !== 'string') {
      throw new ApplicationProviderEffectPolicyError('application_provider_policy_invalid', 'state assertion is invalid');
    }
  }
  const { policySha256, ...core } = value;
  if (policySha256 !== sha256(canonicalJson(core))) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_digest_invalid', 'provider policy digest is invalid');
  }
  const reconstructed = compileApplicationProviderEffectPolicy({
    hypothesisSet: ledger,
    relationshipSet: relations,
    relationshipId: value.relationshipId,
    accountBinding: value.accountBinding,
    idempotencyProof: value.idempotencyProof,
    trustedKeyIds,
    nowMs,
  });
  if (canonicalJson(reconstructed) !== canonicalJson(value)) {
    throw new ApplicationProviderEffectPolicyError('application_provider_policy_noncanonical', 'provider policy is not canonical');
  }
  return value;
}
