import { createHash } from 'node:crypto';

import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import {
  validateClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import { validateClosedClientFlowResult } from './client-flow-proof.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  compileResponseObjectWitness,
  responseObjectWitnessScanPolicy,
} from './response-object-witness.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const MAX_OPERATIONS = 512;
const MAX_TRIPLETS = 512;
const MIN_SELECTION_MARGIN = 5;
const PLACEHOLDER = /\{([^}]+)\}/gu;
const REQUEST_SEMANTIC_KEYS = [
  'method',
  'urlTemplate',
  'sourceUrlTemplate',
  'clientUrlTemplate',
  'parameterNames',
  'requestTemplate',
  'urlBindings',
  'queryFlowProof',
  'payloadFlowProof',
  'headerFlowProof',
  'fetchContract',
  'ambientSessionTransportProof',
  'headerSecurityIntent',
  'securityMode',
];
const ACTION_TOKENS = new Set([
  'add', 'added', 'create', 'created', 'creating', 'delete', 'deleted',
  'deleting', 'get', 'list', 'make', 'made', 'post', 'put', 'read',
  'remove', 'removed', 'removing', 'temporary', 'update', 'updated',
]);
const NOISE_TOKENS = new Set([
  'api', 'application', 'async', 'client', 'current', 'data', 'fetch', 'http',
  'https', 'item', 'items', 'json', 'one', 'personal', 'resource', 'resources',
  'response', 'then', 'user', 'v1', 'v2', 'v3', 'with', 'without',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ClientFlowLifecycleMotifError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowLifecycleMotifError';
    this.code = code;
  }
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 4_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function unique(values) {
  return [...new Set(values.filter(value => typeof value === 'string'
    && value.length > 0))].sort();
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function typedArguments(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_arguments_invalid',
      'lifecycle motif arguments must be one bounded object',
    );
  }
  const names = Object.keys(input).sort();
  if (names.length < 1 || names.length > 64 || names.some(name => !NAME.test(name)
    || typeof input[name] !== 'string'
    || Buffer.byteLength(input[name], 'utf8') > 4_096)) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_arguments_invalid',
      'lifecycle motif arguments have invalid names or values',
    );
  }
  return { names, digest: sha256(productJson(input)) };
}

function boundedIntent(value) {
  if (typeof value !== 'string' || value.trim().length === 0
    || Buffer.byteLength(value, 'utf8') > 4_096) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_intent_invalid',
      'lifecycle motif intent must be one bounded nonempty string',
    );
  }
  return value.trim();
}

function words(value) {
  return unique(String(value ?? '').toLowerCase().match(/[a-z][a-z0-9]{1,63}/gu) ?? []);
}

function resourceWords(values) {
  return unique(values.flatMap(words).filter(word => !ACTION_TOKENS.has(word)
    && !NOISE_TOKENS.has(word) && word.length > 2));
}

function requestSemantics(operation) {
  const value = {};
  for (const key of REQUEST_SEMANTIC_KEYS) {
    if (operation[key] !== undefined) value[key] = clone(operation[key]);
  }
  return value;
}

function operationAliasIndex(candidate) {
  const byOperation = new Map();
  for (const program of candidate.protocolPrograms) {
    for (const alias of program.aliases) {
      const records = byOperation.get(alias.operationId) ?? [];
      records.push({ alias, program });
      byOperation.set(alias.operationId, records);
    }
  }
  return byOperation;
}

function checkedOperations(candidate, result) {
  const aliases = operationAliasIndex(candidate);
  const proved = result.operations.filter(operation =>
    operation.destinationProof?.status === 'proved');
  if (proved.length < 1 || proved.length > MAX_OPERATIONS
    || aliases.size !== proved.length) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_source_detached',
      'cold candidate and result do not expose one exact bounded operation set',
    );
  }
  const checked = proved.map(operation => {
    const records = aliases.get(operation.id) ?? [];
    if (records.length !== 1) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_operation_alias_ambiguous',
        `operation ${operation.id} does not have one exact cold alias`,
      );
    }
    const [{ alias, program }] = records;
    const destination = {
      kind: operation.destinationProof.kind,
      transport: operation.destinationProof.transport,
      sourceClass: operation.destinationProof.sourceClass,
    };
    if (program.protocol !== operation.protocol
      || program.effectClass !== operation.effectClass
      || !sameJson(program.requestSemantics, requestSemantics(operation))
      || !sameJson(program.destinationProof, destination)) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_operation_detached',
        `operation ${operation.id} differs from its current cold protocol program`,
      );
    }
    return { operation, alias, program };
  });
  if (checked.some(item => !aliases.has(item.operation.id))
    || [...aliases.keys()].some(operationId =>
      !checked.some(item => item.operation.id === operationId))) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_source_detached',
      'cold candidate aliases and current result operations differ',
    );
  }
  return checked;
}

function placeholders(urlTemplate) {
  return unique([...String(urlTemplate ?? '').matchAll(PLACEHOLDER)]
    .map(match => match[1]));
}

function normalizedBindings(operation, argumentNames) {
  const declared = Array.isArray(operation.urlBindings)
    ? operation.urlBindings : [];
  const byPlaceholder = new Map(declared.map(binding => [binding.placeholder, binding]));
  const values = [];
  const gaps = [];
  for (const placeholder of placeholders(operation.urlTemplate)) {
    const binding = byPlaceholder.get(placeholder);
    const argumentName = binding?.argumentName
      ?? (argumentNames.includes(placeholder) ? placeholder : null);
    if (!argumentName || !argumentNames.includes(argumentName)) {
      gaps.push(`url_argument_unresolved:${placeholder}`);
      continue;
    }
    values.push({
      placeholder,
      argumentName,
      kind: binding?.kind ?? 'implicit_uri_component_argument',
    });
  }
  if ([...byPlaceholder.keys()].some(name => !placeholders(operation.urlTemplate).includes(name))) {
    gaps.push('url_binding_detached');
  }
  return {
    values: values.sort((left, right) => left.placeholder.localeCompare(right.placeholder)),
    gaps: unique(gaps),
  };
}

function bodyArgumentFields(operation) {
  const body = operation.requestTemplate?.body;
  if (body?.kind !== 'object') return [];
  return body.fields.filter(field => field.value?.kind === 'argument')
    .map(field => ({ field: field.key, argumentName: field.value.name }))
    .sort((left, right) => left.field.localeCompare(right.field));
}

function rootJsonArgument(operation) {
  const request = operation.requestTemplate;
  return request?.body?.kind === 'argument' && request.bodyEncoding === 'json'
    ? { argumentName: request.body.name }
    : null;
}

function addressRelation(provision, readback, cleanup, argumentNames) {
  if (readback.urlTemplate !== cleanup.urlTemplate) return null;
  let create;
  let read;
  try {
    create = new URL(provision.urlTemplate);
    read = new URL(readback.urlTemplate);
  } catch {
    return null;
  }
  if (create.origin !== read.origin || read.origin !== new URL(cleanup.urlTemplate).origin) {
    return null;
  }
  const createPath = create.pathname.replace(/\/$/u, '');
  const readPath = read.pathname.replace(/\/$/u, '');
  const addressClass = provision.urlTemplate === readback.urlTemplate
    ? 'exact_resource'
    : readPath.startsWith(`${createPath}/`)
      ? 'collection_to_resource'
      : null;
  if (!addressClass) return null;
  const provisionBindings = normalizedBindings(provision, argumentNames);
  const readBindings = normalizedBindings(readback, argumentNames);
  const cleanupBindings = normalizedBindings(cleanup, argumentNames);
  const requestDerived = readBindings.gaps.length === 0
    && cleanupBindings.gaps.length === 0
    && sameJson(readBindings.values, cleanupBindings.values);
  const addressCore = {
    class: addressClass,
    origin: read.origin,
    provisionUrlTemplateSha256: sha256(provision.urlTemplate),
    resourceUrlTemplateSha256: sha256(readback.urlTemplate),
    provisionBindings: provisionBindings.values,
    resourceBindings: readBindings.values,
  };
  return {
    ...addressCore,
    addressDigest: sha256(`APC-CLIENT-FLOW-LIFECYCLE-ADDRESS-V1\0${productJson(addressCore)}`),
    recoveryClass: requestDerived ? 'request_derived' : 'unresolved',
    gaps: unique([
      ...provisionBindings.gaps,
      ...readBindings.gaps,
      ...cleanupBindings.gaps,
      ...(!sameJson(readBindings.values, cleanupBindings.values)
        ? ['read_cleanup_binding_mismatch'] : []),
    ]),
  };
}

function responseContract(operation) {
  const contract = operation.publisherResponseContract;
  return contract?.status === 'independently-corroborated'
    ? contract : null;
}

function pointerTail(pointer) {
  return String(pointer ?? '').split('/').filter(Boolean).at(-1)?.toLowerCase() ?? null;
}

function responseEvidence(operation, address, provision) {
  const contract = responseContract(operation);
  const fields = contract?.declaredFields ?? [];
  const identityArguments = unique(address.resourceBindings.map(binding => binding.argumentName));
  const bodyFields = bodyArgumentFields(provision);
  const identity = fields.filter(field => identityArguments.some(argument =>
    pointerTail(field.pointer) === argument.toLowerCase())
    && field.requiredInEverySuccessResponse === true
    && field.types.includes('string'))
    .map(field => ({ pointer: field.pointer, types: field.types }));
  const identityPointers = new Set(identity.map(field => field.pointer));
  const state = fields.filter(field => bodyFields.some(bodyField =>
    pointerTail(field.pointer) === bodyField.field.toLowerCase()
      || pointerTail(field.pointer) === bodyField.argumentName.toLowerCase())
    && !identityPointers.has(field.pointer)
    && field.requiredInEverySuccessResponse === true)
    .map(field => ({ pointer: field.pointer, types: field.types }));
  if (contract) return {
    sourceClass: 'publisher_contract_corroborated_shipped_operation',
    successStatuses: contract.successStatuses,
    declaredOutcomes: contract.declaredOutcomes,
    baselineStatusCandidates: [],
    identity,
    state,
    objectWitnessCandidate: null,
    contractSha256: contract.reconciliationSha256,
  };
  const identityBindings = address.resourceBindings;
  const identityArgumentSet = new Set(identityBindings.map(binding => binding.argumentName));
  const stateBindings = bodyArgumentFields(provision)
    .filter(binding => !identityArgumentSet.has(binding.argumentName));
  const scalarIdentity = rootJsonArgument(provision);
  const stateWitnessReady = operation.response?.decoder === 'json'
    && operation.publisherResponseContractConflict == null
    && identityBindings.length === 1 && stateBindings.length >= 1;
  const presenceWitnessReady = operation.response?.decoder === 'json'
    && operation.publisherResponseContractConflict == null
    && identityBindings.length === 1
    && stateBindings.length === 0
    && scalarIdentity?.argumentName === identityBindings[0].argumentName;
  const witnessReady = stateWitnessReady || presenceWitnessReady;
  const objectWitnessCandidate = witnessReady ? {
    schema: 'apc-response-object-witness-candidate.v1',
    cardinality: 'exactly_one',
    scan: responseObjectWitnessScanPolicy(),
    fields: [
      ...identityBindings.map((binding, index) => ({
        name: `identity_${index}`,
        role: 'identity',
        expected: { kind: 'argument', name: binding.argumentName },
        sourceNames: unique([binding.placeholder, binding.argumentName]),
        valueType: 'scalar',
      })),
      ...stateBindings.map((binding, index) => ({
        name: `state_${index}`,
        role: 'state',
        expected: { kind: 'argument', name: binding.argumentName },
        sourceNames: unique([binding.field, binding.argumentName]),
        valueType: 'scalar',
      })),
      ...(presenceWitnessReady ? [{
        name: 'presence_0',
        role: 'state',
        expected: { kind: 'literal', value: true },
        sourceNames: [],
        valueType: 'scalar',
      }] : []),
    ],
  } : null;
  return {
    sourceClass: witnessReady
      ? 'request_derived_metamorphic_object_witness' : 'unproved',
    successStatuses: witnessReady ? [200] : [],
    declaredOutcomes: [],
    baselineStatusCandidates: witnessReady ? [404, 410] : [],
    identity: [],
    state: [],
    objectWitnessCandidate,
    contractSha256: null,
  };
}

function baselineProbe(operation, address, response) {
  const candidates = response.declaredOutcomes.filter(outcome =>
    !response.successStatuses.includes(outcome.status));
  const core = {
    schema: 'apc-client-flow-lifecycle-baseline-probe.v1',
    operationId: operation.id,
    requestAddressDigest: address.addressDigest,
    declaredSuccessStatuses: response.successStatuses,
    declaredCandidateOutcomes: candidates,
    standardCandidateStatuses: response.baselineStatusCandidates,
    relation:
      'non_success_baseline_then_verified_requested_state_then_restore_same_outcome',
    observationRequired: true,
    targetRequests: 0,
    dispatchAuthority: false,
    lifecycleAuthority: false,
  };
  return {
    ...core,
    probeDigest: sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-PROBE-V1\0${productJson(core)}`,
    ),
  };
}

function requestGaps(operation, argumentNames) {
  const request = operation.requestTemplate;
  const gaps = [...(request?.unresolvedProofObligations ?? ['request_template_missing'])];
  const bound = request?.boundArguments ?? [];
  for (const name of bound) if (!argumentNames.includes(name)) {
    gaps.push(`request_argument_unresolved:${name}`);
  }
  return unique(gaps);
}

function operationTerms(operation) {
  let path = '';
  try {
    path = new URL(operation.urlTemplate).pathname;
  } catch {
    path = operation.urlTemplate ?? '';
  }
  return resourceWords([
    operation.functionHint,
    operation.operationName,
    path,
    ...(operation.parameterNames ?? []),
    ...bodyArgumentFields(operation).flatMap(field => [field.field, field.argumentName]),
    ...(rootJsonArgument(operation)
      ? [rootJsonArgument(operation).argumentName] : []),
    ...(operation.response?.projections ?? []),
  ]);
}

function commonResourceTerms(...operations) {
  const sets = operations.map(operation => new Set(operationTerms(operation)));
  if (sets.length === 0) return [];
  return [...sets[0]].filter(term => sets.slice(1).every(set => set.has(term))).sort();
}

function operationRoot(item) {
  return {
    operationId: item.operation.id,
    operationProjectionSha256: item.alias.operationProjectionSha256,
    programSha256: item.program.programSha256,
    method: item.operation.method,
    urlTemplateSha256: sha256(item.operation.urlTemplate),
    requestTemplateSha256: item.operation.requestTemplate?.templateSha256 ?? null,
  };
}

function candidateRecord({ provision, readback, cleanup, address, intentTerms, argumentNames }) {
  const commonTerms = commonResourceTerms(
    provision.operation,
    readback.operation,
    cleanup.operation,
  );
  const matchedTerms = commonTerms.filter(term => intentTerms.includes(term));
  const response = responseEvidence(readback.operation, address, provision.operation);
  const probe = baselineProbe(readback.operation, address, response);
  const provisionResponse = responseContract(provision.operation);
  const cleanupResponse = responseContract(cleanup.operation);
  const objectWitness = response.objectWitnessCandidate;
  const obligations = unique([
    ...requestGaps(provision.operation, argumentNames),
    ...requestGaps(readback.operation, argumentNames),
    ...requestGaps(cleanup.operation, argumentNames),
    ...address.gaps,
    ...(address.recoveryClass !== 'request_derived'
      ? ['symbolic_effect_admission_required'] : []),
    ...(matchedTerms.length === 0 ? ['intent_resource_term_unmatched'] : []),
    ...(response.identity.length === 0 && objectWitness === null
      ? ['response_identity_unproved'] : []),
    ...((bodyArgumentFields(provision.operation).length > response.identity.length
      || rootJsonArgument(provision.operation) !== null)
      && response.state.length === 0 && objectWitness === null
      ? ['response_state_unproved'] : []),
    ...(response.successStatuses.length === 0
      ? ['provision_readback_success_status_unproved'] : []),
    ...(provisionResponse?.successStatuses?.length || objectWitness !== null
      ? [] : ['provision_effect_success_status_unproved']),
    ...(cleanupResponse?.successStatuses?.length || objectWitness !== null
      ? [] : ['cleanup_effect_success_status_unproved']),
    ...(probe.declaredCandidateOutcomes.length > 0
      || probe.standardCandidateStatuses.length > 0
      ? ['metamorphic_baseline_observation_required']
      : ['baseline_outcome_candidates_unproved']),
    ...(objectWitness !== null
      ? ['metamorphic_object_witness_live_validation_required'] : []),
    'initial_absence_status_unproved',
    'terminal_absence_status_unproved',
    'declared_lifecycle_lowerer_pending',
  ]);
  const score = matchedTerms.length * 40
    + commonTerms.length * 4
    + (address.recoveryClass === 'request_derived' ? 20 : 0)
    + (response.identity.length > 0 || objectWitness !== null ? 12 : 0)
    + (response.state.length > 0 || objectWitness !== null ? 8 : 0)
    - obligations.length * 2;
  const core = {
    schema: 'apc-client-flow-reversible-lifecycle-motif.v1',
    operations: {
      provision: operationRoot(provision),
      readback: operationRoot(readback),
      cleanup: operationRoot(cleanup),
    },
    address,
    resourceTerms: commonTerms,
    matchedIntentResourceTerms: matchedTerms,
    responseEvidence: response,
    baselineProbe: probe,
    recoveryClass: address.recoveryClass,
    score,
    proofObligations: obligations,
    loweringReady: obligations.length === 0,
    topologyReady: false,
    dispatchAuthority: false,
  };
  const candidateDigest = sha256(
    `APC-CLIENT-FLOW-REVERSIBLE-LIFECYCLE-MOTIF-V1\0${productJson(core)}`,
  );
  return {
    ...core,
    candidateId: `client-flow-lifecycle-${candidateDigest.slice(0, 20)}`,
    candidateDigest,
  };
}

function candidateCensus(operations, intentTerms, argumentNames) {
  const provisions = operations.filter(item =>
    ['POST', 'PUT'].includes(item.operation.method));
  const reads = operations.filter(item => item.operation.method === 'GET');
  const cleanups = operations.filter(item => item.operation.method === 'DELETE');
  const candidates = [];
  let combinations = 0;
  for (const provision of provisions) for (const readback of reads) for (const cleanup of cleanups) {
    combinations += 1;
    if (combinations > MAX_TRIPLETS) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_budget_exceeded',
        'reversible lifecycle combination budget was exceeded',
      );
    }
    const address = addressRelation(
      provision.operation,
      readback.operation,
      cleanup.operation,
      argumentNames,
    );
    if (!address) continue;
    candidates.push(candidateRecord({
      provision,
      readback,
      cleanup,
      address,
      intentTerms,
      argumentNames,
    }));
  }
  return candidates.sort((left, right) => right.score - left.score
    || left.candidateId.localeCompare(right.candidateId));
}

function selection(candidates) {
  if (candidates.length === 0) return {
    status: 'unsupported',
    candidateId: null,
    score: null,
    runnerUpScore: null,
    margin: null,
    reasonCodes: ['reversible_lifecycle_motif_unproved'],
  };
  const first = candidates[0];
  const second = candidates[1] ?? null;
  const margin = second ? first.score - second.score : null;
  const reasons = [];
  if (first.matchedIntentResourceTerms.length === 0) {
    reasons.push('intent_resource_term_unmatched');
  }
  if (second && margin < MIN_SELECTION_MARGIN) {
    reasons.push('reversible_lifecycle_motif_ambiguous');
  }
  const selected = reasons.length === 0;
  return {
    status: selected
      ? first.loweringReady ? 'selected_topology_ready' : 'selected_with_obligations'
      : 'ambiguous',
    candidateId: selected ? first.candidateId : null,
    score: first.score,
    runnerUpScore: second?.score ?? null,
    margin,
    reasonCodes: unique(reasons),
  };
}

function authorityBoundary() {
  return {
    evidenceOnly: true,
    approvalAuthority: false,
    applyAuthority: false,
    dispatchAuthority: false,
    retryAuthority: false,
    capabilityAuthority: false,
    promotionAuthority: false,
    warmInstallationAuthority: false,
    realOriginAuthority: false,
  };
}

function sortedUniqueStrings(values, { maximum = 512, pattern = null } = {}) {
  return Array.isArray(values) && values.length <= maximum
    && values.every(value => typeof value === 'string'
      && (pattern === null || pattern.test(value)))
    && sameJson(values, unique(values));
}

function validateOperationRoot(value, field, methods) {
  exactKeys(value, [
    'method', 'operationId', 'operationProjectionSha256', 'programSha256',
    'requestTemplateSha256', 'urlTemplateSha256',
  ], field);
  if (typeof value.operationId !== 'string' || value.operationId.length < 1
    || !methods.includes(value.method)
    || !SHA256_HEX.test(value.operationProjectionSha256 ?? '')
    || !SHA256_HEX.test(value.programSha256 ?? '')
    || !SHA256_HEX.test(value.urlTemplateSha256 ?? '')
    || value.requestTemplateSha256 !== null
      && !SHA256_HEX.test(value.requestTemplateSha256 ?? '')) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      `${field} is invalid`,
    );
  }
}

function validateBindings(values, field) {
  if (!Array.isArray(values) || values.length > 64) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      `${field} is invalid`,
    );
  }
  for (const value of values) {
    exactKeys(value, ['argumentName', 'kind', 'placeholder'], field);
    if (!NAME.test(value.argumentName ?? '') || typeof value.placeholder !== 'string'
      || value.placeholder.length < 1 || value.placeholder.length > 128
      || typeof value.kind !== 'string' || value.kind.length < 1
      || value.kind.length > 128) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_candidate_invalid',
        `${field} is invalid`,
      );
    }
  }
  if (!sameJson(values, [...values].sort((left, right) =>
    left.placeholder.localeCompare(right.placeholder)))) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      `${field} is not canonical`,
    );
  }
}

function validateResponseFields(values, field) {
  if (!Array.isArray(values) || values.length > 128) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      `${field} is invalid`,
    );
  }
  for (const value of values) {
    exactKeys(value, ['pointer', 'types'], field);
    if (typeof value.pointer !== 'string' || !value.pointer.startsWith('/')
      || !sortedUniqueStrings(value.types, { maximum: 16 })) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_candidate_invalid',
        `${field} is invalid`,
      );
    }
  }
}

function validateMotifCandidate(input) {
  const value = clone(input);
  exactKeys(value, [
    'address', 'baselineProbe', 'candidateDigest', 'candidateId', 'dispatchAuthority',
    'loweringReady', 'matchedIntentResourceTerms', 'operations',
    'proofObligations', 'recoveryClass', 'resourceTerms', 'responseEvidence',
    'schema', 'score', 'topologyReady',
  ], 'lifecycle motif candidate');
  exactKeys(value.operations, ['cleanup', 'provision', 'readback'],
    'lifecycle motif operations');
  validateOperationRoot(value.operations.provision, 'lifecycle provision operation',
    ['POST', 'PUT']);
  validateOperationRoot(value.operations.readback, 'lifecycle readback operation', ['GET']);
  validateOperationRoot(value.operations.cleanup, 'lifecycle cleanup operation', ['DELETE']);
  exactKeys(value.address, [
    'addressDigest', 'class', 'gaps', 'origin', 'provisionBindings',
    'provisionUrlTemplateSha256', 'recoveryClass', 'resourceBindings',
    'resourceUrlTemplateSha256',
  ], 'lifecycle motif address');
  validateBindings(value.address.provisionBindings, 'lifecycle provision bindings');
  validateBindings(value.address.resourceBindings, 'lifecycle resource bindings');
  let origin;
  try {
    origin = new URL(value.address.origin);
  } catch {
    origin = null;
  }
  const addressCore = {
    class: value.address.class,
    origin: value.address.origin,
    provisionUrlTemplateSha256: value.address.provisionUrlTemplateSha256,
    resourceUrlTemplateSha256: value.address.resourceUrlTemplateSha256,
    provisionBindings: value.address.provisionBindings,
    resourceBindings: value.address.resourceBindings,
  };
  if (!['exact_resource', 'collection_to_resource'].includes(value.address.class)
    || !origin || origin.origin !== value.address.origin
    || !SHA256_HEX.test(value.address.provisionUrlTemplateSha256 ?? '')
    || !SHA256_HEX.test(value.address.resourceUrlTemplateSha256 ?? '')
    || !['request_derived', 'unresolved'].includes(value.address.recoveryClass)
    || !sortedUniqueStrings(value.address.gaps)
    || value.address.addressDigest !== sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-ADDRESS-V1\0${productJson(addressCore)}`,
    )) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif address is invalid',
    );
  }
  exactKeys(value.responseEvidence, [
    'baselineStatusCandidates', 'contractSha256', 'declaredOutcomes', 'identity',
    'objectWitnessCandidate', 'sourceClass', 'state', 'successStatuses',
  ], 'lifecycle motif response evidence');
  exactKeys(value.baselineProbe, [
    'declaredCandidateOutcomes', 'declaredSuccessStatuses', 'dispatchAuthority',
    'lifecycleAuthority', 'observationRequired', 'operationId', 'probeDigest',
    'relation', 'requestAddressDigest', 'schema', 'standardCandidateStatuses',
    'targetRequests',
  ], 'lifecycle motif baseline probe');
  validateResponseFields(value.responseEvidence.identity,
    'lifecycle motif response identity');
  validateResponseFields(value.responseEvidence.state,
    'lifecycle motif response state');
  if (!Array.isArray(value.responseEvidence.declaredOutcomes)
    || value.responseEvidence.declaredOutcomes.length > 64) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif declared outcomes are invalid',
    );
  }
  for (const outcome of value.responseEvidence.declaredOutcomes) {
    exactKeys(outcome, ['representation', 'status'],
      'lifecycle motif declared outcome');
    if (!Number.isInteger(outcome.status) || outcome.status < 100 || outcome.status > 599
      || !['empty', 'json'].includes(outcome.representation)) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_candidate_invalid',
        'lifecycle motif declared outcome is invalid',
      );
    }
  }
  if (!Array.isArray(value.responseEvidence.baselineStatusCandidates)
    || !sameJson(value.responseEvidence.baselineStatusCandidates,
      [...new Set(value.responseEvidence.baselineStatusCandidates)]
        .sort((left, right) => left - right))
    || value.responseEvidence.baselineStatusCandidates.some(status =>
      ![404, 410].includes(status))) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif standard baseline candidates are invalid',
    );
  }
  if (value.responseEvidence.objectWitnessCandidate !== null) {
    try {
      compileResponseObjectWitness({
        candidate: value.responseEvidence.objectWitnessCandidate,
        argumentNames: value.responseEvidence.objectWitnessCandidate.fields
          .filter(field => field.expected.kind === 'argument')
          .map(field => field.expected.name),
      });
    } catch (error) {
      throw new ClientFlowLifecycleMotifError(
        error.code ?? 'client_flow_lifecycle_motif_candidate_invalid',
        `lifecycle motif object-witness candidate is invalid: ${error.message}`,
      );
    }
  }
  const expectedProbeCore = {
    schema: 'apc-client-flow-lifecycle-baseline-probe.v1',
    operationId: value.operations.readback.operationId,
    requestAddressDigest: value.address.addressDigest,
    declaredSuccessStatuses: value.responseEvidence.successStatuses,
    declaredCandidateOutcomes: value.responseEvidence.declaredOutcomes.filter(outcome =>
      !value.responseEvidence.successStatuses.includes(outcome.status)),
    standardCandidateStatuses: value.responseEvidence.baselineStatusCandidates,
    relation:
      'non_success_baseline_then_verified_requested_state_then_restore_same_outcome',
    observationRequired: true,
    targetRequests: 0,
    dispatchAuthority: false,
    lifecycleAuthority: false,
  };
  if (!sameJson(value.baselineProbe, {
    ...expectedProbeCore,
    probeDigest: sha256(
      `APC-CLIENT-FLOW-LIFECYCLE-BASELINE-PROBE-V1\0${productJson(expectedProbeCore)}`,
    ),
  })) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif baseline probe is invalid or authoritative',
    );
  }
  if (!['publisher_contract_corroborated_shipped_operation',
    'request_derived_metamorphic_object_witness', 'unproved']
    .includes(value.responseEvidence.sourceClass)
    || !Array.isArray(value.responseEvidence.successStatuses)
    || value.responseEvidence.successStatuses.some(status => !Number.isInteger(status)
      || status < 200 || status > 299)
    || !sameJson(value.responseEvidence.successStatuses,
      [...new Set(value.responseEvidence.successStatuses)].sort((left, right) => left - right))
    || !sameJson(value.responseEvidence.declaredOutcomes,
      [...value.responseEvidence.declaredOutcomes].sort((left, right) =>
        left.status - right.status || left.representation.localeCompare(right.representation)))
    || value.responseEvidence.successStatuses.some(status =>
      !value.responseEvidence.declaredOutcomes.some(outcome =>
        outcome.status === status)
      && value.responseEvidence.sourceClass
        !== 'request_derived_metamorphic_object_witness')
    || value.responseEvidence.contractSha256 !== null
      && !SHA256_HEX.test(value.responseEvidence.contractSha256 ?? '')) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif response evidence is invalid',
    );
  }
  const witnessLane = value.responseEvidence.sourceClass
    === 'request_derived_metamorphic_object_witness';
  if (witnessLane !== (value.responseEvidence.objectWitnessCandidate !== null)
    || (witnessLane && (!sameJson(value.responseEvidence.successStatuses, [200])
      || value.responseEvidence.declaredOutcomes.length !== 0
      || !sameJson(value.responseEvidence.baselineStatusCandidates, [404, 410])
      || value.responseEvidence.identity.length !== 0
      || value.responseEvidence.state.length !== 0
      || value.responseEvidence.contractSha256 !== null))
    || (!witnessLane && value.responseEvidence.baselineStatusCandidates.length !== 0)) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif response evidence lane is internally inconsistent',
    );
  }
  const core = clone(value);
  delete core.candidateId;
  delete core.candidateDigest;
  const candidateDigest = sha256(
    `APC-CLIENT-FLOW-REVERSIBLE-LIFECYCLE-MOTIF-V1\0${productJson(core)}`,
  );
  if (value.schema !== 'apc-client-flow-reversible-lifecycle-motif.v1'
    || value.candidateDigest !== candidateDigest
    || value.candidateId !== `client-flow-lifecycle-${candidateDigest.slice(0, 20)}`
    || !Number.isInteger(value.score)
    || !['request_derived', 'unresolved'].includes(value.recoveryClass)
    || value.recoveryClass !== value.address.recoveryClass
    || !sortedUniqueStrings(value.resourceTerms)
    || !sortedUniqueStrings(value.matchedIntentResourceTerms)
    || value.matchedIntentResourceTerms.some(term => !value.resourceTerms.includes(term))
    || !sortedUniqueStrings(value.proofObligations)
    || value.loweringReady !== (value.proofObligations.length === 0)
    || value.topologyReady !== false || value.dispatchAuthority !== false) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_candidate_invalid',
      'lifecycle motif candidate is invalid or authoritative',
    );
  }
  return value;
}

function compileMotifSet({
  forgeInput: input,
  intent: inputIntent,
  arguments: suppliedArguments = {},
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  let forgeInput;
  let candidate;
  let result;
  try {
    forgeInput = validateAuthenticatedDeploymentForgeInput(input, {
      trustedKeyIds,
      nowMs,
    });
    candidate = validateClientFlowAdapterCandidate(
      forgeInput.body.payload.candidate,
    );
    result = validateClosedClientFlowResult(forgeInput.body.payload.result);
  } catch (error) {
    throw new ClientFlowLifecycleMotifError(
      error.code ?? 'client_flow_lifecycle_motif_source_invalid',
      `authenticated lifecycle motif source is invalid: ${error.message}`,
    );
  }
  const intent = boundedIntent(inputIntent);
  const args = typedArguments(suppliedArguments);
  const operations = checkedOperations(candidate, result);
  const intentTerms = resourceWords([intent]);
  const candidates = candidateCensus(operations, intentTerms, args.names);
  const selected = selection(candidates);
  const source = {
    forgeInputId: forgeInput.body.inputId,
    sourceClass: forgeInput.body.provenance.sourceClass,
    applicationOrigin: forgeInput.body.applicationOrigin,
    candidateSha256: candidate.candidateSha256,
    sourceSha256: candidate.source.sourceSha256,
    artifactSetSha256: candidate.source.artifactSetSha256,
    queryRootSha256: candidate.source.queryRootSha256,
    forgeInputSignerKeyId: forgeInput.signature.keyId,
  };
  const core = {
    schema: 'apc-client-flow-reversible-lifecycle-motif-set.v1',
    status: selected.status,
    source,
    intent: {
      intentSha256: sha256(intent),
      resourceTerms: intentTerms,
    },
    arguments: {
      names: args.names,
      argumentDigest: args.digest,
      valuesIncluded: false,
    },
    limits: {
      maximumOperations: MAX_OPERATIONS,
      maximumTriplets: MAX_TRIPLETS,
      selectionMargin: MIN_SELECTION_MARGIN,
    },
    operationCount: operations.length,
    candidateCount: candidates.length,
    candidates,
    selection: selected,
    topology: null,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const output = {
    ...core,
    motifSetSha256: sha256(
      `APC-CLIENT-FLOW-REVERSIBLE-LIFECYCLE-MOTIF-SET-V1\0${productJson(core)}`,
    ),
  };
  return output;
}

export function compileAuthenticatedClientFlowLifecycleMotifSet(options = {}) {
  return validateAuthenticatedClientFlowLifecycleMotifSet(compileMotifSet(options));
}

export function validateAuthenticatedClientFlowLifecycleMotifSet(input, {
  forgeInput,
  intent,
  arguments: suppliedArguments,
  trustedKeyIds,
  nowMs = Date.now(),
} = {}) {
  let value;
  try {
    value = clone(input);
  } catch (error) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_invalid',
      `lifecycle motif set is not bounded canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'arguments', 'authority', 'candidateCount', 'candidates', 'intent',
    'limits', 'motifSetSha256', 'operationCount', 'schema', 'selection',
    'source', 'status', 'targetRequests', 'topology',
  ], 'lifecycle motif set');
  exactKeys(value.source, [
    'applicationOrigin', 'artifactSetSha256', 'candidateSha256',
    'forgeInputId', 'forgeInputSignerKeyId', 'queryRootSha256',
    'sourceClass', 'sourceSha256',
  ], 'lifecycle motif source');
  exactKeys(value.intent, ['intentSha256', 'resourceTerms'],
    'lifecycle motif intent');
  exactKeys(value.arguments, ['argumentDigest', 'names', 'valuesIncluded'],
    'lifecycle motif arguments');
  exactKeys(value.limits, [
    'maximumOperations', 'maximumTriplets', 'selectionMargin',
  ], 'lifecycle motif limits');
  exactKeys(value.selection, [
    'candidateId', 'margin', 'reasonCodes', 'runnerUpScore', 'score', 'status',
  ], 'lifecycle motif selection');
  if (!Array.isArray(value.candidates)) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_invalid',
      'lifecycle motif candidates are invalid',
    );
  }
  const candidates = value.candidates.map(validateMotifCandidate);
  const expectedOrder = [...candidates].sort((left, right) => right.score - left.score
    || left.candidateId.localeCompare(right.candidateId));
  const expectedSelection = selection(candidates);
  let applicationOrigin;
  try {
    applicationOrigin = new URL(value.source.applicationOrigin);
  } catch {
    applicationOrigin = null;
  }
  if (value.schema !== 'apc-client-flow-reversible-lifecycle-motif-set.v1'
    || !['ambiguous', 'selected_topology_ready', 'selected_with_obligations',
      'unsupported'].includes(value.status)
    || value.status !== value.selection?.status
    || !SHA256_HEX.test(value.motifSetSha256 ?? '')
    || !Array.isArray(value.candidates)
    || value.candidates.length !== value.candidateCount
    || value.candidateCount > MAX_TRIPLETS
    || new Set(candidates.map(candidate => candidate.candidateId)).size
      !== candidates.length
    || !sameJson(value.candidates, expectedOrder)
    || !sameJson(value.selection, expectedSelection)
    || !Number.isInteger(value.operationCount) || value.operationCount < 1
    || value.operationCount > MAX_OPERATIONS
    || value.topology !== null || value.targetRequests !== 0
    || !sameJson(value.authority, authorityBoundary())
    || !sameJson(value.limits, {
      maximumOperations: MAX_OPERATIONS,
      maximumTriplets: MAX_TRIPLETS,
      selectionMargin: MIN_SELECTION_MARGIN,
    })
    || value.arguments?.valuesIncluded !== false
    || !sortedUniqueStrings(value.arguments?.names, { maximum: 64, pattern: NAME })
    || candidates.some(candidate => candidate.responseEvidence.objectWitnessCandidate
      ?.fields.some(field => field.expected.kind === 'argument'
        && !value.arguments.names.includes(field.expected.name)))
    || !SHA256_HEX.test(value.arguments?.argumentDigest ?? '')
    || !SHA256_HEX.test(value.intent?.intentSha256 ?? '')
    || !sortedUniqueStrings(value.intent?.resourceTerms)
    || !SHA256_HEX.test(value.source?.forgeInputId ?? '')
    || !SHA256_HEX.test(value.source?.candidateSha256 ?? '')
    || !SHA256_HEX.test(value.source?.sourceSha256 ?? '')
    || !SHA256_HEX.test(value.source?.artifactSetSha256 ?? '')
    || !SHA256_HEX.test(value.source?.queryRootSha256 ?? '')
    || !applicationOrigin || applicationOrigin.origin !== value.source.applicationOrigin
    || typeof value.source.sourceClass !== 'string'
    || value.source.sourceClass.length < 1 || value.source.sourceClass.length > 128
    || !/^uwc-ed25519:[a-f0-9]{32}$/u.test(
      value.source.forgeInputSignerKeyId ?? '',
    )) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_invalid',
      'lifecycle motif set envelope is invalid or authoritative',
    );
  }
  const core = clone(value);
  delete core.motifSetSha256;
  if (value.motifSetSha256 !== sha256(
    `APC-CLIENT-FLOW-REVERSIBLE-LIFECYCLE-MOTIF-SET-V1\0${productJson(core)}`,
  )) {
    throw new ClientFlowLifecycleMotifError(
      'client_flow_lifecycle_motif_digest_invalid',
      'lifecycle motif set digest is invalid',
    );
  }
  if (forgeInput !== undefined) {
    const expected = compileMotifSet({
      forgeInput,
      intent,
      arguments: suppliedArguments,
      trustedKeyIds,
      nowMs,
    });
    if (!sameJson(expected, value)) {
      throw new ClientFlowLifecycleMotifError(
        'client_flow_lifecycle_motif_source_mismatch',
        'lifecycle motif set differs from its exact current authenticated source',
      );
    }
  }
  return value;
}

export const clientFlowLifecycleMotifConstants = Object.freeze({
  schema: 'apc-client-flow-reversible-lifecycle-motif-set.v1',
  maximumOperations: MAX_OPERATIONS,
  maximumTriplets: MAX_TRIPLETS,
  selectionMargin: MIN_SELECTION_MARGIN,
});
