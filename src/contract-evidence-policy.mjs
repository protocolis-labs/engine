import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const JSON_MEDIA = /^(?:application|text)\/(?:[^;]+\+)?json(?:;|$)/iu;
const PRECEDENCE = [
  'verified-live-behavior',
  'shipped-artifact',
  'api-description',
  'heuristic-inference',
];
const PRIORITY = new Map(PRECEDENCE.map((value, index) => [value, PRECEDENCE.length - index]));
const sha256 = value => createHash('sha256').update(value).digest('hex');

function evidenceClass(item) {
  const mode = String(item?.provenance?.mode ?? '');
  if (mode === 'runtime-capture' || mode === 'verified-live-behavior') {
    return 'verified-live-behavior';
  }
  if (item?.representation === 'api-description' || mode.includes('api-description')) {
    return 'api-description';
  }
  if (item?.representation === 'bundle' || item?.representation === 'source-map' || item?.representation === 'html-document'
    || typeof item?.provenance?.bundleSha256 === 'string'
    || typeof item?.provenance?.artifactSha256 === 'string') {
    return 'shipped-artifact';
  }
  return 'heuristic-inference';
}

function uniqueSorted(values) {
  return [...new Set(values)].sort((left, right) =>
    (PRIORITY.get(right) ?? 0) - (PRIORITY.get(left) ?? 0) || left.localeCompare(right));
}

export function compileContractEvidencePolicy(operation) {
  const sourceClasses = uniqueSorted((operation?.evidence ?? []).map(evidenceClass));
  const strongestSourceClass = sourceClasses[0] ?? 'heuristic-inference';
  const apiDescriptionOnly = sourceClasses.length === 1 && strongestSourceClass === 'api-description';
  const mutation = operation?.effectClass === 'mutation' || !['GET', 'HEAD'].includes(operation?.method);
  const core = {
    schema: 'apc-contract-evidence-policy.v1',
    operationId: operation?.id ?? null,
    sourceClasses,
    strongestSourceClass,
    precedence: PRECEDENCE,
    selectionPriority: PRIORITY.get(strongestSourceClass) ?? 0,
    disposition: apiDescriptionOnly
      ? 'provisional_pending_bounded_live_contract_validation'
      : strongestSourceClass === 'heuristic-inference'
        ? 'candidate_only'
        : 'evidence_backed',
    boundedReadValidationRequired: apiDescriptionOnly,
    mutationAuthority: false,
    authenticationAuthority: false,
    lifecycleAuthority: false,
    capabilityClass: mutation
      ? 'non_authoritative_compiler_candidate'
      : apiDescriptionOnly
        ? 'one_shot_bounded_read_validation'
        : 'verified_read_candidate',
  };
  return { ...core, policyDigest: sha256(canonicalJson(core)) };
}

function pointerSegments(pointer) {
  if (typeof pointer !== 'string' || !pointer.startsWith('/')) return null;
  return pointer.slice(1).split('/').map(part => part.replaceAll('~1', '/').replaceAll('~0', '~'));
}

function projectedValues(value, segments) {
  let current = [value];
  for (const segment of segments) {
    const next = [];
    for (const item of current) {
      if (segment === '*') {
        if (Array.isArray(item)) next.push(...item);
      } else if (item && typeof item === 'object' && Object.hasOwn(item, segment)) {
        next.push(item[segment]);
      }
    }
    current = next;
  }
  return current;
}

function jsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (Number.isInteger(value)) return 'integer';
  if (typeof value === 'number') return 'number';
  if (typeof value === 'object') return 'object';
  return typeof value;
}

function typeMatches(value, expected) {
  const actual = jsonType(value);
  return expected.length === 0 || expected.includes(actual)
    || actual === 'integer' && expected.includes('number');
}

function validateDeclaredBody(contract, body) {
  for (const field of contract.declaredFields ?? []) {
    const segments = pointerSegments(field.pointer);
    if (!segments) return { pass: false, reasonCode: 'contract_response_pointer_invalid' };
    const values = projectedValues(body, segments);
    if (field.requiredInEverySuccessResponse === true && values.length === 0) {
      return { pass: false, reasonCode: 'contract_response_required_field_missing' };
    }
    if (values.some(value => !typeMatches(value, field.types ?? []))) {
      return { pass: false, reasonCode: 'contract_response_field_type_mismatch' };
    }
  }
  return { pass: true, reasonCode: null };
}

export function validateProvisionalContractRead({ operations = [], execution = null } = {}) {
  const policies = operations.map(compileContractEvidencePolicy);
  const provisional = policies.filter(policy => policy.boundedReadValidationRequired === true);
  if (provisional.length === 0) {
    const core = {
      schema: 'apc-contract-evidence-live-validation.v1',
      status: 'not_required',
      operationIds: [],
      policyDigests: policies.map(policy => policy.policyDigest).sort(),
      checks: [],
      mutationAuthority: false,
      authenticationAuthority: false,
      lifecycleAuthority: false,
    };
    return { ...core, validationDigest: sha256(canonicalJson(core)) };
  }
  const history = execution?.responseHistory;
  const responseEvents = history?.events?.filter(item => item.kind === 'ResponseEvidence') ?? [];
  const checks = [];
  for (const policy of provisional) {
    const operation = operations.find(item => item.id === policy.operationId);
    const contract = operation?.publisherResponseContract;
    const step = execution?.steps?.find(item => item.operationId === operation?.id);
    const operationIndex = operations.findIndex(item => item.id === operation?.id);
    const event = responseEvents[operationIndex] ?? null;
    let reasonCode = null;
    if (operation?.method !== 'GET' || operation.effectClass !== 'read') {
      reasonCode = 'contract_validation_read_subset_required';
    } else if (!contract || contract.dispatchAuthority !== false
      || !Array.isArray(contract.successStatuses)) {
      reasonCode = 'contract_response_declaration_required';
    } else if (!step || !event || !contract.successStatuses.includes(event.status)) {
      reasonCode = 'contract_response_status_mismatch';
    } else if (contract.representation === 'json'
      && !JSON_MEDIA.test(event.headers?.['content-type'] ?? '')) {
      reasonCode = 'contract_response_media_type_mismatch';
    } else if (contract.representation === 'empty') {
      if (event.body !== '') reasonCode = 'contract_response_body_not_empty';
    } else if (contract.representation === 'json') {
      let body;
      try {
        body = JSON.parse(event.body);
      } catch {
        reasonCode = 'contract_response_json_invalid';
      }
      if (reasonCode === null) reasonCode = validateDeclaredBody(contract, body).reasonCode;
    }
    checks.push({
      operationId: policy.operationId,
      policyDigest: policy.policyDigest,
      contractDigest: contract?.reconciliationSha256 ?? null,
      responseDigest: event?.responseDigest ?? null,
      pass: reasonCode === null,
      reasonCode,
    });
  }
  const core = {
    schema: 'apc-contract-evidence-live-validation.v1',
    status: checks.every(check => check.pass) ? 'validated' : 'refused',
    operationIds: provisional.map(policy => policy.operationId).sort(),
    policyDigests: policies.map(policy => policy.policyDigest).sort(),
    checks,
    mutationAuthority: false,
    authenticationAuthority: false,
    lifecycleAuthority: false,
  };
  return { ...core, validationDigest: sha256(canonicalJson(core)) };
}

export const contractEvidencePrecedence = Object.freeze([...PRECEDENCE]);
