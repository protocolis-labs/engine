import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateOperationGraph } from './operation-graph.mjs';

const OPERATION_ID = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$/u;
const LOCATION = /^(?:body|header|path|query):[A-Za-z0-9_.-]{1,128}$/u;
const SAFE_PATTERN = /^\^\[((?:\\.|[^\]\\])+)\](?:\+|\*|\?|\{\d{1,4}(?:,\d{0,4})?\})\$$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class DeclaredInvocationContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeclaredInvocationContractError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_contract_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function normalizeConstraint(value, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_constraint_invalid',
      `${field} is not one supported scalar constraint`,
    );
  }
  const allowed = new Set(['enum', 'maxLength', 'minLength', 'pattern', 'types']);
  if (Object.keys(value).some(key => !allowed.has(key))
    || !Array.isArray(value.types) || value.types.length < 1 || value.types.length > 2
    || value.types.some(type => !['null', 'string'].includes(type))
    || new Set(value.types).size !== value.types.length || !value.types.includes('string')) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_constraint_unsupported',
      `${field} is not a bounded string-compatible constraint`,
    );
  }
  const normalized = { types: [...value.types].sort() };
  for (const key of ['minLength', 'maxLength']) {
    if (value[key] === undefined) continue;
    if (!Number.isInteger(value[key]) || value[key] < 0 || value[key] > 1_000_000) {
      throw new DeclaredInvocationContractError(
        'declared_invocation_constraint_invalid',
        `${field}.${key} is invalid`,
      );
    }
    normalized[key] = value[key];
  }
  if (normalized.minLength !== undefined && normalized.maxLength !== undefined
    && normalized.minLength > normalized.maxLength) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_constraint_invalid',
      `${field} has contradictory length bounds`,
    );
  }
  if (value.enum !== undefined) {
    if (!Array.isArray(value.enum) || value.enum.length < 1 || value.enum.length > 64
      || value.enum.some(item => typeof item !== 'string')
      || new Set(value.enum).size !== value.enum.length) {
      throw new DeclaredInvocationContractError(
        'declared_invocation_constraint_invalid',
        `${field}.enum is invalid`,
      );
    }
    normalized.enum = [...value.enum].sort();
  }
  if (value.pattern !== undefined) {
    exactKeys(value.pattern, ['safeClass', 'source'], `${field}.pattern`);
    if (value.pattern.safeClass !== 'anchored_character_class'
      || typeof value.pattern.source !== 'string'
      || Buffer.byteLength(value.pattern.source, 'utf8') > 512
      || !SAFE_PATTERN.test(value.pattern.source)) {
      throw new DeclaredInvocationContractError(
        'declared_invocation_pattern_unsafe',
        `${field}.pattern is not one bounded safe pattern`,
      );
    }
    try {
      new RegExp(value.pattern.source);
    } catch {
      throw new DeclaredInvocationContractError(
        'declared_invocation_pattern_unsafe',
        `${field}.pattern cannot be compiled`,
      );
    }
    normalized.pattern = { ...value.pattern };
  }
  return normalized;
}

function normalizeConstraints(graph, constraints) {
  if (!Array.isArray(constraints) || constraints.length > 128) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_constraints_invalid',
      'declared invocation constraints exceed their bounded contract',
    );
  }
  const argumentNames = new Set(graph.inputContract.names);
  const normalized = constraints.map((item, index) => {
    exactKeys(item, ['argument', 'constraint', 'location', 'operationId'], `constraints[${index}]`);
    if (!argumentNames.has(item.argument) || !OPERATION_ID.test(item.operationId ?? '')
      || !LOCATION.test(item.location ?? '')) {
      throw new DeclaredInvocationContractError(
        'declared_invocation_constraint_binding_invalid',
        `constraints[${index}] is detached from a graph argument or protocol location`,
      );
    }
    return {
      argument: item.argument,
      operationId: item.operationId,
      location: item.location,
      constraint: normalizeConstraint(item.constraint, `constraints[${index}].constraint`),
    };
  }).sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  if (new Set(normalized.map(item => canonicalJson(item))).size !== normalized.length) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_constraint_duplicate',
      'declared invocation constraints contain duplicate claims',
    );
  }
  return normalized;
}

export function compileDeclaredInvocationContract({ graph, constraints = [] } = {}) {
  validateOperationGraph(graph);
  const normalizedConstraints = normalizeConstraints(graph, constraints);
  const core = {
    schema: 'apc-declared-invocation-contract.v1',
    status: 'compiled',
    graphDigest: graph.graphDigest,
    argumentNames: [...graph.inputContract.names],
    maximumUtf8BytesEach: graph.inputContract.maximumUtf8BytesEach,
    constraints: normalizedConstraints,
  };
  return { ...core, contractDigest: sha256(canonicalJson(core)) };
}

export function validateDeclaredInvocationContract(graph, contract) {
  exactKeys(contract, [
    'argumentNames', 'constraints', 'contractDigest', 'graphDigest', 'maximumUtf8BytesEach', 'schema', 'status',
  ], 'invocationContract');
  if (contract.schema !== 'apc-declared-invocation-contract.v1' || contract.status !== 'compiled'
    || contract.graphDigest !== graph.graphDigest || !SHA256_HEX.test(contract.contractDigest ?? '')) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_contract_invalid',
      'declared invocation contract header or graph binding is invalid',
    );
  }
  const reconstructed = compileDeclaredInvocationContract({ graph, constraints: contract.constraints });
  if (canonicalJson(reconstructed) !== canonicalJson(contract)) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_contract_digest_mismatch',
      'declared invocation contract does not match its graph, constraints, and digest',
    );
  }
  return contract;
}

export function validateDeclaredInvocationArguments(graph, contract, values) {
  validateDeclaredInvocationContract(graph, contract);
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(contract.argumentNames)) {
    throw new DeclaredInvocationContractError(
      'declared_invocation_arguments_invalid',
      'declared lifecycle arguments do not match the compiled invocation contract',
    );
  }
  for (const name of contract.argumentNames) {
    const value = values[name];
    if (typeof value !== 'string'
      || Buffer.byteLength(value, 'utf8') > contract.maximumUtf8BytesEach) {
      throw new DeclaredInvocationContractError(
        'declared_invocation_argument_invalid',
        `declared lifecycle argument ${name} violates its graph input bound`,
      );
    }
    const characterLength = [...value].length;
    for (const claim of contract.constraints.filter(item => item.argument === name)) {
      const constraint = claim.constraint;
      const valid = (constraint.minLength === undefined || characterLength >= constraint.minLength)
        && (constraint.maxLength === undefined || characterLength <= constraint.maxLength)
        && (constraint.enum === undefined || constraint.enum.includes(value))
        && (constraint.pattern === undefined || new RegExp(constraint.pattern.source).test(value));
      if (!valid) {
        throw new DeclaredInvocationContractError(
          'declared_invocation_argument_constraint_failed',
          `declared lifecycle argument ${name} violates ${claim.operationId} ${claim.location}`,
        );
      }
    }
  }
  return JSON.parse(canonicalJson(values));
}
