import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const SOURCE_NAME = /^[A-Za-z_$][A-Za-z0-9_$.-]{0,127}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_FIELDS = 8;
const MAX_SOURCE_NAMES = 8;
const SCAN = Object.freeze({
  maximumDepth: 8,
  maximumObjects: 256,
  maximumPropertiesPerObject: 128,
  maximumArrayItems: 1_024,
  maximumVisitedValues: 4_096,
});
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ResponseObjectWitnessError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'ResponseObjectWitnessError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function identifierWords(value) {
  return String(value)
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .replace(/[._$-]+/gu, ' ')
    .trim()
    .split(/\s+/gu)
    .filter(Boolean)
    .map(part => part.toLowerCase());
}

export function deriveResponseObjectWitnessMemberNames(sourceNames = []) {
  if (!Array.isArray(sourceNames) || sourceNames.length < 1
    || sourceNames.length > MAX_SOURCE_NAMES
    || sourceNames.some(name => typeof name !== 'string' || !SOURCE_NAME.test(name))
    || new Set(sourceNames).size !== sourceNames.length) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_source_names_invalid',
      'object-witness source names must be a bounded unique identifier set',
    );
  }
  const names = new Set();
  for (const sourceName of sourceNames) {
    names.add(sourceName);
    const words = identifierWords(sourceName);
    if (words.length === 0) continue;
    names.add(words.join(''));
    names.add(words.join('_'));
    names.add(words.join('-'));
    names.add(words[0] + words.slice(1)
      .map(word => `${word[0]?.toUpperCase() ?? ''}${word.slice(1)}`).join(''));
  }
  const result = [...names].filter(name => SOURCE_NAME.test(name)).sort();
  if (result.length < 1 || result.length > 32) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_member_names_invalid',
      'derived object-witness member names exceed the fixed budget',
    );
  }
  return result;
}

function normalizedScan(value) {
  exactKeys(value, Object.keys(SCAN), 'objectWitness.scan');
  if (canonicalJson(value) !== canonicalJson(SCAN)) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_scan_invalid',
      'object-witness scan must use the fixed bounded traversal policy',
    );
  }
  return { ...SCAN };
}

function normalizedFields(values, argumentNames, { compiled = false } = {}) {
  if (!Array.isArray(values) || values.length < 2 || values.length > MAX_FIELDS) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_fields_invalid',
      'object witness requires two to eight identity/state fields',
    );
  }
  const outputNames = new Set();
  const argumentsUsed = new Set();
  const fields = values.map((value, index) => {
    exactKeys(
      value,
      compiled
        ? ['expected', 'memberNames', 'name', 'role', 'sourceNames', 'valueType']
        : ['expected', 'name', 'role', 'sourceNames', 'valueType'],
      `objectWitness.fields[${index}]`,
    );
    if (value.expected?.kind === 'argument') {
      exactKeys(value.expected, ['kind', 'name'], `objectWitness.fields[${index}].expected`);
    } else if (value.expected?.kind === 'literal') {
      exactKeys(value.expected, ['kind', 'value'], `objectWitness.fields[${index}].expected`);
    } else {
      throw new ResponseObjectWitnessError(
        'response_object_witness_field_invalid',
        `objectWitness.fields[${index}] has an unsupported expected value`,
      );
    }
    if (!NAME.test(value.name ?? '') || outputNames.has(value.name)
      || !['identity', 'state'].includes(value.role) || value.valueType !== 'scalar') {
      throw new ResponseObjectWitnessError(
        'response_object_witness_field_invalid',
        `objectWitness.fields[${index}] is not one unique scalar output field`,
      );
    }
    outputNames.add(value.name);
    if (value.expected.kind === 'literal') {
      if (value.role !== 'state' || value.expected.value !== true
        || !Array.isArray(value.sourceNames) || value.sourceNames.length !== 0
        || (compiled && (!Array.isArray(value.memberNames) || value.memberNames.length !== 0))) {
        throw new ResponseObjectWitnessError(
          'response_object_witness_presence_invalid',
          `objectWitness.fields[${index}] is not one derived literal-true presence state`,
        );
      }
      return {
        name: value.name,
        role: 'state',
        expected: { kind: 'literal', value: true },
        sourceNames: [],
        memberNames: [],
        valueType: 'scalar',
      };
    }
    if (!argumentNames.has(value.expected.name) || argumentsUsed.has(value.expected.name)) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_field_invalid',
        `objectWitness.fields[${index}] is not one unique argument-bound scalar field`,
      );
    }
    argumentsUsed.add(value.expected.name);
    const memberNames = deriveResponseObjectWitnessMemberNames(value.sourceNames);
    const sourceNames = [...value.sourceNames];
    if (compiled && canonicalJson(value.memberNames) !== canonicalJson(memberNames)) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_member_names_invalid',
        `objectWitness.fields[${index}] member names are not derived from its source names`,
      );
    }
    return {
      name: value.name,
      role: value.role,
      expected: { kind: 'argument', name: value.expected.name },
      sourceNames: [...sourceNames].sort(),
      memberNames,
      valueType: 'scalar',
    };
  }).sort((left, right) => left.name.localeCompare(right.name));
  const presenceFields = fields.filter(field => field.expected.kind === 'literal');
  if (presenceFields.length > 0) {
    const identityFields = fields.filter(field => field.role === 'identity'
      && field.expected.kind === 'argument');
    const ordinaryStateFields = fields.filter(field => field.role === 'state'
      && field.expected.kind === 'argument');
    if (presenceFields.length !== 1 || fields.length !== 2
      || identityFields.length !== 1 || ordinaryStateFields.length !== 0) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_presence_invalid',
        'derived presence requires exactly one argument-bound identity and no ordinary state',
      );
    }
    return fields;
  }
  if (!fields.some(field => field.role === 'identity')
    || !fields.some(field => field.role === 'state')) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_fields_invalid',
      'object witness requires at least one identity and one state field',
    );
  }
  return fields;
}

export function compileResponseObjectWitness({ candidate, argumentNames = [] } = {}) {
  exactKeys(candidate, ['cardinality', 'fields', 'scan', 'schema'], 'objectWitness');
  const names = new Set(argumentNames);
  if (candidate.schema !== 'apc-response-object-witness-candidate.v1'
    || candidate.cardinality !== 'exactly_one'
    || !Array.isArray(argumentNames) || names.size !== argumentNames.length
    || argumentNames.some(name => !NAME.test(name ?? ''))) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_candidate_invalid',
      'object-witness candidate header or argument contract is invalid',
    );
  }
  const core = {
    schema: 'apc-response-object-witness.v1',
    status: 'compiled',
    dispatchAuthority: false,
    cardinality: 'exactly_one',
    scan: normalizedScan(candidate.scan),
    fields: normalizedFields(candidate.fields, names),
  };
  return { ...core, witnessDigest: sha256(canonicalJson(core)) };
}

export function validateResponseObjectWitness(witness, { argumentNames = [] } = {}) {
  exactKeys(witness, [
    'cardinality', 'dispatchAuthority', 'fields', 'scan', 'schema', 'status',
    'witnessDigest',
  ], 'objectWitness');
  const names = new Set(argumentNames);
  if (witness.schema !== 'apc-response-object-witness.v1'
    || witness.status !== 'compiled' || witness.dispatchAuthority !== false
    || witness.cardinality !== 'exactly_one'
    || !Array.isArray(argumentNames) || names.size !== argumentNames.length
    || argumentNames.some(name => !NAME.test(name ?? ''))
    || !SHA256_HEX.test(witness.witnessDigest ?? '')) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_invalid',
      'compiled object-witness header is invalid',
    );
  }
  const core = {
    schema: witness.schema,
    status: witness.status,
    dispatchAuthority: witness.dispatchAuthority,
    cardinality: witness.cardinality,
    scan: normalizedScan(witness.scan),
    fields: normalizedFields(witness.fields, names, { compiled: true }),
  };
  const reconstructed = { ...core, witnessDigest: sha256(canonicalJson(core)) };
  if (canonicalJson(reconstructed) !== canonicalJson(witness)) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_digest_mismatch',
      'compiled object witness does not match its canonical source names and fields',
    );
  }
  return witness;
}

export function responseObjectWitnessVirtualSelector(name) {
  if (!NAME.test(name ?? '')) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_field_invalid',
      'object-witness virtual output name is invalid',
    );
  }
  const escaped = String(name).replace(/~/gu, '~0').replace(/\//gu, '~1');
  return `$response.body#/__apc_object_witness/${escaped}`;
}

function runtimeArguments(witness, values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_arguments_invalid',
      'object witness requires typed graph arguments',
    );
  }
  for (const field of witness.fields) {
    if (field.expected.kind !== 'argument') continue;
    const value = values[field.expected.name];
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 4_096) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_argument_invalid',
        `object-witness argument ${field.expected.name} is missing or invalid`,
      );
    }
  }
  return values;
}

function matchingObject(object, fields, values) {
  const used = new Set();
  const projected = {};
  for (const field of fields) {
    if (field.expected.kind !== 'argument') continue;
    const present = field.memberNames.filter(name => Object.hasOwn(object, name));
    if (present.length !== 1 || used.has(present[0])) return null;
    used.add(present[0]);
    const observed = object[present[0]];
    const expected = values[field.expected.name];
    if (observed !== null && typeof observed === 'object') return null;
    if (typeof observed !== typeof expected
      || canonicalJson(observed) !== canonicalJson(expected)) return null;
    projected[field.name] = JSON.parse(canonicalJson(observed));
  }
  return projected;
}

export function evaluateResponseObjectWitness({
  witness,
  arguments: values = {},
  responseBody,
} = {}) {
  validateResponseObjectWitness(witness, {
    argumentNames: witness?.fields
      ?.filter(field => field.expected?.kind === 'argument')
      .map(field => field.expected.name) ?? [],
  });
  const args = runtimeArguments(witness, values);
  if (!responseBody || typeof responseBody !== 'object' || Array.isArray(responseBody)) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_runtime_invalid',
      'object witness requires one decoded JSON response object',
    );
  }
  let objectCount = 0;
  let arrayItems = 0;
  let visitedValues = 0;
  const matches = [];
  const visit = (value, pointer, depth) => {
    visitedValues += 1;
    if (visitedValues > witness.scan.maximumVisitedValues) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_value_budget_exceeded',
        'object-witness response exceeds its visited-value budget',
      );
    }
    if (depth > witness.scan.maximumDepth) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_depth_budget_exceeded',
        'object-witness response exceeds its depth budget',
      );
    }
    if (Array.isArray(value)) {
      arrayItems += value.length;
      if (arrayItems > witness.scan.maximumArrayItems) {
        throw new ResponseObjectWitnessError(
          'response_object_witness_array_budget_exceeded',
          'object-witness response exceeds its array-item budget',
        );
      }
      value.forEach((item, index) => visit(item, `${pointer}/${index}`, depth + 1));
      return;
    }
    if (!value || typeof value !== 'object') return;
    objectCount += 1;
    if (objectCount > witness.scan.maximumObjects) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_object_budget_exceeded',
        'object-witness response exceeds its object budget',
      );
    }
    const keys = Object.keys(value).sort();
    if (keys.length > witness.scan.maximumPropertiesPerObject) {
      throw new ResponseObjectWitnessError(
        'response_object_witness_property_budget_exceeded',
        'object-witness response object exceeds its property budget',
      );
    }
    const projected = matchingObject(value, witness.fields, args);
    if (projected) matches.push({ pointer, projected });
    for (const key of keys) {
      const escaped = key.replace(/~/gu, '~0').replace(/\//gu, '~1');
      visit(value[key], `${pointer}/${escaped}`, depth + 1);
    }
  };
  visit(responseBody, '', 0);
  if (matches.length !== 1) {
    throw new ResponseObjectWitnessError(
      'response_object_witness_cardinality_unproved',
      'object-witness response did not contain exactly one matching object',
      { candidateCount: objectCount, matchCount: matches.length },
    );
  }
  const projected = {};
  for (const field of witness.fields) {
    projected[field.name] = field.expected.kind === 'literal'
      ? true
      : matches[0].projected[field.name];
  }
  return {
    schema: 'apc-response-object-witness-evaluation.v1',
    witnessDigest: witness.witnessDigest,
    candidateCount: objectCount,
    matchCount: 1,
    matchedPointerSha256: sha256(matches[0].pointer),
    virtualBody: { __apc_object_witness: projected },
  };
}

export function responseObjectWitnessScanPolicy() {
  return { ...SCAN };
}
