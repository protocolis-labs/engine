import { createHash } from 'node:crypto';

import { parse as parseJsonPath } from '@swaggerexpert/jsonpath';

import { canonicalJson } from './canonical-json.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const POINTER = /^\/(?:[^~\/]|~[01])*(?:\/(?:[^~\/]|~[01])*)*$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_MATCH_FIELDS = 8;
const MAX_PROJECTIONS = 16;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ResponseCorrelationError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'ResponseCorrelationError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ResponseCorrelationError(
      'response_correlation_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function pointerParts(pointer, field) {
  if (typeof pointer !== 'string' || !POINTER.test(pointer)) {
    throw new ResponseCorrelationError(
      'response_correlation_pointer_invalid',
      `${field} is not one bounded JSON Pointer`,
    );
  }
  return pointer.slice(1).split('/').map(part => part.replaceAll('~1', '/').replaceAll('~0', '~'));
}

function pointerValue(value, pointer) {
  return pointerParts(pointer, 'runtime.pointer').reduce((current, part) => {
    if (current === null || current === undefined || !Object.hasOwn(Object(current), part)) return undefined;
    return current[part];
  }, value);
}

function normalizedCollection(value) {
  const usesTotal = Object.hasOwn(value ?? {}, 'totalPointer');
  exactKeys(
    value,
    usesTotal
      ? ['context', 'maximumItems', 'selector', 'totalPointer', 'type']
      : ['completeness', 'context', 'maximumItems', 'selector', 'type'],
    'correlation.collection',
  );
  exactKeys(value.type, ['type', 'version'], 'correlation.collection.type');
  if (value.context !== '$response.body' || value.type.type !== 'jsonpath'
    || value.type.version !== 'rfc9535' || typeof value.selector !== 'string'
    || Buffer.byteLength(value.selector, 'utf8') > 1_024
    || !Number.isInteger(value.maximumItems) || value.maximumItems < 1 || value.maximumItems > 1_024) {
    throw new ResponseCorrelationError(
      'response_correlation_collection_invalid',
      'correlation collection is not one bounded RFC 9535 response selector',
    );
  }
  if (usesTotal) {
    pointerParts(value.totalPointer, 'correlation.collection.totalPointer');
  } else {
    exactKeys(value.completeness, ['kind', 'pointer', 'value'], 'correlation.collection.completeness');
    if (value.completeness.kind !== 'boolean_terminal'
      || typeof value.completeness.value !== 'boolean') {
      throw new ResponseCorrelationError(
        'response_correlation_collection_invalid',
        'correlation completeness is not one exact terminal boolean witness',
      );
    }
    pointerParts(value.completeness.pointer, 'correlation.collection.completeness.pointer');
  }
  let parsed;
  try {
    parsed = parseJsonPath(value.selector);
  } catch (error) {
    throw new ResponseCorrelationError(
      'response_correlation_selector_invalid',
      `collection selector is not valid RFC 9535 JSONPath: ${error.message}`,
    );
  }
  if (!parsed.result.success || parsed.tree?.type !== 'JsonPathQuery'
    || !Array.isArray(parsed.tree.segments) || parsed.tree.segments.length < 2
    || parsed.tree.segments.length > 8) {
    throw new ResponseCorrelationError(
      'response_correlation_selector_invalid',
      'collection selector is not one bounded RFC 9535 query',
    );
  }
  const memberSegments = parsed.tree.segments.slice(0, -1);
  const wildcard = parsed.tree.segments.at(-1);
  if (memberSegments.some(segment => segment.type !== 'ChildSegment'
      || segment.selector?.type !== 'NameSelector'
      || typeof segment.selector.value !== 'string'
      || segment.selector.value.length < 1)
    || wildcard?.type !== 'ChildSegment'
    || wildcard.selector?.type !== 'BracketedSelection'
    || wildcard.selector.selectors?.length !== 1
    || wildcard.selector.selectors[0]?.type !== 'WildcardSelector') {
    throw new ResponseCorrelationError(
      'response_correlation_selector_subset_refused',
      'authority correlation admits only a member path followed by one array wildcard',
    );
  }
  const memberPath = memberSegments.map(segment => segment.selector.value);
  if (memberPath.some(part => Buffer.byteLength(part, 'utf8') > 256)) {
    throw new ResponseCorrelationError(
      'response_correlation_selector_invalid',
      'collection selector contains an oversized member name',
    );
  }
  return {
    context: '$response.body',
    selector: value.selector,
    type: { type: 'jsonpath', version: 'rfc9535' },
    memberPath,
    maximumItems: value.maximumItems,
    ...(usesTotal
      ? { totalPointer: value.totalPointer }
      : { completeness: JSON.parse(canonicalJson(value.completeness)) }),
  };
}

function normalizedExpected(value, argumentNames, field) {
  if (value?.kind === 'argument') {
    exactKeys(value, ['kind', 'name'], field);
    if (!argumentNames.has(value.name)) {
      throw new ResponseCorrelationError(
        'response_correlation_argument_unbound',
        `${field} references an undeclared graph argument`,
      );
    }
    return { kind: 'argument', name: value.name };
  }
  if (value?.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], field);
    if (value.value !== null && ['string', 'number', 'boolean'].includes(typeof value.value) === false) {
      throw new ResponseCorrelationError(
        'response_correlation_expected_invalid',
        `${field} literal must be a JSON scalar`,
      );
    }
    canonicalJson(value.value, { maxBytes: 4_096 });
    return { kind: 'literal', value: JSON.parse(canonicalJson(value.value)) };
  }
  throw new ResponseCorrelationError(
    'response_correlation_expected_invalid',
    `${field} must be a typed argument or literal`,
  );
}

function fieldClaim(responseFields, pointer, field) {
  if (responseFields === null) return null;
  const matches = responseFields.filter(item => item.pointer === pointer);
  if (matches.length !== 1 || !Array.isArray(matches[0].types) || matches[0].types.length !== 1
    || !['boolean', 'integer', 'number', 'string'].includes(matches[0].types[0])) {
    throw new ResponseCorrelationError(
      'response_correlation_field_unproved',
      `${field} is not one exact scalar field in the pinned response claim`,
    );
  }
  return matches[0];
}

function normalizedCandidate(candidate, { argumentNames, responseFields = null } = {}) {
  exactKeys(candidate, ['cardinality', 'collection', 'predicates', 'projections', 'schema'], 'correlation');
  if (candidate.schema !== 'apc-response-correlation-candidate.v1'
    || !['exactly_one', 'exactly_zero'].includes(candidate.cardinality)
    || !(argumentNames instanceof Set)
    || (responseFields !== null && !Array.isArray(responseFields))) {
    throw new ResponseCorrelationError(
      'response_correlation_candidate_invalid',
      'response correlation candidate header is invalid',
    );
  }
  const collection = normalizedCollection(candidate.collection);
  const prefix = `/${collection.memberPath
    .map(part => String(part).replace(/~/gu, '~0').replace(/\//gu, '~1')).join('/')}/*`;
  if (Object.hasOwn(collection, 'totalPointer')) {
    const total = fieldClaim(
      responseFields,
      collection.totalPointer,
      'correlation.collection.totalPointer',
    );
    if (total && !total.types.includes('integer')) {
      throw new ResponseCorrelationError(
        'response_correlation_total_unproved',
        'correlation total field is not a declared integer',
      );
    }
  } else {
    const terminal = fieldClaim(
      responseFields,
      collection.completeness.pointer,
      'correlation.collection.completeness.pointer',
    );
    if (terminal && !terminal.types.includes('boolean')) {
      throw new ResponseCorrelationError(
        'response_correlation_completeness_unproved',
        'correlation terminal field is not a declared boolean',
      );
    }
  }
  if (!Array.isArray(candidate.predicates) || candidate.predicates.length < 1
    || candidate.predicates.length > MAX_MATCH_FIELDS) {
    throw new ResponseCorrelationError(
      'response_correlation_predicates_invalid',
      'response correlation requires a bounded nonempty predicate set',
    );
  }
  const predicates = candidate.predicates.map((item, index) => {
    exactKeys(item, ['expected', 'itemPointer'], `correlation.predicates[${index}]`);
    pointerParts(item.itemPointer, `correlation.predicates[${index}].itemPointer`);
    fieldClaim(responseFields, `${prefix}${item.itemPointer}`, `correlation.predicates[${index}]`);
    return {
      itemPointer: item.itemPointer,
      expected: normalizedExpected(item.expected, argumentNames, `correlation.predicates[${index}].expected`),
    };
  }).sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right)));
  if (new Set(predicates.map(item => item.itemPointer)).size !== predicates.length) {
    throw new ResponseCorrelationError(
      'response_correlation_predicates_invalid',
      'response correlation predicates duplicate an item field',
    );
  }
  const minimumProjections = candidate.cardinality === 'exactly_one' ? 1 : 0;
  if (!Array.isArray(candidate.projections) || candidate.projections.length < minimumProjections
    || candidate.projections.length > MAX_PROJECTIONS) {
    throw new ResponseCorrelationError(
      'response_correlation_projections_invalid',
      candidate.cardinality === 'exactly_one'
        ? 'exact-one response correlation requires a bounded nonempty projection set'
        : 'exact-zero response correlation requires an empty projection set',
    );
  }
  if (candidate.cardinality === 'exactly_zero' && candidate.projections.length !== 0) {
    throw new ResponseCorrelationError(
      'response_correlation_projections_invalid',
      'exact-zero response correlation cannot project a nonexistent item',
    );
  }
  const projections = candidate.projections.map((item, index) => {
    exactKeys(item, ['itemPointer', 'name', 'valueType'], `correlation.projections[${index}]`);
    if (!NAME.test(item.name ?? '') || item.valueType !== 'scalar') {
      throw new ResponseCorrelationError(
        'response_correlation_projection_invalid',
        `correlation.projections[${index}] is not one named scalar projection`,
      );
    }
    pointerParts(item.itemPointer, `correlation.projections[${index}].itemPointer`);
    fieldClaim(responseFields, `${prefix}${item.itemPointer}`, `correlation.projections[${index}]`);
    return { name: item.name, itemPointer: item.itemPointer, valueType: 'scalar' };
  }).sort((left, right) => left.name.localeCompare(right.name));
  if (new Set(projections.map(item => item.name)).size !== projections.length
    || new Set(projections.map(item => item.itemPointer)).size !== projections.length) {
    throw new ResponseCorrelationError(
      'response_correlation_projections_invalid',
      'response correlation projections duplicate a name or item field',
    );
  }
  return { cardinality: candidate.cardinality, collection, predicates, projections };
}

export function compileResponseCorrelation({ candidate, argumentNames = [], responseFields = [] } = {}) {
  const names = new Set(argumentNames);
  if (!Array.isArray(argumentNames) || names.size !== argumentNames.length
    || argumentNames.some(name => !NAME.test(name ?? ''))) {
    throw new ResponseCorrelationError(
      'response_correlation_arguments_invalid',
      'response correlation argument contract is invalid',
    );
  }
  const normalized = normalizedCandidate(candidate, { argumentNames: names, responseFields });
  const core = {
    schema: 'apc-response-correlation.v1',
    status: 'compiled',
    dispatchAuthority: false,
    cardinality: normalized.cardinality,
    collection: normalized.collection,
    predicates: normalized.predicates,
    projections: normalized.projections,
  };
  return { ...core, correlationDigest: sha256(canonicalJson(core)) };
}

export function validateResponseCorrelation(correlation, { argumentNames = [] } = {}) {
  exactKeys(correlation, [
    'cardinality', 'collection', 'correlationDigest', 'dispatchAuthority', 'predicates',
    'projections', 'schema', 'status',
  ], 'correlation');
  if (correlation.schema !== 'apc-response-correlation.v1' || correlation.status !== 'compiled'
    || correlation.dispatchAuthority !== false
    || !['exactly_one', 'exactly_zero'].includes(correlation.cardinality)
    || !SHA256_HEX.test(correlation.correlationDigest ?? '')) {
    throw new ResponseCorrelationError(
      'response_correlation_invalid',
      'compiled response correlation header is invalid',
    );
  }
  const candidate = {
    schema: 'apc-response-correlation-candidate.v1',
    cardinality: correlation.cardinality,
    collection: {
      context: correlation.collection?.context,
      selector: correlation.collection?.selector,
      type: correlation.collection?.type,
      maximumItems: correlation.collection?.maximumItems,
      ...(Object.hasOwn(correlation.collection ?? {}, 'totalPointer')
        ? { totalPointer: correlation.collection.totalPointer }
        : { completeness: correlation.collection?.completeness }),
    },
    predicates: correlation.predicates,
    projections: correlation.projections,
  };
  const normalized = normalizedCandidate(candidate, {
    argumentNames: new Set(argumentNames),
    responseFields: null,
  });
  const core = {
    schema: correlation.schema,
    status: correlation.status,
    dispatchAuthority: correlation.dispatchAuthority,
    cardinality: correlation.cardinality,
    collection: normalized.collection,
    predicates: normalized.predicates,
    projections: normalized.projections,
  };
  const reconstructed = { ...core, correlationDigest: sha256(canonicalJson(core)) };
  if (canonicalJson(reconstructed) !== canonicalJson(correlation)) {
    throw new ResponseCorrelationError(
      'response_correlation_digest_mismatch',
      'response correlation does not match its canonical selector, predicates, and projections',
    );
  }
  return correlation;
}

export function correlationVirtualSelector(name) {
  if (!NAME.test(name ?? '')) {
    throw new ResponseCorrelationError('response_correlation_projection_invalid', 'virtual output name is invalid');
  }
  return `$response.body#/__apc_correlation/${String(name).replace(/~/gu, '~0').replace(/\//gu, '~1')}`;
}

function expectedValue(expected, values) {
  if (expected.kind === 'literal') return expected.value;
  if (typeof values[expected.name] !== 'string') {
    throw new ResponseCorrelationError(
      'response_correlation_argument_invalid',
      `response correlation argument ${expected.name} is missing or invalid`,
    );
  }
  return values[expected.name];
}

export function evaluateResponseCorrelation({ correlation, arguments: values = {}, responseBody } = {}) {
  validateResponseCorrelation(correlation, {
    argumentNames: correlation?.predicates
      ?.filter(item => item.expected?.kind === 'argument').map(item => item.expected.name) ?? [],
  });
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || !responseBody || typeof responseBody !== 'object' || Array.isArray(responseBody)) {
    throw new ResponseCorrelationError(
      'response_correlation_runtime_invalid',
      'response correlation requires typed arguments and one decoded response object',
    );
  }
  let collection = responseBody;
  for (const part of correlation.collection.memberPath) {
    if (!collection || typeof collection !== 'object' || Array.isArray(collection)
      || !Object.hasOwn(collection, part)) {
      throw new ResponseCorrelationError(
        'response_correlation_collection_missing',
        'response does not contain the compiled collection path',
      );
    }
    collection = collection[part];
  }
  if (!Array.isArray(collection) || collection.length > correlation.collection.maximumItems) {
    throw new ResponseCorrelationError(
      'response_correlation_collection_budget_exceeded',
      'response collection is absent or exceeds its compiled item budget',
    );
  }
  if (Object.hasOwn(correlation.collection, 'totalPointer')) {
    const total = pointerValue(responseBody, correlation.collection.totalPointer);
    if (!Number.isSafeInteger(total) || total < 0 || total > correlation.collection.maximumItems
      || total !== collection.length) {
      throw new ResponseCorrelationError(
        'response_correlation_collection_incomplete',
        'response collection does not prove one complete bounded page',
        { observedItems: collection.length, maximumItems: correlation.collection.maximumItems },
      );
    }
  } else {
    const observed = pointerValue(responseBody, correlation.collection.completeness.pointer);
    if (observed !== correlation.collection.completeness.value) {
      throw new ResponseCorrelationError(
        'response_correlation_collection_incomplete',
        'response collection does not carry the compiled terminal-page witness',
        { observedItems: collection.length, maximumItems: correlation.collection.maximumItems },
      );
    }
  }
  const matches = collection.filter(item => item && typeof item === 'object' && !Array.isArray(item)
    && correlation.predicates.every(predicate => {
      const observed = pointerValue(item, predicate.itemPointer);
      const expected = expectedValue(predicate.expected, values);
      return observed !== undefined && typeof observed === typeof expected
        && canonicalJson(observed) === canonicalJson(expected);
    }));
  const expectedMatches = correlation.cardinality === 'exactly_one' ? 1 : 0;
  if (matches.length !== expectedMatches) {
    throw new ResponseCorrelationError(
      'response_correlation_cardinality_unproved',
      `response correlation did not resolve ${correlation.cardinality.replace('_', ' ')}`,
      { candidateCount: collection.length, matchCount: matches.length },
    );
  }
  const projected = {};
  for (const projection of correlation.projections) {
    const value = pointerValue(matches[0], projection.itemPointer);
    if (value === undefined || (value !== null && typeof value === 'object')) {
      throw new ResponseCorrelationError(
        'response_correlation_projection_unproved',
        `correlated field ${projection.name} is missing or is not scalar`,
      );
    }
    projected[projection.name] = JSON.parse(canonicalJson(value));
  }
  return {
    schema: 'apc-response-correlation-evaluation.v1',
    correlationDigest: correlation.correlationDigest,
    candidateCount: collection.length,
    matchCount: matches.length,
    virtualBody: { __apc_correlation: projected },
  };
}
