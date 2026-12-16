import { canonicalJson } from './canonical-json.mjs';

const MAX_BINDINGS = 32;
const PLACEHOLDER_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const QUERY_KEY = /^[A-Za-z0-9_.~-]{1,128}$/u;

const ANGULAR_REPLACEMENTS = Object.freeze({
  40: '@',
  '3A': ':',
  24: '$',
  '2C': ',',
  '3B': ';',
  '3D': '=',
  '3F': '?',
  '2F': '/',
});

function boundedString(value, field, maximum = 512) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > maximum) {
    throw new TypeError(`${field} must be a bounded string`);
  }
  return value;
}

export function encodeAngularHttpParam(value) {
  return encodeURIComponent(String(value)).replace(/%(\d[a-f0-9])/giu, (match, code) => (
    ANGULAR_REPLACEMENTS[code.toUpperCase()] ?? match
  ));
}

// Use the platform's form serializer, including spaces, punctuation, and USV
// conversion. URI-component encoding is not byte-equivalent to searchParams.
export function encodeUrlSearchParam(value) {
  return new URLSearchParams([['', String(value)]]).toString().slice(1);
}

function normalizeOne(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || !PLACEHOLDER_NAME.test(input.placeholder ?? '')
    || !ARGUMENT_NAME.test(input.argumentName ?? '')) {
    throw new TypeError('application URL binding identity is invalid');
  }
  if (input.kind === 'uri-component-argument') {
    return {
      kind: input.kind,
      placeholder: input.placeholder,
      argumentName: input.argumentName,
      encoding: 'uri-component',
    };
  }
  if (input.kind === 'angular-query-value') {
    if (!QUERY_KEY.test(input.queryKey ?? '')) {
      throw new TypeError('application URL query binding key is invalid');
    }
    return {
      kind: input.kind,
      placeholder: input.placeholder,
      argumentName: input.argumentName,
      queryKey: input.queryKey,
      encoding: 'angular-http-url-encoding-codec',
    };
  }
  if (input.kind === 'url-search-param-value') {
    return {
      kind: input.kind,
      placeholder: input.placeholder,
      argumentName: input.argumentName,
      queryKey: boundedString(input.queryKey, 'queryKey', 512),
      encoding: 'form-url-encoded',
    };
  }
  if (input.kind === 'strict-equality-choice') {
    if (input.operator !== '===' && input.operator !== '!==') {
      throw new TypeError('application URL choice operator is invalid');
    }
    return {
      kind: input.kind,
      placeholder: input.placeholder,
      argumentName: input.argumentName,
      operator: input.operator,
      comparedValue: boundedString(input.comparedValue, 'comparedValue', 256),
      whenTrue: boundedString(input.whenTrue, 'whenTrue', 2_048),
      whenFalse: boundedString(input.whenFalse, 'whenFalse', 2_048),
    };
  }
  throw new TypeError('application URL binding kind is unsupported');
}

export function normalizeApplicationUrlBindings(bindings = []) {
  if (!Array.isArray(bindings) || bindings.length > MAX_BINDINGS) {
    throw new TypeError('application URL binding budget is invalid');
  }
  const normalized = bindings.map(normalizeOne);
  if (new Set(normalized.map(binding => binding.placeholder)).size !== normalized.length) {
    throw new TypeError('application URL binding placeholders are not unique');
  }
  return normalized;
}

export function validateApplicationUrlBindings(urlTemplate, bindings = []) {
  const normalized = normalizeApplicationUrlBindings(bindings);
  const placeholderOccurrences = [...String(urlTemplate ?? '').matchAll(/\{([^}]+)\}/gu)]
    .map(match => match[1]);
  const placeholders = [...new Set(placeholderOccurrences)];
  const explicit = normalized.map(binding => binding.placeholder);
  if (explicit.some(name => !placeholders.includes(name))) {
    throw new TypeError('application URL binding references a missing placeholder');
  }
  for (const binding of normalized) {
    if (placeholderOccurrences.filter(name => name === binding.placeholder).length !== 1) {
      throw new TypeError('application URL binding placeholder occurrence is invalid');
    }
    if (binding.kind === 'angular-query-value' || binding.kind === 'url-search-param-value') {
      const query = String(urlTemplate).split('?', 2)[1]?.split('#', 1)[0] ?? '';
      const encode = binding.kind === 'angular-query-value' ? encodeAngularHttpParam : encodeUrlSearchParam;
      const expected = `${encode(binding.queryKey)}={${binding.placeholder}}`;
      if (!query.split('&').includes(expected)) {
        throw new TypeError('application URL query binding does not match its encoded key');
      }
    }
  }
  return normalized;
}

export function materializeApplicationUrl({ urlTemplate, urlBindings = [], arguments: supplied = {} } = {}) {
  const bindings = validateApplicationUrlBindings(urlTemplate, urlBindings);
  if (!supplied || typeof supplied !== 'object' || Array.isArray(supplied)) {
    throw new TypeError('application URL arguments are invalid');
  }
  const explicit = new Map(bindings.map(binding => [binding.placeholder, binding]));
  let unresolved = false;
  const raw = String(urlTemplate).replace(/\{([^}]+)\}/gu, (_match, placeholder) => {
    const binding = explicit.get(placeholder);
    const argumentName = binding?.argumentName ?? placeholder;
    if (!Object.hasOwn(supplied, argumentName)) {
      unresolved = true;
      return `{${placeholder}}`;
    }
    const value = String(supplied[argumentName]);
    if (!binding) return encodeURIComponent(value);
    if (binding.kind === 'uri-component-argument') return encodeURIComponent(value);
    if (binding.kind === 'angular-query-value') return encodeAngularHttpParam(value);
    if (binding.kind === 'url-search-param-value') return encodeUrlSearchParam(value);
    const equal = value === binding.comparedValue;
    const condition = binding.operator === '===' ? equal : !equal;
    return condition ? binding.whenTrue : binding.whenFalse;
  });
  return unresolved ? null : raw;
}

export function urlBindingsDigestInput(bindings = []) {
  return canonicalJson(normalizeApplicationUrlBindings(bindings));
}

export const applicationUrlBindingLimits = Object.freeze({ maxBindings: MAX_BINDINGS });
