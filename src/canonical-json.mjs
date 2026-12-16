// The serialization core is adapted from the Apache-2.0 reference at
// cyberphone/json-canonicalization, commit
// 19d51d7fe467d4706a3ff08adf8a748f29fc21e0 (Copyright 2018 Anders Rundgren).
// APC adds a strict plain-I-JSON preflight and the verified RFC 8785 -0 erratum.

import { types as utilTypes } from 'node:util';

const DEFAULT_MAX_DEPTH = 64;
const DEFAULT_MAX_NODES = 100_000;
const DEFAULT_MAX_BYTES = 4 * 1024 * 1024;

export class CanonicalJsonError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CanonicalJsonError';
    this.code = code;
  }
}

function assertUnicodeScalarString(value, path) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new CanonicalJsonError('canonical_unicode_invalid', `lone high surrogate at ${path}`);
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CanonicalJsonError('canonical_unicode_invalid', `lone low surrogate at ${path}`);
    }
  }
}

function assertDataProperty(owner, key, path) {
  const descriptor = Object.getOwnPropertyDescriptor(owner, key);
  if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set) {
    throw new CanonicalJsonError('canonical_accessor_forbidden', `accessor property at ${path}`);
  }
  if (!descriptor.enumerable) {
    throw new CanonicalJsonError('canonical_property_hidden', `non-enumerable property at ${path}`);
  }
  return descriptor.value;
}

function preflight(value, { maxDepth, maxNodes }, state, path, depth) {
  state.nodes += 1;
  if (state.nodes > maxNodes) throw new CanonicalJsonError('canonical_node_budget', 'canonical JSON node budget exceeded');
  if (depth > maxDepth) throw new CanonicalJsonError('canonical_depth_budget', 'canonical JSON depth budget exceeded');

  if (value === null || typeof value === 'boolean') return;
  if (typeof value === 'string') {
    assertUnicodeScalarString(value, path);
    return;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new CanonicalJsonError('canonical_number_invalid', `nonfinite number at ${path}`);
    if (Object.is(value, -0)) throw new CanonicalJsonError('canonical_negative_zero', `negative zero at ${path}`);
    return;
  }
  if (typeof value !== 'object') {
    throw new CanonicalJsonError('canonical_type_invalid', `unsupported ${typeof value} at ${path}`);
  }
  if (utilTypes.isProxy(value)) {
    throw new CanonicalJsonError('canonical_proxy_forbidden', `proxy object at ${path}`);
  }

  if (state.seen.has(value)) throw new CanonicalJsonError('canonical_cycle', `cyclic value at ${path}`);
  state.seen.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new CanonicalJsonError('canonical_prototype_invalid', `nonstandard array prototype at ${path}`);
      }
      const keys = Reflect.ownKeys(value).filter(key => key !== 'length');
      if (keys.some(key => typeof key !== 'string') || keys.length !== value.length) {
        throw new CanonicalJsonError('canonical_array_shape', `sparse or decorated array at ${path}`);
      }
      for (let index = 0; index < value.length; index += 1) {
        if (!Object.hasOwn(value, index)) throw new CanonicalJsonError('canonical_array_sparse', `sparse array at ${path}`);
        preflight(assertDataProperty(value, String(index), `${path}[${index}]`), { maxDepth, maxNodes }, state, `${path}[${index}]`, depth + 1);
      }
      return;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new CanonicalJsonError('canonical_prototype_invalid', `non-plain object at ${path}`);
    }
    const keys = Reflect.ownKeys(value);
    if (keys.some(key => typeof key !== 'string')) {
      throw new CanonicalJsonError('canonical_symbol_forbidden', `symbol property at ${path}`);
    }
    for (const key of keys) {
      assertUnicodeScalarString(key, `${path}.<key>`);
      const child = assertDataProperty(value, key, `${path}.${key}`);
      preflight(child, { maxDepth, maxNodes }, state, `${path}.${key}`, depth + 1);
    }
  } finally {
    state.seen.delete(value);
  }
}

function serialize(value, chunks) {
  if (value === null || typeof value !== 'object') {
    chunks.push(JSON.stringify(value));
    return;
  }
  if (Array.isArray(value)) {
    chunks.push('[');
    for (let index = 0; index < value.length; index += 1) {
      if (index > 0) chunks.push(',');
      serialize(value[index], chunks);
    }
    chunks.push(']');
    return;
  }
  chunks.push('{');
  const keys = Object.keys(value).sort();
  for (let index = 0; index < keys.length; index += 1) {
    if (index > 0) chunks.push(',');
    const key = keys[index];
    chunks.push(JSON.stringify(key), ':');
    serialize(value[key], chunks);
  }
  chunks.push('}');
}

export function canonicalJson(value, {
  maxDepth = DEFAULT_MAX_DEPTH,
  maxNodes = DEFAULT_MAX_NODES,
  maxBytes = DEFAULT_MAX_BYTES,
} = {}) {
  if (![maxDepth, maxNodes, maxBytes].every(item => Number.isInteger(item) && item > 0)) {
    throw new CanonicalJsonError('canonical_budget_invalid', 'canonical JSON budgets must be positive integers');
  }
  preflight(value, { maxDepth, maxNodes }, { nodes: 0, seen: new Set() }, '$', 0);
  const chunks = [];
  serialize(value, chunks);
  const result = chunks.join('');
  if (Buffer.byteLength(result, 'utf8') > maxBytes) {
    throw new CanonicalJsonError('canonical_byte_budget', 'canonical JSON byte budget exceeded');
  }
  return result;
}
