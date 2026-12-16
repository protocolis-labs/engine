import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/u;
const ARRAY_METHODS = new Set([
  'at',
  'concat',
  'entries',
  'every',
  'filter',
  'find',
  'findIndex',
  'findLast',
  'findLastIndex',
  'flat',
  'flatMap',
  'forEach',
  'includes',
  'indexOf',
  'join',
  'keys',
  'lastIndexOf',
  'map',
  'reduce',
  'reduceRight',
  'slice',
  'some',
  'toReversed',
  'toSorted',
  'toSpliced',
  'values',
  'with',
]);

const sha256 = value => createHash('sha256').update(value).digest('hex');

function assertCanonicalTree(value, path = '$', seen = new WeakSet()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0)) {
      throw new TypeError(`query input contains a non-canonical number at ${path}`);
    }
    return;
  }
  if (!value || typeof value !== 'object') {
    throw new TypeError(`query input contains an unsupported value at ${path}`);
  }
  if (seen.has(value)) throw new TypeError(`query input contains a cycle or alias at ${path}`);
  seen.add(value);
  const isArray = Array.isArray(value);
  if (!isArray && Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError(`query input must contain only plain objects and arrays at ${path}`);
  }
  const keys = Reflect.ownKeys(value);
  if (keys.some(key => typeof key !== 'string')) {
    throw new TypeError(`query input contains a symbol key at ${path}`);
  }
  if (isArray) {
    const expected = [...Array(value.length).keys()].map(String);
    const enumerable = Object.keys(value);
    if (enumerable.length !== expected.length
      || enumerable.some((key, index) => key !== expected[index])) {
      throw new TypeError(`query input contains a sparse or extended array at ${path}`);
    }
  }
  for (const key of keys) {
    if (isArray && key === 'length') continue;
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) {
      throw new TypeError(`query input contains an accessor or hidden property at ${path}.${key}`);
    }
    assertCanonicalTree(descriptor.value, `${path}.${key}`, seen);
  }
}

export function canonicalizeTacticQueryInput(input) {
  assertCanonicalTree(input);
  return JSON.parse(canonicalJson(input));
}

function kindObservation(value) {
  if (value === null) return { kind: 'null' };
  if (Array.isArray(value)) return { kind: 'array', length: value.length };
  if (value && typeof value === 'object') return { kind: 'object' };
  return { kind: typeof value, value };
}

function descriptorObservation(descriptor) {
  if (!descriptor) return { present: false };
  return {
    present: true,
    configurable: descriptor.configurable,
    enumerable: descriptor.enumerable,
    writable: descriptor.writable,
    value: kindObservation(descriptor.value),
  };
}

function traceKey(entry) {
  return canonicalJson({ operation: entry.operation, path: entry.path, key: entry.key ?? null });
}

function runQueryOnce({ input, query }) {
  const entries = new Map();
  const proxyCache = new WeakMap();
  const proxies = new WeakSet();
  const record = entry => {
    const key = traceKey(entry);
    const prior = entries.get(key);
    if (prior && canonicalJson(prior.observation) !== canonicalJson(entry.observation)) {
      throw new TypeError('query observed inconsistent immutable input state');
    }
    entries.set(key, entry);
  };
  const wrap = (value, path) => {
    if (!value || typeof value !== 'object') return value;
    const cached = proxyCache.get(value);
    if (cached) return cached;
    const proxy = new Proxy(value, {
      get(target, key, receiver) {
        if (typeof key === 'symbol') {
          if (Array.isArray(target) && key === Symbol.iterator) {
            record({ operation: 'builtin', path, key: '@@iterator', observation: 'array_iterator' });
            return Array.prototype[Symbol.iterator];
          }
          throw new TypeError('query attempted an unsupported symbol read');
        }
        const descriptor = Object.getOwnPropertyDescriptor(target, key);
        if (!descriptor) {
          if (Array.isArray(target) && key === 'constructor') {
            record({ operation: 'builtin', path, key, observation: 'array_constructor' });
            return Array;
          }
          if (Array.isArray(target) && ARRAY_METHODS.has(key)
            && typeof Array.prototype[key] === 'function') {
            record({ operation: 'builtin', path, key, observation: `array_method:${key}` });
            return Array.prototype[key];
          }
          record({ operation: 'value', path: [...path, key], observation: { kind: 'missing' } });
          if (Reflect.has(target, key)) {
            throw new TypeError('query attempted an unsupported inherited property read');
          }
          return Reflect.get(target, key, receiver);
        }
        const child = Reflect.get(target, key, receiver);
        record({ operation: 'value', path: [...path, key], observation: kindObservation(child) });
        return wrap(child, [...path, key]);
      },
      has(target, key) {
        if (typeof key !== 'string') throw new TypeError('query attempted an unsupported symbol membership test');
        record({ operation: 'has', path, key, observation: Reflect.has(target, key) });
        return Reflect.has(target, key);
      },
      ownKeys(target) {
        const keys = Reflect.ownKeys(target);
        if (keys.some(key => typeof key !== 'string')) throw new TypeError('query observed a symbol key');
        record({ operation: 'ownKeys', path, observation: keys });
        return keys;
      },
      getOwnPropertyDescriptor(target, key) {
        if (typeof key !== 'string') throw new TypeError('query attempted an unsupported symbol descriptor read');
        const descriptor = Reflect.getOwnPropertyDescriptor(target, key);
        record({ operation: 'hasOwn', path, key, observation: descriptorObservation(descriptor) });
        if (!descriptor || !Object.hasOwn(descriptor, 'value')) return descriptor;
        return { ...descriptor, value: wrap(descriptor.value, [...path, key]) };
      },
      getPrototypeOf(target) {
        const observation = Array.isArray(target) ? 'array' : 'object';
        record({ operation: 'prototype', path, observation });
        return Reflect.getPrototypeOf(target);
      },
      set() {
        throw new TypeError('query attempted to mutate its input');
      },
      deleteProperty() {
        throw new TypeError('query attempted to mutate its input');
      },
      defineProperty() {
        throw new TypeError('query attempted to mutate its input');
      },
      setPrototypeOf() {
        throw new TypeError('query attempted to mutate its input');
      },
      preventExtensions() {
        throw new TypeError('query attempted to mutate its input');
      },
    });
    proxyCache.set(value, proxy);
    proxies.add(proxy);
    return proxy;
  };
  const proxied = wrap(input, []);
  const result = query(proxied);
  const inspectOutput = (value, seen = new WeakSet()) => {
    if (!value || typeof value !== 'object') return;
    if (proxies.has(value)) throw new TypeError('query result escaped a proxied input object');
    if (seen.has(value)) throw new TypeError('query result contains a cycle or alias');
    seen.add(value);
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') throw new TypeError('query result contains a symbol key');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) {
        throw new TypeError('query result contains an accessor');
      }
      inspectOutput(descriptor.value, seen);
    }
  };
  inspectOutput(result);
  const canonicalResult = canonicalizeTacticQueryInput(result);
  const orderedEntries = [...entries.values()].sort((left, right) =>
    traceKey(left).localeCompare(traceKey(right)));
  return { result: canonicalResult, entries: orderedEntries };
}

function resolvePath(root, path) {
  let value = root;
  for (const key of path) {
    if (!value || typeof value !== 'object') return { found: false, value: undefined };
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) return { found: false, value: undefined };
    value = descriptor.value;
  }
  return { found: true, value };
}

function currentObservation(input, entry) {
  if (entry.operation === 'value') {
    if (entry.path.length === 0) return kindObservation(input);
    const parent = resolvePath(input, entry.path.slice(0, -1));
    if (!parent.found || !parent.value || typeof parent.value !== 'object') return { kind: 'missing' };
    const descriptor = Object.getOwnPropertyDescriptor(parent.value, entry.path.at(-1));
    return descriptor && Object.hasOwn(descriptor, 'value')
      ? kindObservation(descriptor.value)
      : { kind: 'missing' };
  }
  const container = resolvePath(input, entry.path);
  if (!container.found || !container.value || typeof container.value !== 'object') return { missingContainer: true };
  if (entry.operation === 'has') return Reflect.has(container.value, entry.key);
  if (entry.operation === 'hasOwn') {
    return descriptorObservation(Reflect.getOwnPropertyDescriptor(container.value, entry.key));
  }
  if (entry.operation === 'ownKeys') return Reflect.ownKeys(container.value);
  if (entry.operation === 'prototype') return Array.isArray(container.value) ? 'array' : 'object';
  if (entry.operation === 'builtin') {
    if (!Array.isArray(container.value)) return null;
    if (entry.key === '@@iterator') return 'array_iterator';
    if (entry.key === 'constructor') return 'array_constructor';
    return ARRAY_METHODS.has(entry.key) && typeof Array.prototype[entry.key] === 'function'
      ? `array_method:${entry.key}`
      : null;
  }
  return null;
}

export function traceTacticQuery({ tacticId, implementationSha256, input, query } = {}) {
  if (typeof tacticId !== 'string' || tacticId.length < 1 || tacticId.length > 200
    || !SHA256_RE.test(implementationSha256 ?? '') || typeof query !== 'function') {
    throw new TypeError('tactic query identity is invalid');
  }
  const canonicalInput = canonicalizeTacticQueryInput(input);
  const first = runQueryOnce({ input: canonicalInput, query });
  const second = runQueryOnce({ input: canonicalizeTacticQueryInput(input), query });
  if (canonicalJson(first) !== canonicalJson(second)) {
    throw new TypeError('tactic query is not deterministic');
  }
  const witnessCore = {
    schema: 'apc-tactic-query-read-witness.v1',
    root: kindObservation(canonicalInput),
    entries: first.entries,
  };
  const witness = {
    ...witnessCore,
    witnessSha256: sha256(`APC-TACTIC-QUERY-READ-WITNESS-V1\0${canonicalJson(witnessCore)}`),
  };
  const resultSha256 = sha256(`APC-TACTIC-QUERY-RESULT-V1\0${canonicalJson(first.result)}`);
  const core = {
    schema: 'apc-tactic-query-product.v1',
    tacticId,
    implementationSha256,
    inputSha256: sha256(`APC-TACTIC-QUERY-INPUT-V1\0${canonicalJson(canonicalInput)}`),
    result: first.result,
    resultSha256,
    witness,
    authority: false,
  };
  return {
    ...core,
    productSha256: sha256(`APC-TACTIC-QUERY-PRODUCT-V1\0${canonicalJson(core)}`),
  };
}

export function validateTacticQueryProduct(product, expected = {}) {
  const fail = () => { throw new TypeError('tactic query product is invalid'); };
  if (!product || product.schema !== 'apc-tactic-query-product.v1'
    || typeof product.tacticId !== 'string' || !SHA256_RE.test(product.implementationSha256 ?? '')
    || !SHA256_RE.test(product.inputSha256 ?? '') || !SHA256_RE.test(product.resultSha256 ?? '')
    || !SHA256_RE.test(product.productSha256 ?? '') || product.authority !== false
    || product.witness?.schema !== 'apc-tactic-query-read-witness.v1'
    || !SHA256_RE.test(product.witness?.witnessSha256 ?? '')
    || !Array.isArray(product.witness?.entries)) fail();
  if ((expected.tacticId !== undefined && product.tacticId !== expected.tacticId)
    || (expected.implementationSha256 !== undefined
      && product.implementationSha256 !== expected.implementationSha256)) fail();
  canonicalizeTacticQueryInput(product.result);
  const witnessCore = {
    schema: product.witness.schema,
    root: product.witness.root,
    entries: product.witness.entries,
  };
  if (sha256(`APC-TACTIC-QUERY-READ-WITNESS-V1\0${canonicalJson(witnessCore)}`)
    !== product.witness.witnessSha256
    || sha256(`APC-TACTIC-QUERY-RESULT-V1\0${canonicalJson(product.result)}`)
      !== product.resultSha256) fail();
  const core = {
    schema: product.schema,
    tacticId: product.tacticId,
    implementationSha256: product.implementationSha256,
    inputSha256: product.inputSha256,
    result: product.result,
    resultSha256: product.resultSha256,
    witness: product.witness,
    authority: product.authority,
  };
  if (sha256(`APC-TACTIC-QUERY-PRODUCT-V1\0${canonicalJson(core)}`) !== product.productSha256) fail();
  return JSON.parse(canonicalJson(product));
}

export function replayTacticQueryProduct({ product, input } = {}) {
  let validated;
  let canonicalInput;
  try {
    validated = validateTacticQueryProduct(product);
    canonicalInput = canonicalizeTacticQueryInput(input);
  } catch {
    return { status: 'refused', reasonCode: 'tactic_query_replay_input_invalid' };
  }
  if (canonicalJson(kindObservation(canonicalInput)) !== canonicalJson(validated.witness.root)) {
    return { status: 'red', reasonCode: 'tactic_query_root_changed' };
  }
  for (const entry of validated.witness.entries) {
    if (!entry || !Array.isArray(entry.path)
      || entry.path.some(key => typeof key !== 'string')
      || !['value', 'has', 'hasOwn', 'ownKeys', 'prototype', 'builtin'].includes(entry.operation)
      || (['has', 'hasOwn', 'builtin'].includes(entry.operation) && typeof entry.key !== 'string')) {
      return { status: 'refused', reasonCode: 'tactic_query_witness_invalid' };
    }
    if (canonicalJson(currentObservation(canonicalInput, entry)) !== canonicalJson(entry.observation)) {
      return {
        status: 'red',
        reasonCode: 'tactic_query_observation_changed',
        operation: entry.operation,
        path: entry.path,
        key: entry.key ?? null,
      };
    }
  }
  return {
    status: 'green',
    reasonCode: null,
    tacticId: validated.tacticId,
    productSha256: validated.productSha256,
    result: validated.result,
    resultSha256: validated.resultSha256,
    currentInputSha256: sha256(`APC-TACTIC-QUERY-INPUT-V1\0${canonicalJson(canonicalInput)}`),
    authority: false,
  };
}
