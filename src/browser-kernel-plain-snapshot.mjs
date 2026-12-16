import { types } from 'node:util';

const MAX_DEPTH = 64;
const MAX_NODES = 100_000;
const MAX_BYTES = 4 * 1024 * 1024;
const FUNCTION_BIND = Function.prototype.bind;

/**
 * Wraps synchronous port results before awaiting so an untrusted object is not
 * implicitly treated as a thenable. Genuine Promises remain supported.
 */
export async function settleBrowserKernelPortValue(value) {
  if (types.isPromise(value)) {
    return Object.freeze({ value: await value });
  }
  return Object.freeze({ value });
}

/** Copies only inert JSON-like records for authority-bound Browser Kernel ABIs. */
export function snapshotBrowserKernelPlainData(value, { fail, code, field }) {
  const seen = new WeakSet();
  const budget = { nodes: 0, bytes: 0 };
  const consumeBytes = (candidate, path) => {
    budget.bytes += Buffer.byteLength(candidate, 'utf8');
    if (budget.bytes > MAX_BYTES) fail(code, `${path} exceeds the snapshot byte budget`);
  };
  const copy = (candidate, path, depth) => {
    budget.nodes += 1;
    if (budget.nodes > MAX_NODES) fail(code, `${path} exceeds the snapshot node budget`);
    if (depth > MAX_DEPTH) fail(code, `${path} exceeds the snapshot depth budget`);
    if (candidate === null) return null;
    if (typeof candidate === 'string') {
      consumeBytes(candidate, path);
      return candidate;
    }
    if (typeof candidate === 'boolean') return candidate;
    if (typeof candidate === 'number' && Number.isFinite(candidate) && !Object.is(candidate, -0)) {
      return candidate;
    }
    if (typeof candidate !== 'object' || types.isProxy(candidate)) {
      fail(code, `${path} is not inert plain data`);
    }
    if (seen.has(candidate)) fail(code, `${path} contains a cycle`);
    seen.add(candidate);
    if (Array.isArray(candidate)) {
      if (Object.getPrototypeOf(candidate) !== Array.prototype) {
        fail(code, `${path} is not a standard array`);
      }
      const keys = Reflect.ownKeys(candidate);
      if (keys.some(key => typeof key !== 'string') || keys.length !== candidate.length + 1
        || !keys.includes('length')) {
        fail(code, `${path} is sparse or decorated`);
      }
      const descriptors = Object.getOwnPropertyDescriptors(candidate);
      const length = descriptors.length;
      if (!length || !Object.hasOwn(length, 'value') || length.value !== candidate.length
        || length.enumerable !== false || typeof length.writable !== 'boolean'
        || length.configurable !== false) {
        fail(code, `${path} has an invalid length descriptor`);
      }
      const output = [];
      for (let index = 0; index < candidate.length; index += 1) {
        const key = String(index);
        const descriptor = descriptors[key];
        if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
          fail(code, `${path}.${key} is not an enumerable data element`);
        }
        output.push(copy(descriptor.value, `${path}.${key}`, depth + 1));
      }
      seen.delete(candidate);
      return Object.freeze(output);
    }
    if (Object.getPrototypeOf(candidate) !== Object.prototype) {
      fail(code, `${path} is not an inert plain record`);
    }
    const keys = Reflect.ownKeys(candidate);
    if (keys.some(key => typeof key !== 'string')) fail(code, `${path} contains a symbol key`);
    const descriptors = Object.getOwnPropertyDescriptors(candidate);
    const output = {};
    for (const key of keys.sort()) {
      consumeBytes(key, `${path}.<key>`);
      const descriptor = descriptors[key];
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
        fail(code, `${path}.${key} is an accessor`);
      }
      Object.defineProperty(output, key, {
        value: copy(descriptor.value, `${path}.${key}`, depth + 1),
        enumerable: true,
        writable: false,
        configurable: false,
      });
    }
    seen.delete(candidate);
    return Object.freeze(output);
  };
  return copy(value, field, 0);
}

export function snapshotBrowserKernelExactRecord(value, keys, options) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)
    || Array.isArray(value)) {
    options.fail(options.code, `${options.field} has an invalid fixed shape`);
  }
  const snapshot = snapshotBrowserKernelPlainData(value, options);
  if (snapshot === null || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    options.fail(options.code, `${options.field} has an invalid fixed shape`);
  }
  const actual = Object.keys(snapshot).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])) {
    options.fail(options.code, `${options.field} has an invalid fixed shape`);
  }
  return snapshot;
}

export function snapshotBrowserKernelShallowRecord(value, { fail, code, field }) {
  if (!value || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail(code, `${field} is not an inert plain record`);
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length + 1 > MAX_NODES) fail(code, `${field} exceeds the snapshot node budget`);
  if (keys.some(key => typeof key !== 'string')) fail(code, `${field} contains a symbol key`);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const output = {};
  let bytes = 0;
  for (const key of keys.sort()) {
    bytes += Buffer.byteLength(key, 'utf8');
    if (bytes > MAX_BYTES) fail(code, `${field} exceeds the snapshot byte budget`);
    const descriptor = descriptors[key];
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      fail(code, `${field}.${key} is an accessor`);
    }
    Object.defineProperty(output, key, {
      value: descriptor.value,
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
  return Object.freeze(output);
}

export function snapshotBrowserKernelExactShallowRecord(value, keys, options) {
  const snapshot = snapshotBrowserKernelShallowRecord(value, options);
  const actual = Object.keys(snapshot).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])) {
    options.fail(options.code, `${options.field} has an invalid fixed shape`);
  }
  return snapshot;
}

/**
 * Captures selected data properties and methods from a resource object without
 * invoking getters or proxy traps. Methods may live on an ordinary prototype;
 * the returned functions are bound to the original resource.
 */
export function snapshotBrowserKernelResourceRecord(
  value,
  { data = [], optionalData = [], methods = [] },
  { fail, code, field },
) {
  if (!value || (typeof value !== 'object' && typeof value !== 'function')
    || types.isProxy(value)) {
    fail(code, `${field} is not an inert resource object`);
  }
  const missing = Object.freeze({});
  const findDataDescriptor = (name, required = true) => {
    let current = value;
    let depth = 0;
    while (current !== null) {
      if (depth > MAX_DEPTH || types.isProxy(current)) {
        fail(code, `${field}.${name} has an unsafe prototype chain`);
      }
      const descriptor = Object.getOwnPropertyDescriptor(current, name);
      if (descriptor !== undefined) {
        if (!Object.hasOwn(descriptor, 'value')) {
          fail(code, `${field}.${name} is an accessor`);
        }
        return descriptor.value;
      }
      current = Object.getPrototypeOf(current);
      depth += 1;
    }
    if (required) fail(code, `${field}.${name} is unavailable`);
    return missing;
  };
  const output = {};
  for (const name of data) {
    Object.defineProperty(output, name, {
      value: findDataDescriptor(name), enumerable: true, writable: false, configurable: false,
    });
  }
  for (const name of optionalData) {
    const candidate = findDataDescriptor(name, false);
    if (candidate === missing) continue;
    Object.defineProperty(output, name, {
      value: candidate, enumerable: true, writable: false, configurable: false,
    });
  }
  for (const name of methods) {
    const method = findDataDescriptor(name);
    if (typeof method !== 'function' || types.isProxy(method)) {
      fail(code, `${field}.${name} is not an inert callable`);
    }
    Object.defineProperty(output, name, {
      value: Reflect.apply(FUNCTION_BIND, method, [value]),
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
  return Object.freeze(output);
}
