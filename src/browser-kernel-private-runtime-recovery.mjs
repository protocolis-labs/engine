// Shared runtime cleanup ownership without importing execution, journals, or
// SQLite. The source module re-exports this same class and the same WeakMap-
// backed functions; crossing an import boundary must not fork owner identity.
import { types as utilTypes } from 'node:util';

const RECOVERY_OWNERS = new WeakMap();
const OWNER_HANDLES = new WeakMap();

export class BrowserKernelProductRuntimeBundleSourceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProductRuntimeBundleSourceError';
    this.code = code;
  }
}

function fail(code, message) { throw new BrowserKernelProductRuntimeBundleSourceError(code, message); }

export function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || utilTypes.isProxy(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has an invalid fixed shape`);
  }
  const actual = Reflect.ownKeys(value);
  if (actual.some(key => typeof key !== 'string') || actual.length !== keys.length
    || [...actual].sort().some((key, index) => key !== [...keys].sort()[index])) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has an invalid fixed shape`);
  }
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) {
      fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has an accessor or hidden field`);
    }
  }
  return value;
}

export function checkedOwner(value, field) {
  if (value === null) return null;
  exact(value, ['destroy'], field);
  if (typeof value.destroy !== 'function') fail('browser_kernel_product_runtime_bundle_source_invalid', `${field}.destroy must be APC-owned`);
  if (!OWNER_HANDLES.has(value)) OWNER_HANDLES.set(value, Object.freeze({ destroy: value.destroy.bind(value) }));
  return OWNER_HANDLES.get(value);
}

export function createRuntimeOwner(owners) {
  const retained = [...new Set(owners.filter(Boolean))];
  const completed = new Set();
  let flight = null;
  const owner = Object.freeze({
    destroy() {
      if (flight !== null) return flight;
      flight = (async () => {
        let firstError = null;
        for (const handle of [...retained].reverse()) {
          if (completed.has(handle)) continue;
          try { await handle.destroy(); completed.add(handle); } catch (error) { firstError ??= error; }
        }
        if (firstError) throw firstError;
      })().finally(() => { if (completed.size !== retained.length) flight = null; });
      return flight;
    },
    drain() { return owner.destroy(); },
    remainingOwnerCount() { return retained.length - completed.size; },
  });
  return owner;
}

export function preserveRecovery(error, owner) {
  if (error && (typeof error === 'object' || typeof error === 'function')) {
    RECOVERY_OWNERS.set(error, owner);
    return error;
  }
  const wrapped = new BrowserKernelProductRuntimeBundleSourceError(
    'browser_kernel_product_runtime_bundle_cleanup_incomplete',
    'runtime preparation failed and cleanup remains incomplete',
  );
  wrapped.cause = error;
  RECOVERY_OWNERS.set(wrapped, owner);
  return wrapped;
}

export function browserKernelProductRuntimeBundleSourceRecoveryOwner(error) {
  return error && typeof error === 'object' ? RECOVERY_OWNERS.get(error) ?? null : null;
}

/** Carries failed cleanup across installed contributors into plan allocation. */
export function retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, owner) {
  const retained = checkedOwner(owner, 'runtime contributor recovery owner');
  if (retained === null) return error;
  const prior = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
  return preserveRecovery(error, createRuntimeOwner([prior, retained]));
}

export function forgetRecovery(error) { RECOVERY_OWNERS.delete(error); }
