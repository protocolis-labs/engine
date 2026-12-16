// The owner's legacy headless lane opens the frozen Firefox factory directly.
// Carry the broker's final authority callback across that factory's awaits to
// the actual Marionette write, without changing its payloads or pinned source.
import { AsyncLocalStorage } from 'node:async_hooks';

const release = new AsyncLocalStorage();
const guarded = new WeakSet();
const revoked = error => ['broker_site_locked', 'broker_entry_absent', 'broker_locked'].includes(error?.code);

export function checkFirefoxReleaseWrite(method, params) {
  const context = release.getStore();
  if (method === 'WebAuthn:AddCredential'
    || (context?.register && (method === 'WebAuthn:AddVirtualAuthenticator'
      || (method === 'WebAuthn:SetUserVerified' && params?.isUserVerified === true)))) context?.beforeRelease?.();
}

export function guardRawFirefoxRelease(environment) {
  if (!environment || environment.kernel !== 'firefox' || environment.remote === true
    || environment.supportsSiteLockRelease === true || guarded.has(environment)) return;
  guarded.add(environment);
  let context = null;
  const original = { arm: environment.arm, rearm: environment.rearm,
    disarm: environment.disarm, dispose: environment.dispose };
  environment.arm = function (payload, options = {}) {
    const next = typeof options.beforeRelease === 'function'
      ? { beforeRelease: options.beforeRelease, register: payload?.register === true } : null;
    context = next;
    const result = release.run(next ? { ...next, arming: environment } : null,
      () => Reflect.apply(original.arm, this, [payload, options]));
    return Promise.resolve(result).catch(error => { context = null; throw error; });
  };
  environment.rearm = function (...args) {
    const result = release.run(context, () => Reflect.apply(original.rearm, this, args));
    return Promise.resolve(result).catch(async error => {
      if (revoked(error)) {
        context = null;
        // The frozen factory's existing disarm clears the held key before its
        // removal awaits, then verifies removal or taints the browser.
        await Reflect.apply(original.disarm, environment, []);
      }
      throw error;
    });
  };
  for (const method of ['disarm', 'dispose']) {
    if (typeof original[method] !== 'function') continue;
    environment[method] = function (...args) {
      // An arm may first disarm its previous window inside the frozen factory.
      // That internal cleanup must not erase the replacement window's check.
      if (release.getStore()?.arming !== environment) context = null;
      return Reflect.apply(original[method], this, args);
    };
  }
}
