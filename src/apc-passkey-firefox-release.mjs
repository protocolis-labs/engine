// Broker release checks belong at the session boundary, after the frozen
// Firefox environment has finished its asynchronous authenticator setup.
import { openFirefoxPasskeyEnvironment } from './apc-passkey-firefox.mjs';

const revoked = error => ['broker_site_locked', 'broker_entry_absent', 'broker_locked'].includes(error?.code);

export async function openFirefoxReleaseEnvironment(port, options) {
  if (!port || typeof port.openSession !== 'function') return null;
  let beforeRelease, registering = false;
  const sessions = new WeakMap();
  const openSession = async () => {
    const client = await port.openSession();
    if (!client || typeof client !== 'object') return client;
    if (!sessions.has(client)) sessions.set(client, new Proxy({}, {
      get(_target, name) {
        if (name === 'send') return (method, params, ...rest) => {
          if (method === 'WebAuthn:AddCredential'
            || (registering && (method === 'WebAuthn:AddVirtualAuthenticator'
              || (method === 'WebAuthn:SetUserVerified' && params?.isUserVerified === true)))) beforeRelease?.();
          return Reflect.apply(client.send, client, [method, params, ...rest]);
        };
        const value = Reflect.get(client, name, client);
        return typeof value === 'function' ? value.bind(client) : value;
      },
    }));
    return sessions.get(client);
  };
  // Forward live port/session properties without mutating the shared borrowed
  // Marionette client, which may be frozen and used by other custody paths.
  const wrappedPort = new Proxy({}, { get(_target, name) {
    if (name === 'openSession') return openSession;
    const value = Reflect.get(port, name, port);
    return typeof value === 'function' ? value.bind(port) : value;
  } });
  const environment = await openFirefoxPasskeyEnvironment(wrappedPort, options);
  if (!environment) return environment;
  const clear = () => { beforeRelease = undefined; registering = false; };
  return new Proxy(environment, { get(_target, name) {
    if (name === 'supportsSiteLockRelease') return true;
    if (name === 'arm') return async (payload, { beforeRelease: check } = {}) => {
      beforeRelease = check;
      registering = payload?.register === true;
      try { return await environment.arm(payload); }
      catch (error) { clear(); throw error; }
    };
    if (name === 'rearm') return async () => {
      try { return await environment.rearm(); }
      catch (error) {
        if (revoked(error)) {
          // The original environment owns key deletion and verified removal.
          // Its disarm also clears its held credential before awaiting I/O.
          try { await environment.disarm(); } finally { clear(); }
        }
        throw error;
      }
    };
    if (name === 'disarm' || name === 'dispose') return async (...args) => {
      try { return await Reflect.apply(environment[name], environment, args); }
      finally { clear(); }
    };
    const value = Reflect.get(environment, name, environment);
    return typeof value === 'function' ? value.bind(environment) : value;
  } });
}
