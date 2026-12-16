import { readCloudSettings, cloudKeyUpdateStamp, setCloudKey, apcCloudKeyPath } from './apc-settings.mjs';
import { exchangeDeviceKey } from './apc-device-key.mjs';
const connecting = new Set();
export async function connectCloudKey(key, options = {}, fetchImpl = fetch, save = setCloudKey) {
  const lock = apcCloudKeyPath(options);
  if (connecting.has(lock)) throw Object.assign(new Error('A connection is already in progress.'), {code:'connection_busy'});
  connecting.add(lock);
  try {
    const cloud = readCloudSettings(options), origin = new URL(cloud.url).origin;
    if (options.for !== origin) throw Object.assign(new Error('Confirm the current cloud address before connecting.'), {code:'apc_cloud_key_address_changed'});
    if (cloud.keySet && cloud.boundOrigin !== origin) throw Object.assign(new Error('The saved key is bound to another or unknown address. Resolve that binding before connecting.'), {code:'apc_cloud_key_unbound'});
    const stamp = cloudKeyUpdateStamp(options);
    const deviceKey = await exchangeDeviceKey(key, origin, 'cli/1', fetchImpl);
    try { save(deviceKey, {...options, for: origin, expectedStamp: stamp}); }
    catch { throw Object.assign(new Error('A device was created, but the local save could not be confirmed. Check this machine’s connection and Connected devices before trying again.'), {code:'device_created_not_saved'}); }
  } finally { connecting.delete(lock); }
}
