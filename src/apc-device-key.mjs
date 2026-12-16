import { hostname } from 'node:os';
// The access key is sent exactly once. Error objects never contain server bodies or credentials.
export async function exchangeDeviceKey(accessKey, origin, client, fetchImpl = fetch, hostName = hostname()) {
  let url; try { url = new URL(origin); if (url.protocol !== 'https:' || url.origin !== origin || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw 0; } catch { throw Object.assign(new Error('Confirm an HTTPS cloud origin before connecting.'), {code:'invalid_origin'}); }
  if (typeof accessKey !== 'string' || !/^prk_[A-Za-z0-9_-]{1,4092}$/.test(accessKey)) throw Object.assign(new Error('Invalid access key. Paste the key from your email.'), {code:'invalid_access_key'});
  const deviceName = hostName.replace(/[^A-Za-z0-9 ._-]/g, '').slice(0, 60) || 'Device';
  let res, data;
  try {
    res = await fetchImpl(new URL('/v1/device-keys', url), {method:'POST', redirect:'manual', signal:AbortSignal.timeout(15000), headers:{authorization:`Bearer ${accessKey}`, 'content-type':'application/json', accept:'application/json'}, body:JSON.stringify({deviceName,client})});
    if (res.status >= 300 && res.status < 400) throw 0;
    const reader = res.body.getReader(); let size=0, parts=[];
    while (true) { const {done,value} = await reader.read(); if (done) break; size += value.length; if (size > 16384) { await reader.cancel(); throw 0; } parts.push(value); }
    data = JSON.parse(Buffer.concat(parts).toString('utf8'));
  } catch { throw Object.assign(new Error('Connection outcome is uncertain. Do not retry automatically; check Connected devices.'), {code:'exchange_uncertain'}); }
  if (res.status === 401 && data?.error === 'invalid_access_key') throw Object.assign(new Error('Invalid or expired access key. Paste the key from your email.'), {code:'invalid_access_key'});
  if (res.status === 409 && data?.error === 'device_limit') throw Object.assign(new Error('Device limit reached. Disconnect a device before connecting this one.'), {code:'device_limit'});
  if (res.status !== 201 || typeof data?.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(data.deviceId) || typeof data?.deviceKey !== 'string' || !/^psk_[A-Za-z0-9_-]{1,4092}$/.test(data.deviceKey) || typeof data?.createdAt !== 'string' || !Number.isFinite(Date.parse(data.createdAt))) throw Object.assign(new Error('Connection outcome is uncertain. Do not retry automatically; check Connected devices.'), {code:'exchange_uncertain'});
  return data.deviceKey;
}
