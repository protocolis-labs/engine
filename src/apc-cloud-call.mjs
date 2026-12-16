// The APC Cloud request and what its failures mean, apart from the command renderer (apc-cloud-route.mjs): a module that
// only needs to reach the server (the shared corpus, apc-corpus-client.mjs) imports this and none of the renderer's graph.
// Moved out of apc-cloud-route.mjs unchanged, which re-exports it.
import { createHash } from 'node:crypto';
import { readCloudSettings, readBoundCloudKey } from './apc-settings.mjs';

const USER_AGENT = 'apc-cloud-client/1';
export const cloudKeyOf = route => readCloudSettings(route.options).keySet
  ? readBoundCloudKey(route.url, route.options)
  : { ok: false, code: 'cloud_key_missing', error: 'Save the APC Cloud API key in Engine settings for the confirmed server origin first.' };
export const cloudFingerprint = (route, key) => createHash('sha256').update(`${route.url}\0${key}`).digest('hex').slice(0, 24);
export const cloudHost = route => new URL(route.url).host;
export const cloudJson = text => { try { return JSON.parse(text); } catch { return null; } };
const keyOf = cloudKeyOf, fingerprint = cloudFingerprint, host = cloudHost, json = cloudJson;

// CORPUS33: a saved key is this computer's tenant identity wherever its pages run (the shared corpus, apc-corpus-client.mjs).
export function cloudAccount(options = {}) {
  const cloud = readCloudSettings(options);
  return cloud.keySet ? { url: cloud.url, keyFile: cloud.keyFile, options } : null;
}

export async function call(route, pathname, { method = 'GET', body, fetchImpl = fetch, timeoutMs = 15_000, auth = true, expectedFingerprint } = {}) {
  let url;
  try {
    const origin = new URL(route.url);
    if (origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash || !['http:', 'https:'].includes(origin.protocol)) throw Error('invalid origin');
    if (typeof pathname !== 'string' || !pathname.startsWith('/') || pathname.startsWith('//') || /[\\\x00-\x20\x7f#]/.test(pathname)) throw Error('invalid path');
    url = new URL(pathname, origin.origin);
    if (url.origin !== origin.origin || url.username || url.password || url.hash) throw Error('origin mismatch');
  } catch { return { status: 0, text: '', failure: { code: 'cloud_protocol', error: 'Invalid cloud origin or request path.' } }; }
  const headers = { accept: 'application/json', 'user-agent': USER_AGENT };
  if (auth) {
    const bound = keyOf(route);
    if (!bound.ok) return { status: 0, text: '', failure: bound };
    if (expectedFingerprint !== undefined && fingerprint(route, bound.key) !== expectedFingerprint)
      return { status: 0, text: '', failure: { code: 'cloud_key_changed', error: 'The APC Cloud key changed during this request.' } };
    headers.authorization = `Bearer ${bound.key}`;
  }
  if (body !== undefined) headers['content-type'] = 'application/json';
  try {
    const response = await fetchImpl(url, { method, headers, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (response.status >= 300 && response.status < 400) return { status: 0, text: '', failure: { code: 'cloud_redirect', error: 'Cloud redirect refused.' } };
    let text;
    if (response.body?.getReader) {
      const reader = response.body.getReader(), chunks = []; let size = 0;
      while (true) { const part = await reader.read(); if (part.done) break; size += part.value.length; if (size > 1048576) { await reader.cancel(); throw Error('response too large'); } chunks.push(part.value); }
      text = Buffer.concat(chunks).toString('utf8');
    } else { text = await response.text(); if (Buffer.byteLength(text) > 1048576) throw Error('response too large'); }
    return { status: response.status, text, retryAfter: response.headers?.get?.('retry-after') ?? null };
  } catch (error) {
    return { status: 0, text: '', timedOut: error?.name === 'TimeoutError' || error?.name === 'AbortError' };
  }
}
export { call as cloudCall };

// What a non-200 answer means, said once for every caller.
export function cloudFailure(route, answer, label) {
  if (answer.failure) return { code: answer.failure.code, error: answer.failure.error };
  const where = host(route), reported = json(answer.text)?.error;
  const error = typeof reported === 'string' && /^[a-z0-9_]{1,80}$/.test(reported) ? reported : null;
  if (answer.status === 0) return { code: 'cloud_unreachable', error: answer.timedOut ? `${where} did not answer in time.` : `Could not reach ${where}.` };
  if (answer.status === 401 && error === 'device_revoked') return { code: 'device_revoked', error: 'This machine was disconnected; paste your key again to reconnect.' };
  if (answer.status === 401) return { code: 'cloud_key_rejected', error: `${where} did not accept the APC Cloud API key (Engine settings).` };
  if (answer.status === 403) return { code: 'cloud_access_closed', error: `${where} refused this key now${error ? ` (${error})` : ''}: access is not currently permitted.` };
  if (answer.status === 404) return { code: 'cloud_not_found', error: `${where} does not offer this endpoint or record${error ? ` (${error})` : ''}.` };
  if (answer.status === 429) return { code: 'cloud_rate_limited', error: `${where} is rate-limiting this key${answer.retryAfter ? `; try again in ${answer.retryAfter} s` : ''}.` };
  if (answer.status === 400) return { code: 'cloud_refused', error: `${where} refused the request${error ? ` (${error})` : ''}: check the operation and its supported fields.` };
  if (answer.status === 502) return { code: 'cloud_engine_failed', error: `${where} could not complete the engine request${error ? ` (${error})` : ''}.` };
  if (answer.status === 504) return { code: 'cloud_timeout', error: `${where} stopped the command at its time limit.` };
  return { code: 'cloud_error', error: `${where} answered ${answer.status}${error ? ` (${error})` : ''}.` };
}
