// Private profile persistence shared by headless ownership and Broker's separate helper.
// No browser launch, window, rendering, or visual fallback lives here.
import { createHash, randomUUID } from 'node:crypto';
import { openSync, writeSync, fsyncSync, closeSync, renameSync, unlinkSync, readFileSync } from 'node:fs';
export const CHECKPOINT_SCHEMA = 'apc-identity-session-checkpoint.v1';
export const SHUTDOWN_SCHEMA = 'apc-identity-shutdown.v1';
export const sha256 = value => createHash('sha256').update(value).digest('hex');
const isPlainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export function writePrivateFile(file, text) {
  const temporary = `${file}.tmp-${process.pid}-${randomUUID().slice(0, 8)}`;
  const descriptor = openSync(temporary, 'w', 0o600);
  try {
    writeSync(descriptor, text);
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  try {
    renameSync(temporary, file);
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* already gone */ }
    throw error;
  }
}

export function readPrivateFile(file) {
  try { return readFileSync(file, 'utf8'); } catch { return null; }
}

export const removeFile = file => { try { unlinkSync(file); } catch { /* absent */ } };

function restorableCookie(cookie) {
  if (!isPlainObject(cookie) || typeof cookie.name !== 'string' || typeof cookie.value !== 'string'
    || typeof cookie.domain !== 'string' || cookie.name.length === 0 || cookie.domain.length === 0) return null;
  const base = { name: cookie.name, value: cookie.value, expires: -1, httpOnly: cookie.httpOnly === true,
    secure: cookie.secure === true, sameSite: ['Strict', 'Lax', 'None'].includes(cookie.sameSite) ? cookie.sameSite : 'Lax' };
  if (cookie.name.startsWith('__Host-')) {
    return { ...base, url: `https://${cookie.domain.replace(/^\./u, '')}/`, secure: true };
  }
  return { ...base, domain: cookie.domain, path: typeof cookie.path === 'string' ? cookie.path : '/' };
}

// PROVIDERKEEP1112 B1 (11 Dec 2026, the owner: "all my Google profiles need to be persistent"; the kernel log showed one
// Microsoft account's session discarded six times after an interrupted stop). Firefox keeps no session cookies on disk,
// so the account's session lives in the checkpoint. It is written while the profile runs: after every operation on the
// account (every sign-in step among them), every minute, and before every close. It is no longer thrown away after a
// stop that was not clean. At launch it is MERGED into the profile's own store: a checkpointed session cookie is restored
// only where the store holds no cookie of the same name, domain and path. The store's own cookie is the newer one and
// always wins, so nothing the profile still holds is overwritten.
//
// Why merge rather than "restore only when provably not older": after a crash the store holds no session cookies at all,
// so there is nothing to compare, and that proof can never be made. The checkpoint is never older than the last
// operation that finished. A cookie deleted in an operation that finished (a sign-out) is absent from every later
// checkpoint, so it cannot come back. Only a deletion inside the one operation a crash cut short can be undone, and that
// operation never reported success.
//
// readCheckpoint does not consume the file: the launch writes a new checkpoint of the merged store at once, and that
// replaces it.
export function readCheckpoint(files, device, log = () => {}) {
  const marker = (() => { try { return JSON.parse(readPrivateFile(files.shutdownPath) ?? 'null'); } catch { return {}; } })();
  const text = readPrivateFile(files.checkpointPath);
  const lastShutdown = marker === null ? null : marker?.state === 'clean' && text !== null && marker.checkpoint === sha256(text) ? 'clean'
    : marker?.state === 'clean' && text === null && marker.checkpoint === null ? 'clean' : 'interrupted';
  if (text === null) return { lastShutdown, cookies: [], savedAt: null };
  try {
    const checkpoint = JSON.parse(text);
    if (checkpoint?.schema !== CHECKPOINT_SCHEMA || checkpoint.device !== device.fingerprintHash) {
      log('IDENTITY discarded a session checkpoint earned by another device');
      return { lastShutdown, cookies: [], savedAt: null };
    }
    return { lastShutdown, cookies: (checkpoint.cookies ?? []).map(restorableCookie).filter(Boolean),
      savedAt: typeof checkpoint.savedAt === 'string' ? checkpoint.savedAt : null };
  } catch {
    return { lastShutdown, cookies: [], savedAt: null };
  }
}

// The store's identity of a cookie: name, the host it belongs to, path. (A __Host- cookie is restored by url, so its host
// is the url's.)
const cookieKey = cookie => {
  const host = typeof cookie.domain === 'string' ? cookie.domain : (() => { try { return new URL(cookie.url).hostname; } catch { return ''; } })();
  return `${cookie.name}\u0000${host.replace(/^\./u, '').toLowerCase()}\u0000${typeof cookie.path === 'string' ? cookie.path : '/'}`;
};

/** The checkpointed cookies the store does not hold: the ones a launch restores. */
export function cookiesToRestore(checkpointed, native) {
  const held = new Set((Array.isArray(native) ? native : []).map(cookieKey));
  return (Array.isArray(checkpointed) ? checkpointed : []).filter(cookie => !held.has(cookieKey(cookie)));
}

/** A store's cookies, plus the checkpointed ones a launch could not restore and the store does not hold (the Benchmark
 *  seat's hold: a restore the browser refused never empties the last good checkpoint; they are kept and tried again). */
export function withCarried(native, carried) {
  if (!Array.isArray(carried) || carried.length === 0) return native;
  const stored = carried.map(cookie => (typeof cookie.url === 'string' && typeof cookie.domain !== 'string'
    ? (({ url, ...rest }) => ({ ...rest, domain: new URL(url).hostname, path: '/' }))(cookie) : cookie));
  return [...(Array.isArray(native) ? native : []), ...cookiesToRestore(stored, native)];
}

/** The checkpoint's text for a store's cookies: its session cookies only (the store keeps the rest itself). */
export function checkpointText(device, cookies, reason) {
  return `${JSON.stringify({ schema: CHECKPOINT_SCHEMA, savedAt: new Date().toISOString(), device: device.fingerprintHash,
    ...(typeof reason === 'string' ? { reason } : {}),
    cookies: (Array.isArray(cookies) ? cookies : []).filter(cookie => !(Number.isFinite(cookie.expires) && cookie.expires > 0)) })}\n`;
}

// The earlier read-once form, for a caller that still wants it: the checkpoint as read, then the file removed.
export function takeCheckpoint(files, device, log = () => {}) {
  const read = readCheckpoint(files, device, log);
  removeFile(files.checkpointPath);
  return read;
}
