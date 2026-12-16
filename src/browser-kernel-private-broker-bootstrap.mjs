// Pure broker-wire validation. A valid record does not authenticate its sender,
// grant authority, open a socket, read a credential, or establish readiness.
import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { brokerAccountBinding } from './credential-packet.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelProductStart } from './browser-kernel-product-manager.mjs';

const SCHEMA = 'apc-browser-kernel-product-owner-bootstrap.v1';
const CODE = 'browser_kernel_private_broker_bootstrap_invalid';
const MAX_BYTES = 96 * 1024;
const SHA256 = /^[a-f0-9]{64}$/u;
const OWNER_GENERATION = /^[a-z0-9][a-z0-9._-]{0,127}$/u;
const FIELDS = ['schema', 'credentialRef', 'expectedStart', 'coordinatorOptions',
  'factorSocketPath', 'allowLoopbackHttp', 'readyNonceSha256'];
const COORDINATOR_FIELDS = ['socketPath', 'journalPath', 'keyPath', 'ownerGeneration'];
const byteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const fail = () => { throw Object.assign(new Error('private broker bootstrap is invalid'), { code: CODE }); };
const options = { fail, code: CODE, field: 'private broker bootstrap' };

function pathValue(value, maximumBytes) {
  // This establishes lexical identity only. The installed owner must separately
  // admit the exact filesystem objects, parent directories and socket peers.
  if (typeof value !== 'string' || value.includes('\0') || value === '/'
    || value.endsWith('/') || !posix.isAbsolute(value) || posix.normalize(value) !== value
    || Buffer.byteLength(value, 'utf8') > maximumBytes) fail();
  return value;
}

export function snapshotBrowserKernelPrivateBrokerBootstrap(value) {
  if (arguments.length !== 1) fail();
  try {
    const record = snapshotBrowserKernelExactRecord(value, FIELDS, options);
    if (record.schema !== SCHEMA || record.allowLoopbackHttp !== false
      || typeof record.credentialRef !== 'string'
      || typeof record.readyNonceSha256 !== 'string' || !SHA256.test(record.readyNonceSha256)) fail();
    const start = validateBrowserKernelProductStart(record.expectedStart, { allowLoopbackHttp: false });
    const accountBindingSha256 = createHash('sha256').update(canonicalJson(
      brokerAccountBinding(start.credentialRef, new URL(start.targetUrl).origin),
    )).digest('hex');
    if (start.credentialRef !== record.credentialRef || start.accountBindingSha256 !== accountBindingSha256
      || canonicalJson(start) !== canonicalJson(record.expectedStart)) fail();
    const coordinator = snapshotBrowserKernelExactRecord(record.coordinatorOptions, COORDINATOR_FIELDS, options);
    if (typeof coordinator.ownerGeneration !== 'string' || !OWNER_GENERATION.test(coordinator.ownerGeneration)) fail();
    // The broker currently permits 100-byte socket paths. This installed lane
    // has a stricter 96-byte native deployment bound; do not truncate or remap.
    const paths = [pathValue(coordinator.socketPath, 96), pathValue(coordinator.journalPath, 4096),
      pathValue(coordinator.keyPath, 4096), pathValue(record.factorSocketPath, 96)];
    if (new Set(paths).size !== paths.length) fail();
    canonicalJson(record, { maxBytes: MAX_BYTES });
    return record;
  } catch { fail(); }
}

export function decodeBrowserKernelPrivateBrokerBootstrap(bytes) {
  if (arguments.length !== 1 || types.isProxy(bytes) || !Buffer.isBuffer(bytes)
    || Object.getPrototypeOf(bytes) !== Buffer.prototype) fail();
  try {
    const length = Reflect.apply(byteLength, bytes, []);
    if (length < 1 || length > MAX_BYTES) fail();
    // A real Buffer may still have own accessors or coercion hooks added to it.
    // Do not read those properties, and accept only its ordinary byte elements.
    const keys = Reflect.ownKeys(bytes);
    if (keys.length !== length || keys.some((key, index) => key !== String(index))) fail();
    // Preserve a BOM so JSON.parse cannot silently erase a framing byte. Fatal
    // decoding rejects replacement-character aliases of invalid UTF-8 bytes.
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const record = snapshotBrowserKernelPrivateBrokerBootstrap(JSON.parse(text));
    if (canonicalJson(record, { maxBytes: MAX_BYTES }) !== text) fail();
    return record;
  } catch { fail(); }
}
