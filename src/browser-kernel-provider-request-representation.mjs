// Private, pure request representation only. This does not admit a request,
// mint authority, retain a body, choose a backend, or grant a replay. In-memory
// headers and unkeyed commitments below may contain sensitive information and
// are NOT a public journal/redaction format.
import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

export const BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS = Object.freeze({
  maxUrlBytes: 4096,
  maxMethodBytes: 32,
  maxHeaderNames: 128,
  maxHeaderValues: 256,
  maxHeaderNameBytes: 256,
  maxHeaderValueBytes: 8192,
  maxHeaderBytes: 16 * 1024,
  maxBodyBytes: 16 * 1024 * 1024,
});

const SCHEMA = 'apc-browser-kernel-provider-request-representation.v1';
const SEMANTIC_SCHEMA = 'apc-browser-kernel-provider-request-semantics.v1';
const H1_PROFILE = 'apc-https-buffered-logical-http1.v1';
const H2_PROFILE = 'apc-https-buffered-logical-http2.v1';
const CODE = 'browser_kernel_provider_request_representation_invalid';
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;
const FRAMING = new Set(['host', 'connection', 'content-length', 'transfer-encoding']);
const UNSUPPORTED_HOP = new Set([
  'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection',
  'te', 'trailer', 'upgrade',
]);
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;
const BYTE_OFFSET = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteOffset').get;
const ARRAY_BUFFER = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const SET_BYTES = Uint8Array.prototype.set;
const FILL_BYTES = Uint8Array.prototype.fill;
const fail = () => {
  throw Object.assign(new Error('provider request representation is invalid'), { code: CODE });
};
const SNAPSHOT_OPTIONS = Object.freeze({ fail, code: CODE, field: 'provider request' });
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const field = (name, values) => Object.freeze({ name, values: Object.freeze([...values]) });

function target(value) {
  if (typeof value !== 'string' || value.length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxUrlBytes
    || Buffer.byteLength(value) > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxUrlBytes
    || /[\u0000-\u0020\u007f-\uffff\\#]/u.test(value)
    || /%(?![0-9a-fA-F]{2})/u.test(value)) fail();
  let url;
  try { url = new URL(value); } catch { fail(); }
  if (url.protocol !== 'https:' || url.href !== value || url.username || url.password
    || !url.hostname || url.hash || !url.pathname.startsWith('/') || url.pathname.startsWith('//')) fail();
  // URL.search erases an empty query delimiter; slicing retains '/?' exactly.
  const path = value.slice(url.origin.length);
  if (!path.startsWith('/') || path.startsWith('//')) fail();
  return Object.freeze({ url: value, authority: url.host, path });
}

function bodySnapshot(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) fail();
  try {
    // Captured typed-array intrinsics never consult own length/buffer/valueOf/
    // iterator properties, including accessors attached to a genuine Buffer.
    // Do not enumerate millions of byte properties just to ignore decorations.
    const length = Reflect.apply(BYTE_LENGTH, value, []);
    const backing = Reflect.apply(ARRAY_BUFFER, value, []);
    const offset = Reflect.apply(BYTE_OFFSET, value, []);
    if (length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxBodyBytes || types.isSharedArrayBuffer(backing)) fail();
    const source = new Uint8Array(backing, offset, length); // Also rejects detached backing storage.
    const copy = Buffer.alloc(length);
    Reflect.apply(SET_BYTES, copy, [source]);
    return copy;
  } catch { fail(); }
}

function headersSnapshot(value) {
  const record = snapshotBrowserKernelPlainData(value, SNAPSHOT_OPTIONS);
  if (record === null || typeof record !== 'object' || Array.isArray(record)) fail();
  const keys = Object.keys(record);
  if (keys.length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxHeaderNames) fail();
  const headers = new Map();
  let bytes = 0;
  let count = 0;
  for (const rawName of keys) {
    if (!TOKEN.test(rawName) || rawName.length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxHeaderNameBytes) fail();
    const name = rawName.toLowerCase();
    // Case aliases lose a meaningful per-field order in a record. Callers must
    // express duplicates in ONE explicit ordered array; do not guess an order.
    if (headers.has(name)) fail();
    const values = Array.isArray(record[rawName]) ? record[rawName] : [record[rawName]];
    if (values.length === 0) fail();
    for (const value of values) {
      count += 1;
      if (typeof value !== 'string' || value.length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxHeaderValueBytes
        || /[\u0000-\u0008\u000a-\u001f\u007f\u0100-\uffff]/u.test(value)
        || /^[ \t]|[ \t]$/u.test(value)) fail();
      // H1 uses latin1 field bytes; the H2 projection preserves the same exact
      // field values. Neither projection performs Unicode/coercion conversion.
      bytes += name.length + value.length + 4;
      if (count > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxHeaderValues
        || bytes > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxHeaderBytes) fail();
    }
    headers.set(name, Object.freeze([...values]));
  }
  return headers;
}

function singleton(headers, name) {
  const values = headers.get(name);
  if (values === undefined) return undefined;
  if (values.length !== 1) fail();
  return values[0];
}

function validateFraming(headers, authority, bodyLength) {
  const host = singleton(headers, 'host');
  if (host !== undefined && host !== authority) fail();
  const connection = singleton(headers, 'connection');
  // Connection-nominated field stripping would change admitted semantics.
  // Only a single standard connection-lifetime token is representable here.
  if (connection !== undefined && !['close', 'keep-alive'].includes(connection.toLowerCase())) fail();
  for (const name of UNSUPPORTED_HOP) if (headers.has(name)) fail();
  if (headers.has('expect')) fail();
  const contentEncoding = singleton(headers, 'content-encoding');
  if (contentEncoding !== undefined && !['', 'identity'].includes(contentEncoding)) fail();
  const length = singleton(headers, 'content-length');
  const transfer = singleton(headers, 'transfer-encoding');
  if (length !== undefined && transfer !== undefined) fail();
  if (length !== undefined && (!/^(?:0|[1-9][0-9]*)$/u.test(length) || length !== String(bodyLength))) fail();
  // Input body is already transfer-decoded, completely buffered entity bytes.
  // Only chunked framing without trailers may be replaced by exact length.
  if (transfer !== undefined && transfer.toLowerCase() !== 'chunked') fail();
}

function projection(profile, protocol, semantic, semanticSha256, pseudoHeaders, headers) {
  const record = Object.freeze({
    schema: SCHEMA,
    profile,
    protocol,
    semanticSha256,
    method: semantic.method,
    authority: semantic.authority,
    path: semantic.path,
    headerValueEncoding: semantic.headerValueEncoding,
    pseudoHeaders: Object.freeze(pseudoHeaders),
    headers: Object.freeze(headers),
    bodyLength: semantic.bodyLength,
    bodySha256: semantic.bodySha256,
  });
  return Object.freeze({ ...record, projectionSha256: digest(record) });
}

/**
 * Project ONE already-admitted HTTPS request with completely buffered,
 * transfer-decoded body bytes. No credential or method is inferred. The caller
 * still must bind the actual dispatch bytes and concrete transport profile to
 * fresh authority. No Buffer or raw body is returned or retained.
 *
 * `headers` is an ordinary record of string | nonempty string[]. Field names
 * are lowercase/sorted; per-name value order and multiplicity are preserved.
 * `http1`/`http2` are logical representations, NOT wire/HPACK hashes or claims
 * about a library's emission. In particular x/net may omit zero Content-Length,
 * split Cookie fields, or add/truncate fields; the transport must independently
 * reject or explicitly attest such transformations before using this identity.
 * The existing signed HTTP/1 carrier v1 commitment is deliberately untouched.
 */
export function projectBrowserKernelProviderRequestRepresentation(input) {
  if (arguments.length !== 1) fail();
  let bytes;
  try {
    const request = snapshotBrowserKernelExactShallowRecord(input, ['url', 'method', 'headers', 'body'], SNAPSHOT_OPTIONS);
    const selected = target(request.url);
    if (typeof request.method !== 'string' || !TOKEN.test(request.method)
      || request.method.length > BROWSER_KERNEL_PROVIDER_REQUEST_LIMITS.maxMethodBytes
      || request.method === 'CONNECT') fail(); // CONNECT has a different pseudoheader contract.
    const headers = headersSnapshot(request.headers);
    bytes = bodySnapshot(request.body);
    validateFraming(headers, selected.authority, bytes.length);
    const semanticHeaders = [...headers].filter(([name]) => !FRAMING.has(name))
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([name, values]) => field(name, values));
    const semantic = Object.freeze({
      schema: SEMANTIC_SCHEMA,
      ...selected,
      scheme: 'https',
      method: request.method,
      headerValueEncoding: 'latin1',
      headers: Object.freeze(semanticHeaders),
      bodyLength: bytes.length,
      bodySha256: hash(bytes),
    });
    const semanticSha256 = digest(semantic);
    const h1Headers = [...semanticHeaders, field('host', [selected.authority]),
      field('connection', ['close']), field('content-length', [String(bytes.length)])]
      .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    const h2Headers = [...semanticHeaders, field('content-length', [String(bytes.length)])]
      .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    return Object.freeze({
      schema: SCHEMA,
      semantic,
      semanticSha256,
      http1: projection(H1_PROFILE, 'http/1.1', semantic, semanticSha256, [], h1Headers),
      http2: projection(H2_PROFILE, 'h2', semantic, semanticSha256, [
        field(':method', [request.method]), field(':scheme', ['https']),
        field(':authority', [selected.authority]), field(':path', [selected.path]),
      ], h2Headers),
    });
  } catch { fail(); }
  finally { if (bytes !== undefined) Reflect.apply(FILL_BYTES, bytes, [0]); }
}
