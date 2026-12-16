// Private representation, never request authority or an attestation that bytes
// were sent. The actual helper binary, source overlay, TLS handshake and result
// still require the outer owner's independent identity/lifecycle evidence.
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { projectBrowserKernelProviderRequestRepresentation } from './browser-kernel-provider-request-representation.mjs';

const SCHEMA = 'apc-browser-kernel-native-request-profile.v1';
const CODE = 'browser_kernel_native_request_profile_invalid';
export const BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE = 'apc-utls-chrome133-go1265-xnet059-trailer1-bodyless1.v1';
const NATIVE_MAX_HEADER_NAMES = 128;
const NATIVE_MAX_HEADER_VALUES = 128;
const NATIVE_MAX_HEADER_NAME_BYTES = 128;
const NATIVE_MAX_HEADER_BYTES = 64 * 1024;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
// Go 1.26.5 net/url.validEncoded(..., encodePath), including its documented
// bracket exception. Other ASCII characters in a path are re-escaped by Go;
// they must not silently diverge from the already-admitted canonical URL.
const GO_ENCODED_PATH = /^[A-Za-z0-9\-._~!$&'()*+,;=:@%/\[\]]+$/u;
const fail = () => {
  throw Object.assign(new Error('native request profile is invalid'), { code: CODE });
};
const options = Object.freeze({ fail, code: CODE, field: 'native request profile' });
const field = (name, values) => Object.freeze({ name, values: Object.freeze([...values]) });
const byName = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

// Exact audited dependency mechanisms. These source identities describe the
// projection contract, not a substitute for admitting the installed helper.
// build.mjs's x/net trailer overlay does not modify request.go or EncodeHeaders.
export const BROWSER_KERNEL_NATIVE_REQUEST_PROFILE_SOURCE = Object.freeze({
  schema: 'apc-browser-kernel-native-request-profile-source.v1',
  helperSerialization: 'apc-buffered-latin1-request.v1',
  transportProfile: BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
  goVersion: 'go1.26.5',
  utlsVersion: 'v1.8.2',
  tlsProfile: 'HelloChrome_133',
  xnetVersion: 'v0.59.0',
  xnetRequestSha256: '90095651af5ec9560583099b5783bed12c17f23ffee19c3adfee83785d992fa0',
  xnetTransportSha256: '325985fcac0a5a08e125656424c86e84955caaf642d823e855a6e9651c6fa303',
});

function helperTarget(semantic) {
  const url = new URL(semantic.url);
  const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  if ((!isIP(hostname) && !DOMAIN.test(hostname)) || url.port === '0'
    || semantic.method.toUpperCase() === 'CONNECT'
    || !GO_ENCODED_PATH.test(semantic.path.split('?')[0])) fail();
  return hostname;
}

function helperHeaders(semantic) {
  // This input is the same for either negotiated ALPN. In particular, do not
  // pre-split cookies or remove Content-Length merely because H2 was selected.
  const fields = [...semantic.headers, field('content-length', [String(semantic.bodyLength)])].sort(byName);
  if (fields.length > NATIVE_MAX_HEADER_NAMES) fail();
  let values = 0;
  let bytes = 0;
  const headers = {};
  for (const item of fields) {
    if (item.name.length > NATIVE_MAX_HEADER_NAME_BYTES) fail();
    if (item.name === 'user-agent' && (item.values.length !== 1 || item.values[0] === '')) fail();
    values += item.values.length;
    for (const value of item.values) bytes += item.name.length + Buffer.byteLength(value, 'utf8') + 4;
    Object.defineProperty(headers, item.name, {
      value: item.values, enumerable: true, configurable: false, writable: false,
    });
  }
  if (values > NATIVE_MAX_HEADER_VALUES || bytes > NATIVE_MAX_HEADER_BYTES
    || Buffer.byteLength(canonicalJson(headers)) > NATIVE_MAX_HEADER_BYTES) fail();
  return Object.freeze(headers);
}

function h2CookieValues(values) {
  const result = [];
  for (const original of values) {
    const emitted = [];
    let value = original;
    // Mechanical translation of x/net v0.59.0 internal/httpcommon/request.go
    // EncodeHeaders's cookie arm; do not substitute a cookie parser/sort/join.
    for (;;) {
      const semicolon = value.indexOf(';');
      if (semicolon < 0) break;
      emitted.push(value.slice(0, semicolon));
      let next = semicolon + 1;
      while (next < value.length && value[next] === ' ') next += 1;
      value = value.slice(next);
    }
    if (value.length > 0) emitted.push(value);
    // Only qualify the documented field-combination transform when every
    // original value can be reconstructed EXACTLY. Empty-field loss, repeated
    // delimiters, tabs/multiple spaces after ';', and other lossy normalizations
    // remain technically unsupported H2 input; H1 may still preserve them.
    if (emitted.length === 0 || emitted.some(item => item.length === 0 || /^[ \t]|[ \t]$/u.test(item))
      || emitted.join('; ') !== original) fail();
    result.push(...emitted);
  }
  return Object.freeze(result);
}

/**
 * Input: {request: {url,method,headers,body: Buffer}, protocol: 'http/1.1'|'h2'}.
 * Output is private, deeply immutable data, containing no raw body/Buffer.
 * Header vectors use canonical lowercase field-name order and preserve order
 * within a field. They describe expected emitted fields, NOT physical header
 * order, HPACK bytes, TLS bytes, an execution receipt, or public-safe hashes.
 * H1 serializes Host first and Connection last; that ordering/casing is not
 * represented by this normalized vector. H2 pseudoheaders are kept separate.
 */
export function projectBrowserKernelNativeRequestProfile(input) {
  if (arguments.length !== 1) fail();
  try {
    const { request, protocol } = snapshotBrowserKernelExactShallowRecord(input, ['request', 'protocol'], options);
    if (protocol !== 'http/1.1' && protocol !== 'h2') fail();
    const logical = projectBrowserKernelProviderRequestRepresentation(request);
    const { semantic, semanticSha256 } = logical;
    const hostname = helperTarget(semantic);
    const headers = helperHeaders(semantic);
    const transformations = ['apc-native-complete-body-content-length.v1'];
    if (!Object.hasOwn(headers, 'user-agent')) transformations.push('apc-native-absent-user-agent-no-injection.v1');
    let fields;
    let pseudoHeaders;
    if (protocol === 'http/1.1') {
      transformations.push('apc-native-http1-authority-host-and-close.v1');
      fields = [...Object.entries(headers).map(([name, values]) => field(name, values)),
        field('host', [semantic.authority]), field('connection', ['close'])].sort(byName);
      pseudoHeaders = [];
    } else {
      transformations.push('apc-native-http2-authority-pseudoheaders.v1');
      pseudoHeaders = [field(':authority', [semantic.authority]), field(':method', [semantic.method]),
        field(':path', [semantic.path]), field(':scheme', ['https'])];
      const omitLength = semantic.bodyLength === 0 && !['POST', 'PUT', 'PATCH'].includes(semantic.method);
      if (omitLength) transformations.push('apc-xnet-http2-zero-content-length-omission.v1');
      fields = [];
      for (const [name, values] of Object.entries(headers)) {
        if (name === 'content-length' && omitLength) continue;
        if (name === 'cookie') {
          transformations.push('apc-xnet-http2-cookie-split-exact-reassembly.v1');
          fields.push(field(name, h2CookieValues(values)));
        } else fields.push(field(name, values));
      }
      fields.sort(byName);
    }
    const core = Object.freeze({
      schema: SCHEMA,
      profile: protocol === 'h2' ? 'apc-native-xnet059-http2-request.v1' : 'apc-native-go126-http1-request.v1',
      transportProfile: BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE,
      profileSource: BROWSER_KERNEL_NATIVE_REQUEST_PROFILE_SOURCE,
      protocol,
      semanticSha256,
      bodyLength: semantic.bodyLength,
      bodySha256: semantic.bodySha256,
      helperRequest: Object.freeze({ hostname, authority: semantic.authority, path: semantic.path,
        method: semantic.method, headers }),
      providerRequest: Object.freeze({ headerValueEncoding: 'latin1',
        pseudoHeaders: Object.freeze(pseudoHeaders), headers: Object.freeze(fields) }),
      transformations: Object.freeze(transformations),
    });
    return Object.freeze({ ...core, projectionSha256: createHash('sha256').update(canonicalJson(core)).digest('hex') });
  } catch { fail(); }
}
