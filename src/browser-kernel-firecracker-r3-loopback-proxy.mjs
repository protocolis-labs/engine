import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';

const REQUEST_ADMISSIONS = new WeakMap();
const RECEIPTS = new WeakMap();
const SOURCES = new WeakSet();
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;
const FORBIDDEN_REQUEST_HEADERS = new Set([
  'authorization', 'cookie', 'cookie2', 'origin', 'proxy-authorization',
  'proxy-connection', 'referer', 'upgrade',
]);
const ALLOWED_REQUEST_HEADERS = new Set([
  'accept', 'accept-encoding', 'accept-language', 'cache-control', 'connection',
  'dnt', 'host', 'pragma', 'priority', 'sec-ch-ua', 'sec-ch-ua-mobile',
  'sec-ch-ua-platform', 'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site',
  'sec-fetch-user', 'upgrade-insecure-requests', 'user-agent',
]);
const FORBIDDEN_RESPONSE_HEADERS = new Set([
  'location', 'proxy-authenticate', 'set-cookie', 'set-cookie2', 'upgrade',
  'www-authenticate',
]);
const MAX_RESPONSE_BODY_BYTES = 1_048_576;

export const BROWSER_KERNEL_FIRECRACKER_R3_LOOPBACK_PROXY_POLICY = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-r3-loopback-proxy-policy.v1',
  origin: 'http://127.0.0.1:43127',
  address: '127.0.0.1',
  methods: Object.freeze(['GET', 'HEAD']),
  credentialsMode: 'omit',
  redirectMode: 'error',
  webSocketUpgrade: false,
  serviceWorkerRegistration: false,
  serviceWorkerInterception: false,
  dnsMode: 'disabled',
  requestCount: 1,
  responseCount: 1,
  candidateOnly: true,
  browserAuthority: false,
});

export class BrowserKernelFirecrackerR3LoopbackProxyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerR3LoopbackProxyError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerR3LoopbackProxyError(code, message);
}

function checkedPlainRecord(value, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype
    || Object.getOwnPropertySymbols(value).length !== 0) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_shape_invalid',
      `${field} must be a plain, non-proxy record`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Object.values(descriptors).some(descriptor => !Object.hasOwn(descriptor, 'value')
    || descriptor.enumerable !== true)) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_shape_invalid',
      `${field} must not contain accessors`);
  }
  return descriptors;
}

function exact(value, keys, field) {
  const descriptors = checkedPlainRecord(value, field);
  if (Object.keys(descriptors).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_shape_invalid',
      `${field} has an invalid fixed shape`);
  }
  return Object.fromEntries(Object.entries(descriptors).map(([key, descriptor]) => [key, descriptor.value]));
}

function checkedHeaders(value, forbidden, field) {
  const descriptors = checkedPlainRecord(value, field);
  const result = {};
  let bytes = 0;
  for (const [rawName, descriptor] of Object.entries(descriptors)) {
    const name = rawName.toLowerCase();
    const headerValue = descriptor.value;
    if (!HEADER_NAME.test(rawName) || forbidden.has(name)
      || name.startsWith('service-worker') || name.startsWith('sec-websocket-')
      || typeof headerValue !== 'string' || /[\r\n\0]/u.test(headerValue)
      || Object.hasOwn(result, name)) {
      fail('browser_kernel_firecracker_r3_loopback_proxy_header_refused',
        `${field} contains a forbidden or invalid header`);
    }
    bytes += Buffer.byteLength(`${name}: ${headerValue}\r\n`);
    if (bytes > 64 * 1024) {
      fail('browser_kernel_firecracker_r3_loopback_proxy_header_refused',
        `${field} exceeds its fixed byte bound`);
    }
    result[name] = headerValue;
  }
  return Object.freeze(Object.fromEntries(Object.entries(result).sort(([left], [right]) => (
    left < right ? -1 : left > right ? 1 : 0
  ))));
}

function checkedRequest(value) {
  const request = exact(value, [
    'schema', 'origin', 'address', 'method', 'headers', 'body', 'credentialsMode',
    'redirectMode', 'webSocketUpgrade', 'serviceWorkerRegistration',
    'serviceWorkerInterception', 'dnsMode', 'candidateOnly', 'browserAuthority',
  ], 'request candidate');
  const policy = BROWSER_KERNEL_FIRECRACKER_R3_LOOPBACK_PROXY_POLICY;
  if (request.schema !== 'apc-browser-kernel-firecracker-r3-loopback-proxy-request.v1'
    || request.origin !== policy.origin || request.address !== policy.address
    || !policy.methods.includes(request.method) || request.body !== null
    || request.credentialsMode !== policy.credentialsMode || request.redirectMode !== policy.redirectMode
    || request.webSocketUpgrade !== false || request.serviceWorkerRegistration !== false
    || request.serviceWorkerInterception !== false || request.dnsMode !== policy.dnsMode
    || request.candidateOnly !== true || request.browserAuthority !== false) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_request_refused',
      'request differs from the immutable R3 loopback-read policy');
  }
  const headers = checkedHeaders(request.headers, FORBIDDEN_REQUEST_HEADERS, 'request headers');
  if (Object.keys(headers).some(name => !ALLOWED_REQUEST_HEADERS.has(name))
    || Object.hasOwn(headers, 'content-length') || Object.hasOwn(headers, 'transfer-encoding')
    || Object.hasOwn(headers, 'connection') && /\bupgrade\b/iu.test(headers.connection)
    || Object.hasOwn(headers, 'host') && headers.host !== '127.0.0.1:43127'
    || Object.hasOwn(headers, 'forwarded') || Object.hasOwn(headers, 'x-forwarded-host')) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_request_refused',
      'request body framing or connection upgrade is forbidden');
  }
  return Object.freeze({ origin: request.origin, address: request.address, method: request.method, headers });
}

function checkedResponse(value) {
  const response = exact(value, ['schema', 'statusCode', 'headers', 'body'], 'response');
  if (response.schema !== 'apc-browser-kernel-firecracker-r3-loopback-proxy-response.v1'
    || !Number.isSafeInteger(response.statusCode) || response.statusCode < 100
    || response.statusCode > 599 || response.statusCode === 101
    || response.statusCode >= 300 && response.statusCode < 400
    || !Buffer.isBuffer(response.body) || response.body.length > MAX_RESPONSE_BODY_BYTES) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_response_refused',
      'response differs from the immutable R3 loopback-read policy');
  }
  const headers = checkedHeaders(response.headers, FORBIDDEN_RESPONSE_HEADERS, 'response headers');
  if (Object.hasOwn(headers, 'connection') && /\bupgrade\b/iu.test(headers.connection)) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_response_refused',
      'response connection upgrade is forbidden');
  }
  const body = Buffer.from(response.body);
  return Object.freeze({ statusCode: response.statusCode, headers, body });
}

function receiptView(receipt) {
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-r3-loopback-proxy-receipt.v1',
    origin: receipt.request.origin,
    address: receipt.request.address,
    method: receipt.request.method,
    statusCode: receipt.response.statusCode,
    requestHeadersSha256: receipt.requestHeadersSha256,
    responseHeadersSha256: receipt.responseHeadersSha256,
    responseBodySha256: receipt.responseBodySha256,
    candidateOnly: true,
    browserAuthority: false,
  });
}

/**
 * Source-owned receipt gate for the one EXP207 R3 synthetic no-auth read.
 * It deliberately has no socket, route, target, callback, transport, clock,
 * or policy injection seam. A later private outer composition may consume its
 * opaque receipt after it supplies the actual private transport.
 */
export function createBrowserKernelFirecrackerR3LoopbackProxy(...args) {
  if (args.length !== 0) {
    fail('browser_kernel_firecracker_r3_loopback_proxy_configuration_forbidden',
      'the R3 loopback proxy accepts no caller configuration');
  }
  let admission = null;
  let receipt = null;
  let closed = false;
  const source = Object.freeze({
    expectation: BROWSER_KERNEL_FIRECRACKER_R3_LOOPBACK_PROXY_POLICY,
    admitRequest(...requestArgs) {
      if (requestArgs.length !== 1 || closed || admission !== null) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_request_refused',
          'the R3 loopback proxy permits one request exactly once');
      }
      const request = checkedRequest(requestArgs[0]);
      const token = Object.freeze({
        schema: 'apc-browser-kernel-firecracker-r3-loopback-proxy-admission.v1',
        candidateOnly: true, browserAuthority: false,
      });
      admission = { token, request, responded: false };
      REQUEST_ADMISSIONS.set(token, admission);
      return token;
    },
    recordResponse(...responseArgs) {
      if (responseArgs.length !== 2 || closed || admission === null || admission.responded
        || responseArgs[0] !== admission.token || types.isProxy(responseArgs[0])
        || REQUEST_ADMISSIONS.get(responseArgs[0]) !== admission) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_response_refused',
          'response is detached, replayed, or out of sequence');
      }
      admission.responded = true;
      const response = checkedResponse(responseArgs[1]);
      if (admission.request.method === 'HEAD' && response.body.length !== 0) {
        response.body.fill(0);
        fail('browser_kernel_firecracker_r3_loopback_proxy_response_refused',
          'a HEAD response must not carry body bytes');
      }
      const privateReceipt = {
        request: admission.request,
        response,
        requestHeadersSha256: createHash('sha256').update(canonicalJson(admission.request.headers)).digest('hex'),
        responseHeadersSha256: createHash('sha256').update(canonicalJson(response.headers)).digest('hex'),
        responseBodySha256: createHash('sha256').update(response.body).digest('hex'),
        claimed: false,
      };
      response.body.fill(0);
      receipt = receiptView(privateReceipt);
      RECEIPTS.set(receipt, privateReceipt);
      return receipt;
    },
    claimReceipt(...receiptArgs) {
      if (receiptArgs.length !== 1 || closed || receiptArgs[0] !== receipt
        || types.isProxy(receiptArgs[0])) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_receipt_refused',
          'receipt is detached or unavailable');
      }
      const privateReceipt = RECEIPTS.get(receiptArgs[0]);
      if (!privateReceipt || privateReceipt.claimed) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_receipt_refused',
          'receipt is replayed or unavailable');
      }
      privateReceipt.claimed = true;
      return receiptArgs[0];
    },
    snapshot(...snapshotArgs) {
      if (snapshotArgs.length !== 0) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_shape_invalid', 'snapshot accepts no input');
      }
      return Object.freeze({
        schema: 'apc-browser-kernel-firecracker-r3-loopback-proxy-snapshot.v1',
        requestAdmitted: admission !== null,
        responseRecorded: receipt !== null,
        receiptClaimed: receipt !== null && RECEIPTS.get(receipt)?.claimed === true,
        closed,
        candidateOnly: true,
        browserAuthority: false,
      });
    },
    close(...closeArgs) {
      if (closeArgs.length !== 0) {
        fail('browser_kernel_firecracker_r3_loopback_proxy_shape_invalid', 'close accepts no input');
      }
      closed = true;
      return true;
    },
  });
  SOURCES.add(source);
  return source;
}

export function isBrowserKernelFirecrackerR3LoopbackProxy(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export function isBrowserKernelFirecrackerR3LoopbackProxyReceipt(value) {
  return Boolean(value && typeof value === 'object' && !types.isProxy(value) && RECEIPTS.has(value));
}

export function browserKernelFirecrackerR3LoopbackProxyVersion() {
  return 'r3-browser-kernel-firecracker-loopback-proxy-v1';
}
