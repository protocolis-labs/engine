import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { TextDecoder } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { isApplicationMitigationChallenge } from './application-response-challenge.mjs';
import { decodeBrowserKernelPrivateResponse } from './browser-kernel-private-response-decoder.mjs';

export const BROWSER_KERNEL_ARTIFACT_CORRELATION_HEADER = 'x-apc-artifact-acquisition';
export const BROWSER_KERNEL_APPLICATION_READ_CORRELATION_HEADER = 'x-apc-application-read';
export const BROWSER_KERNEL_ARTIFACT_MAX_BYTES = 16 * 1024 * 1024;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA = /^[a-f0-9]{64}$/u;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const BROWSER_KERNEL_ARTIFACT_CHALLENGE_HEADERS = Object.freeze({ 'cf-mitigated': 'challenge' });
export const browserKernelArtifactChallengeStatus = status => Number.isSafeInteger(status)
  && status >= 200 && status <= 599;

export function failBrowserKernelArtifactLease(code, message) {
  const error = new Error(message);
  error.name = 'BrowserKernelArtifactAcquisitionError';
  error.code = `browser_kernel_artifact_${code}`;
  throw error;
}

// This is validation only; a binding neither creates nor carries authority.
export function snapshotBrowserKernelArtifactAcquisitionBinding(value) {
  const binding = snapshotBrowserKernelExactRecord(value, [
    'schema', 'flowId', 'leaseId', 'intentSha256', 'attemptId', 'requestId',
    'permitSha256', 'url', 'sourceDocumentGeneration', 'issuedAtMs', 'expiresAtMs', 'maxBytes',
  ], { fail: (_code, message) => failBrowserKernelArtifactLease('binding_invalid', message),
    code: 'browser_kernel_artifact_binding_invalid', field: 'artifact acquisition binding' });
  let url;
  try { url = new URL(binding.url); } catch {}
  if (binding.schema !== 'apc-browser-kernel-artifact-acquisition-binding.v1'
    || !['flowId', 'leaseId', 'attemptId', 'requestId'].every(key => typeof binding[key] === 'string' && UUID.test(binding[key]))
    || !['intentSha256', 'permitSha256'].every(key => typeof binding[key] === 'string' && SHA.test(binding[key]))
    || !url || !['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash
    || url.href !== binding.url || Buffer.byteLength(binding.url) > 4096
    || !Number.isSafeInteger(binding.sourceDocumentGeneration) || binding.sourceDocumentGeneration < 1
    || !Number.isSafeInteger(binding.issuedAtMs) || !Number.isSafeInteger(binding.expiresAtMs)
    || binding.issuedAtMs < 0 || binding.expiresAtMs <= binding.issuedAtMs
    || binding.expiresAtMs - binding.issuedAtMs > 60_000
    || !Number.isSafeInteger(binding.maxBytes) || binding.maxBytes < 1
    || binding.maxBytes > BROWSER_KERNEL_ARTIFACT_MAX_BYTES) {
    failBrowserKernelArtifactLease('binding_invalid', 'artifact acquisition binding is invalid');
  }
  return binding;
}

export function browserKernelArtifactBindingSha256(binding) {
  return sha(canonicalJson(binding));
}

// This is a distinct transport purpose.  Its shape deliberately resembles an
// artifact binding, but an application read additionally binds the already-issued
// execution authority and cannot be reinterpreted as discovery authority.
export function snapshotBrowserKernelApplicationReadBinding(value) {
  const binding = snapshotBrowserKernelExactRecord(value, [
    'schema', 'flowId', 'leaseId', 'intentSha256', 'attemptId', 'requestId',
    'permitSha256', 'url', 'sourceDocumentGeneration', 'issuedAtMs', 'expiresAtMs', 'maxBytes',
    'executionAuthoritySha256',
  ], { fail: (_code, message) => failBrowserKernelArtifactLease('application_read_binding_invalid', message),
    code: 'browser_kernel_application_read_binding_invalid', field: 'application read binding' });
  let url;
  try { url = new URL(binding.url); } catch {}
  if (binding.schema !== 'apc-browser-kernel-application-read-binding.v1'
    || !['flowId', 'leaseId', 'attemptId', 'requestId'].every(key => typeof binding[key] === 'string' && UUID.test(binding[key]))
    || !['intentSha256', 'permitSha256', 'executionAuthoritySha256'].every(key => typeof binding[key] === 'string' && SHA.test(binding[key]))
    || !url || !['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash
    || url.href !== binding.url || Buffer.byteLength(binding.url) > 4096
    || !Number.isSafeInteger(binding.sourceDocumentGeneration) || binding.sourceDocumentGeneration < 1
    || !Number.isSafeInteger(binding.issuedAtMs) || !Number.isSafeInteger(binding.expiresAtMs)
    || binding.issuedAtMs < 0 || binding.expiresAtMs <= binding.issuedAtMs
    || binding.expiresAtMs - binding.issuedAtMs > 60_000
    || !Number.isSafeInteger(binding.maxBytes) || binding.maxBytes < 1
    || binding.maxBytes > BROWSER_KERNEL_ARTIFACT_MAX_BYTES) {
    failBrowserKernelArtifactLease('application_read_binding_invalid', 'application read binding is invalid');
  }
  return binding;
}

export function browserKernelApplicationReadBindingSha256(binding) {
  return sha(canonicalJson(binding));
}

function header(headers, name) {
  const values = Object.entries(headers ?? {}).filter(([key]) => key.toLowerCase() === name);
  if (values.length === 0) return null;
  if (values.length !== 1 || typeof values[0][1] !== 'string' || values[0][1].length > 256
    || /[\r\n\0]/u.test(values[0][1])) failBrowserKernelArtifactLease('response_invalid', 'artifact response header is malformed');
  return values[0][1].trim().toLowerCase();
}

export function snapshotBrowserKernelArtifactReceipt(value) {
  const options = { fail: (_code, message) => failBrowserKernelArtifactLease('receipt_invalid', message),
    code: 'browser_kernel_artifact_receipt_invalid', field: 'artifact receipt' };
  value = snapshotBrowserKernelPlainData(value, options);
  const challenge = Object.hasOwn(value ?? {}, 'mitigation');
  const record = snapshotBrowserKernelExactRecord(value, [
    'bindingSha256', 'requestId', 'permitSha256', 'sourceDocumentGeneration',
    'sourceOriginSha256', 'targetUrlSha256', 'statusCode', 'responseHeadersSha256',
    'bodySha256', 'compressedBytes', 'decodedBytes', 'contentType',
    ...(challenge ? ['mitigation'] : []),
  ], options);
  const redirect = [301, 302, 303, 307, 308].includes(record.statusCode);
  if (typeof record.requestId !== 'string' || !UUID.test(record.requestId)
    || !['bindingSha256', 'permitSha256', 'sourceOriginSha256', 'targetUrlSha256',
      'responseHeadersSha256', 'bodySha256'].every(key => typeof record[key] === 'string' && SHA.test(record[key]))
    || !Number.isSafeInteger(record.sourceDocumentGeneration) || record.sourceDocumentGeneration < 1
    || !['compressedBytes', 'decodedBytes'].every(key => Number.isSafeInteger(record[key])
      && record[key] >= 0 && record[key] <= BROWSER_KERNEL_ARTIFACT_MAX_BYTES)
    || challenge && (record.mitigation !== 'challenge' || !browserKernelArtifactChallengeStatus(record.statusCode)
      || record.contentType !== null || record.decodedBytes !== 0 || record.bodySha256 !== sha(Buffer.alloc(0))
      || record.responseHeadersSha256 !== sha(canonicalJson(BROWSER_KERNEL_ARTIFACT_CHALLENGE_HEADERS)))
    || !challenge && redirect && (record.contentType !== null || record.decodedBytes !== 0 || record.bodySha256 !== sha(Buffer.alloc(0)))
    || !challenge && !redirect && (record.statusCode !== 200 || ![
      'text/html; charset=utf-8', 'text/javascript; charset=utf-8', 'application/json; charset=utf-8',
    ].includes(record.contentType))) {
    failBrowserKernelArtifactLease('receipt_invalid', 'artifact receipt commitments are invalid');
  }
  return record;
}

export function snapshotBrowserKernelApplicationReadReceipt(value) {
  const record = snapshotBrowserKernelExactRecord(value, [
    'bindingSha256', 'requestId', 'permitSha256', 'executionAuthoritySha256',
    'sourceDocumentGeneration', 'sourceOriginSha256', 'targetUrlSha256', 'statusCode',
    'responseHeadersSha256', 'bodySha256', 'compressedBytes', 'decodedBytes', 'contentType',
  ], { fail: (_code, message) => failBrowserKernelArtifactLease('application_read_receipt_invalid', message),
    code: 'browser_kernel_application_read_receipt_invalid', field: 'application read receipt' });
  if (typeof record.requestId !== 'string' || !UUID.test(record.requestId)
    || !['bindingSha256', 'permitSha256', 'executionAuthoritySha256', 'sourceOriginSha256',
      'targetUrlSha256', 'responseHeadersSha256', 'bodySha256'].every(key => typeof record[key] === 'string' && SHA.test(record[key]))
    || !Number.isSafeInteger(record.sourceDocumentGeneration) || record.sourceDocumentGeneration < 1
    || !['compressedBytes', 'decodedBytes'].every(key => Number.isSafeInteger(record[key])
      && record[key] >= 0 && record[key] <= BROWSER_KERNEL_ARTIFACT_MAX_BYTES)
    || !Number.isSafeInteger(record.statusCode) || record.statusCode < 200 || record.statusCode >= 300
    || !['text/html; charset=utf-8', 'application/xhtml+xml; charset=utf-8',
      'application/json; charset=utf-8'].includes(record.contentType)) {
    failBrowserKernelArtifactLease('application_read_receipt_invalid', 'application read receipt commitments are invalid');
  }
  return record;
}

// Own the encoded copy before the first asynchronous decoder step. The signed
// dialer already canonicalizes compressed provider responses to identity; only
// decode here when the outer HTTP response still has a supported content coding.
export async function copyBrowserKernelArtifactResponse(response, maxBytes, signal) {
  const redirect = [301, 302, 303, 307, 308].includes(response.statusCode);
  const challenge = isApplicationMitigationChallenge(response.headers);
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > BROWSER_KERNEL_ARTIFACT_MAX_BYTES
    || (challenge ? !browserKernelArtifactChallengeStatus(response.statusCode) : response.statusCode !== 200 && !redirect)
    || header(response.headers, 'content-range') !== null
    || !Buffer.isBuffer(response.body?.buffer) || response.body.buffer.length > maxBytes
    || signal.aborted) failBrowserKernelArtifactLease('response_invalid', 'artifact response is not eligible');
  if (challenge) {
    // Only the signed outer outcome may carry this marker. No challenge body,
    // cookies, response location or other provider headers become compiler input.
    return { body: Buffer.alloc(0), bodySha256: sha(Buffer.alloc(0)),
      compressedBytes: response.body.buffer.length, decodedBytes: 0, contentType: null,
      headers: BROWSER_KERNEL_ARTIFACT_CHALLENGE_HEADERS, mitigation: 'challenge' };
  }
  if (redirect) {
    const locations = Object.entries(response.headers ?? {}).filter(([key]) => key.toLowerCase() === 'location');
    const location = locations.length === 1 ? locations[0][1] : null;
    if (typeof location !== 'string' || location.length < 1 || Buffer.byteLength(location) > 4096
      || /[\r\n\0]/u.test(location)) failBrowserKernelArtifactLease('response_invalid', 'artifact redirect is invalid');
    return { body: Buffer.alloc(0), bodySha256: sha(Buffer.alloc(0)), compressedBytes: response.body.buffer.length,
      decodedBytes: 0, contentType: null, headers: Object.freeze({ location }) };
  }
  if (header(response.headers, 'location') !== null) failBrowserKernelArtifactLease('response_invalid', 'artifact response location is ambiguous');
  const rawType = header(response.headers, 'content-type');
  const parts = rawType?.split(';').map(value => value.trim()) ?? [];
  const json = parts[0] === 'application/json' || /^application\/[a-z0-9.+_-]+\+json$/u.test(parts[0] ?? '');
  if (!json && !['text/html', 'application/javascript', 'text/javascript', 'application/ecmascript', 'text/ecmascript'].includes(parts[0])
    || parts.slice(1).some(value => !/^charset\s*=\s*"?(?:utf-8|utf8|us-ascii)"?$/u.test(value))
    || header(response.headers, 'content-disposition')?.split(';', 1)[0] === 'attachment') {
    failBrowserKernelArtifactLease('content_invalid', 'artifact response is not bounded UTF-8 HTML or JavaScript');
  }
  const encoding = header(response.headers, 'content-encoding') ?? 'identity';
  if (!['identity', 'gzip', 'deflate', 'br'].includes(encoding)) {
    failBrowserKernelArtifactLease('encoding_invalid', 'artifact response content coding is unsupported');
  }
  const encoded = Buffer.from(response.body.buffer);
  let decoded = null;
  try {
    decoded = encoding === 'identity' ? encoded : await decodeBrowserKernelPrivateResponse({
      input: Readable.from([encoded]), encoding, maxEncodedBytes: maxBytes, maxDecodedBytes: maxBytes,
      accountEncodedBytes() {}, accountDecodedBytes() {}, signal,
    });
    if (signal.aborted) failBrowserKernelArtifactLease('expired', 'artifact response lifetime ended');
    new TextDecoder('utf-8', { fatal: true }).decode(decoded);
    const contentType = `${json ? 'application/json' : parts[0] === 'text/html' ? 'text/html' : 'text/javascript'}; charset=utf-8`;
    return { body: decoded, bodySha256: sha(decoded), compressedBytes: encoded.length,
      decodedBytes: decoded.length, contentType, headers: Object.freeze({ 'content-type': contentType }) };
  } catch (error) {
    decoded?.fill(0);
    throw error;
  } finally {
    if (decoded !== encoded || signal.aborted) encoded.fill(0);
  }
}

// A selected application read has no redirect semantics. Preserve a bounded,
// strict UTF-8 representation; source/response parsing remains in VerifiedRead.
export async function copyBrowserKernelApplicationReadResponse(response, maxBytes, signal) {
  if (!Number.isSafeInteger(response.statusCode) || response.statusCode < 200 || response.statusCode >= 300
    || isApplicationMitigationChallenge(response.headers)
    || header(response.headers, 'content-range') !== null || header(response.headers, 'location') !== null
    || !Buffer.isBuffer(response.body?.buffer) || response.body.buffer.length > maxBytes || signal.aborted) {
    failBrowserKernelArtifactLease('application_read_response_invalid', 'application read response is not eligible');
  }
  const rawType = header(response.headers, 'content-type');
  const parts = rawType?.split(';').map(value => value.trim()) ?? [];
  const json = parts[0] === 'application/json' || /^application\/[a-z0-9.+_-]+\+json$/u.test(parts[0] ?? '');
  if (!json && !['text/html', 'application/xhtml+xml'].includes(parts[0])
    || parts.slice(1).some(value => !/^charset\s*=\s*"?(?:utf-8|utf8|us-ascii)"?$/u.test(value))
    || header(response.headers, 'content-disposition')?.split(';', 1)[0] === 'attachment') {
    failBrowserKernelArtifactLease('application_read_content_invalid', 'application read response is not bounded UTF-8 HTML or JSON');
  }
  const encoding = header(response.headers, 'content-encoding') ?? 'identity';
  if (!['identity', 'gzip', 'deflate', 'br'].includes(encoding)) {
    failBrowserKernelArtifactLease('application_read_encoding_invalid', 'application read response content coding is unsupported');
  }
  const encoded = Buffer.from(response.body.buffer);
  let decoded = null;
  try {
    decoded = encoding === 'identity' ? encoded : await decodeBrowserKernelPrivateResponse({
      input: Readable.from([encoded]), encoding, maxEncodedBytes: maxBytes, maxDecodedBytes: maxBytes,
      accountEncodedBytes() {}, accountDecodedBytes() {}, signal,
    });
    if (signal.aborted) failBrowserKernelArtifactLease('application_read_expired', 'application read response lifetime ended');
    new TextDecoder('utf-8', { fatal: true }).decode(decoded);
    const contentType = `${json ? 'application/json' : parts[0]}; charset=utf-8`;
    return { body: decoded, bodySha256: sha(decoded), compressedBytes: encoded.length,
      decodedBytes: decoded.length, contentType, headers: Object.freeze({ 'content-type': contentType }) };
  } catch (error) {
    decoded?.fill(0);
    throw error;
  } finally {
    if (decoded !== encoded || signal.aborted) encoded.fill(0);
  }
}
