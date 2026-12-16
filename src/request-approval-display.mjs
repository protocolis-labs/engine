import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { requestTransportHeaders } from './request-transport-headers.mjs';

// Private Relay data, never a catalog or agent reply. The digest covers the exact request bytes.
export function requestApprovalDisplay({ request, read = null, accountBindingSha256 = null, contractSha256 = null,
  expect = [], form = null, formDeclaredBy = null, inference = null, expiresMs, transportKind = 'rendererless', binding = null, credentials = transportKind === 'rendererless' ? 'ambient_session_cookie' : 'none' }) {
  const url = new URL(request.url);
  let body = request.body ?? null;
  let bodyEncoding;
  let bodyBytes = 0;
  if (Buffer.isBuffer(body)) {
    const bytes = body;
    const decoded = bytes.toString('utf8');
    bodyBytes = bytes.length;
    if (Buffer.from(decoded, 'utf8').equals(bytes)) {
      body = decoded;
      bodyEncoding = 'utf8';
    } else {
      body = `base64:${bytes.toString('base64')}`;
      bodyEncoding = 'base64';
    }
  } else if (typeof body === 'string') bodyBytes = Buffer.byteLength(body, 'utf8');
  else if (body !== null) throw new TypeError('request_approval_body_invalid');
  const headers = requestTransportHeaders(request.headers ?? {}, transportKind);
  const core = { schema: 'apc-request-approval-display.v1', origin: url.origin, accountBindingSha256,
    method: request.method, url: url.href, path: `${url.pathname}${url.search}`, headers,
    body, bodyBytes, ...(bodyEncoding ? { bodyEncoding } : {}),
    requestSha256: request.requestDigest ?? null, readRequestSha256: read?.requestDigest ?? null,
    contractSha256, read: read ? { method: read.method, url: read.url, path: `${new URL(read.url).pathname}${new URL(read.url).search}` } : null,
    expect, form, formDeclaredBy, inference, expiresMs, binding,
    credentials };
  const displaySha256 = createHash('sha256').update(`APC-REQUEST-APPROVAL-DISPLAY-V1\0${canonicalJson(core)}`).digest('hex');
  return Object.freeze({ ...core, headers: Object.freeze(headers), displaySha256 });
}

// Preserve every character, using visible escapes for control and formatting characters.
export const exactApprovalText = value => String(value).replaceAll('\\', '\\\\').replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu,
  character => [...character].map(part => `\\u{${part.codePointAt(0).toString(16)}}`).join(''));
