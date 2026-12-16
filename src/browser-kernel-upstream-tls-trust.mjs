import { createHash, X509Certificate } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const SHA256_DOMAIN = 'APC-UPSTREAM-TLS-TRUST-V1\0';
const SCHEMA = 'apc-upstream-tls-trust.v1';
const MAX_ORIGINS = 4;
const MAX_CERTIFICATES_PER_ORIGIN = 4;
const MAX_DER_BYTES = 4_096;
const MAX_BASE64_CHARS = 4 * Math.ceil(MAX_DER_BYTES / 3);
const MAX_CANONICAL_BYTES = 32_768;
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

export class BrowserKernelUpstreamTlsTrustError extends Error {
  constructor(message) {
    super(message);
    this.name = 'BrowserKernelUpstreamTlsTrustError';
    this.code = 'browser_kernel_upstream_tls_trust_invalid';
  }
}

function fail(message) {
  throw new BrowserKernelUpstreamTlsTrustError(message);
}

function snapshot(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail: (_code, message) => fail(message),
    code: 'browser_kernel_upstream_tls_trust_invalid',
    field,
  });
}

function exact(value, keys, field) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    fail(`${field} has an invalid fixed shape`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail(`${field} has an invalid fixed shape`);
  }
  return value;
}

function canonicalOrigin(value, field) {
  if (typeof value !== 'string') fail(`${field} must be a canonical origin`);
  let parsed;
  try { parsed = new URL(value); } catch { fail(`${field} must be a canonical origin`); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== value
    || parsed.username || parsed.password || parsed.hash) {
    fail(`${field} must be a canonical origin`);
  }
  return parsed.origin;
}

function canonicalHttpsOrigin(value, field) {
  const origin = canonicalOrigin(value, field);
  if (!origin.startsWith('https://')) fail(`${field} must be an HTTPS origin`);
  return origin;
}

function allowedOriginSet(value) {
  const allowedOrigins = snapshot(value, 'allowedOrigins');
  if (!Array.isArray(allowedOrigins)) fail('allowedOrigins must be an inert origin array');
  const output = new Set();
  for (const [index, origin] of allowedOrigins.entries()) {
    const canonical = canonicalOrigin(origin, `allowedOrigins.${index}`);
    if (output.has(canonical)) fail('allowedOrigins must not repeat an origin');
    output.add(canonical);
  }
  return output;
}

function certificate(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_BASE64_CHARS
    || !CANONICAL_BASE64.test(value)) {
    fail(`${field} must be strict canonical DER base64`);
  }
  const raw = Buffer.from(value, 'base64');
  if (raw.length === 0 || raw.length > MAX_DER_BYTES || raw.toString('base64') !== value) {
    fail(`${field} must be a bounded canonical DER certificate`);
  }
  let parsed;
  try { parsed = new X509Certificate(raw); } catch { fail(`${field} is not an X.509 certificate`); }
  if (parsed.ca !== true || !Buffer.from(parsed.raw).equals(raw)) {
    fail(`${field} must be a DER-encoded CA certificate`);
  }
  return value;
}

/**
 * Validate and detach a data-only upstream CA descriptor. This admits neither
 * TLS options nor authority: an integrating owner must bind its digest to a
 * request and still keep normal certificate/hostname verification enabled.
 */
export function snapshotBrowserKernelUpstreamTlsTrust(value, allowedOrigins) {
  const allowed = allowedOriginSet(allowedOrigins);
  const descriptor = snapshot(value, 'upstream TLS trust descriptor');
  exact(descriptor, ['schema', 'origins'], 'upstream TLS trust descriptor');
  if (descriptor.schema !== SCHEMA || !Array.isArray(descriptor.origins)
    || descriptor.origins.length < 1 || descriptor.origins.length > MAX_ORIGINS) {
    fail('upstream TLS trust descriptor is unsupported');
  }

  const origins = [];
  let priorOrigin = null;
  for (const [index, entry] of descriptor.origins.entries()) {
    exact(entry, ['origin', 'caCertificatesDerBase64'], `upstream TLS trust descriptor.origins.${index}`);
    const origin = canonicalHttpsOrigin(entry.origin, `upstream TLS trust descriptor.origins.${index}.origin`);
    if (!allowed.has(origin)) fail('upstream TLS trust origin is outside the admitted origin set');
    if (priorOrigin !== null && origin <= priorOrigin) {
      fail('upstream TLS trust origins must be strictly sorted and unique');
    }
    if (!Array.isArray(entry.caCertificatesDerBase64)
      || entry.caCertificatesDerBase64.length < 1
      || entry.caCertificatesDerBase64.length > MAX_CERTIFICATES_PER_ORIGIN) {
      fail('upstream TLS trust origin has an unsupported CA certificate set');
    }
    const certificates = [];
    let priorCertificate = null;
    for (const [certificateIndex, item] of entry.caCertificatesDerBase64.entries()) {
      const canonical = certificate(item,
        `upstream TLS trust descriptor.origins.${index}.caCertificatesDerBase64.${certificateIndex}`);
      if (priorCertificate !== null && canonical <= priorCertificate) {
        fail('upstream TLS trust CA certificates must be strictly sorted and unique');
      }
      certificates.push(canonical);
      priorCertificate = canonical;
    }
    origins.push(Object.freeze({
      origin,
      caCertificatesDerBase64: Object.freeze(certificates),
    }));
    priorOrigin = origin;
  }
  const result = Object.freeze({ schema: SCHEMA, origins: Object.freeze(origins) });
  try { canonicalJson(result, { maxBytes: MAX_CANONICAL_BYTES }); }
  catch { fail('upstream TLS trust descriptor exceeds the canonical byte budget'); }
  return result;
}

export function browserKernelUpstreamTlsTrustDigest(value, allowedOrigins) {
  const snapshotValue = snapshotBrowserKernelUpstreamTlsTrust(value, allowedOrigins);
  return createHash('sha256')
    .update(SHA256_DOMAIN, 'utf8')
    .update(canonicalJson(snapshotValue, { maxBytes: MAX_CANONICAL_BYTES }), 'utf8')
    .digest('hex');
}
