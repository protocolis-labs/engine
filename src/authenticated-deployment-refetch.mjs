import { createHash } from 'node:crypto';

import { request as undiciRequest } from 'undici';

import {
  AuthenticatedDeploymentWitnessError,
  compileAuthenticatedDeploymentRevalidationReceipt,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import { PublicHttpsClient, PublicInteractionError } from './public-interaction.mjs';

const JAVASCRIPT_MEDIA_TYPES = new Set([
  'application/ecmascript',
  'application/javascript',
  'application/x-ecmascript',
  'application/x-javascript',
  'text/ecmascript',
  'text/javascript',
]);
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedDeploymentRefetchError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentRefetchError';
    this.code = code;
  }
}

function javascriptResponse(url, contentType) {
  const mediaType = String(contentType ?? '').split(';', 1)[0].trim().toLowerCase();
  const pathname = new URL(url).pathname.toLowerCase();
  return JAVASCRIPT_MEDIA_TYPES.has(mediaType)
    || pathname.endsWith('.js') || pathname.endsWith('.mjs');
}

function typedFailure(error) {
  if (error instanceof AuthenticatedDeploymentRefetchError) return error;
  if (error instanceof AuthenticatedDeploymentWitnessError) {
    return new AuthenticatedDeploymentRefetchError(error.code, error.message);
  }
  if (error instanceof PublicInteractionError) {
    return new AuthenticatedDeploymentRefetchError(
      `authenticated_deployment_refetch_${error.code}`,
      `deployment artifact refetch failed: ${error.message}`,
    );
  }
  return error;
}

function conformanceLoopbackEnabled() {
  return process.env.APC_CONFORMANCE_LOOPBACK === '1'
    || process.env.UWC_CONFORMANCE_LOOPBACK === '1';
}

function numericLoopbackUrl(value) {
  const url = new URL(value);
  return url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)
    && !url.username && !url.password && !url.hash;
}

class NumericLoopbackArtifactClient {
  constructor({ sessionOrigin = null } = {}) { this.sessionOrigin = sessionOrigin; }

  async describeAcquisitionRequestVariant() {
    return { method: 'GET', credentialAccess: false, headers: { cookieCount: 0 } };
  }

  async get(input, { locatorExposure, redirectPolicy } = {}) {
    const sessionOriginArtifact = this.sessionOrigin !== null && new URL(input).origin === this.sessionOrigin;
    if (!sessionOriginArtifact && (!conformanceLoopbackEnabled() || !numericLoopbackUrl(input))) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_loopback_refused',
        'numeric-loopback artifact refetch is available only in explicit conformance mode',
      );
    }
    if (!['caller_input', 'public_static'].includes(locatorExposure)
      || redirectPolicy !== 'refuse') {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_provenance_refused',
        'numeric-loopback refetch requires explicit public locator provenance and no redirects',
      );
    }
    let response;
    try {
      response = await undiciRequest(input, {
        method: 'GET',
        maxRedirections: 0,
        headersTimeout: 5_000,
        bodyTimeout: 8_000,
        headers: {
          accept: 'application/javascript, text/javascript;q=0.9, */*;q=0.1',
          'accept-encoding': 'identity',
          'user-agent': 'APC-Authenticated-Deployment-Revalidation/0.8',
        },
      });
    } catch (error) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_loopback_failed',
        `numeric-loopback artifact refetch failed: ${error.code ?? error.name}`,
      );
    }
    const chunks = [];
    let decodedBytes = 0;
    try {
      for await (const chunk of response.body) {
        const bytes = Buffer.from(chunk);
        decodedBytes += bytes.length;
        if (decodedBytes > MAX_ARTIFACT_BYTES) {
          response.body.destroy();
          throw new AuthenticatedDeploymentRefetchError(
            'authenticated_deployment_refetch_budget_exceeded',
            'numeric-loopback artifact exceeded its byte budget',
          );
        }
        chunks.push(bytes);
      }
    } catch (error) {
      if (error instanceof AuthenticatedDeploymentRefetchError) throw error;
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_loopback_failed',
        `numeric-loopback artifact body failed: ${error.code ?? error.name}`,
      );
    }
    const body = Buffer.concat(chunks, decodedBytes);
    return {
      status: response.statusCode,
      finalUrl: input,
      redirects: [],
      requestCount: 1,
      credentialAccess: false,
      locatorExposure,
      bodyExposure: 'public_static',
      headers: { 'content-type': String(response.headers['content-type'] ?? '') },
      body,
      bodySha256: sha256(body),
      decodedBytes,
    };
  }
}

// REQUEST33: a self-hosted application sits on a private address, which the public client refuses by design. The
// session already reaches this exact origin under the person's credential, so the anonymous corroboration of its own
// scripts may too. Any other host, and any address a public name resolves to elsewhere, stays with the public client.
const PRIVATE_ADDRESS_REFUSALS = new Set(['public_dns_forbidden', 'public_hostname_forbidden']);
class SessionOriginArtifactClient {
  constructor(origin) { this.public = new PublicHttpsClient(); this.direct = new NumericLoopbackArtifactClient({ sessionOrigin: origin }); }

  async describeAcquisitionRequestVariant(input) {
    try { return await this.public.describeAcquisitionRequestVariant(input); } catch (error) {
      if (!PRIVATE_ADDRESS_REFUSALS.has(error?.code)) throw error;
      return this.direct.describeAcquisitionRequestVariant();
    }
  }

  async get(input, options) {
    try { return await this.public.get(input, options); } catch (error) {
      if (!PRIVATE_ADDRESS_REFUSALS.has(error?.code)) throw error;
      return this.direct.get(input, options);
    }
  }
}

function defaultClientFactory({ subject, applicationOrigin = null }) {
  if (conformanceLoopbackEnabled() && numericLoopbackUrl(subject.name)) return new NumericLoopbackArtifactClient();
  return applicationOrigin !== null && new URL(subject.name).origin === applicationOrigin
    ? new SessionOriginArtifactClient(applicationOrigin) : new PublicHttpsClient();
}

function sourceMapReference(source, bundleUrl) {
  const matches = [...source.matchAll(
    /(?:\/\/[#@]|\/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)(?:\s*\*\/)?/gu,
  )];
  const value = matches.at(-1)?.[1]?.trim() ?? null;
  if (!value) return null;
  if (value.startsWith('data:')) {
    return { kind: 'inline', url: `${bundleUrl}#uwc-inline-source-map`, value };
  }
  try {
    return { kind: 'external', url: new URL(value, bundleUrl).href, value: null };
  } catch {
    return null;
  }
}

export async function acquireAuthenticatedDeploymentPublicArtifacts({
  witness,
  trustedKeyIds,
  signer,
  nowMs = Date.now(),
  clientFactory = defaultClientFactory,
} = {}) {
  let source;
  try {
    source = validateAuthenticatedDeploymentWitness(witness, { trustedKeyIds, nowMs });
  } catch (error) {
    throw typedFailure(error);
  }
  const observations = [];
  const artifacts = [];
  const artifactProvenance = new Map(
    source.statement.predicate.artifactAcquisitionProvenance
      .map(item => [item.url, item]),
  );
  let totalDecodedBytes = 0;
  for (const [index, subject] of source.statement.subject.entries()) {
    const sourceProvenance = artifactProvenance.get(subject.name);
    if (!sourceProvenance) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_private_locator_refused',
        `deployment artifact ${index + 1} has no public refetch locator provenance`,
      );
    }
    const subjectUrl = new URL(subject.name);
    const privateLocatorCorroboration = sourceProvenance.locatorExposure
      === 'session_private';
    if (privateLocatorCorroboration
      && (subjectUrl.origin !== source.statement.predicate.applicationOrigin || subjectUrl.hash !== '')) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_private_locator_refused',
        `deployment artifact ${index + 1} private locator cannot use bounded same-origin corroboration`,
      );
    }
    const refetchLocatorExposure = privateLocatorCorroboration
      ? 'public_static' : sourceProvenance.locatorExposure;
    let client;
    try {
      client = await clientFactory({ index, subject, applicationOrigin: source.statement.predicate.applicationOrigin });
    } catch (error) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_client_unavailable',
        `deployment artifact ${index + 1} could not obtain an anonymous client: ${error.message}`,
      );
    }
    if (!client || typeof client.get !== 'function'
      || typeof client.describeAcquisitionRequestVariant !== 'function') {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_client_invalid',
        'deployment artifact refetch requires a request-context-reporting anonymous client',
      );
    }
    let variant;
    let response;
    try {
      variant = await client.describeAcquisitionRequestVariant(subject.name);
      if (variant?.credentialAccess !== false || variant?.method !== 'GET'
        || variant?.headers?.cookieCount !== 0) {
        throw new AuthenticatedDeploymentRefetchError(
          'authenticated_deployment_refetch_ambient_state_refused',
          `deployment artifact ${index + 1} anonymous request context is not empty`,
        );
      }
      response = await client.get(subject.name, {
        locatorExposure: refetchLocatorExposure,
        redirectPolicy: 'refuse',
      });
    } catch (error) {
      throw typedFailure(error);
    }
    if (response?.credentialAccess !== false
      || response?.locatorExposure !== refetchLocatorExposure
      || !['caller_input', 'public_static'].includes(response?.locatorExposure)
      || response?.bodyExposure !== 'public_static') {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_provenance_refused',
        `deployment artifact ${index + 1} response did not prove public-only acquisition provenance`,
      );
    }
    const body = Buffer.isBuffer(response?.body) ? response.body : null;
    const computedSha256 = body ? sha256(body) : null;
    const contentType = response?.headers?.['content-type'] ?? '';
    if (!body || response.status !== 200 || response.credentialAccess !== false
      || response.finalUrl !== subject.name || response.requestCount !== 1
      || !Array.isArray(response.redirects) || response.redirects.length !== 0
      || response.bodySha256 !== computedSha256
      || computedSha256 !== subject.digest.sha256
      || response.decodedBytes !== body.length || body.length < 1
      || !javascriptResponse(subject.name, contentType)) {
      throw new AuthenticatedDeploymentRefetchError(
        computedSha256 !== subject.digest.sha256
          ? 'authenticated_deployment_refetch_digest_mismatch'
          : 'authenticated_deployment_refetch_response_refused',
        `deployment artifact ${index + 1} did not reproduce one anonymous exact-byte JavaScript response`,
      );
    }
    totalDecodedBytes += body.length;
    if (totalDecodedBytes > MAX_TOTAL_BYTES) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_budget_exceeded',
        'deployment artifact refetch exceeded the aggregate byte budget',
      );
    }
    const artifactSource = body.toString('utf8');
    if (!Buffer.from(artifactSource, 'utf8').equals(body)) {
      throw new AuthenticatedDeploymentRefetchError(
        'authenticated_deployment_refetch_source_encoding_refused',
        `deployment artifact ${index + 1} is not exact UTF-8 JavaScript source`,
      );
    }
    const cacheControl = String(response?.headers?.['cache-control'] ?? '');
    const vary = String(response?.headers?.vary ?? '');
    const publisherNoStore = /(?:^|,)\s*no-store\s*(?:,|$)/iu.test(cacheControl);
    const publisherVaryStar = vary.split(',').some(value => value.trim() === '*');
    observations.push({
      schema: 'apc-authenticated-deployment-public-observation.v3',
      url: subject.name,
      finalUrl: response.finalUrl,
      bodySha256: computedSha256,
      decodedBytes: body.length,
      contentType,
      requestCount: response.requestCount,
      redirectCount: response.redirects.length,
      requestCookieCount: variant.headers.cookieCount,
      credentialAccess: false,
      locatorExposure: response.locatorExposure,
      bodyExposure: response.bodyExposure,
      publisherNoStore,
      publisherVaryStar,
    });
    artifacts.push({
      url: subject.name,
      source: artifactSource,
      bodySha256: computedSha256,
      credentialAccess: false,
      locatorExposure: response.locatorExposure,
      bodyExposure: response.bodyExposure,
      sourceMap: sourceMapReference(artifactSource, subject.name),
      publisherStorage: {
        noStore: publisherNoStore,
        varyStar: publisherVaryStar,
        credentialAccess: false,
      },
    });
  }
  try {
    const receipt = compileAuthenticatedDeploymentRevalidationReceipt({
      witness,
      trustedKeyIds,
      observations,
      signer,
      revalidatedAtMs: nowMs,
    });
    return { receipt, artifacts };
  } catch (error) {
    throw typedFailure(error);
  }
}

export async function revalidateAuthenticatedDeploymentArtifacts(options = {}) {
  const { receipt } = await acquireAuthenticatedDeploymentPublicArtifacts(options);
  return receipt;
}

export const authenticatedDeploymentRefetchConstants = Object.freeze({
  maximumTotalBytes: MAX_TOTAL_BYTES,
  javascriptMediaTypes: [...JAVASCRIPT_MEDIA_TYPES].sort(),
});
