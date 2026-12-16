import { createHash, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { createDefaultApplicationPublicClient } from './public-interaction.mjs';
import { MAX_VERIFIED_READ_RESPONSE_BYTES } from './read-policy.mjs';
import { detectRendererlessAuthenticationChallenge } from './web-auth.mjs';

const DEFAULT_MAX_REDIRECTS = 4;
const AUTHORITY_PARAMETER = /(?:^|[_-])(?:auth|code|csrf|xsrf|nonce|otp|secret|sig|signature|signed|token|key|state|relaystate|samlresponse|requestverificationtoken|ticket|assertion)(?:$|[_-])/iu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ACQUISITION_EXPOSURES = new Set([
  'caller_input',
  'public_static',
  'session_private',
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ApplicationSessionClientError extends Error {
  constructor(code, message, { diagnostic = null } = {}) {
    super(message);
    this.name = 'ApplicationSessionClientError';
    this.code = code;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

function canonicalRecordedUrl(input, field) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new ApplicationSessionClientError('application_session_url_invalid', `${field} is invalid`);
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) {
    throw new ApplicationSessionClientError(
      'application_session_url_invalid',
      `${field} must use HTTP(S) without userinfo or a fragment`,
    );
  }
  if ([...url.searchParams.keys()].some(name => AUTHORITY_PARAMETER.test(name))) {
    throw new ApplicationSessionClientError(
      'application_session_capability_url_refused',
      `${field} contains an authority-bearing query parameter`,
    );
  }
  return url;
}

function normalizeProviderResponse(response, target, redirects, locatorExposure) {
  if (!response || !Number.isInteger(response.status) || !Buffer.isBuffer(response.body)
    || typeof response.bodySha256 !== 'string' || !Number.isInteger(response.decodedBytes)) {
    throw new ApplicationSessionClientError(
      'application_session_response_invalid',
      'authenticated acquisition returned an invalid response',
    );
  }
  const finalUrl = response.finalUrl ?? target.href;
  const finalLocatorExposure = redirects.length > 0 || finalUrl !== target.href
    ? 'session_private'
    : locatorExposure;
  return {
    schema: 'apc-application-acquisition.v1',
    requestId: response.requestId ?? randomUUID(),
    status: response.status,
    finalUrl,
    redirects,
    requestCount: redirects.length + 1,
    credentialAccess: true,
    headers: response.headers ?? {},
    body: response.body,
    bodySha256: response.bodySha256,
    compressedBytes: response.compressedBytes,
    decodedBytes: response.decodedBytes,
    timingMs: response.timingMs ?? { headers: null, body: null },
    locatorExposure: finalLocatorExposure,
    bodyExposure: 'session_private',
  };
}

export class AuthenticatedApplicationClient {
  constructor({
    provider,
    sessionRef,
    targetOrigin,
    publicClient = null,
    maxRedirects = DEFAULT_MAX_REDIRECTS,
  } = {}) {
    if (!provider || typeof provider.acquire !== 'function') {
      throw new ApplicationSessionClientError(
        'application_session_provider_invalid',
        'authenticated application client requires a session provider',
      );
    }
    if (typeof sessionRef !== 'string' || sessionRef.length === 0) {
      throw new ApplicationSessionClientError(
        'application_session_ref_invalid',
        'authenticated application client requires an opaque session reference',
      );
    }
    const origin = canonicalRecordedUrl(targetOrigin, 'target origin');
    if (origin.href !== origin.origin && origin.href !== `${origin.origin}/`) {
      throw new ApplicationSessionClientError(
        'application_session_origin_invalid',
        'authenticated application target must be a canonical origin',
      );
    }
    if (!Number.isInteger(maxRedirects) || maxRedirects < 0 || maxRedirects > 8) {
      throw new ApplicationSessionClientError(
        'application_session_redirect_budget_invalid',
        'authenticated application redirect budget must be between zero and eight',
      );
    }
    this.provider = provider;
    this.sessionRef = sessionRef;
    this.targetOrigin = origin.origin;
    // Cross-origin artifacts remain credential-free, but must use the same
    // acquisition profile selected before cold compilation builds its evidence
    // binding. This does not affect same-origin provider acquisition.
    this.publicClient = publicClient ?? createDefaultApplicationPublicClient();
    this.maxRedirects = maxRedirects;
    this.credentialAccess = true;
    this.allowApplicationReadExecution = false;
    this.usedReadPermits = new Set();
  }

  beginCompilerAcquisitionSession() {
    return typeof this.publicClient.beginCompilerAcquisitionSession === 'function'
      ? this.publicClient.beginCompilerAcquisitionSession()
      : null;
  }

  async describeAcquisitionRequestVariant(input, {
    requestKind = 'document',
    referrer = null,
  } = {}) {
    const target = canonicalRecordedUrl(input, 'application acquisition URL');
    if (target.origin !== this.targetOrigin) {
      if (target.protocol !== 'https:'
        || typeof this.publicClient.describeAcquisitionRequestVariant !== 'function') {
        throw new ApplicationSessionClientError(
          'application_request_variant_unavailable',
          'cross-origin artifact client cannot describe its exact request variant',
        );
      }
      const described = await this.publicClient.describeAcquisitionRequestVariant(target.href, {
        requestKind,
        referrer,
      });
      return {
        ...described,
        exactOrigin: target.origin,
        requestUrl: target.href,
        reuseScopeSha256: described.requestVariantSha256,
      };
    }
    if (typeof this.provider.describeAcquisitionRequestVariant !== 'function') {
      throw new ApplicationSessionClientError(
        'application_request_variant_unavailable',
        'authenticated provider cannot describe its opaque request variant',
      );
    }
    return this.provider.describeAcquisitionRequestVariant({
      url: target.href,
      method: 'GET',
      purpose: 'application-artifact',
    });
  }

  async get(input, {
    conditionalValidation = null,
    locatorExposure = null,
    redirectPolicy = 'follow',
    requestKind = 'document',
    referrer = null,
  } = {}) {
    if (!ACQUISITION_EXPOSURES.has(locatorExposure)) {
      throw new ApplicationSessionClientError(
        'application_session_locator_provenance_unknown',
        'authenticated acquisition locator provenance is unknown',
      );
    }
    if (!['follow', 'same-origin', 'refuse'].includes(redirectPolicy)) {
      throw new ApplicationSessionClientError(
        'application_session_redirect_policy_invalid',
        'authenticated acquisition redirect policy is invalid',
      );
    }
    let target = canonicalRecordedUrl(input, 'application acquisition URL');
    if (target.origin !== this.targetOrigin) {
      if (locatorExposure === 'session_private') {
        throw new ApplicationSessionClientError(
          'application_session_private_locator_cross_origin_refused',
          'authenticated compilation refused a cross-origin locator learned from private bytes',
        );
      }
      if (target.protocol !== 'https:') {
        throw new ApplicationSessionClientError(
          'application_public_artifact_transport_refused',
          'cross-origin application artifacts require credential-free HTTPS',
        );
      }
      const response = await this.publicClient.get(target.href, {
        conditionalValidation,
        locatorExposure,
        redirectPolicy,
        requestKind,
        referrer,
      });
      if (!response || response.credentialAccess !== false
        || response.locatorExposure !== locatorExposure
        || response.bodyExposure !== 'public_static') {
        throw new ApplicationSessionClientError(
          'application_public_artifact_provenance_invalid',
          'cross-origin public acquisition did not prove a credential-free public response',
        );
      }
      return {
        ...response,
        schema: 'apc-application-acquisition.v1',
        credentialAccess: false,
        locatorExposure,
        bodyExposure: 'public_static',
      };
    }

    const redirects = [];
    for (let remaining = this.maxRedirects; remaining >= 0; remaining -= 1) {
      const requestId = randomUUID();
      const response = await this.provider.acquire({
        schema: 'apc-application-acquire-request.v1',
        requestId,
        sessionRef: this.sessionRef,
        method: 'GET',
        url: target.href,
        purpose: 'application-artifact',
        evidence: { currentTargetArtifact: true },
        conditionalValidation: conditionalValidation?.url === target.href
          ? conditionalValidation : null,
        budget: {
          headerMs: 8_000,
          bodyMs: 12_000,
          compressedBytes: 16 * 1024 * 1024,
          decodedBytes: 32 * 1024 * 1024,
          redirectsRemaining: remaining,
        },
      });
      const location = response.redirect
        ?? (response.status >= 300 && response.status < 400 ? response.headers?.location ?? null : null);
      if (!location) {
        const normalized = normalizeProviderResponse(
          { ...response, requestId },
          target,
          redirects,
          locatorExposure,
        );
        const authenticationChallenge = detectRendererlessAuthenticationChallenge({
          body: normalized.body,
          contentType: normalized.headers?.['content-type'] ?? response.contentType,
          responseUrl: normalized.finalUrl,
        });
        if (authenticationChallenge) {
          normalized.body.fill(0);
          throw new ApplicationSessionClientError(
            'application_session_authentication_challenge',
            'authenticated application acquisition reached a login challenge',
            { diagnostic: authenticationChallenge },
          );
        }
        return normalized;
      }
      if (remaining === 0) {
        throw new ApplicationSessionClientError(
          'application_session_redirect_limit_exceeded',
          'authenticated application redirect budget was exhausted',
        );
      }
      const next = canonicalRecordedUrl(new URL(location, target).href, 'application redirect URL');
      if (redirectPolicy === 'refuse') {
        throw new ApplicationSessionClientError(
          'application_session_redirect_refused',
          'authenticated application redirect was refused before following it',
        );
      }
      if (next.origin !== this.targetOrigin) {
        throw new ApplicationSessionClientError(
          'application_session_cross_origin_redirect_refused',
          'authenticated application acquisition refused a cross-origin redirect',
          {
            diagnostic: {
              schema: 'apc-authenticated-redirect-refusal.v1',
              status: response.status,
              redirectOrigin: next.origin,
            },
          },
        );
      }
      redirects.push({ from: target.href, to: next.href, status: response.status });
      target = next;
    }
    throw new ApplicationSessionClientError(
      'application_session_redirect_limit_exceeded',
      'authenticated application redirect budget was exhausted',
    );
  }

  async executeRead(request, authority) {
    if (!request || request.method !== 'GET' || request.body !== null
      || !request.headers || Object.keys(request.headers).length !== 0
      || !authority || !Buffer.isBuffer(authority.permit) || authority.permit.length !== 32
      || !SHA256_HEX.test(authority.permitSha256 ?? '')
      || sha256(authority.permit) !== authority.permitSha256) {
      throw new ApplicationSessionClientError(
        'application_read_permit_invalid',
        'authenticated application read requires an exact one-use GET permit',
      );
    }
    const target = canonicalRecordedUrl(request.url, 'application read URL');
    if (target.origin !== this.targetOrigin) {
      throw new ApplicationSessionClientError(
        'application_read_origin_mismatch',
        'authenticated application read attempted to leave its session origin',
      );
    }
    const requestFact = {
      operationId: authority.operationId,
      method: 'GET',
      url: target.href,
      headers: {},
      bodySha256: sha256(Buffer.alloc(0)),
      bodyBytes: 0,
    };
    if (sha256(canonicalJson(requestFact)) !== authority.requestDigest || request.requestDigest !== authority.requestDigest) {
      throw new ApplicationSessionClientError(
        'application_read_request_mismatch',
        'authenticated application request does not match its signed permit',
      );
    }
    if (this.usedReadPermits.has(authority.permitSha256)) {
      throw new ApplicationSessionClientError(
        'application_read_permit_reused',
        'authenticated application read permit was already consumed',
      );
    }
    this.usedReadPermits.add(authority.permitSha256);
    const requestId = randomUUID();
    const response = await this.provider.acquire({
      schema: 'apc-application-acquire-request.v1',
      requestId,
      sessionRef: this.sessionRef,
      method: 'GET',
      url: target.href,
      purpose: 'application-read',
      // Execution-local identity only. It is not serialized, persisted, or
      // replaced by its enumerable projection; legacy providers see no field.
      ...(Object.hasOwn(authority, 'dispatchAuthority') ? { dispatchAuthority: authority.dispatchAuthority } : {}),
      evidence: {
        capabilityId: authority.capabilityId,
        operationId: authority.operationId,
        effectKey: authority.effectKey,
        requestDigest: authority.requestDigest,
        permitSha256: authority.permitSha256,
      },
      budget: {
        headerMs: 8_000,
        bodyMs: 12_000,
        compressedBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
        decodedBytes: MAX_VERIFIED_READ_RESPONSE_BYTES,
        redirectsRemaining: 0,
      },
    });
    const location = response.redirect
      ?? (response.status >= 300 && response.status < 400 ? response.headers?.location ?? null : null);
    if (location) {
      throw new ApplicationSessionClientError(
        'application_read_redirect_refused',
        'authenticated application read permit does not authorize redirects',
      );
    }
    return normalizeProviderResponse(
      { ...response, requestId },
      target,
      [],
      'session_private',
    );
  }
}
