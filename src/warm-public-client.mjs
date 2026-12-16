import { createHash } from 'node:crypto';

import { PublicHttpsClient } from './public-interaction.mjs';
import { WarmEvidenceStoreError } from './warm-evidence-store.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class WarmPublicClientError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmPublicClientError';
    this.code = code;
  }
}

function exactOrigin(input) {
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new WarmPublicClientError('warm_entry_url_invalid', 'warm public client entry URL is invalid');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    throw new WarmPublicClientError('warm_entry_url_invalid', 'warm public client entry URL must be plain HTTPS');
  }
  return parsed.origin;
}

function effectiveHeaders(current, notModifiedHeaders = {}) {
  return Object.fromEntries(Object.entries({
    'cache-control': notModifiedHeaders['cache-control'] ?? current.cacheControl,
    'content-type': notModifiedHeaders['content-type'] ?? current.contentType,
    etag: notModifiedHeaders.etag ?? current.etag,
    'last-modified': notModifiedHeaders['last-modified'] ?? current.lastModified,
    vary: notModifiedHeaders.vary ?? current.vary,
  }).filter(([, value]) => value !== null && value !== undefined));
}

export class WarmPublicHttpsClient {
  constructor({ entryUrl, store, client = null } = {}) {
    if (!store || typeof store.prepareConditional !== 'function'
      || typeof store.admitNotModified !== 'function'
      || typeof store.observeResponse !== 'function') {
      throw new WarmPublicClientError('warm_store_required', 'warm public client requires a warm evidence store');
    }
    this.entryOrigin = exactOrigin(entryUrl);
    this.store = store;
    this.client = client ?? new PublicHttpsClient();
    this.credentialAccess = false;
    this.events = [];
  }

  beginCompilerAcquisitionSession() {
    return typeof this.client.beginCompilerAcquisitionSession === 'function'
      ? this.client.beginCompilerAcquisitionSession()
      : null;
  }

  async #binding(input, { requestKind = 'document', referrer = null } = {}) {
    if (typeof this.client.describeAcquisitionRequestVariant !== 'function') {
      throw new WarmPublicClientError(
        'warm_request_variant_unavailable',
        'warm public client requires an exact acquisition request-variant digest',
      );
    }
    const variant = await this.client.describeAcquisitionRequestVariant(input, { requestKind, referrer });
    const requestUrl = new URL(input).href;
    return {
      exactOrigin: new URL(requestUrl).origin,
      requestUrl,
      requestKind,
      referrer,
      requestVariantSha256: variant.requestVariantSha256,
      reuseScopeSha256: variant.reuseScopeSha256 ?? variant.requestVariantSha256,
    };
  }

  async #observe(binding, response) {
    if (response.status !== 200) return null;
    return this.store.observeResponse({
      ...binding,
      finalUrl: response.finalUrl,
      status: response.status,
      headers: response.headers,
      body: response.body,
    });
  }

  async get(input, {
    locatorExposure = 'caller_input',
    redirectPolicy = 'follow',
    requireFreshBody = false,
    requestKind = 'document',
    referrer = null,
  } = {}) {
    if (typeof requireFreshBody !== 'boolean') {
      throw new WarmPublicClientError('warm_fresh_body_mode_invalid', 'fresh body mode must be boolean');
    }
    if (!['caller_input', 'public_static'].includes(locatorExposure)) {
      throw new WarmPublicClientError(
        'warm_public_locator_provenance_refused',
        'warm public acquisition requires caller or independently public locator provenance',
      );
    }
    let binding = await this.#binding(input, { requestKind, referrer });
    const started = performance.now();
    let validation = null;
    let preparationFailure = null;
    try {
      if (!requireFreshBody) validation = await this.store.prepareConditional(binding);
    } catch (error) {
      if (!(error instanceof WarmEvidenceStoreError)
        || !['warm_object_corrupt', 'warm_object_missing'].includes(error.code)) throw error;
      preparationFailure = error.code;
    }
    const conditional = validation ? {
      url: validation.finalUrl,
      etag: validation.etag,
      lastModified: validation.lastModified,
    } : null;
    let response = await this.client.get(input, {
      conditionalValidation: conditional,
      redirectPolicy,
      locatorExposure,
      requestKind,
      referrer,
    });
    let mode = validation ? 'conditional_miss' : 'cold';
    let fallbackReason = preparationFailure;
    let observation = null;
    let admission = null;
    let conditionalRequestCount = 0;
    if (response.status === 304 && validation) {
      conditionalRequestCount = response.requestCount;
      try {
        admission = await this.store.admitNotModified(validation, response);
        const current = this.store.current(binding);
        mode = 'verified_304_cas_hit';
        response = {
          ...response,
          status: 200,
          networkStatus: 304,
          headers: effectiveHeaders(current, response.headers),
          body: admission.body,
          bodySha256: validation.objectSha256,
          compressedBytes: 0,
          decodedBytes: admission.body.length,
          warmEvidence: admission.receipt,
        };
      } catch (error) {
        if (!(error instanceof WarmEvidenceStoreError)) throw error;
        fallbackReason = error.code;
        binding = await this.#binding(input, { requestKind, referrer });
        response = await this.client.get(input, { redirectPolicy, locatorExposure, requestKind, referrer });
        response = {
          ...response,
          requestCount: conditionalRequestCount + response.requestCount,
          conditionalRequestCount,
        };
        observation = await this.#observe(binding, response);
        mode = 'conditional_refused_cold_fallback';
      }
    } else {
      observation = await this.#observe(binding, response);
      if (validation && response.status === 200) mode = 'conditional_changed_body';
      else if (validation) mode = 'conditional_non_304';
    }
    const decodedBodyDigestVerified = response.status === 200 && Buffer.isBuffer(response.body)
      && sha256(response.body) === response.bodySha256;
    if (response.status === 200 && !decodedBodyDigestVerified) {
      throw new WarmPublicClientError('warm_response_body_digest_invalid', 'complete response bytes do not match their digest');
    }
    if (requireFreshBody && (response.status !== 200 || response.networkStatus === 304)) {
      throw new WarmPublicClientError('warm_fresh_body_required', 'fresh source validation requires a full HTTP 200 response');
    }
    this.events.push({
      schema: 'apc-warm-public-client-event.v1',
      requestUrl: binding.requestUrl,
      requestKind: binding.requestKind,
      referrer: binding.referrer,
      finalUrl: response.finalUrl,
      requestVariantSha256: binding.requestVariantSha256,
      mode,
      networkStatus: response.networkStatus ?? response.status,
      effectiveStatus: response.status,
      requestCount: response.requestCount,
      networkCompressedBytes: response.networkStatus === 304 ? 0 : response.compressedBytes,
      logicalDecodedBytes: response.decodedBytes,
      objectSha256: response.bodySha256,
      decodedBodyDigestVerified,
      fullResponseRequired: requireFreshBody,
      varyStar: (response.headers?.vary ?? '').split(',').some(value => value.trim() === '*'),
      contentType: response.headers?.['content-type'] ?? null,
      redirectSha256: sha256(JSON.stringify(response.redirects ?? [])),
      observationStored: observation?.stored ?? null,
      observationReasonCode: observation?.reasonCode ?? null,
      observationReceiptSha256: observation?.receiptSha256 ?? null,
      validationReceiptSha256: admission?.receipt.receiptSha256 ?? null,
      fallbackReason,
      locatorExposure,
      bodyExposure: 'public_static',
      wallMs: Number((performance.now() - started).toFixed(3)),
      authority: false,
      dispatchAuthority: false,
    });
    return {
      ...response,
      locatorExposure,
      bodyExposure: 'public_static',
    };
  }

  async describeSameOriginRequestContext(value) {
    return this.client.describeSameOriginRequestContext(value);
  }

  async executeSameOriginGet(value) {
    return this.client.executeSameOriginGet(value);
  }

  metrics() {
    return {
      schema: 'apc-warm-public-client-metrics.v1',
      requests: this.events.reduce((sum, event) => sum + event.requestCount, 0),
      networkCompressedBytes: this.events.reduce((sum, event) => sum + event.networkCompressedBytes, 0),
      logicalDecodedBytes: this.events.reduce((sum, event) => sum + event.logicalDecodedBytes, 0),
      casHits: this.events.filter(event => event.mode === 'verified_304_cas_hit').length,
      coldFallbacks: this.events.filter(event => event.mode === 'conditional_refused_cold_fallback').length,
      changedBodies: this.events.filter(event => event.mode === 'conditional_changed_body').length,
      eventDigest: sha256(JSON.stringify(this.events)),
    };
  }
}
