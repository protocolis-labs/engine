import { createHash } from 'node:crypto';

import { WarmEvidenceStoreError } from './warm-evidence-store.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class WarmApplicationClientError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmApplicationClientError';
    this.code = code;
  }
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

export class WarmAuthenticatedApplicationClient {
  constructor({ client, store } = {}) {
    if (!client || typeof client.get !== 'function'
      || typeof client.executeRead !== 'function'
      || typeof client.describeAcquisitionRequestVariant !== 'function') {
      throw new WarmApplicationClientError(
        'warm_application_client_invalid',
        'warm authenticated client requires acquisition, request binding, and live read execution',
      );
    }
    if (!store || typeof store.prepareConditional !== 'function'
      || typeof store.admitNotModified !== 'function'
      || typeof store.observeResponse !== 'function') {
      throw new WarmApplicationClientError(
        'warm_application_store_required',
        'warm authenticated client requires a warm evidence store',
      );
    }
    this.client = client;
    this.store = store;
    this.credentialAccess = true;
    this.allowApplicationReadExecution = client.allowApplicationReadExecution;
    this.events = [];
  }

  beginCompilerAcquisitionSession() {
    return typeof this.client.beginCompilerAcquisitionSession === 'function'
      ? this.client.beginCompilerAcquisitionSession()
      : null;
  }

  async #binding(input, { requestKind = 'document', referrer = null } = {}) {
    const described = await this.client.describeAcquisitionRequestVariant(input, { requestKind, referrer });
    if (!described || ![true, false].includes(described.credentialAccess)
      || (described.credentialAccess === true && described.secretMaterialExposed !== false)
      || typeof described.exactOrigin !== 'string'
      || typeof described.requestUrl !== 'string'
      || typeof described.requestVariantSha256 !== 'string'
      || typeof described.reuseScopeSha256 !== 'string') {
      throw new WarmApplicationClientError(
        'warm_application_binding_invalid',
        'application provider did not return a complete opaque request binding',
      );
    }
    return {
      exactOrigin: described.exactOrigin,
      requestUrl: described.requestUrl,
      requestKind,
      referrer,
      requestVariantSha256: described.requestVariantSha256,
      reuseScopeSha256: described.reuseScopeSha256,
      credentialAccess: described.credentialAccess === true,
    };
  }

  async #observe(binding, response) {
    if (binding.credentialAccess || response.credentialAccess === true
      || response.bodyExposure === 'session_private') {
      return {
        stored: false,
        reasonCode: 'session_private_evidence_not_storable',
        receiptSha256: null,
      };
    }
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
    locatorExposure = null,
    redirectPolicy = 'follow',
    requestKind = 'document',
    referrer = null,
  } = {}) {
    if (!['caller_input', 'public_static', 'session_private'].includes(locatorExposure)) {
      throw new WarmApplicationClientError(
        'warm_application_locator_provenance_unknown',
        'warm application locator provenance is unknown',
      );
    }
    let binding = await this.#binding(input, { requestKind, referrer });
    const started = performance.now();
    let validation = null;
    let fallbackReason = null;
    if (!binding.credentialAccess) {
      try {
        validation = await this.store.prepareConditional(binding, { allowRebind: true });
      } catch (error) {
        if (!(error instanceof WarmEvidenceStoreError)
          || !['warm_object_corrupt', 'warm_object_missing'].includes(error.code)) throw error;
        fallbackReason = error.code;
      }
    } else {
      fallbackReason = 'session_private_evidence_not_storable';
    }
    const conditionalValidation = validation ? {
      url: validation.finalUrl,
      etag: validation.etag,
      lastModified: validation.lastModified,
    } : null;
    let response = await this.client.get(input, {
      conditionalValidation,
      locatorExposure,
      redirectPolicy,
      requestKind,
      referrer,
    });
    let mode = validation ? 'conditional_miss' : 'cold';
    let observation = null;
    let admission = null;
    let conditionalRequestCount = 0;
    if (response.status === 304 && validation) {
      conditionalRequestCount = response.requestCount;
      try {
        admission = await this.store.admitNotModified(validation, response);
        const current = this.store.current(binding);
        mode = validation.sessionRebind
          ? 'verified_304_session_rebind'
          : 'verified_304_cas_hit';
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
        response = await this.client.get(input, { locatorExposure, redirectPolicy, requestKind, referrer });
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
    this.events.push({
      schema: 'apc-warm-authenticated-client-event.v1',
      exactOrigin: binding.exactOrigin,
      requestUrl: binding.requestUrl,
      requestKind: binding.requestKind,
      referrer: binding.referrer,
      finalUrl: response.finalUrl,
      requestVariantSha256: binding.requestVariantSha256,
      reuseScopeSha256: binding.reuseScopeSha256,
      mode,
      networkStatus: response.networkStatus ?? response.status,
      effectiveStatus: response.status,
      requestCount: response.requestCount,
      networkCompressedBytes: response.networkStatus === 304 ? 0 : response.compressedBytes,
      logicalDecodedBytes: response.decodedBytes,
      objectSha256: response.bodySha256,
      contentType: response.headers?.['content-type'] ?? null,
      redirectSha256: sha256(JSON.stringify(response.redirects ?? [])),
      observationStored: observation?.stored ?? null,
      observationReasonCode: observation?.reasonCode ?? null,
      observationReceiptSha256: observation?.receiptSha256 ?? null,
      validationReceiptSha256: admission?.receipt.receiptSha256 ?? null,
      sessionRebind: admission?.receipt.sessionRebind ?? false,
      fallbackReason,
      wallMs: Number((performance.now() - started).toFixed(3)),
      credentialAccess: response.credentialAccess === true,
      locatorExposure: response.locatorExposure ?? locatorExposure,
      bodyExposure: response.bodyExposure
        ?? (response.credentialAccess === true ? 'session_private' : 'public_static'),
      authority: false,
      dispatchAuthority: false,
    });
    return response;
  }

  async executeRead(request, authority) {
    return this.client.executeRead(request, authority);
  }

  metrics() {
    return {
      schema: 'apc-warm-authenticated-client-metrics.v1',
      requests: this.events.reduce((sum, event) => sum + event.requestCount, 0),
      networkCompressedBytes: this.events.reduce((sum, event) => sum + event.networkCompressedBytes, 0),
      casHits: this.events.filter(event => event.mode === 'verified_304_cas_hit').length,
      sessionRebinds: this.events.filter(event => event.mode === 'verified_304_session_rebind').length,
      coldFallbacks: this.events.filter(event => event.mode === 'conditional_refused_cold_fallback').length,
      changedBodies: this.events.filter(event => event.mode === 'conditional_changed_body').length,
      eventDigest: sha256(JSON.stringify(this.events)),
      authorityReused: false,
    };
  }
}
