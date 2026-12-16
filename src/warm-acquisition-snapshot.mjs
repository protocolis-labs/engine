import { createHash } from 'node:crypto';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const MAX_EXPANSION_REQUESTS = 64;

export class WarmAcquisitionSnapshotError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmAcquisitionSnapshotError';
    this.code = code;
  }
}

function canonicalRequestUrl(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_request_url_invalid',
      'snapshot request URL is invalid',
    );
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_request_url_invalid',
      'snapshot request URL must be plain HTTPS',
    );
  }
  return parsed.href;
}

function canonicalRequestContext(value, { requestKind = 'document', referrer = null } = {}) {
  const requestUrl = canonicalRequestUrl(value);
  if (!['document', 'script', 'asset'].includes(requestKind)) {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_request_context_invalid',
      'snapshot request kind is invalid',
    );
  }
  if (requestKind === 'document') {
    if (referrer !== null) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_request_context_invalid',
        'document snapshot requests must not carry a referrer',
      );
    }
  } else if (typeof referrer !== 'string' || canonicalRequestUrl(referrer) !== referrer) {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_request_context_invalid',
      'script and asset snapshot requests require one canonical HTTPS referrer',
    );
  }
  return Object.freeze({ requestUrl, requestKind, referrer });
}

function requestContextKey(context) {
  return JSON.stringify([context.requestUrl, context.requestKind, context.referrer]);
}

function cloneJsonValue(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function sealResponse(context, response) {
  if (!response || typeof response !== 'object' || Array.isArray(response)
    || !Number.isInteger(response.status)
    || typeof response.finalUrl !== 'string'
    || !response.headers || typeof response.headers !== 'object' || Array.isArray(response.headers)
    || !Buffer.isBuffer(response.body)
    || typeof response.bodySha256 !== 'string') {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_response_invalid',
      'snapshot response is incomplete',
    );
  }
  const finalUrl = canonicalRequestUrl(response.finalUrl);
  const body = Buffer.from(response.body);
  const digest = sha256(body);
  if (digest !== response.bodySha256) {
    throw new WarmAcquisitionSnapshotError(
      'warm_snapshot_response_integrity_invalid',
      'snapshot response body does not match its declared digest',
    );
  }
  return Object.freeze({
    ...response,
    finalUrl,
    headers: Object.freeze({ ...response.headers }),
    redirects: Object.freeze(cloneJsonValue(response.redirects ?? [])),
    body,
    bodySha256: digest,
    compressedBytes: Number.isSafeInteger(response.compressedBytes)
      ? response.compressedBytes
      : body.length,
    decodedBytes: Number.isSafeInteger(response.decodedBytes)
      ? response.decodedBytes
      : body.length,
    requestCount: Number.isSafeInteger(response.requestCount)
      ? response.requestCount
      : 1,
    snapshotRequestUrl: context.requestUrl,
    snapshotRequestKind: context.requestKind,
    snapshotReferrer: context.referrer,
  });
}

function cloneResponse(response) {
  const {
    snapshotRequestUrl: ignoredSnapshotRequestUrl,
    snapshotRequestKind: ignoredSnapshotRequestKind,
    snapshotReferrer: ignoredSnapshotReferrer,
    ...publicResponse
  } = response;
  return {
    ...publicResponse,
    headers: { ...response.headers },
    redirects: cloneJsonValue(response.redirects),
    body: Buffer.from(response.body),
    timingMs: cloneJsonValue(response.timingMs),
    warmEvidence: cloneJsonValue(response.warmEvidence),
  };
}

export class SealedApplicationSnapshotClient {
  constructor({
    responses = [],
    fallbackClient = null,
    credentialAccess = false,
    targetOrigin = null,
    maxExpansionRequests = MAX_EXPANSION_REQUESTS,
  } = {}) {
    if (!Array.isArray(responses)
      || !fallbackClient || typeof fallbackClient.get !== 'function'
      || !Number.isSafeInteger(maxExpansionRequests) || maxExpansionRequests < 0) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_configuration_invalid',
        'snapshot client requires sealed responses and one bounded fallback client',
      );
    }
    if (targetOrigin !== null) {
      const parsed = new URL(canonicalRequestUrl(`${targetOrigin}/`));
      if (parsed.origin !== targetOrigin || parsed.pathname !== '/') {
        throw new WarmAcquisitionSnapshotError(
          'warm_snapshot_target_origin_invalid',
          'snapshot target origin must be one canonical HTTPS origin',
        );
      }
    }
    this.fallbackClient = fallbackClient;
    this.credentialAccess = credentialAccess === true;
    this.targetOrigin = targetOrigin;
    this.maxExpansionRequests = maxExpansionRequests;
    this.responses = new Map();
    this.inFlight = new Map();
    this.requestLog = [];
    this.uniqueRequestOrder = [];
    this.uniqueRequests = new Set();
    this.snapshotReplayHits = 0;
    this.expansionRequests = 0;
    this.expansionUrls = [];
    this.decodedBytesServed = 0;
    for (const item of responses) {
      if (!item || typeof item !== 'object' || typeof item.requestUrl !== 'string') {
        throw new WarmAcquisitionSnapshotError(
          'warm_snapshot_response_invalid',
          'initial snapshot response is incomplete',
        );
      }
      // A pre-context snapshot can be reconstructed only as document/null;
      // missing data is never upgraded to script or asset semantics.
      const context = canonicalRequestContext(item.requestUrl, {
        requestKind: Object.hasOwn(item, 'requestKind') ? item.requestKind : 'document',
        referrer: Object.hasOwn(item, 'referrer') ? item.referrer : null,
      });
      const key = requestContextKey(context);
      if (this.responses.has(key)) {
        throw new WarmAcquisitionSnapshotError(
          'warm_snapshot_response_duplicate',
          'initial snapshot contains a duplicate request context',
        );
      }
      this.responses.set(key, sealResponse(context, item.response));
    }
  }

  beginCompilerAcquisitionSession() {
    return typeof this.fallbackClient.beginCompilerAcquisitionSession === 'function'
      ? this.fallbackClient.beginCompilerAcquisitionSession()
      : null;
  }

  async #expand(context, locatorExposure, redirectPolicy) {
    if (this.expansionRequests >= this.maxExpansionRequests) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_expansion_budget_exceeded',
        'snapshot expansion exceeded its request budget',
      );
    }
    this.expansionRequests += 1;
    this.expansionUrls.push(context.requestUrl);
    const response = await this.fallbackClient.get(context.requestUrl, {
      locatorExposure,
      redirectPolicy,
      requestKind: context.requestKind,
      referrer: context.referrer,
    });
    const sealed = sealResponse(context, response);
    this.responses.set(requestContextKey(context), sealed);
    return sealed;
  }

  async get(value, {
    locatorExposure = null,
    redirectPolicy = 'follow',
    requestKind = 'document',
    referrer = null,
  } = {}) {
    if (!['caller_input', 'public_static', 'session_private'].includes(locatorExposure)) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_locator_provenance_unknown',
        'snapshot locator provenance is unknown',
      );
    }
    if (!['follow', 'same-origin', 'refuse'].includes(redirectPolicy)) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_redirect_policy_invalid',
        'snapshot redirect policy is invalid',
      );
    }
    const context = canonicalRequestContext(value, { requestKind, referrer });
    const { requestUrl } = context;
    if (locatorExposure === 'session_private'
      && (this.targetOrigin === null || new URL(requestUrl).origin !== this.targetOrigin)) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_private_locator_cross_origin_refused',
        'snapshot refused a cross-origin locator learned from private bytes',
      );
    }
    const key = requestContextKey(context);
    this.requestLog.push(context);
    if (!this.uniqueRequests.has(key)) {
      this.uniqueRequests.add(key);
      this.uniqueRequestOrder.push(context);
    }
    let response = this.responses.get(key);
    let mode = 'snapshot_replay';
    if (!response) {
      mode = 'snapshot_expansion';
      let pending = this.inFlight.get(key);
      if (!pending) {
        pending = this.#expand(context, locatorExposure, redirectPolicy)
          .finally(() => this.inFlight.delete(key));
        this.inFlight.set(key, pending);
      }
      response = await pending;
    } else {
      this.snapshotReplayHits += 1;
    }
    if (redirectPolicy === 'refuse' && response.redirects.length > 0) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_redirect_refused',
        'snapshot redirect was refused by the acquisition policy',
      );
    }
    if (redirectPolicy === 'same-origin' && response.redirects.some(redirect => {
      try {
        return new URL(redirect.to).origin !== new URL(requestUrl).origin;
      } catch {
        return true;
      }
    })) {
      throw new WarmAcquisitionSnapshotError(
        'warm_snapshot_cross_origin_redirect_refused',
        'snapshot cross-origin redirect was refused by the acquisition policy',
      );
    }
    this.decodedBytesServed += response.body.length;
    return {
      ...cloneResponse(response),
      requestCount: 0,
      snapshotMode: mode,
      credentialAccess: this.credentialAccess,
      locatorExposure,
      bodyExposure: locatorExposure === 'session_private'
        ? 'session_private'
        : response.bodyExposure
          ?? (response.credentialAccess === true ? 'session_private' : 'public_static'),
    };
  }

  uniqueRequestUrls() {
    return this.uniqueRequestOrder.map(context => context.requestUrl);
  }

  uniqueRequestContexts() {
    return this.uniqueRequestOrder.map(context => ({ ...context }));
  }

  metrics() {
    return {
      schema: 'apc-warm-acquisition-snapshot-metrics.v1',
      snapshotRequests: this.requestLog.length,
      uniqueSnapshotRequests: this.uniqueRequestOrder.length,
      snapshotReplayHits: this.snapshotReplayHits,
      expansionRequests: this.expansionRequests,
      expansionUrls: [...this.expansionUrls],
      sealedResponses: this.responses.size,
      decodedBytesServed: this.decodedBytesServed,
      credentialAccess: this.credentialAccess,
      credentialMaterialExposed: false,
      networkAuthority: false,
      mutationAuthority: false,
      dispatchAuthority: false,
      browserUsed: false,
      domUsed: false,
      targetCodeExecuted: false,
    };
  }
}
