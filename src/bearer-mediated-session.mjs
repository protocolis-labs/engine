import { createHash, createHmac, randomUUID } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES,
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
  compileAuthenticatedSessionTransportCapability,
  deriveAuthenticatedSessionTransportScopeId,
} from './authenticated-session-transport-capability.mjs';
import {
  compileApplicationSecurityBindingReceipt,
  validateApplicationSecurityBindingReceipt,
} from './application-security-materialization.mjs';
import { validateApplicationHeaderSecurityIntent } from './application-header-security-intent.mjs';
import {
  compileApplicationSecurityMaterialEpoch,
  compileApplicationSecurityMaterializationCommitment,
  compileApplicationSecurityMaterialSetAttestation,
  deriveApplicationSecurityCustodyKey,
  extractSessionDocumentToken,
  validateApplicationSecurityMaterializationCommitment,
  validateApplicationSecurityMaterialSetAttestation,
} from './application-security-lease.mjs';
import { isApplicationAuthorityHeaderName } from './application-security-request-profile.mjs';
import { DestinationPinnedFaultAdapter } from './destination-fault-adapter.mjs';
import { RendererlessHttpSession } from './web-auth.mjs';

const FORBIDDEN_CALLER_HEADER = /^(?:authorization|connection|cookie|host|proxy-authorization|proxy-connection|transfer-encoding|x-api-key)$/iu;
const EXACT_PUBLIC_CALLER_HEADER = new Set(['idempotency-key']);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const BROKER_BEARER_CAPABILITIES = Object.freeze([
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.APPLICATION_SECURITY,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE,
  AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH,
]);

export class BearerMediatedSessionError extends Error {
  constructor(code, message, { ambiguous = false } = {}) {
    super(message);
    this.name = 'BearerMediatedSessionError';
    this.code = code;
    this.ambiguous = ambiguous;
  }
}

function canonicalOrigin(input) {
  let target;
  try {
    target = new URL(input);
  } catch {
    throw new BearerMediatedSessionError('bearer_session_origin_invalid', 'bearer session origin is invalid');
  }
  if (target.protocol !== 'https:' || target.origin !== input
    || target.username || target.password || target.hash || target.search) {
    throw new BearerMediatedSessionError(
      'bearer_session_origin_invalid',
      'bearer session requires one canonical public HTTPS origin',
    );
  }
  return target.origin;
}

function validatedHeaders(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length > 32) {
    throw new BearerMediatedSessionError('bearer_session_headers_invalid', 'bearer session headers are invalid');
  }
  const result = {};
  for (const [name, headerValue] of Object.entries(value)) {
    const normalized = name.toLowerCase();
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u.test(normalized)
      || FORBIDDEN_CALLER_HEADER.test(normalized)
      || (isApplicationAuthorityHeaderName(normalized)
        && !EXACT_PUBLIC_CALLER_HEADER.has(normalized))
      || typeof headerValue !== 'string' || Buffer.byteLength(headerValue, 'utf8') > 8_192
      || /[\r\n]/u.test(headerValue) || Object.hasOwn(result, normalized)) {
      throw new BearerMediatedSessionError(
        'bearer_session_headers_invalid',
        'caller headers contain an invalid, duplicate, or authority-bearing field',
      );
    }
    result[normalized] = headerValue;
  }
  return result;
}

function normalizedResponse(response) {
  return {
    status: response.status,
    url: response.url,
    headers: {
      ...(response.contentType ? { 'content-type': response.contentType } : {}),
      ...(response.location ? { location: response.location } : {}),
    },
    redirect: response.status >= 300 && response.status < 400 ? response.location ?? null : null,
    body: response.body,
    bodySha256: response.bodySha256,
    decodedBytes: response.decodedBytes,
  };
}

export class BrokerBearerMediatedSession {
  #applicationSecurityBindings = new Map();
  #applicationSecurityCommitmentKey = null;

  static async create({
    targetOrigin,
    credential,
    accountBinding,
    sessionRef = `apc-bearer-session://${randomUUID()}`,
    connectTimeoutMs = 3_000,
    applicationSecurityKeySource = null,
  } = {}) {
    const origin = canonicalOrigin(targetOrigin);
    const rawSession = new RendererlessHttpSession({ allowedOrigins: [origin] });
    try {
      const faultAdapter = await DestinationPinnedFaultAdapter.create({
        targetOrigin: origin,
        targetClass: 'public_https',
        connectTimeoutMs,
      });
      return new BrokerBearerMediatedSession({
        targetOrigin: origin,
        credential,
        accountBinding,
        rawSession,
        faultAdapter,
        sessionRef,
        applicationSecurityKeySource,
      });
    } catch (error) {
      credential?.destroy?.();
      await rawSession.close();
      throw error;
    }
  }

  constructor({
    targetOrigin,
    credential,
    accountBinding,
    rawSession,
    faultAdapter,
    sessionRef = `apc-bearer-session://${randomUUID()}`,
    applicationSecurityKeySource = null,
  } = {}) {
    this.origin = canonicalOrigin(targetOrigin);
    if (!credential || typeof credential.authorizationValue !== 'function'
      || typeof credential.destroy !== 'function' || credential.destroyed === true) {
      throw new BearerMediatedSessionError(
        'bearer_session_credential_invalid',
        'bearer session requires one live broker-owned credential',
      );
    }
    if (!accountBinding || !['opaque_account', 'opaque_test_account'].includes(accountBinding.kind)
      || typeof accountBinding.opaqueId !== 'string' || accountBinding.opaqueId.length < 1
      || Buffer.byteLength(accountBinding.opaqueId, 'utf8') > 256) {
      throw new BearerMediatedSessionError(
        'bearer_session_account_invalid',
        'bearer session requires one opaque broker account binding',
      );
    }
    if (!rawSession || typeof rawSession.requestOnce !== 'function'
      || rawSession.validate(this.origin).origin !== this.origin
      || !faultAdapter || faultAdapter.targetOrigin !== this.origin
      || typeof faultAdapter.dispatchDirect !== 'function' || typeof faultAdapter.dispatch !== 'function') {
      throw new BearerMediatedSessionError(
        'bearer_session_transport_invalid',
        'bearer session requires one exact-origin destination-pinned transport',
      );
    }
    this.credential = credential;
    this.accountBinding = { ...accountBinding };
    this.rawSession = rawSession;
    this.faultAdapter = faultAdapter;
    this.sessionRef = sessionRef;
    this.sessionScopeId = deriveAuthenticatedSessionTransportScopeId({
      sessionRef,
      transportKind: AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER,
      capabilities: BROKER_BEARER_CAPABILITIES,
    });
    this.entryUrl = this.origin;
    this.maximumConnections = 2;
    this.destinationTransportWitness = faultAdapter.transportWitness?.() ?? null;
    this.providerName = 'apc_broker_bearer_mediated_session';
    Object.defineProperty(this, 'authenticatedTransportCapability', {
      value: compileAuthenticatedSessionTransportCapability({
        transportKind: AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER,
        capabilities: BROKER_BEARER_CAPABILITIES,
        origin: this.origin,
        sessionScopeId: this.sessionScopeId,
        accountBinding: this.accountBinding,
      }),
      enumerable: true,
      configurable: false,
      writable: false,
    });
    this.closed = false;
    if (applicationSecurityKeySource !== null) {
      if (typeof credential.deriveApplicationSecurityCommitmentKey !== 'function') {
        throw new BearerMediatedSessionError(
          'bearer_session_commitment_key_unavailable',
          'broker credential cannot derive an application security commitment key',
        );
      }
      const custodyKey = deriveApplicationSecurityCustodyKey(applicationSecurityKeySource);
      try {
        this.#applicationSecurityCommitmentKey = credential.deriveApplicationSecurityCommitmentKey(
          custodyKey,
          canonicalJson({
            schema: 'apc-application-security-key-context.v1',
            targetOrigin: this.origin,
            sessionRef: this.sessionRef,
            sessionScopeId: this.sessionScopeId,
            accountBindingSha256: sha256(canonicalJson(this.accountBinding)),
          }),
        );
      } finally {
        custodyKey.fill(0);
      }
    }
  }

  validate(input) {
    if (this.closed) throw new BearerMediatedSessionError('bearer_session_closed', 'bearer session is closed');
    let target;
    try {
      target = new URL(input, this.origin);
    } catch {
      throw new BearerMediatedSessionError('bearer_session_url_invalid', 'bearer session URL is invalid');
    }
    if (target.origin !== this.origin || target.username || target.password || target.hash) {
      throw new BearerMediatedSessionError(
        'bearer_session_origin_escape',
        'bearer session request attempted to leave its exact provider origin',
      );
    }
    return target;
  }

  async describeAcquisitionRequestVariant({
    url,
    method = 'GET',
    purpose = 'application-artifact',
  } = {}) {
    if (this.closed) {
      throw new BearerMediatedSessionError(
        'bearer_session_closed',
        'bearer session is closed',
      );
    }
    if (!this.#applicationSecurityCommitmentKey) {
      throw new BearerMediatedSessionError(
        'bearer_session_commitment_key_unavailable',
        'bearer warm acquisition requires the private APC custody key',
      );
    }
    if (method !== 'GET' || purpose !== 'application-artifact') {
      throw new BearerMediatedSessionError(
        'bearer_session_acquisition_scope_refused',
        'bearer warm request binding is restricted to application artifact GETs',
      );
    }
    const target = this.validate(url);
    const accountBindingSha256 = sha256(canonicalJson(this.accountBinding));
    const stableInput = canonicalJson({
      schema: 'apc-bearer-warm-reuse-scope.v1',
      origin: this.origin,
      accountBindingSha256,
      method,
      purpose,
    });
    const exactInput = canonicalJson({
      schema: 'apc-bearer-warm-request-variant.v1',
      origin: this.origin,
      accountBindingSha256,
      method,
      purpose,
      requestUrl: target.href,
      sessionRef: this.sessionRef,
    });
    return {
      schema: 'apc-authenticated-acquisition-request-variant.v1',
      exactOrigin: this.origin,
      requestUrl: target.href,
      method,
      purpose,
      reuseScopeSha256: createHmac('sha256', this.#applicationSecurityCommitmentKey)
        .update('APC-BEARER-WARM-REUSE-SCOPE-V1\0', 'utf8')
        .update(stableInput, 'utf8')
        .digest('hex'),
      requestVariantSha256: createHmac('sha256', this.#applicationSecurityCommitmentKey)
        .update('APC-BEARER-WARM-REQUEST-VARIANT-V1\0', 'utf8')
        .update(exactInput, 'utf8')
        .digest('hex'),
      credentialAccess: true,
      secretMaterialExposed: false,
      authority: false,
      dispatchAuthority: false,
    };
  }

  async assertNoTransportAuthorityInPublicValue(value) {
    if (typeof value !== 'string') {
      throw new BearerMediatedSessionError(
        'bearer_session_public_value_invalid',
        'bearer authority-erasure inspection requires serialized text',
      );
    }
    const authorization = this.credential.authorizationValue();
    const secret = authorization.replace(/^Bearer /u, '');
    const variants = new Set([
      authorization,
      secret,
      encodeURIComponent(secret),
      Buffer.from(secret, 'utf8').toString('base64'),
      Buffer.from(secret, 'utf8').toString('base64url'),
    ]);
    if ([...variants].some(candidate => candidate.length >= 8 && value.includes(candidate))) {
      throw new BearerMediatedSessionError(
        'bearer_session_public_value_retained_authority',
        'public compiler value retained private bearer authority',
      );
    }
    await this.rawSession.assertNoCookieAuthorityInPublicValue(value);
    return true;
  }

  #authorizedRequest({ method, url, headers, body, maxResponseBytes }) {
    if (!/^[A-Z]+$/u.test(method ?? '') || !Number.isInteger(maxResponseBytes)
      || maxResponseBytes < 1 || maxResponseBytes > 2 * 1024 * 1024) {
      throw new BearerMediatedSessionError(
        'bearer_session_request_invalid',
        'bearer session request method or response budget is invalid',
      );
    }
    const target = this.validate(url);
    return {
      method,
      url: target.href,
      headers: {
        ...validatedHeaders(headers),
        authorization: this.credential.authorizationValue(),
      },
      body,
      bodyLimit: maxResponseBytes,
    };
  }

  async #scriptVisibleCookies(target, cookieNames) {
    if (cookieNames.length === 0) return [];
    if (!this.rawSession.jar || typeof this.rawSession.jar.getCookies !== 'function') {
      throw new BearerMediatedSessionError(
        'bearer_session_cookie_store_unavailable',
        'bearer session cannot prove script-visible cookie state',
      );
    }
    let cookies;
    try {
      cookies = await this.rawSession.jar.getCookies(target.href, {
        http: false,
        sameSiteContext: 'strict',
      });
    } catch {
      throw new BearerMediatedSessionError(
        'bearer_session_cookie_state_invalid',
        'bearer session cookie state could not be evaluated',
      );
    }
    const selected = [];
    for (const name of cookieNames) {
      const cookie = cookies.find(item => item?.key === name && item.httpOnly !== true);
      if (!cookie || typeof cookie.value !== 'string') {
        throw new BearerMediatedSessionError(
          'bearer_session_xsrf_cookie_unavailable',
          `script-visible cookie ${name} is unavailable for the exact request URL`,
        );
      }
      selected.push(cookie);
    }
    return selected;
  }

  async preflightApplicationSecurityIntent({
    intent,
    candidateId,
    hypothesisSha256,
    targetUrl,
    sourceUrl = null,
  } = {}) {
    if (this.closed || this.credential.destroyed === true) {
      throw new BearerMediatedSessionError(
        'bearer_session_closed',
        'bearer session is closed',
      );
    }
    const validatedIntent = validateApplicationHeaderSecurityIntent(intent);
    const target = this.validate(targetUrl);
    if (validatedIntent.targetOrigin !== this.origin) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_intent_mismatch',
        'application security intent is detached from the session origin',
      );
    }
    const cookieNames = [...new Set(validatedIntent.intents
      .filter(item => item.kind === 'session_cookie_echo').map(item => item.cookieName))].sort();
    await this.#scriptVisibleCookies(target, cookieNames);
    const documentRecipes = validatedIntent.intents
      .filter(item => item.kind === 'session_document_token_echo');
    const materialEpochs = [];
    const leasedHeaderValues = new Map();
    let materialSourceReads = 0;
    if (documentRecipes.length > 0) {
      if (!this.#applicationSecurityCommitmentKey) {
        throw new BearerMediatedSessionError(
          'bearer_session_commitment_key_unavailable',
          'session-derived request material requires the private APC custody key',
        );
      }
      if (documentRecipes.length > 8 || typeof sourceUrl !== 'string') {
        throw new BearerMediatedSessionError(
          'bearer_session_material_source_invalid',
          'session-derived request material source is missing or exceeds its recipe budget',
        );
      }
      const source = this.validate(sourceUrl);
      let response;
      try {
        response = await this.dispatch({
          method: 'GET',
          url: source.href,
          maxResponseBytes: 2 * 1024 * 1024,
        });
      } catch (error) {
        if (error instanceof BearerMediatedSessionError) throw error;
        throw new BearerMediatedSessionError(
          'bearer_session_material_source_failed',
          'session-derived request material source could not be fetched',
        );
      }
      materialSourceReads = 1;
      if (response.status < 200 || response.status > 299 || response.redirect !== null
        || response.url !== source.href
        || !/^text\/html(?:\s*;|$)/iu.test(response.headers?.['content-type'] ?? '')) {
        throw new BearerMediatedSessionError(
          'bearer_session_material_source_invalid',
          'session-derived request material requires one exact-origin non-redirected HTML source',
        );
      }
      for (const recipe of documentRecipes) {
        const value = extractSessionDocumentToken({ recipe, body: response.body });
        if (leasedHeaderValues.has(recipe.headerName)) {
          throw new BearerMediatedSessionError(
            'bearer_session_material_header_ambiguous',
            'multiple private material recipes target the same header',
          );
        }
        leasedHeaderValues.set(recipe.headerName, Buffer.from(value, 'utf8'));
        materialEpochs.push(compileApplicationSecurityMaterialEpoch({
          key: this.#applicationSecurityCommitmentKey,
          recipe,
          sourceUrl: source.href,
          value,
        }));
      }
    }
    const receipt = compileApplicationSecurityBindingReceipt({
      intent: validatedIntent,
      candidateId,
      hypothesisSha256,
      sessionScopeId: this.sessionScopeId,
      accountBinding: this.accountBinding,
      targetUrlSha256: sha256(target.href),
      readableCookieNames: cookieNames,
      materialEpochs,
      materialSourceReads,
    });
    this.#applicationSecurityBindings.set(receipt.bindingReceiptSha256, {
      receipt,
      intent: validatedIntent,
      targetUrl: target.href,
      sourceUrl: documentRecipes.length > 0 ? this.validate(sourceUrl).href : null,
      documentRecipes,
      leasedHeaderValues,
      materialization: null,
      materialSetAttestation: null,
      materialSetRequest: null,
    });
    return receipt;
  }

  sealApplicationSecurityMaterialization({
    bindingReceipt,
    method,
    url,
    headers = {},
    bodySha256,
    requestDigest,
  } = {}) {
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || receipt.materialEpochs.length < 1 || !this.#applicationSecurityCommitmentKey) {
      throw new BearerMediatedSessionError(
        'bearer_session_materialization_unavailable',
        'application security materialization is not owned by this live broker session',
      );
    }
    if (binding.materialization !== null) {
      throw new BearerMediatedSessionError(
        'bearer_session_materialization_replay_refused',
        'application security materialization may be sealed only once',
      );
    }
    const target = this.validate(url);
    const callerHeaders = validatedHeaders(headers);
    if (method !== receipt.method || target.href !== binding.targetUrl
      || !/^[a-f0-9]{64}$/u.test(bodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(requestDigest ?? '')) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_request_mismatch',
        'application request differs from its private security preflight',
      );
    }
    const materialization = compileApplicationSecurityMaterializationCommitment({
      key: this.#applicationSecurityCommitmentKey,
      bindingReceipt: receipt,
      request: {
        method,
        url: target.href,
        headersDigest: sha256(canonicalJson(callerHeaders)),
        bodySha256,
        requestDigest,
      },
    });
    binding.materialization = materialization;
    return materialization;
  }

  async revalidateApplicationSecurityMaterialization({ bindingReceipt } = {}) {
    if (this.closed || this.credential.destroyed === true) {
      throw new BearerMediatedSessionError(
        'bearer_session_closed',
        'bearer session is closed',
      );
    }
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_binding_invalid',
        'application security receipt is not owned by this live bearer session',
      );
    }
    if (receipt.schema !== 'apc-application-security-binding-receipt.v1') {
      throw new BearerMediatedSessionError(
        'bearer_session_security_binding_invalid',
        'bearer document-token freshness requires its exact v1 binding receipt',
      );
    }
    if (receipt.materialEpochs.length === 0) {
      return {
        schema: 'apc-application-security-freshness.v1',
        bindingReceiptSha256: receipt.bindingReceiptSha256,
        materialSourceReads: 0,
        fresh: true,
      };
    }
    if (binding.materialization === null || typeof binding.sourceUrl !== 'string'
      || !Array.isArray(binding.documentRecipes) || binding.documentRecipes.length < 1
      || !this.#applicationSecurityCommitmentKey) {
      throw new BearerMediatedSessionError(
        'bearer_session_materialization_unavailable',
        'application security materialization is not ready for freshness validation',
      );
    }
    const response = await this.dispatch({
      method: 'GET',
      url: binding.sourceUrl,
      maxResponseBytes: 2 * 1024 * 1024,
    });
    if (response.status < 200 || response.status > 299 || response.redirect !== null
      || response.url !== binding.sourceUrl
      || !/^text\/html(?:\s*;|$)/iu.test(response.headers?.['content-type'] ?? '')) {
      throw new BearerMediatedSessionError(
        'bearer_session_material_source_invalid',
        'application security freshness requires one exact-origin non-redirected HTML source',
      );
    }
    const freshValues = new Map();
    const materialEpochs = [];
    try {
      for (const recipe of binding.documentRecipes) {
        const value = extractSessionDocumentToken({ recipe, body: response.body });
        freshValues.set(recipe.headerName, Buffer.from(value, 'utf8'));
        materialEpochs.push(compileApplicationSecurityMaterialEpoch({
          key: this.#applicationSecurityCommitmentKey,
          recipe,
          sourceUrl: binding.sourceUrl,
          value,
        }));
      }
      if (canonicalJson(materialEpochs) !== canonicalJson(receipt.materialEpochs)) {
        throw new BearerMediatedSessionError(
          'bearer_session_material_epoch_changed',
          'application security material changed after approval; no mutation was attempted',
        );
      }
      for (const privateValue of binding.leasedHeaderValues.values()) privateValue.fill(0);
      binding.leasedHeaderValues = freshValues;
      return {
        schema: 'apc-application-security-freshness.v1',
        bindingReceiptSha256: receipt.bindingReceiptSha256,
        materialSourceReads: 1,
        fresh: true,
      };
    } catch (error) {
      for (const privateValue of freshValues.values()) privateValue.fill(0);
      throw error;
    }
  }

  async attestApplicationSecurityMaterialization({
    bindingReceipt,
    method,
    url,
    headers = {},
    bodySha256,
    bodyBytes,
    requestDigest,
    erasedRequestSha256,
    publicHeaderProofs = [],
  } = {}) {
    if (this.closed || this.credential.destroyed === true) {
      throw new BearerMediatedSessionError(
        'bearer_session_closed',
        'bearer session is closed',
      );
    }
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_binding_invalid',
        'application security receipt is not owned by this live broker session',
      );
    }
    if (!this.#applicationSecurityCommitmentKey) {
      throw new BearerMediatedSessionError(
        'bearer_session_commitment_key_unavailable',
        'D1 material-set attestation requires the private APC custody key',
      );
    }
    if (binding.materialSetAttestation !== null) {
      throw new BearerMediatedSessionError(
        'bearer_session_material_set_replay_refused',
        'D1 material-set attestation may be issued only once per live binding',
      );
    }
    binding.materialSetAttestation = 'pending';
    try {
      const target = this.validate(url);
      const callerHeaders = validatedHeaders(headers);
      if (method !== receipt.method || target.href !== binding.targetUrl
        || sha256(target.href) !== receipt.targetUrlSha256
        || !/^[a-f0-9]{64}$/u.test(bodySha256 ?? '')
        || !Number.isSafeInteger(bodyBytes) || bodyBytes < 0 || bodyBytes > 64 * 1024
        || !/^[a-f0-9]{64}$/u.test(requestDigest ?? '')
        || !/^[a-f0-9]{64}$/u.test(erasedRequestSha256 ?? '')) {
        throw new BearerMediatedSessionError(
          'bearer_session_security_request_mismatch',
          'D1 application request differs from its private security preflight',
        );
      }
      if (receipt.recipes.filter(recipe => recipe.kind === 'broker_bearer').length !== 1
        || receipt.recipes.some(recipe => recipe.kind === 'session_cookie_echo')) {
        throw new BearerMediatedSessionError(
          'bearer_session_d1_recipe_unsupported',
          'D1a requires one Bearer recipe and refuses cookie-echo transport until D1b',
        );
      }
      if (!this.rawSession.jar || typeof this.rawSession.jar.getCookieString !== 'function') {
        throw new BearerMediatedSessionError(
          'bearer_session_cookie_store_unavailable',
          'D1a requires an exact ambient-cookie absence check',
        );
      }
      let ambientCookie;
      try {
        ambientCookie = await this.rawSession.jar.getCookieString(target.href, {
          http: true,
          sameSiteContext: 'strict',
        });
      } catch {
        throw new BearerMediatedSessionError(
          'bearer_session_cookie_state_invalid',
          'D1a could not prove the absence of ambient cookie authority',
        );
      }
      if (typeof ambientCookie !== 'string') {
        throw new BearerMediatedSessionError(
          'bearer_session_cookie_state_invalid',
          'D1a ambient cookie projection is invalid',
        );
      }
      if (ambientCookie) {
        throw new BearerMediatedSessionError(
          'bearer_session_ambient_cookie_unmodeled',
          'D1a refuses ambient cookie authority until its shipped-source transport motif is proved',
        );
      }
      const privateHeaders = [];
      try {
        privateHeaders.push([
          'authorization',
          Buffer.from(this.credential.authorizationValue(), 'utf8'),
        ]);
        for (const [headerName, privateValue] of binding.leasedHeaderValues) {
          privateHeaders.push([headerName, Buffer.from(privateValue)]);
        }
        privateHeaders.sort(([left], [right]) => compareAscii(left, right));
        const attestation = compileApplicationSecurityMaterialSetAttestation({
          key: this.#applicationSecurityCommitmentKey,
          bindingReceipt: receipt,
          request: {
            method,
            url: target.href,
            headers: callerHeaders,
            bodySha256,
            bodyBytes,
            requestDigest,
          },
          privateHeaders,
          publicHeaderProofs,
          destinationTransportWitness: this.destinationTransportWitness,
          expectedErasedRequestSha256: erasedRequestSha256,
        });
        binding.materialSetAttestation = validateApplicationSecurityMaterialSetAttestation(
          attestation,
        );
        binding.materialSetRequest = {
          method,
          url: target.href,
          headersJson: canonicalJson(callerHeaders),
          bodySha256,
          bodyBytes,
          requestDigest,
        };
        return binding.materialSetAttestation;
      } finally {
        for (const [, bytes] of privateHeaders) bytes.fill(0);
      }
    } catch (error) {
      binding.materialSetAttestation = 'consumed_failed';
      throw error;
    }
  }

  async #applicationAuthorizedRequest({
    bindingReceipt,
    securityMaterialization,
    method,
    url,
    headers,
    body,
    maxResponseBytes,
  }) {
    const receipt = validateApplicationSecurityBindingReceipt(bindingReceipt);
    const binding = this.#applicationSecurityBindings.get(receipt.bindingReceiptSha256);
    if (!binding || canonicalJson(binding.receipt) !== canonicalJson(receipt)
      || receipt.sessionScopeId !== this.sessionScopeId
      || receipt.accountBindingSha256 !== sha256(canonicalJson(this.accountBinding))) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_binding_invalid',
        'application security receipt is not owned by this live broker session',
      );
    }
    const target = this.validate(url);
    if (method !== receipt.method || target.href !== binding.targetUrl
      || sha256(target.href) !== receipt.targetUrlSha256) {
      throw new BearerMediatedSessionError(
        'bearer_session_security_request_mismatch',
        'application request differs from its private security preflight',
      );
    }
    const callerHeaders = validatedHeaders(headers);
    const ownedBody = Buffer.isBuffer(body) ? Buffer.from(body) : body;
    if (receipt.recipes.some(recipe => Object.hasOwn(callerHeaders, recipe.headerName))) {
      throw new BearerMediatedSessionError(
        'bearer_session_headers_invalid',
        'caller attempted to supply a broker-owned application security header',
      );
    }
    if (binding.materialSetAttestation !== null) {
      if (typeof binding.materialSetAttestation !== 'object'
        || Array.isArray(binding.materialSetAttestation)) {
        const pending = binding.materialSetAttestation === 'pending';
        throw new BearerMediatedSessionError(
          pending
            ? 'bearer_session_material_set_pending'
            : 'bearer_session_material_set_consumed',
          pending
            ? 'application dispatch cannot overtake its pending D1 material-set attestation'
            : 'application dispatch cannot follow a failed or consumed D1 material-set attestation',
        );
      }
      const exactBody = ownedBody ?? Buffer.alloc(0);
      if (!Buffer.isBuffer(exactBody)
        || !binding.materialSetRequest
        || binding.materialSetRequest.method !== method
        || binding.materialSetRequest.url !== target.href
        || binding.materialSetRequest.headersJson !== canonicalJson(callerHeaders)
        || binding.materialSetRequest.bodySha256 !== sha256(exactBody)
        || binding.materialSetRequest.bodyBytes !== exactBody.length) {
        throw new BearerMediatedSessionError(
          'bearer_session_attested_request_mismatch',
          'application request changed after its exact D1 material-set attestation',
        );
      }
    }
    if (receipt.materialEpochs.length > 0) {
      const supplied = validateApplicationSecurityMaterializationCommitment(securityMaterialization);
      const bodyDigest = sha256(ownedBody ?? Buffer.alloc(0));
      const rebuilt = compileApplicationSecurityMaterializationCommitment({
        key: this.#applicationSecurityCommitmentKey,
        bindingReceipt: receipt,
        request: {
          method,
          url: target.href,
          headersDigest: sha256(canonicalJson(callerHeaders)),
          bodySha256: bodyDigest,
          requestDigest: supplied.requestDigest,
        },
      });
      if (canonicalJson(supplied) !== canonicalJson(binding.materialization)
        || canonicalJson(supplied) !== canonicalJson(rebuilt)
        || supplied.bodySha256 !== bodyDigest) {
        throw new BearerMediatedSessionError(
          'bearer_session_materialization_mismatch',
          'application request changed after its private materialization was sealed',
        );
      }
    } else if (securityMaterialization !== null && securityMaterialization !== undefined) {
      throw new BearerMediatedSessionError(
        'bearer_session_materialization_unexpected',
        'application request supplied an unexpected security materialization',
      );
    }
    const request = this.#authorizedRequest({
      method,
      url,
      headers: callerHeaders,
      body: ownedBody,
      maxResponseBytes,
    });
    for (const [headerName, privateValue] of binding.leasedHeaderValues) {
      request.headers[headerName] = privateValue.toString('utf8');
    }
    const cookieRecipes = receipt.recipes.filter(recipe => recipe.kind === 'session_cookie_echo');
    const cookies = await this.#scriptVisibleCookies(target, cookieRecipes.map(recipe => recipe.cookieName));
    for (let index = 0; index < cookieRecipes.length; index += 1) {
      const value = cookies[index].value;
      if (/[\r\n]/u.test(value) || Buffer.byteLength(value, 'utf8') > 8_192) {
        throw new BearerMediatedSessionError(
          'bearer_session_xsrf_cookie_invalid',
          'script-visible cookie value is not a valid bounded HTTP header value',
        );
      }
      request.headers[cookieRecipes[index].headerName] = value;
    }
    return request;
  }

  async dispatch({ method, url, headers = {}, body = null, maxResponseBytes = 64 * 1024 } = {}) {
    const request = this.#authorizedRequest({ method, url, headers, body, maxResponseBytes });
    try {
      return normalizedResponse(await this.faultAdapter.dispatchDirect(this.rawSession, request));
    } catch (error) {
      if (error instanceof BearerMediatedSessionError) throw error;
      throw new BearerMediatedSessionError(
        error.code ?? 'bearer_session_transport_failed',
        'bearer session transport failed',
        { ambiguous: error.ambiguous === true || !['GET', 'HEAD'].includes(method) },
      );
    }
  }

  async dispatchWithApplicationSecurity({
    bindingReceipt,
    securityMaterialization = null,
    method,
    url,
    headers = {},
    body = null,
    maxResponseBytes = 64 * 1024,
  } = {}) {
    const request = await this.#applicationAuthorizedRequest({
      bindingReceipt,
      securityMaterialization,
      method,
      url,
      headers,
      body,
      maxResponseBytes,
    });
    try {
      return normalizedResponse(await this.faultAdapter.dispatchDirect(this.rawSession, request));
    } catch (error) {
      if (error instanceof BearerMediatedSessionError) throw error;
      throw new BearerMediatedSessionError(
        error.code ?? 'bearer_session_transport_failed',
        'bearer session transport failed',
        { ambiguous: error.ambiguous === true || !['GET', 'HEAD'].includes(method) },
      );
    }
  }

  async dispatchAmbiguous({ method, url, headers = {}, body = null, maxResponseBytes = 64 * 1024 } = {}) {
    if (['GET', 'HEAD'].includes(method)) {
      throw new BearerMediatedSessionError(
        'bearer_session_request_invalid',
        'ambiguous bearer dispatch requires a mutating method',
      );
    }
    const request = this.#authorizedRequest({ method, url, headers, body, maxResponseBytes });
    try {
      return normalizedResponse(await this.faultAdapter.dispatch(this.rawSession, request));
    } catch (error) {
      throw new BearerMediatedSessionError(
        error.code ?? 'bearer_session_transport_failed',
        'bearer session ambiguous transport completed without a normal response',
        { ambiguous: error.ambiguous === true },
      );
    }
  }

  async acquire({ requestId, sessionRef, url, method = 'GET', budget } = {}) {
    if (sessionRef !== this.sessionRef) {
      throw new BearerMediatedSessionError(
        'bearer_session_ref_mismatch',
        'opaque bearer session reference does not match its owner',
      );
    }
    if (!['GET', 'HEAD'].includes(method)) {
      throw new BearerMediatedSessionError(
        'bearer_session_acquisition_method_refused',
        'bearer acquisition permits GET or HEAD only',
      );
    }
    const response = await this.dispatch({
      method,
      url,
      maxResponseBytes: budget?.decodedBytes ?? 2 * 1024 * 1024,
    });
    return {
      schema: 'uwc-session-acquire-result.v1',
      requestId,
      status: response.status,
      finalUrl: response.url,
      sessionScopeId: this.sessionScopeId,
      headers: response.headers,
      redirect: response.redirect,
      body: response.body,
      compressedBytes: response.decodedBytes,
      decodedBytes: response.decodedBytes,
      bodySha256: response.bodySha256,
      timingMs: { headers: null, body: null },
      credentialAccess: true,
    };
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    for (const binding of this.#applicationSecurityBindings.values()) {
      for (const value of binding.leasedHeaderValues ?? []) value[1].fill(0);
    }
    this.#applicationSecurityBindings.clear();
    this.#applicationSecurityCommitmentKey?.fill(0);
    this.#applicationSecurityCommitmentKey = null;
    this.credential.destroy();
    await this.faultAdapter.close?.();
    await this.rawSession.close?.();
  }
}
