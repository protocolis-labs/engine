import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  AUTHENTICATED_SESSION_TRANSPORT_KINDS,
} from './authenticated-session-transport-capability.mjs';
import { detectRendererlessAuthenticationChallenge } from './web-auth.mjs';

const TRANSPORT_KINDS = new Set(
  Object.values(AUTHENTICATED_SESSION_TRANSPORT_KINDS),
);
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSessionPresenceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSessionPresenceError';
    this.code = code;
  }
}

function canonicalHttpUrl(value, field) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      `${field} is invalid`,
    );
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      `${field} must be a plain HTTP(S) URL`,
    );
  }
  return url;
}

function planPayload(plan) {
  return {
    schema: plan.schema,
    method: plan.method,
    url: plan.url,
    targetOrigin: plan.targetOrigin,
    sessionTransportKind: plan.sessionTransportKind,
    verificationMode: plan.verificationMode,
    protectedTargetObserved: plan.protectedTargetObserved,
    authenticationOrigins: plan.authenticationOrigins,
    maximumDecodedBytes: plan.maximumDecodedBytes,
    redirectPolicy: plan.redirectPolicy,
  };
}

function validatePlan(plan) {
  if (!plan || plan.schema !== 'apc-authenticated-session-presence-plan.v1'
    || plan.method !== 'GET' || !TRANSPORT_KINDS.has(plan.sessionTransportKind)
    || !['protected_2xx', 'witnessed_protected_get_no_challenge'].includes(plan.verificationMode)
    || plan.protectedTargetObserved !== true
    || !Array.isArray(plan.authenticationOrigins)
    || plan.authenticationOrigins.length < 1 || plan.authenticationOrigins.length > 16
    || !Number.isSafeInteger(plan.maximumDecodedBytes)
    || plan.maximumDecodedBytes < 1 || plan.maximumDecodedBytes > 2 * 1024 * 1024
    || plan.redirectPolicy !== 'classify_then_refuse'
    || !SHA256_HEX.test(plan.planDigest ?? '')) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      'authenticated session presence plan is incomplete',
    );
  }
  const url = canonicalHttpUrl(plan.url, 'presence URL');
  const target = canonicalHttpUrl(plan.targetOrigin, 'presence target origin');
  if (target.href !== target.origin && target.href !== `${target.origin}/`
    || url.origin !== target.origin
    || plan.authenticationOrigins.some(origin => {
      try {
        const parsed = canonicalHttpUrl(origin, 'authentication origin');
        return parsed.href !== parsed.origin && parsed.href !== `${parsed.origin}/`;
      } catch {
        return true;
      }
    })
    || plan.planDigest !== sha256(canonicalJson(planPayload(plan)))) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      'authenticated session presence plan does not bind its origin or digest',
    );
  }
  return plan;
}

export function compileAuthenticatedSessionPresencePlan({
  presenceUrl,
  targetOrigin,
  authenticationOrigins = [],
  sessionTransportKind,
  sessionWitness,
  maximumDecodedBytes = 512 * 1024,
} = {}) {
  if (!TRANSPORT_KINDS.has(sessionTransportKind)
    || sessionWitness?.protectedTargetObserved !== true) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_evidence_unavailable',
      'presence planning requires a witnessed protected target and supported transport',
    );
  }
  const target = canonicalHttpUrl(targetOrigin, 'presence target origin');
  const url = canonicalHttpUrl(presenceUrl, 'presence URL');
  if ((target.href !== target.origin && target.href !== `${target.origin}/`)
    || url.origin !== target.origin
    || !Number.isSafeInteger(maximumDecodedBytes)
    || maximumDecodedBytes < 1 || maximumDecodedBytes > 2 * 1024 * 1024) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      'presence probe must remain on the witnessed application origin and within budget',
    );
  }
  const origins = [...new Set([
    target.origin,
    ...authenticationOrigins.map(origin => canonicalHttpUrl(origin, 'authentication origin').origin),
  ])].sort();
  if (origins.length > 16) {
    throw new AuthenticatedSessionPresenceError(
      'authenticated_session_presence_plan_invalid',
      'presence plan contains too many authentication origins',
    );
  }
  const payload = {
    schema: 'apc-authenticated-session-presence-plan.v1',
    method: 'GET',
    url: url.href,
    targetOrigin: target.origin,
    sessionTransportKind,
    verificationMode: sessionTransportKind
      === AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER
      ? 'protected_2xx' : 'witnessed_protected_get_no_challenge',
    protectedTargetObserved: true,
    authenticationOrigins: origins,
    maximumDecodedBytes,
    redirectPolicy: 'classify_then_refuse',
  };
  return Object.freeze({
    ...payload,
    authenticationOrigins: Object.freeze([...origins]),
    planDigest: sha256(canonicalJson(payload)),
  });
}

export function evaluateAuthenticatedSessionPresence({ plan, response } = {}) {
  validatePlan(plan);
  if (!response || !Number.isInteger(response.status)) {
    return {
      status: 'retryable_failure',
      reasonCode: 'authenticated_session_presence_response_invalid',
      authenticationStateVerified: false,
    };
  }
  if (response.redirect) {
    let redirectOrigin = null;
    try {
      redirectOrigin = new URL(response.redirect, plan.url).origin;
    } catch {}
    return {
      status: plan.authenticationOrigins.includes(redirectOrigin)
        ? 'reauth_required' : 'retryable_failure',
      reasonCode: plan.authenticationOrigins.includes(redirectOrigin)
        ? 'authenticated_session_login_redirect'
        : 'authenticated_session_presence_redirect_unproved',
      authenticationStateVerified: false,
    };
  }
  if ([401, 403].includes(response.status)) {
    return {
      status: 'reauth_required',
      reasonCode: 'authenticated_session_unauthorized',
      authenticationStateVerified: false,
    };
  }
  if (response.status < 200 || response.status >= 300 || !Buffer.isBuffer(response.body)) {
    return {
      status: 'retryable_failure',
      reasonCode: 'authenticated_session_presence_response_unproved',
      authenticationStateVerified: false,
    };
  }
  const challenge = detectRendererlessAuthenticationChallenge({
    body: response.body,
    contentType: response.headers?.['content-type'] ?? response.contentType,
    responseUrl: response.finalUrl ?? plan.url,
    authenticationContext: {
      schema: 'apc-rendererless-authentication-context.v1',
      transitionObserved: true,
      challengeOrigins: plan.authenticationOrigins,
    },
  });
  if (challenge) {
    return {
      status: 'reauth_required',
      reasonCode: 'authenticated_session_login_challenge',
      authenticationStateVerified: false,
      challengeKind: challenge.kind,
    };
  }
  return {
    status: 'verified',
    reasonCode: null,
    authenticationStateVerified: true,
  };
}
