import { createHash, createHmac, randomBytes } from 'node:crypto';
import { types } from 'node:util';

import { isAttemptJournal } from './attempt-journal.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { isBrowserKernelFirecrackerR3LifecycleOwner } from './browser-kernel-firecracker-r3-lifecycle-owner.mjs';
import { BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN } from './browser-kernel-worker-bootstrap-envelope.mjs';
import {
  assertBrowserKernelPrivateRuntimePolicyTransition,
  isBrowserKernelPrivateRuntimePolicy,
  readBrowserKernelPrivateRuntimePolicy,
} from './browser-kernel-private-runtime-policy.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const HTTP_METHOD = /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}$/u;
const SAFE_METHODS = new Set(['GET', 'HEAD']);
const TRANSITION_KINDS = new Set([
  'initial_navigation', 'redirect_navigation', 'authentication_continuation', 'subresource',
  'frame_navigation', 'popup_navigation', 'worker_request',
  'service_worker_request', 'websocket', 'stream',
]);
const ACTION_DISPATCH_CLASS = new Map([
  ['credential', 'credential'],
  ['factor_selection', 'factor'],
  ['factor', 'factor'],
  ['read', 'nonsecret'],
  ['application', 'nonsecret'],
]);
const TERMINAL_ATTEMPT_PHASES = new Set(['verified', 'failed', 'unknown_outcome']);
const MAX_TRANSITIONS = 256;
// Product start permits sixteen additional origins plus target and credential.
const MAX_ORIGIN_COMMITMENTS = 18;
const AUTHORITIES = new WeakSet();
const R3_TRANSITION_OWNERS = new WeakSet();
const FUNCTION_BIND = Function.prototype.bind;
const PLATFORM_NOW = Date.now.bind(Date);
const CONFIGURATION_KEYS = new Set([
  'leaseId', 'allowedOriginSha256s', 'allowedOriginGraphSha256', 'policySha256', 'journal',
  'clock', 'decisionKey', 'runtimePolicy',
]);

export class BrowserKernelInstalledTransitionAuthorityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelInstalledTransitionAuthorityError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelInstalledTransitionAuthorityError(code, message);
}

function digest(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_installed_transition_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field, nullable = false) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_installed_transition_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function integer(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_installed_transition_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function trustedClock(value) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_installed_transition_configuration_invalid', 'trusted clock is not an inert callable');
  }
  const clock = Reflect.apply(FUNCTION_BIND, value, [undefined]);
  let lastNowMs = null;
  return () => {
    let nowMs;
    try { nowMs = Reflect.apply(clock, undefined, []); } catch {
      fail('browser_kernel_installed_transition_not_current', 'trusted time is invalid');
    }
    if (!Number.isSafeInteger(nowMs) || nowMs < 0
      || lastNowMs !== null && nowMs < lastNowMs) {
      fail('browser_kernel_installed_transition_not_current', 'trusted time is invalid');
    }
    lastNowMs = nowMs;
    return nowMs;
  };
}

function checkedConfiguration(value) {
  const input = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_installed_transition_configuration_invalid',
    field: 'installed transition authority configuration',
  });
  if (Object.hasOwn(input, 'r3LifecycleOwner')) {
    if (Object.keys(input).length !== 1
      || !isBrowserKernelFirecrackerR3LifecycleOwner(input.r3LifecycleOwner)) {
      fail('browser_kernel_installed_transition_configuration_invalid',
        'R3 transition configuration requires only its exact lifecycle owner');
    }
    const owner = input.r3LifecycleOwner;
    if (R3_TRANSITION_OWNERS.has(owner)) {
      fail('browser_kernel_installed_transition_configuration_invalid', 'R3 transition owner was already reserved');
    }
    const context = owner.bootstrapContext();
    const startup = owner.workerStartup();
    return Object.freeze({
      leaseId: context.launchGrant.leaseId,
      allowedOriginGraphSha256: startup.bind.authority.allowedOriginGraphSha256,
      policySha256: startup.bind.authority.policySha256,
      journal: null, clock: trustedClock(PLATFORM_NOW), decisionKey: randomBytes(32),
      allowedOriginSha256s: Object.freeze([sha256(BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN)]),
      runtimePolicy: null, runtimePolicyData: null,
      r3LifecycleOwner: owner, r3Context: context,
    });
  }
  if (Object.keys(input).some(key => !CONFIGURATION_KEYS.has(key))) {
    fail('browser_kernel_installed_transition_configuration_invalid', 'installed transition authority has forbidden configuration fields');
  }
  const configuration = Object.freeze({
    leaseId: input.leaseId,
    allowedOriginSha256s: input.allowedOriginSha256s,
    allowedOriginGraphSha256: input.allowedOriginGraphSha256,
    policySha256: input.policySha256,
    journal: input.journal,
    clock: Object.hasOwn(input, 'clock') ? input.clock : Date.now,
    decisionKey: Object.hasOwn(input, 'decisionKey') ? input.decisionKey : randomBytes(32),
    runtimePolicy: Object.hasOwn(input, 'runtimePolicy') ? input.runtimePolicy : null,
  });
  identity(configuration.leaseId, 'leaseId');
  digest(configuration.allowedOriginGraphSha256, 'allowedOriginGraphSha256');
  digest(configuration.policySha256, 'policySha256');
  const clock = trustedClock(configuration.clock);
  const allowed = snapshotBrowserKernelPlainData(configuration.allowedOriginSha256s, {
    fail,
    code: 'browser_kernel_installed_transition_configuration_invalid',
    field: 'allowedOriginSha256s',
  });
  if (!isAttemptJournal(configuration.journal)
    || !Buffer.isBuffer(configuration.decisionKey) || configuration.decisionKey.length !== 32
    || !Array.isArray(allowed) || allowed.length < 1 || allowed.length > MAX_ORIGIN_COMMITMENTS) {
    fail('browser_kernel_installed_transition_configuration_invalid', 'installed transition authority is not APC-owned');
  }
  allowed.forEach((item, index) => digest(item, `allowedOriginSha256s[${index}]`));
  if (new Set(allowed).size !== allowed.length
    || allowed.join(',') !== [...allowed].sort().join(',')) {
    configuration.decisionKey.fill(0);
    fail('browser_kernel_installed_transition_configuration_invalid', 'allowed origin commitments are not canonical');
  }
  let runtimePolicy = null;
  let runtimePolicyData = null;
  if (configuration.runtimePolicy !== null && configuration.runtimePolicy !== undefined) {
    if (!isBrowserKernelPrivateRuntimePolicy(configuration.runtimePolicy)) {
      configuration.decisionKey.fill(0);
      fail('browser_kernel_installed_transition_configuration_invalid', 'runtime policy is not privately compiled');
    }
    runtimePolicy = configuration.runtimePolicy;
    runtimePolicyData = readBrowserKernelPrivateRuntimePolicy(runtimePolicy);
    if (runtimePolicyData.policySha256 !== configuration.policySha256
      || !Number.isSafeInteger(runtimePolicyData.expiresAtMs)
      || runtimePolicyData.expiresAtMs < 0
      || !Number.isSafeInteger(runtimePolicyData.issuedAtMs)
      || runtimePolicyData.issuedAtMs < 0
      || !Number.isSafeInteger(runtimePolicyData.admittedAtMs)
      || runtimePolicyData.admittedAtMs < runtimePolicyData.issuedAtMs
      || runtimePolicyData.expiresAtMs <= runtimePolicyData.admittedAtMs
      || !Array.isArray(runtimePolicyData.allowedOriginSha256s)
      || runtimePolicyData.allowedOriginSha256s.length !== allowed.length
      || runtimePolicyData.allowedOriginSha256s.some((item, index) => item !== allowed[index])) {
      configuration.decisionKey.fill(0);
      fail('browser_kernel_installed_transition_configuration_invalid', 'runtime policy does not exactly bind the installed origin scope');
    }
  }
  return Object.freeze({
    leaseId: configuration.leaseId,
    allowedOriginGraphSha256: configuration.allowedOriginGraphSha256,
    policySha256: configuration.policySha256,
    journal: configuration.journal,
    clock,
    decisionKey: configuration.decisionKey,
    allowedOriginSha256s: Object.freeze(allowed),
    runtimePolicy,
    runtimePolicyData,
  });
}

function checkedCandidate(value, leaseId) {
  value = snapshotBrowserKernelExactRecord(value, [
    'schema', 'leaseId', 'transitionId', 'parentTransitionId', 'sequence',
    'transitionKind', 'pageRole', 'frameRole', 'attemptId', 'method',
    'dispatchClass', 'actionGrantSha256', 'sourceDocumentGeneration',
    'sourceDocumentOriginSha256', 'sourceDocumentPathHmacSha256',
    'effectiveMethod', 'redirectFromStatus', 'sourceOriginSha256',
    'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
    'resolvedAddressClass', 'credentialMode', 'credentialsForwarded',
    'originGraphEdgeSha256', 'observedAtMs', 'deadlineAtMs', 'candidateOnly',
  ], {
    fail,
    code: 'browser_kernel_installed_transition_candidate_invalid',
    field: 'outer transition candidate',
  });
  if (value.schema !== 'apc-browser-kernel-outer-transition-candidate.v1'
    || value.leaseId !== leaseId || !TRANSITION_KINDS.has(value.transitionKind)
    || !HTTP_METHOD.test(value.method)
    || !HTTP_METHOD.test(value.effectiveMethod)
    || value.candidateOnly !== true || typeof value.credentialsForwarded !== 'boolean') {
    fail('browser_kernel_installed_transition_candidate_invalid', 'outer transition candidate is detached');
  }
  identity(value.transitionId, 'transitionId');
  identity(value.parentTransitionId, 'parentTransitionId', true);
  identity(value.attemptId, 'attemptId', true);
  integer(value.sequence, 'sequence');
  integer(value.observedAtMs, 'observedAtMs');
  integer(value.deadlineAtMs, 'deadlineAtMs');
  for (const field of [
    'sourceOriginSha256', 'sourceDocumentOriginSha256',
    'sourceDocumentPathHmacSha256', 'actionGrantSha256',
  ]) digest(value[field], field, true);
  for (const field of [
    'destinationOriginSha256', 'pathHmacSha256', 'dnsDecisionSha256',
    'originGraphEdgeSha256',
  ]) digest(value[field], field);
  const protectedTransition = value.attemptId !== null;
  if (protectedTransition !== (value.dispatchClass !== null)
    || protectedTransition !== (value.actionGrantSha256 !== null)
    || protectedTransition !== (value.sourceDocumentGeneration !== null)
    || protectedTransition !== (value.sourceDocumentOriginSha256 !== null)
    || protectedTransition !== (value.sourceDocumentPathHmacSha256 !== null)
    || ['redirect_navigation', 'authentication_continuation'].includes(value.transitionKind)
      !== (value.parentTransitionId !== null)) {
    fail('browser_kernel_installed_transition_candidate_invalid', 'outer transition protection is malformed');
  }
  if (value.sourceDocumentGeneration !== null) integer(
    value.sourceDocumentGeneration, 'sourceDocumentGeneration',
  );
  return value;
}

function currentProtectedAttempt(journal, leaseId, candidate, nowMs) {
  const attempts = journal.listBrowserKernelAuthorizedInteractionAttempts(leaseId);
  const nonterminal = attempts.filter(item => !TERMINAL_ATTEMPT_PHASES.has(item.phase));
  if (nonterminal.length !== 1 || nonterminal[0].attemptId !== candidate.attemptId
    || nonterminal[0].phase !== 'dispatch_intent_durable') {
    fail('browser_kernel_installed_transition_attempt_not_current', 'protected transition has no unique durable intent');
  }
  const attempt = nonterminal[0];
  const event = attempt.events.at(-1);
  const expectedDispatchClass = ACTION_DISPATCH_CLASS.get(event?.detail?.actionClass);
  if (event?.phase !== 'dispatch_intent_durable'
    || event.detail.browserKernelLeaseId !== leaseId
    || event.detail.actionGrantSha256 !== candidate.actionGrantSha256
    || expectedDispatchClass === undefined || expectedDispatchClass !== candidate.dispatchClass
    || !Number.isSafeInteger(event.detail.expiresAtMs)
    || event.detail.expiresAtMs <= nowMs) {
    fail('browser_kernel_installed_transition_attempt_not_current', 'protected transition differs from durable APC authority');
  }
  return Object.freeze({
    attempt,
    event,
    actionClass: event.detail.actionClass,
    expiresAtMs: event.detail.expiresAtMs,
  });
}

function protectedLineageBinding(candidate, current) {
  return Object.freeze({
    attemptId: candidate.attemptId,
    actionGrantSha256: candidate.actionGrantSha256,
    dispatchClass: candidate.dispatchClass,
    actionClass: current.actionClass,
    expiresAtMs: current.expiresAtMs,
  });
}

function currentProtectedLineage(journal, leaseId, lineage, nowMs) {
  const current = currentProtectedAttempt(journal, leaseId, lineage, nowMs);
  if (current.actionClass !== lineage.actionClass
    || current.expiresAtMs !== lineage.expiresAtMs) {
    fail('browser_kernel_installed_transition_attempt_not_current', 'protected redirect differs from its durable APC authority');
  }
  return current;
}

/**
 * Journal-backed authority for the installed outer proxy.
 *
 * This object sees only fixed transition commitments. Safe background traffic
 * is confined to the request-derived origin set. Credential, factor and
 * application transitions additionally require the one unique, current,
 * durable APC interaction intent. Redirects may preserve an unsafe method only
 * when they descend from a transition this same authority admitted under that
 * durable intent. It has no page, browser, socket, custody or actuation port.
 */
export function createBrowserKernelInstalledTransitionAuthority(value = {}) {
  const configuration = checkedConfiguration(value);
  const key = Buffer.from(configuration.decisionKey);
  configuration.decisionKey.fill(0);
  const allowed = new Set(configuration.allowedOriginSha256s);
  const consumed = new Set();
  // A redirect inherits only an exact, still-live durable intent.  Retaining
  // a transition id alone would let a terminal or expired intent authorize a
  // new unsafe redirect chain until this authority is destroyed.
  const protectedLineage = new Map();
  let r3RootAdmitted = false;
  let r3ReadAdmitted = false;
  let closed = false;
  const authority = Object.freeze({
    authorizeTransition(candidateValue) {
      if (closed) fail('browser_kernel_installed_transition_closed', 'transition authority is closed');
      const nowMs = configuration.clock();
      if (!Number.isSafeInteger(nowMs)) {
        fail('browser_kernel_installed_transition_not_current', 'trusted time is invalid');
      }
      const candidate = checkedCandidate(candidateValue, configuration.leaseId);
      const r3 = configuration.r3LifecycleOwner;
      if (r3) {
        const context = r3.bootstrapContext();
        if (context.nativeReservationSha256 !== configuration.r3Context.nativeReservationSha256
          || context.expiresAtMs <= nowMs) {
          fail('browser_kernel_installed_transition_not_current', 'R3 source reservation is not current');
        }
      }
      if (configuration.runtimePolicy !== null) {
        if (nowMs < configuration.runtimePolicyData.admittedAtMs
          || nowMs >= configuration.runtimePolicyData.expiresAtMs) {
          fail('browser_kernel_installed_transition_not_current', 'runtime policy is not currently admitted');
        }
        assertBrowserKernelPrivateRuntimePolicyTransition(configuration.runtimePolicy, candidate);
      }
      const candidateSha256 = sha256(canonicalJson(candidate));
      if (candidate.observedAtMs > nowMs || candidate.deadlineAtMs <= nowMs
        || consumed.has(candidateSha256) || consumed.size >= MAX_TRANSITIONS) {
        fail(
          'browser_kernel_installed_transition_not_current',
          'outer transition is stale, replayed, or beyond its bounded budget',
        );
      }
      if (!allowed.has(candidate.destinationOriginSha256)
        || candidate.sourceOriginSha256 !== null && !allowed.has(candidate.sourceOriginSha256)
        || candidate.sourceDocumentOriginSha256 !== null
          && !allowed.has(candidate.sourceDocumentOriginSha256)) {
        fail(
          'browser_kernel_installed_transition_origin_refused',
          'outer transition is outside the admitted origin graph',
        );
      }

      let authorityClass = 'safe_background';
      let expiresAtMs = Math.min(
        candidate.deadlineAtMs,
        nowMs + 5_000,
        configuration.runtimePolicyData?.expiresAtMs ?? Number.MAX_SAFE_INTEGER,
        configuration.r3Context?.expiresAtMs ?? Number.MAX_SAFE_INTEGER,
      );
      if (r3) {
        if (!SAFE_METHODS.has(candidate.method) || candidate.method !== candidate.effectiveMethod
          || candidate.pageRole !== 'main' || candidate.frameRole !== 'top'
          || candidate.resolvedAddressClass !== 'loopback_test'
          || candidate.credentialsForwarded || !['omit', 'same_origin'].includes(candidate.credentialMode)
          || candidate.parentTransitionId !== null || candidate.redirectFromStatus !== null) {
          fail('browser_kernel_installed_transition_read_refused', 'R3 admits only credential-free fixed-origin reads');
        }
        if (candidate.attemptId !== null) {
          if (!r3RootAdmitted || r3ReadAdmitted || candidate.transitionKind !== 'initial_navigation') {
            fail('browser_kernel_installed_transition_read_refused', 'R3 protected read is not the one current document read');
          }
          r3.assertProxyRead(Object.freeze({ attemptId: candidate.attemptId,
            dispatchClass: candidate.dispatchClass, permitSha256: candidate.actionGrantSha256 }));
          r3ReadAdmitted = true;
          authorityClass = 'durable_nonsecret';
        } else if (!r3RootAdmitted) {
          // The R3 installed host independently checks the actual complete URL
          // against its source-owned initial-navigation hash before producing
          // this candidate. A path HMAC is not treated as that URL hash here.
          if (candidate.sequence !== 0 || candidate.transitionKind !== 'initial_navigation'
            || candidate.method !== 'GET') {
            fail('browser_kernel_installed_transition_read_refused', 'R3 must start at its one fixed source document');
          }
          r3RootAdmitted = true;
        } else if (candidate.transitionKind !== 'subresource') {
          fail('browser_kernel_installed_transition_read_refused', 'R3 document navigation requires its durable read');
        }
        // Bounded same-origin GET/HEAD subresources are needed for the initial
        // document's real web semantics. They never open another top document,
        // redirect, credential channel, frame, worker, stream or action permit.
      } else if (candidate.attemptId !== null) {
        const current = currentProtectedAttempt(
          configuration.journal, configuration.leaseId, candidate, nowMs,
        );
        const isTopDocumentRead = candidate.transitionKind === 'initial_navigation'
          && candidate.frameRole === 'top';
        const isTopDocumentSubmission = candidate.frameRole === 'top'
          && ['initial_navigation', 'authentication_continuation']
            .includes(candidate.transitionKind);
        if (current.actionClass === 'read'
          && (!SAFE_METHODS.has(candidate.effectiveMethod) || !isTopDocumentRead)) {
          fail(
            'browser_kernel_installed_transition_read_refused',
            'read authority admits only top-document GET or HEAD traffic',
          );
        }
        if (['credential', 'factor_selection', 'factor'].includes(current.actionClass)
          && (candidate.effectiveMethod !== 'POST' || !isTopDocumentSubmission)) {
          fail(
            'browser_kernel_installed_transition_submission_refused',
            'credential and factor authority admits only a top-document POST',
          );
        }
        authorityClass = `durable_${candidate.dispatchClass}`;
        expiresAtMs = Math.min(expiresAtMs, current.expiresAtMs);
        protectedLineage.set(candidate.transitionId, protectedLineageBinding(candidate, current));
      } else {
        const redirectLineage = ['redirect_navigation', 'authentication_continuation']
          .includes(candidate.transitionKind)
          ? protectedLineage.get(candidate.parentTransitionId) : undefined;
        const protectedRedirect = redirectLineage !== undefined;
        if (!SAFE_METHODS.has(candidate.effectiveMethod) && !protectedRedirect) {
          fail(
            'browser_kernel_installed_transition_unsafe_refused',
            'unsafe traffic has no durable APC intent',
          );
        }
        if (protectedRedirect) {
          const current = currentProtectedLineage(
            configuration.journal, configuration.leaseId, redirectLineage, nowMs,
          );
          authorityClass = 'durable_redirect';
          expiresAtMs = Math.min(expiresAtMs, current.expiresAtMs);
          protectedLineage.set(candidate.transitionId, redirectLineage);
        }
      }
      consumed.add(candidateSha256);
      const decisionCore = Object.freeze({
        leaseId: configuration.leaseId,
        transitionId: candidate.transitionId,
        candidateSha256,
        authorityClass,
        allowedOriginGraphSha256: configuration.allowedOriginGraphSha256,
        policySha256: configuration.policySha256,
        expiresAtMs,
      });
      return Object.freeze({
        schema: 'apc-browser-kernel-outer-transition-decision.v1',
        transitionId: candidate.transitionId,
        candidateSha256,
        authorized: true,
        policyDecisionSha256: createHmac('sha256', key)
          .update(`APC-BROWSER-KERNEL-INSTALLED-TRANSITION-DECISION-V1\0${canonicalJson(decisionCore)}`)
          .digest('hex'),
        originGraphEdgeSha256: candidate.originGraphEdgeSha256,
        expiresAtMs,
      });
    },
    destroy() {
      if (closed) return;
      closed = true;
      consumed.clear();
      protectedLineage.clear();
      key.fill(0);
    },
  });
  AUTHORITIES.add(authority);
  if (configuration.r3LifecycleOwner) R3_TRANSITION_OWNERS.add(configuration.r3LifecycleOwner);
  return authority;
}

export function isBrowserKernelInstalledTransitionAuthority(value) {
  return Boolean(value && typeof value === 'object' && AUTHORITIES.has(value));
}

export function browserKernelInstalledTransitionAuthorityVersion() {
  return 'b4-browser-kernel-installed-transition-authority-v4';
}
