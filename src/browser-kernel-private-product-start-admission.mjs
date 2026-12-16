import { createHash } from 'node:crypto';
import { types } from 'node:util';

import {
  createApprovalVerifier,
} from './approval-envelope.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { brokerAccountBinding } from './credential-packet.mjs';
import { validateBrowserKernelProductStart } from './browser-kernel-product-manager.mjs';
import { browserKernelUpstreamTlsTrustDigest } from './browser-kernel-upstream-tls-trust.mjs';
import {
  assertBrowserKernelPrivateStartConsumptionCurrent,
  consumeBrowserKernelPrivateStart,
  isBrowserKernelPrivateStartConsumptionStore,
} from './browser-kernel-private-start-consumption-store.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const FUNCTION_BIND = Function.prototype.bind;
const EFFECT_CLASS = 'authentication';
const ADMISSION_DETAILS = new WeakMap();

const CONFIG_KEYS = Object.freeze([
  'expectedStart', 'goalContractDigest', 'installedIdentity', 'pinnedRoots', 'trustedClock',
]);
const IDENTITY_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  'imageSha256', 'capabilityProfileSha256', 'environmentProfileSha256', 'apcBuildSha256',
]);
const COMPONENT_ROLE_KEYS = Object.freeze({
  browser: 'browserBinarySha256',
  capability: 'capabilityProfileSha256',
  controller: 'controllerSha256',
  contract: 'contractSha256',
  environment: 'environmentProfileSha256',
  image: 'imageSha256',
  worker: 'workerImageSha256',
});

export class BrowserKernelPrivateProductStartAdmissionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateProductStartAdmissionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateProductStartAdmissionError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function commitment(domain, value) {
  return createHash('sha256').update(domain, 'utf8').update(canonicalJson(value), 'utf8').digest('hex');
}

function plain(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_private_product_start_admission_invalid', field,
  });
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, {
    fail, code: 'browser_kernel_private_product_start_admission_invalid', field,
  });
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_private_product_start_admission_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function captureClock(value) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_private_product_start_admission_invalid', 'trustedClock must be an inert callable');
  }
  const clock = Reflect.apply(FUNCTION_BIND, value, [undefined]);
  let last = null;
  return () => {
    const now = Reflect.apply(clock, undefined, []);
    if (!Number.isSafeInteger(now) || now < 0) {
      fail('browser_kernel_private_product_start_admission_invalid', 'trustedClock must return a nonnegative safe timestamp');
    }
    if (last !== null && now < last) {
      fail('browser_kernel_private_product_start_admission_invalid', 'trustedClock moved backwards');
    }
    last = now;
    return now;
  };
}

function checkedIdentity(value) {
  const identity = plain(value, 'installedIdentity');
  exact(identity, IDENTITY_KEYS, 'installedIdentity');
  for (const key of IDENTITY_KEYS) digest(identity[key], `installedIdentity.${key}`);
  return identity;
}

function checkedStart(value, allowLoopbackHttp) {
  const start = validateBrowserKernelProductStart(plain(value, 'expectedStart'), { allowLoopbackHttp });
  const targetOrigin = new URL(start.targetUrl).origin;
  const expectedAccountBindingSha256 = sha256(canonicalJson(
    brokerAccountBinding(start.credentialRef, targetOrigin),
  ));
  if (start.accountBindingSha256 !== expectedAccountBindingSha256) {
    fail('browser_kernel_private_product_start_admission_binding_invalid', 'product start account binding is not broker-derived');
  }
  const origins = Object.freeze([...new Set([
    targetOrigin, start.credentialOrigin, ...start.allowedOrigins,
  ])].sort());
  return Object.freeze({ start, targetOrigin, origins, allowLoopbackHttp });
}

function accountScope(startState) {
  return commitment('APC-BROWSER-KERNEL-BROKER-ACCOUNT-SCOPE-V1\0', {
    schema: 'apc-browser-kernel-broker-account-scope.v1',
    accountBindingSha256: startState.start.accountBindingSha256,
    credentialRefSha256: sha256(startState.start.credentialRef),
    targetOriginSha256: sha256(startState.targetOrigin),
  });
}

function projectedUpstreamTlsTrust(startState) {
  if (startState.start.schema !== 'apc-browser-kernel-product-start.v2') return Object.freeze({});
  return Object.freeze({
    upstreamTlsTrustSha256: browserKernelUpstreamTlsTrustDigest(
      startState.start.upstreamTlsTrust,
      startState.origins,
    ),
  });
}

function controllerAdmission(startState, goalContractDigest, installedIdentity, accountScopeSha256) {
  return commitment('APC-BROWSER-KERNEL-PRODUCT-START-ADMISSION-V1\0', {
    schema: 'apc-browser-kernel-product-start-admission.v1',
    effectClass: EFFECT_CLASS,
    allowLoopbackHttp: startState.allowLoopbackHttp,
    flowId: startState.start.flowId,
    targetUrlSha256: sha256(startState.start.targetUrl),
    credentialOrigin: startState.start.credentialOrigin,
    approvedOrigins: startState.origins,
    credentialRefSha256: sha256(startState.start.credentialRef),
    intentSha256: startState.start.intentSha256,
    accountBindingSha256: startState.start.accountBindingSha256,
    accountScopeSha256,
    ...projectedUpstreamTlsTrust(startState),
    goalContractDigest,
    installedIdentity,
  });
}

function exactOrigins(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function enforcePolicies(admitted, startState, identity) {
  const scope = admitted.scopePolicy;
  const component = admitted.componentPolicy;
  const reset = admitted.resetPolicy;
  if (!exactOrigins(scope.approvedOrigins, startState.origins)
    || scope.forbiddenOrigins.some(origin => scope.approvedOrigins.includes(origin))) {
    fail('browser_kernel_private_product_start_admission_scope_invalid', 'signed scope does not equal the exact product origin graph');
  }
  if (component.apcBuildSha256 !== identity.apcBuildSha256) {
    fail('browser_kernel_private_product_start_admission_component_invalid', 'component policy is not for the installed APC build');
  }
  if (component.components.length !== Object.keys(COMPONENT_ROLE_KEYS).length) {
    fail('browser_kernel_private_product_start_admission_component_invalid', 'component policy has missing or surplus installed roles');
  }
  for (const item of component.components) {
    const identityKey = COMPONENT_ROLE_KEYS[item.componentId];
    if (!identityKey || item.componentSha256 !== identity[identityKey]) {
      fail('browser_kernel_private_product_start_admission_component_invalid', 'component policy role does not match installed identity');
    }
  }
  if (reset !== null && !reset.allowedEffectClasses.includes(EFFECT_CLASS)) {
    fail('browser_kernel_private_product_start_admission_reset_invalid', 'reset policy does not allow the admitted effect class');
  }
}

/**
 * Private, non-executing operator-admission root. It turns one signed envelope
 * into a one-use branded start admission; it neither reads credential values
 * nor launches a runtime. Runtime enforcement of signed budgets, methods,
 * redirect/frame/popup policy remains a separate gate. Its replay tombstone is
 * process-local only when no private durable store is supplied. Installed
 * signed composition requires the durable claim retained in admission details.
 */
export function createBrowserKernelPrivateProductStartAdmission(value) {
  const input = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_private_product_start_admission_invalid', field: 'product start admission configuration',
  });
  const configuration = exact(input, [
    ...CONFIG_KEYS, ...(Object.hasOwn(input, 'allowLoopbackHttp') ? ['allowLoopbackHttp'] : []),
    ...(Object.hasOwn(input, 'admissionStore') ? ['admissionStore'] : []),
  ], 'product start admission configuration');
  const admissionStore = Object.hasOwn(configuration, 'admissionStore') ? configuration.admissionStore : null;
  if (Object.hasOwn(configuration, 'admissionStore')
    && !isBrowserKernelPrivateStartConsumptionStore(admissionStore)) {
    fail('browser_kernel_private_product_start_admission_store_required', 'a genuine private consumption store is required');
  }
  const allowLoopbackHttp = Object.hasOwn(configuration, 'allowLoopbackHttp') ? configuration.allowLoopbackHttp : false;
  if (typeof allowLoopbackHttp !== 'boolean') {
    fail('browser_kernel_private_product_start_admission_invalid', 'controlled loopback HTTP setting must be boolean');
  }
  const startState = checkedStart(configuration.expectedStart, allowLoopbackHttp);
  const goalContractDigest = digest(plain(configuration.goalContractDigest, 'goalContractDigest'), 'goalContractDigest');
  const installedIdentity = checkedIdentity(configuration.installedIdentity);
  const pinnedRoots = plain(configuration.pinnedRoots, 'pinnedRoots');
  const clock = captureClock(configuration.trustedClock);
  const accountScopeSha256 = accountScope(startState);
  const installedIdentitySha256 = commitment('APC-BROWSER-KERNEL-INSTALLED-IDENTITY-V1\0', installedIdentity);
  const expectedStartSha256 = commitment('APC-BROWSER-KERNEL-PRODUCT-START-V1\0', {
    schema: startState.start.schema,
    flowId: startState.start.flowId,
    targetUrlSha256: sha256(startState.start.targetUrl),
    credentialOrigin: startState.start.credentialOrigin,
    approvedOrigins: startState.origins,
    credentialRefSha256: sha256(startState.start.credentialRef),
    intentSha256: startState.start.intentSha256,
    accountBindingSha256: startState.start.accountBindingSha256,
    ...projectedUpstreamTlsTrust(startState),
  });
  const controllerRunAdmissionSha256 = controllerAdmission(
    startState, goalContractDigest, installedIdentity, accountScopeSha256,
  );
  const commitments = Object.freeze({
    schema: 'apc-browser-kernel-product-start-issuer-commitments.v1',
    effectClass: EFFECT_CLASS,
    expectedStartSha256,
    goalContractDigest,
    accountScopeSha256,
    controllerRunAdmissionSha256,
    installedIdentitySha256,
    approvedOriginGraphSha256: sha256(canonicalJson(startState.origins)),
  });
  const verifier = createApprovalVerifier({ pinnedRoots, trustedClock: clock });
  let consumed = false;

  function admit(value) {
    const input = exact(value, [
      'envelope', 'scopePolicy', 'componentPolicy', 'budgetPolicy', 'resetPolicy',
    ], 'product start approval admission');
    const envelope = plain(input.envelope, 'approval envelope');
    const scopePolicy = plain(input.scopePolicy, 'scopePolicy');
    const componentPolicy = plain(input.componentPolicy, 'componentPolicy');
    const budgetPolicy = plain(input.budgetPolicy, 'budgetPolicy');
    const resetPolicy = input.resetPolicy === null ? null : plain(input.resetPolicy, 'resetPolicy');
    const checked = verifier.admitEnvelope(envelope, {
      scopePolicy,
      componentPolicy,
      budgetPolicy,
      resetPolicy,
      expectedGoalContractDigest: goalContractDigest,
      expectedAccountScopeSha256: accountScopeSha256,
      expectedControllerRunAdmissionSha256: controllerRunAdmissionSha256,
    });
    const admitted = Object.freeze({
      envelope: checked.envelope,
      scopePolicy,
      componentPolicy,
      budgetPolicy,
      resetPolicy,
    });
    enforcePolicies(admitted, startState, installedIdentity);
    const now = clock();
    if (checked.envelope.issuedAtMs > now || checked.envelope.expiresAtMs <= now) {
      fail('browser_kernel_private_product_start_admission_expired', 'approval expired before start admission could be consumed');
    }
    if (consumed) {
      fail('browser_kernel_private_product_start_admission_replayed', 'one product start approval was already consumed');
    }
    // An ambiguous store failure never returns an admission or retries through
    // this gate. Only the source-owned ledger's proven unchanged failure can
    // restore eligibility; committed tombstones are never refunded by expiry,
    // crashes, policy failure or runtime teardown.
    consumed = true;
    let durableConsumption = null;
    try {
      durableConsumption = admissionStore === null ? null : consumeBrowserKernelPrivateStart(admissionStore, {
        schema: 'apc-browser-kernel-start-consumption-record.v1',
        approvalEnvelopeDigest: checked.approvalEnvelopeDigest,
        approvalTokenDigest: checked.approvalTokenDigest,
        issuerEnvelopeSha256: commitment('APC-BROWSER-KERNEL-ISSUER-ENVELOPE-ID-V1\0', {
          issuerPublicKeySpkiSha256: checked.envelope.issuerPublicKeySpkiSha256,
          envelopeId: checked.envelope.envelopeId,
        }),
        flowId: startState.start.flowId,
        expectedStartSha256,
        controllerRunAdmissionSha256,
        installedIdentitySha256,
        issuedAtMs: checked.envelope.issuedAtMs,
        admittedAtMs: now,
        expiresAtMs: checked.envelope.expiresAtMs,
      });
    } catch (error) {
      if (error?.state === 'unchanged') consumed = false;
      throw error;
    }
    if (durableConsumption !== null) {
      assertBrowserKernelPrivateStartConsumptionCurrent(durableConsumption);
      const publishedAtMs = clock();
      if (publishedAtMs >= checked.envelope.expiresAtMs) {
        fail('browser_kernel_private_product_start_admission_expired', 'approval expired while durable consumption completed');
      }
    }
    const result = Object.freeze({
      schema: 'apc-browser-kernel-private-product-start-admission.v1',
      approvalEnvelopeDigest: checked.approvalEnvelopeDigest,
      approvalTokenDigest: checked.approvalTokenDigest,
      expiresAtMs: checked.envelope.expiresAtMs,
      effectClass: EFFECT_CLASS,
      candidateOnly: false,
      browserAuthority: false,
      executionPermit: false,
    });
    const details = Object.freeze({
      schema: 'apc-browser-kernel-private-product-start-admission-details.v1',
      expectedStart: startState.start,
      installedIdentity,
      scopePolicy,
      componentPolicy,
      budgetPolicy,
      resetPolicy,
      controlledLoopbackHttp: allowLoopbackHttp,
      issuedAtMs: checked.envelope.issuedAtMs,
      admittedAtMs: now,
      expiresAtMs: checked.envelope.expiresAtMs,
      commitments,
      durableConsumption,
    });
    ADMISSION_DETAILS.set(result, details);
    return result;
  }

  return Object.freeze({ commitments, admit });
}

/** Private runtime/compiler access to a same-module branded admission only. */
export function readBrowserKernelPrivateProductStartAdmission(value) {
  const details = ADMISSION_DETAILS.get(value);
  if (!details) {
    fail('browser_kernel_private_product_start_admission_required', 'value is not this module\'s admitted product start');
  }
  return details;
}
