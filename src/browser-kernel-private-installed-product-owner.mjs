// Private in-process owner. Neither command DTOs nor the legacy public owner
// shims can instantiate this without a genuine durably consumed admission.
import { createHash, randomUUID } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelApplicationReadSelection } from './browser-kernel-application-read-result.mjs';
import { BrowserKernelOneTimeFactorCustody } from './browser-kernel-custody.mjs';
import { BrowserKernelProductBootstrap } from './browser-kernel-product-bootstrap.mjs';
import { readBrowserKernelPrivateFixedFormCredential } from './browser-kernel-private-credential-transport.mjs';
import { readBrowserKernelPrivateProductStartAdmission } from './browser-kernel-private-product-start-admission.mjs';
import {
  assertBrowserKernelPrivateRuntimePolicyDurableConsumption,
  compileBrowserKernelPrivateRuntimePolicy,
} from './browser-kernel-private-runtime-policy.mjs';
import { createBrowserKernelPrivateInstalledProductRuntime } from './browser-kernel-private-installed-product-runtime.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const NOW = Date.now.bind(Date);
const CREDENTIAL_LIFETIME_MS = 120_000;
const PREFIX = 'browser_kernel_private_installed_product_owner_';
const FACTOR_REFERENCE = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const FACTOR_PROTOTYPE = BrowserKernelOneTimeFactorCustody.prototype;
const FACTOR_SLOT = FACTOR_PROTOTYPE.slotId;
const FACTOR_ZEROED = FACTOR_PROTOTYPE.isZeroed;
const FACTOR_DESTROY = FACTOR_PROTOTYPE.destroy;
const CLAIMED_FACTORS = new WeakSet();

export class BrowserKernelPrivateInstalledProductOwnerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledProductOwnerError';
    this.code = code;
  }
}
function fail(suffix, message) {
  throw new BrowserKernelPrivateInstalledProductOwnerError(PREFIX + suffix, message);
}
const options = field => ({
  fail: (_code, message) => fail('invalid', message), code: PREFIX + 'invalid', field,
});
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, options(field));
const sha256 = value => createHash('sha256').update(value).digest('hex');
function noArguments(args, field) {
  if (args.length !== 0) fail('invalid', `${field} accepts no caller-supplied arguments`);
}
function factorBrand(value) {
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail('factor_invalid', 'a private one-time factor custody object is required');
  }
  try {
    return Object.freeze({ custody: value, slotId: Reflect.apply(FACTOR_SLOT, value, []) });
  } catch {
    fail('factor_invalid', 'factor custody does not carry the private-field brand');
  }
}
const destroyFactor = factor => { if (factor) Reflect.apply(FACTOR_DESTROY, factor.custody, []); };

/**
 * Own an admitted flow through fixed broker descriptor materialization and the
 * existing bootstrap/runtime. This does not issue admission, authenticate a
 * broker peer, install an IPC endpoint, or assert readiness/native provenance.
 * The typed factor receiver is an internal custody transfer, never JSON/OTP.
 */
export async function createBrowserKernelPrivateInstalledProductOwner(configuration) {
  if (arguments.length !== 1) fail('invalid', 'one exact private admission configuration is required');
  const { admission } = snapshotBrowserKernelExactShallowRecord(
    configuration, ['admission'], options('private installed owner configuration'),
  );
  const admitted = readBrowserKernelPrivateProductStartAdmission(admission);
  const policy = compileBrowserKernelPrivateRuntimePolicy(admission);
  const expectedStart = admitted.expectedStart;
  const { flowId, intentSha256 } = expectedStart;
  let lastNow = null;
  const current = () => {
    assertBrowserKernelPrivateRuntimePolicyDurableConsumption(policy);
    const now = NOW();
    if (!Number.isSafeInteger(now) || now < 0 || lastNow !== null && now < lastNow
      || now < admitted.issuedAtMs || now < admitted.admittedAtMs || now >= admitted.expiresAtMs) {
      fail('expired', 'the admitted owner lifetime is not current');
    }
    lastNow = now;
    return now;
  };
  current();

  let runtime = null;
  let credential = null;
  let bootstrap = null;
  let started = false;
  let closing = false;
  let closed = false;
  let closePending = null;
  let operationPending = null;
  let stagedFactor = null;
  let expiryTimer = null;
  let runtimeTeardownObservation;
  const factors = new Set();
  const completed = new Set();

  const close = (...args) => {
    noArguments(args, 'owner close');
    closing = true;
    clearTimeout(expiryTimer);
    credential?.destroy();
    for (const factor of factors) destroyFactor(factor);
    stagedFactor = null;
    if (closed) return Promise.resolve(runtimeTeardownObservation);
    if (closePending !== null) return closePending;
    // Start both cleanup paths before awaiting either: bootstrap may be
    // waiting on an allocation that only runtime closure can cancel/settle.
    const attempt = (name, action) => {
      if (completed.has(name)) return Promise.resolve();
      let pending;
      try { pending = action(); } catch (error) { return Promise.reject(error); }
      return Promise.resolve(pending).then(() => { completed.add(name); });
    };
    closePending = Promise.allSettled([
      attempt('bootstrap', () => bootstrap?.close()),
      attempt('runtime', async () => {
        const observation = await runtime?.close({ reasonCode: 'manager_closed' });
        runtimeTeardownObservation = observation;
      }),
    ]).then(results => {
      const failures = results.filter(result => result.status === 'rejected').map(result => result.reason);
      if (failures.length) {
        const error = new BrowserKernelPrivateInstalledProductOwnerError(
          PREFIX + 'cleanup_pending', 'private owner cleanup remains incomplete',
        );
        error.cause = new AggregateError(failures, 'private owner cleanup paths remain pending');
        throw error;
      }
      closed = true;
      return runtimeTeardownObservation;
    }).finally(() => { closePending = null; });
    return closePending;
  };
  const recoveryOwner = Object.freeze({ destroy: close });
  const failWithCleanup = async error => {
    try { await close(); } catch (cleanupCause) {
      const pending = new BrowserKernelPrivateInstalledProductOwnerError(
        PREFIX + 'cleanup_pending', 'private owner failure retains cleanup responsibility',
      );
      pending.cause = error;
      pending.cleanupCause = cleanupCause;
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, recoveryOwner);
    }
    throw error;
  };
  const assertLive = () => {
    if (closing || closed) fail('closed', 'the private owner is closing or closed');
    try { current(); } catch (error) {
      void close().catch(() => {});
      throw error;
    }
  };
  const run = task => {
    assertLive();
    if (operationPending !== null) fail('busy', 'one private owner operation is already active');
    const operation = Promise.resolve().then(() => { assertLive(); return task(); })
      .then(result => { assertLive(); return result; });
    operationPending = operation;
    return operation.finally(() => { if (operationPending === operation) operationPending = null; });
  };
  const acquireFactor = request => {
    assertLive();
    const staged = stagedFactor;
    if (staged === null || canonicalJson(request) !== canonicalJson(staged.request)) {
      fail('factor_invalid', 'factor acquisition differs from the exact staged transfer');
    }
    stagedFactor = null;
    return staged.result;
  };

  try {
    // This root is inert until allocateFlow. Its policy claim is deliberately
    // not refunded if descriptor materialization fails; close retains recovery.
    runtime = createBrowserKernelPrivateInstalledProductRuntime({ policy });
    credential = await readBrowserKernelPrivateFixedFormCredential({
      credentialRef: expectedStart.credentialRef, expiresAtMs: admitted.expiresAtMs,
    });
    const remainingMs = admitted.expiresAtMs - current();
    bootstrap = new BrowserKernelProductBootstrap({
      credential, expectedStart, allocateFlow: runtime.allocateFlow, acquireFactor,
      allowLoopbackHttp: admitted.controlledLoopbackHttp,
      credentialLifetimeMs: Math.min(CREDENTIAL_LIFETIME_MS, remainingMs),
    });
    const expire = () => {
      if (closing) return;
      const remaining = admitted.expiresAtMs - NOW();
      if (remaining > 0) {
        expiryTimer = setTimeout(expire, Math.min(remaining, 2_147_483_647));
        expiryTimer.unref();
      } else void close().catch(() => {});
    };
    expire();
  } catch (error) { return failWithCleanup(error); }

  return Object.freeze({
    async start(...args) {
      noArguments(args, 'owner start');
      assertLive();
      if (started) fail('replayed', 'the admitted private start is one-use');
      started = true;
      try { return await run(() => bootstrap.start(expectedStart)); }
      catch (error) { return failWithCleanup(error); }
    },
    status(...args) {
      noArguments(args, 'owner status');
      assertLive();
      return bootstrap.status({ flowId });
    },
    read(value) {
      const { targetUrl } = exact(value, ['targetUrl'], 'owner read');
      return run(() => bootstrap.read({
        schema: 'apc-browser-kernel-product-read.v1', flowId, intentSha256, targetUrl,
      }));
    },
    discover(...args) {
      noArguments(args, 'owner discovery');
      return run(() => bootstrap.discover({
        schema: 'apc-browser-kernel-product-read.v1', flowId, intentSha256,
        targetUrl: expectedStart.targetUrl,
      }));
    },
    executeApplicationRead(value) {
      const selection = snapshotBrowserKernelApplicationReadSelection(value);
      return run(() => bootstrap.executeApplicationRead({
        schema: 'apc-browser-kernel-product-read.v1', flowId, intentSha256,
        targetUrl: expectedStart.targetUrl, ...selection,
      }));
    },
    follow(value) {
      const { intentTerms } = exact(value, ['intentTerms'], 'owner follow');
      return run(() => bootstrap.follow({
        schema: 'apc-browser-kernel-product-follow.v1', flowId, intentSha256, intentTerms,
      }));
    },
    selectFactor(value) {
      const { challengeSha256, method } = exact(value, ['challengeSha256', 'method'], 'owner factor selection');
      return run(() => bootstrap.selectFactor({
        schema: 'apc-browser-kernel-product-factor-selection.v1', flowId, challengeSha256, method,
      }));
    },
    async continueOtp(value) {
      let factor = null;
      try {
        const record = snapshotBrowserKernelShallowRecord(value, options('private factor transfer'));
        factor = factorBrand(record.factorCustody);
        if (CLAIMED_FACTORS.has(factor.custody)) {
          // A repeated handle is not a new custody transfer. Its original
          // operation still owns it; rejecting replay must not zero it early.
          factor = null;
          fail('factor_invalid', 'factor custody was already claimed by an owner');
        }
        const transfer = snapshotBrowserKernelExactShallowRecord(record,
          ['challengeSha256', 'factorRef', 'factorCustody'], options('private factor transfer'));
        if (Object.getPrototypeOf(factor.custody) !== FACTOR_PROTOTYPE
          || Reflect.ownKeys(factor.custody).length !== 0
          || Reflect.apply(FACTOR_ZEROED, factor.custody, [])
          || typeof transfer.challengeSha256 !== 'string' || !SHA256.test(transfer.challengeSha256)
          || typeof transfer.factorRef !== 'string' || !FACTOR_REFERENCE.test(transfer.factorRef)) {
          fail('factor_invalid', 'factor transfer is malformed, decorated, or already consumed');
        }
        assertLive();
        const status = bootstrap.status({ flowId });
        if (status.challengeSha256 !== transfer.challengeSha256 || !status.factors.includes('otp')) {
          fail('factor_invalid', 'factor transfer does not match the current OTP challenge');
        }
        CLAIMED_FACTORS.add(factor.custody);
        factors.add(factor);
        return await run(async () => {
          const request = Object.freeze({
            schema: 'apc-browser-kernel-factor-acquisition.v1', flowId,
            challengeSha256: transfer.challengeSha256, factorRef: transfer.factorRef,
          });
          // Owner-local transfer lineage, not an authenticated broker receipt.
          const factorCustodyBindingSha256 = sha256(canonicalJson({
            ...request, schema: 'apc-browser-kernel-private-factor-transfer.v1',
            policySha256: policy.policySha256, intentSha256,
            factorSlotId: factor.slotId, generation: randomUUID(),
          }));
          stagedFactor = Object.freeze({ request, result: Object.freeze({
            factorCustody: factor.custody, factorSlotId: factor.slotId, factorCustodyBindingSha256,
          }) });
          try {
            return await bootstrap.continueOtp({
              schema: 'apc-browser-kernel-product-factor.v1', flowId,
              challengeSha256: transfer.challengeSha256, factorRef: transfer.factorRef,
            });
          } finally { stagedFactor = null; }
        });
      } finally {
        if (factor !== null) { factors.delete(factor); destroyFactor(factor); }
      }
    },
    close,
    async drainFailedCleanup() { await close(); return Object.freeze({ remaining: 0 }); },
  });
}
