// Private installed composition only. Public compatibility factories remain
// unavailable; a command DTO or arbitrary callback is not an admitted runtime.
import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import {
  assertBrowserKernelPrivateRuntimePolicyDurableConsumption,
  readBrowserKernelPrivateRuntimePolicy,
} from './browser-kernel-private-runtime-policy.mjs';
import { selectBrowserKernelPrivateProductReleaseExpectations } from './browser-kernel-private-product-release-expectations.mjs';
import { createBrowserKernelPrivateInstalledNativeFoundation } from './browser-kernel-private-installed-native-foundation.mjs';
import { createBrowserKernelPrivateInstalledGuardianNativeFoundation } from './browser-kernel-private-installed-guardian-native-foundation.mjs';
import {
  createBrowserKernelInstalledComponentManifest,
  createBrowserKernelInstalledJournalStore,
  createBrowserKernelInstalledRuntimeBundleSource,
} from './browser-kernel-private-installed-runtime-bundle.mjs';
import {
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';
import { BrowserKernelRuntimePlanFactory } from './browser-kernel-private-runtime-plan-factory.mjs';
import {
  BrowserKernelProductRuntimeAllocator,
  validateBrowserKernelPrivateProductAllocationInput,
} from './browser-kernel-private-runtime-allocation.mjs';

const NOW = Date.now.bind(Date);
const POLICY_ROOTS = new WeakSet();
// Installed Linux layout, not an operator/browser-provided path. Construction
// of the journal-store capability is inert; the bundle owns per-lease files.
const JOURNAL_DIRECTORY = '/var/lib/apc/browser-kernel/journals';
const PREFIX = 'browser_kernel_private_installed_product_runtime_';

export class BrowserKernelPrivateInstalledProductRuntimeError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledProductRuntimeError';
    this.code = code;
  }
}
function fail(suffix, message) {
  throw new BrowserKernelPrivateInstalledProductRuntimeError(PREFIX + suffix, message);
}
const options = field => ({
  fail: (code, message) => { throw new BrowserKernelPrivateInstalledProductRuntimeError(code, message); },
  code: PREFIX + 'invalid', field,
});
const methods = (value, names, field) => snapshotBrowserKernelResourceRecord(
  value, { methods: names }, options(field),
);

/**
 * Compose one genuinely admitted authentication flow from existing private
 * owners. The policy is already compiled from the operator's exact request;
 * this root invents no site catalog, approval profile or local-state ceremony.
 * Native host admission is lazy and still performed by the fixed foundation.
 * This is not the broker/IPC ingress and does not read credential values.
 */
export function createBrowserKernelPrivateInstalledProductRuntime(configuration) {
  if (arguments.length !== 1) fail('invalid', 'one exact private policy configuration is required');
  const { policy } = snapshotBrowserKernelExactShallowRecord(
    configuration, ['policy'], options('private installed runtime configuration'),
  );
  const compiled = readBrowserKernelPrivateRuntimePolicy(policy);
  let lastNow = null;
  const current = () => {
    assertBrowserKernelPrivateRuntimePolicyDurableConsumption(policy);
    const now = NOW();
    if (!Number.isSafeInteger(now) || now < 0 || lastNow !== null && now < lastNow
      || now < compiled.issuedAtMs || now < compiled.admittedAtMs || now >= compiled.expiresAtMs) {
      fail('expired', 'the admitted runtime lifetime is not current');
    }
    lastNow = now;
  };
  current();
  const identity = compiled.installedIdentity;
  const componentKeys = ['workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256'];
  let selectedRelease;
  try {
    selectedRelease = selectBrowserKernelPrivateProductReleaseExpectations(Object.fromEntries(
      [...componentKeys, 'imageSha256'].map(key => [key, identity[key]]),
    ));
  } catch (error) {
    if (error?.code !== 'browser_kernel_private_product_release_expectations_invalid') throw error;
    fail('identity_mismatch', 'the admitted identity differs from the installed worker component set');
  }
  // Signed profile hashes must match the actual source-owned specifications.
  // This is not a measurement of the Node/dependency deployment or loaded code;
  // do not substitute a source inventory commitment for apcBuildSha256.
  const releaseExpectations = selectedRelease.expectations;
  if (Object.entries(releaseExpectations).some(([key, value]) => identity[key] !== value)) {
    fail('identity_mismatch', 'the admitted identity differs from source-owned worker and profile specifications');
  }
  const componentManifest = createBrowserKernelInstalledComponentManifest({
    schema: 'apc-browser-kernel-installed-component-manifest.v1',
    expectedComponents: Object.fromEntries(componentKeys.map(key => [key, identity[key]])),
    imageSha256: identity.imageSha256,
    capabilityProfileSha256: identity.capabilityProfileSha256,
    environmentProfileSha256: identity.environmentProfileSha256,
    apcBuildSha256: identity.apcBuildSha256,
  });
  const journalStore = createBrowserKernelInstalledJournalStore({ directoryPath: JOURNAL_DIRECTORY });
  if (POLICY_ROOTS.has(policy)) fail('replayed', 'one admitted policy cannot own a second runtime root');
  POLICY_ROOTS.add(policy);

  let claimed = false;
  let closing = false;
  let closed = false;
  let pendingAllocation = null;
  let foundation = null;
  let foundationOwner = null;
  let startupRecoveryOwner = null;
  let targetRecovery = null;
  let planFactory = null;
  let planRecovery = null;
  let allocator = null;
  let allocatorRecovery = null;
  let allocationTeardown = null;
  let allocationTeardownObservation;
  let cleanupPending = null;
  let closePending = null;
  let closeReasonCode = null;
  const completed = new Set();

  const step = async (name, action) => {
    if (completed.has(name)) return;
    await action();
    completed.add(name);
  };
  const cleanup = () => {
    if (closed) return Promise.resolve(allocationTeardownObservation);
    if (cleanupPending === null) cleanupPending = (async () => {
      // Do not tear down the foundation under an unclosed target or owner.
      await step('allocation', async () => {
        const observation = await allocationTeardown?.teardown({
          reasonCode: closeReasonCode ?? 'private_product_runtime_closed',
        });
        allocationTeardownObservation = observation;
      });
      await step('allocator', async () => {
        if (allocatorRecovery !== null) {
          const result = await allocatorRecovery.drainFailedCleanup();
          if (result?.remaining !== 0) fail('cleanup_pending', 'runtime allocation cleanup remains incomplete');
        }
      });
      await step('plan', async () => {
        if (planRecovery !== null && await planRecovery.drainFailedCleanup() !== 0) {
          fail('cleanup_pending', 'runtime plan cleanup remains incomplete');
        }
      });
      // A retained failed bundle can still depend on outer/containment owners.
      await step('startup', async () => { await startupRecoveryOwner?.destroy(); });
      await step('target', async () => {
        if (targetRecovery !== null
          && await targetRecovery.drainFailedLaunches({ deadlineAtMs: NOW() + 5_000 }) !== true) {
          fail('cleanup_pending', 'native target cleanup remains incomplete');
        }
      });
      await step('foundation', async () => { await foundationOwner?.destroy(); });
      closed = true;
      return allocationTeardownObservation;
    })().finally(() => { cleanupPending = null; });
    return cleanupPending;
  };

  const close = (value = {}) => {
    const request = snapshotBrowserKernelShallowRecord(value, options('runtime close request'));
    if (Object.keys(request).some(key => key !== 'reasonCode')
      || Object.hasOwn(request, 'reasonCode') && (typeof request.reasonCode !== 'string'
        || !/^[a-z][a-z0-9_]{0,63}$/u.test(request.reasonCode))) {
      fail('invalid', 'runtime close reason is invalid');
    }
    // Preserve the first caller's outcome across concurrent close and recovery.
    closeReasonCode ??= request.reasonCode ?? 'private_product_runtime_closed';
    closing = true;
    if (closed) return Promise.resolve(allocationTeardownObservation);
    if (closePending === null) closePending = (async () => {
      // Observe the original construction handle; never restart timed-out work.
      // Once captured, invoke the flow teardown synchronously before yielding.
      if (allocationTeardown === null && pendingAllocation !== null) {
        await pendingAllocation.catch(() => {});
      }
      return await cleanup();
    })().finally(() => { closePending = null; });
    return closePending;
  };
  const recoveryOwner = Object.freeze({ destroy: close });

  const prepare = async allocation => {
    try {
      current();
      // Selection is pinned by the admitted component tuple before any host
      // work. A Guardian refusal never retries the legacy foundation.
      foundation = await (selectedRelease.flavor === 'guardian'
        ? createBrowserKernelPrivateInstalledGuardianNativeFoundation()
        : createBrowserKernelPrivateInstalledNativeFoundation());
      // Capture cleanup before inspecting anything else returned by a source.
      const owner = snapshotBrowserKernelResourceRecord(foundation, { data: ['owner'] }, options('foundation owner'));
      foundationOwner = methods(owner.owner, ['destroy'], 'foundation cleanup');
      const parts = snapshotBrowserKernelExactShallowRecord(foundation,
        ['targetAllocator', 'outerInfrastructureSource', 'owner', 'planExpectationSha256'], options('native foundation'));
      targetRecovery = methods(parts.targetAllocator, ['drainFailedLaunches'], 'target cleanup');
      current();
      if (closing) fail('closed', 'the runtime closed during foundation construction');
      const runtimeBundleSource = createBrowserKernelInstalledRuntimeBundleSource({
        componentManifest, journalStore, outerInfrastructureSource: parts.outerInfrastructureSource,
        runtimePolicy: policy,
      });
      planFactory = new BrowserKernelRuntimePlanFactory({ runtimeBundleSource });
      planRecovery = methods(planFactory, ['drainFailedCleanup'], 'plan cleanup');
      allocator = new BrowserKernelProductRuntimeAllocator({ targetAllocator: parts.targetAllocator, runtimePlanFactory: planFactory });
      allocatorRecovery = methods(allocator, ['drainFailedCleanup'], 'allocation cleanup');
      current();
      const result = await allocator.allocateFlow(allocation);
      allocationTeardown = methods(result, ['teardown'], 'allocated flow cleanup');
      const data = snapshotBrowserKernelShallowRecord(result, options('allocated flow'));
      current();
      if (closing) fail('closed', 'the runtime closed during allocation');
      // Bootstrap/ProductFlow receives the existing private typed surface.
      // Closing it also releases the foundation; no native handle is added.
      return Object.freeze({ ...data, teardown: close });
    } catch (error) {
      const retained = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
      if (retained !== null) startupRecoveryOwner = methods(retained, ['destroy'], 'startup cleanup');
      throw error;
    }
  };

  const allocateFlow = async value => {
    if (closing || closed) fail('closed', 'the runtime is closing or closed');
    if (claimed) fail('replayed', 'the admitted runtime already claimed its allocation');
    current();
    const allocation = validateBrowserKernelPrivateProductAllocationInput(value);
    if (canonicalJson(allocation.request) !== canonicalJson(compiled.expectedStart)) {
      fail('request_mismatch', 'allocation differs from the admitted current request');
    }
    // Synchronous claim before the first native construction await. No failure
    // refunds this claim or supplies a second runtime for an uncertain attempt.
    claimed = true;
    pendingAllocation = prepare(allocation);
    try {
      const result = await pendingAllocation;
      // Close can arrive after prepare's final check but before this await
      // resumes. Never deliver that late allocation as a live product flow.
      if (closing || closed) fail('closed', 'the runtime closed before allocation delivery');
      return result;
    } catch (error) {
      closeReasonCode ??= 'private_product_runtime_closed';
      closing = true;
      try { await cleanup(); }
      catch (cleanupCause) {
        const pending = new BrowserKernelPrivateInstalledProductRuntimeError(
          PREFIX + 'cleanup_pending', 'private installed runtime cleanup remains incomplete',
        );
        pending.cause = error;
        pending.cleanupCause = cleanupCause;
        throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, recoveryOwner);
      }
      throw error;
    } finally { pendingAllocation = null; }
  };
  return Object.freeze({
    allocateFlow,
    close,
    async drainFailedCleanup() { await close(); return Object.freeze({ remaining: 0 }); },
  });
}
