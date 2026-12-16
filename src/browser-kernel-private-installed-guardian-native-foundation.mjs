// Fixed Guardian-native foundation.  This is deliberately a separate entry
// point from the installed product's generic/R3 foundation: Guardian's
// candidate observation is not a sterile attestation or a context permit.
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelResourceRecord } from './browser-kernel-plain-snapshot.mjs';
import {
  createInstalledBrowserKernelGuardianLaunchAdmissionCoordinator,
} from './browser-kernel-guardian-launch-admission-coordinator.mjs';
import {
  createBrowserKernelGuardianInstalledOuterInfrastructureCoordinator,
  issueBrowserKernelGuardianContextAdmission,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import {
  createInstalledBrowserKernelGuardianPrivateTargetHost,
} from './browser-kernel-guardian-private-target-host.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerPlanSource,
} from './browser-kernel-guardian-pinned-plan.mjs';
import { BrowserKernelTargetAllocator } from './browser-kernel-private-target-allocator.mjs';
import {
  createBrowserKernelPrivateInstalledCgroupParentCustody,
  provisionBrowserKernelPrivateInstalledCgroupParent,
  closeBrowserKernelPrivateInstalledCgroupParent,
} from './browser-kernel-private-installed-cgroup-parent.mjs';
import {
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';

const PREFIX = 'browser_kernel_private_installed_guardian_native_foundation_';
const NOW = Date.now.bind(Date);

export class BrowserKernelPrivateInstalledGuardianNativeFoundationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledGuardianNativeFoundationError';
    this.code = code;
  }
}

function fail(suffix, message) {
  throw new BrowserKernelPrivateInstalledGuardianNativeFoundationError(`${PREFIX}${suffix}`, message);
}

function methods(value, names, field) {
  return snapshotBrowserKernelResourceRecord(value, { methods: names }, {
    fail: (code, message) => fail(code.replace(`${PREFIX}`, ''), message),
    code: `${PREFIX}invalid`, field,
  });
}

function resource(value, data, field) {
  return snapshotBrowserKernelResourceRecord(value, { data }, {
    fail: (code, message) => fail(code.replace(`${PREFIX}`, ''), message),
    code: `${PREFIX}invalid`, field,
  });
}

function planExpectationSha256() {
  const planSource = createInstalledBrowserKernelGuardianFirecrackerPlanSource();
  if (!planSource || typeof planSource !== 'object' || !planSource.expectation) {
    fail('invalid', 'fixed Guardian plan source has no expectation');
  }
  // This is the same fixed expectation digest consumed by the Guardian
  // admission coordinator and its host-preflight receipt, not the generic
  // Firecracker plan-expectation domain.
  return createHash('sha256').update(canonicalJson(planSource.expectation)).digest('hex');
}

/**
 * Creates the exact object identity consumed by ProductRuntimeAllocator before
 * Guardian admission exists.  The façade is not configurable or exportable as
 * a general target host: only this module can install its fixed allocator.
 */
function createGuardianTargetAllocatorFacade() {
  let installed = null;
  let launchAuthorization = null;
  let contextAuthorization = null;
  let allocatedTarget = null;
  let contextAttempted = false;
  let authorizedGrant = null;
  let launchPhase = 'empty';
  let closed = false;
  let installing = true;
  const requireInstalled = () => {
    if (closed) fail('closed', 'Guardian target allocator facade is closed');
    if (installing || installed === null) {
      fail('not_ready', 'Guardian target allocator is not installed');
    }
    return installed;
  };
  const facade = Object.freeze({
    authorizeTargetLaunch(token, grant) {
      requireInstalled();
      if (launchPhase !== 'empty') {
        fail('launch_replayed', 'Guardian target launch authorization is already retained');
      }
      // Retire the public ProductRuntime handoff before invoking the source
      // coordinator.  A malformed or refused callback never re-arms it.
      launchPhase = 'authorizing';
      if (launchAuthorization(token, grant) !== true) {
        fail('launch_refused', 'Guardian admission refused the original target launch authorization');
      }
      requireInstalled();
      if (launchPhase !== 'authorizing') fail('launch_refused', 'Guardian launch handoff was retired during authorization');
      authorizedGrant = canonicalJson(grant);
      launchPhase = 'authorized';
      return true;
    },
    allocate(value) {
      const pending = requireInstalled().allocate(value);
      return pending.then(target => {
        // Keep the actual allocator result, never a caller's copy. A close
        // during allocation still leaves that target with product cleanup.
        allocatedTarget = target;
        return target;
      });
    },
    authorizeGuardianContext(token, request) {
      requireInstalled();
      if (contextAttempted || allocatedTarget === null || request.targetId !== allocatedTarget.targetId) {
        fail('context_refused', 'Guardian context handoff is detached from the allocated target');
      }
      contextAttempted = true;
      const admission = contextAuthorization(token, request);
      requireInstalled();
      return admission;
    },
    // Recovery remains available after close; it cannot start or authorize a
    // new launch and uses the already-bound source allocator owner.
    drainFailedLaunches(value) {
      if (installing || installed === null) {
        fail('not_ready', 'Guardian target allocator is not installed');
      }
      return installed.drainFailedLaunches(value);
    },
  });
  return Object.freeze({
    facade,
    install(value, authorizeTargetLaunch, authorizeGuardianContext) {
      if (!installing || value === null || typeof value !== 'object') {
        fail('invalid', 'Guardian target allocator installation is invalid');
      }
      const allocator = methods(value, ['allocate', 'drainFailedLaunches'], 'Guardian target allocator');
      // `authorizeTargetLaunch` was already captured as a receiver-bound
      // coordinator method above.  Rebinding Function#call here would shift
      // its token argument into `this` and lose the original handoff.
      if (typeof authorizeTargetLaunch !== 'function' || typeof authorizeGuardianContext !== 'function') {
        fail('invalid', 'Guardian launch authorization is unavailable');
      }
      launchAuthorization = authorizeTargetLaunch;
      contextAuthorization = authorizeGuardianContext;
      installed = allocator;
      installing = false;
    },
    authorizeAllocatorLaunch(grant) {
      requireInstalled();
      if (launchPhase !== 'authorized' || authorizedGrant === null) {
        fail('launch_refused', 'Guardian target allocator grant is detached from the original authorization');
      }
      const retainedGrant = authorizedGrant;
      authorizedGrant = null;
      launchPhase = 'consumed';
      if (canonicalJson(grant) !== retainedGrant) {
        fail('launch_refused', 'Guardian target allocator grant is detached from the original authorization');
      }
      return true;
    },
    close() {
      closed = true;
      authorizedGrant = null;
      launchAuthorization = null;
      contextAuthorization = null;
      launchPhase = 'closed';
    },
  });
}

function createFoundationOwner({
  targetAllocator = null,
  outerOwner = null,
  outerDestroy = null,
  nestedOwner = null,
  cgroupParentCustody = null,
  closeFacade = null,
} = {}) {
  const actions = [];
  if (targetAllocator !== null) {
    const drain = methods(targetAllocator, ['drainFailedLaunches'], 'Guardian target allocator').drainFailedLaunches;
    actions.push(async () => {
      if (await drain(Object.freeze({ deadlineAtMs: NOW() + 10_000 })) !== true) {
        fail('cleanup_unproved', 'Guardian target allocator did not prove failed-launch drain');
      }
    });
  }
  const seenOwners = new Set();
  if (outerOwner !== null && outerOwner !== undefined) {
    seenOwners.add(outerOwner);
    // Capture this at outer construction, not while processing recovery.
    // `outerOwner` remains only an identity used to avoid a duplicate nested
    // owner action.
    const destroy = outerDestroy;
    actions.push(async () => destroy());
  }
  if (nestedOwner !== null && nestedOwner !== undefined && !seenOwners.has(nestedOwner)) {
    seenOwners.add(nestedOwner);
    const destroy = methods(nestedOwner, ['destroy'], 'Guardian nested recovery owner').destroy;
    actions.push(async () => destroy());
  }
  if (cgroupParentCustody !== null) {
    // Original native/outer recovery remains ahead of parent FD retirement.
    // A failed drain must retain the ancestry needed by those same leaves;
    // attempting dependent closes independently would break that custody join.
    actions.push(async () => {
      const receipt = closeBrowserKernelPrivateInstalledCgroupParent(cgroupParentCustody);
      if (receipt.handlesClosed !== true || receipt.productSettlementProved !== false) {
        fail('cleanup_unproved', 'original Guardian cgroup parent closure is unproved');
      }
    });
  }
  const complete = new Set();
  let pending = null;
  return Object.freeze({
    destroy() {
      closeFacade?.();
      if (pending !== null) return pending;
      pending = (async () => {
        for (const action of actions) {
          if (complete.has(action)) continue;
          // Failed native launches still need the live source-owned
          // outer/native join.  Do not revoke that join if the drain fails:
          // retry must preserve the original host-recovery owner.
          await action();
          complete.add(action);
        }
      })().catch(error => {
        pending = null;
        throw error;
      });
      return pending;
    },
  });
}

/**
 * Guardian-specific fixed source composition.  It intentionally returns the
 * same narrow foundation ABI as the generic foundation for the installed
 * Guardian runtime selection.  It preserves one-use launch/recovery ownership
 * but does not convert root observations into bind/context authority.
 */
export async function createBrowserKernelPrivateInstalledGuardianNativeFoundation(...arguments_) {
  if (arguments_.length !== 0) {
    fail('invalid', 'installed Guardian native foundation accepts no caller configuration');
  }
  const facadeState = createGuardianTargetAllocatorFacade();
  let outer = null;
  let outerOwner = null;
  let outerDestroy = null;
  let targetAllocator = null;
  let cgroupParentCustody = null;
  try {
    // The capability exists in this recovery scope BEFORE native allocation or
    // any hierarchy capture. Failed acquire/post-load validation keeps it here.
    cgroupParentCustody = createBrowserKernelPrivateInstalledCgroupParentCustody();
    provisionBrowserKernelPrivateInstalledCgroupParent(cgroupParentCustody);
    const admissionCoordinator = createInstalledBrowserKernelGuardianLaunchAdmissionCoordinator({
      recipient: facadeState.facade,
      cgroupParentCustody,
    });
    const admission = methods(admissionCoordinator, ['authorizeTargetLaunch'], 'Guardian admission coordinator');
    outer = await createBrowserKernelGuardianInstalledOuterInfrastructureCoordinator({
      admissionCoordinator,
    });
    // Retain the bound cleanup method before inspecting any other outer field.
    // A later malformed source field must not make recovery re-read a mutable
    // outer object or lose the one owner already known to this construction.
    const candidateOwner = resource(outer, ['owner'], 'Guardian outer coordinator').owner;
    const candidateDestroy = methods(candidateOwner, ['destroy'], 'Guardian outer owner').destroy;
    // Publish only a fully captured owner. If its method snapshot fails, catch
    // must preserve that failure rather than retrying the malformed resource.
    outerOwner = candidateOwner;
    outerDestroy = candidateDestroy;
    const outerInfrastructureSource = resource(
      outer, ['outerInfrastructureSource'], 'Guardian outer coordinator',
    ).outerInfrastructureSource;
    const targetHostPort = createInstalledBrowserKernelGuardianPrivateTargetHost({
      admissionCoordinator,
      outerCoordinator: outer,
    });
    targetAllocator = new BrowserKernelTargetAllocator({
      targetHostPort,
      authorizeLaunch: grant => facadeState.authorizeAllocatorLaunch(grant),
    });
    facadeState.install(targetAllocator, admission.authorizeTargetLaunch,
      (token, request) => issueBrowserKernelGuardianContextAdmission(outer, token, request));
    return Object.freeze({
      targetAllocator: facadeState.facade,
      outerInfrastructureSource,
      owner: createFoundationOwner({
        targetAllocator, outerOwner, outerDestroy, cgroupParentCustody, closeFacade: facadeState.close,
      }),
      planExpectationSha256: planExpectationSha256(),
    });
  } catch (error) {
    // Never leave a façade callable when startup has failed, including if the
    // source object itself was malformed before it exposed a cleanup owner.
    facadeState.close();
    const nestedOwner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    const recoveryOwner = targetAllocator === null && outerOwner === null && nestedOwner === null && cgroupParentCustody === null
      ? null
      : createFoundationOwner({
        targetAllocator,
        outerOwner,
        outerDestroy,
        nestedOwner,
        cgroupParentCustody,
        closeFacade: facadeState.close,
      });
    if (recoveryOwner === null) throw error;
    try {
      await recoveryOwner.destroy();
    } catch (cleanupCause) {
      const pending = new BrowserKernelPrivateInstalledGuardianNativeFoundationError(
        `${PREFIX}cleanup_pending`, 'Guardian native foundation startup cleanup remains incomplete',
      );
      pending.cause = error;
      pending.cleanupCause = cleanupCause;
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, recoveryOwner);
    }
    throw error;
  }
}

export function browserKernelPrivateInstalledGuardianNativeFoundationVersion() {
  return 'b0-browser-kernel-private-installed-guardian-native-foundation-v1';
}
