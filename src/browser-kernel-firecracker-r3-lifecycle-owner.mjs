import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { readR3SourceOwnedNativeClaimBinding, readR3SourceOwnedNativeSnapshot,
  readR3SourceOwnedPinnedGoal } from './attempt-journal.mjs';
import { goalContractDigest } from './goal-contract.mjs';
import { createPinnedBrowserKernelFirecrackerR3PlanSource } from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  createBrowserKernelFirecrackerR3ColdStartAdmissionChannel,
  BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS,
} from './browser-kernel-firecracker-r3-native-admission.mjs';
import {
  readBrowserKernelFirecrackerNativeLaunchEvidence,
  readBrowserKernelFirecrackerNativeTeardownEvidence,
} from './browser-kernel-firecracker-native-port.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
} from './browser-kernel-worker-bootstrap-envelope.mjs';
import {
  decodeBrowserKernelRequestFrame,
  encodeBrowserKernelRequestFrame,
} from './browser-kernel-protocol.mjs';

const OWNERS = new WeakSet();
const FINALIZATIONS = new WeakMap();
const NOW = Date.now.bind(Date);
const sha = value => createHash('sha256').update(value).digest('hex');
const commitment = (domain, value) => sha(`${domain}\0${canonicalJson(value)}`);

export class BrowserKernelFirecrackerR3LifecycleOwnerError extends Error {
  constructor(code) {
    super('R3 private native lifecycle is unavailable or detached');
    this.name = 'BrowserKernelFirecrackerR3LifecycleOwnerError';
    this.code = code;
  }
}
function fail(code) { throw new BrowserKernelFirecrackerR3LifecycleOwnerError(code); }
function arity(args, count) {
  if (args.length !== count) fail('r3_native_lifecycle_input_forbidden');
}
function inert(value, field) {
  return snapshotBrowserKernelPlainData(value, { fail, code: 'r3_native_lifecycle_input_forbidden', field });
}

/**
 * Private source composition, not a caller-evidence admission API. Only a live
 * source-owned journal API can construct this owner. It retains all cold
 * channel ports and accepts native facts only through exact NativePort handles.
 * The target host keeps those handles private and joins them before bootstrap
 * and after physical teardown. No browser or process is launched by this factory.
 */
export function createBrowserKernelFirecrackerR3LifecycleOwner(journalApi) {
  arity(arguments, 1);
  const channel = createBrowserKernelFirecrackerR3ColdStartAdmissionChannel();
  const reservation = channel.admissionSource.reserveBootstrap(journalApi);
  const context = channel.admissionSource.bootstrapContext(reservation);
  const sourceGoal = readR3SourceOwnedPinnedGoal(journalApi);
  if (sourceGoal === null || context.goalBindingSha256 !== sourceGoal.goalBindingSha256
    || context.goalContractDigest !== goalContractDigest(sourceGoal.goalContract)) {
    fail('r3_native_lifecycle_source_goal_detached');
  }
  const startUrl = `${BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN}/`;
  if (sha(startUrl) !== sourceGoal.goalContract.exactStartApplication.startUrlSha256) {
    fail('r3_native_lifecycle_source_goal_detached');
  }
  const launchGrant = channel.admissionSource.issueLaunchGrant(reservation);
  const planSource = createPinnedBrowserKernelFirecrackerR3PlanSource();
  // The generic private protocol retains an authority-shaped header even for a
  // no-auth read. These are fixed transport-binding commitments, not a public
  // policy issuer, journal claim, credential, or action permit. In particular,
  // `journalAttemptSha256` names the pre-claim source-goal binding because an
  // action attempt does not exist before the first readback.
  const startupCore = Object.freeze({
    goalBindingSha256: context.goalBindingSha256,
    goalContractDigest: context.goalContractDigest,
    instructionSha256: sourceGoal.goalContract.instructionSha256,
    originTransitionPolicy: sourceGoal.goalContract.originTransitionPolicy,
    startUrlSha256: sourceGoal.goalContract.exactStartApplication.startUrlSha256,
    nativeReservationSha256: context.nativeReservationSha256,
    leaseId: launchGrant.leaseId,
    expiresAtMs: context.expiresAtMs,
  });
  const startupDigest = (domain, semantics) => commitment(domain, { ...startupCore, semantics });
  const startupAuthority = Object.freeze({
    policySha256: startupDigest('APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-POLICY-V1', {
      instructionSha256: startupCore.instructionSha256,
      originTransitionPolicy: startupCore.originTransitionPolicy,
    }),
    allowedOriginGraphSha256: startupDigest(
      'APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-ORIGIN-GRAPH-V1',
      startupCore.originTransitionPolicy,
    ),
    intentSha256: startupDigest('APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-INTENT-V1', {
      instructionSha256: startupCore.instructionSha256,
      goalContractDigest: startupCore.goalContractDigest,
    }),
    authorityLeaseSha256: startupDigest('APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-LEASE-V1', {
      nativeReservationSha256: startupCore.nativeReservationSha256,
      leaseId: startupCore.leaseId,
    }),
    journalAttemptSha256: startupDigest('APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-PRECLAIM-GOAL-V1', {
      goalBindingSha256: startupCore.goalBindingSha256,
      goalContractDigest: startupCore.goalContractDigest,
    }),
  });
  const workerStartup = Object.freeze({
    bind: Object.freeze({
      leaseId: launchGrant.leaseId,
      authority: startupAuthority,
      principalBindingSha256: startupDigest(
        'APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-PRINCIPAL-V1',
        { instructionSha256: startupCore.instructionSha256 },
      ),
      custodyGenerationSha256: startupDigest(
        'APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-NO-CUSTODY-V1',
        { credentialCapability: false, sessionCapability: false },
      ),
      authorizationLeaseSha256: context.nativeReservationSha256,
    }),
    navigation: Object.freeze({
      url: startUrl,
      navigationPermitSha256: startupDigest(
        'APC-BROWSER-KERNEL-FIRECRACKER-R3-STARTUP-NAVIGATION-V1',
        { url: startUrl, startUrlSha256: startupCore.startUrlSha256 },
      ),
    }),
  });
  let lineage = null;
  let prepared = null;
  let nativeHandle = null;
  let launchEvidence = null;
  let launch = null;
  let attemptId = null;
  let preCaptureSha256 = null;
  let boundRead = null;
  let deliveredDispatchSha256 = null;
  let dispatched = false;
  let nativeClosed = null;
  let nativeClosedAtMs = null;
  let sealed = false;
  let revoked = false;

  const current = () => {
    if (revoked || sealed || nativeClosed !== null || NOW() >= context.expiresAtMs) {
      fail('r3_native_lifecycle_not_current');
    }
    channel.admissionSource.bootstrapContext(reservation); // also checks journal liveness
  };
  const sameStartupAuthority = authority => authority !== null
    && Object.keys(startupAuthority).every(key => authority[key] === startupAuthority[key]);
  const sameStartupBind = payload => payload.principalBindingSha256
    === workerStartup.bind.principalBindingSha256
    && payload.custodyGenerationSha256 === workerStartup.bind.custodyGenerationSha256
    && payload.authorizationLeaseSha256 === workerStartup.bind.authorizationLeaseSha256;
  const exactProxyRead = value => value !== null && canonicalJson(Object.keys(value).sort())
    === canonicalJson(['attemptId', 'dispatchClass', 'permitSha256']);
  const owner = Object.freeze({
    bootstrapContext() {
      arity(arguments, 0); current();
      return Object.freeze({ ...context, launchGrant });
    },
    workerStartup() {
      arity(arguments, 0); current();
      return workerStartup;
    },
    readRuntimeProvenance() {
      arity(arguments, 0); current();
      if (launch === null || nativeHandle === null) fail('r3_native_lifecycle_runtime_unbound');
      const liveContext = channel.admissionSource.bootstrapContext(reservation);
      const observed = inert(readBrowserKernelFirecrackerNativeLaunchEvidence(nativeHandle),
        'R3 current native launch provenance');
      if (canonicalJson(liveContext) !== canonicalJson(context)
        || canonicalJson(observed) !== canonicalJson(launchEvidence)) {
        fail('r3_native_lifecycle_runtime_detached');
      }
      // Keep the entire native launch/plan and source grant, not invented
      // package-tree or adapter pins. This is a different provenance domain
      // from the legacy R3_RUNTIME_BINDING_SCHEMA and grants no action rights.
      const core = {
        schema: 'apc-browser-kernel-r3-native-runtime-provenance.v1',
        ...context, launchGrant, nativeLaunch: observed,
        targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
        credentialCapability: false, sessionCapability: false,
        candidateOnly: true, grantsAuthority: false, browserAuthority: false,
      };
      const result = inert({ ...core,
        runtimeProvenanceSha256: commitment('APC-BROWSER-KERNEL-R3-NATIVE-RUNTIME-PROVENANCE-V1', core),
      }, 'R3 native runtime provenance');
      current();
      return result;
    },
    authorizeLaunch(grant) {
      arity(arguments, 1); current();
      if (lineage !== null) fail('r3_native_lifecycle_launch_replayed');
      lineage = channel.admissionSource.authorizeAllocatorGrant(grant);
      return true;
    },
    prepareLaunch(requestInput, planInput) {
      arity(arguments, 2); current();
      if (prepared !== null || lineage === null) fail('r3_native_lifecycle_launch_replayed');
      const request = inert(requestInput, 'R3 launch request');
      const plan = inert(planInput, 'R3 launch plan');
      if (canonicalJson(request.grant) !== canonicalJson(launchGrant)
        || request.launchRequestSha256 !== sha(`APC-BROWSER-KERNEL-TARGET-LAUNCH-V1\0${canonicalJson(launchGrant)}`)
        || !planSource.verifyPlan(plan, request) || request.deadlineAtMs <= NOW()
        || request.deadlineAtMs > context.expiresAtMs) fail('r3_native_lifecycle_launch_detached');
      // Claim before native I/O so a second host cannot reuse this owner.
      prepared = Object.freeze({ request, plan });
      return true;
    },
    admitLaunch(handle) {
      arity(arguments, 1); current();
      if (prepared === null || launch !== null) fail('r3_native_lifecycle_launch_replayed');
      const observed = readBrowserKernelFirecrackerNativeLaunchEvidence(handle);
      if (observed.launchRequestSha256 !== prepared.request.launchRequestSha256
        || observed.planSha256 !== prepared.plan.planSha256
        || canonicalJson(observed.plan) !== canonicalJson(prepared.plan)) {
        fail('r3_native_lifecycle_launch_detached');
      }
      const grant = prepared.request.grant;
      const evidence = {
        schema: 'apc-browser-kernel-firecracker-r3-native-launch-evidence.v2',
        launchRequestSha256: observed.launchRequestSha256,
        targetId: observed.targetId, planSha256: observed.planSha256,
        processIdentitySha256: observed.processIdentitySha256,
        netnsIdentitySha256: observed.netnsIdentitySha256,
        proxyBindingSha256: observed.proxyBindingSha256, rootfsSha256: observed.rootfsSha256,
        componentSetSha256: grant.componentSetSha256, imageSha256: grant.imageSha256,
        capabilityProfileSha256: grant.capabilityProfileSha256,
        guestNetworkInterfaceCount: observed.guestNetworkInterfaceCount,
        routeCount: observed.routeCount, nonLoopbackInterfaceCount: observed.nonLoopbackInterfaceCount,
        externalListenerCount: observed.externalListenerCount, proxyOnlyEgress: observed.proxyOnlyEgress,
        descriptorPinned: observed.descriptorPinned, noFollow: observed.noFollow,
        rootfsReadOnly: observed.rootfsReadOnly,
        credentialCapability: false, sessionCapability: false,
        targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
        candidateOnly: true, browserAuthority: false,
      };
      const receipt = channel.nativeLifecyclePort.mintLaunchReceipt(reservation, lineage,
        prepared.request, prepared.plan, evidence);
      launch = channel.admissionSource.admitNativeLaunch(reservation, receipt);
      nativeHandle = handle; launchEvidence = inert(observed, 'R3 admitted native launch provenance');
      return true;
    },
    bindAction(id) {
      arity(arguments, 1); current();
      if (launch === null || attemptId !== null) fail('r3_native_lifecycle_action_unbound');
      readBrowserKernelFirecrackerNativeLaunchEvidence(nativeHandle);
      const pre = readR3SourceOwnedNativeSnapshot(journalApi, id);
      const binding = channel.admissionSource.bindAction(reservation, launch, id);
      attemptId = binding.attemptId;
      preCaptureSha256 = pre.lastCaptureSha256;
      boundRead = pre;
      return binding;
    },
    consumeDispatchPermit() {
      arity(arguments, 0); current();
      if (launch === null || attemptId === null || dispatched) fail('r3_native_lifecycle_action_unbound');
      readBrowserKernelFirecrackerNativeLaunchEvidence(nativeHandle);
      const permit = channel.nativeLifecyclePort.consumeDispatchPermit(reservation, launch);
      dispatched = true;
      deliveredDispatchSha256 = permit.dispatchSha256;
      return permit;
    },
    // The reverse proxy may only read an already-delivered, nonsecret action.
    // This is a fresh journal assertion, not a permit issuer or consumer.
    assertProxyRead(input) {
      arity(arguments, 1);
      const value = inert(input, 'R3 proxy read assertion');
      if (!exactProxyRead(value)) fail('r3_native_lifecycle_input_forbidden');
      current();
      if (!dispatched || attemptId === null || value.attemptId !== attemptId
        || value.dispatchClass !== 'nonsecret') {
        fail('r3_native_lifecycle_proxy_detached');
      }
      readBrowserKernelFirecrackerNativeLaunchEvidence(nativeHandle);
      const snapshot = readR3SourceOwnedNativeSnapshot(journalApi, attemptId);
      const binding = readR3SourceOwnedNativeClaimBinding(journalApi, attemptId);
      if (snapshot.phase !== 'dispatching' || snapshot.dispatchCount !== 1
        || snapshot.closureStatus !== 'required' || value.permitSha256 !== snapshot.dispatchSha256
        || value.permitSha256 !== deliveredDispatchSha256
        || snapshot.lastCaptureSha256 !== preCaptureSha256
        || snapshot.expiresAtMs <= NOW() || snapshot.updatedMs > NOW()
        || snapshot.updatedMs < boundRead.updatedMs
        || ['claimRootSha256', 'runtimeBindingSha256', 'runtimeSourceSha256',
          'ownerNonceSha256', 'ownerGeneration', 'createdMs', 'expiresAtMs']
          .some(key => snapshot[key] !== boundRead[key])
        || binding.sessionNonceSha256 !== context.sessionNonceSha256
        || binding.goalContractDigest !== context.goalContractDigest
        || binding.runtimeBindingSha256 !== snapshot.runtimeBindingSha256
        || binding.expiresAtMs !== snapshot.expiresAtMs) {
        fail('r3_native_lifecycle_proxy_detached');
      }
      return true;
    },
    admitWorkerFrame(frame, targetId) {
      arity(arguments, 2);
      if (!Buffer.isBuffer(frame) || types.isProxy(frame)
        || launch === null || sealed || nativeClosed !== null
        || targetId !== launchEvidence.targetId) fail('r3_native_lifecycle_worker_detached');
      // Decode and re-encode an owned snapshot. Never validate caller bytes
      // and then forward that same mutable buffer after consuming authority.
      const request = decodeBrowserKernelRequestFrame(frame);
      const cleanup = ['context.close', 'worker.destroy'].includes(request.operation);
      const nowMs = NOW();
      if (request.deadlineAtMs <= nowMs
        || request.deadlineAtMs > (cleanup ? nowMs + 10_000 : context.expiresAtMs)
        || (request.operation === 'worker.attest'
          ? request.leaseId !== null : request.leaseId !== launchGrant.leaseId)) {
        fail('r3_native_lifecycle_worker_detached');
      }
      // Graceful cleanup must remain possible after journal loss or expiry.
      // It cannot reopen action authority or substitute physical closure.
      if (!cleanup) {
        current();
        readBrowserKernelFirecrackerNativeLaunchEvidence(nativeHandle);
      }
      // The reservation now binds only the fixed source owner's pre-claim
      // goal. A public valid goal or generic worker intent cannot replace it.
      // Current observation/document/view checks remain inside the worker.
      if (request.operation !== 'worker.attest' && !sameStartupAuthority(request.authority)
        || ['control.dispatch', 'session.probe', 'session.checkpoint'].includes(request.operation)
        || request.operation === 'state.readback'
          && goalContractDigest(request.payload.goalContract) !== context.goalContractDigest
        || request.operation === 'lease.bind'
          && !sameStartupBind(request.payload)
        || request.operation === 'context.open'
          && (request.payload.environmentProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256
            || request.payload.sessionCapsuleRefSha256 !== null
            || request.payload.sessionRestorePermitSha256 !== null)
        || request.operation === 'page.navigate'
          && (attemptId !== null
            || new URL(request.payload.url).origin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN
            || sha(request.payload.url) !== sourceGoal.goalContract.exactStartApplication.startUrlSha256
            || request.payload.navigationPermitSha256 !== workerStartup.navigation.navigationPermitSha256)) {
        fail('r3_native_lifecycle_worker_profile_refused');
      }
      const encoded = encodeBrowserKernelRequestFrame(request);
      if (request.operation === 'control.activate') {
        if (request.payload.dispatchClass !== 'nonsecret'
          || request.payload.activationKind !== 'follow_read'
          || attemptId === null || request.payload.attemptId !== attemptId) {
          fail('r3_native_lifecycle_worker_action_detached');
        }
        const snapshot = readR3SourceOwnedNativeSnapshot(journalApi, attemptId);
        if (request.payload.actionPermitSha256 !== snapshot.dispatchSha256) {
          fail('r3_native_lifecycle_worker_action_detached');
        }
        // No await between the sole journal's one-use consume and transport
        // delivery. Failure/timeout after this point never restores the permit.
        // Worker revalidationSha256 retains its own semantics; it is not a
        // native dispatch digest or an R3 capture-admission digest.
        owner.consumeDispatchPermit();
      }
      // Admission itself can consume the remaining request budget. A burned
      // permit stays burned even when expiry prevents the subsequent send.
      if (NOW() >= request.deadlineAtMs) fail('r3_native_lifecycle_worker_detached');
      return encoded;
    },
    retainTeardown(receipt) {
      arity(arguments, 1);
      if (launch === null || nativeClosed !== null) fail('r3_native_lifecycle_teardown_detached');
      const proof = readBrowserKernelFirecrackerNativeTeardownEvidence(receipt);
      if (proof.targetId !== launchEvidence.targetId
        || proof.launchRequestSha256 !== launchEvidence.launchRequestSha256
        || proof.planSha256 !== launchEvidence.planSha256
        || proof.processTreeSha256 !== launchEvidence.processIdentitySha256
        || proof.targetLifecycle !== 'closed' || proof.openConnectionCount !== 0
        || BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS.some(fact => proof[fact] !== true)) {
        fail('r3_native_lifecycle_teardown_detached');
      }
      // Retain physical closure independently of journal availability. Reading
      // or finishing the task journal must never replay physical teardown.
      nativeClosed = proof; nativeHandle = null;
      nativeClosedAtMs = NOW();
      return true;
    },
    finish() {
      arity(arguments, 0);
      if (sealed || nativeClosed === null || launch === null) fail('r3_native_lifecycle_teardown_detached');
      const post = dispatched ? readR3SourceOwnedNativeSnapshot(journalApi, attemptId) : null;
      if (post !== null && (post.phase !== 'response_recorded' || post.dispatchCount !== 1
        || post.lastCaptureSha256 === preCaptureSha256)) {
        fail('r3_native_lifecycle_journal_unsettled');
      }
      // A response witness can precede its independent post-capture. Do not
      // burn the one-use teardown admission while that capture is pending.
      // All target and cleanup fields below come from the retained native
      // receipt; all action/capture commitments come from the sole journal.
      const evidence = {
        schema: 'apc-browser-kernel-firecracker-r3-native-teardown-evidence.v2',
        targetId: nativeClosed.targetId, launchRequestSha256: nativeClosed.launchRequestSha256,
        dispatchSha256: post?.dispatchSha256 ?? null, responseSha256: post?.responseWitnessSha256 ?? null,
        preCaptureSha256: dispatched ? preCaptureSha256 : null,
        postCaptureSha256: post?.lastCaptureSha256 ?? null,
        actionCount: dispatched ? 1 : 0, targetLifecycle: nativeClosed.targetLifecycle,
        openConnectionCount: nativeClosed.openConnectionCount,
        ...Object.fromEntries(BROWSER_KERNEL_FIRECRACKER_R3_NATIVE_TEARDOWN_FACTS.map(fact => [fact, nativeClosed[fact]])),
        candidateOnly: true, browserAuthority: false,
      };
      const teardown = channel.admissionSource.admitNativeTeardown(launch,
        channel.nativeLifecyclePort.mintTeardownReceipt(launch, evidence));
      let result;
      if (dispatched) {
        const settlement = channel.journalPort.issueSettlement(reservation);
        result = channel.journalPort.consumeFinalReceipt(
          channel.admissionSource.seal(reservation, launch, teardown, settlement));
      } else result = channel.admissionSource.consumeBootstrapClosure(reservation, launch, teardown);
      sealed = true;
      if (dispatched) FINALIZATIONS.set(owner, Object.freeze({
        journalApi, receipt: result, closedAtMs: nativeClosedAtMs,
        sessionNonceSha256: context.sessionNonceSha256,
        expiresAtMs: context.expiresAtMs,
      }));
      return result;
    },
    revoke() {
      arity(arguments, 0);
      revoked = true;
      // Revokes execution, not completed closure. TargetHost calls this before
      // ordinary physical teardown; settlement still needs that exact proof.
    },
  });
  OWNERS.add(owner);
  return owner;
}

export function isBrowserKernelFirecrackerR3LifecycleOwner(value) { return OWNERS.has(value); }

// Only the exact source owner retains this association. A persisted native
// receipt is readback data and cannot establish it, even with a valid digest.
// Reading does not consume closure: a rolled-back journal transaction may retry
// finalization, never dispatch, native teardown, or one-use native sealing.
export function readBrowserKernelFirecrackerR3LifecycleFinalization(owner, journalApi) {
  arity(arguments, 2);
  const finalized = FINALIZATIONS.get(owner);
  if (!finalized || finalized.journalApi !== journalApi) {
    fail('r3_native_lifecycle_finalization_detached');
  }
  const { journalApi: _journalApi, ...projection } = finalized;
  return Object.freeze(projection);
}
