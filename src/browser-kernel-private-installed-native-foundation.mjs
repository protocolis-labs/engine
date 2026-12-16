import { createHash } from 'node:crypto';

import {
  BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION,
  createInstalledBrowserKernelFirecrackerPlanSource,
} from './browser-kernel-firecracker-pinned-plan.mjs';
import {
  BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN,
  createInstalledBrowserKernelFirecrackerR3PlanSource,
  isInstalledBrowserKernelFirecrackerR3PlanSource,
} from './browser-kernel-firecracker-r3-pinned-plan.mjs';
import {
  createInstalledBrowserKernelFirecrackerTrustedArtifactSource,
  createInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';
import {
  createInstalledBrowserKernelFirecrackerHostPreflightSource,
} from './browser-kernel-firecracker-host-preflight.mjs';
import {
  createBrowserKernelFirecrackerInstalledContainmentCoordinator,
  createBrowserKernelFirecrackerR3InstalledContainmentCoordinator,
} from './browser-kernel-firecracker-installed-containment-observer.mjs';
import {
  createBrowserKernelInstalledOuterInfrastructureCoordinator,
  createBrowserKernelFirecrackerR3InstalledOuterInfrastructureCoordinator,
} from './browser-kernel-installed-outer-infrastructure.mjs';
import {
  createInstalledBrowserKernelFirecrackerOuterTeardownAttester,
  createBrowserKernelFirecrackerR3InstalledOuterTeardownAttester,
} from './browser-kernel-firecracker-installed-outer-teardown.mjs';
import {
  createInstalledBrowserKernelFirecrackerJailerSpawn,
  createInstalledBrowserKernelFirecrackerR3JailerSpawn,
} from './browser-kernel-firecracker-installed-jailer-spawn.mjs';
import {
  createBrowserKernelFirecrackerProductTarget,
} from './browser-kernel-firecracker-product-target.mjs';
import {
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';
import { snapshotBrowserKernelPlainData, snapshotBrowserKernelResourceRecord } from './browser-kernel-plain-snapshot.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { createBrowserKernelFirecrackerR3LifecycleOwner } from './browser-kernel-firecracker-r3-lifecycle-owner.mjs';
import { createBrowserKernelInstalledTransitionAuthority } from './browser-kernel-installed-transition-authority.mjs';
import { BrowserKernelPolicyChannelServer } from './browser-kernel-policy-channel.mjs';
import { BrowserKernelProxyChannelServer } from './browser-kernel-proxy-channel.mjs';
import { BrowserKernelContainmentChannelServer } from './browser-kernel-containment-channel.mjs';
import { BrowserKernelPrivateClient } from './browser-kernel-private-client.mjs';
import {
  decodeBrowserKernelRequestFrame, encodeBrowserKernelRequestFrame,
  decodeBrowserKernelResponseFrame, encodeBrowserKernelResponseFrame,
} from './browser-kernel-protocol.mjs';
import { admitR3NativeReadbackCapture } from './no-auth-read-r3-capture-admission.mjs';
import { projectR3NativeControlCorrespondence } from './no-auth-read-r3-control-correspondence.mjs';
import { BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS } from './browser-kernel-firecracker-r3-loopback-bootstrap.mjs';
import {
  BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
  BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
} from './browser-kernel-worker-bootstrap-envelope.mjs';

const OWNER_HANDLES = new WeakMap();
const R3_RESOURCE_WITNESSES = new WeakMap();
const PLATFORM_NOW = Date.now.bind(Date);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class BrowserKernelPrivateInstalledNativeFoundationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledNativeFoundationError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateInstalledNativeFoundationError(code, message);
}

// Only the private installed runtime below registers these identity-only
// handles. A copied binding is data, never a substitute for the current owner.
// This is resource correspondence, NOT application-effect admission.
export function readBrowserKernelPrivateR3ReadResourceWitness(witness) {
  const retained = R3_RESOURCE_WITNESSES.get(witness);
  if (arguments.length !== 1 || retained === undefined) {
    fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource witness requires its exact source handle');
  }
  return retained.read();
}

function ownerHandle(value, field) {
  if (!value || typeof value !== 'object') {
    fail(
      'browser_kernel_private_installed_native_foundation_invalid',
      `${field} does not expose a private cleanup owner`,
    );
  }
  const retained = OWNER_HANDLES.get(value);
  if (retained !== undefined) return retained;
  const captured = snapshotBrowserKernelResourceRecord(value, {
    methods: ['destroy'],
  }, {
    fail,
    code: 'browser_kernel_private_installed_native_foundation_invalid',
    field,
  });
  const handle = Object.freeze({ destroy: captured.destroy });
  OWNER_HANDLES.set(value, handle);
  return handle;
}

function createFoundationOwner(handles) {
  const retained = [...new Set(handles.filter(Boolean).map((value, index) => (
    ownerHandle(value, `native foundation owner ${index}`)
  )))];
  const completed = new Set();
  let flight = null;
  const owner = Object.freeze({
    destroy() {
      if (flight !== null) return flight;
      flight = (async () => {
        let firstError = null;
        // The outer join owns its proxy and ephemeral CA. Close it before the
        // containment observer asserts that no native lifecycle remains.
        for (const handle of retained) {
          if (completed.has(handle)) continue;
          try {
            await handle.destroy();
            completed.add(handle);
          } catch (error) {
            firstError ??= error;
          }
        }
        if (firstError !== null) throw firstError;
      })().catch(error => {
        // Preserve successful closes while allowing only the failed owner
        // actions to be retried by the product runtime's recovery path.
        flight = null;
        throw error;
      });
      return flight;
    },
  });
  return owner;
}

function installedPlanExpectationSha256(planSource, r3) {
  if (!planSource || typeof planSource !== 'object' || !planSource.expectation) {
    fail(
      'browser_kernel_private_installed_native_foundation_invalid',
      'installed plan source has no fixed expectation',
    );
  }
  return createHash('sha256').update(
    `${r3 ? 'APC-BROWSER-KERNEL-R3-INSTALLED-PLAN-EXPECTATION-V1'
      : 'APC-BROWSER-KERNEL-INSTALLED-PLAN-EXPECTATION-V1'}\0${canonicalJson({
      installedPlanConfiguration: r3 ? BROWSER_KERNEL_FIRECRACKER_R3_PINNED_PLAN
        : BROWSER_KERNEL_FIRECRACKER_INSTALLED_PLAN_CONFIGURATION,
      planExpectation: planSource.expectation,
    })}`,
  ).digest('hex');
}

// Private assembly, never a caller-configurable runtime/authority factory.
// It reuses the existing three reverse protocols and the existing transition
// authority; only the exact R3 lifecycle supplies their bindings and read gate.
function createR3RuntimeStart(lifecycle, outerSource, allocator, destroyFoundation, lifecycleCleanup, r3Outer) {
  let started = false;
  let closing = false;
  let opening = null;
  let cleanup = null;
  let client = null;
  const controlExchanges = [];
  let sentRequestCount = 0;
  let activationFlight = null;
  let activationAttemptStarted = false;
  let activationUsed = false;
  let resourceWitness = null;
  const revokeResourceWitness = () => {
    if (resourceWitness !== null) resourceWitness.revoked = true;
  };
  const retireActivation = (flight, succeeded) => {
    if (flight === null || flight.retired) return;
    flight.retired = true;
    r3Outer.finishFence(flight.handle, succeeded);
  };
  let target = null;
  let transition = null;
  let teardownAttempted = false;
  let guestCleanupAttempted = false;
  const current = () => {
    if (closing) fail('browser_kernel_private_r3_runtime_closed', 'R3 runtime is closing');
    return lifecycle.bootstrapContext();
  };
  const cleanupOwner = Object.freeze({
    destroy() {
      if (cleanup !== null) return cleanup;
      closing = true;
      revokeResourceWitness();
      try { retireActivation(activationFlight, false); } catch {}
      controlExchanges.length = 0;
      lifecycleCleanup.destroy();
      cleanup = (async () => {
        // Await the one in-flight allocation before deciding what must close.
        // Its public rejection handler is outside this raw opening promise.
        if (opening !== null) { try { await opening; } catch {} }
        if (!guestCleanupAttempted && client !== null) {
          guestCleanupAttempted = true;
          try { await client.closeContext(); } catch {}
          try { await client.destroy(); } catch {}
        }
        transition?.destroy();
        if (target !== null && !teardownAttempted) {
          teardownAttempted = true;
          await target.teardown({ deadlineAtMs: PLATFORM_NOW() + 5_000 });
        }
        // The allocator owns late outcomes and failed native cleanup. A later
        // retry drains those handles, never repeats physical target teardown.
        if (typeof allocator.drainFailedLaunches === 'function') {
          await allocator.drainFailedLaunches({ deadlineAtMs: PLATFORM_NOW() + 5_000 });
        }
      })().catch(error => { cleanup = null; throw error; });
      return cleanup;
    },
  });
  const openRuntime = function () {
    if (arguments.length !== 0 || started || closing) {
      fail('browser_kernel_private_r3_runtime_replayed', 'R3 runtime startup is zero-input and one-use');
    }
    started = true;
    opening = (async () => {
      const context = current();
      const startup = lifecycle.workerStartup();
      transition = createBrowserKernelInstalledTransitionAuthority({ r3LifecycleOwner: lifecycle });
      const grant = context.launchGrant;
      const outer = await outerSource.prepare(Object.freeze({
        schema: 'apc-browser-kernel-installed-outer-request.v1',
        bindingSha256: sha256('APC-BROWSER-KERNEL-R3-OUTER-BINDING-V1\0' + canonicalJson({
          nativeReservationSha256: context.nativeReservationSha256,
          goalBindingSha256: context.goalBindingSha256,
        })),
        leaseId: grant.leaseId, flowId: grant.slotId,
        targetOrigin: BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN,
        initialNavigationTargetUrlSha256: sha256(startup.navigation.url),
        allowedOrigins: Object.freeze([BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN]),
        allowedOriginGraphSha256: startup.bind.authority.allowedOriginGraphSha256,
        policySha256: startup.bind.authority.policySha256,
        componentSetSha256: grant.componentSetSha256,
        imageSha256: grant.imageSha256, capabilityProfileSha256: grant.capabilityProfileSha256,
        environmentProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
        transitionAuthority: Object.freeze({ authorizeTransition(candidate) {
          current(); return transition.authorizeTransition(candidate);
        } }),
        issuedAtMs: PLATFORM_NOW(), expiresAtMs: context.expiresAtMs,
        privateValuesIncluded: false, browserAuthority: false,
      }));
      current();
      const runtime = outer.witnessLedger.runtimePort();
      let atomic = null;
      const proxy = new BrowserKernelProxyChannelServer({ leaseId: grant.leaseId,
        clock: PLATFORM_NOW, runtimePort: Object.freeze({
          beginAtomic(input) {
            current();
            if (activationFlight === null || activationFlight.retired
              || input.attemptId !== activationFlight.request.payload.attemptId
              || input.permitSha256 !== activationFlight.request.payload.actionPermitSha256
              || input.dispatchClass !== 'nonsecret') {
              fail('browser_kernel_private_r3_proxy_detached', 'R3 proxy read has no current outgoing activation');
            }
            lifecycle.assertProxyRead(input);
            if (atomic !== null) fail('browser_kernel_private_r3_proxy_replayed', 'R3 proxy read was already armed');
            atomic = Object.freeze({ ...input });
            return runtime.beginAtomic(input);
          },
          checkpointAtomic(input) {
            if (atomic === null || input.attemptId !== atomic.attemptId) {
              fail('browser_kernel_private_r3_proxy_detached', 'R3 proxy read is detached');
            }
            return runtime.checkpointAtomic(input);
          },
          finishAtomic(input) {
            if (atomic === null || input.attemptId !== atomic.attemptId) {
              fail('browser_kernel_private_r3_proxy_detached', 'R3 proxy read is detached');
            }
            return runtime.finishAtomic(input);
          },
          snapshot() { current(); return runtime.snapshot(); },
        }) });
      let navigationUsed = false;
      const policy = new BrowserKernelPolicyChannelServer({ leaseId: grant.leaseId,
        allowLoopbackHttp: true, clock: PLATFORM_NOW, decide(request) {
          try {
            current();
            if (new URL(request.url).origin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN
              || request.deadlineAtMs > context.expiresAtMs) return null;
            if (request.operation === 'classify') return 'application_origin_candidate';
            if (navigationUsed || request.url !== startup.navigation.url
              || request.permitSha256 !== startup.navigation.navigationPermitSha256) return null;
            navigationUsed = true;
            return 'allow_navigation';
          } catch { return null; }
        } });
      const containment = new BrowserKernelContainmentChannelServer({ leaseId: grant.leaseId,
        clock: PLATFORM_NOW, port: Object.freeze({
          verifyPrelaunch(input) { current(); return outer.containmentPort.verifyPrelaunch(input); },
          verifyPostlaunch(input) { current(); return outer.containmentPort.verifyPostlaunch(input); },
          // Cleanup remains callable after source goal/journal expiry. Its
          // existing native verifier still owns the physical evidence check.
          verifyGuestTeardown(input) { return outer.containmentPort.verifyGuestTeardown(input); },
        }) });
      target = await allocator.allocate({ launchGrant: grant, handlers: Object.freeze({
        policy: frame => policy.handleFrame(frame), proxy: frame => proxy.handleFrame(frame),
        containment: frame => containment.handleFrame(frame),
      }) });
      current();
      // Capture actual admitted native lineage before creating the worker
      // client. Do not synthesize the legacy host/package/adapter pin profile.
      const runtimeProvenance = lifecycle.readRuntimeProvenance();
      const readRuntimeProvenance = function () {
        if (arguments.length !== 0) {
          fail('browser_kernel_private_r3_runtime_provenance_detached', 'R3 runtime provenance is zero-input');
        }
        current();
        const currentProvenance = lifecycle.readRuntimeProvenance();
        if (canonicalJson(currentProvenance) !== canonicalJson(runtimeProvenance)) {
          fail('browser_kernel_private_r3_runtime_provenance_detached', 'R3 runtime provenance changed after allocation');
        }
        return runtimeProvenance;
      };
      client = new BrowserKernelPrivateClient({
        expectedComponents: BROWSER_KERNEL_FIRECRACKER_R3_WORKER_COMPONENTS,
        exchange: frame => {
          let counted = false;
          let ownFlight = null;
          const countSend = () => {
            if (!counted) { counted = true; sentRequestCount += 1; revokeResourceWitness(); }
          };
          try {
            // Decode an owned request and forward its fresh encoding. No
            // caller buffer can change the target after the restriction arms.
            const request = decodeBrowserKernelRequestFrame(frame);
            const cleanupOperation = ['context.close', 'worker.destroy'].includes(request.operation);
            if (!cleanupOperation) current();
            if (activationFlight !== null) {
              retireActivation(activationFlight, false);
              if (!cleanupOperation) {
                fail('browser_kernel_private_r3_correspondence_detached', 'R3 activation overlaps another command');
              }
            }
            if (request.operation === 'control.activate') {
              if (activationAttemptStarted) fail('browser_kernel_private_r3_correspondence_detached', 'R3 activation was already attempted');
              // A failed automatic preparation is still an attempted action.
              // Keep this sentry separate from post-preparation consumption so
              // its own source reader can qualify the pre-action state once.
              activationAttemptStarted = true;
              const exchanges = readControlExchanges();
              const native = readNativeControlCandidate();
              const observation = exchanges[2].response.result.observation;
              const resolved = exchanges[0].response.result.candidate;
              if (request.sequence !== sentRequestCount || request.leaseId !== grant.leaseId
                || canonicalJson(request.authority) !== canonicalJson(startup.bind.authority)
                || request.deadlineAtMs <= PLATFORM_NOW() || request.deadlineAtMs > context.expiresAtMs
                || request.payload.activationKind !== 'follow_read' || request.payload.dispatchClass !== 'nonsecret'
                || request.payload.observationId !== observation.observationId
                || request.payload.controlHandle !== observation.controls[0].handle || resolved.method !== 'GET') {
                fail('browser_kernel_private_r3_correspondence_detached', 'R3 activation differs from its current retained control');
              }
              const correspondence = native.correspondence;
              // Every outgoing activation acquires and rereads the original
              // source witness. Earlier semantic preparation is optional;
              // resource qualification at the enforcing fence is not. No
              // caller commitment, generic effect claim, or permit is minted.
              prepareReadResourceWitnessInternal();
              const preActionResourceBinding = resourceWitness.read();
              if (preActionResourceBinding.correspondenceSha256 !== correspondence.correspondenceSha256
                || preActionResourceBinding.contextGraphSha256 !== correspondence.contextGraphSha256
                || preActionResourceBinding.candidateId !== correspondence.contextGraph.targets[0].candidateId
                || preActionResourceBinding.preCaptureSha256 !== correspondence.preCaptureSha256
                || preActionResourceBinding.runtimeBindingSha256 !== correspondence.runtimeBindingSha256
                || preActionResourceBinding.sessionNonceSha256 !== correspondence.sessionNonceSha256
                || preActionResourceBinding.goalContractDigest !== correspondence.goalContractDigest
                || preActionResourceBinding.targetUrlSha256 !== sha256(resolved.targetUrl)) {
                fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 activation resource differs from its retained control');
              }
              activationUsed = true;
              const handle = r3Outer.armFence(Object.freeze({
                schema: 'apc-no-auth-read-r3-exact-resource-fence.v1', activationRequest: request,
                preActionResourceBinding,
                targetUrl: resolved.targetUrl, correspondenceSha256: correspondence.correspondenceSha256,
                preCaptureSha256: correspondence.preCaptureSha256,
                runtimeBindingSha256: correspondence.runtimeBindingSha256,
                sessionNonceSha256: correspondence.sessionNonceSha256,
                goalContractDigest: correspondence.goalContractDigest,
                expiresAtMs: Math.min(request.deadlineAtMs, correspondence.expiresAtMs,
                  context.expiresAtMs, preActionResourceBinding.expiresAtMs),
                candidateOnly: true, grantsAuthority: false, browserAuthority: false,
              }));
              ownFlight = { handle, request, retired: false };
              activationFlight = ownFlight;
            }
            countSend();
            const result = target.exchangeWorker(encodeBrowserKernelRequestFrame(request));
            if (ownFlight === null) return result;
            return Promise.resolve(result).then(responseFrame => {
              if (ownFlight.retired || closing) {
                fail('browser_kernel_private_r3_correspondence_detached', 'R3 activation response arrived after its fence retired');
              }
              current();
              const response = decodeBrowserKernelResponseFrame(responseFrame, { request });
              retireActivation(ownFlight, response.status === 'ok'
                && response.result.outcome === 'dispatched' && response.result.dispatchCountDelta === 1);
              return encodeBrowserKernelResponseFrame(response, { request });
            }).catch(error => {
              try { retireActivation(ownFlight, false); } catch {}
              throw error;
            }).finally(() => {
              if (activationFlight === ownFlight) activationFlight = null;
            });
          } catch (error) {
            // Even a malformed/preparation-refused send invalidates the old
            // four-exchange head. Never retry by republishing its candidate.
            countSend();
            try { retireActivation(ownFlight ?? activationFlight, false); } catch {}
            if (ownFlight !== null && activationFlight === ownFlight) activationFlight = null;
            throw error;
          }
        }, clock: PLATFORM_NOW,
        executionDeadlineAtMs: context.expiresAtMs,
        onValidatedExchange(exchange) {
          // Retain only the last four request-bound results, not an open-ended
          // trace. A new or failed command cannot leave an old head usable.
          if (!closing) {
            controlExchanges.push(snapshotBrowserKernelPlainData(exchange, {
              fail, code: 'browser_kernel_private_r3_correspondence_detached', field: 'R3 retained exchange',
            }));
            if (controlExchanges.length > 4) controlExchanges.shift();
          }
          return true;
        },
      });
      await client.attest(); current();
      await client.bind(startup.bind); current();
      await client.openContext({
        environmentProfileSha256: BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256,
      }); current();
      await client.navigate(startup.navigation); current();
      const readControlExchanges = function () {
        if (arguments.length !== 0) {
          fail('browser_kernel_private_r3_correspondence_detached', 'R3 exchange readout is zero-input');
        }
        current();
        const operations = ['state.resolve', 'state.readback', 'state.revalidate', 'state.readback'];
        if (controlExchanges.length !== 4
          || controlExchanges.at(-1).request.sequence !== sentRequestCount - 1
          || controlExchanges.some((exchange, index) => exchange.request.operation !== operations[index]
            || exchange.response.status !== 'ok' || exchange.request.leaseId !== grant.leaseId
            || exchange.request.deadlineAtMs <= PLATFORM_NOW()
            || exchange.request.deadlineAtMs > context.expiresAtMs
            || index > 0 && exchange.request.sequence !== controlExchanges[index - 1].request.sequence + 1
            || canonicalJson(exchange.request.authority) !== canonicalJson(startup.bind.authority))) {
          fail('browser_kernel_private_r3_correspondence_detached', 'R3 readout lacks the current retained client exchanges');
        }
        // Source-client retention is separate from native runtime provenance.
        // Neither readout alone is a journal/action permit.
        return Object.freeze([...controlExchanges]);
      };
      const readNativeControlCandidate = function () {
        if (arguments.length !== 0) {
          fail('browser_kernel_private_r3_correspondence_detached', 'R3 native candidate readout is zero-input');
        }
        const exchanges = readControlExchanges();
        const provenance = readRuntimeProvenance();
        // The channel has already bound this complete goal to the source
        // journal. The candidate validator independently checks its digest
        // against the retained native provenance; no caller goal/pins/history.
        const goalContract = exchanges[1].request.payload.goalContract;
        const options = { runtimeProvenance: provenance, goalContract, nowMs: PLATFORM_NOW() };
        const root = admitR3NativeReadbackCapture(exchanges[1], {
          ...options, captureClass: 'state_observation',
        });
        const pre = admitR3NativeReadbackCapture(exchanges[3], {
          ...options, captureClass: 'pre_dispatch_revalidation', previousCaptureAdmission: root,
        });
        const captureChain = Object.freeze([root, pre]);
        const correspondence = projectR3NativeControlCorrespondence(exchanges, { ...options, captureChain });
        readRuntimeProvenance();
        if (correspondence.expiresAtMs <= PLATFORM_NOW()) {
          fail('browser_kernel_private_r3_correspondence_detached', 'R3 native candidate expired during projection');
        }
        return Object.freeze({
          schema: 'apc-no-auth-read-r3-native-control-candidate.v1',
          runtimeProvenance: provenance, captureChain, correspondence,
          candidateOnly: true, grantsAuthority: false, browserAuthority: false,
        });
      };
      const readR3TargetEvidence = function () {
        if (arguments.length !== 0) {
          fail('browser_kernel_private_r3_correspondence_detached', 'R3 target readout is zero-input');
        }
        current();
        const evidence = r3Outer.readTargetEvidence();
        current();
        return evidence;
      };
      const prepareReadResourceWitnessInternal = function () {
        if (arguments.length !== 0) {
          fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource preparation is zero-input');
        }
        if (resourceWitness !== null) {
          resourceWitness.read();
          return resourceWitness.handle;
        }
        const readSources = () => {
          current();
          if (activationUsed || activationFlight !== null) {
            fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource witness is pre-action only');
          }
          const native = readNativeControlCandidate();
          const exchanges = readControlExchanges();
          const resolved = exchanges[0].response.result.candidate;
          const targetCandidate = native.correspondence.contextGraph.targets[0];
          const trial = exchanges[2].response.result.revalidation.actionabilityWitness;
          if (resolved.method !== 'GET' || targetCandidate.occlusion !== 'clear' || trial === undefined) {
            fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource preparation requires its current exact-node trial');
          }
          const resource = snapshotBrowserKernelPlainData(r3Outer.readResource(resolved.targetUrl), {
            fail, code: 'browser_kernel_private_r3_resource_witness_invalid', field: 'R3 owned resource readout',
          });
          const domain = resource.domain;
          const root = resource.initialResource;
          const item = resource.resource;
          if (resource.schema !== 'apc-no-auth-read-r3-owned-outer-resource.v1'
            || resource.candidateOnly !== true || resource.grantsAuthority !== false || resource.browserAuthority !== false
            || domain?.responseDomainClass !== 'immutable_asset_table'
            || domain.origin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN
            || item?.targetInstanceId !== domain.targetInstanceId || item?.assetManifestSha256 !== domain.assetManifestSha256
            || item.origin !== domain.origin || item.resourceUrlSha256 !== sha256(resolved.targetUrl)
            || root?.leaseId !== grant.leaseId || root.sequence !== 0 || root.method !== 'GET'
            || root.resource?.resourceUrlSha256 !== sha256(startup.navigation.url)
            || root.resource.targetInstanceId !== domain.targetInstanceId
            || root.resource.assetManifestSha256 !== domain.assetManifestSha256) {
            fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource is detached from its native control and initial response');
          }
          readRuntimeProvenance();
          current();
          if (native.correspondence.expiresAtMs <= PLATFORM_NOW()) {
            fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource correspondence expired during preparation');
          }
          return { native, resource };
        };
        const sources = readSources();
        const correspondence = sources.native.correspondence;
        const sourceSha256 = sha256(canonicalJson(sources));
        const sequence = sentRequestCount;
        const core = {
          schema: 'apc-no-auth-read-r3-pre-action-resource-binding.v1',
          sourceSha256, leaseId: grant.leaseId,
          correspondenceSha256: correspondence.correspondenceSha256,
          contextGraphSha256: correspondence.contextGraphSha256,
          candidateId: correspondence.contextGraph.targets[0].candidateId,
          preCaptureSha256: correspondence.preCaptureSha256,
          runtimeBindingSha256: correspondence.runtimeBindingSha256,
          sessionNonceSha256: correspondence.sessionNonceSha256,
          goalContractDigest: correspondence.goalContractDigest,
          targetInstanceId: sources.resource.domain.targetInstanceId,
          assetManifestSha256: sources.resource.domain.assetManifestSha256,
          targetUrlSha256: sources.resource.resource.resourceUrlSha256,
          representationSha256: sources.resource.resource.representationSha256,
          initialReceiptSha256: sources.resource.initialResource.receiptHmacSha256,
          issuedAtMs: PLATFORM_NOW(),
          expiresAtMs: Math.min(correspondence.expiresAtMs, context.expiresAtMs),
          browserLocalEffects: 'unknown', effectClassification: 'unclassified',
          candidateOnly: true, grantsAuthority: false, browserAuthority: false,
        };
        const binding = Object.freeze({ ...core, resourceWitnessSha256: sha256(
          'APC-NO-AUTH-READ-R3-PRE-ACTION-RESOURCE-BINDING-V1\0' + canonicalJson(core)),
        });
        const retained = { handle: Object.freeze({ schema: 'apc-no-auth-read-r3-private-resource-witness.v1' }),
          revoked: false, lastReadAtMs: binding.issuedAtMs, read() {
            try {
              const before = PLATFORM_NOW();
              if (retained.revoked || sentRequestCount !== sequence || before < retained.lastReadAtMs
                || before >= binding.expiresAtMs
                || sha256(canonicalJson(readSources())) !== sourceSha256) {
                fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource witness is stale, revoked, or consumed');
              }
              const after = PLATFORM_NOW();
              if (after < before || after >= binding.expiresAtMs) {
                fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 resource witness clock changed during read');
              }
              retained.lastReadAtMs = after;
              return binding;
            } catch (error) { retained.revoked = true; throw error; }
          },
        };
        resourceWitness = retained;
        R3_RESOURCE_WITNESSES.set(retained.handle, retained);
        return retained.handle;
      };
      const prepareReadResourceWitness = function () {
        if (arguments.length !== 0 || activationAttemptStarted) {
          fail('browser_kernel_private_r3_resource_witness_invalid', 'R3 public resource preparation is zero-input and before any activation attempt');
        }
        return prepareReadResourceWitnessInternal();
      };
      return Object.freeze({ client, bootstrapContext: context, witnessLedger: outer.witnessLedger,
        readControlExchanges, readRuntimeProvenance, readNativeControlCandidate, readR3TargetEvidence,
        prepareReadResourceWitness });
    })();
    return opening.then(value => { opening = null; return value; }, async error => {
      opening = null;
      try { await destroyFoundation(); } catch (cleanupCause) {
        const pending = new BrowserKernelPrivateInstalledNativeFoundationError(
          'browser_kernel_private_r3_runtime_cleanup_pending', 'R3 startup cleanup remains incomplete');
        pending.cause = error; pending.cleanupCause = cleanupCause;
        throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending,
          Object.freeze({ destroy: destroyFoundation }));
      }
      throw error;
    });
  };
  return Object.freeze({ openRuntime, owner: cleanupOwner });
}

/**
 * Fixed private assembly for the installed native target.  This is not an
 * approval or custody factory: callers reach it only after the product root
 * has admitted a flow, and the returned allocator still receives that flow's
 * one-use authorization through the prepared outer infrastructure.
 */
export async function createBrowserKernelPrivateInstalledNativeFoundation(...arguments_) {
  if (arguments_.length !== 0) {
    fail(
      'browser_kernel_private_installed_native_foundation_invalid',
      'installed native foundation accepts no caller configuration',
    );
  }
  return createFixedFoundation(null);
}

/** Private R3 root: the only input is the existing live source journal API.
 * No target, artifact, flow policy, clock, callback, or native port is supplied
 * by the caller. Construction does run installed host admission; do not invoke
 * outside its explicit native-host gate (tests must mock those dependencies).
 */
export async function createBrowserKernelPrivateInstalledR3NativeFoundation(journalApi) {
  if (arguments.length !== 1) {
    fail('browser_kernel_private_installed_native_foundation_invalid',
      'installed R3 foundation requires exactly its source journal API');
  }
  const lifecycle = createBrowserKernelFirecrackerR3LifecycleOwner(journalApi);
  return createFixedFoundation(lifecycle);
}

// Flavor selection is private and reached only through the two fixed wrappers.
async function createFixedFoundation(r3LifecycleOwner) {
  const r3 = r3LifecycleOwner !== null;
  let lifecycleRevoked = false;
  const lifecycleCleanup = r3 ? Object.freeze({ destroy() {
    if (!lifecycleRevoked) { lifecycleRevoked = true; r3LifecycleOwner.revoke(); }
  } }) : null;
  let containment = null;
  let outer = null;
  let owner = null;
  try {
    const planSource = r3 ? createInstalledBrowserKernelFirecrackerR3PlanSource()
      : createInstalledBrowserKernelFirecrackerPlanSource();
    const trustedArtifactSource = r3 ? createInstalledBrowserKernelFirecrackerR3TrustedArtifactSource()
      : createInstalledBrowserKernelFirecrackerTrustedArtifactSource();
    if (r3 && (!isInstalledBrowserKernelFirecrackerR3PlanSource(planSource)
      || !isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource(trustedArtifactSource))) {
      fail('browser_kernel_private_installed_native_foundation_invalid',
        'fixed R3 foundation source flavor is detached');
    }
    const hostPreflightSource = createInstalledBrowserKernelFirecrackerHostPreflightSource();
    const planExpectationSha256 = installedPlanExpectationSha256(planSource, r3);
    const hostAdmission = await hostPreflightSource.admitHost(Object.freeze({
      schema: 'apc-browser-kernel-firecracker-host-admission-request.v1',
      planExpectationSha256,
      browserAuthority: false,
    }));

    containment = (r3 ? createBrowserKernelFirecrackerR3InstalledContainmentCoordinator
      : createBrowserKernelFirecrackerInstalledContainmentCoordinator)({
      planSource,
      hostPreflightSource,
      trustedArtifactSource,
    });
    owner = createFoundationOwner([lifecycleCleanup, containment.owner]);
    if (containment.bindHostAdmission(Object.freeze({
      schema: 'apc-browser-kernel-firecracker-containment-host-binding.v1',
      hostAdmission,
      planExpectationSha256,
      browserAuthority: false,
    })) !== true) {
      fail(
        'browser_kernel_private_installed_native_foundation_admission_unproved',
        'installed containment refused the fresh host admission',
      );
    }

    outer = await (r3 ? createBrowserKernelFirecrackerR3InstalledOuterInfrastructureCoordinator
      : createBrowserKernelInstalledOuterInfrastructureCoordinator)({
      containmentBindingSource: containment.containmentBindingSource,
    });
    owner = createFoundationOwner([lifecycleCleanup, outer.owner, containment.owner]);
    const teardownAttester = (r3 ? createBrowserKernelFirecrackerR3InstalledOuterTeardownAttester
      : createInstalledBrowserKernelFirecrackerOuterTeardownAttester)({
      planSource,
      lifecycleObserver: containment.lifecycleObserver,
    });
    const nativeHostPorts = outer.nativeHostPorts;
    const targetAllocator = createBrowserKernelFirecrackerProductTarget({
      planSource,
      authorizeLaunch: nativeHostPorts.authorizeLaunch,
      hostPreflightSource,
      hostAdmission,
      planExpectationSha256,
      workerBootstrapSource: nativeHostPorts.workerBootstrapSource,
      trustedArtifactSource,
      createProxyBridge: nativeHostPorts.createProxyBridge,
      verifyPrelaunch: nativeHostPorts.verifyPrelaunch,
      prepareOuterTeardown: teardownAttester.prepare,
      attestTeardown: teardownAttester.attestTeardown,
      containmentLaunchAdmissionPort: containment.launchAdmissionPort,
      spawn: r3 ? createInstalledBrowserKernelFirecrackerR3JailerSpawn()
        : createInstalledBrowserKernelFirecrackerJailerSpawn(),
      ...(r3 ? { r3LifecycleOwner } : {}),
    });
    let runtimeStart = null;
    if (r3) {
      runtimeStart = createR3RuntimeStart(r3LifecycleOwner, outer.outerInfrastructureSource,
        targetAllocator, () => owner.destroy(), lifecycleCleanup, Object.freeze({
          readTargetEvidence: () => outer.readR3TargetEvidence(),
          readResource: url => outer.readR3TargetResource(url),
          armFence: value => outer.armR3ExactResourceFence(value),
          finishFence: (handle, succeeded) => outer.finishR3ExactResourceFence(handle, succeeded),
        }));
      owner = createFoundationOwner([runtimeStart.owner, owner]);
    }
    return Object.freeze({
      targetAllocator,
      outerInfrastructureSource: outer.outerInfrastructureSource,
      owner,
      planExpectationSha256,
      ...(r3 ? { r3LifecycleOwner, openRuntime: runtimeStart.openRuntime } : {}),
    });
  } catch (error) {
    const nestedOwner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    // A failed outer coordinator can have retained a not-yet-returned owner
    // on its error. Merge it with the already-created containment owner rather
    // than assuming the latter represents every startup resource.
    const recoveryOwner = lifecycleCleanup === null && owner === null && containment === null && outer === null
      && nestedOwner === null
      ? null
      : createFoundationOwner([lifecycleCleanup, outer?.owner, nestedOwner, containment?.owner]);
    if (recoveryOwner === null) throw error;
    try {
      await recoveryOwner.destroy();
    } catch (cleanupCause) {
      // The original error can already carry an outer coordinator recovery
      // owner. Retaining this composed owner on it would merge that same outer
      // owner twice and replay a successfully closed handle during retry.
      const pending = new BrowserKernelPrivateInstalledNativeFoundationError(
        'browser_kernel_private_installed_native_foundation_cleanup_pending',
        'installed native foundation startup cleanup remains incomplete',
      );
      pending.cause = error;
      pending.cleanupCause = cleanupCause;
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, recoveryOwner);
    }
    throw error;
  }
}
