import { BrowserKernelContainmentChannelClient } from './browser-kernel-containment-channel.mjs';
import { BrowserKernelCustodyChannelClient } from './browser-kernel-custody-channel.mjs';
import { createBrowserKernelGuestContainmentObserver } from './browser-kernel-guest-containment.mjs';
import { BrowserKernelPlaywrightRuntime } from './browser-kernel-playwright-runtime.mjs';
import './browser-kernel-check-kind-clip.mjs'; // CAPTCHAKIND1112 K1.28: registers picture scorer
import { loadEngineSettings } from './apc-settings.mjs';
import { admitHeadedLaunch, windowConsent } from './pure/window-consent.mjs';
import { BrowserKernelPolicyChannelClient } from './browser-kernel-policy-channel.mjs';
import { BrowserKernelPrivateMultiplexStream } from './browser-kernel-private-multiplex.mjs';
import { BrowserKernelProxyChannelClient } from './browser-kernel-proxy-channel.mjs';
import { BrowserKernelSessionCustodyChannelClient } from './browser-kernel-session-custody-channel.mjs';
import { BrowserKernelWorker } from './browser-kernel-worker.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;

export class BrowserKernelWorkerEntrypointError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelWorkerEntrypointError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelWorkerEntrypointError(code, message);
}

/**
 * One target-process assembly for the private Browser Kernel.
 *
 * It creates exactly one worker, one Playwright runtime, and one duplex
 * transport. The only remotely handled channel is `worker`; custody, policy,
 * and proxy control are reverse calls to APC over the same connection.
 */
export class BrowserKernelWorkerEntrypoint {
  #transport;
  #worker;

  constructor({
    stream,
    components,
    playwright,
    executablePath,
    guardianLaunchIdentity = null,
    proxyServer,
    proxyTrustSpkiSha256Base64 = null,
    environment,
    leaseId,
    targetBindingSha256,
    planSha256,
    guestContainmentObserver = null,
    allowLoopbackHttp = false,
    allowedLoopbackOrigin = null,
    capabilityProfile = 'full',
    nativeReservationSha256 = null,
    clock = Date.now,
    transportTimeoutMs = 30_000,
    journal = (event, fields) => process.stderr.write(`${JSON.stringify({ event, ...fields })}\n`),
  } = {}) {
    if (typeof allowLoopbackHttp !== 'boolean'
      || !(allowedLoopbackOrigin === null || typeof allowedLoopbackOrigin === 'string')
      || allowedLoopbackOrigin !== null && allowLoopbackHttp !== true
      || !['full', 'no_auth_read_r3'].includes(capabilityProfile)
      || capabilityProfile === 'no_auth_read_r3'
        && !SHA256.test(nativeReservationSha256 ?? '')
      || capabilityProfile === 'full' && nativeReservationSha256 !== null
      || typeof clock !== 'function') {
      fail('browser_kernel_worker_entrypoint_configuration_invalid', 'entrypoint policy is invalid');
    }
    let worker;
    try {
      this.#transport = new BrowserKernelPrivateMultiplexStream({
        stream,
        handlers: { worker: frame => worker.handleFrame(frame) },
        timeoutMs: transportTimeoutMs,
      });
      const noAuthReadR3 = capabilityProfile === 'no_auth_read_r3';
      const custodyPort = noAuthReadR3 ? null : new BrowserKernelCustodyChannelClient({
        leaseId, exchange: this.#transport.exchangeFor('custody'), clock,
      });
      const policyPort = new BrowserKernelPolicyChannelClient({
        leaseId,
        exchange: this.#transport.exchangeFor('policy'),
        allowLoopbackHttp,
        allowedLoopbackOrigin,
        clock,
      });
      const proxyPort = new BrowserKernelProxyChannelClient({
        leaseId, exchange: this.#transport.exchangeFor('proxy'), clock,
      });
      const containmentPort = new BrowserKernelContainmentChannelClient({
        leaseId,
        targetBindingSha256,
        planSha256,
        components,
        exchange: this.#transport.exchangeFor('containment'),
        clock,
      });
      const sessionPort = noAuthReadR3 ? null : new BrowserKernelSessionCustodyChannelClient({
        exchange: this.#transport.exchangeFor('session'),
      });
      let settings;
      try { settings = loadEngineSettings(); } catch { /* unreadable consent asks first */ }
      const admission = admitHeadedLaunch({ env: process.env, consent: windowConsent(settings) });
      const runtime = new BrowserKernelPlaywrightRuntime({
        playwright,
        executablePath,
        guardianLaunchIdentity,
        proxyServer,
        proxyTrustSpkiSha256Base64,
        environment,
        guestContainmentObserver: guardianLaunchIdentity === null
          ? guestContainmentObserver ?? createBrowserKernelGuestContainmentObserver({ clock }) : null,
        containmentPort: guardianLaunchIdentity === null ? Object.freeze({
          verifyPrelaunch: input => containmentPort.verifyPrelaunch(input),
          verifyPostlaunch: input => containmentPort.verifyPostlaunch(input),
          verifyGuestTeardown: input => containmentPort.verifyGuestTeardown(input),
        }) : Object.freeze({
          verifyGuardianPrelaunch: input => containmentPort.verifyGuardianPrelaunch(input),
          observeGuardianPostlaunch: input => containmentPort.observeGuardianPostlaunch(input),
          verifyGuardianContextAdmission: input => containmentPort.verifyGuardianContextAdmission(input),
          observeGuardianTeardown: input => containmentPort.observeGuardianTeardown(input),
        }),
        custodyPort: custodyPort === null ? null : Object.freeze({
          withFields: input => custodyPort.withFields(input),
        }),
        policyPort: Object.freeze({
          classifyCurrent: input => policyPort.classifyCurrent(input),
        }),
        proxyPort: Object.freeze({
          beginAtomic: input => proxyPort.beginAtomic(input),
          checkpointAtomic: input => proxyPort.checkpointAtomic(input),
          finishAtomic: input => proxyPort.finishAtomic(input),
          snapshot: () => proxyPort.snapshot(),
        }),
        sessionPort: sessionPort === null ? null : Object.freeze({
          sealState: (input, permit) => sessionPort.sealState(input, permit),
          openState: (input, permit) => sessionPort.openState(input, permit),
        }),
        capabilityProfile,
        r3TargetOrigin: noAuthReadR3 ? allowedLoopbackOrigin : null,
        clock,
      });
      if (admission.headed) journal('window.admission', { phase: 'admitted', consent: admission.reason });
      worker = new BrowserKernelWorker({
        components, runtime, capabilityProfile, nativeReservationSha256, clock,
      });
      this.#worker = worker;
    } catch (error) {
      this.#transport?.close();
      throw error;
    }
  }

  get state() {
    return this.#worker.state;
  }

  emergencyDestroy(input) {
    return this.#worker.emergencyDestroy(input);
  }

  /** Normal shutdown is legal only after APC's worker.destroy completed. */
  close() {
    if (this.#worker.state !== 'destroyed') {
      fail(
        'browser_kernel_worker_entrypoint_teardown_unproved',
        'entrypoint transport cannot close before worker destruction',
      );
    }
    this.#transport.close();
  }
}

export function browserKernelWorkerEntrypointVersion() {
  return 'b3-browser-kernel-worker-entrypoint-v1';
}
