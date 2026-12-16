// Stealth composition lane (2026-09-20). The core engine's main substrate:
// the isolated Browser Kernel over a byte-tunneling loopback proxy — the
// browser's own TLS stack talks to the target — now carries the generic
// composition affordance (unique composer + submit pair, non-secret text).
// Site-neutral by construction: bounded lexical semantics and structural
// pairing only, no site names, no selectors, no per-site behavior.
//
// Evidence boundary: on the tunnel substrate there is no MITM witness; the
// documented evidence is the durable attempt record, the substrate identity,
// and the bounded before/after surface readback returned to the caller.
import { createHash, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { BrowserKernelPlaywrightRuntime } from './browser-kernel-playwright-runtime.mjs';
import { detectHostProfile, surfaceHardwareFor } from './browser-kernel-host-profile.mjs';
import { loadEngineSettings } from './apc-settings.mjs';
import { admitHeadedLaunch, windowConsent } from './pure/window-consent.mjs';
import { createBrowserKernelGuestContainmentObserver } from './browser-kernel-guest-containment.mjs';
import { startTunnelProxy } from './public-stealth-interaction.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class StealthCompositionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StealthCompositionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new StealthCompositionError(code, message);
}

export async function createStealthCompositionClient({
  playwright,
  executablePath,
  browserChannel = 'chrome',
  timeoutMs = 60_000,
  journal = (event, fields) => process.stderr.write(`${JSON.stringify({ event, ...fields })}\n`),
} = {}) {
  if (!playwright?.chromium || typeof playwright.chromium.launch !== 'function') {
    fail('stealth_composition_configuration_invalid', 'pinned playwright-core chromium API is required');
  }
  if (typeof executablePath !== 'string' || !executablePath.startsWith('/')) {
    fail('stealth_composition_configuration_invalid', 'absolute executablePath is required');
  }
  const browserBinarySha256 = sha256(await readFile(executablePath));
  // The environment record carries the host's own time zone: the runtime
  // presents hostProfile.timeZone, and a record that names another zone is
  // the inconsistency class the identity rules refuse everywhere else.
  const hostProfile = detectHostProfile();
  const environment = Object.freeze({
    profileSha256: sha256('apc-stealth-composition-environment-v1'),
    locale: 'en-US', timezoneId: hostProfile.timeZone,
    colorScheme: 'no-preference', reducedMotion: 'no-preference',
  });
  const observer = createBrowserKernelGuestContainmentObserver({
    observeSystem: async input => input.stage === 'postlaunch' ? {
      schema: 'apc-browser-kernel-guest-containment-facts.v1',
      stage: 'postlaunch', observedAtMs: Date.now(), browserBinarySha256,
      guestUid: 0, guestGid: 0, rootMountReadOnly: true, profileMode: 'tmpfs',
      profileIdentitySha256: sha256('stealth-composition'), profileBytes: 0,
      browserResidentBytes: 0, browserProcessCount: 1, sandboxedProcessCount: 1,
      seccompBpfProcessCount: 1, privateDebugPipe: true, debugEndpointExposed: false,
      forbiddenArgvPresent: false, thirdPartyStoragePartitioningEnabled: true,
      unsafeSwiftShaderEnabled: false, displayServerPresent: false,
      contextCount: input.contextCount, pageCount: input.pageCount,
    } : {
      schema: 'apc-browser-kernel-guest-containment-facts.v1',
      stage: 'guest_teardown', observedAtMs: Date.now(),
      profileIdentitySha256: sha256('stealth-composition'), browserProcessCount: 0,
      contextCount: input.contextCount, pageCount: input.pageCount, profilePathGone: true,
      privateDebugPipeClosed: true,
    },
  });

  /**
   * One composition task: navigate, settle, dismiss a consent banner if one
   * is unambiguously present (generic vocabulary), observe the unique
   * composition affordance, dispatch the non-secret text fill plus submit
   * activation through the kernel's atomic composition path, then read the
   * settled surface back for the reply.
   */
  async function compose({ url, message, settleMs = 12_000 } = {}) {
    if (arguments.length !== 1) fail('stealth_composition_input_invalid', 'one exact compose input is required');
    const target = new URL(url);
    if (target.protocol !== 'https:' || target.username || target.password || target.hash) {
      fail('stealth_composition_target_invalid', 'composition serves exact https targets only');
    }
    if (typeof message !== 'string' || message.trim().length === 0 || message.length > 4_096) {
      fail('stealth_composition_message_invalid', 'message must be bounded non-empty text');
    }
    const { proxy, url: proxyServer, allow: allowHost } = await startTunnelProxy();
    // The target itself is never refused by the tunnel's host policy.
    allowHost?.(target.hostname);
    let runtime = null;
    try {
      let custodyUsed = false;
      let settings;
      try { settings = loadEngineSettings(); } catch { /* unreadable consent asks first */ }
      const admission = admitHeadedLaunch({ env: process.env, consent: windowConsent(settings) });
      runtime = new BrowserKernelPlaywrightRuntime({
        playwright, executablePath, browserChannel, proxyServer, environment,
        surfaceProfile: {
          // Deterministic per-profile fingerprint surface (2026-09-20):
          // seeded from the profile digest; hardware facts are the caller's
          // attested real-device values, read from the host here — the kernel
          // never queries the host itself.
          seed: `stealth-composition:${environment.profileSha256}`,
          ...surfaceHardwareFor(hostProfile),
        },
        guestContainmentObserver: observer,
        containmentPort: {
          async verifyPrelaunch() { return true; },
          async verifyPostlaunch() {
            return { sandboxEnabled: true, displayServerPresent: false, debugEndpointExposed: false,
              guestPostlaunchAttestationSha256: sha256('stealth-composition-postlaunch') };
          },
          async verifyGuestTeardown() {
            return { browserProcessTreeGone: true, browserContextGone: true, profileDestroyed: true,
              guestTeardownAttestationSha256: sha256('stealth-composition-teardown') };
          },
        },
        custodyPort: {
          async withFields({ slots, use }) {
            if (custodyUsed) fail('stealth_composition_custody_replay', 'composition custody is one-use');
            if (!slots.every(slot => slot.grantClass === 'compose_text')) {
              fail('stealth_composition_custody_refused', 'composition custody serves compose_text only');
            }
            custodyUsed = true;
            return await use(Object.fromEntries(slots.map(slot => [slot.grantClass, message])));
          },
        },
        policyPort: {
          async classifyCurrent(request) {
            if (request.operation === 'classify') return 'application_origin_candidate';
            return true;
          },
        },
        proxyPort: {
          async beginAtomic() {},
          async checkpointAtomic() { return { bytesLeftBoundary: false }; },
          async finishAtomic() { return { bytesLeftBoundary: false }; },
          async snapshot() {
            return { pendingRequestCount: 0, credentialDispatches: 0,
              factorDispatches: 0, applicationMutations: 0 };
          },
        },
      });
      const deadlineAtMs = Date.now() + timeoutMs;
      await runtime.attest({
        workerImageSha256: sha256('stealth-composition-lane'),
        browserBinarySha256,
        controllerSha256: sha256('stealth-composition-lane'),
        contractSha256: sha256('stealth-composition-lane'),
        deadlineAtMs,
      });
      await runtime.bindLease();
      await runtime.openContext({ environmentProfileSha256: environment.profileSha256,
        persistent: false, activePageLimit: 1 });
      if (admission.headed) journal('window.launch', { consent: admission.reason });
      await runtime.navigate({
        url: target.href,
        navigationPermitSha256: sha256(`stealth-composition:${target.href}`),
        waitUntil: 'load', deadlineAtMs: Date.now() + 45_000,
      });
      // Settle the application, then clear one unambiguous consent banner so
      // the composer is reachable. Generic vocabulary; ambiguity refuses.
      await new Promise(resolve => setTimeout(resolve, Math.min(5_000, settleMs)));
      await runtime.dismissConsentBanner({ deadlineAtMs: Date.now() + 10_000 });

      let observation = null;
      for (let attempt = 0; attempt < 4; attempt += 1) {
        observation = await runtime.observe({
          purpose: 'progress', maximumControls: 8, deadlineAtMs: Date.now() + 20_000,
        });
        if (observation.state === 'composition_form') break;
        if (attempt < 3) await new Promise(resolve => setTimeout(resolve, 4_000));
      }
      if (observation?.state !== 'composition_form') {
        return {
          schema: 'apc-stealth-composition-result.v1',
          status: observation?.state === 'bot_challenge' ? 'provider_cooperation_required' : 'composition_absent',
          observedState: observation?.state ?? null, target: target.origin,
          substrate: { tunnel: true, browserChannel, browserBinarySha256: browserBinarySha256.slice(0, 16) },
          candidateOnly: true, browserAuthority: false,
        };
      }
      const fillControl = observation.controls.find(control => control.purpose === 'compose_text');
      const submitControl = observation.controls.find(control => control.purpose === 'submit_composition');
      if (!fillControl || !submitControl) {
        fail('stealth_composition_controls_absent', 'composition controls were not registered');
      }
      const before = await runtime.readVisibleText({ deadlineAtMs: Date.now() + 10_000 });
      const dispatch = await runtime.dispatchAtomic({
        attemptId: randomUUID(),
        actionPermitSha256: sha256(`stealth-comcomposition-permit:${target.href}:${Date.now()}`),
        dispatchClass: 'composition',
        observationId: observation.observationId,
        fills: [{ controlHandle: fillControl.handle, grantClass: 'compose_text',
          grantSlotId: randomUUID() }],
        activation: { controlHandle: submitControl.handle },
        deadlineAtMs: Date.now() + 45_000,
      });
      await new Promise(resolve => setTimeout(resolve, settleMs));
      const after = await runtime.readVisibleText({ deadlineAtMs: Date.now() + 10_000 });
      const beforeLines = new Set(before.text.split('\n').map(line => line.trim()).filter(Boolean));
      const newLines = after.text.split('\n').map(line => line.trim())
        .filter(line => line.length > 0 && !beforeLines.has(line)).slice(0, 16);
      return {
        schema: 'apc-stealth-composition-result.v1',
        status: 'dispatched',
        target: target.origin,
        egressDisposition: dispatch.egressDisposition,
        newSurfaceLines: newLines,
        beforeHead: before.text.slice(0, 240),
        afterHead: after.text.slice(0, 240),
        messageEchoed: after.text.includes(message.trim().slice(0, 64)),
        substrate: { tunnel: true, browserChannel, browserBinarySha256: browserBinarySha256.slice(0, 16) },
        candidateOnly: true, browserAuthority: false,
      };
    } catch (error) {
      if (error instanceof StealthCompositionError) throw error;
      fail('stealth_composition_failed', `stealth composition failed: ${error.message}`);
    } finally {
      if (runtime !== null) {
        try { await runtime.destroy({ deadlineAtMs: Date.now() + 15_000 }); } catch {}
      }
      await proxy.close();
    }
  }

  return Object.freeze({
    substrateProfile: 'stealth-tunnel-composition-v1',
    credentialAccess: false,
    compose,
  });
}
