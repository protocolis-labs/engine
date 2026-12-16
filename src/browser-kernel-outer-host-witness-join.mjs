import {
  BrowserKernelMockttpOuterHost,
  browserKernelMockttpCarrierChallengePortMethods,
} from './browser-kernel-mockttp-outer-host.mjs';
import { BrowserKernelOuterNetworkBoundary } from './browser-kernel-outer-network-boundary.mjs';
import { BrowserKernelOuterNetworkController } from './browser-kernel-outer-network-controller.mjs';
import { isBrowserKernelPublicDnsResolver } from './browser-kernel-private-public-dns-resolver.mjs';
import {
  isBrowserKernelPrivateRuntimePolicyEnforcer,
} from './browser-kernel-private-runtime-policy.mjs';
import { BrowserKernelWitnessLedger } from './browser-kernel-witness-ledger.mjs';
import { isBrowserKernelPrivateNativeUpstreamExecutable } from './browser-kernel-private-native-upstream-executable.mjs';

const OUTER_CARRIER_EFFECT_PORTS = new WeakMap();
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;

export class BrowserKernelOuterHostWitnessJoinError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelOuterHostWitnessJoinError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelOuterHostWitnessJoinError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_outer_host_join_configuration_invalid', `${field} is required`);
  }
  return value;
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_outer_host_join_shape_invalid', `${field} has an invalid shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_outer_host_join_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

/**
 * One APC-owned composition of the forwarding host, permit/receipt boundary,
 * lifecycle controller, and witness ledger. The target gets only the proxy
 * URL and the ledger's atomic runtime port. It never receives the authority,
 * receipt, observer, settlement, or verification ports.
 */
export class BrowserKernelOuterHostWitnessJoin {
  #abortPromise = null;
  #attachInFlight = false;
  #boundary;
  #controller;
  #host;
  #ledger;
  #carrierEffectPort = null;
  #carrierEffectClosed = false;
  #closed = false;
  #closing = false;
  #detachInFlight = false;
  #detachTerminal = false;
  #attached = false;
  #leaseId;
  #lifecycleTail = Promise.resolve();
  #pendingTargetId = null;
  #publicDnsResolver;
  #runtimePolicyAbortListener = null;
  #runtimePolicyAssertCurrent = null;
  #runtimePolicySignal = null;
  #startInFlight = false;
  #started = false;
  #targetId = null;
  #witnessClosed = false;

  constructor({
    leaseId,
    allowedOrigins,
    initialNavigationTargetUrlSha256 = null,
    requireExactInitialNavigation = false,
    r3ApplicationTarget = null,
    hostIdentity,
    keys,
    attestations,
    resourceSnapshot,
    authorizeTransition,
    evidenceSink,
    verifyAttachment,
    verifyTeardown,
    diagnosticSink = () => true,
    publicDnsResolver = null,
    allowLoopbackTest = false,
    https = null,
    runtimePolicyEnforcer = null,
    nativeUpstreamExecutable = null,
    clock = Date.now,
  } = {}) {
    if (!keys || typeof keys !== 'object' || Array.isArray(keys)
      || Object.keys(keys).sort().join(',') !== [
        'commitmentKey', 'ledgerCommitmentKey', 'permitKey', 'receiptKey',
      ].sort().join(',')) {
      fail('browser_kernel_outer_host_join_configuration_invalid', 'join keys are invalid');
    }
    if (typeof requireExactInitialNavigation !== 'boolean') {
      fail(
        'browser_kernel_outer_host_join_configuration_invalid',
        'exact-initial-navigation requirement is invalid',
      );
    }
    if (runtimePolicyEnforcer !== null
      && !isBrowserKernelPrivateRuntimePolicyEnforcer(runtimePolicyEnforcer)) {
      fail(
        'browser_kernel_outer_host_join_configuration_invalid',
        'runtime policy owner is not privately branded',
      );
    }
    if (nativeUpstreamExecutable !== null
      && (!isBrowserKernelPrivateNativeUpstreamExecutable(nativeUpstreamExecutable)
        || runtimePolicyEnforcer === null)) {
      fail(
        'browser_kernel_outer_host_join_configuration_invalid',
        'native upstream requires a genuine private executable and runtime policy owner',
      );
    }
    this.#leaseId = identity(leaseId, 'leaseId');
    if (runtimePolicyEnforcer !== null) {
      // The branded owner is intentionally retained by identity for the host.
      // Capture only its branded liveness method for witness admission; the
      // join never owns or destroys the policy owner.
      this.#runtimePolicyAssertCurrent = runtimePolicyEnforcer.assertCurrent
        .bind(runtimePolicyEnforcer);
      this.#runtimePolicySignal = runtimePolicyEnforcer.signal;
    }
    const hasPublicOrigin = Array.isArray(allowedOrigins) && allowedOrigins.some(value => {
      try {
        const url = new URL(value);
        return !['127.0.0.1', '[::1]'].includes(url.hostname);
      } catch { return true; }
    });
    if (hasPublicOrigin && !isBrowserKernelPublicDnsResolver(publicDnsResolver)
      || !hasPublicOrigin && publicDnsResolver !== null
        && !isBrowserKernelPublicDnsResolver(publicDnsResolver)) {
      fail(
        'browser_kernel_outer_host_join_configuration_invalid',
        'public origins require the APC public DNS resolver boundary',
      );
    }
    this.#publicDnsResolver = publicDnsResolver;
    this.#host = new BrowserKernelMockttpOuterHost({
      allowedOrigins,
      initialNavigationTargetUrlSha256,
      requireExactInitialNavigation,
      r3ApplicationTarget,
      commitmentKey: keys.commitmentKey,
      receiptKey: keys.receiptKey,
      hostIdentity,
      https,
      allowLoopbackTest,
      resolveDestination: publicDnsResolver === null
        ? null : input => publicDnsResolver.resolveDestination(input),
      runtimePolicyEnforcer,
      nativeUpstreamExecutable,
      clock,
    });
    this.#boundary = new BrowserKernelOuterNetworkBoundary({
      leaseId,
      permitKey: keys.permitKey,
      receiptKey: keys.receiptKey,
      outerAttestationSha256: hostIdentity?.outerAttestationSha256,
      authorizeTransition: callable(authorizeTransition, 'authorizeTransition'),
      evidenceSink: callable(evidenceSink, 'evidenceSink'),
      allowLoopbackTest,
      clock,
    });
    const settlement = this.#host.settlementPort();
    callable(diagnosticSink, 'diagnosticSink');
    this.#ledger = new BrowserKernelWitnessLedger({
      leaseId,
      commitmentKey: keys.ledgerCommitmentKey,
      attestations,
      resourceSnapshot,
      verifyDocumentEvent: event => this.#boundary.verifyProjectedDocument(event),
      verifyEgressEvent: event => this.#boundary.verifyProjectedEgress(event),
      async settleAtomic(candidate) {
        try { return await settlement.settleAtomic(candidate); }
        catch (error) {
          diagnosticSink(Object.freeze({
            ...settlement.diagnoseAtomic(candidate),
            code: error?.code ?? 'unknown',
          }));
          throw error;
        }
      },
      verifyAtomicSettlementEvent: event => settlement.verifyAtomicSettlementEvent(event),
      readSessionEvidenceSource: input => this.#boundary
        .sessionEvidenceSourcePort().read(input),
      clock,
    });
    this.#controller = new BrowserKernelOuterNetworkController({
      boundary: this.#boundary,
      targetHostPort: this.#host.targetHostPort(),
      verifyAttachment: callable(verifyAttachment, 'verifyAttachment'),
      verifyTeardown: callable(verifyTeardown, 'verifyTeardown'),
      revokeJoinedAuthority: () => {
        this.#closing = true;
        this.#revokeWitnessAuthority();
        return true;
      },
    });
    if (this.#runtimePolicySignal !== null) {
      this.#assertRuntimePolicyLive();
      this.#runtimePolicyAbortListener = () => {
        // Policy closure revokes admission immediately, while preserving the
        // independently-attested detach path needed to release host resources.
        this.#closing = true;
        this.#revokeWitnessAuthority();
      };
      this.#runtimePolicySignal.addEventListener('abort', this.#runtimePolicyAbortListener, {
        once: true,
      });
    }
  }

  #serialize(operation) {
    const current = this.#lifecycleTail.then(operation);
    this.#lifecycleTail = current.then(() => undefined, () => undefined);
    return current;
  }

  #assertWitnessLive() {
    this.#assertRuntimePolicyLive();
    if (this.#closed || this.#closing || this.#witnessClosed) {
      fail(
        'browser_kernel_outer_host_join_lifecycle_invalid',
        'joined witness authority is closed',
      );
    }
  }

  #assertRuntimePolicyLive() {
    if (this.#runtimePolicyAssertCurrent === null) return;
    try {
      if (this.#runtimePolicyAssertCurrent() !== true) {
        fail(
          'browser_kernel_outer_host_join_lifecycle_invalid',
          'joined runtime policy authority is not current',
        );
      }
    } catch (error) {
      if (error instanceof BrowserKernelOuterHostWitnessJoinError) throw error;
      fail(
        'browser_kernel_outer_host_join_lifecycle_invalid',
        'joined runtime policy authority is not current',
      );
    }
  }

  #clearRuntimePolicyAbortListener() {
    if (this.#runtimePolicySignal !== null && this.#runtimePolicyAbortListener !== null) {
      this.#runtimePolicySignal.removeEventListener('abort', this.#runtimePolicyAbortListener);
    }
    this.#runtimePolicySignal = null;
    this.#runtimePolicyAbortListener = null;
  }

  #revokeWitnessAuthority() {
    if (this.#witnessClosed) return;
    this.#revokeCarrierEffectPort();
    this.#ledger.destroy();
    this.#witnessClosed = true;
  }

  async start() {
    this.#assertRuntimePolicyLive();
    if (this.#closed || this.#closing || this.#started || this.#startInFlight) {
      fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join is closed or already started');
    }
    this.#startInFlight = true;
    try {
      return await this.#serialize(async () => {
        this.#assertRuntimePolicyLive();
        if (this.#closed || this.#started) {
          fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join cannot be started');
        }
        const listener = await this.#host.start();
        this.#started = true;
        return listener;
      });
    } finally {
      this.#startInFlight = false;
    }
  }

  proxyUrl() {
    this.#assertWitnessLive();
    if (!this.#started) {
      fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join is not started');
    }
    return this.#host.proxyUrl();
  }

  observerController() {
    const controller = this.#controller.allocatorPort();
    return Object.freeze({
      attach: async input => {
        exact(input, ['targetId', 'leaseId', 'observerPort'], 'observer attachment request');
        identity(input.targetId, 'targetId');
        identity(input.leaseId, 'leaseId');
        exact(input.observerPort, ['recordEgress', 'recordDocument'], 'observerPort');
        callable(input.observerPort.recordEgress, 'observerPort.recordEgress');
        callable(input.observerPort.recordDocument, 'observerPort.recordDocument');
        this.#assertRuntimePolicyLive();
        if (input.leaseId !== this.#leaseId || this.#closed || this.#closing
          || this.#witnessClosed || this.#attached || this.#attachInFlight
          || !this.#started && !this.#startInFlight) {
          fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join attachment is unavailable');
        }
        this.#attachInFlight = true;
        this.#pendingTargetId = input.targetId;
        try {
          return await this.#serialize(async () => {
            this.#assertRuntimePolicyLive();
            if (this.#closed || this.#witnessClosed || this.#attached || !this.#started) {
              fail(
                'browser_kernel_outer_host_join_lifecycle_invalid',
                'join attachment is unavailable',
              );
            }
            try {
              const result = await controller.attach(input);
              this.#attached = true;
              this.#targetId = input.targetId;
              return result;
            } catch (error) {
              if (this.#controller.terminalDisposition().authorityClosed) {
                this.#closing = true;
                this.#revokeWitnessAuthority();
              }
              throw error;
            }
          });
        } finally {
          this.#attachInFlight = false;
          this.#pendingTargetId = null;
        }
      },
      detach: async input => {
        exact(input, ['targetId', 'leaseId'], 'observer detach request');
        identity(input.targetId, 'targetId');
        identity(input.leaseId, 'leaseId');
        const expectedTargetId = this.#targetId ?? this.#pendingTargetId;
        if (input.leaseId !== this.#leaseId || input.targetId !== expectedTargetId
          || this.#closed || !this.#attached && !this.#attachInFlight
            && !this.#detachTerminal) {
          fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join is not attached');
        }
        if ((this.#attached || this.#attachInFlight)
          && !this.#detachInFlight && !this.#detachTerminal) {
          // Detachment terminates every joined witness capability before any
          // asynchronous host teardown or proof verification begins.
          this.#closing = true;
          this.#revokeWitnessAuthority();
        }
        // Invoke the controller before joining the lifecycle queue. Its
        // synchronous prelude closes the retained boundary even while the
        // attachment verifier is still pending; the returned promise remains
        // serialized behind the exact in-flight attachment.
        const controllerDetach = controller.detach(input);
        this.#detachInFlight = true;
        try {
          return await this.#serialize(async () => {
            if (!this.#witnessClosed) {
              this.#closing = true;
              this.#revokeWitnessAuthority();
            }
            try {
              return await controllerDetach;
            } finally {
              this.#attached = false;
              this.#detachTerminal = true;
            }
          });
        } finally {
          this.#detachInFlight = false;
        }
      },
    });
  }

  readR3TargetEvidence(...args) {
    if (args.length !== 0) {
      fail('browser_kernel_outer_host_join_shape_invalid', 'R3 target readout is zero-input');
    }
    this.#assertWitnessLive();
    return this.#host.readR3TargetEvidence();
  }

  readR3TargetResource(...args) {
    this.#assertWitnessLive();
    return this.#host.readR3TargetResource(...args);
  }

  armR3ExactResourceFence(...args) {
    this.#assertWitnessLive();
    return this.#host.armR3ExactResourceFence(...args);
  }

  finishR3ExactResourceFence(...args) {
    // Retirement may be required after the witness deadline. It cannot arm
    // another read; the host retains the used identity and failure latch.
    return this.#host.finishR3ExactResourceFence(...args);
  }

  artifactAcquisitionPort() {
    this.#assertWitnessLive();
    return this.#host.artifactAcquisitionPort();
  }

  applicationReadAcquisitionPort() {
    this.#assertWitnessLive();
    return this.#host.applicationReadAcquisitionPort();
  }

  witnessPort() {
    this.#assertWitnessLive();
    return Object.freeze({
      runtimePort: () => {
        this.#assertWitnessLive();
        const ledgerRuntime = this.#ledger.runtimePort();
        const hostRuntime = this.#host.atomicPort();
        return Object.freeze({
          beginAtomic: async input => {
            this.#assertWitnessLive();
            hostRuntime.beginAtomic(input);
            try { return ledgerRuntime.beginAtomic(input); } catch (error) {
              hostRuntime.finishAtomic({ attemptId: input.attemptId });
              throw error;
            }
          },
          checkpointAtomic: input => {
            this.#assertWitnessLive();
            const host = hostRuntime.checkpointAtomic(input);
            const ledger = ledgerRuntime.checkpointAtomic(input);
            return Object.freeze({
              bytesLeftBoundary: host.bytesLeftBoundary || ledger.bytesLeftBoundary,
            });
          },
          finishAtomic: async input => {
            this.#assertWitnessLive();
            try { return await ledgerRuntime.finishAtomic(input); }
            finally { await hostRuntime.finishAtomic(input); }
          },
          snapshot: () => {
            this.#assertWitnessLive();
            return ledgerRuntime.snapshot();
          },
        });
      },
      observerPort: () => {
        this.#assertWitnessLive();
        const observer = this.#ledger.observerPort();
        return Object.freeze({
          recordEgress: event => {
            this.#assertWitnessLive();
            return observer.recordEgress(event);
          },
          recordDocument: event => {
            this.#assertWitnessLive();
            return observer.recordDocument(event);
          },
        });
      },
      prepareDocumentWitness: input => {
        this.#assertWitnessLive();
        return this.#host.prepareDocumentWitness(input);
      },
      documentWitnessFor: input => {
        this.#assertWitnessLive();
        return this.#ledger.documentWitnessFor(input);
      },
      classifyDocument: input => {
        this.#assertWitnessLive();
        return this.#ledger.classifyDocument(input);
      },
      bindObservationDocument: input => {
        this.#assertWitnessLive();
        return this.#ledger.bindObservationDocument(input);
      },
      resolveProxyOutcome: input => {
        this.#assertWitnessLive();
        return this.#ledger.resolveProxyOutcome(input);
      },
      diagnoseProxyOutcome: input => {
        this.#assertWitnessLive();
        return this.#ledger.diagnoseProxyOutcome(input);
      },
      verifyDocumentWitness: input => {
        this.#assertWitnessLive();
        return this.#ledger.verifyDocumentWitness(input);
      },
      verifyDispatchWitness: input => {
        this.#assertWitnessLive();
        return this.#ledger.verifyDispatchWitness(input);
      },
      verifyZeroEgressWitness: input => {
        this.#assertWitnessLive();
        return this.#ledger.verifyZeroEgressWitness(input);
      },
      beginSessionEvidenceChallenge: input => {
        this.#assertWitnessLive();
        return this.#ledger.beginSessionEvidenceChallenge(input);
      },
      completeSessionEvidenceChallenge: input => {
        this.#assertWitnessLive();
        return this.#ledger.completeSessionEvidenceChallenge(input);
      },
      verifySessionEvidenceReceipt: input => {
        this.#assertWitnessLive();
        return this.#ledger.verifySessionEvidenceReceipt(input);
      },
      carrierEffectPort: () => {
        this.#assertWitnessLive();
        return this.carrierEffectPort();
      },
      destroy: () => {
        this.#revokeWitnessAuthority();
      },
    });
  }

  carrierEffectPort() {
    this.#assertWitnessLive();
    if (this.#carrierEffectClosed) {
      fail('browser_kernel_outer_host_join_lifecycle_invalid', 'join is closed');
    }
    if (this.#carrierEffectPort !== null) return this.#carrierEffectPort;
    const hostPort = this.#host.carrierChallengePort(
      this.#boundary.carrierEffectBoundaryPort(),
    );
    const hostMethod = (name, request) => {
      this.#assertWitnessLive();
      const methods = browserKernelMockttpCarrierChallengePortMethods(hostPort);
      return request === undefined ? methods[name]() : methods[name](request);
    };
    const port = Object.freeze({
      schema: 'apc-browser-kernel-outer-carrier-effect-port.v1',
      browserAuthority: false,
    });
    OUTER_CARRIER_EFFECT_PORTS.set(port, Object.freeze({
      ready: () => hostMethod('ready'),
      prepare: request => hostMethod('prepare', request),
      registerOuterArmDispatch: request => hostMethod('registerOuterArmDispatch', request),
      registerFreshReadDispatch: request => hostMethod('registerFreshReadDispatch', request),
      run: request => hostMethod('run', request),
      verifyOuterRecord: request => hostMethod('verify', request),
      verifySessionEvidenceReceipt: receipt => {
        this.#assertWitnessLive();
        return this.#ledger.verifySessionEvidenceReceipt(receipt);
      },
      release: request => hostMethod('release', request),
      recover: request => hostMethod('recover', request),
      snapshot: () => hostMethod('snapshot'),
    }));
    this.#carrierEffectPort = port;
    return port;
  }

  #revokeCarrierEffectPort() {
    this.#carrierEffectClosed = true;
    if (this.#carrierEffectPort !== null) {
      OUTER_CARRIER_EFFECT_PORTS.delete(this.#carrierEffectPort);
      this.#carrierEffectPort = null;
    }
  }

  snapshot() {
    this.#assertWitnessLive();
    return Object.freeze({
      boundary: this.#boundary.snapshot(),
      witness: this.#ledger.snapshot(),
    });
  }

  async abortUnattached() {
    if (this.#closed) return;
    if (this.#abortPromise !== null) return this.#abortPromise;
    if (this.#attached && !this.#detachInFlight && !this.#detachTerminal) {
      fail(
        'browser_kernel_outer_host_join_lifecycle_invalid',
        'attached join requires independently attested observer detachment before owner closure',
      );
    }
    this.#closing = true;
    this.#abortPromise = this.#serialize(async () => {
      if (this.#attached) {
        fail(
          'browser_kernel_outer_host_join_lifecycle_invalid',
          'attached join requires observer detachment before owner closure',
        );
      }
      await this.#controller.abortUnattached(() => this.#host.abortUnattached());
      this.#revokeWitnessAuthority();
      this.#clearRuntimePolicyAbortListener();
      this.#publicDnsResolver?.destroy();
      this.#started = false;
      this.#closed = true;
    }).catch(error => {
      const phase = this.#controller.terminalDisposition().phase;
      if (!this.#witnessClosed && ['fresh', 'attached'].includes(phase)) {
        this.#closing = false;
      }
      this.#abortPromise = null;
      throw error;
    });
    return this.#abortPromise;
  }
}

export function isBrowserKernelOuterCarrierEffectPort(value) {
  return OUTER_CARRIER_EFFECT_PORTS.has(value);
}

export function browserKernelOuterCarrierEffectPortMethods(value) {
  const current = () => {
    const methods = OUTER_CARRIER_EFFECT_PORTS.get(value);
    if (!methods) {
      fail(
        'browser_kernel_outer_host_join_carrier_port_invalid',
        'carrier-effect port is not owned by a live outer-host join',
      );
    }
    return methods;
  };
  current();
  return Object.freeze({
    ready: () => current().ready(),
    prepare: request => current().prepare(request),
    registerOuterArmDispatch: request => current().registerOuterArmDispatch(request),
    registerFreshReadDispatch: request => current().registerFreshReadDispatch(request),
    run: request => current().run(request),
    verifyOuterRecord: request => current().verifyOuterRecord(request),
    verifySessionEvidenceReceipt: receipt => current().verifySessionEvidenceReceipt(receipt),
    release: request => current().release(request),
    recover: request => current().recover(request),
    snapshot: () => current().snapshot(),
  });
}

export function browserKernelOuterHostWitnessJoinVersion() {
  return 'p1-browser-kernel-outer-host-witness-join-v1';
}
