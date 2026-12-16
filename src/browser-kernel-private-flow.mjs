import { BrowserKernelActionBridge } from './browser-kernel-private-action-bridge.mjs';
import { BrowserKernelObservationBridge } from './browser-kernel-private-observation-bridge.mjs';
import {
  bindBrowserKernelGuardianPrivateClient,
  BrowserKernelPrivateClient,
} from './browser-kernel-private-client.mjs';

const GUARDIAN_FLOW_CLIENTS = new WeakMap();

export class BrowserKernelPrivateFlowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateFlowError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateFlowError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_private_flow_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

/**
 * APC-side owner for one private Browser Kernel flow. The outer worker remains
 * behind the framed exchange; this class deliberately exposes no worker,
 * Playwright, page, selector, CDP, DOM, cookie, or trace surface.
 */
export class BrowserKernelPrivateFlow {
  #actionBridge;
  #client;
  #destroyed = false;
  #destroyPending = null;
  #observationBridge;
  #observerPort;
  #witnessLedger;

  constructor({
    expectedComponents,
    exchange,
    adapter,
    supervisor,
    witnessLedger,
    flowExpiresAtMs,
    clock = Date.now,
  } = {}) {
    callable(exchange, 'exchange');
    callable(witnessLedger?.documentWitnessFor, 'witnessLedger.documentWitnessFor');
    callable(witnessLedger?.bindObservationDocument, 'witnessLedger.bindObservationDocument');
    callable(witnessLedger?.resolveProxyOutcome, 'witnessLedger.resolveProxyOutcome');
    callable(witnessLedger?.observerPort, 'witnessLedger.observerPort');
    callable(witnessLedger?.destroy, 'witnessLedger.destroy');
    this.#witnessLedger = witnessLedger;
    this.#observerPort = witnessLedger.observerPort();
    this.#observationBridge = new BrowserKernelObservationBridge({
      adapter,
      supervisor,
      documentWitnessFor: input => witnessLedger.documentWitnessFor(input),
      bindObservationDocument: input => witnessLedger.bindObservationDocument(input),
      prepareDocumentWitness: typeof witnessLedger.prepareDocumentWitness === 'function'
        ? input => witnessLedger.prepareDocumentWitness(input)
        : () => true,
      flowExpiresAtMs,
    });
    this.#client = new BrowserKernelPrivateClient({
      expectedComponents,
      exchange,
      onValidatedExchange: this.#observationBridge.onValidatedExchange,
      executionDeadlineAtMs: flowExpiresAtMs,
      clock,
    });
    GUARDIAN_FLOW_CLIENTS.set(this, this.#client);
    this.#actionBridge = new BrowserKernelActionBridge({
      adapter,
      client: this.#client,
      supervisor,
      resolveProxyOutcome: input => witnessLedger.resolveProxyOutcome(input),
    });
  }

  #assertLive() {
    if (this.#destroyed) {
      fail('browser_kernel_private_flow_closed', 'private Browser Kernel flow is closed');
    }
  }

  proxyObserverPort() {
    this.#assertLive();
    return this.#observerPort;
  }

  attest(options) {
    this.#assertLive();
    return this.#client.attest(options);
  }

  bind(options) {
    this.#assertLive();
    return this.#client.bind(options);
  }

  openContext(options) {
    this.#assertLive();
    return this.#client.openContext(options);
  }

  navigate(options) {
    this.#assertLive();
    return this.#client.navigate(options);
  }

  acquireArtifact(options) {
    this.#assertLive();
    return this.#client.acquireArtifact(options);
  }

  executeApplicationRead(options) {
    this.#assertLive();
    return this.#client.executeApplicationRead(options);
  }

  observe(options) {
    this.#assertLive();
    return this.#observationBridge.observe({ ...options, client: this.#client });
  }

  resolveAffordance(options) {
    this.#assertLive();
    return this.#observationBridge.resolveAffordance({ ...options, client: this.#client });
  }

  revalidateTargets(options) {
    this.#assertLive();
    return this.#observationBridge.revalidateTargets({ ...options, client: this.#client });
  }

  awaitState(options) {
    this.#assertLive();
    return this.#observationBridge.awaitState({ ...options, client: this.#client });
  }

  executeAction(options) {
    this.#assertLive();
    return this.#actionBridge.execute(options);
  }

  probeSession(options) {
    this.#assertLive();
    return this.#observationBridge.probeSession({ ...options, client: this.#client });
  }

  checkpointSession(options) {
    this.#assertLive();
    return this.#client.checkpointSession(options);
  }

  closeContext(options) {
    this.#assertLive();
    return this.#client.closeContext(options);
  }

  destroy(options) {
    if (this.#destroyPending !== null) return this.#destroyPending;
    // Close the admission gate before awaiting either resource owner. All
    // callers share the same result; a failed destruction is never a success.
    this.#destroyed = true;
    this.#destroyPending = (async () => {
      try {
        await this.#client.destroy(options);
      } finally {
        await this.#witnessLedger.destroy();
      }
    })();
    return this.#destroyPending;
  }
}

/**
 * The installed outer is the only producer of `admission`; this module merely
 * binds that opaque source capability to the client created for this exact
 * flow.  Public `flow.bind()` intentionally remains the legacy path.
 */
export function bindBrowserKernelGuardianPrivateFlow(flow, admission, options) {
  if (arguments.length !== 3 || !GUARDIAN_FLOW_CLIENTS.has(flow)) {
    fail('browser_kernel_private_flow_phase_invalid', 'Guardian flow binding is source-owned');
  }
  return bindBrowserKernelGuardianPrivateClient(
    GUARDIAN_FLOW_CLIENTS.get(flow), admission, flow, options,
  );
}

export function browserKernelPrivateFlowVersion() {
  return 'b3-browser-kernel-private-flow-v2';
}
