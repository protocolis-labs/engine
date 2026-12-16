// Private APC composition only. The public runtime-plan module remains a
// requirements stub and never imports this file.
import { createHash } from 'node:crypto';
import { types } from 'node:util';

import {
  browserKernelProductAllowedOriginGraphSha256,
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  isBrowserKernelProductRuntimeBundleSource,
} from './browser-kernel-private-runtime-bundle-source.mjs';
import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { isBrowserKernelPrivateApplicationReadAuthority } from './browser-kernel-private-application-read-authority.mjs';
import { isVerifiedReadApplicationExecutionPort } from './verified-read-engine.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const INVALID = 'browser_kernel_runtime_plan_factory_invalid';

export class BrowserKernelRuntimePlanFactoryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelRuntimePlanFactoryError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelRuntimePlanFactoryError(code, message);
}

function exact(value, keys, field) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, { fail, code: INVALID, field });
}

function plain(value, field) {
  return snapshotBrowserKernelPlainData(value, { fail, code: INVALID, field });
}

function callable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail(INVALID, `${field} must be an APC-owned function`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail(INVALID, `${field} must be SHA-256`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function ownedPort(value, field) {
  if (!value || (typeof value !== 'object' && typeof value !== 'function') || types.isProxy(value)) {
    fail(INVALID, `${field} is not an APC-owned capability port`);
  }
  return value;
}

function capturedPort(value, methods, field) {
  return snapshotBrowserKernelResourceRecord(value, { methods }, { fail, code: INVALID, field });
}

function capturedOptionalMethod(value, methodName, field) {
  // Validate the carrier first, then inspect descriptors only. This deliberately
  // never reads an optional property through a getter.
  snapshotBrowserKernelResourceRecord(value, { methods: [] }, { fail, code: INVALID, field });
  let current = value;
  for (let depth = 0; current !== null; depth += 1, current = Object.getPrototypeOf(current)) {
    if (depth > 64 || types.isProxy(current)) fail(INVALID, `${field}.${methodName} has an unsafe prototype chain`);
    const descriptor = Object.getOwnPropertyDescriptor(current, methodName);
    if (descriptor === undefined) continue;
    if (!Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function' || types.isProxy(descriptor.value)) {
      fail(INVALID, `${field}.${methodName} is not an inert optional callable`);
    }
    return Reflect.apply(Function.prototype.bind, descriptor.value, [value]);
  }
  return null;
}

function checkedInput(value) {
  const input = exact(value, [
    'schema', 'request', 'custodyRouter', 'credentialSlots',
    'credentialCustodyBindingSha256',
  ], 'allocation input');
  if (input.schema !== 'apc-browser-kernel-product-allocation.v1') {
    fail(INVALID, 'allocation input is invalid');
  }
  // The custody router is deliberately not copied into the plan context, but
  // it is still an owned non-proxy capability at the allocation boundary.
  ownedPort(input.custodyRouter, 'custodyRouter');
  const request = plain(input.request, 'allocation request');
  const credentialSlots = plain(input.credentialSlots, 'credential slots');
  if (!request || typeof request !== 'object' || Array.isArray(request)
    || !Array.isArray(credentialSlots) || credentialSlots.length !== 2) {
    fail(INVALID, 'allocation input is invalid');
  }
  return Object.freeze({
    schema: input.schema,
    request,
    credentialSlots,
    credentialCustodyBindingSha256: digest(
      input.credentialCustodyBindingSha256,
      'credentialCustodyBindingSha256',
    ),
  });
}

function checkedAuthority(value, input) {
  const authority = exact(value, [
    'flowGrant', 'workerAuthority', 'bindings', 'navigation', 'verification',
    'authenticatedReadAuthority',
    ...(Object.hasOwn(value ?? {}, 'artifactAcquisitionAuthority') ? ['artifactAcquisitionAuthority'] : []),
    ...(Object.hasOwn(value ?? {}, 'applicationReadAuthority') ? ['applicationReadAuthority'] : []),
    ...(Object.hasOwn(value ?? {}, 'applicationReadExecutionPort') ? ['applicationReadExecutionPort'] : []),
  ], 'authority bundle');
  const flowGrant = plain(authority.flowGrant, 'authority flow grant');
  const workerAuthority = plain(authority.workerAuthority, 'worker authority');
  const bindings = plain(authority.bindings, 'authority bindings');
  const navigation = plain(authority.navigation, 'authority navigation');
  const verification = plain(authority.verification, 'authority verification');
  const authenticatedReadAuthority = capturedPort(
    authority.authenticatedReadAuthority, ['authorize'], 'authenticated read authority',
  );
  const applicationReadAuthority = Object.hasOwn(authority, 'applicationReadAuthority')
    ? authority.applicationReadAuthority : null;
  const applicationReadExecutionPort = Object.hasOwn(authority, 'applicationReadExecutionPort')
    ? authority.applicationReadExecutionPort : null;
  if ((applicationReadAuthority === null) !== (applicationReadExecutionPort === null)
    || (applicationReadAuthority !== null
      && (!isBrowserKernelPrivateApplicationReadAuthority(applicationReadAuthority)
        || !isVerifiedReadApplicationExecutionPort(applicationReadExecutionPort)))) {
    fail(INVALID, 'application-read authority and execution port must be an exact branded pair');
  }
  let origin;
  try { origin = new URL(input.request.targetUrl).origin; } catch { fail(INVALID, 'target URL is invalid'); }
  const originSha256 = sha256(origin);
  const allowedOriginGraphSha256 = browserKernelProductAllowedOriginGraphSha256(input.request);
  if (flowGrant.flowId !== input.request.flowId
    || flowGrant.intentSha256 !== input.request.intentSha256
    || flowGrant.targetOriginSha256 !== originSha256
    || flowGrant.browserAuthority !== false
    || workerAuthority.intentSha256 !== input.request.intentSha256
    || workerAuthority.policySha256 !== flowGrant.policySha256
    || workerAuthority.allowedOriginGraphSha256 !== allowedOriginGraphSha256
    || bindings.custodyGenerationSha256 !== input.credentialCustodyBindingSha256
    || navigation.targetUrl !== input.request.targetUrl
    || verification.expectedAccountBindingSha256 !== input.request.accountBindingSha256
    || verification.expectedApplicationOriginSha256 !== originSha256) {
    fail(
      'browser_kernel_runtime_plan_authority_detached',
      'authority bundle differs from the exact product allocation',
    );
  }
  return Object.freeze({
    flowGrant, workerAuthority, bindings, navigation, verification, authenticatedReadAuthority,
    ...(Object.hasOwn(authority, 'artifactAcquisitionAuthority') ? {
      artifactAcquisitionAuthority: capturedPort(authority.artifactAcquisitionAuthority,
        ['prepare', 'dispatch', 'consume', 'abandon', 'destroy', 'decide', 'takeChallengeOutcome'], 'artifact acquisition authority'),
    } : {}),
    ...(applicationReadAuthority ? { applicationReadAuthority, applicationReadExecutionPort } : {}),
  });
}

function checkedRuntimeOwner(value) {
  // The private bundle owner also exposes drain/status helpers. Capture only
  // the destruction capability this factory owns; do not reject that owned
  // callback surface merely for carrying its private diagnostics.
  return capturedPort(value, ['destroy'], 'runtime owner');
}

function runtimeOwnerDestroyer(owner) {
  let pending = null;
  let complete = false;
  return () => {
    if (complete) return Promise.resolve();
    if (pending === null) pending = Promise.resolve()
      .then(() => owner.destroy())
      .then(result => { complete = true; return result; })
      .finally(() => { if (!complete) pending = null; });
    return pending;
  };
}

function coupleDestruction(port, destroyOwner) {
  let pending = null;
  let localComplete = false;
  let complete = false;
  const destroy = () => {
    if (complete) return Promise.resolve();
    if (pending === null) pending = (async () => {
      if (!localComplete) {
        await port.destroy();
        localComplete = true;
      }
      await destroyOwner();
      complete = true;
    })().finally(() => { if (!complete) pending = null; });
    return pending;
  };
  // `port` is already a plain forwarding facade with bound methods; no Proxy
  // is needed, so frozen private class objects and proxy invariants cannot
  // affect later teardown.
  return Object.freeze({ ...port, destroy });
}

function checkedInfrastructure(value) {
  const keys = [
    'journal', 'expectedComponents', 'adapter', 'witnessLedger', 'authorityRegistry',
    'environmentProfileSha256', 'policyDecider', 'containmentPort', 'supervisorPorts',
    'coordinatorPorts', 'observerController', 'createSterileAttestation',
  ];
  const outer = snapshotBrowserKernelShallowRecord(value, { fail, code: INVALID, field: 'infrastructure bundle' });
  if (Object.hasOwn(outer, 'sessionCustody')) keys.push('sessionCustody');
  const infrastructure = exact(outer, keys, 'infrastructure bundle');
  const journal = ownedPort(infrastructure.journal, 'journal');
  capturedPort(journal, ['start'], 'journal'); // retain the branded journal itself
  const adapter = ownedPort(infrastructure.adapter, 'adapter');
  capturedPort(adapter, ['createAttemptPreparation'], 'adapter');
  const witnessLedger = capturedPort(infrastructure.witnessLedger, [
    'runtimePort', 'bindObservationDocument', 'beginSessionEvidenceChallenge',
    'completeSessionEvidenceChallenge', 'verifySessionEvidenceReceipt', 'carrierEffectPort',
    'documentWitnessFor', 'resolveProxyOutcome', 'observerPort', 'destroy',
  ], 'witness ledger');
  const prepareDocumentWitness = capturedOptionalMethod(
    infrastructure.witnessLedger, 'prepareDocumentWitness', 'witness ledger',
  );
  const authorityRegistry = capturedPort(
    infrastructure.authorityRegistry, ['destroy'], 'authority registry',
  );
  return Object.freeze({
    journal,
    expectedComponents: plain(infrastructure.expectedComponents, 'expected components'),
    adapter,
    witnessLedger: Object.freeze({
      ...witnessLedger,
      ...(prepareDocumentWitness === null ? {} : { prepareDocumentWitness }),
    }),
    authorityRegistry,
    environmentProfileSha256: digest(infrastructure.environmentProfileSha256, 'environmentProfileSha256'),
    policyDecider: callable(infrastructure.policyDecider, 'policyDecider'),
    containmentPort: ownedPort(infrastructure.containmentPort, 'containmentPort'),
    supervisorPorts: ownedPort(infrastructure.supervisorPorts, 'supervisorPorts'),
    coordinatorPorts: ownedPort(infrastructure.coordinatorPorts, 'coordinatorPorts'),
    observerController: ownedPort(infrastructure.observerController, 'observerController'),
    createSterileAttestation: callable(infrastructure.createSterileAttestation, 'createSterileAttestation'),
    ...(Object.hasOwn(infrastructure, 'sessionCustody')
      ? {
        sessionCustody: infrastructure.sessionCustody === null
          ? null : ownedPort(infrastructure.sessionCustody, 'sessionCustody'),
      } : {}),
  });
}

function coupleInfrastructureToOwner(infrastructure, owner) {
  const destroyOwner = runtimeOwnerDestroyer(owner);
  return Object.freeze({
    ...infrastructure,
    witnessLedger: coupleDestruction(infrastructure.witnessLedger, () => Promise.resolve()),
    authorityRegistry: coupleDestruction(infrastructure.authorityRegistry, destroyOwner),
  });
}

/** APC's private, site-neutral plan join. */
export class BrowserKernelRuntimePlanFactory {
  #issueAuthority;
  #prepareInfrastructure;
  #runtimeBundleSource;
  #failedCleanupDestroyers = new Set();

  constructor(options = {}) {
    const configuration = snapshotBrowserKernelShallowRecord(options, {
      fail, code: INVALID, field: 'runtime plan factory configuration',
    });
    const keys = Object.keys(configuration);
    if (keys.some(key => !['issueAuthority', 'prepareInfrastructure', 'runtimeBundleSource'].includes(key))) {
      fail(INVALID, 'runtime plan factory configuration is invalid');
    }
    const issueAuthority = configuration.issueAuthority ?? null;
    const prepareInfrastructure = configuration.prepareInfrastructure ?? null;
    const runtimeBundleSource = configuration.runtimeBundleSource ?? null;
    const splitMode = issueAuthority !== null || prepareInfrastructure !== null;
    const bundleMode = runtimeBundleSource !== null;
    if (splitMode === bundleMode
      || splitMode && (issueAuthority === null || prepareInfrastructure === null)) {
      fail(INVALID, 'exactly one complete APC runtime-plan source is required');
    }
    this.#issueAuthority = splitMode ? callable(issueAuthority, 'issueAuthority') : null;
    this.#prepareInfrastructure = splitMode
      ? callable(prepareInfrastructure, 'prepareInfrastructure') : null;
    if (bundleMode && !isBrowserKernelProductRuntimeBundleSource(runtimeBundleSource)) {
      fail(INVALID, 'runtime bundle source is not the APC-owned source');
    }
    this.#runtimeBundleSource = bundleMode ? runtimeBundleSource : null;
  }

  failedCleanupCount() {
    return this.#failedCleanupDestroyers.size;
  }

  async drainFailedCleanup() {
    let firstError = null;
    for (const destroyOwner of [...this.#failedCleanupDestroyers]) {
      try {
        await destroyOwner();
        this.#failedCleanupDestroyers.delete(destroyOwner);
      } catch (error) {
        firstError ??= error;
      }
    }
    if (firstError) throw firstError;
    return this.failedCleanupCount();
  }

  async #destroyRejectedOwner(destroyOwner, originalError) {
    try {
      await destroyOwner();
    } catch (cleanupError) {
      this.#failedCleanupDestroyers.add(destroyOwner);
      const retained = new BrowserKernelRuntimePlanFactoryError(
        'browser_kernel_runtime_plan_cleanup_unproved',
        'runtime owner cleanup was not proved after plan preparation failed',
      );
      retained.cause = originalError;
      retained.cleanupCause = cleanupError;
      throw retained;
    }
  }

  async prepare(allocationInput) {
    const input = checkedInput(allocationInput);
    const context = Object.freeze({
      schema: 'apc-browser-kernel-runtime-plan-input.v1',
      request: input.request,
      credentialSlots: input.credentialSlots,
      credentialCustodyBindingSha256: input.credentialCustodyBindingSha256,
      privateValuesIncluded: false,
      browserAuthority: false,
    });
    if (this.#runtimeBundleSource !== null) {
      let destroyOwner = null;
      try {
        const prepared = await settleBrowserKernelPortValue(this.#runtimeBundleSource.prepare(context));
        const bundle = exact(prepared.value, ['authority', 'infrastructure', 'runtimeOwner'], 'runtime bundle');
        const runtimeOwner = checkedRuntimeOwner(bundle.runtimeOwner);
        destroyOwner = runtimeOwnerDestroyer(runtimeOwner);
        const authority = checkedAuthority(bundle.authority, input);
        const infrastructure = coupleInfrastructureToOwner(
          checkedInfrastructure(bundle.infrastructure), runtimeOwner,
        );
        return Object.freeze({ ...authority, ...infrastructure });
      } catch (error) {
        if (destroyOwner !== null) {
          await this.#destroyRejectedOwner(destroyOwner, error);
        } else {
          const recoveryOwner = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
          if (recoveryOwner !== null) {
            await this.#destroyRejectedOwner(
              runtimeOwnerDestroyer(checkedRuntimeOwner(recoveryOwner)), error,
            );
          }
        }
        throw error;
      }
    }
    const issued = await settleBrowserKernelPortValue(this.#issueAuthority(context));
    const authority = checkedAuthority(issued.value, input);
    const prepared = await settleBrowserKernelPortValue(
      this.#prepareInfrastructure(Object.freeze({ context, authority })),
    );
    const infrastructure = checkedInfrastructure(prepared.value);
    return Object.freeze({ ...authority, ...infrastructure });
  }
}

export function browserKernelRuntimePlanFactoryVersion() {
  return 'b4-browser-kernel-private-runtime-plan-factory-v1';
}
