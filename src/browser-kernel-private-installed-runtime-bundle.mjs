import { createHash, createHmac, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { isAbsolute, join, resolve } from 'node:path';
import { types as utilTypes } from 'node:util';

import { AttemptJournal } from './attempt-journal.mjs';
import { BrowserKernelAuthorityRegistry } from './browser-kernel-private-authority-registry.mjs';
import {
  browserKernelDispatchPermitDigest,
  BROWSER_KERNEL_FLOW_GRANT_SCHEMA,
  BROWSER_KERNEL_HARD_BUDGETS,
  BROWSER_KERNEL_POC_BUDGETS,
  validateBrowserKernelActionGrant,
  validateBrowserKernelFlowGrant,
  validateBrowserKernelSterileAttestation,
} from './browser-kernel-contract.mjs';
import {
  browserKernelProductAllowedOriginGraphSha256,
  browserKernelProductRuntimeBundleSourceRecoveryOwner,
  createBrowserKernelProductAuthorityCustodySource,
  createBrowserKernelProductComponentSource,
  createBrowserKernelProductEnvironmentSource,
  createBrowserKernelProductJournalSource,
  createBrowserKernelProductOuterBoundarySource,
  createBrowserKernelProductRuntimeBundleSource,
  createBrowserKernelProductSessionCustodySource,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
} from './browser-kernel-private-runtime-bundle-source.mjs';
import { snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import {
  assertBrowserKernelPrivateRuntimePolicyDurableConsumption,
  createBrowserKernelPrivateRuntimePolicyEnforcer,
  readBrowserKernelPrivateRuntimePolicy,
} from './browser-kernel-private-runtime-policy.mjs';
import {
  createBrowserKernelInstalledTransitionAuthority,
} from './browser-kernel-installed-transition-authority.mjs';
import { BrowserKernelProtocolAdapter } from './browser-kernel-protocol-adapter.mjs';
import { validateBrowserKernelProductRead } from './browser-kernel-product-manager.mjs';
import {
  consumeBrowserKernelSessionEffectivenessProof,
  isBrowserKernelSessionEffectivenessProof,
} from './browser-kernel-session-effectiveness-verifier.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { browserKernelSessionEffectivenessReceiptsMatch } from './browser-kernel-session-effectiveness-version.mjs';
import { createBrowserKernelPrivateArtifactAuthority } from './browser-kernel-private-artifact-authority.mjs';
import { createBrowserKernelPrivateApplicationReadAuthority } from './browser-kernel-private-application-read-authority.mjs';
import { VerifiedReadEngine, createVerifiedReadApplicationExecutionPort } from './verified-read-engine.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const MAX_CONSUMED_FLOWS = 10_000;
const COMPONENT_KEYS = Object.freeze([
  'workerImageSha256',
  'browserBinarySha256',
  'controllerSha256',
  'contractSha256',
]);
const SESSION_EVIDENCE_RECEIPT_KEYS = Object.freeze([
  'schema', 'leaseId', 'evidenceClass', 'targetOriginSha256',
  'verificationPermitSha256', 'freshnessNonceSha256',
  'entryObservationSha256', 'entryDocumentGeneration', 'entryProxySequence',
  'freshObservationSha256', 'freshDocumentGeneration',
  'freshEgressProxySequence', 'freshDocumentProxySequence',
  'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
  'protectedResourceHmacSha256', 'carrierEvidenceSha256',
  'lineageEvidenceSha256', 'observedAtMs', 'expiresAtMs',
  'browserAuthority', 'evidenceSha256',
]);
const COMPONENT_MANIFESTS = new WeakMap();
const JOURNAL_STORES = new WeakMap();
const OUTER_INFRASTRUCTURE_SOURCES = new WeakSet();
const SESSION_CUSTODY_SOURCES = new WeakSet();
const OWNER_HANDLES = new WeakMap();
const WALL_NOW = Date.now;
const FUNCTION_BIND = Function.prototype.bind;

export class BrowserKernelInstalledRuntimeBundleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelInstalledRuntimeBundleError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelInstalledRuntimeBundleError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || utilTypes.isProxy(value)
    || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} has an invalid fixed shape`);
  }
  const actual = Reflect.ownKeys(value);
  if (actual.some(key => typeof key !== 'string') || actual.length !== keys.length
    || actual.sort().some((key, index) => key !== [...keys].sort()[index])) {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} has an invalid fixed shape`);
  }
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || !descriptor.enumerable) {
      fail('browser_kernel_installed_runtime_bundle_invalid', `${field} has an accessor or hidden field`);
    }
  }
  return value;
}

function ownValue(value, key, field) {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set) {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} has an invalid field`);
  }
  return descriptor.value;
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} must be APC-owned`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_installed_runtime_bundle_invalid', `${field} must be a UUID`);
  }
  return value;
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function frozen(value, state = { stack: new Set(), nodes: 0 }, depth = 0) {
  if (depth > 16 || ++state.nodes > 512) {
    fail('browser_kernel_installed_runtime_bundle_invalid', 'plain data exceeds bounds');
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean'
    || typeof value === 'function') return value;
  if (typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0)) return value;
  if (!value || typeof value !== 'object' || Buffer.isBuffer(value) || utilTypes.isProxy(value)
    || state.stack.has(value)) {
    fail('browser_kernel_installed_runtime_bundle_invalid', 'value is not plain data');
  }
  state.stack.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype
        || Reflect.ownKeys(value).length !== value.length + 1) {
        fail('browser_kernel_installed_runtime_bundle_invalid', 'array is not dense plain data');
      }
      return Object.freeze(Array.from({ length: value.length }, (_unused, index) => frozen(
        ownValue(value, String(index), `array[${index}]`), state, depth + 1,
      )));
    }
    if (Object.getPrototypeOf(value) !== Object.prototype
      && Object.getPrototypeOf(value) !== null) {
      fail('browser_kernel_installed_runtime_bundle_invalid', 'object is not plain data');
    }
    const output = {};
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') {
        fail('browser_kernel_installed_runtime_bundle_invalid', 'object has a symbol field');
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
        || !descriptor.enumerable) {
        fail('browser_kernel_installed_runtime_bundle_invalid', 'object has an accessor or hidden field');
      }
      output[key] = frozen(descriptor.value, state, depth + 1);
    }
    return Object.freeze(output);
  } finally {
    state.stack.delete(value);
  }
}

function checkedOwner(value, field) {
  if (value === null) return null;
  exact(value, ['destroy'], field);
  const destroy = callable(ownValue(value, 'destroy', field), `${field}.destroy`);
  if (!OWNER_HANDLES.has(value)) {
    OWNER_HANDLES.set(value, Object.freeze({ destroy: destroy.bind(value) }));
  }
  return OWNER_HANDLES.get(value);
}

function candidateOwner(value, field) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value) || utilTypes.isProxy(value)
      || Object.getPrototypeOf(value) !== Object.prototype) return null;
    const descriptor = Object.getOwnPropertyDescriptor(value, 'owner');
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set) return null;
    return checkedOwner(descriptor.value, `${field}.owner`);
  } catch {
    return null;
  }
}

function preserveRecovery(error, owner) {
  return owner === null ? error
    : retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, owner);
}

export function browserKernelInstalledRuntimeBundleRecoveryOwner(error) {
  return browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
}

function checkedClock(value, field) {
  callable(value, field);
  if (utilTypes.isProxy(value)) fail('browser_kernel_installed_runtime_bundle_invalid', `${field} is not an inert clock`);
  const clock = Reflect.apply(FUNCTION_BIND, value, [undefined]);
  let previous = -1;
  return () => {
    const nowMs = clock();
    if (!Number.isSafeInteger(nowMs) || nowMs < 0 || nowMs < previous) {
      fail('browser_kernel_installed_runtime_bundle_invalid', `${field} is not trusted time`);
    }
    previous = nowMs;
    return nowMs;
  };
}

function checkedIdentitySource(value) {
  const newIdentity = callable(value, 'newIdentity');
  return () => identity(newIdentity(), 'newIdentity result');
}

function componentManifest(value) {
  if (!value || typeof value !== 'object' || !COMPONENT_MANIFESTS.has(value)) {
    fail(
      'browser_kernel_installed_runtime_bundle_invalid',
      'componentManifest is not the source-owned installed manifest',
    );
  }
  return COMPONENT_MANIFESTS.get(value);
}

function journalStore(value) {
  if (!value || typeof value !== 'object' || !JOURNAL_STORES.has(value)) {
    fail(
      'browser_kernel_installed_runtime_bundle_invalid',
      'journalStore is not the source-owned installed journal store',
    );
  }
  return JOURNAL_STORES.get(value);
}

function source(value, set, field) {
  if (!value || typeof value !== 'object' || !set.has(value)) {
    fail(
      'browser_kernel_installed_runtime_bundle_invalid',
      `${field} is not the source-owned installed infrastructure source`,
    );
  }
  return value;
}

function checkedExpectedComponents(value) {
  exact(value, COMPONENT_KEYS, 'expectedComponents');
  return frozen(Object.fromEntries(COMPONENT_KEYS.map(key => [
    key,
    digest(value[key], `expectedComponents.${key}`),
  ])));
}

/**
 * Frozen installed component identity. The component-set commitment is
 * computed here rather than accepted from a caller or product request.
 */
export function createBrowserKernelInstalledComponentManifest(value) {
  value = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_installed_runtime_bundle_invalid', field: 'installed component manifest',
  });
  const keys = [
    'schema', 'expectedComponents', 'imageSha256',
    'capabilityProfileSha256', 'environmentProfileSha256',
  ];
  if (Object.hasOwn(value, 'apcBuildSha256')) keys.push('apcBuildSha256');
  exact(value, keys, 'installed component manifest');
  if (value.schema !== 'apc-browser-kernel-installed-component-manifest.v1') {
    fail('browser_kernel_installed_runtime_bundle_invalid', 'component manifest schema is invalid');
  }
  const expectedComponents = checkedExpectedComponents(value.expectedComponents);
  const normalized = frozen({
    schema: value.schema,
    expectedComponents,
    // The target grant and the pinned guest bootstrap must commit to the
    // identical component object. A second wrapper/domain here would create a
    // different digest and make an otherwise exact installed guest refuse
    // only after the native target had already been allocated.
    componentSetSha256: sha256(canonicalJson(expectedComponents)),
    imageSha256: digest(value.imageSha256, 'imageSha256'),
    capabilityProfileSha256: digest(
      value.capabilityProfileSha256,
      'capabilityProfileSha256',
    ),
    environmentProfileSha256: digest(
      value.environmentProfileSha256,
      'environmentProfileSha256',
    ),
    // Legacy source fixtures may omit build identity; signed composition may not.
    apcBuildSha256: Object.hasOwn(value, 'apcBuildSha256')
      ? digest(value.apcBuildSha256, 'apcBuildSha256') : null,
  });
  const manifest = Object.freeze({
    schema: 'apc-browser-kernel-installed-component-manifest-source.v1',
    componentSetSha256: normalized.componentSetSha256,
  });
  COMPONENT_MANIFESTS.set(manifest, normalized);
  return manifest;
}

/**
 * Source-owned durable journal root. Each runtime receives a fresh
 * lease-qualified SQLite file; runtime destruction closes but does not erase
 * it, preserving APC recovery evidence.
 */
export function createBrowserKernelInstalledJournalStore(value) {
  exact(value, ['directoryPath'], 'installed journal store');
  if (typeof value.directoryPath !== 'string' || value.directoryPath.length < 2
    || value.directoryPath.length > 2_048 || value.directoryPath.includes('\0')
    || !isAbsolute(value.directoryPath) || resolve(value.directoryPath) !== value.directoryPath
    || value.directoryPath === '/') {
    fail('browser_kernel_installed_runtime_bundle_invalid', 'journal directory is not exact');
  }
  const store = Object.freeze({
    schema: 'apc-browser-kernel-installed-journal-store.v1',
    directoryPathSha256: sha256(value.directoryPath),
  });
  JOURNAL_STORES.set(store, Object.freeze({ directoryPath: value.directoryPath }));
  return store;
}

function checkedWitnessLedger(value) {
  const requiredMethods = [
    'runtimePort', 'observerPort', 'documentWitnessFor', 'bindObservationDocument',
    'resolveProxyOutcome',
    'verifyDocumentWitness', 'verifyDispatchWitness', 'verifyZeroEgressWitness',
    'beginSessionEvidenceChallenge', 'completeSessionEvidenceChallenge',
    'verifySessionEvidenceReceipt', 'carrierEffectPort', 'destroy',
  ];
  const classificationMethods = Object.hasOwn(value ?? {}, 'classifyDocument')
    ? ['classifyDocument'] : [];
  const optionalMethods = ['prepareDocumentWitness', 'diagnoseProxyOutcome'];
  let methods = requiredMethods;
  try {
    exact(value, [...requiredMethods, ...optionalMethods, ...classificationMethods], 'witnessLedger');
    methods = [...requiredMethods, ...optionalMethods, ...classificationMethods];
  } catch {
    exact(value, [...requiredMethods, ...classificationMethods], 'witnessLedger');
    methods = [...requiredMethods, ...classificationMethods];
  }
  return Object.freeze(Object.fromEntries(methods.map(method => {
    const operation = callable(ownValue(value, method, `witnessLedger.${method}`),
      `witnessLedger.${method}`);
    return [method, operation.bind(value)];
  })));
}

function checkedContainmentPort(value) {
  exact(value, ['verifyPrelaunch', 'verifyPostlaunch', 'verifyGuestTeardown'], 'containmentPort');
  return Object.freeze(Object.fromEntries([
    'verifyPrelaunch', 'verifyPostlaunch', 'verifyGuestTeardown',
  ].map(key => {
    const operation = callable(ownValue(value, key, `containmentPort.${key}`),
      `containmentPort.${key}`);
    return [key, operation.bind(value)];
  })));
}

function checkedObserverController(value) {
  exact(value, ['attach', 'detach'], 'observerController');
  const attach = callable(ownValue(value, 'attach', 'observerController.attach'),
    'observerController.attach');
  const detach = callable(ownValue(value, 'detach', 'observerController.detach'),
    'observerController.detach');
  return Object.freeze({ attach: attach.bind(value), detach: detach.bind(value) });
}

function checkedOuterInfrastructure(value, request) {
  exact(value, [
    'schema', 'bindingSha256', 'witnessLedger', 'containmentPort',
    'observerController', 'eventSink', 'performanceSink', 'revoke',
    'emergencyStop', 'owner', 'privateValuesIncluded', 'browserAuthority',
    ...(Object.hasOwn(value ?? {}, 'artifactAcquisitionPort') ? ['artifactAcquisitionPort'] : []),
    ...(Object.hasOwn(value ?? {}, 'applicationReadAcquisitionPort') ? ['applicationReadAcquisitionPort'] : []),
  ], 'outer infrastructure');
  const schema = ownValue(value, 'schema', 'outer infrastructure');
  const bindingSha256 = ownValue(value, 'bindingSha256', 'outer infrastructure');
  const privateValuesIncluded = ownValue(value, 'privateValuesIncluded', 'outer infrastructure');
  const browserAuthority = ownValue(value, 'browserAuthority', 'outer infrastructure');
  if (schema !== 'apc-browser-kernel-installed-outer-infrastructure.v1'
    || bindingSha256 !== request.bindingSha256
    || privateValuesIncluded !== false || browserAuthority !== false) {
    fail(
      'browser_kernel_installed_runtime_infrastructure_detached',
      'outer infrastructure differs from the exact runtime binding',
    );
  }
  return Object.freeze({
    witnessLedger: checkedWitnessLedger(ownValue(value, 'witnessLedger', 'outer infrastructure')),
    ...(Object.hasOwn(value, 'artifactAcquisitionPort') ? {
      artifactAcquisitionPort: callable(ownValue(value, 'artifactAcquisitionPort', 'outer infrastructure'),
        'artifactAcquisitionPort').bind(value),
    } : {}),
    ...(Object.hasOwn(value, 'applicationReadAcquisitionPort') ? {
      applicationReadAcquisitionPort: callable(ownValue(value, 'applicationReadAcquisitionPort', 'outer infrastructure'),
        'applicationReadAcquisitionPort').bind(value),
    } : {}),
    containmentPort: checkedContainmentPort(ownValue(value, 'containmentPort', 'outer infrastructure')),
    observerController: checkedObserverController(ownValue(value, 'observerController', 'outer infrastructure')),
    eventSink: callable(ownValue(value, 'eventSink', 'outer infrastructure'), 'eventSink').bind(value),
    performanceSink: callable(ownValue(value, 'performanceSink', 'outer infrastructure'), 'performanceSink').bind(value),
    revoke: callable(ownValue(value, 'revoke', 'outer infrastructure'), 'revoke').bind(value),
    emergencyStop: callable(ownValue(value, 'emergencyStop', 'outer infrastructure'), 'emergencyStop').bind(value),
    owner: checkedOwner(ownValue(value, 'owner', 'outer infrastructure'), 'outer infrastructure owner'),
  });
}

/**
 * Brand for the installed proxy/observer/containment join. Its prepare port
 * receives only redacted, context-derived origin and component bindings. It
 * cannot contribute flow grants, credentials, selectors, browser handles or
 * authority callbacks to the runtime bundle.
 */
export function createBrowserKernelInstalledOuterInfrastructureSource(value) {
  exact(value, ['prepare'], 'installed outer infrastructure source');
  const prepare = callable(
    ownValue(value, 'prepare', 'installed outer infrastructure source'),
    'outer infrastructure prepare',
  );
  const installedSource = Object.freeze({
    async prepare(request) {
      const candidate = await prepare(request);
      const retainedOwner = candidateOwner(candidate, 'outer infrastructure');
      try {
        return checkedOuterInfrastructure(candidate, request);
      } catch (error) {
        if (retainedOwner !== null) {
          const recoveryOwner = createCompositeOwner({
            outerOwner: retainedOwner, markDestroyed: () => {},
          });
          try {
            await recoveryOwner.destroy();
          } catch {
            throw preserveRecovery(error, recoveryOwner);
          }
        }
        throw error;
      }
    },
  });
  OUTER_INFRASTRUCTURE_SOURCES.add(installedSource);
  return installedSource;
}

function checkedSessionCustody(value) {
  exact(value, [
    'handleFrame', 'checkpointPermitSha256', 'restoreCapsuleRefSha256',
    'restorePermitSha256',
  ], 'sessionCustody');
  const handleFrame = callable(ownValue(value, 'handleFrame', 'sessionCustody'), 'sessionCustody.handleFrame');
  const checkpointPermitSha256 = digest(ownValue(value, 'checkpointPermitSha256', 'sessionCustody'), 'sessionCustody.checkpointPermitSha256');
  const restoreCapsuleRefSha256 = ownValue(value, 'restoreCapsuleRefSha256', 'sessionCustody');
  const restorePermitSha256 = ownValue(value, 'restorePermitSha256', 'sessionCustody');
  if (restoreCapsuleRefSha256 === null) {
    if (restorePermitSha256 !== null) {
      fail('browser_kernel_installed_runtime_bundle_invalid', 'session restore permit is detached');
    }
  } else {
    digest(restoreCapsuleRefSha256, 'sessionCustody.restoreCapsuleRefSha256');
    digest(restorePermitSha256, 'sessionCustody.restorePermitSha256');
  }
  return Object.freeze({
    handleFrame: handleFrame.bind(value), checkpointPermitSha256,
    restoreCapsuleRefSha256, restorePermitSha256,
  });
}

function checkedSessionResult(value, request) {
  exact(value, [
    'schema', 'bindingSha256', 'sessionCustody', 'owner',
    'privateValuesIncluded', 'browserAuthority',
  ], 'session-custody infrastructure');
  if (ownValue(value, 'schema', 'session-custody infrastructure')
      !== 'apc-browser-kernel-installed-session-custody.v1'
    || ownValue(value, 'bindingSha256', 'session-custody infrastructure') !== request.bindingSha256
    || ownValue(value, 'privateValuesIncluded', 'session-custody infrastructure') !== false
    || ownValue(value, 'browserAuthority', 'session-custody infrastructure') !== false) {
    fail(
      'browser_kernel_installed_runtime_infrastructure_detached',
      'session custody differs from the exact runtime binding',
    );
  }
  return Object.freeze({
    sessionCustody: checkedSessionCustody(ownValue(value, 'sessionCustody', 'session-custody infrastructure')),
    owner: checkedOwner(ownValue(value, 'owner', 'session-custody infrastructure'), 'session-custody owner'),
  });
}

/** Optional source-owned durable-session channel. No source means fail-closed
 * in-memory session scope rather than an ambient browser profile. */
export function createBrowserKernelInstalledSessionCustodySource(value) {
  exact(value, ['prepare'], 'installed session-custody source');
  const prepare = callable(
    ownValue(value, 'prepare', 'installed session-custody source'),
    'session-custody prepare',
  );
  const installedSource = Object.freeze({
    async prepare(request) {
      const candidate = await prepare(request);
      const retainedOwner = candidateOwner(candidate, 'session-custody infrastructure');
      try {
        return checkedSessionResult(candidate, request);
      } catch (error) {
        if (retainedOwner !== null) {
          const recoveryOwner = createCompositeOwner({
            sessionOwner: retainedOwner, markDestroyed: () => {},
          });
          try {
            await recoveryOwner.destroy();
          } catch {
            throw preserveRecovery(error, recoveryOwner);
          }
        }
        throw error;
      }
    },
  });
  SESSION_CUSTODY_SOURCES.add(installedSource);
  return installedSource;
}

function contextProjection(context) {
  const request = context.request;
  return frozen({
    schema: 'apc-browser-kernel-installed-runtime-context.v1',
    flowId: request.flowId,
    targetUrlSha256: sha256(request.targetUrl),
    targetOriginSha256: context.targetOriginSha256,
    credentialOriginSha256: sha256(request.credentialOrigin),
    credentialRefSha256: sha256(request.credentialRef),
    allowedOriginGraphSha256: context.allowedOriginGraphSha256,
    intentSha256: request.intentSha256,
    accountBindingSha256: request.accountBindingSha256,
    ...(Object.hasOwn(request, 'upstreamTlsTrust') ? {
      upstreamTlsTrustSha256: sha256(`APC-UPSTREAM-TLS-TRUST-V1\0${canonicalJson(request.upstreamTlsTrust)}`),
    } : {}),
    credentialSlotsSha256: sha256(canonicalJson(context.credentialSlots)),
    credentialCustodyBindingSha256: context.credentialCustodyBindingSha256,
    privateValuesIncluded: false,
    browserAuthority: false,
  });
}

function publicOrigins(context) {
  return Object.freeze([...new Set([
    new URL(context.request.targetUrl).origin,
    context.request.credentialOrigin,
    ...context.request.allowedOrigins,
  ])].sort());
}

function checkedSignedManifest(policy, manifest) {
  const compiled = readBrowserKernelPrivateRuntimePolicy(policy);
  const installedIdentity = {
    ...manifest.expectedComponents,
    imageSha256: manifest.imageSha256,
    capabilityProfileSha256: manifest.capabilityProfileSha256,
    environmentProfileSha256: manifest.environmentProfileSha256,
    apcBuildSha256: manifest.apcBuildSha256,
  };
  if (canonicalJson(installedIdentity) !== canonicalJson(compiled.installedIdentity)) {
    fail('browser_kernel_installed_runtime_signed_manifest_detached',
      'signed approval differs from the installed build or exact component identities');
  }
  assertBrowserKernelPrivateRuntimePolicyDurableConsumption(policy);
  return compiled;
}

function assertSignedContext(compiled, context, nowMs) {
  const expected = compiled.expectedStart;
  const request = context.request;
  const sameStart = ['schema', 'flowId', 'targetUrl', 'credentialOrigin', 'credentialRef',
    'intentSha256', 'accountBindingSha256'].every(key => request[key] === expected[key]);
  const expectedOrigins = [...new Set([
    new URL(expected.targetUrl).origin, expected.credentialOrigin, ...expected.allowedOrigins,
  ])].sort();
  if (!sameStart || canonicalJson(publicOrigins(context)) !== canonicalJson(expectedOrigins)
    || canonicalJson(request.upstreamTlsTrust ?? null) !== canonicalJson(expected.upstreamTlsTrust ?? null)
    || canonicalJson(publicOrigins(context)) !== canonicalJson(compiled.scopePolicy.approvedOrigins)
    || !compiled.controlledLoopbackHttp && publicOrigins(context).some(origin => new URL(origin).protocol !== 'https:')) {
    fail('browser_kernel_installed_runtime_signed_context_detached',
      'runtime context differs from the exact signed start and origin scope');
  }
  if (nowMs < compiled.admittedAtMs || nowMs >= compiled.expiresAtMs) {
    fail('browser_kernel_installed_runtime_signed_policy_expired', 'signed runtime approval is not current');
  }
}

function runtimeBudgets(compiled) {
  if (compiled === null) return BROWSER_KERNEL_POC_BUDGETS;
  const budget = compiled.budgetPolicy;
  // The worker ABI carries its existing counters. Additional signed fields
  // (rate, concurrency, decoded bytes, CPU and reset) remain owned separately;
  // projecting counters never claims native meter/reset enforcement.
  return frozen({
    ...BROWSER_KERNEL_POC_BUDGETS,
    egressRequests: Math.min(budget.maxRequests, BROWSER_KERNEL_HARD_BUDGETS.egressRequests),
    wireBytes: Math.min(budget.maxEncodedBytes, BROWSER_KERNEL_HARD_BUDGETS.wireBytes),
    rssBytes: Math.min(budget.maxRssBytes, BROWSER_KERNEL_HARD_BUDGETS.rssBytes),
    wallTimeMs: Math.min(budget.maxWallMs, BROWSER_KERNEL_HARD_BUDGETS.wallTimeMs),
  });
}

function createCompositeOwner({
  sessionOwner = null,
  adapter = null,
  authorityRegistry = null,
  outerOwner = null,
  transitionAuthority = null,
  journal = null,
  secretKeys = [],
  recoveryOwner = null,
  markDestroyed = () => {},
}) {
  const seen = new Set();
  const steps = [];
  const add = (identityValue, operation) => {
    if (identityValue !== null && !seen.has(identityValue)) {
      seen.add(identityValue);
      steps.push({ operation, complete: false });
    }
  };
  add(sessionOwner, () => sessionOwner.destroy());
  add(adapter, () => adapter.close());
  add(outerOwner, () => outerOwner.destroy());
  add(transitionAuthority, () => transitionAuthority.destroy());
  add(authorityRegistry, () => authorityRegistry.destroy());
  add(journal, () => journal.close());
  add(recoveryOwner, () => recoveryOwner.destroy());
  let pending = null;
  let complete = false;
  let destroyedMarked = false;
  let secretsWiped = false;
  return Object.freeze({
    destroy() {
      if (complete) return Promise.resolve();
      if (pending === null) {
        pending = (async () => {
          if (!destroyedMarked) {
            markDestroyed();
            destroyedMarked = true;
          }
          let firstError = null;
          for (const step of steps) {
            if (step.complete) continue;
            try {
              await step.operation();
              step.complete = true;
            } catch (error) {
              firstError ??= error;
            }
          }
          if (!secretsWiped) {
            for (const key of secretKeys) key.fill(0);
            secretsWiped = true;
          }
          if (firstError) throw firstError;
          complete = true;
        })().finally(() => {
          if (!complete) pending = null;
        });
      }
      return pending;
    },
  });
}

async function cleanupPartial({
  sessionOwner = null,
  adapter = null,
  authorityRegistry = null,
  outerOwner = null,
  transitionAuthority = null,
  journal = null,
  secretKeys = [],
  recoveryOwner = null,
}) {
  const owner = createCompositeOwner({
    sessionOwner,
    adapter,
    authorityRegistry,
    outerOwner,
    transitionAuthority,
    journal,
    secretKeys,
    recoveryOwner,
  });
  try {
    await owner.destroy();
    return null;
  } catch {
    return owner;
  }
}

function strictCandidate(value, keys, field) {
  try { return exact(value, keys, field); } catch { return null; }
}

function snapshotAuthenticationCandidate(value) {
  const raw = strictCandidate(value, [
    'schema', 'leaseId', 'flowId', 'transactionId', 'observationSha256',
    'accountBindingSha256', 'targetOriginSha256',
    'credentialDispatchAttemptId', 'credentialDispatchProxySequence',
    'evidenceClass', 'sessionEvidenceSha256',
    'carrierEffectEvidenceSha256', 'effectivenessEvidenceSha256',
    'protectedResourceHmacSha256', 'journalAttemptIds',
    'sourceDocumentGeneration', 'finalDocumentGeneration',
    'sessionEffectivenessProof', 'sameContext', 'freshRead',
    'candidateOnly', 'browserAuthority',
  ], 'authentication-verification candidate');
  if (raw === null) return null;
  const { sessionEffectivenessProof, ...plain } = raw;
  try {
    return Object.freeze({
      candidate: Object.freeze({
        ...frozen(plain),
        // This is a branded, single-use proof rather than inert candidate
        // data. Preserve its identity for the verifier/consumer boundary.
        sessionEffectivenessProof,
      }),
      journalAttemptIdsFrozen: Object.isFrozen(raw.journalAttemptIds),
    });
  } catch {
    return null;
  }
}

function workerAttestationMatches(value, expectedComponents) {
  try {
    exact(value, [
      'lifecycle', 'workerImageSha256', 'browserBinarySha256', 'controllerSha256',
      'contractSha256', 'headlessMode', 'sandboxEnabled', 'displayServerPresent',
      'debugEndpointExposed', 'guestPostlaunchAttestationSha256', 'candidateOnly',
    ], 'worker attestation');
    digest(value.workerImageSha256, 'workerAttestation.workerImageSha256');
    digest(value.browserBinarySha256, 'workerAttestation.browserBinarySha256');
    digest(value.controllerSha256, 'workerAttestation.controllerSha256');
    digest(value.contractSha256, 'workerAttestation.contractSha256');
    digest(
      value.guestPostlaunchAttestationSha256,
      'workerAttestation.guestPostlaunchAttestationSha256',
    );
    return value.lifecycle === 'attested_unbound'
      && value.workerImageSha256 === expectedComponents.workerImageSha256
      && value.browserBinarySha256 === expectedComponents.browserBinarySha256
      && value.controllerSha256 === expectedComponents.controllerSha256
      && value.contractSha256 === expectedComponents.contractSha256
      && value.headlessMode === 'fully_headless'
      && value.sandboxEnabled === true
      && value.displayServerPresent === false
      && value.debugEndpointExposed === false
      && value.candidateOnly === true;
  } catch {
    return false;
  }
}

function allowLoopback(urlValue) {
  const url = new URL(urlValue);
  return url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname);
}

function journalAuthenticatesDispatchPermit(journal, permit, consumed) {
  const permitSha256 = browserKernelDispatchPermitDigest(permit);
  if (consumed.has(permitSha256)) return false;
  const durable = journal.read(permit.attemptId);
  const intent = durable?.events?.find(event => event.phase === 'dispatch_intent_durable');
  if (durable?.kind !== 'interaction' || durable.phase !== 'dispatch_intent_durable'
    || intent?.detail?.browserKernelLeaseId !== permit.leaseId
    || intent?.detail?.actionGrantSha256 !== permit.actionGrantSha256
    || intent?.detail?.preparationSha256 !== permit.preparationSha256) {
    return false;
  }
  consumed.add(permitSha256);
  return true;
}

async function prepareCompleteRuntime({
  context,
  manifest,
  store,
  outerSource,
  sessionSource,
  clock,
  newIdentity,
  runtimePolicy,
  compiledPolicy,
}) {
  const projection = contextProjection(context);
  const contextSha256 = sha256(canonicalJson(projection));
  const leaseId = identity(newIdentity(), 'leaseId');
  const nowMs = clock();
  const budgets = runtimeBudgets(compiledPolicy);
  let expiresAtMs = nowMs + budgets.wallTimeMs;
  const authorityKey = randomBytes(32);
  const registryKey = randomBytes(32);
  const commitmentKey = randomBytes(32);
  const secretKeys = [authorityKey, registryKey, commitmentKey];
  let journal = null;
  let authorityRegistry = null;
  let outer = null;
  let transitionAuthority = null;
  let session = null;
  let adapter = null;
  let runtimePolicyEnforcer = null;
  let runtimeOwner = null;
  let runtimeDeadlineTimer = null;
  let artifactAcquisitionAuthority = null;
  let applicationReadAuthority = null;
  let applicationReadExecutionPort = null;
  let authenticatedCompilerDocument = null;
  let destroyed = false;
  const onPolicyAbort = () => {
    destroyed = true;
    artifactAcquisitionAuthority?.destroy();
    applicationReadAuthority?.destroy();
    // Keep the same owner reachable on the returned bundle after a failed
    // asynchronous cleanup; explicit owner retry performs only unfinished steps.
    if (runtimeOwner !== null) void runtimeOwner.destroy().catch(() => {});
  };
  const stopPolicy = () => {
    destroyed = true;
    artifactAcquisitionAuthority?.destroy();
    applicationReadAuthority?.destroy();
    clearTimeout(runtimeDeadlineTimer);
    runtimePolicyEnforcer?.signal.removeEventListener('abort', onPolicyAbort);
    runtimePolicyEnforcer?.destroy();
  };
  const assertLive = () => {
    if (destroyed) {
      fail('browser_kernel_installed_runtime_destroyed', 'installed runtime is destroyed');
    }
    runtimePolicyEnforcer?.assertCurrent();
    if (runtimePolicyEnforcer !== null && clock() >= expiresAtMs) {
      runtimePolicyEnforcer.destroy();
      fail('browser_kernel_installed_runtime_signed_policy_expired', 'runtime contract authority expired');
    }
  };
  const commit = (label, value) => {
    assertLive();
    return createHmac('sha256', authorityKey)
      .update(`APC-BROWSER-KERNEL-INSTALLED-${label}-V1\0${canonicalJson(value)}`)
      .digest('hex');
  };

  try {
    if (Object.hasOwn(context.request, 'upstreamTlsTrust') && runtimePolicy === null) {
      fail('browser_kernel_installed_runtime_signed_policy_required', 'request-bound TLS trust requires signed runtime enforcement');
    }
    if (runtimePolicy !== null) {
      assertSignedContext(compiledPolicy, context, nowMs);
      runtimePolicyEnforcer = createBrowserKernelPrivateRuntimePolicyEnforcer({
        policy: runtimePolicy, flowId: context.request.flowId, leaseId, clock,
      });
      expiresAtMs = Math.min(expiresAtMs, runtimePolicyEnforcer.snapshot().deadlineAtMs);
      runtimePolicyEnforcer.signal.addEventListener('abort', onPolicyAbort, { once: true });
      if (expiresAtMs < runtimePolicyEnforcer.snapshot().deadlineAtMs) {
        runtimeDeadlineTimer = setTimeout(() => runtimePolicyEnforcer.destroy(),
          Math.max(1, expiresAtMs - clock()));
        runtimeDeadlineTimer.unref();
      }
      assertLive();
    }
    const journalPath = join(store.directoryPath, `${context.request.flowId}-${leaseId}.sqlite`);
    journal = new AttemptJournal(journalPath);
    authorityRegistry = new BrowserKernelAuthorityRegistry({ commitmentKey: registryKey });
    const origins = publicOrigins(context);
    const principalScopeSha256 = commit('PRINCIPAL', {
      accountBindingSha256: context.expectedAccountBindingSha256,
      credentialRefSha256: projection.credentialRefSha256,
      targetOriginSha256: context.targetOriginSha256,
    });
    const policySha256 = compiledPolicy?.policySha256 ?? commit('POLICY', {
      effectClass: 'authentication',
      allowedOriginGraphSha256: context.allowedOriginGraphSha256,
      budgets,
    });
    const authoritySha256 = commit('AUTHORITY', {
      leaseId,
      flowId: context.request.flowId,
      contextSha256,
      credentialCustodyBindingSha256: context.credentialCustodyBindingSha256,
    });
    const flowGrant = authorityRegistry.issueFlowGrant(validateBrowserKernelFlowGrant({
      schema: BROWSER_KERNEL_FLOW_GRANT_SCHEMA,
      leaseId,
      flowId: context.request.flowId,
      principalScopeSha256,
      targetOriginSha256: context.targetOriginSha256,
      intentSha256: context.request.intentSha256,
      effectClass: 'authentication',
      authoritySha256,
      policySha256,
      capabilityProfileSha256: manifest.capabilityProfileSha256,
      componentSetSha256: manifest.componentSetSha256,
      imageSha256: manifest.imageSha256,
      issuedAtMs: nowMs,
      expiresAtMs,
      budgets,
      browserAuthority: false,
    }, { nowMs }));
    transitionAuthority = createBrowserKernelInstalledTransitionAuthority({
      leaseId,
      allowedOriginSha256s: origins.map(sha256).sort(),
      allowedOriginGraphSha256: context.allowedOriginGraphSha256,
      policySha256,
      journal,
      clock,
      ...(runtimePolicy === null ? {} : { runtimePolicy }),
    });
    const transitionAuthorityPort = Object.freeze({
      authorizeTransition(candidate) {
        assertLive();
        return transitionAuthority.authorizeTransition(candidate);
      },
    });
    const outerRequestData = frozen({
      schema: 'apc-browser-kernel-installed-outer-request.v1',
      bindingSha256: commit('OUTER-BINDING', {
        contextSha256,
        leaseId,
        policySha256,
        componentSetSha256: manifest.componentSetSha256,
      }),
      leaseId,
      flowId: context.request.flowId,
      targetOrigin: new URL(context.request.targetUrl).origin,
      initialNavigationTargetUrlSha256: sha256(context.request.targetUrl),
      allowedOrigins: origins,
      allowedOriginGraphSha256: context.allowedOriginGraphSha256,
      policySha256,
      componentSetSha256: manifest.componentSetSha256,
      imageSha256: manifest.imageSha256,
      capabilityProfileSha256: manifest.capabilityProfileSha256,
      environmentProfileSha256: manifest.environmentProfileSha256,
      transitionAuthority: transitionAuthorityPort,
      issuedAtMs: nowMs,
      expiresAtMs,
      privateValuesIncluded: false,
      browserAuthority: false,
    });
    // Preserve the private resource identity. Deep-copying the enforcer would
    // destroy its brand and could accidentally serialize authority callbacks.
    const outerRequest = runtimePolicyEnforcer === null ? outerRequestData : Object.freeze({
      ...outerRequestData, runtimePolicyEnforcer,
    });
    outer = await outerSource.prepare(outerRequest);
    assertLive();

    const consumedDispatchPermits = new Set();
    adapter = new BrowserKernelProtocolAdapter({
      leaseId,
      commitPrivate: input => createHmac('sha256', commitmentKey)
        .update(`APC-BROWSER-KERNEL-INSTALLED-PRIVATE-V1\0${canonicalJson(input)}`)
        .digest('hex'),
      verifyDocumentWitness: witness => outer.witnessLedger.verifyDocumentWitness(witness),
      verifyDispatchPermit: permit => journalAuthenticatesDispatchPermit(
        journal,
        permit,
        consumedDispatchPermits,
      ),
      clock,
    });
    const adapterPort = Object.freeze({
      adaptObservation(input) {
        assertLive();
        const adapted = adapter.adaptObservation(input);
        if (input?.request?.operation !== 'state.revalidate') {
          return authorityRegistry.issueObservation(adapted);
        }
        return Object.freeze({
          observation: authorityRegistry.issueObservation(adapted.observation),
          revalidation: adapted.revalidation,
        });
      },
      createAttemptPreparation(input) {
        assertLive();
        return adapter.createAttemptPreparation(input);
      },
      materializeRevalidation(input) {
        assertLive();
        return adapter.materializeRevalidation(input);
      },
      materializeControlOperation(input) {
        assertLive();
        return adapter.materializeControlOperation(input);
      },
    });

    if (sessionSource !== null) {
      const sessionRequest = frozen({
        schema: 'apc-browser-kernel-installed-session-request.v1',
        bindingSha256: commit('SESSION-BINDING', {
          contextSha256,
          leaseId,
          accountBindingSha256: context.expectedAccountBindingSha256,
          componentSetSha256: manifest.componentSetSha256,
        }),
        leaseId,
        flowId: context.request.flowId,
        accountBindingSha256: context.expectedAccountBindingSha256,
        allowedOrigins: origins,
        componentSetSha256: manifest.componentSetSha256,
        browserBinarySha256: manifest.expectedComponents.browserBinarySha256,
        controllerSha256: manifest.expectedComponents.controllerSha256,
        environmentProfileSha256: manifest.environmentProfileSha256,
        issuedAtMs: nowMs,
        expiresAtMs,
        privateValuesIncluded: false,
        browserAuthority: false,
      });
      session = await sessionSource.prepare(sessionRequest);
      assertLive();
    }

    const navigationPermits = new Map();
    const navigationPermitSha256 = commit('NAVIGATION', {
      leaseId,
      targetUrlSha256: projection.targetUrlSha256,
      sequence: 0,
    });
    navigationPermits.set(navigationPermitSha256, Object.freeze({
      url: context.request.targetUrl,
      expiresAtMs,
    }));
    const authenticationVerificationPermitSha256 = commit(
      'AUTHENTICATION-VERIFICATION',
      { leaseId, accountBindingSha256: context.expectedAccountBindingSha256 },
    );
    const authenticationFreshnessNonceSha256 = commit(
      'AUTHENTICATION-FRESHNESS',
      { leaseId, contextSha256 },
    );
    const authenticatedReadVerifications = new Map();
    let readSequence = 0;
    const authenticatedReadAuthority = Object.freeze({
      authorize(readValue) {
        assertLive();
        const request = validateBrowserKernelProductRead(readValue, {
          allowLoopbackHttp: allowLoopback(readValue?.targetUrl),
        });
        const origin = new URL(request.targetUrl).origin;
        if (request.flowId !== context.request.flowId
          || origin !== new URL(context.request.targetUrl).origin
          || clock() >= expiresAtMs || readSequence >= 256) {
          fail(
            'browser_kernel_installed_runtime_authority_refused',
            'authenticated read is outside the current flow authority',
          );
        }
        const issuedAtMs = clock();
        const readExpiresAtMs = Math.min(
          expiresAtMs,
          issuedAtMs + BROWSER_KERNEL_POC_BUDGETS.commandDeadlineMs,
        );
        if (readExpiresAtMs <= issuedAtMs) {
          fail('browser_kernel_installed_runtime_authority_refused', 'flow authority is expired');
        }
        const sequence = readSequence;
        readSequence += 1;
        const permitSha256 = commit('AUTHENTICATED-READ-NAVIGATION', {
          leaseId,
          sequence,
          targetUrlSha256: sha256(request.targetUrl),
          intentSha256: request.intentSha256,
        });
        navigationPermits.set(permitSha256, Object.freeze({
          url: request.targetUrl,
          expiresAtMs: readExpiresAtMs,
        }));
        const verificationPermitSha256 = commit('AUTHENTICATED-READ-VERIFICATION', {
          permitSha256,
        });
        const freshnessNonceSha256 = commit('AUTHENTICATED-READ-FRESHNESS', {
          permitSha256,
        });
        authenticatedReadVerifications.set(verificationPermitSha256, Object.freeze({
          freshnessNonceSha256,
          targetUrlSha256: sha256(request.targetUrl),
          expiresAtMs: readExpiresAtMs,
        }));
        return frozen({
          schema: 'apc-browser-kernel-authenticated-read-authority.v1',
          flowId: request.flowId,
          targetUrl: request.targetUrl,
          intentSha256: request.intentSha256,
          navigationPermitSha256: permitSha256,
          verificationPermitSha256,
          freshnessNonceSha256,
          expectedAccountBindingSha256: context.expectedAccountBindingSha256,
          issuedAtMs,
          expiresAtMs: readExpiresAtMs,
          oneUse: true,
          browserAuthority: false,
        });
      },
    });
    const policyDecider = request => {
      try { assertLive(); } catch { return 'unknown'; }
      let current;
      try { current = new URL(request?.url); } catch { return 'unknown'; }
      const origin = current.origin;
      if (request?.leaseId !== leaseId || !origins.includes(origin)) {
        return 'unknown';
      }
      if (request.operation === 'acquire') {
        return artifactAcquisitionAuthority?.decide(request) ?? 'unknown';
      }
      if (request.operation === 'application_read') {
        return applicationReadAuthority?.decide(request) ?? 'unknown';
      }
      if (request.operation === 'navigate') {
        const permit = navigationPermits.get(request.permitSha256);
        if (!permit || permit.url !== request.url || permit.expiresAtMs <= clock()) {
          return 'unknown';
        }
        navigationPermits.delete(request.permitSha256);
        return 'allow_navigation';
      }
      if (request.operation !== 'classify'
        || typeof outer.witnessLedger.classifyDocument !== 'function') return 'unknown';
      const disposition = outer.witnessLedger.classifyDocument(Object.freeze({
        leaseId, documentGeneration: request.documentGeneration,
        originSha256: sha256(origin),
      }));
      if (disposition === 'challenge') return 'automation_blocked';
      return disposition === 'unchallenged'
        && origin === new URL(context.request.targetUrl).origin
        ? 'application_origin_candidate' : 'unknown';
    };

    const issueActionGrant = candidateValue => {
      assertLive();
      const candidate = strictCandidate(candidateValue, [
        'schema', 'attemptId', 'leaseId', 'actionClass', 'inputSha256',
        'authoritySha256', 'latestObservationSha256', 'candidateOnly', 'browserAuthority',
      ], 'action-grant candidate');
      const issuedAtMs = clock();
      const durable = candidate && UUID.test(candidate.attemptId ?? '')
        ? journal.read(candidate.attemptId) : null;
      const planned = durable?.events?.find(event => event.phase === 'planned') ?? null;
      if (!candidate || candidate.schema !== 'apc-browser-kernel-action-grant-candidate.v1'
        || candidate.leaseId !== leaseId || candidate.authoritySha256 !== authoritySha256
        || !['credential', 'factor_selection', 'factor', 'read'].includes(candidate.actionClass)
        || candidate.candidateOnly !== true || candidate.browserAuthority !== false
        || !UUID.test(candidate.attemptId ?? '') || !SHA256.test(candidate.inputSha256 ?? '')
        || !SHA256.test(candidate.latestObservationSha256 ?? '')
        || durable?.kind !== 'interaction' || durable.phase !== 'planned'
        || durable.inputSha256 !== candidate.inputSha256
        || planned?.detail?.browserKernelLeaseId !== leaseId
        || planned?.detail?.actionClass !== candidate.actionClass
        || planned?.detail?.authoritySha256 !== authoritySha256
        || issuedAtMs >= expiresAtMs) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'action grant candidate is detached from the current flow',
        );
      }
      return authorityRegistry.issueActionGrant(validateBrowserKernelActionGrant({
        schema: 'apc-browser-kernel-action-grant.v1',
        attemptId: candidate.attemptId,
        leaseId,
        actionClass: candidate.actionClass,
        inputSha256: candidate.inputSha256,
        authoritySha256,
        issuedAtMs,
        expiresAtMs: Math.min(
          expiresAtMs,
          issuedAtMs + BROWSER_KERNEL_POC_BUDGETS.actionDeadlineMs,
        ),
        oneUse: true,
        browserAuthority: false,
      }, { nowMs: issuedAtMs, flowGrant }));
    };

    const attestAttempt = candidateValue => {
      assertLive();
      const candidate = strictCandidate(candidateValue, [
        'schema', 'attemptId', 'leaseId', 'actionClass', 'beforeObservationSha256',
        'afterObservationSha256', 'actionOutcome', 'candidateOnly', 'browserAuthority',
      ], 'attempt-verification candidate');
      const durable = candidate && UUID.test(candidate.attemptId ?? '')
        ? journal.read(candidate.attemptId) : null;
      const intent = durable?.events?.find(
        event => event.phase === 'dispatch_intent_durable',
      ) ?? null;
      const response = durable?.events?.at(-1) ?? null;
      if (!candidate
        || candidate.schema !== 'apc-browser-kernel-attempt-verification-candidate.v1'
        || candidate.leaseId !== leaseId
        || !['credential', 'factor_selection', 'factor', 'read'].includes(candidate.actionClass)
        || !['dispatch_witnessed', 'zero_egress_witnessed'].includes(candidate.actionOutcome)
        || !SHA256.test(candidate.beforeObservationSha256 ?? '')
        || !SHA256.test(candidate.afterObservationSha256 ?? '')
        || candidate.candidateOnly !== true || candidate.browserAuthority !== false
        || durable?.kind !== 'interaction' || durable.phase !== 'response_recorded'
        || intent?.detail?.browserKernelLeaseId !== leaseId
        || intent?.detail?.actionClass !== candidate.actionClass
        || !SHA256.test(intent?.detail?.actionGrantSha256 ?? '')
        || intent?.detail?.observationSha256 !== candidate.beforeObservationSha256
        || response?.phase !== 'response_recorded'
        || response.detail?.observationSha256 !== candidate.afterObservationSha256) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'attempt verification differs from the durable APC interaction',
        );
      }
      return authorityRegistry.attestAttempt(Object.freeze({
        ...candidate,
        flowId: context.request.flowId,
        actionGrantSha256: intent.detail.actionGrantSha256,
      }));
    };

    const attestAuthenticationCandidate = async (ingress, verificationBinding) => {
      assertLive();
      const candidate = ingress?.candidate ?? null;
      const proof = candidate?.sessionEffectivenessProof;
      // Check genuine identity and the complete versioned transport binding
      // before reading proof fields. A schema string alone is never authority.
      if (!isBrowserKernelSessionEffectivenessProof(proof)
        || !browserKernelSessionEffectivenessReceiptsMatch(proof)) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authentication effectiveness proof version or binding is detached',
        );
      }
      const attempts = journal.listBrowserKernelAuthorizedInteractionAttempts(leaseId);
      const pending = attempts.filter(attempt => (
        !['verified', 'failed', 'unknown_outcome'].includes(attempt.phase)
      ));
      const verifiedCredentialAttempts = attempts.filter(attempt => {
        const planned = attempt.events.find(event => event.phase === 'planned');
        return attempt.phase === 'verified' && planned?.detail?.actionClass === 'credential';
      });
      const verifiedCredentialDispatches = verifiedCredentialAttempts.length === 1
        ? verifiedCredentialAttempts[0].events.filter(
          event => event.phase === 'dispatching',
        ) : [];
      const expectedReadOperations = [
        'browser_kernel_session_verification_candidate_stripped',
        'browser_kernel_session_verification_candidate_present',
        'browser_kernel_session_verification_fresh_browser_read',
      ];
      const readRows = Array.isArray(candidate?.journalAttemptIds)
        ? candidate.journalAttemptIds.map((attemptId, index) => {
          const attempt = journal.read(attemptId);
          const binding = journal.readReadBinding(attemptId);
          const authorization = binding
            ? journal.readOneShotReadAuthorization(binding.capabilityId) : null;
          const phases = attempt?.events?.map(event => event.phase) ?? [];
          const expectedPhases = [
            'planned', 'permit_durable', 'dispatching',
            'response_recorded', 'verified',
          ];
          const valid = attempt?.kind === 'read' && attempt.phase === 'verified'
            && binding?.attemptId === attemptId
            && binding.operationId === expectedReadOperations[index]
            && authorization?.attemptId === attemptId
            && authorization.capabilityId === binding.capabilityId
            && authorization.operationId === binding.operationId
            && authorization.resolvedRequestSha256 === binding.resolvedRequestSha256
            && phases.length === expectedPhases.length
            && phases.every((phase, phaseIndex) => phase === expectedPhases[phaseIndex]);
          return Object.freeze({ valid, attempt, binding, authorization });
        }) : [];
      if (!candidate
        || candidate.schema
          !== 'apc-browser-kernel-authentication-verification-candidate.v1'
        || candidate.leaseId !== leaseId || candidate.flowId !== context.request.flowId
        || candidate.accountBindingSha256 !== context.expectedAccountBindingSha256
        || !SHA256.test(candidate.observationSha256 ?? '')
        || candidate.transactionId !== proof?.transactionId
        || candidate.targetOriginSha256 !== context.expectedApplicationOriginSha256
        || candidate.evidenceClass !== 'credential_causal_effective_fresh_session'
        || !SHA256.test(candidate.sessionEvidenceSha256 ?? '')
        || !SHA256.test(candidate.carrierEffectEvidenceSha256 ?? '')
        || !SHA256.test(candidate.effectivenessEvidenceSha256 ?? '')
        || !SHA256.test(candidate.protectedResourceHmacSha256 ?? '')
        || !Array.isArray(candidate.journalAttemptIds)
        || ingress.journalAttemptIdsFrozen !== true
        || candidate.journalAttemptIds.length !== 3
        || new Set(candidate.journalAttemptIds).size !== 3
        || candidate.journalAttemptIds.some(item => !UUID.test(item ?? ''))
        || !Number.isSafeInteger(candidate.sourceDocumentGeneration)
        || candidate.sourceDocumentGeneration < 1
        || !Number.isSafeInteger(candidate.finalDocumentGeneration)
        || candidate.finalDocumentGeneration <= candidate.sourceDocumentGeneration
        || !isBrowserKernelSessionEffectivenessProof(proof)
        || proof.status !== 'effectiveness_verified_pending_consumption'
        || proof.leaseId !== leaseId || proof.flowId !== context.request.flowId
        || proof.targetOriginSha256 !== candidate.targetOriginSha256
        || proof.evidenceClass !== candidate.evidenceClass
        || proof.freshObservationSha256 !== candidate.observationSha256
        || proof.sessionEvidenceSha256 !== candidate.sessionEvidenceSha256
        || proof.carrierEffectEvidenceSha256
          !== candidate.carrierEffectEvidenceSha256
        || proof.effectivenessEvidenceSha256
          !== candidate.effectivenessEvidenceSha256
        || proof.protectedResourceHmacSha256
          !== candidate.protectedResourceHmacSha256
        || proof.sourceDocumentGeneration !== candidate.sourceDocumentGeneration
        || proof.finalDocumentGeneration !== candidate.finalDocumentGeneration
        || canonicalJson(proof.journalAttemptIds)
          !== canonicalJson(candidate.journalAttemptIds)
        || proof.credentialDispatchAttemptId
          !== candidate.credentialDispatchAttemptId
        || proof.credentialDispatchProxySequence
          !== candidate.credentialDispatchProxySequence
        || proof.effectTransactionReceipt?.verificationPermitSha256
          !== verificationBinding.verificationPermitSha256
        || proof.effectTransactionReceipt?.freshnessNonceSha256
          !== verificationBinding.freshnessNonceSha256
        || verifiedCredentialDispatches.length !== 1
        || !Number.isSafeInteger(
          verifiedCredentialDispatches[0]?.detail?.proxySequence,
        )
        || candidate.credentialDispatchAttemptId
          !== verifiedCredentialAttempts[0]?.attemptId
        || candidate.credentialDispatchProxySequence
          !== verifiedCredentialDispatches[0].detail.proxySequence
        || readRows.length !== 3 || readRows.some(row => !row.valid)
        || proof.effectTransactionReceipt?.expiresAtMs <= clock()
        || candidate.sameContext !== true || candidate.freshRead !== true
        || candidate.candidateOnly !== true || candidate.browserAuthority !== false
        || pending.length !== 0 || verifiedCredentialAttempts.length !== 1
        || session !== null
          && session.sessionCustody.restoreCapsuleRefSha256 !== null) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authentication verification differs from the settled APC flow',
        );
      }
      if (verificationBinding.readPermitKey !== null
        && authenticatedReadVerifications.delete(verificationBinding.readPermitKey) !== true) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authenticated read verification authority was already consumed',
        );
      }
      let consumption;
      try {
        consumption = await consumeBrowserKernelSessionEffectivenessProof(proof);
      } catch {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authentication effectiveness proof is forged, replayed, or detached',
        );
      }
      // Consumption is asynchronous. Its result is never usable after either
      // runtime or receipt authority elapsed while it was pending.
      assertLive();
      const settledNowMs = clock();
      if (settledNowMs >= expiresAtMs
        || proof.effectTransactionReceipt?.expiresAtMs <= settledNowMs) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authentication effectiveness authority expired during consumption',
        );
      }
      if (!browserKernelSessionEffectivenessReceiptsMatch(proof, consumption)
        || consumption?.status !== 'effectiveness_consumed'
        || consumption.effectivenessEvidenceSha256
          !== candidate.effectivenessEvidenceSha256
        || consumption.transactionId !== candidate.transactionId
        || canonicalJson(consumption.journalAttemptIds)
          !== canonicalJson(candidate.journalAttemptIds)) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authentication effectiveness consumption is contradictory',
        );
      }
      const {
        sessionEffectivenessProof: ignoredProof,
        ...registryCandidate
      } = candidate;
      void ignoredProof;
      const attestation = authorityRegistry.attestAuthentication(Object.freeze(registryCandidate));
      // This fact comes only after the genuine one-use effectiveness proof
      // was consumed, never from a browser's candidate state or origin match.
      authenticatedCompilerDocument = Object.freeze({
        sourceDocumentGeneration: proof.finalDocumentGeneration,
        expiresAtMs: Math.min(expiresAtMs, proof.effectTransactionReceipt.expiresAtMs),
        effectivenessEvidenceSha256: candidate.effectivenessEvidenceSha256,
        accountBindingSha256: candidate.accountBindingSha256,
      });
      return attestation;
    };

    const attestAuthentication = candidateValue => attestAuthenticationCandidate(
      snapshotAuthenticationCandidate(candidateValue),
      Object.freeze({
        verificationPermitSha256: authenticationVerificationPermitSha256,
        freshnessNonceSha256: authenticationFreshnessNonceSha256,
        readPermitKey: null,
      }),
    );

    const attestAuthenticatedRead = async candidateValue => {
      const ingress = snapshotAuthenticationCandidate(candidateValue);
      const proof = ingress?.candidate?.sessionEffectivenessProof;
      if (!isBrowserKernelSessionEffectivenessProof(proof)
        || !browserKernelSessionEffectivenessReceiptsMatch(proof)) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authenticated read effectiveness proof version or binding is detached',
        );
      }
      const readPermitKey = proof?.effectTransactionReceipt?.verificationPermitSha256;
      const readBinding = authenticatedReadVerifications.get(readPermitKey) ?? null;
      if (!readBinding
        || readBinding.freshnessNonceSha256
          !== proof?.effectTransactionReceipt?.freshnessNonceSha256
        || readBinding.expiresAtMs <= clock()) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authenticated read effectiveness authority is detached or stale',
        );
      }
      const verificationSha256 = await attestAuthenticationCandidate(
        ingress,
        Object.freeze({
          verificationPermitSha256: readPermitKey,
          freshnessNonceSha256: readBinding.freshnessNonceSha256,
          readPermitKey,
        }),
      );
      const {
        sessionEffectivenessProof: ignoredProof,
        ...candidate
      } = ingress.candidate;
      void ignoredProof;
      const accepted = authorityRegistry.verifyAuthentication(Object.freeze({
        ...candidate,
        schema: 'apc-browser-kernel-authentication-verification.v1',
        verificationSha256,
      }));
      if (accepted !== true) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'authenticated read effectiveness attestation did not settle',
        );
      }
      return candidate.effectivenessEvidenceSha256;
    };

    const createSterileAttestation = candidateValue => {
      assertLive();
      const candidate = strictCandidate(candidateValue, [
        'workerAttestation', 'targetId', 'slotId', 'flowGrant',
        'candidateOnly', 'browserAuthority',
      ], 'sterile-attestation candidate');
      let candidateFlowMatches = false;
      try {
        candidateFlowMatches = candidate !== null
          && canonicalJson(validateBrowserKernelFlowGrant(candidate.flowGrant))
            === canonicalJson(flowGrant);
      } catch {}
      if (!candidate || !candidateFlowMatches
        || candidate.candidateOnly !== true || candidate.browserAuthority !== false
        || !UUID.test(candidate.slotId ?? '') || !UUID.test(candidate.targetId ?? '')
        || !workerAttestationMatches(
          candidate.workerAttestation,
          manifest.expectedComponents,
        )) {
        fail(
          'browser_kernel_installed_runtime_authority_refused',
          'sterile attestation candidate is detached from the current flow',
        );
      }
      return authorityRegistry.issueSterileAttestation(validateBrowserKernelSterileAttestation({
        schema: 'apc-browser-kernel-sterile-attestation.v1',
        componentSetSha256: flowGrant.componentSetSha256,
        imageSha256: flowGrant.imageSha256,
        policySha256: flowGrant.policySha256,
        capabilityProfileSha256: flowGrant.capabilityProfileSha256,
        browserSandboxEnabled: true,
        outerBoundaryActive: true,
        debuggingEndpoint: 'none',
        networkAuthority: 'none',
        contextCount: 0,
        pageCount: 0,
        principalBound: false,
        profileMode: 'tmpfs',
        observedAtMs: clock(),
      }));
    };

    const owner = createCompositeOwner({
      sessionOwner: session?.owner ?? null,
      adapter,
      authorityRegistry,
      outerOwner: outer.owner,
      transitionAuthority,
      journal,
      secretKeys,
      markDestroyed: stopPolicy,
    });
    runtimeOwner = owner;
    if (outer.artifactAcquisitionPort) {
      artifactAcquisitionAuthority = createBrowserKernelPrivateArtifactAuthority({
        flowId: context.request.flowId, leaseId, intentSha256: context.request.intentSha256,
        targetOrigin: new URL(context.request.targetUrl).origin, expiresAtMs, journal,
        getOuterPort: outer.artifactAcquisitionPort,
        readAuthentication: () => {
          const authenticated = authenticatedCompilerDocument;
          if (!authenticated || outer.witnessLedger.classifyDocument?.({
            leaseId, documentGeneration: authenticated.sourceDocumentGeneration,
            originSha256: context.expectedApplicationOriginSha256,
          }) !== 'unchallenged') return null;
          return authenticated;
        },
        assertLive, clock, commit,
      });
    }
    if (outer.applicationReadAcquisitionPort) {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      const publicDer = publicKey.export({ format: 'der', type: 'spki' });
      const signer = Object.freeze({ privateKey, publicKey, generation: 1,
        publicKeySpki: publicDer.toString('base64'),
        keyId: `uwc-ed25519:${sha256(publicDer).slice(0, 32)}` });
      applicationReadExecutionPort = createVerifiedReadApplicationExecutionPort(
        new VerifiedReadEngine({ signer, journal }),
      );
      applicationReadAuthority = createBrowserKernelPrivateApplicationReadAuthority({
        flowId: context.request.flowId, leaseId, intentSha256: context.request.intentSha256,
        targetOrigin: new URL(context.request.targetUrl).origin, expiresAtMs,
        executionPort: applicationReadExecutionPort,
        getOuterPort: outer.applicationReadAcquisitionPort,
        readAuthentication: () => {
          const authenticated = authenticatedCompilerDocument;
          if (!authenticated || outer.witnessLedger.classifyDocument?.({
            leaseId, documentGeneration: authenticated.sourceDocumentGeneration,
            originSha256: context.expectedApplicationOriginSha256,
          }) !== 'unchallenged') return null;
          return authenticated;
        },
        assertLive, clock, commit,
      });
    }
    const authority = Object.freeze({ ...frozen({
      flowGrant,
      workerAuthority: {
        policySha256,
        allowedOriginGraphSha256: browserKernelProductAllowedOriginGraphSha256(context.request),
        ...(Object.hasOwn(context.request, 'upstreamTlsTrust') ? {
          upstreamTlsTrustSha256: sha256(`APC-UPSTREAM-TLS-TRUST-V1\0${canonicalJson(context.request.upstreamTlsTrust)}`),
        } : {}),
        intentSha256: context.request.intentSha256,
        authorityLeaseSha256: commit('AUTHORITY-LEASE', { leaseId, contextSha256 }),
        journalAttemptSha256: commit('JOURNAL-BINDING', {
          leaseId,
          journalPathSha256: sha256(journal.path),
        }),
      },
      bindings: {
        principalBindingSha256: principalScopeSha256,
        custodyGenerationSha256: context.credentialCustodyBindingSha256,
        authorizationLeaseSha256: commit('AUTHORIZATION-LEASE', {
          leaseId,
          authoritySha256,
        }),
      },
      navigation: {
        targetUrl: context.request.targetUrl,
        navigationPermitSha256,
      },
      verification: {
        verificationPermitSha256: authenticationVerificationPermitSha256,
        freshnessNonceSha256: authenticationFreshnessNonceSha256,
        expectedAccountBindingSha256: context.expectedAccountBindingSha256,
        expectedApplicationOriginSha256: context.expectedApplicationOriginSha256,
      },
      authenticatedReadAuthority,
      ...(artifactAcquisitionAuthority ? { artifactAcquisitionAuthority } : {}),
    }),
      // Private capability identity must survive the plain-data snapshot.
      ...(applicationReadAuthority ? { applicationReadAuthority } : {}),
      ...(applicationReadExecutionPort ? { applicationReadExecutionPort } : {}),
    });
    const verifyWhileLive = operation => value => {
      try { assertLive(); return operation(value); } catch { return false; }
    };
    const infrastructure = Object.freeze({
      journal,
      expectedComponents: manifest.expectedComponents,
      adapter: adapterPort,
      witnessLedger: outer.witnessLedger,
      authorityRegistry,
      environmentProfileSha256: manifest.environmentProfileSha256,
      policyDecider,
      containmentPort: outer.containmentPort,
      supervisorPorts: Object.freeze({
        verifyFlowGrant: verifyWhileLive(value => authorityRegistry.verifyFlowGrant(value)),
        verifyActionGrant: verifyWhileLive(value => authorityRegistry.verifyActionGrant(value)),
        verifyAuthentication: verifyWhileLive(value => authorityRegistry.verifyAuthentication(value)),
        verifyAttemptSettlement: verifyWhileLive(value => authorityRegistry.verifyAttemptSettlement(value)),
        verifySterileAttestation: verifyWhileLive(value => authorityRegistry.verifySterileAttestation(value)),
        verifyObservation: verifyWhileLive(value => authorityRegistry.verifyObservation(value)),
        verifyDispatchWitness: verifyWhileLive(value => outer.witnessLedger.verifyDispatchWitness(value)),
        verifyZeroEgressWitness: verifyWhileLive(value => outer.witnessLedger.verifyZeroEgressWitness(value)),
        verifyTeardownAttestation: value => authorityRegistry.verifyTeardownAttestation(value),
        issueTeardownAttestation: value => authorityRegistry.issueTeardownAttestation(value),
        eventSink: outer.eventSink,
        performanceSink: outer.performanceSink,
        revoke: outer.revoke,
        emergencyStop: outer.emergencyStop,
      }),
      coordinatorPorts: Object.freeze({
        issueActionGrant,
        attestAttempt,
        attestAuthentication,
        attestAuthenticatedRead,
      }),
      observerController: outer.observerController,
      createSterileAttestation,
      sessionCustody: session?.sessionCustody ?? null,
    });
    assertLive();
    return Object.freeze({ authority, infrastructure, owner });
  } catch (error) {
    stopPolicy();
    if (runtimeOwner !== null) {
      // A synchronous policy abort may already have started this exact owner.
      // Never construct a second teardown graph over the same retained resources.
      try { await runtimeOwner.destroy(); } catch { throw preserveRecovery(error, runtimeOwner); }
      throw error;
    }
    const recoveryOwner = await cleanupPartial({
      sessionOwner: session?.owner ?? null,
      adapter,
      authorityRegistry,
      outerOwner: outer?.owner ?? null,
      transitionAuthority,
      journal,
      secretKeys,
      recoveryOwner: browserKernelInstalledRuntimeBundleRecoveryOwner(error),
    });
    throw recoveryOwner === null ? error : preserveRecovery(error, recoveryOwner);
  }
}

/**
 * Installed authority/journal composition core behind APC's atomic six-role
 * runtime-bundle ABI. Every authority and account/origin binding is derived
 * from the one canonical runtime context. Six contributor prepares share one
 * complete runtime only for that exact context object; a later prepare always
 * creates a different flow runtime and reusing a flow identity fails closed.
 *
 * The remaining production join is intentionally narrow: the branded outer
 * infrastructure source must instantiate the pinned proxy/observer/containment
 * implementation and return only its fixed ports. No browser or provider is
 * started by this composition core.
 */
export function createBrowserKernelInstalledRuntimeBundleSource(value) {
  value = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_installed_runtime_bundle_invalid',
    field: 'installed runtime bundle configuration',
  });
  const keys = ['componentManifest', 'journalStore', 'outerInfrastructureSource'];
  if (Object.hasOwn(value, 'sessionCustodySource')) keys.push('sessionCustodySource');
  if (Object.hasOwn(value, 'clock')) keys.push('clock');
  if (Object.hasOwn(value, 'newIdentity')) keys.push('newIdentity');
  if (Object.hasOwn(value, 'runtimePolicy')) keys.push('runtimePolicy');
  exact(value, keys, 'installed runtime bundle configuration');
  const manifest = componentManifest(value.componentManifest);
  const runtimePolicy = Object.hasOwn(value, 'runtimePolicy') ? value.runtimePolicy : null;
  const compiledPolicy = runtimePolicy === null ? null : checkedSignedManifest(runtimePolicy, manifest);
  if (Object.hasOwn(value, 'runtimePolicy') && runtimePolicy === null) {
    fail('browser_kernel_installed_runtime_signed_policy_required', 'signed runtime policy cannot be null');
  }
  const store = journalStore(value.journalStore);
  const outerSource = source(
    value.outerInfrastructureSource,
    OUTER_INFRASTRUCTURE_SOURCES,
    'outerInfrastructureSource',
  );
  const sessionSource = Object.hasOwn(value, 'sessionCustodySource')
    ? source(value.sessionCustodySource, SESSION_CUSTODY_SOURCES, 'sessionCustodySource')
    : null;
  const clock = checkedClock(Object.hasOwn(value, 'clock') ? value.clock : WALL_NOW, 'clock');
  const newIdentity = Object.hasOwn(value, 'newIdentity')
    ? checkedIdentitySource(value.newIdentity) : randomUUID;
  const runtimes = new WeakMap();
  const consumedFlows = new Map();
  const complete = context => {
    let prepared = runtimes.get(context);
    if (prepared !== undefined) return prepared;
    if (compiledPolicy !== null) {
      assertSignedContext(compiledPolicy, context, clock());
      assertBrowserKernelPrivateRuntimePolicyDurableConsumption(runtimePolicy);
    }
    const projection = contextProjection(context);
    const contextSha256 = sha256(canonicalJson(projection));
    const prior = consumedFlows.get(context.request.flowId);
    if (prior !== undefined) {
      fail(
        prior === contextSha256
          ? 'browser_kernel_installed_runtime_context_replay'
          : 'browser_kernel_installed_runtime_context_swap',
        'product flow identity cannot prepare another installed runtime context',
      );
    }
    if (consumedFlows.size >= MAX_CONSUMED_FLOWS) {
      fail(
        'browser_kernel_installed_runtime_capacity_exceeded',
        'installed runtime flow identity capacity is exhausted',
      );
    }
    consumedFlows.set(context.request.flowId, contextSha256);
    prepared = prepareCompleteRuntime({
      context,
      manifest,
      store,
      outerSource,
      sessionSource,
      clock,
      newIdentity,
      runtimePolicy,
      compiledPolicy,
    });
    runtimes.set(context, prepared);
    return prepared;
  };
  const preparedPart = (valuePart, owner) => Object.freeze({
    value: Object.freeze(valuePart),
    owner,
  });
  return createBrowserKernelProductRuntimeBundleSource({
    componentSource: createBrowserKernelProductComponentSource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          expectedComponents: runtime.infrastructure.expectedComponents,
        }, runtime.owner);
      },
    }),
    environmentSource: createBrowserKernelProductEnvironmentSource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          environmentProfileSha256: runtime.infrastructure.environmentProfileSha256,
        }, runtime.owner);
      },
    }),
    journalSource: createBrowserKernelProductJournalSource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          journal: runtime.infrastructure.journal,
          adapter: runtime.infrastructure.adapter,
        }, runtime.owner);
      },
    }),
    authorityCustodySource: createBrowserKernelProductAuthorityCustodySource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          authority: runtime.authority,
          authorityRegistry: runtime.infrastructure.authorityRegistry,
          policyDecider: runtime.infrastructure.policyDecider,
          coordinatorPorts: runtime.infrastructure.coordinatorPorts,
        }, runtime.owner);
      },
    }),
    outerBoundarySource: createBrowserKernelProductOuterBoundarySource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          witnessLedger: runtime.infrastructure.witnessLedger,
          containmentPort: runtime.infrastructure.containmentPort,
          supervisorPorts: runtime.infrastructure.supervisorPorts,
          observerController: runtime.infrastructure.observerController,
          createSterileAttestation: runtime.infrastructure.createSterileAttestation,
        }, runtime.owner);
      },
    }),
    sessionCustodySource: createBrowserKernelProductSessionCustodySource({
      prepare: async context => {
        const runtime = await complete(context);
        return preparedPart({
          sessionCustody: runtime.infrastructure.sessionCustody,
        }, runtime.owner);
      },
    }),
  });
}

export function browserKernelInstalledRuntimeBundleVersion() {
  return 'b4-browser-kernel-installed-runtime-bundle-core-v1';
}
