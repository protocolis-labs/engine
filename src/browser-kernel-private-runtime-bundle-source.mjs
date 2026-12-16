import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  browserKernelUpstreamTlsTrustDigest,
  snapshotBrowserKernelUpstreamTlsTrust,
} from './browser-kernel-upstream-tls-trust.mjs';
import { isBrowserKernelPrivateApplicationReadAuthority } from './browser-kernel-private-application-read-authority.mjs';
import { isVerifiedReadApplicationExecutionPort } from './verified-read-engine.mjs';
import { BrowserKernelProductRuntimeBundleSourceError, exact, checkedOwner, createRuntimeOwner,
  preserveRecovery, forgetRecovery, browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-recovery.mjs';
export { BrowserKernelProductRuntimeBundleSourceError, browserKernelProductRuntimeBundleSourceRecoveryOwner,
  retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-recovery.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const ROLES = Object.freeze(['component', 'authority_custody', 'journal', 'outer_boundary', 'session_custody', 'environment']);
const ROLE_SOURCES = new Map(ROLES.map(role => [role, new WeakSet()]));
const BUNDLE_SOURCES = new WeakSet();
function fail(code, message) { throw new BrowserKernelProductRuntimeBundleSourceError(code, message); }
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }

function dataObject(value, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || utilTypes.isProxy(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is not a plain data object`);
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has a symbol field`);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) {
      fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has an accessor or hidden field`);
    }
  }
  return value;
}

function snapshotBrowserKernelPlainData(value, field, state = { nodes: 0, stack: new Set() }, depth = 0) {
  if (depth > 16 || ++state.nodes > 512) fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} exceeds plain-data bounds`);
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0)) fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has an invalid number`);
    return value;
  }
  if (!value || typeof value !== 'object' || utilTypes.isProxy(value) || state.stack.has(value)) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is not plain data`);
  }
  state.stack.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) {
        fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is not a dense plain array`);
      }
      return Object.freeze(Array.from({ length: value.length }, (_unused, index) => {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set) {
          fail('browser_kernel_product_runtime_bundle_source_invalid', `${field}[${index}] has an accessor`);
        }
        return snapshotBrowserKernelPlainData(descriptor.value, `${field}[${index}]`, state, depth + 1);
      }));
    }
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
      fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is not a plain object`);
    }
    const output = {};
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== 'string') fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} has a symbol field`);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || !descriptor.enumerable) {
        fail('browser_kernel_product_runtime_bundle_source_invalid', `${field}.${key} has an accessor or hidden field`);
      }
      output[key] = snapshotBrowserKernelPlainData(descriptor.value, `${field}.${key}`, state, depth + 1);
    }
    return Object.freeze(output);
  } finally { state.stack.delete(value); }
}

function array(value, field, maximum) {
  if (!Array.isArray(value) || utilTypes.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype
    || value.length > maximum || Reflect.ownKeys(value).length !== value.length + 1) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is invalid`);
  }
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set) {
      fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is invalid`);
    }
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function text(value, field, maximum = 4096) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is invalid`);
  }
  return value;
}

function canonicalOrigin(value, field) {
  const source = text(value, field, 512);
  let parsed;
  try { parsed = new URL(source); } catch { fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is invalid`); }
  const fixture = parsed.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(parsed.hostname);
  if ((!fixture && parsed.protocol !== 'https:') || parsed.origin !== source || parsed.username || parsed.password
    || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} must be one canonical admitted origin`);
  }
  return parsed.origin;
}

function checkedRequest(value) {
  // Detach before selecting the versioned exact shape. A context may be
  // carried through several private contributors; no contributor may use an
  // accessor or proxy to erase v2 TLS material after schema dispatch.
  value = snapshotBrowserKernelPlainData(value, 'product request');
  const v2 = value?.schema === 'apc-browser-kernel-product-start.v2';
  exact(value, [
    'schema', 'flowId', 'targetUrl', 'credentialOrigin', 'allowedOrigins',
    'credentialRef', 'intentSha256', 'accountBindingSha256',
    ...(v2 ? ['upstreamTlsTrust'] : []),
  ], 'product request');
  const targetUrl = text(value.targetUrl, 'targetUrl');
  let target;
  try { target = new URL(targetUrl); } catch { fail('browser_kernel_product_runtime_bundle_source_invalid', 'targetUrl is invalid'); }
  const fixture = target.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(target.hostname);
  const allowedOrigins = array(value.allowedOrigins, 'allowedOrigins', 16).map((origin, index) => canonicalOrigin(origin, `allowedOrigins[${index}]`));
  if ((!v2 && value.schema !== 'apc-browser-kernel-product-start.v1') || (!fixture && target.protocol !== 'https:')
    || target.href !== targetUrl || target.username || target.password || target.hash
    || new Set(allowedOrigins).size !== allowedOrigins.length) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', 'product request is invalid');
  }
  const credentialOrigin = canonicalOrigin(value.credentialOrigin, 'credentialOrigin');
  const origins = Object.freeze([...new Set([target.origin, credentialOrigin, ...allowedOrigins])].sort());
  let upstreamTlsTrust;
  if (v2) {
    try {
      upstreamTlsTrust = snapshotBrowserKernelUpstreamTlsTrust(value.upstreamTlsTrust, origins);
    } catch {
      fail('browser_kernel_product_runtime_bundle_source_invalid', 'upstream TLS trust is invalid');
    }
  }
  return Object.freeze({
    schema: value.schema,
    flowId: text(value.flowId, 'flowId', 256), targetUrl, credentialOrigin,
    allowedOrigins: Object.freeze(allowedOrigins), credentialRef: text(value.credentialRef, 'credentialRef', 512),
    intentSha256: digest(value.intentSha256, 'intentSha256'), accountBindingSha256: digest(value.accountBindingSha256, 'accountBindingSha256'),
    ...(v2 ? { upstreamTlsTrust } : {}),
  });
}

function upstreamTlsTrustSha256(request) {
  if (request.schema !== 'apc-browser-kernel-product-start.v2') return null;
  const origins = Object.freeze([...new Set([
    new URL(request.targetUrl).origin, request.credentialOrigin, ...request.allowedOrigins,
  ])].sort());
  return browserKernelUpstreamTlsTrustDigest(request.upstreamTlsTrust, origins);
}

export function browserKernelProductAllowedOriginGraphSha256(requestValue) {
  const request = checkedRequest(requestValue);
  return sha256(canonicalJson({
    schema: 'apc-browser-kernel-allowed-origin-graph.v1', targetOrigin: new URL(request.targetUrl).origin,
    credentialOrigin: request.credentialOrigin,
    allowedOrigins: [...new Set([new URL(request.targetUrl).origin, request.credentialOrigin, ...request.allowedOrigins])].sort(),
  }));
}

function checkedContext(value) {
  exact(value, ['schema', 'request', 'credentialSlots', 'credentialCustodyBindingSha256', 'privateValuesIncluded', 'browserAuthority'], 'runtime-plan context');
  if (value.schema !== 'apc-browser-kernel-runtime-plan-input.v1' || value.privateValuesIncluded !== false || value.browserAuthority !== false) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', 'runtime-plan context is invalid');
  }
  const request = checkedRequest(value.request);
  const credentialSlots = snapshotBrowserKernelPlainData(value.credentialSlots, 'credentialSlots');
  array(credentialSlots, 'credentialSlots', 2);
  if (credentialSlots.length !== 2) fail('browser_kernel_product_runtime_bundle_source_invalid', 'runtime-plan context is invalid');
  try { canonicalJson(credentialSlots, { maxDepth: 8, maxNodes: 64, maxBytes: 16 * 1024 }); } catch { fail('browser_kernel_product_runtime_bundle_source_invalid', 'credentialSlots are invalid'); }
  const targetOriginSha256 = sha256(new URL(request.targetUrl).origin);
  return Object.freeze({
    schema: 'apc-browser-kernel-product-runtime-bundle-context.v1', request,
    credentialSlots,
    credentialCustodyBindingSha256: digest(value.credentialCustodyBindingSha256, 'credentialCustodyBindingSha256'),
    targetOriginSha256, expectedApplicationOriginSha256: targetOriginSha256,
    expectedAccountBindingSha256: request.accountBindingSha256, allowedOriginGraphSha256: browserKernelProductAllowedOriginGraphSha256(request),
    privateValuesIncluded: false, browserAuthority: false,
  });
}

function checkedPreparedPart(value, field) {
  exact(value, ['value', 'owner'], field);
  return Object.freeze({ value: value.value, owner: checkedOwner(value.owner, `${field}.owner`) });
}

function candidateOwner(value, field) {
  try {
    dataObject(value, `${field} candidate`);
    if (!Object.hasOwn(value, 'owner')) return null;
    return checkedOwner(value.owner, `${field}.owner`);
  } catch { return null; }
}

function createRoleSource(role, configurationValue) {
  const configuration = exact(configurationValue, ['prepare'], `${role} source configuration`);
  if (!ROLE_SOURCES.has(role) || typeof configuration.prepare !== 'function') {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${role} source prepare must be APC-owned`);
  }
  const prepare = configuration.prepare;
  const source = Object.freeze({
    async prepare(context) {
      const candidate = await prepare(context);
      const retainedOwner = candidateOwner(candidate, `${role} source result`);
      try { return checkedPreparedPart(candidate, `${role} source result`); } catch (error) {
        if (!retainedOwner) throw error;
        const recoveryOwner = createRuntimeOwner([retainedOwner]);
        try { await recoveryOwner.destroy(); } catch { throw preserveRecovery(error, recoveryOwner); }
        throw error;
      }
    },
  });
  ROLE_SOURCES.get(role).add(source);
  return source;
}

export const createBrowserKernelProductComponentSource = configuration => createRoleSource('component', configuration);
export const createBrowserKernelProductAuthorityCustodySource = configuration => createRoleSource('authority_custody', configuration);
export const createBrowserKernelProductJournalSource = configuration => createRoleSource('journal', configuration);
export const createBrowserKernelProductOuterBoundarySource = configuration => createRoleSource('outer_boundary', configuration);
export const createBrowserKernelProductSessionCustodySource = configuration => createRoleSource('session_custody', configuration);
export const createBrowserKernelProductEnvironmentSource = configuration => createRoleSource('environment', configuration);

function roleSource(value, role, field) {
  if (!value || typeof value !== 'object' || utilTypes.isProxy(value) || !ROLE_SOURCES.get(role).has(value)) {
    fail('browser_kernel_product_runtime_bundle_source_invalid', `${field} is not the APC-owned ${role} source`);
  }
  return value;
}

function valueFor(part, keys, field) { return exact(part.value, keys, field); }

function checkedAuthority(value, context) {
  exact(value, ['flowGrant', 'workerAuthority', 'bindings', 'navigation', 'verification', 'authenticatedReadAuthority',
    ...(Object.hasOwn(value ?? {}, 'artifactAcquisitionAuthority') ? ['artifactAcquisitionAuthority'] : []),
    ...(Object.hasOwn(value ?? {}, 'applicationReadAuthority') ? ['applicationReadAuthority'] : []),
    ...(Object.hasOwn(value ?? {}, 'applicationReadExecutionPort') ? ['applicationReadExecutionPort'] : [])], 'authority bundle');
  let artifactAcquisitionAuthority = null;
  if (Object.hasOwn(value, 'artifactAcquisitionAuthority')) {
    const source = dataObject(value.artifactAcquisitionAuthority, 'artifact acquisition authority');
    const names = ['prepare', 'dispatch', 'consume', 'abandon', 'destroy', 'decide', 'takeChallengeOutcome'];
    exact(source, names, 'artifact acquisition authority');
    if (names.some(name => typeof source[name] !== 'function')) {
      fail('browser_kernel_product_runtime_bundle_authority_detached', 'artifact authority is incomplete');
    }
    artifactAcquisitionAuthority = Object.freeze(Object.fromEntries(names.map(name => [name, source[name].bind(source)])));
  }
  const applicationReadAuthority = Object.hasOwn(value, 'applicationReadAuthority')
    ? value.applicationReadAuthority : null;
  const applicationReadExecutionPort = Object.hasOwn(value, 'applicationReadExecutionPort')
    ? value.applicationReadExecutionPort : null;
  if ((applicationReadAuthority === null) !== (applicationReadExecutionPort === null)
    || (applicationReadAuthority !== null
      && (!isBrowserKernelPrivateApplicationReadAuthority(applicationReadAuthority)
        || !isVerifiedReadApplicationExecutionPort(applicationReadExecutionPort)))) {
    fail('browser_kernel_product_runtime_bundle_authority_detached',
      'application-read authority and execution port must be an exact branded pair');
  }
  const flowGrant = dataObject(value.flowGrant, 'authority flow grant');
  const workerAuthority = dataObject(value.workerAuthority, 'worker authority');
  const bindings = dataObject(value.bindings, 'authority bindings');
  const navigation = dataObject(value.navigation, 'authority navigation');
  const verification = dataObject(value.verification, 'authority verification');
  const authenticatedReadAuthority = dataObject(value.authenticatedReadAuthority, 'authenticated read authority');
  const trustSha256 = upstreamTlsTrustSha256(context.request);
  if (flowGrant.flowId !== context.request.flowId || flowGrant.intentSha256 !== context.request.intentSha256
    || flowGrant.targetOriginSha256 !== context.targetOriginSha256 || flowGrant.browserAuthority !== false
    || workerAuthority.intentSha256 !== context.request.intentSha256 || workerAuthority.policySha256 !== flowGrant.policySha256
    || workerAuthority.allowedOriginGraphSha256 !== context.allowedOriginGraphSha256
    || bindings.custodyGenerationSha256 !== context.credentialCustodyBindingSha256 || navigation.targetUrl !== context.request.targetUrl
    || verification.expectedAccountBindingSha256 !== context.expectedAccountBindingSha256
    || verification.expectedApplicationOriginSha256 !== context.expectedApplicationOriginSha256
    || (trustSha256 !== null && workerAuthority.upstreamTlsTrustSha256 !== trustSha256)
    || (trustSha256 === null && Object.hasOwn(workerAuthority, 'upstreamTlsTrustSha256'))
    || typeof authenticatedReadAuthority.authorize !== 'function') {
    fail('browser_kernel_product_runtime_bundle_authority_detached', 'runtime authority differs from the derived account and origin graph');
  }
  return Object.freeze({
    flowGrant: snapshotBrowserKernelPlainData(flowGrant, 'authority flow grant'),
    workerAuthority: snapshotBrowserKernelPlainData(workerAuthority, 'worker authority'),
    bindings: snapshotBrowserKernelPlainData(bindings, 'authority bindings'),
    navigation: snapshotBrowserKernelPlainData(navigation, 'authority navigation'),
    verification: snapshotBrowserKernelPlainData(verification, 'authority verification'),
    authenticatedReadAuthority: Object.freeze({ authorize: authenticatedReadAuthority.authorize.bind(authenticatedReadAuthority) }),
    ...(artifactAcquisitionAuthority ? { artifactAcquisitionAuthority } : {}),
    ...(applicationReadAuthority ? { applicationReadAuthority } : {}),
    ...(applicationReadExecutionPort ? { applicationReadExecutionPort } : {}),
  });
}

async function cleanupPreparedOwners(parts, primaryError) {
  const nestedRecovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(primaryError);
  const recoveryOwner = createRuntimeOwner([...parts.map(part => part.owner), nestedRecovery]);
  try {
    await recoveryOwner.destroy();
    forgetRecovery(primaryError);
    return null;
  } catch { return preserveRecovery(primaryError, recoveryOwner); }
}

export function createBrowserKernelProductRuntimeBundleSource(configurationValue) {
  const configuration = exact(configurationValue, ['componentSource', 'authorityCustodySource', 'journalSource', 'outerBoundarySource', 'sessionCustodySource', 'environmentSource'], 'runtime bundle source configuration');
  const sources = Object.freeze({
    component: roleSource(configuration.componentSource, 'component', 'componentSource'),
    authorityCustody: roleSource(configuration.authorityCustodySource, 'authority_custody', 'authorityCustodySource'),
    journal: roleSource(configuration.journalSource, 'journal', 'journalSource'),
    outerBoundary: roleSource(configuration.outerBoundarySource, 'outer_boundary', 'outerBoundarySource'),
    sessionCustody: roleSource(configuration.sessionCustodySource, 'session_custody', 'sessionCustodySource'),
    environment: roleSource(configuration.environmentSource, 'environment', 'environmentSource'),
  });
  const source = Object.freeze({
    async prepare(contextValue) {
      const context = checkedContext(contextValue);
      const parts = [];
      try {
        const component = await sources.component.prepare(context); parts.push(component);
        const environment = await sources.environment.prepare(context); parts.push(environment);
        const journal = await sources.journal.prepare(context); parts.push(journal);
        const authorityCustody = await sources.authorityCustody.prepare(context); parts.push(authorityCustody);
        const outerBoundary = await sources.outerBoundary.prepare(context); parts.push(outerBoundary);
        const sessionCustody = await sources.sessionCustody.prepare(context); parts.push(sessionCustody);
        const authorityValue = valueFor(authorityCustody, ['authority', 'authorityRegistry', 'policyDecider', 'coordinatorPorts'], 'authority/custody value');
        const componentValue = valueFor(component, ['expectedComponents'], 'component value');
        const environmentValue = valueFor(environment, ['environmentProfileSha256'], 'environment value'); digest(environmentValue.environmentProfileSha256, 'environmentProfileSha256');
        const journalValue = valueFor(journal, ['journal', 'adapter'], 'journal value');
        const outerValue = valueFor(outerBoundary, ['witnessLedger', 'containmentPort', 'supervisorPorts', 'observerController', 'createSterileAttestation',
          ...(Object.hasOwn(outerBoundary.value, 'applicationReadAcquisitionPort') ? ['applicationReadAcquisitionPort'] : [])], 'outer-boundary value');
        const sessionValue = valueFor(sessionCustody, ['sessionCustody'], 'session-custody value');
        if (sessionValue.sessionCustody !== null && (!sessionValue.sessionCustody || typeof sessionValue.sessionCustody !== 'object' || utilTypes.isProxy(sessionValue.sessionCustody))) {
          fail('browser_kernel_product_runtime_bundle_source_invalid', 'session custody must be explicit or disabled');
        }
        const authority = checkedAuthority(authorityValue.authority, context);
        return Object.freeze({
          authority,
          infrastructure: Object.freeze({ journal: journalValue.journal, expectedComponents: componentValue.expectedComponents, adapter: journalValue.adapter,
            witnessLedger: outerValue.witnessLedger, authorityRegistry: authorityValue.authorityRegistry, environmentProfileSha256: environmentValue.environmentProfileSha256,
            policyDecider: authorityValue.policyDecider, containmentPort: outerValue.containmentPort, supervisorPorts: outerValue.supervisorPorts,
            coordinatorPorts: authorityValue.coordinatorPorts, observerController: outerValue.observerController, createSterileAttestation: outerValue.createSterileAttestation,
            ...(Object.hasOwn(outerValue, 'applicationReadAcquisitionPort') ? { applicationReadAcquisitionPort: outerValue.applicationReadAcquisitionPort } : {}),
            ...(sessionValue.sessionCustody === null ? {} : { sessionCustody: sessionValue.sessionCustody }), }),
          runtimeOwner: createRuntimeOwner(parts.map(part => part.owner)),
        });
      } catch (error) {
        throw (await cleanupPreparedOwners(parts, error)) ?? error;
      }
    },
  });
  BUNDLE_SOURCES.add(source);
  return source;
}

export function isBrowserKernelProductRuntimeBundleSource(value) {
  return Boolean(value && typeof value === 'object' && !utilTypes.isProxy(value) && BUNDLE_SOURCES.has(value));
}

export function browserKernelProductRuntimeBundleSourceVersion() { return 'b4-browser-kernel-product-runtime-bundle-source-v1'; }
