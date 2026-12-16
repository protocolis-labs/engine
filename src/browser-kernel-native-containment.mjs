import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelGuestContainmentAttestation } from './browser-kernel-guest-containment.mjs';
import { isBrowserKernelGuardianEvidenceVerifier } from './browser-kernel-guardian-evidence.mjs';
import { BROWSER_KERNEL_GUARDIAN_SHIM_PATH } from './browser-kernel-guardian-launch-identity.mjs';
import {
  settleBrowserKernelPortValue, snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const STAGES = Object.freeze(['prelaunch', 'postlaunch', 'guest_teardown']);
const MAX_DEADLINE_MS = 90_000;

export class BrowserKernelNativeContainmentError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelNativeContainmentError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelNativeContainmentError(code, message);
}

function snapshot(value) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_native_containment_shape_invalid',
    field: 'native containment data',
  });
}

function legacyGuestFacts(attestation) {
  const excluded = new Set([
    'schema', 'leaseId', 'targetBindingSha256', 'planSha256', 'sequence',
    'components', 'candidateOnly', 'browserAuthority', 'guardianEvidence',
  ]);
  return Object.freeze({
    ...Object.fromEntries(Object.entries(attestation).filter(([key]) => !excluded.has(key))),
    schema: 'apc-browser-kernel-guest-containment-facts.v1',
  });
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_native_containment_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_native_containment_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_native_containment_shape_invalid', `${field} is outside its bound`);
  }
  return value;
}

function exactComponents(value) {
  exact(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'component set');
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [
    key, digest(item, `component set.${key}`),
  ])));
}

function exactExpected(value) {
  exact(value, [
    'components', 'capabilityProfileSha256', 'firecrackerSha256', 'jailerSha256',
    'seccompFilterSha256', 'guestKernelSha256', 'rootfsSha256', 'guestUid', 'guestGid',
    'maxBrowserProcesses', 'maxResidentBytes', 'maxProfileBytes',
  ], 'native containment expectation');
  return Object.freeze({
    components: exactComponents(value.components),
    capabilityProfileSha256: digest(value.capabilityProfileSha256, 'capabilityProfileSha256'),
    firecrackerSha256: digest(value.firecrackerSha256, 'firecrackerSha256'),
    jailerSha256: digest(value.jailerSha256, 'jailerSha256'),
    seccompFilterSha256: digest(value.seccompFilterSha256, 'seccompFilterSha256'),
    guestKernelSha256: digest(value.guestKernelSha256, 'guestKernelSha256'),
    rootfsSha256: digest(value.rootfsSha256, 'rootfsSha256'),
    guestUid: integer(value.guestUid, 'guestUid', { minimum: 1, maximum: 65_535 }),
    guestGid: integer(value.guestGid, 'guestGid', { minimum: 1, maximum: 65_535 }),
    maxBrowserProcesses: integer(value.maxBrowserProcesses, 'maxBrowserProcesses', {
      minimum: 1, maximum: 256,
    }),
    maxResidentBytes: integer(value.maxResidentBytes, 'maxResidentBytes', {
      minimum: 128 * 1_024 * 1_024, maximum: 8 * 1_024 * 1_024 * 1_024,
    }),
    maxProfileBytes: integer(value.maxProfileBytes, 'maxProfileBytes', {
      minimum: 16 * 1_024 * 1_024, maximum: 2 * 1_024 * 1_024 * 1_024,
    }),
  });
}

function exactHeader(value, {
  stage, leaseId, targetBindingSha256, planSha256, sequence, clock,
}) {
  if (value.schema !== 'apc-browser-kernel-native-containment-evidence.v1'
    || value.stage !== stage || value.leaseId !== leaseId
    || value.targetBindingSha256 !== targetBindingSha256 || value.planSha256 !== planSha256
    || value.sequence !== sequence
    || !Number.isSafeInteger(value.observedAtMs)
    || value.observedAtMs > clock() || value.observedAtMs < clock() - 30_000) {
    fail(
      'browser_kernel_native_containment_evidence_invalid',
      'native containment evidence is stale, detached, or malformed',
    );
  }
}

function validatePrelaunch(value, context) {
  exact(value, [
    'schema', 'stage', 'leaseId', 'targetBindingSha256', 'planSha256',
    'sequence', 'observedAtMs',
    'hostOs', 'hostArchitecture', 'kvmAvailable', 'kvmApiVersion',
    'firecrackerSha256', 'jailerSha256', 'seccompFilterSha256',
    'guestKernelSha256', 'rootfsSha256', 'rootfsReadOnly', 'workerImageSha256',
    'capabilityProfileSha256', 'jailerInputsReadOnly', 'principalFlowExclusive',
    'networkMode', 'externalListenerCount', 'displayServerPresent',
  ], 'prelaunch evidence');
  exactHeader(value, context);
  const expected = context.expected;
  if (value.hostOs !== 'linux' || value.hostArchitecture !== 'x86_64'
    || value.kvmAvailable !== true || value.kvmApiVersion !== 12
    || value.firecrackerSha256 !== expected.firecrackerSha256
    || value.jailerSha256 !== expected.jailerSha256
    || value.seccompFilterSha256 !== expected.seccompFilterSha256
    || value.guestKernelSha256 !== expected.guestKernelSha256
    || value.rootfsSha256 !== expected.rootfsSha256 || value.rootfsReadOnly !== true
    || value.workerImageSha256 !== expected.components.workerImageSha256
    || value.capabilityProfileSha256 !== expected.capabilityProfileSha256
    || value.jailerInputsReadOnly !== true || value.principalFlowExclusive !== true
    || value.networkMode !== 'proxy_vsock_only' || value.externalListenerCount !== 0
    || value.displayServerPresent !== false) {
    fail('browser_kernel_native_containment_unproved', 'native prelaunch containment is unproved');
  }
  return Object.freeze({ ...value });
}

function validatePostlaunch(value, context) {
  exact(value, [
    'schema', 'stage', 'leaseId', 'targetBindingSha256', 'planSha256',
    'sequence', 'observedAtMs', 'microvmRunning', 'jailerBoundaryActive',
    'firecrackerSeccompLevel', 'proxyOnlyEgress', 'externalListenerCount',
  ], 'postlaunch evidence');
  exactHeader(value, context);
  if (value.microvmRunning !== true || value.jailerBoundaryActive !== true
    || value.firecrackerSeccompLevel !== 2 || value.proxyOnlyEgress !== true
    || value.externalListenerCount !== 0) {
    fail('browser_kernel_native_containment_unproved', 'outer postlaunch containment is unproved');
  }
  return Object.freeze({ ...value });
}

function checkedGuestAttestation(candidate, context, stage) {
  exact(candidate, ['attestation', 'deadlineAtMs'], `${stage} candidate`);
  try {
    return validateBrowserKernelGuestContainmentAttestation(candidate.attestation, {
      stage,
      leaseId: context.leaseId,
      targetBindingSha256: context.targetBindingSha256,
      planSha256: context.planSha256,
      sequence: context.sequence,
      components: context.expected.components,
      deadlineAtMs: candidate.deadlineAtMs,
      nowMs: context.clock(),
    });
  } catch {
    fail(
      'browser_kernel_native_containment_evidence_invalid',
      'guest containment attestation is stale, detached, or malformed',
    );
  }
}

function validateGuestPostlaunch(candidate, context) {
  const value = checkedGuestAttestation(candidate, context, 'postlaunch');
  const expected = context.expected;
  if (value.browserBinarySha256 !== expected.components.browserBinarySha256
    || value.guestUid !== expected.guestUid || value.guestGid !== expected.guestGid
    || value.rootMountReadOnly !== true || value.profileMode !== 'tmpfs'
    || value.profileBytes > expected.maxProfileBytes
    || value.browserResidentBytes > expected.maxResidentBytes
    || value.browserProcessCount > expected.maxBrowserProcesses
    || value.sandboxedProcessCount < 1 || value.seccompBpfProcessCount < 1
    || value.privateDebugPipe !== true || value.debugEndpointExposed !== false
    || value.forbiddenArgvPresent !== false
    || value.thirdPartyStoragePartitioningEnabled !== true
    || value.unsafeSwiftShaderEnabled !== false || value.displayServerPresent !== false
    || value.contextCount !== 0 || value.pageCount !== 0) {
    fail('browser_kernel_native_containment_unproved', 'guest postlaunch containment is unproved');
  }
  return value;
}

function validateGuestTeardown(candidate, context) {
  const value = checkedGuestAttestation(candidate, context, 'guest_teardown');
  if (value.browserProcessCount !== 0 || value.contextCount !== 0
    || value.pageCount !== 0 || value.profilePathGone !== true
    || value.privateDebugPipeClosed !== true) {
    fail('browser_kernel_native_containment_unproved', 'guest browser teardown is unproved');
  }
  return value;
}

function evidenceDigest(value) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-NATIVE-CONTAINMENT-EVIDENCE-V1\0${canonicalJson(value)}`)
    .digest('hex');
}

async function bounded(promise, deadlineAtMs, clock) {
  // Own genuine async failures before clock/timer setup; arbitrary objects
  // stay wrapped rather than invoking their then getter during assimilation.
  const owned = settleBrowserKernelPortValue(promise);
  owned.catch(() => {});
  const remaining = deadlineAtMs - clock();
  if (!Number.isSafeInteger(remaining) || remaining < 1 || remaining > MAX_DEADLINE_MS) {
    fail('browser_kernel_native_containment_not_current', 'containment deadline is invalid');
  }
  let timer;
  try {
    return await Promise.race([
      owned,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BrowserKernelNativeContainmentError(
          'browser_kernel_native_containment_timeout',
          'native containment observation exceeded its deadline',
        )), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * APC-side verifier for a native Linux/amd64 Browser Kernel target.
 *
 * The target/worker receives only the legacy fixed verdict expected by the
 * containment channel. Raw host facts come from a separate APC-admitted port,
 * are authenticated independently, and never become browser authority.
 */
export class BrowserKernelNativeContainmentVerifier {
  #clock;
  #expected;
  #failed = false;
  #verifying = false;
  #guardian;
  #lastNow = null;
  #profileIdentitySha256 = null;
  #leaseId;
  #observe;
  #planSha256;
  #sequence = 0;
  #stage = 0;
  #targetBindingSha256;
  #verifyObservation;

  constructor({
    leaseId, targetBindingSha256, planSha256, expected, observe, verifyObservation,
    guardianEvidenceVerifier = null, clock = Date.now,
  } = {}) {
    if (typeof leaseId !== 'string' || !UUID.test(leaseId)
      || typeof targetBindingSha256 !== 'string' || !SHA256.test(targetBindingSha256)
      || typeof planSha256 !== 'string' || !SHA256.test(planSha256)
      || typeof observe !== 'function' || typeof verifyObservation !== 'function'
      || typeof clock !== 'function'
      || guardianEvidenceVerifier !== null
        && !isBrowserKernelGuardianEvidenceVerifier(guardianEvidenceVerifier)) {
      fail('browser_kernel_native_containment_configuration_invalid', 'native verifier is invalid');
    }
    this.#leaseId = leaseId;
    this.#targetBindingSha256 = targetBindingSha256;
    this.#planSha256 = planSha256;
    this.#expected = exactExpected(snapshot(expected));
    this.#observe = observe;
    this.#verifyObservation = verifyObservation;
    this.#clock = clock;
    this.#guardian = guardianEvidenceVerifier;
  }

  #now() {
    const current = this.#clock();
    if (!Number.isSafeInteger(current) || current < 0
      || this.#lastNow !== null && current < this.#lastNow) {
      fail('browser_kernel_native_containment_not_current', 'containment clock is invalid');
    }
    this.#lastNow = current;
    return current;
  }

  #authenticateGuest(value, deadlineAtMs) {
    const signed = value.schema === 'apc-browser-kernel-guest-containment-attestation.v2';
    if (signed !== (this.#guardian !== null)) {
      fail('browser_kernel_native_containment_observer_untrusted',
        'guest evidence authentication mode is detached');
    }
    if (!signed) return;
    // The guardian verifier's configured binding must also match this native
    // verifier. Accepting evidence bound to some other valid lease is not enough.
    const body = value.guardianEvidence.body;
    if (body.leaseId !== this.#leaseId || body.targetBindingSha256 !== this.#targetBindingSha256
      || body.planSha256 !== this.#planSha256
      || canonicalJson(body.components) !== canonicalJson(this.#expected.components)) {
      fail('browser_kernel_native_containment_evidence_invalid', 'guardian binding is detached');
    }
    try {
      if (this.#guardian.verify({
        evidence: value.guardianEvidence, facts: legacyGuestFacts(value),
        stage: value.stage, sequence: value.sequence, deadlineAtMs,
      }) !== true) throw new Error();
    } catch {
      fail('browser_kernel_native_containment_observer_untrusted',
        'guest evidence was not independently authenticated');
    }
  }

  async #verify(stage, candidateValue) {
    try {
      if (this.#failed || this.#verifying || STAGES[this.#stage] !== stage) {
        fail('browser_kernel_native_containment_not_current', 'containment stage is out of order');
      }
      this.#verifying = true;
      const candidate = snapshot(candidateValue);
      const nowMs = this.#now();
      if (!candidate || !Number.isSafeInteger(candidate.deadlineAtMs)
        || candidate.deadlineAtMs <= nowMs || candidate.deadlineAtMs > nowMs + MAX_DEADLINE_MS) {
        fail('browser_kernel_native_containment_not_current', 'containment deadline is invalid');
      }
      if (stage === 'prelaunch') {
        // This legacy outer ABI has no measured guardian release/peer join.
        // It must not silently accept a new launch identity while validating
        // only the old four-component set. The separate guardian adapter will
        // admit that identity from its source-owned guest/VM binding.
        if (Object.hasOwn(candidate, 'guardianLaunchIdentity')
          || candidate.launchOptions?.executablePath === BROWSER_KERNEL_GUARDIAN_SHIM_PATH) {
          fail('browser_kernel_native_containment_observer_untrusted', 'legacy observer cannot authenticate guardian launch identity');
        }
        const actual = exactComponents(candidate.components);
        if (canonicalJson(actual) !== canonicalJson(this.#expected.components)) {
          fail('browser_kernel_native_containment_unproved', 'component set is detached');
        }
      }
      const query = Object.freeze({
        schema: 'apc-browser-kernel-native-containment-query.v1',
        stage, leaseId: this.#leaseId, targetBindingSha256: this.#targetBindingSha256,
        planSha256: this.#planSha256, sequence: this.#sequence,
        deadlineAtMs: candidate.deadlineAtMs,
      });
      const context = {
        stage, leaseId: this.#leaseId, targetBindingSha256: this.#targetBindingSha256,
        planSha256: this.#planSha256, sequence: this.#sequence,
        clock: () => this.#now(), expected: this.#expected,
      };
      let checked;
      if (stage === 'guest_teardown') {
        checked = validateGuestTeardown(candidate, context);
        if (checked.profileIdentitySha256 !== this.#profileIdentitySha256) {
          fail('browser_kernel_native_containment_evidence_invalid', 'guest profile is detached');
        }
      } else {
        const evidence = snapshot((await bounded(
          this.#observe(query), candidate.deadlineAtMs, () => this.#now(),
        )).value);
        const hostChecked = stage === 'prelaunch'
          ? validatePrelaunch(evidence, context) : validatePostlaunch(evidence, context);
        const verified = this.#verifyObservation(hostChecked, evidenceDigest(hostChecked));
        if (verified !== true) {
          settleBrowserKernelPortValue(verified).catch(() => {});
          fail(
            'browser_kernel_native_containment_observer_untrusted',
            'native containment evidence was not independently authenticated',
          );
        }
        checked = stage === 'postlaunch'
          ? validateGuestPostlaunch(candidate, context) : hostChecked;
      }
      if (stage !== 'prelaunch') this.#authenticateGuest(checked, candidate.deadlineAtMs);
      if (this.#now() >= candidate.deadlineAtMs || this.#failed) {
        fail('browser_kernel_native_containment_not_current', 'containment verification retired');
      }
      if (stage === 'postlaunch') this.#profileIdentitySha256 = checked.profileIdentitySha256;
      this.#sequence += 1;
      this.#stage += 1;
      return checked;
    } catch (error) {
      this.#failed = true;
      this.#guardian?.close();
      throw error;
    } finally {
      this.#verifying = false;
    }
  }

  async verifyPrelaunch(candidate) {
    await this.#verify('prelaunch', candidate);
    return true;
  }

  async verifyPostlaunch(candidate) {
    await this.#verify('postlaunch', candidate);
    return Object.freeze({
      sandboxEnabled: true,
      displayServerPresent: false,
      debugEndpointExposed: false,
    });
  }

  async verifyGuestTeardown(candidate) {
    await this.#verify('guest_teardown', candidate);
    return Object.freeze({
      browserProcessTreeGone: true,
      browserContextGone: true,
      profileDestroyed: true,
    });
  }
}

export function browserKernelNativeContainmentVersion() {
  return 'b0-browser-kernel-native-containment-v1';
}
