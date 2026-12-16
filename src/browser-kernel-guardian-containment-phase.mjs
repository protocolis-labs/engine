import {
  validateBrowserKernelGuardianLaunchCandidate,
  validateBrowserKernelGuardianLaunchIdentity,
} from './browser-kernel-guardian-launch-identity.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelPlaywrightLaunchOptions } from './browser-kernel-playwright-runtime.mjs';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const COMPONENT_KEYS = Object.freeze([
  'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
]);
const CANDIDATE_COMMON_KEYS = Object.freeze([
  'schema', 'stage', 'leaseId', 'targetBindingSha256', 'planSha256', 'deadlineAtMs',
]);
const PHASE_COMMON_KEYS = Object.freeze([
  'schema', 'phase', 'targetId', 'leaseId', 'targetBindingSha256', 'planSha256',
  'processTreeSha256', 'rootIdentitySha256', 'rootCensusSha256',
  'rootObservationSha256', 'hostObservationSha256', 'candidateOnly',
  'grantsAuthority', 'outerBindingRequired',
]);

class BrowserKernelGuardianContainmentPhaseError extends Error {
  constructor() {
    super('browser kernel guardian containment phase is invalid');
    this.name = 'BrowserKernelGuardianContainmentPhaseError';
    this.code = 'browser_kernel_guardian_containment_phase_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianContainmentPhaseError(); }

function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail,
    code: 'browser_kernel_guardian_containment_phase_invalid',
    field,
  });
}

function plain(value, field) {
  return snapshotBrowserKernelPlainData(value, {
    fail,
    code: 'browser_kernel_guardian_containment_phase_invalid',
    field,
  });
}

function uuid(value) {
  if (typeof value !== 'string' || !UUID.test(value)) fail();
  return value;
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function deadline(value) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 1) fail();
  return value;
}

function components(value) {
  const record = exact(value, COMPONENT_KEYS, 'guardian containment components');
  return Object.freeze(Object.fromEntries(COMPONENT_KEYS.map(key => [key, digest(record[key])])));
}

/**
 * Validates a frozen, inert stage candidate. Its digests merely name supplied
 * data: this function establishes neither provenance, a live connection,
 * authority, containment, nor a completed lifecycle result.
 */
export function validateBrowserKernelGuardianContainmentCandidate(value) {
  if (arguments.length !== 1) fail();
  try {
    // Snapshot before accessing the discriminator so getters and proxies never
    // influence stage selection.
    const inert = plain(value, 'guardian containment candidate');
    if (inert === null || typeof inert !== 'object' || Array.isArray(inert)
      || inert.schema !== 'apc-browser-kernel-guardian-containment-candidate.v1'
      || !['prelaunch', 'postlaunch', 'guest_teardown'].includes(inert.stage)) fail();
    const keys = inert.stage === 'prelaunch'
      ? [...CANDIDATE_COMMON_KEYS, 'launchOptions', 'components', 'guardianLaunchIdentity']
      : CANDIDATE_COMMON_KEYS;
    const candidate = exact(inert, keys, 'guardian containment candidate');
    const output = {
      schema: candidate.schema,
      stage: candidate.stage,
      leaseId: uuid(candidate.leaseId),
      targetBindingSha256: digest(candidate.targetBindingSha256),
      planSha256: digest(candidate.planSha256),
      deadlineAtMs: deadline(candidate.deadlineAtMs),
    };
    if (candidate.stage === 'prelaunch') {
      const launchOptions = validateBrowserKernelPlaywrightLaunchOptions(candidate.launchOptions);
      const guardianLaunchIdentity = validateBrowserKernelGuardianLaunchIdentity(candidate.guardianLaunchIdentity);
      const componentPins = components(candidate.components);
      validateBrowserKernelGuardianLaunchCandidate(guardianLaunchIdentity, launchOptions, componentPins);
      output.launchOptions = launchOptions;
      output.components = componentPins;
      output.guardianLaunchIdentity = guardianLaunchIdentity;
    }
    return Object.freeze(output);
  } catch (error) {
    if (error instanceof BrowserKernelGuardianContainmentPhaseError) throw error;
    fail();
  }
}

/**
 * Validates an unbound root-phase record. These names are inert digest data;
 * they do not prove provenance, authority, process/VM containment, erasure,
 * or that an outer owner has accepted the phase.
 */
export function validateBrowserKernelGuardianContainmentPhase(value) {
  if (arguments.length !== 1) fail();
  try {
    const inert = plain(value, 'guardian containment phase');
    if (inert === null || typeof inert !== 'object' || Array.isArray(inert)
      || inert.schema !== 'apc-browser-kernel-guardian-containment-phase.v1'
      || !['root_observed_unbound', 'root_settled_unbound'].includes(inert.phase)) fail();
    const keys = inert.phase === 'root_settled_unbound'
      ? [...PHASE_COMMON_KEYS, 'rootSettlementSha256']
      : PHASE_COMMON_KEYS;
    const phase = exact(inert, keys, 'guardian containment phase');
    if (phase.candidateOnly !== true || phase.grantsAuthority !== false
      || phase.outerBindingRequired !== true) fail();
    const output = {
      schema: phase.schema,
      phase: phase.phase,
      targetId: uuid(phase.targetId),
      leaseId: uuid(phase.leaseId),
      targetBindingSha256: digest(phase.targetBindingSha256),
      planSha256: digest(phase.planSha256),
      processTreeSha256: digest(phase.processTreeSha256),
      rootIdentitySha256: digest(phase.rootIdentitySha256),
      rootCensusSha256: digest(phase.rootCensusSha256),
      rootObservationSha256: digest(phase.rootObservationSha256),
      hostObservationSha256: digest(phase.hostObservationSha256),
      candidateOnly: true,
      grantsAuthority: false,
      outerBindingRequired: true,
    };
    if (phase.phase === 'root_settled_unbound') {
      output.rootSettlementSha256 = digest(phase.rootSettlementSha256);
    }
    return Object.freeze(output);
  } catch (error) {
    if (error instanceof BrowserKernelGuardianContainmentPhaseError) throw error;
    fail();
  }
}
