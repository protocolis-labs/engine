import { createHash } from 'node:crypto';
import {
  lstat,
  readFile,
  readdir,
  readlink,
  realpath,
  stat,
  statfs,
} from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import path from 'node:path';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const TMPFS_MAGIC = 0x0102_1994;
const MAX_DEADLINE_MS = 90_000;
const MAX_BROWSER_PROCESSES = 256;
const MAX_PROFILE_ENTRIES = 100_000;
const MAX_PROFILE_BYTES = 2 * 1_024 * 1_024 * 1_024;
const OBSERVERS = new WeakSet();

const POSTLAUNCH_FACT_KEYS = Object.freeze([
  'schema', 'stage', 'observedAtMs', 'browserBinarySha256',
  'guestUid', 'guestGid', 'rootMountReadOnly', 'profileMode',
  'profileIdentitySha256', 'profileBytes', 'browserResidentBytes',
  'browserProcessCount', 'sandboxedProcessCount', 'seccompBpfProcessCount',
  'privateDebugPipe', 'debugEndpointExposed', 'forbiddenArgvPresent',
  'thirdPartyStoragePartitioningEnabled', 'unsafeSwiftShaderEnabled',
  'displayServerPresent', 'contextCount', 'pageCount',
]);

const TEARDOWN_FACT_KEYS = Object.freeze([
  'schema', 'stage', 'observedAtMs', 'profileIdentitySha256',
  'browserProcessCount', 'contextCount', 'pageCount', 'profilePathGone',
  'privateDebugPipeClosed',
]);

const ATTESTATION_HEADER_KEYS = Object.freeze([
  'schema', 'stage', 'leaseId', 'targetBindingSha256', 'planSha256',
  'sequence', 'observedAtMs', 'components',
]);

export class BrowserKernelGuestContainmentError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelGuestContainmentError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelGuestContainmentError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_guest_containment_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function snapshot(value) {
  return snapshotBrowserKernelPlainData(value, {
    fail, code: 'browser_kernel_guest_containment_shape_invalid',
    field: 'guest containment data',
  });
}

// The guest transports this inert envelope; only the APC-side verifier owns
// authentication material. A signature-shaped envelope is not proof here.
function guardianEnvelope(value) {
  exact(value, ['body', 'macSha256'], 'guardian envelope');
  digest(value.macSha256, 'guardian envelope MAC');
  if (!value.body || typeof value.body !== 'object' || Array.isArray(value.body)
    || Buffer.byteLength(canonicalJson(value), 'utf8') > 16 * 1_024) {
    fail('browser_kernel_guest_containment_shape_invalid', 'guardian envelope is invalid');
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_guest_containment_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_guest_containment_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function integer(value, field, { minimum = 0, maximum = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail('browser_kernel_guest_containment_shape_invalid', `${field} is outside its bound`);
  }
  return value;
}

export function isAbsoluteGuestPath(value, platform = process.platform) {
  if (typeof value !== 'string') return false;
  if (platform === 'win32') return /^[A-Za-z]:[\\\\/]/u.test(value) || value.startsWith('\\\\');
  return path.posix.isAbsolute(value);
}
function absolutePath(value, field) {
  if (!isAbsoluteGuestPath(value) || value.length > 4_096
    || value.includes('\0')) {
    fail('browser_kernel_guest_containment_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function components(value) {
  exact(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'component set');
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [
    key, digest(item, `component set.${key}`),
  ])));
}

function checkedDeadline(deadlineAtMs, clock) {
  const nowMs = clock();
  if (!Number.isSafeInteger(nowMs) || !Number.isSafeInteger(deadlineAtMs)
    || deadlineAtMs <= nowMs || deadlineAtMs > nowMs + MAX_DEADLINE_MS) {
    fail('browser_kernel_guest_containment_not_current', 'guest containment deadline is invalid');
  }
  return nowMs;
}

function checkedPostlaunchFacts(value) {
  exact(value, POSTLAUNCH_FACT_KEYS, 'guest postlaunch facts');
  if (value.schema !== 'apc-browser-kernel-guest-containment-facts.v1'
    || value.stage !== 'postlaunch' || !Number.isSafeInteger(value.observedAtMs)
    || value.profileMode !== 'tmpfs'
    || typeof value.rootMountReadOnly !== 'boolean'
    || typeof value.privateDebugPipe !== 'boolean'
    || typeof value.debugEndpointExposed !== 'boolean'
    || typeof value.forbiddenArgvPresent !== 'boolean'
    || typeof value.thirdPartyStoragePartitioningEnabled !== 'boolean'
    || typeof value.unsafeSwiftShaderEnabled !== 'boolean'
    || typeof value.displayServerPresent !== 'boolean') {
    fail('browser_kernel_guest_containment_evidence_invalid', 'guest postlaunch facts are invalid');
  }
  digest(value.browserBinarySha256, 'browserBinarySha256');
  digest(value.profileIdentitySha256, 'profileIdentitySha256');
  integer(value.guestUid, 'guestUid', { maximum: 65_535 });
  integer(value.guestGid, 'guestGid', { maximum: 65_535 });
  integer(value.profileBytes, 'profileBytes', { maximum: MAX_PROFILE_BYTES });
  integer(value.browserResidentBytes, 'browserResidentBytes', {
    maximum: 16 * 1_024 * 1_024 * 1_024,
  });
  integer(value.browserProcessCount, 'browserProcessCount', {
    minimum: 1, maximum: MAX_BROWSER_PROCESSES,
  });
  integer(value.sandboxedProcessCount, 'sandboxedProcessCount', {
    maximum: value.browserProcessCount,
  });
  integer(value.seccompBpfProcessCount, 'seccompBpfProcessCount', {
    maximum: value.browserProcessCount,
  });
  integer(value.contextCount, 'contextCount', { maximum: 1 });
  integer(value.pageCount, 'pageCount', { maximum: 1 });
  return Object.freeze({ ...value });
}

function checkedTeardownFacts(value) {
  exact(value, TEARDOWN_FACT_KEYS, 'guest teardown facts');
  if (value.schema !== 'apc-browser-kernel-guest-containment-facts.v1'
    || value.stage !== 'guest_teardown' || !Number.isSafeInteger(value.observedAtMs)
    || typeof value.profilePathGone !== 'boolean'
    || typeof value.privateDebugPipeClosed !== 'boolean') {
    fail('browser_kernel_guest_containment_evidence_invalid', 'guest teardown facts are invalid');
  }
  digest(value.profileIdentitySha256, 'profileIdentitySha256');
  integer(value.browserProcessCount, 'browserProcessCount', {
    maximum: MAX_BROWSER_PROCESSES,
  });
  integer(value.contextCount, 'contextCount', { maximum: 1 });
  integer(value.pageCount, 'pageCount', { maximum: 1 });
  return Object.freeze({ ...value });
}

function checkedObserverInput(value, clock, stage) {
  exact(value, [
    'executablePath', 'expectedBrowserBinarySha256', 'contextCount', 'pageCount',
    'deadlineAtMs',
  ], `${stage} observer input`);
  checkedDeadline(value.deadlineAtMs, clock);
  absolutePath(value.executablePath, 'executablePath');
  digest(value.expectedBrowserBinarySha256, 'expectedBrowserBinarySha256');
  integer(value.contextCount, 'contextCount', { maximum: 1 });
  integer(value.pageCount, 'pageCount', { maximum: 1 });
  return Object.freeze({ ...value, stage });
}

export async function fileSha256(path) {
  const hash = createHash('sha256');
  await new Promise((resolve, reject) => {
    const stream = createReadStream(path);
    stream.on('data', chunk => hash.update(chunk));
    stream.once('end', resolve);
    stream.once('error', reject);
  });
  return hash.digest('hex');
}

function parseStatus(text) {
  const rss = /^VmRSS:\s+([0-9]+)\s+kB$/mu.exec(text);
  const seccomp = /^Seccomp:\s+([0-9]+)$/mu.exec(text);
  return {
    residentBytes: rss ? Number(rss[1]) * 1_024 : 0,
    seccompBpf: seccomp?.[1] === '2',
  };
}

function argvFrom(bytes) {
  if (bytes.length > 64 * 1_024) {
    fail('browser_kernel_guest_containment_evidence_invalid', 'browser argv exceeds its bound');
  }
  return bytes.toString('utf8').split('\0').filter(Boolean);
}

async function profileBytes(root) {
  let total = 0;
  let count = 0;
  const pending = [root];
  while (pending.length > 0) {
    const current = pending.pop();
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      count += 1;
      if (count > MAX_PROFILE_ENTRIES) {
        fail('browser_kernel_guest_containment_evidence_invalid', 'browser profile exceeds its entry bound');
      }
      const path = `${current}/${entry.name}`;
      if (entry.isDirectory()) pending.push(path);
      else if (entry.isFile()) {
        total += (await stat(path)).size;
        if (total > MAX_PROFILE_BYTES) {
          fail('browser_kernel_guest_containment_evidence_invalid', 'browser profile exceeds its byte bound');
        }
      } else if (!entry.isSymbolicLink()) {
        fail('browser_kernel_guest_containment_evidence_invalid', 'browser profile contains an unsupported entry');
      }
    }
  }
  return total;
}

async function browserProcesses(executablePath) {
  const expected = await realpath(executablePath);
  const selfNamespaces = await Promise.all([
    readlink('/proc/self/ns/pid'), readlink('/proc/self/ns/user'),
  ]);
  const entries = await readdir('/proc', { withFileTypes: true });
  const result = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !/^[0-9]+$/u.test(entry.name)) continue;
    const base = `/proc/${entry.name}`;
    let executable;
    try { executable = await readlink(`${base}/exe`); } catch { continue; }
    if (executable !== expected) continue;
    if (result.length >= MAX_BROWSER_PROCESSES) {
      fail('browser_kernel_guest_containment_evidence_invalid', 'browser process count exceeds its bound');
    }
    let cmdline;
    let statusText;
    let namespaces;
    try {
      [cmdline, statusText, namespaces] = await Promise.all([
        readFile(`${base}/cmdline`),
        readFile(`${base}/status`, 'utf8'),
        Promise.all([readlink(`${base}/ns/pid`), readlink(`${base}/ns/user`)]),
      ]);
    } catch { continue; }
    const argv = argvFrom(cmdline);
    cmdline.fill(0);
    result.push({
      argv,
      ...parseStatus(statusText),
      sandboxed: namespaces[0] !== selfNamespaces[0] || namespaces[1] !== selfNamespaces[1],
    });
  }
  return result;
}

function profilePathFor(processes) {
  const paths = new Set();
  for (const process of processes) {
    for (const argument of process.argv) {
      if (argument.startsWith('--user-data-dir=')) paths.add(argument.slice('--user-data-dir='.length));
    }
  }
  if (paths.size !== 1) {
    fail('browser_kernel_guest_containment_evidence_invalid', 'browser profile path is absent or ambiguous');
  }
  const [path] = paths;
  if (!path.startsWith('/tmp/') || path.includes('\0') || path.length > 4_096) {
    fail('browser_kernel_guest_containment_evidence_invalid', 'browser profile path is outside guest tmpfs');
  }
  return path;
}

function rootReadOnly(mounts) {
  for (const line of mounts.split('\n')) {
    const fields = line.split(' ');
    if (fields[1] === '/') return fields[3]?.split(',').includes('ro') === true;
  }
  return false;
}

function hasForbiddenArgv(processes) {
  return processes.some(process => process.argv.some(argument =>
    argument === '--no-sandbox' || argument === '--disable-web-security'
    || argument.startsWith('--remote-debugging-port')
    || argument.startsWith('--remote-debugging-address')));
}

async function profilePathGone(profilePath) {
  try {
    await lstat(profilePath);
    return false;
  } catch (error) {
    if (error?.code === 'ENOENT') return true;
    fail('browser_kernel_guest_containment_evidence_invalid', 'guest profile disappearance is unproved');
  }
}

function createDefaultSystemObserver(clock) {
  let profilePath = null;
  let profileIdentitySha256 = null;
  return async input => {
    if (input.stage === 'postlaunch') {
      const processes = await browserProcesses(input.executablePath);
      profilePath = profilePathFor(processes);
      profileIdentitySha256 = createHash('sha256')
        .update(`APC-BROWSER-KERNEL-GUEST-PROFILE-V1\0${profilePath}`)
        .digest('hex');
      const filesystem = await statfs(profilePath);
      const mounts = await readFile('/proc/mounts', 'utf8');
      const browserBinarySha256 = await fileSha256(input.executablePath);
      const value = {
        schema: 'apc-browser-kernel-guest-containment-facts.v1',
        stage: 'postlaunch',
        observedAtMs: clock(),
        browserBinarySha256,
        guestUid: process.getuid?.() ?? -1,
        guestGid: process.getgid?.() ?? -1,
        rootMountReadOnly: rootReadOnly(mounts),
        profileMode: Number(filesystem.type) === TMPFS_MAGIC ? 'tmpfs' : 'other',
        profileIdentitySha256,
        profileBytes: await profileBytes(profilePath),
        browserResidentBytes: processes.reduce((sum, item) => sum + item.residentBytes, 0),
        browserProcessCount: processes.length,
        sandboxedProcessCount: processes.filter(item => item.sandboxed).length,
        seccompBpfProcessCount: processes.filter(item => item.seccompBpf).length,
        privateDebugPipe: processes.some(item => item.argv.includes('--remote-debugging-pipe')),
        debugEndpointExposed: processes.some(item => item.argv.some(argument =>
          argument.startsWith('--remote-debugging-port')
          || argument.startsWith('--remote-debugging-address'))),
        forbiddenArgvPresent: hasForbiddenArgv(processes),
        thirdPartyStoragePartitioningEnabled: !processes.some(item => item.argv.some(argument =>
          argument.includes('ThirdPartyStoragePartitioning'))),
        unsafeSwiftShaderEnabled: processes.some(item =>
          item.argv.includes('--enable-unsafe-swiftshader')),
        displayServerPresent: Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY),
        contextCount: input.contextCount,
        pageCount: input.pageCount,
      };
      if (browserBinarySha256 !== input.expectedBrowserBinarySha256) {
        fail('browser_kernel_guest_containment_unproved', 'browser binary differs from the bootstrap pin');
      }
      return value;
    }
    if (profilePath === null || profileIdentitySha256 === null) {
      fail('browser_kernel_guest_containment_not_current', 'guest teardown has no postlaunch identity');
    }
    let processes = await browserProcesses(input.executablePath);
    let pathGone = await profilePathGone(profilePath);
    while ((processes.length > 0 || !pathGone) && clock() < input.deadlineAtMs) {
      await new Promise(resolve => setTimeout(resolve, 10));
      processes = await browserProcesses(input.executablePath);
      pathGone = await profilePathGone(profilePath);
    }
    return {
      schema: 'apc-browser-kernel-guest-containment-facts.v1',
      stage: 'guest_teardown', observedAtMs: clock(), profileIdentitySha256,
      browserProcessCount: processes.length,
      contextCount: input.contextCount, pageCount: input.pageCount,
      profilePathGone: pathGone,
      privateDebugPipeClosed: processes.length === 0,
    };
  };
}

/** Source-owned guest-local observer. It has no network, policy, or actuation port. */
export function createBrowserKernelGuestContainmentObserver({
  observeSystem = null,
  clock = Date.now,
} = {}) {
  if (observeSystem !== null && typeof observeSystem !== 'function' || typeof clock !== 'function') {
    fail('browser_kernel_guest_containment_configuration_invalid', 'guest observer is invalid');
  }
  const observe = observeSystem ?? createDefaultSystemObserver(clock);
  let state = 'fresh';
  let profileIdentitySha256 = null;
  const observer = Object.freeze({
    async observePostlaunch(value) {
      if (state !== 'fresh') {
        fail('browser_kernel_guest_containment_not_current', 'guest postlaunch observation is one-use');
      }
      const input = checkedObserverInput(value, clock, 'postlaunch');
      const facts = factsForStage('postlaunch', await observe(input));
      if (facts.observedAtMs > clock() || facts.observedAtMs < clock() - 30_000
        || facts.observedAtMs >= input.deadlineAtMs
        || facts.browserBinarySha256 !== input.expectedBrowserBinarySha256
        || facts.contextCount !== input.contextCount || facts.pageCount !== input.pageCount) {
        fail('browser_kernel_guest_containment_evidence_invalid', 'guest postlaunch facts are detached');
      }
      profileIdentitySha256 = facts.profileIdentitySha256;
      state = 'postlaunch';
      return facts;
    },
    async observeTeardown(value) {
      if (state !== 'postlaunch') {
        fail('browser_kernel_guest_containment_not_current', 'guest teardown is out of order');
      }
      const input = checkedObserverInput(value, clock, 'guest_teardown');
      const facts = factsForStage('guest_teardown', await observe(input));
      if (facts.observedAtMs > clock() || facts.observedAtMs < clock() - 30_000
        || facts.observedAtMs >= input.deadlineAtMs
        || facts.profileIdentitySha256 !== profileIdentitySha256
        || facts.contextCount !== input.contextCount || facts.pageCount !== input.pageCount) {
        fail('browser_kernel_guest_containment_evidence_invalid', 'guest teardown facts are detached');
      }
      state = 'destroyed';
      return facts;
    },
  });
  OBSERVERS.add(observer);
  return observer;
}

export function isBrowserKernelGuestContainmentObserver(value) {
  return Boolean(value && typeof value === 'object' && OBSERVERS.has(value));
}

function factsForStage(stage, value) {
  value = snapshot(value);
  const check = stage === 'postlaunch' ? checkedPostlaunchFacts
    : stage === 'guest_teardown' ? checkedTeardownFacts : null;
  if (!check) {
    fail('browser_kernel_guest_containment_shape_invalid', 'guest containment stage is invalid');
  }
  if (value?.schema !== 'apc-browser-kernel-guest-containment-facts.v2') return check(value);
  const keys = stage === 'postlaunch' ? POSTLAUNCH_FACT_KEYS : TEARDOWN_FACT_KEYS;
  exact(value, [...keys, 'guardianEvidence'], 'guardian-backed guest facts');
  const { guardianEvidence, ...legacy } = value;
  check({ ...legacy, schema: 'apc-browser-kernel-guest-containment-facts.v1' });
  guardianEnvelope(guardianEvidence);
  return value;
}

export function createBrowserKernelGuestContainmentAttestation({
  leaseId, targetBindingSha256, planSha256, sequence, components: componentValue,
  facts: factValue,
} = {}) {
  const inertFacts = snapshot(factValue);
  const facts = factsForStage(inertFacts?.stage, inertFacts);
  const stage = facts.stage;
  const body = Object.fromEntries(Object.entries(facts).filter(([key]) =>
    !['schema', 'stage', 'observedAtMs'].includes(key)));
  return Object.freeze({
    schema: facts.schema === 'apc-browser-kernel-guest-containment-facts.v2'
      ? 'apc-browser-kernel-guest-containment-attestation.v2'
      : 'apc-browser-kernel-guest-containment-attestation.v1',
    stage,
    leaseId: identity(leaseId, 'leaseId'),
    targetBindingSha256: digest(targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(planSha256, 'planSha256'),
    sequence: integer(sequence, 'sequence'),
    observedAtMs: facts.observedAtMs,
    components: components(componentValue),
    ...body,
    candidateOnly: true,
    browserAuthority: false,
  });
}

export function validateBrowserKernelGuestContainmentAttestation(value, {
  stage, leaseId, targetBindingSha256, planSha256, sequence, components: expectedComponents,
  deadlineAtMs, nowMs,
} = {}) {
  value = snapshot(value);
  const signed = value?.schema === 'apc-browser-kernel-guest-containment-attestation.v2';
  const factKeys = stage === 'postlaunch' ? POSTLAUNCH_FACT_KEYS : TEARDOWN_FACT_KEYS;
  const bodyKeys = factKeys.filter(key => !['schema', 'stage', 'observedAtMs'].includes(key));
  if (signed) bodyKeys.push('guardianEvidence');
  exact(value, [...ATTESTATION_HEADER_KEYS, ...bodyKeys, 'candidateOnly', 'browserAuthority'],
    'guest containment attestation');
  const factValue = Object.freeze({
    schema: signed ? 'apc-browser-kernel-guest-containment-facts.v2'
      : 'apc-browser-kernel-guest-containment-facts.v1',
    stage: value.stage,
    observedAtMs: value.observedAtMs,
    ...Object.fromEntries(bodyKeys.map(key => [key, value[key]])),
  });
  const facts = factsForStage(stage, factValue);
  const actualComponents = components(value.components);
  identity(value.leaseId, 'leaseId');
  digest(value.targetBindingSha256, 'targetBindingSha256');
  digest(value.planSha256, 'planSha256');
  integer(value.sequence, 'sequence');
  if ((!signed && value.schema !== 'apc-browser-kernel-guest-containment-attestation.v1')
    || value.stage !== stage || value.leaseId !== leaseId
    || value.targetBindingSha256 !== targetBindingSha256 || value.planSha256 !== planSha256
    || value.sequence !== sequence || value.candidateOnly !== true
    || value.browserAuthority !== false || !Number.isSafeInteger(deadlineAtMs)
    || !Number.isSafeInteger(nowMs) || value.observedAtMs > nowMs
    || value.observedAtMs < nowMs - 30_000 || value.observedAtMs >= deadlineAtMs
    || expectedComponents && canonicalJson(actualComponents) !== canonicalJson(components(expectedComponents))) {
    fail('browser_kernel_guest_containment_evidence_invalid', 'guest attestation is detached or stale');
  }
  return Object.freeze({ ...value, components: actualComponents });
}

export function browserKernelGuestContainmentAttestationDigest(value) {
  return createHash('sha256')
    .update(`APC-BROWSER-KERNEL-GUEST-CONTAINMENT-ATTESTATION-V1\0${canonicalJson(value)}`)
    .digest('hex');
}

export function browserKernelGuestContainmentVersion() {
  return 'b4-browser-kernel-guest-containment-v1';
}
