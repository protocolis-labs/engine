// Linux-only, FD-pinned postlaunch collection. This module deliberately
// produces no containment receipt, source brand, verifier, or authority. A
// caller still has to join its candidate facts to its own native capability.
import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, readdir, readlink, stat as fsStat } from 'node:fs/promises';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelPlainData,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';
import { inspectBrowserKernelNetworkNamespace } from './browser-kernel-firecracker-network-namespace.mjs';
import { readBrowserKernelGuardianNetworkNamespaceBindingIdentity } from './browser-kernel-firecracker-native-transport.mjs';
import { BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING } from './browser-kernel-guardian-namespace-binding.mjs';
import { checkedBrowserKernelGuardianLauncherLifetime } from './browser-kernel-guardian-launcher-lifetime.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const DIGITS = /^[0-9]+$/u;
const MAX_PROC_TEXT_BYTES = 1 * 1_024 * 1_024;
const MAX_EXECUTABLE_BYTES = 16 * 1_024 * 1_024;
const MAX_SAMPLES = 8;
const PLATFORM_DATE_NOW = Date.now.bind(Date);
const PROCESS_CAPABILITY_FIELDS = Object.freeze(['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb']);
const PROCESS_ZERO_CAPABILITY_FIELDS = Object.freeze(['CapInh', 'CapPrm', 'CapEff', 'CapAmb']);
const GUARDIAN_PLAN_SCHEMA = 'apc-browser-kernel-firecracker-launch-plan.v3';
const NETWORK_NAMESPACE_TYPE = 1_073_741_824;

export class BrowserKernelLinuxContainmentObservationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelLinuxContainmentObservationError';
    this.code = code;
  }
}

function fail(code, message) { throw new BrowserKernelLinuxContainmentObservationError(code, message); }
function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field,
  });
}

function parseStartTime(value) {
  const close = value.lastIndexOf(') ');
  const fields = close < 1 ? [] : value.slice(close + 2).trim().split(/\s+/u);
  if (fields.length < 20 || !DIGITS.test(fields[19] ?? '')) {
    fail('browser_kernel_linux_containment_observation_invalid', 'process stat is malformed');
  }
  return fields[19];
}

function statusField(value, name) {
  const matches = [...value.matchAll(new RegExp(`^${name}:\\s+([0-9]+)(?:\\s|$)`, 'gmu'))];
  if (matches.length !== 1) fail('browser_kernel_linux_containment_observation_invalid', `process ${name} is unavailable or duplicated`);
  return Number(matches[0][1]);
}

function capabilityField(value, name) {
  const matches = [...value.matchAll(new RegExp(`^${name}:\\s+([0-9a-fA-F]+)$`, 'gmu'))];
  if (matches.length !== 1) fail('browser_kernel_linux_containment_observation_invalid', `process ${name} is unavailable or duplicated`);
  return matches[0][1].toLowerCase();
}

function identitySet(value, name) {
  const matches = [...value.matchAll(new RegExp(`^${name}:\\s+([0-9]+)\\s+([0-9]+)\\s+([0-9]+)\\s+([0-9]+)$`, 'gmu'))];
  if (matches.length !== 1) fail('browser_kernel_linux_containment_observation_invalid', `process ${name} is unavailable or duplicated`);
  return matches[0].slice(1).map(Number);
}

function namespacePidMatched(value) {
  const match = /^NSpid:\s+([0-9]+(?:\s+[0-9]+)*)$/mu.exec(value);
  return Boolean(match && match[1].trim().split(/\s+/u).length >= 2
    && match[1].trim().split(/\s+/u).at(-1) === '1');
}

function processSecuritySnapshot(value, plan, requireNamespacePid = false) {
  const capabilities = Object.fromEntries(PROCESS_CAPABILITY_FIELDS.map(name => [name, capabilityField(value, name)]));
  return Object.freeze({
    uidMatched: identitySet(value, 'Uid').every(candidate => candidate === plan.uid),
    gidMatched: identitySet(value, 'Gid').every(candidate => candidate === plan.gid),
    namespacePidMatched: !requireNamespacePid || namespacePidMatched(value),
    capabilities,
    capabilitiesDropped: PROCESS_ZERO_CAPABILITY_FIELDS.every(name => /^0+$/u.test(capabilities[name])),
    capabilityBoundingSet: capabilities.CapBnd,
    noNewPrivileges: statusField(value, 'NoNewPrivs') === 1,
    seccomp: statusField(value, 'Seccomp'),
  });
}

function tcpListenerCount(value) {
  const lines = String(value).trim().split('\n').slice(1).filter(Boolean);
  let count = 0;
  for (const line of lines) {
    const fields = line.trim().split(/\s+/u);
    if (fields.length < 4) fail('browser_kernel_linux_containment_observation_invalid', 'TCP table is malformed');
    if (fields[3] === '0A') count += 1;
  }
  return count;
}

function datagramSocketCount(value, field) {
  const lines = String(value).trim().split('\n').slice(1).filter(Boolean);
  if (lines.some(line => line.trim().split(/\s+/u).length < 4)) {
    fail('browser_kernel_linux_containment_observation_invalid', `${field} socket table is malformed`);
  }
  return lines.length;
}

function networkInventory(value) {
  const lines = String(value).trim().split('\n');
  if (lines.length < 1 || !lines[0].includes('|')) fail('browser_kernel_linux_containment_observation_invalid', 'network inventory is malformed');
  return lines.slice(2).filter(Boolean).map(line => {
    const separator = line.indexOf(':');
    if (separator < 1) fail('browser_kernel_linux_containment_observation_invalid', 'network interface is malformed');
    return line.slice(0, separator).trim();
  });
}

export function parseBrowserKernelLinuxRouteInventory(value) {
  const normalized = String(value).trim();
  if (normalized === '') return Object.freeze([]);
  const lines = normalized.split('\n').filter(Boolean);
  if (!lines[0].startsWith('Iface\tDestination\tGateway')) fail('browser_kernel_linux_containment_observation_invalid', 'route inventory is malformed');
  return Object.freeze(lines.slice(1).map(line => {
    const fields = line.trim().split(/\s+/u);
    if (fields.length < 11) fail('browser_kernel_linux_containment_observation_invalid', 'route row is malformed');
    return Object.freeze({ interface: fields[0], destination: fields[1], gateway: fields[2], flags: fields[3], mask: fields[7] });
  }).filter(route => route.interface !== 'lo'));
}

function populated(value) {
  const match = /^populated\s+([01])$/mu.exec(value);
  if (!match) fail('browser_kernel_linux_containment_observation_invalid', 'cgroup events are malformed');
  return match[1] === '1';
}

async function readTextBounded(path, maximumBytes, field) {
  const handle = await open(path, fsConstants.O_RDONLY);
  const chunks = [];
  const buffer = Buffer.allocUnsafe(Math.min(64 * 1_024, maximumBytes + 1));
  let total = 0;
  try {
    while (true) {
      const remaining = maximumBytes + 1 - total;
      const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, remaining), null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maximumBytes) fail('browser_kernel_linux_containment_observation_invalid', `${field} exceeded its bound`);
      chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
    }
    const value = Buffer.concat(chunks, total);
    try { return new TextDecoder('utf-8', { fatal: true }).decode(value); }
    catch { fail('browser_kernel_linux_containment_observation_invalid', `${field} is not UTF-8`); }
    finally { value.fill(0); }
  } finally {
    buffer.fill(0);
    for (const chunk of chunks) chunk.fill(0);
    await handle.close();
  }
}

async function executableIdentityAt(procRoot) {
  const statBefore = await readTextBounded(`${procRoot}/stat`, MAX_PROC_TEXT_BYTES, 'process stat');
  const executable = await open(`${procRoot}/exe`, fsConstants.O_RDONLY);
  try {
    const executableBefore = await executable.stat();
    if (!executableBefore.isFile() || executableBefore.size > MAX_EXECUTABLE_BYTES) fail('browser_kernel_linux_containment_observation_invalid', 'process executable is not bounded');
    const hash = createHash('sha256');
    const buffer = Buffer.allocUnsafe(64 * 1_024);
    let total = 0;
    try {
      while (true) {
        const { bytesRead } = await executable.read(buffer, 0, buffer.length, null);
        if (bytesRead === 0) break;
        total += bytesRead;
        if (total > MAX_EXECUTABLE_BYTES) fail('browser_kernel_linux_containment_observation_invalid', 'process executable exceeded its bound');
        hash.update(buffer.subarray(0, bytesRead));
      }
    } finally { buffer.fill(0); }
    const [executableAfter, statAfter] = await Promise.all([executable.stat(), readTextBounded(`${procRoot}/stat`, MAX_PROC_TEXT_BYTES, 'process stat')]);
    if (parseStartTime(statBefore) !== parseStartTime(statAfter)
      || executableBefore.dev !== executableAfter.dev || executableBefore.ino !== executableAfter.ino
      || executableBefore.size !== executableAfter.size || total !== executableBefore.size) {
      fail('browser_kernel_linux_containment_observation_invalid', 'process executable identity changed during hashing');
    }
    return Object.freeze({ startTimeTicks: parseStartTime(statAfter), device: String(executableAfter.dev), inode: String(executableAfter.ino), executableSha256: hash.digest('hex') });
  } finally { await executable.close(); }
}

export function sameBrowserKernelLinuxExecutableIdentity(left, right) {
  return left.startTimeTicks === right.startTimeTicks && left.device === right.device
    && left.inode === right.inode && left.executableSha256 === right.executableSha256;
}

function statFingerprint(value) {
  return Object.freeze({ device: String(value.dev), inode: String(value.ino), mode: value.mode, uid: value.uid, gid: value.gid, linkCount: value.nlink, socket: value.isSocket(), directory: value.isDirectory() });
}

function sameStatFingerprint(left, right) { return canonicalJson(left) === canonicalJson(right); }

function observedJailRootMatched(value) {
  return value.processRootStat?.directory === true && value.jailDirectory?.directory === true
    && sameStatFingerprint(value.processRootStat, value.expectedJailRootStat)
    && sameStatFingerprint(value.jailDirectory, value.expectedJailRootStat)
    && value.jailDirectory.uid === value.expectedUid && value.jailDirectory.gid === value.expectedGid
    && (value.jailDirectory.mode & 0o022) === 0;
}

export function matchBrowserKernelLinuxJailBoundary(value) {
  value = exact(value, ['jailerIdentityPresent', 'processRootStat', 'expectedJailRootStat', 'jailDirectory', 'expectedUid', 'expectedGid'], 'jail boundary');
  return value.jailerIdentityPresent === true && observedJailRootMatched(value);
}

function securityBoundaryMatched(value) {
  return value.uidMatched && value.gidMatched && value.capabilitiesDropped
    && value.noNewPrivileges && value.seccomp === 2;
}

function checkedTaskIds(value, mainPid) {
  const tasks = [...value].sort((left, right) => Number(left) - Number(right));
  if (tasks.length === 0 || !tasks.includes(String(mainPid)) || tasks.some(task => !DIGITS.test(task) || Number(task) < 1)) fail('browser_kernel_linux_containment_observation_invalid', 'process task inventory is malformed');
  return tasks;
}

function checkedIntegerLines(value, field) {
  const lines = String(value).trim().split('\n').filter(Boolean);
  if (lines.length === 0 || lines.some(line => !DIGITS.test(line))) fail('browser_kernel_linux_containment_observation_invalid', `${field} is malformed`);
  const values = [...new Set(lines.map(Number))].sort((left, right) => left - right);
  if (values.length !== lines.length) fail('browser_kernel_linux_containment_observation_invalid', `${field} contains duplicate identities`);
  return Object.freeze(values);
}

async function openDirectory(path) { return open(path, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW); }

async function taskSecuritySnapshot(procRoot, plan, mainPid) {
  const before = checkedTaskIds(await readdir(`${procRoot}/task`), mainPid);
  const handles = [];
  try {
    for (const task of before) handles.push(Object.freeze({ task, handle: await openDirectory(`${procRoot}/task/${task}`) }));
    const states = await Promise.all(handles.map(async ({ task, handle }) => {
      const taskRoot = `/proc/self/fd/${handle.fd}`;
      const statBefore = await readTextBounded(`${taskRoot}/stat`, MAX_PROC_TEXT_BYTES, 'task stat');
      const status = await readTextBounded(`${taskRoot}/status`, MAX_PROC_TEXT_BYTES, 'task status');
      const statAfter = await readTextBounded(`${taskRoot}/stat`, MAX_PROC_TEXT_BYTES, 'task stat');
      const startTimeTicks = parseStartTime(statBefore);
      if (parseStartTime(statAfter) !== startTimeTicks || statusField(status, 'Pid') !== Number(task) || statusField(status, 'Tgid') !== mainPid) fail('browser_kernel_linux_containment_observation_invalid', 'task identity changed during observation');
      return Object.freeze({ task, startTimeTicks, security: processSecuritySnapshot(status, plan) });
    }));
    const after = checkedTaskIds(await readdir(`${procRoot}/task`), mainPid);
    if (before.join(',') !== after.join(',')) fail('browser_kernel_linux_containment_observation_invalid', 'process task inventory changed during observation');
    return Object.freeze(states);
  } finally {
    let closeError = null;
    for (const { handle } of handles.reverse()) try { await handle.close(); } catch (error) { closeError ??= error; }
    if (closeError !== null) throw closeError;
  }
}

async function checkedLegacyNamespaceHandleIdentity(path, handle) {
  const identity = await inspectBrowserKernelNetworkNamespace(path, 0);
  const opened = await handle.stat({ bigint: true });
  if (identity !== `net:[${BigInt(opened.ino)}]`) fail('browser_kernel_linux_containment_observation_invalid', 'network namespace identity changed before containment capture');
  return identity;
}

function checkedGuardianNamespaceIdentity(capability, plan) {
  const identity = exact(
    readBrowserKernelGuardianNetworkNamespaceBindingIdentity(capability, plan),
    ['dev', 'ino', 'namespaceType', 'kernelIdentity'],
    'retained Guardian network namespace identity',
  );
  if (!DIGITS.test(identity.dev ?? '') || !DIGITS.test(identity.ino ?? '')
    || identity.namespaceType !== NETWORK_NAMESPACE_TYPE
    || identity.kernelIdentity !== `net:[${identity.ino}]`) {
    fail('browser_kernel_linux_containment_observation_invalid', 'retained Guardian network namespace identity is malformed');
  }
  return Object.freeze({
    dev: identity.dev,
    ino: identity.ino,
    namespaceType: identity.namespaceType,
    kernelIdentity: identity.kernelIdentity,
  });
}

function checkedInput(value) {
  // Guardian custody is an opaque native capability.  Select the exact outer
  // shape from an inert plan copy, then preserve that one capability shallowly
  // rather than serialize, clone, or interpret it in this module.
  const preliminary = snapshotBrowserKernelShallowRecord(value, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch observation',
  });
  const preliminaryPlan = snapshotBrowserKernelPlainData(preliminary.plan, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch plan',
  });
  const guardian = preliminaryPlan.schema === GUARDIAN_PLAN_SCHEMA;
  value = guardian
    ? snapshotBrowserKernelExactShallowRecord(value, [
      'plan', 'microvmIdentity', 'deadlineAtMs', 'namespaceCustody',
    ], { fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'Guardian linux postlaunch observation' })
    : exact(value, ['plan', 'microvmIdentity', 'deadlineAtMs'], 'linux postlaunch observation');
  if (!Number.isSafeInteger(value.deadlineAtMs) || value.deadlineAtMs <= PLATFORM_DATE_NOW()) fail('browser_kernel_linux_containment_observation_not_current', 'postlaunch observation deadline has elapsed');
  const plan = guardian ? preliminaryPlan : snapshotBrowserKernelPlainData(value.plan, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch plan',
  });
  const identity = snapshotBrowserKernelPlainData(value.microvmIdentity, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch microVM identity',
  });
  const sharedPlanFields = [plan.cgroupParent, plan.instanceId, plan.jailRoot];
  if (!Number.isSafeInteger(identity.pid) || identity.pid < 2 || identity.pid > 4_194_304
    || ![identity.startTimeTicks, identity.device, identity.inode].every(item => typeof item === 'string' && DIGITS.test(item))
    || typeof identity.executableSha256 !== 'string' || !SHA256.test(identity.executableSha256)
    || !sharedPlanFields.every(item => typeof item === 'string' && item.length > 0 && item.length <= 4_096 && !item.includes('\0'))
    || guardian && (plan.networkNamespaceBinding !== BROWSER_KERNEL_GUARDIAN_NETWORK_NAMESPACE_BINDING
      || Object.hasOwn(plan, 'netnsPath') || !value.namespaceCustody
      || typeof value.namespaceCustody !== 'object'
      || !SHA256.test(plan.planSha256 ?? '') || !SHA256.test(plan.targetBindingSha256 ?? ''))
    || !guardian && (typeof plan.netnsPath !== 'string' || plan.netnsPath.length < 1
      || plan.netnsPath.length > 4_096 || plan.netnsPath.includes('\0'))
    || !Number.isSafeInteger(plan.uid) || plan.uid < 0 || !Number.isSafeInteger(plan.gid) || plan.gid < 0
    || !Number.isSafeInteger(plan.channels?.proxy?.port) || plan.channels.proxy.port < 1 || plan.channels.proxy.port > 65_535
    || !Number.isSafeInteger(plan.hostMemoryMaxBytes) || plan.hostMemoryMaxBytes < 1
    || !Number.isSafeInteger(plan.hostPidsMax) || plan.hostPidsMax < 1) {
    fail('browser_kernel_linux_containment_observation_invalid', 'postlaunch observation input is detached or malformed');
  }
  return Object.freeze({
    plan: Object.freeze({
      schema: plan.schema,
      cgroupParent: plan.cgroupParent,
      instanceId: plan.instanceId,
      jailRoot: plan.jailRoot,
      ...(guardian
        ? {
          networkNamespaceBinding: plan.networkNamespaceBinding,
          planSha256: plan.planSha256,
          targetBindingSha256: plan.targetBindingSha256,
        }
        : { netnsPath: plan.netnsPath }),
      uid: plan.uid,
      gid: plan.gid,
      channels: Object.freeze({ proxy: Object.freeze({ port: plan.channels.proxy.port }) }),
      hostMemoryMaxBytes: plan.hostMemoryMaxBytes,
      hostPidsMax: plan.hostPidsMax,
    }),
    ...(guardian ? { namespaceCustody: value.namespaceCustody } : {}),
    microvmIdentity: Object.freeze({ pid: identity.pid, startTimeTicks: identity.startTimeTicks, device: identity.device, inode: identity.inode, executableSha256: identity.executableSha256 }),
    deadlineAtMs: value.deadlineAtMs,
  });
}

async function readSnapshot({ plan, microvmIdentity, procRoot, cgroupRoot, jailRoot, expectedNetns, expectedNetnsStat, expectedNetnsIdentity, expectedJailRootStat }) {
  const identityBefore = await executableIdentityAt(procRoot);
  const [
    mainStatus, cgroup, processNetns, processRoot, tasks,
    tcp, tcp6, udp, udp6, raw, raw6, controlSocket, proxySocket,
    networkDevices, networkRoutes, memoryMax, pidsMax, cgroupEvents,
    cgroupProcesses, cgroupThreads, processDirectory, processRootStat,
    processNetnsStat, jailDirectory,
  ] = await Promise.all([
    readTextBounded(`${procRoot}/status`, MAX_PROC_TEXT_BYTES, 'process status'),
    readTextBounded(`${procRoot}/cgroup`, MAX_PROC_TEXT_BYTES, 'process cgroup'),
    readlink(`${procRoot}/ns/net`),
    readlink(`${procRoot}/root`),
    taskSecuritySnapshot(procRoot, plan, microvmIdentity.pid),
    readTextBounded(`${procRoot}/net/tcp`, MAX_PROC_TEXT_BYTES, 'TCP table'),
    readTextBounded(`${procRoot}/net/tcp6`, MAX_PROC_TEXT_BYTES, 'TCP6 table'),
    readTextBounded(`${procRoot}/net/udp`, MAX_PROC_TEXT_BYTES, 'UDP table'),
    readTextBounded(`${procRoot}/net/udp6`, MAX_PROC_TEXT_BYTES, 'UDP6 table'),
    readTextBounded(`${procRoot}/net/raw`, MAX_PROC_TEXT_BYTES, 'raw socket table'),
    readTextBounded(`${procRoot}/net/raw6`, MAX_PROC_TEXT_BYTES, 'raw6 socket table'),
    lstat(`${jailRoot}/v.sock`),
    lstat(`${jailRoot}/v.sock_${plan.channels.proxy.port}`),
    readTextBounded(`${procRoot}/net/dev`, MAX_PROC_TEXT_BYTES, 'network inventory'),
    readTextBounded(`${procRoot}/net/route`, MAX_PROC_TEXT_BYTES, 'route inventory'),
    readTextBounded(`${cgroupRoot}/memory.max`, MAX_PROC_TEXT_BYTES, 'memory limit'),
    readTextBounded(`${cgroupRoot}/pids.max`, MAX_PROC_TEXT_BYTES, 'PID limit'),
    readTextBounded(`${cgroupRoot}/cgroup.events`, MAX_PROC_TEXT_BYTES, 'cgroup events'),
    readTextBounded(`${cgroupRoot}/cgroup.procs`, MAX_PROC_TEXT_BYTES, 'cgroup processes'),
    readTextBounded(`${cgroupRoot}/cgroup.threads`, MAX_PROC_TEXT_BYTES, 'cgroup threads'),
    fsStat(procRoot),
    fsStat(`${procRoot}/root`),
    fsStat(`${procRoot}/ns/net`),
    fsStat(jailRoot),
  ]);
  const identityAfter = await executableIdentityAt(procRoot);
  if (!sameBrowserKernelLinuxExecutableIdentity(identityBefore, identityAfter)) fail('browser_kernel_linux_containment_observation_invalid', 'process identity changed during observation');
  const interfaces = Object.freeze(networkInventory(networkDevices).sort());
  const routes = Object.freeze([...parseBrowserKernelLinuxRouteInventory(networkRoutes)].sort((left, right) => canonicalJson(left).localeCompare(canonicalJson(right))));
  return Object.freeze({
    identity: identityAfter,
    processDirectory: statFingerprint(processDirectory),
    mainSecurity: processSecuritySnapshot(mainStatus, plan, true),
    taskSecurity: tasks,
    cgroup: cgroup.trim(),
    processNetns,
    expectedNetns,
    processRoot,
    processRootStat: statFingerprint(processRootStat),
    expectedJailRootStat,
    processNetnsStat: statFingerprint(processNetnsStat),
    expectedNetnsStat,
    expectedNetnsIdentity,
    jailDirectory: statFingerprint(jailDirectory),
    interfaces,
    routes,
    tcpListeners: tcpListenerCount(tcp) + tcpListenerCount(tcp6),
    datagramSockets: datagramSocketCount(udp, 'UDP') + datagramSocketCount(udp6, 'UDP6'),
    rawSockets: datagramSocketCount(raw, 'raw') + datagramSocketCount(raw6, 'raw6'),
    controlSocket: statFingerprint(controlSocket),
    proxySocket: statFingerprint(proxySocket),
    memoryMax: memoryMax.trim(),
    pidsMax: pidsMax.trim(),
    cgroupPopulated: populated(cgroupEvents),
    cgroupProcesses: checkedIntegerLines(cgroupProcesses, 'cgroup processes'),
    cgroupThreads: checkedIntegerLines(cgroupThreads, 'cgroup threads'),
  });
}

/**
 * Collects two matching FD-pinned Linux snapshots. This is deliberately
 * unbranded candidate data: it neither authenticates the input plan nor makes
 * a containment/launch conclusion. The only inputs are inert plan identity
 * fields, a retained process identity, and the original absolute deadline.
 */
export async function observeBrowserKernelLinuxPostlaunchSnapshot(input) {
  if (arguments.length !== 1) {
    fail('browser_kernel_linux_containment_observation_invalid', 'Linux postlaunch collection requires one input');
  }
  const checked = checkedInput(input);
  if (process.platform !== 'linux') fail('browser_kernel_linux_containment_host_unsupported', 'Linux postlaunch collection requires Linux');
  const cgroupPath = `/sys/fs/cgroup/${checked.plan.cgroupParent}/${checked.plan.instanceId}`;
  const handles = [];
  try {
    const procHandle = await openDirectory(`/proc/${checked.microvmIdentity.pid}`); handles.push(procHandle);
    const cgroupHandle = await openDirectory(cgroupPath); handles.push(cgroupHandle);
    const jailHandle = await openDirectory(checked.plan.jailRoot); handles.push(jailHandle);
    let expectedNetns;
    let expectedNetnsStat;
    let expectedNetnsIdentity;
    if (checked.plan.schema === GUARDIAN_PLAN_SCHEMA) {
      expectedNetnsIdentity = checkedGuardianNamespaceIdentity(checked.namespaceCustody, checked.plan);
      expectedNetns = expectedNetnsIdentity.kernelIdentity;
      expectedNetnsStat = null;
    } else {
      const netnsHandle = await open(checked.plan.netnsPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
      handles.push(netnsHandle);
      expectedNetns = await checkedLegacyNamespaceHandleIdentity(checked.plan.netnsPath, netnsHandle);
      expectedNetnsStat = statFingerprint(await netnsHandle.stat());
      expectedNetnsIdentity = null;
    }
    const roots = Object.freeze({ procRoot: `/proc/self/fd/${procHandle.fd}`, cgroupRoot: `/proc/self/fd/${cgroupHandle.fd}`, jailRoot: `/proc/self/fd/${jailHandle.fd}`, expectedNetns, expectedNetnsStat, expectedNetnsIdentity, expectedJailRootStat: statFingerprint(await jailHandle.stat()) });
    let first = await readSnapshot({ ...checked, ...roots });
    let stable = null;
    for (let sample = 1; sample < MAX_SAMPLES; sample += 1) {
      if (checked.deadlineAtMs <= PLATFORM_DATE_NOW()) fail('browser_kernel_linux_containment_observation_not_current', 'postlaunch observation deadline elapsed during sampling');
      const second = await readSnapshot({ ...checked, ...roots });
      if (canonicalJson(first) === canonicalJson(second)) { stable = second; break; }
      first = second;
    }
    if (stable === null || checked.deadlineAtMs <= PLATFORM_DATE_NOW()) fail('browser_kernel_linux_containment_observation_invalid', 'postlaunch containment facts were not stable');
    if (checked.plan.schema === GUARDIAN_PLAN_SCHEMA
      && canonicalJson(checkedGuardianNamespaceIdentity(checked.namespaceCustody, checked.plan))
        !== canonicalJson(roots.expectedNetnsIdentity)) {
      fail('browser_kernel_linux_containment_observation_invalid', 'retained Guardian network namespace identity changed during containment capture');
    }
    return Object.freeze({ schema: 'apc-browser-kernel-linux-postlaunch-snapshot.v1', snapshot: stable, candidateOnly: true, grantsAuthority: false });
  } finally {
    let closeError = null;
    for (const handle of handles.reverse()) try { await handle.close(); } catch (error) { closeError ??= error; }
    if (closeError !== null) throw closeError;
  }
}

/** Evaluates collected facts against already-owned launch facts. This remains
 * an unbranded boolean projection; it neither validates a plan source nor
 * publishes a containment conclusion. */
export function evaluateBrowserKernelLinuxPostlaunchSnapshot(inputValue) {
  if (arguments.length !== 1) {
    fail('browser_kernel_linux_containment_observation_invalid', 'Linux postlaunch evaluation requires one input');
  }
  // Snapshot the outer record before accessing any member: destructuring a
  // hostile call argument would otherwise invoke an accessor before this
  // data-only primitive could refuse it.
  const preliminary = snapshotBrowserKernelShallowRecord(inputValue, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch evaluation',
  });
  const preliminaryPlan = snapshotBrowserKernelPlainData(preliminary.plan, {
    fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'linux postlaunch plan',
  });
  const guardian = preliminaryPlan.schema === GUARDIAN_PLAN_SCHEMA;
  const input = guardian
    ? snapshotBrowserKernelExactShallowRecord(inputValue, [
      'snapshot', 'plan', 'microvmIdentity', 'launcherLifetime', 'namespaceCustody',
    ], { fail, code: 'browser_kernel_linux_containment_observation_invalid', field: 'Guardian linux postlaunch evaluation' })
    : exact(inputValue, [
      'snapshot', 'plan', 'microvmIdentity', 'jailerIdentityPresent',
    ], 'linux postlaunch evaluation');
  if (input.snapshot?.schema !== 'apc-browser-kernel-linux-postlaunch-snapshot.v1'
    || input.snapshot?.candidateOnly !== true || input.snapshot?.grantsAuthority !== false
    || !guardian && input.jailerIdentityPresent !== true && input.jailerIdentityPresent !== false) {
    fail('browser_kernel_linux_containment_observation_invalid', 'postlaunch evaluation input is malformed');
  }
  const observed = input.snapshot.snapshot;
  const checked = checkedInput({
    plan: input.plan,
    microvmIdentity: input.microvmIdentity,
    deadlineAtMs: Number.MAX_SAFE_INTEGER,
    ...(guardian ? { namespaceCustody: input.namespaceCustody } : {}),
  });
  const currentIdentity = observed.processDirectory.directory
    && sameBrowserKernelLinuxExecutableIdentity(observed.identity, checked.microvmIdentity);
  const taskBoundaryMatched = observed.taskSecurity.length > 0
    && observed.taskSecurity.every(task => securityBoundaryMatched(task.security));
  const mainBoundaryMatched = securityBoundaryMatched(observed.mainSecurity);
  if (guardian) {
    try { checkedBrowserKernelGuardianLauncherLifetime(input.launcherLifetime, input.plan); }
    catch { fail('browser_kernel_linux_containment_observation_invalid', 'Guardian launcher lifetime is detached or wrongly graded'); }
  }
  const jailBoundary = {
    processRootStat: observed.processRootStat,
    expectedJailRootStat: observed.expectedJailRootStat,
    jailDirectory: observed.jailDirectory,
    expectedUid: checked.plan.uid,
    expectedGid: checked.plan.gid,
  };
  // Guardian joins original descriptor/lifetime provenance with these real VMM
  // root observations. It never relabels that provenance as a live Jailer PID.
  const jailerBoundaryMatched = guardian ? observedJailRootMatched(jailBoundary)
    : matchBrowserKernelLinuxJailBoundary({ ...jailBoundary, jailerIdentityPresent: input.jailerIdentityPresent });
  const nonLoopbackInterfaces = observed.interfaces.filter(name => name !== 'lo');
  const taskIds = observed.taskSecurity.map(task => Number(task.task)).sort((a, b) => a - b);
  const exactCgroupMembership = observed.cgroupProcesses.length === 1
    && observed.cgroupProcesses[0] === checked.microvmIdentity.pid
    && canonicalJson(observed.cgroupThreads) === canonicalJson(taskIds);
  const socketBoundaryMatched = socket => socket.socket
    && socket.uid === checked.plan.uid && socket.gid === checked.plan.gid;
  const guardianIdentity = guardian
    ? checkedGuardianNamespaceIdentity(checked.namespaceCustody, checked.plan)
    : null;
  const guardianNamespaceMatched = guardianIdentity !== null
    && guardianIdentity?.namespaceType === NETWORK_NAMESPACE_TYPE
    && guardianIdentity?.kernelIdentity === `net:[${guardianIdentity?.ino}]`
    && canonicalJson(observed.expectedNetnsIdentity) === canonicalJson(guardianIdentity)
    && observed.processNetnsStat.device === guardianIdentity?.dev
    && observed.processNetnsStat.inode === guardianIdentity?.ino;
  return Object.freeze({
    microvmCurrent: currentIdentity && mainBoundaryMatched && taskBoundaryMatched,
    jailerBoundaryMatched,
    cgroupMatched: observed.cgroup.split('\n')
      .includes(`0::/${checked.plan.cgroupParent}/${checked.plan.instanceId}`) && exactCgroupMembership,
    cgroupLimitsMatched: observed.memoryMax === String(checked.plan.hostMemoryMaxBytes)
      && observed.pidsMax === String(checked.plan.hostPidsMax) && observed.cgroupPopulated,
    networkNamespaceMatched: observed.processNetns === observed.expectedNetns && (guardian
      ? guardianNamespaceMatched
      : sameStatFingerprint(observed.processNetnsStat, observed.expectedNetnsStat)),
    namespacePidMatched: observed.mainSecurity.namespacePidMatched,
    capabilitiesDropped: mainBoundaryMatched && taskBoundaryMatched,
    firecrackerSeccompLevel: mainBoundaryMatched && taskBoundaryMatched ? 2 : 0,
    nonLoopbackInterfaceCount: nonLoopbackInterfaces.length,
    routeCount: observed.routes.length,
    externalListenerCount: observed.tcpListeners + observed.datagramSockets + observed.rawSockets,
    controlVsockPresent: socketBoundaryMatched(observed.controlSocket),
    proxyVsockPresent: socketBoundaryMatched(observed.proxySocket),
  });
}
