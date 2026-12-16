// Validates root-collected Guardian sandbox facts as inert observations. This
// deliberately records no child-role inference from mutable process titles and
// grants neither containment nor browser-context authority.
import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelGuardianGuestEndpoints } from './browser-kernel-guardian-guest-endpoints.mjs';
import { validateBrowserKernelGuardianRootCensus } from './browser-kernel-guardian-root-census.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UINT64 = /^(?:0|[1-9][0-9]*)$/u;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PID_MAX = 2_147_483_647;
const MAX_BYTES = 65_536;
const MAX_ITEMS = 256;
const ROOT_KEYS = Object.freeze([
  'schema', 'censusSha256', 'processes', 'tasks', 'namespaceSets', 'roleEvidence',
  'filterPolicyIdentityProved', 'pointInTime',
]);

export class BrowserKernelGuardianGuestSandboxError extends Error {
  constructor() {
    super('browser kernel guardian guest sandbox is invalid');
    this.name = 'BrowserKernelGuardianGuestSandboxError';
    this.code = 'browser_kernel_guardian_guest_sandbox_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianGuestSandboxError(); }
function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_guest_sandbox_invalid', field,
  });
}
function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum || value > maximum) fail();
  return value;
}
function digest(value) { if (typeof value !== 'string' || !SHA256.test(value)) fail(); return value; }
function uint64(value, nonzero = false) {
  if (typeof value !== 'string' || value.length > 20 || !UINT64.test(value)
    || BigInt(value) > UINT64_MAX || nonzero && value === '0') fail();
  return value;
}
function objectIdentity(value) {
  const item = exact(value, ['device', 'inode'], 'guardian sandbox object identity');
  return Object.freeze({ device: uint64(item.device, true), inode: uint64(item.inode, true) });
}
function processIdentity(value) {
  const item = exact(value, ['pid', 'startTicks', 'parent'], 'guardian sandbox process identity');
  const identity = Object.freeze({
    pid: integer(item.pid, 2, PID_MAX), startTicks: uint64(item.startTicks, true), parent: integer(item.parent, 1, PID_MAX),
  });
  if (identity.pid === identity.parent) fail();
  return identity;
}
function sameProcess(left, right) {
  return left.pid === right.pid && left.startTicks === right.startTicks && left.parent === right.parent;
}
function sameObject(left, right) { return left.device === right.device && left.inode === right.inode; }
function bounded(value) { if (!Array.isArray(value) || value.length < 1 || value.length > MAX_ITEMS) fail(); return value; }

function process(value) {
  const item = exact(value, ['identity', 'commandLineSha256', 'commandLineBytes', 'role'], 'guardian sandbox process');
  if (!['root-browser', 'unclassified'].includes(item.role)) fail();
  return Object.freeze({
    identity: processIdentity(item.identity), commandLineSha256: digest(item.commandLineSha256),
    commandLineBytes: integer(item.commandLineBytes, 1, MAX_BYTES), role: item.role,
  });
}
function namespaceSet(value) {
  const item = exact(value, ['user', 'mnt', 'pid', 'net'], 'guardian sandbox namespace set');
  return Object.freeze({ user: objectIdentity(item.user), mnt: objectIdentity(item.mnt),
    pid: objectIdentity(item.pid), net: objectIdentity(item.net) });
}
function task(value) {
  const item = exact(value, ['identity', 'processId', 'seccompFilterCount', 'tracerPid', 'namespaceSet'], 'guardian sandbox task');
  return Object.freeze({ identity: processIdentity(item.identity), processId: integer(item.processId, 2, PID_MAX),
    seccompFilterCount: integer(item.seccompFilterCount, 0, 4_294_967_295),
    tracerPid: integer(item.tracerPid, 0, PID_MAX), namespaceSet: integer(item.namespaceSet, 0, MAX_ITEMS - 1) });
}
function namespaceKey(value) { return `${value.user.device}:${value.user.inode}/${value.mnt.device}:${value.mnt.inode}/${value.pid.device}:${value.pid.inode}/${value.net.device}:${value.net.inode}`; }
function statusShape(status, filters) {
  const seccomp = status?.Seccomp;
  const nnp = status?.NoNewPrivs;
  if (!['0', '1', '2'].includes(seccomp) || !['0', '1'].includes(nnp)
    || seccomp === '2' && filters === 0 || seccomp !== '2' && filters !== 0) fail();
}

/**
 * Validates a bounded point-in-time sandbox candidate. The result contains
 * observed process/title hashes and kernel status facts only. In particular,
 * `root-browser` is the supplied birth identity, not a child-role conclusion.
 */
export function validateBrowserKernelGuardianGuestSandbox(value, context) {
  if (arguments.length !== 2) fail();
  try {
    const raw = snapshotBrowserKernelPlainData(value, {
      fail, code: 'browser_kernel_guardian_guest_sandbox_invalid', field: 'guardian guest sandbox',
    });
    if (Buffer.byteLength(canonicalJson(raw), 'utf8') > MAX_BYTES) fail();
    const rawContext = snapshotBrowserKernelPlainData(context, {
      fail, code: 'browser_kernel_guardian_guest_sandbox_invalid', field: 'guardian guest sandbox context',
    });
    const input = exact(raw, ROOT_KEYS, 'guardian guest sandbox');
    const checkedContext = exact(rawContext,
      ['census', 'browserBirth', 'guestEndpoints', 'worker', 'proxyPort'], 'guardian guest sandbox context');
    const census = validateBrowserKernelGuardianRootCensus(checkedContext.census);
    const birth = processIdentity(checkedContext.browserBirth);
    if (!census.members.some(member => sameProcess(member.identity, birth)
      && member.executable.chromium === true)) fail();
    const endpoints = validateBrowserKernelGuardianGuestEndpoints(checkedContext.guestEndpoints, {
      census: checkedContext.census, worker: checkedContext.worker, proxyPort: checkedContext.proxyPort,
    });
    if (input.schema !== 'apc-browser-kernel-guardian-guest-sandbox.v1'
      || input.censusSha256 !== census.snapshotSha256 || input.roleEvidence !== 'root_birth_only'
      || input.filterPolicyIdentityProved !== false || input.pointInTime !== true) fail();
    const processes = bounded(input.processes).map(process);
    for (let index = 1; index < processes.length; index += 1) if (processes[index - 1].identity.pid >= processes[index].identity.pid) fail();
    const expectedProcesses = census.members.map(member => member.identity);
    if (processes.length !== expectedProcesses.length || processes.some((entry, index) => !sameProcess(entry.identity, expectedProcesses[index]))) fail();
    if (processes.filter(entry => entry.role === 'root-browser').length !== 1
      || processes.some(entry => entry.role === 'root-browser' ? !sameProcess(entry.identity, birth) : entry.role !== 'unclassified')) fail();
    const namespaceSets = bounded(input.namespaceSets).map(namespaceSet);
    const seenNamespaces = new Set();
    for (const item of namespaceSets) { const key = namespaceKey(item); if (seenNamespaces.has(key)) fail(); seenNamespaces.add(key); }
    const tasks = bounded(input.tasks).map(task);
    for (let index = 1; index < tasks.length; index += 1) if (tasks[index - 1].identity.pid >= tasks[index].identity.pid) fail();
    const expectedTasks = census.members.flatMap(member => member.threads.map(thread => Object.freeze({
      identity: thread.identity, processId: member.identity.pid, status: thread.status, namespace: thread.namespace,
    }))).sort((left, right) => left.identity.pid - right.identity.pid);
    if (tasks.length !== expectedTasks.length) fail();
    const firstUse = [];
    for (let index = 0; index < tasks.length; index += 1) {
      const observed = tasks[index], expected = expectedTasks[index];
      if (!sameProcess(observed.identity, expected.identity) || observed.processId !== expected.processId) fail();
      statusShape(expected.status, observed.seccompFilterCount);
      if (observed.namespaceSet >= namespaceSets.length) fail();
      if (!firstUse.includes(observed.namespaceSet)) firstUse.push(observed.namespaceSet);
      if (expected.namespace !== undefined && !sameObject(namespaceSets[observed.namespaceSet].user, expected.namespace.user)) fail();
    }
    if (firstUse.length !== namespaceSets.length || firstUse.some((value, index) => value !== index)) fail();
    const endpointBrowserTasks = endpoints.tasks.filter(entry => entry.group === 'browser');
    for (const observed of tasks) {
      const endpoint = endpointBrowserTasks.find(entry => sameProcess(entry.identity, observed.identity));
      if (endpoint === undefined
        || !sameObject(namespaceSets[observed.namespaceSet].net, endpoint.networkNamespace)) fail();
    }
    return Object.freeze({ schema: input.schema, censusSha256: census.snapshotSha256,
      processes: Object.freeze(processes), tasks: Object.freeze(tasks), namespaceSets: Object.freeze(namespaceSets),
      roleEvidence: 'root_birth_only', filterPolicyIdentityProved: false, pointInTime: true,
      candidateOnly: true, grantsAuthority: false });
  } catch { fail(); }
}
