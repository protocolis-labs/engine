// Parses root-collected, guest endpoint tables as inert candidate facts. These
// facts describe observed rows and holders only: they do not establish socket
// ownership, global endpoint absence, containment, or any authority.
import { canonicalJson } from './canonical-json.mjs';
import { validateBrowserKernelGuardianRootCensus } from './browser-kernel-guardian-root-census.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UINT64 = /^(?:0|[1-9][0-9]*)$/u;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PID_MAX = 2_147_483_647;
const MAX_BYTES = 65_536;
const MAX_ITEMS = 512;
const MAX_FDS = 4_096;
const ROOT_KEYS = Object.freeze([
  'schema', 'scope', 'censusSha256', 'guardian', 'proxy', 'shim', 'tasks', 'namespaces',
  'displayInputs', 'pointInTime', 'globalEndpointAbsenceProved', 'displayServerAbsenceProved',
]);

export class BrowserKernelGuardianGuestEndpointsError extends Error {
  constructor() {
    super('browser kernel guardian guest endpoints are invalid');
    this.name = 'BrowserKernelGuardianGuestEndpointsError';
    this.code = 'browser_kernel_guardian_guest_endpoints_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianGuestEndpointsError(); }
function exact(value, keys, field) {
  return snapshotBrowserKernelExactRecord(value, keys, {
    fail, code: 'browser_kernel_guardian_guest_endpoints_invalid', field,
  });
}

function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum || value > maximum) fail();
  return value;
}

function uint64(value, nonzero = false) {
  if (typeof value !== 'string' || value.length > 20 || !UINT64.test(value)) fail();
  if (BigInt(value) > UINT64_MAX || nonzero && value === '0') fail();
  return value;
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function objectIdentity(value) {
  const item = exact(value, ['device', 'inode'], 'guardian endpoint object identity');
  return Object.freeze({ device: uint64(item.device, true), inode: uint64(item.inode, true) });
}

function sameObject(left, right) { return left.device === right.device && left.inode === right.inode; }
function objectOrder(left, right) {
  const leftDevice = BigInt(left.device), rightDevice = BigInt(right.device);
  if (leftDevice !== rightDevice) return leftDevice < rightDevice ? -1 : 1;
  const leftInode = BigInt(left.inode), rightInode = BigInt(right.inode);
  return leftInode === rightInode ? 0 : leftInode < rightInode ? -1 : 1;
}

function processIdentity(value, { guardian = false } = {}) {
  const item = exact(value, ['pid', 'startTicks', 'parent'], 'guardian endpoint process identity');
  const pid = integer(item.pid, guardian ? 1 : 2, PID_MAX);
  const parent = integer(item.parent, guardian && pid === 1 ? 0 : 1, PID_MAX);
  if (pid === parent || guardian && pid === 1 && parent !== 0) fail();
  return Object.freeze({ pid, startTicks: uint64(item.startTicks, true), parent });
}

function sameProcess(left, right) {
  return left.pid === right.pid && left.startTicks === right.startTicks && left.parent === right.parent;
}

function boundedArray(value, field, maximum = MAX_ITEMS) {
  if (!Array.isArray(value) || value.length > maximum) fail();
  return value;
}

function inetAddress(value, family) {
  const item = exact(value, ['addressHex', 'port'], 'guardian inet address');
  const length = family === 'ipv4' ? 8 : 32;
  if (typeof item.addressHex !== 'string' || !new RegExp(`^[0-9a-f]{${length}}$`, 'u').test(item.addressHex)) fail();
  return Object.freeze({ addressHex: item.addressHex, port: integer(item.port, 0, 65_535) });
}

function inetSocket(value) {
  const item = exact(value, ['protocol', 'family', 'local', 'remote', 'state', 'uid', 'inode'], 'guardian inet socket');
  if (!['tcp', 'udp'].includes(item.protocol) || !['ipv4', 'ipv6'].includes(item.family)) fail();
  const state = integer(item.state, 0, 255);
  if (item.protocol === 'tcp' && state !== 10) fail();
  return Object.freeze({
    protocol: item.protocol, family: item.family, local: inetAddress(item.local, item.family),
    remote: inetAddress(item.remote, item.family), state,
    uid: integer(item.uid, 0, 4_294_967_295), inode: uint64(item.inode),
  });
}

function unixSocket(value) {
  const item = exact(value, ['flags', 'type', 'state', 'inode', 'nameKind', 'nameRenderingSha256', 'listening'], 'guardian unix socket');
  if (!['unnamed', 'pathname', 'abstract-rendering'].includes(item.nameKind) || typeof item.listening !== 'boolean') fail();
  if (item.flags !== 0 && item.flags !== 0x1_0000) fail();
  if (item.nameKind === 'unnamed') {
    if (item.nameRenderingSha256 !== '') fail();
  } else digest(item.nameRenderingSha256);
  return Object.freeze({
    flags: integer(item.flags, 0, 4_294_967_295), type: integer(item.type, 1, 65_535),
    state: integer(item.state, 0, 255), inode: uint64(item.inode),
    nameKind: item.nameKind, nameRenderingSha256: item.nameRenderingSha256, listening: item.listening,
  });
}

function compareInet(left, right) {
  const tuple = value => [value.protocol, value.family, value.local.addressHex, value.local.port,
    value.remote.addressHex, value.remote.port, value.state, value.uid];
  const a = tuple(left), b = tuple(right);
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return typeof a[index] === 'number' ? a[index] - b[index] : a[index] < b[index] ? -1 : 1;
  }
  const leftInode = BigInt(left.inode), rightInode = BigInt(right.inode);
  return leftInode === rightInode ? 0 : leftInode < rightInode ? -1 : 1;
}

function compareUnix(left, right) {
  const tuple = [left.flags, left.type, left.state];
  const other = [right.flags, right.type, right.state];
  for (let index = 0; index < tuple.length; index += 1) if (tuple[index] !== other[index]) return tuple[index] - other[index];
  const leftInode = BigInt(left.inode), rightInode = BigInt(right.inode);
  if (leftInode !== rightInode) return leftInode < rightInode ? -1 : 1;
  if (left.nameKind !== right.nameKind) return left.nameKind < right.nameKind ? -1 : 1;
  if (left.nameRenderingSha256 !== right.nameRenderingSha256) return left.nameRenderingSha256 < right.nameRenderingSha256 ? -1 : 1;
  return Number(left.listening) - Number(right.listening);
}

function ordered(items, compare) {
  for (let index = 1; index < items.length; index += 1) if (compare(items[index - 1], items[index]) >= 0) fail();
  return Object.freeze(items);
}

function namespace(value) {
  const item = exact(value, ['identity', 'tcpListeners', 'udpSockets', 'unixSockets'], 'guardian endpoint namespace');
  const identity = objectIdentity(item.identity);
  const tcpListeners = ordered(boundedArray(item.tcpListeners, 'tcp listeners').map(inetSocket), compareInet);
  const udpSockets = ordered(boundedArray(item.udpSockets, 'udp sockets').map(inetSocket), compareInet);
  const unixSockets = ordered(boundedArray(item.unixSockets, 'unix sockets').map(unixSocket), compareUnix);
  if (tcpListeners.some(socket => socket.protocol !== 'tcp') || udpSockets.some(socket => socket.protocol !== 'udp')) fail();
  const nonzeroInodes = new Set();
  for (const socket of [...tcpListeners, ...udpSockets, ...unixSockets]) {
    if (socket.inode !== '0' && (nonzeroInodes.has(socket.inode) || (nonzeroInodes.add(socket.inode), false))) fail();
  }
  if (unixSockets.some(socket => socket.listening !== ((socket.flags & 0x1_0000) !== 0))) fail();
  return Object.freeze({ identity, tcpListeners, udpSockets, unixSockets });
}

function socketFD(value) {
  const item = exact(value, ['descriptor', 'inode'], 'guardian endpoint file descriptor');
  return Object.freeze({ descriptor: integer(item.descriptor, 0, 2_147_483_647), inode: uint64(item.inode, true) });
}

function task(value) {
  const item = exact(value, ['group', 'processId', 'identity', 'networkNamespace', 'socketFDs'], 'guardian endpoint task');
  if (!['worker', 'browser'].includes(item.group)) fail();
  const identity = processIdentity(item.identity);
  const processId = integer(item.processId, 2, PID_MAX);
  const socketFDs = boundedArray(item.socketFDs, 'task socket fds', MAX_FDS).map(socketFD);
  for (let index = 1; index < socketFDs.length; index += 1) if (socketFDs[index - 1].descriptor >= socketFDs[index].descriptor) fail();
  return Object.freeze({
    group: item.group, processId, identity, networkNamespace: objectIdentity(item.networkNamespace),
    socketFDs: Object.freeze(socketFDs),
  });
}

function displayInput(value) {
  const item = exact(value, [
    'process', 'procEnvironmentBytes', 'semantics', 'displayPresent', 'displayNonempty',
    'waylandDisplayPresent', 'waylandDisplayNonempty', 'waylandSocketPresent', 'waylandSocketNonempty',
  ], 'guardian display input');
  if (item.semantics !== 'initial_exec_environment') fail();
  for (const key of ['displayPresent', 'displayNonempty', 'waylandDisplayPresent', 'waylandDisplayNonempty', 'waylandSocketPresent', 'waylandSocketNonempty']) {
    if (typeof item[key] !== 'boolean') fail();
  }
  if (item.displayNonempty && !item.displayPresent
    || item.waylandDisplayNonempty && !item.waylandDisplayPresent
    || item.waylandSocketNonempty && !item.waylandSocketPresent) fail();
  return Object.freeze({
    process: processIdentity(item.process), procEnvironmentBytes: integer(item.procEnvironmentBytes, 0, 65_536),
    semantics: 'initial_exec_environment', displayPresent: item.displayPresent, displayNonempty: item.displayNonempty,
    waylandDisplayPresent: item.waylandDisplayPresent, waylandDisplayNonempty: item.waylandDisplayNonempty,
    waylandSocketPresent: item.waylandSocketPresent, waylandSocketNonempty: item.waylandSocketNonempty,
  });
}

/** Validates root-collected endpoint candidates; it grants no authority. */
export function validateBrowserKernelGuardianGuestEndpoints(value, context) {
  if (arguments.length !== 2) fail();
  try {
    const raw = snapshotBrowserKernelPlainData(value, {
      fail, code: 'browser_kernel_guardian_guest_endpoints_invalid', field: 'guardian guest endpoints',
    });
    if (Buffer.byteLength(canonicalJson(raw), 'utf8') > MAX_BYTES) fail();
    const rawContext = snapshotBrowserKernelPlainData(context, {
      fail, code: 'browser_kernel_guardian_guest_endpoints_invalid', field: 'guardian guest endpoint context',
    });
    const input = exact(raw, ROOT_KEYS, 'guardian guest endpoints');
    const checkedContext = exact(rawContext, ['census', 'worker', 'proxyPort'], 'guardian guest endpoint context');
    const census = validateBrowserKernelGuardianRootCensus(checkedContext.census);
    const worker = processIdentity(checkedContext.worker);
    const proxyPort = integer(checkedContext.proxyPort, 1024, 65_535);
    if (input.schema !== 'apc-browser-kernel-guardian-guest-endpoints.v1'
      || input.scope !== 'guardian_and_frozen_worker_browser_tasks' || input.censusSha256 !== census.snapshotSha256
      || input.pointInTime !== true || input.globalEndpointAbsenceProved !== false
      || input.displayServerAbsenceProved !== false) fail();
    const guardian = exact(input.guardian, ['identity', 'networkNamespace'], 'guardian endpoint guardian');
    const guardianIdentity = processIdentity(guardian.identity, { guardian: true });
    const guardianNamespace = objectIdentity(guardian.networkNamespace);
    if (guardianIdentity.pid !== worker.parent) fail();
    const proxy = exact(input.proxy, ['socket', 'address', 'port', 'listening'], 'guardian endpoint proxy');
    const proxySocket = objectIdentity(proxy.socket);
    if (proxy.address !== '127.0.0.1' || proxy.port !== proxyPort || proxy.listening !== true) fail();
    const shim = exact(input.shim, [
      'listenerAtAdmission', 'listenerRetired', 'connectionSocket', 'peer', 'peerUid', 'peerGid', 'pointInTime',
    ], 'guardian endpoint shim');
    const listener = exact(shim.listenerAtAdmission, ['socket', 'pathSocket', 'directory', 'pathSha256', 'listening'], 'guardian shim listener');
    const listenerSocket = objectIdentity(listener.socket), pathSocket = objectIdentity(listener.pathSocket), directory = objectIdentity(listener.directory);
    if (sameObject(listenerSocket, pathSocket) || sameObject(listenerSocket, directory) || sameObject(pathSocket, directory)
      || digest(listener.pathSha256) !== listener.pathSha256 || listener.listening !== true || shim.listenerRetired !== true
      || shim.peerUid !== 65_532 || shim.peerGid !== 65_532 || shim.pointInTime !== true) fail();
    const connectionSocket = objectIdentity(shim.connectionSocket);
    if (sameObject(connectionSocket, listenerSocket) || sameObject(connectionSocket, pathSocket) || sameObject(connectionSocket, directory)) fail();
    const peer = processIdentity(shim.peer);
    if (peer.parent !== worker.pid) fail();
    const tasks = boundedArray(input.tasks, 'guardian endpoint tasks').map(task);
    if (tasks.length === 0) fail();
    for (let index = 1; index < tasks.length; index += 1) if (tasks[index - 1].identity.pid >= tasks[index].identity.pid) fail();
    const namespaces = boundedArray(input.namespaces, 'guardian endpoint namespaces').map(namespace);
    if (namespaces.length === 0) fail();
    for (let index = 1; index < namespaces.length; index += 1) if (objectOrder(namespaces[index - 1].identity, namespaces[index].identity) >= 0) fail();
    const namespaceFor = identity => namespaces.find(entry => sameObject(entry.identity, identity)) ?? null;
    const guardianRows = namespaceFor(guardianNamespace);
    if (guardianRows === null) fail();
    if (!guardianRows.tcpListeners.some(socket => socket.family === 'ipv4' && socket.local.addressHex === '7f000001'
      && socket.local.port === proxyPort && socket.state === 10 && socket.inode === proxySocket.inode)) fail();
    if (!guardianRows.unixSockets.some(socket => socket.type === 5 && socket.listening === false
      && socket.nameKind === 'pathname' && socket.nameRenderingSha256 === listener.pathSha256
      && socket.inode === connectionSocket.inode)) fail();
    if (guardianRows.unixSockets.some(socket => socket.inode === listenerSocket.inode && socket.listening)) fail();
    const browserExpected = census.members.flatMap(member => member.threads.map(thread => Object.freeze({
      processId: member.identity.pid, identity: thread.identity,
    }))).sort((left, right) => left.identity.pid - right.identity.pid);
    const browserTasks = tasks.filter(entry => entry.group === 'browser');
    if (browserTasks.length !== browserExpected.length || browserTasks.some((entry, index) =>
      entry.processId !== browserExpected[index].processId || !sameProcess(entry.identity, browserExpected[index].identity))) fail();
    const workerTasks = tasks.filter(entry => entry.group === 'worker');
    if (!workerTasks.some(entry => entry.processId === worker.pid && sameProcess(entry.identity, worker))
      || !workerTasks.some(entry => entry.processId === peer.pid && sameProcess(entry.identity, peer))) fail();
    if (tasks.some(entry => namespaceFor(entry.networkNamespace) === null)) fail();
    const referencedNamespaces = new Set([`${guardianNamespace.device}:${guardianNamespace.inode}`]);
    for (const entry of tasks) referencedNamespaces.add(`${entry.networkNamespace.device}:${entry.networkNamespace.inode}`);
    if (referencedNamespaces.size !== namespaces.length) fail();
    const leaders = tasks.filter(entry => entry.processId === entry.identity.pid);
    const leaderByPID = new Map();
    for (const entry of leaders) {
      if (leaderByPID.has(entry.processId)) fail();
      leaderByPID.set(entry.processId, entry.identity);
    }
    if (tasks.some(entry => {
      const leader = leaderByPID.get(entry.processId);
      return !leader || leader.parent !== entry.identity.parent
        || tasks.find(candidate => candidate.identity.pid === entry.processId)?.group !== entry.group;
    })) fail();
    const displayInputs = boundedArray(input.displayInputs, 'guardian display inputs').map(displayInput);
    if (displayInputs.length === 0) fail();
    for (let index = 1; index < displayInputs.length; index += 1) if (displayInputs[index - 1].process.pid >= displayInputs[index].process.pid) fail();
    if (displayInputs.length !== leaderByPID.size || displayInputs.some(entry => !sameProcess(leaderByPID.get(entry.process.pid), entry.process))) fail();
    return Object.freeze({
      schema: input.schema, scope: input.scope, censusSha256: census.snapshotSha256,
      guardian: Object.freeze({ identity: guardianIdentity, networkNamespace: guardianNamespace }),
      proxy: Object.freeze({ socket: proxySocket, address: '127.0.0.1', port: proxyPort, listening: true }),
      shim: Object.freeze({ listenerAtAdmission: Object.freeze({ socket: listenerSocket, pathSocket, directory,
        pathSha256: listener.pathSha256, listening: true }), listenerRetired: true, connectionSocket, peer,
      peerUid: 65_532, peerGid: 65_532, pointInTime: true }),
      tasks: Object.freeze(tasks), namespaces: Object.freeze(namespaces), displayInputs: Object.freeze(displayInputs),
      pointInTime: true, globalEndpointAbsenceProved: false, displayServerAbsenceProved: false,
      candidateOnly: true, grantsAuthority: false,
    });
  } catch { fail(); }
}
