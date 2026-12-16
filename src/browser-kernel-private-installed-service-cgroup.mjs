// Trusted service-generation setup, never request authority. Run once in the
// final main process after systemd has placed it in DelegateSubgroup=supervisor.
// Child owners retain their existing original native parent/leaf custody. They
// must not call this module or retire the service's shared payload directory.
import {
  closeSync, constants, fstatSync, fstatfsSync, lstatSync, mkdirSync, openSync,
  opendirSync, readSync, rmdirSync, writeSync,
} from 'node:fs';
import process from 'node:process';
import { isMainThread } from 'node:worker_threads';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const ROOT = '/sys/fs/cgroup';
const SERVICE = `${ROOT}/system.slice/apc-browser-kernel.service`;
const SELF = '0::/system.slice/apc-browser-kernel.service/supervisor\n';
const PATHS = [ROOT, `${ROOT}/system.slice`, SERVICE, `${SERVICE}/supervisor`, `${SERVICE}/payload`];
const PARENTS = [-1, 0, 1, 2, 2];
const NAMES = ['', 'system.slice', 'apc-browser-kernel.service', 'supervisor', 'payload'];
const CGROUP2 = 0x63677270n, PROC = 0x9fa0n;
const CLOEXEC = 0o2000000;
const DIRECTORY = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | CLOEXEC;
let issued = false;

function fail(suffix) {
  throw Object.assign(new Error(`private service cgroup ${suffix}`), {
    code: `browser_kernel_private_installed_service_cgroup_${suffix}`,
  });
}
function same(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.mode === right.mode
    && left.uid === right.uid && left.gid === right.gid;
}
function directory(stat, payload = false) {
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0n || stat.gid !== 0n
    || stat.ino < 1n || (stat.mode & 0o7022n) !== 0n
    || payload && (stat.mode & 0o7777n) !== 0o700n) fail('directory_invalid');
  return stat;
}
function closeDescriptor(state, fd) {
  // A close error has an ambiguous descriptor lifetime; never retry a number.
  state.open.delete(fd);
  try { closeSync(fd); } catch { state.closeUncertain = true; fail('close_unproved'); }
}
function openDescriptor(state, path, flags) {
  const fd = openSync(path, flags); state.open.add(fd); return fd;
}
function text(state, path, filesystem, maximum = 4096, parent = null) {
  const fd = openDescriptor(state, path, constants.O_RDONLY | constants.O_NOFOLLOW | CLOEXEC);
  try {
    if (fstatfsSync(fd, { bigint: true }).type !== filesystem) fail('filesystem_invalid');
    if (parent !== null) {
      const stat = fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.uid !== 0n || stat.gid !== 0n || (stat.mode & 0o7022n) !== 0n
        || stat.dev !== parent.stat.dev || mountId(state, fd) !== parent.mount) fail('control_detached');
    }
    const bytes = Buffer.alloc(maximum + 1); let used = 0;
    while (used <= maximum) {
      const count = readSync(fd, bytes, used, bytes.length - used, null);
      if (count === 0) return bytes.subarray(0, used).toString('utf8');
      used += count;
    }
    fail('read_bound');
  } finally { closeDescriptor(state, fd); }
}
function mountId(state, fd) {
  const value = text(state, `/proc/self/fdinfo/${fd}`, PROC);
  const matches = [...value.matchAll(/^mnt_id:\s*([1-9][0-9]*)\s*$/gmu)];
  if (matches.length !== 1) fail('mount_unproved');
  return matches[0][1];
}
function childPath(state, index, name) { return `/proc/self/fd/${state.nodes[index].fd}/${name}`; }
function control(state, index, name) { return text(state, childPath(state, index, name), CGROUP2, 4096, state.nodes[index]); }
function tokens(value) {
  if (value === '') return [];
  if (!/^[a-z][a-z0-9_-]{0,31}(?: [a-z][a-z0-9_-]{0,31})*\n$/u.test(value)) fail('controllers_invalid');
  const result = value.slice(0, -1).split(' ');
  if (result.length > 32 || new Set(result).size !== result.length) fail('controllers_invalid');
  return result.sort();
}
function capture(state, index) {
  const path = index === 0 ? ROOT : childPath(state, PARENTS[index], NAMES[index]);
  const fd = openDescriptor(state, path, DIRECTORY);
  // Retain the descriptor before any validation can fail.
  const node = { fd, stat: null, mount: null }; state.nodes[index] = node;
  node.stat = directory(fstatSync(fd, { bigint: true }), index === 4);
  node.mount = mountId(state, fd);
  if (fstatfsSync(fd, { bigint: true }).type !== CGROUP2
    || index > 0 && (node.stat.dev !== state.nodes[0].stat.dev || node.mount !== state.nodes[0].mount)
    || state.nodes.slice(0, index).some(other => other.stat.ino === node.stat.ino)) fail('mount_unproved');
}
function join(state) {
  for (const path of ['/', '/sys', '/sys/fs']) directory(lstatSync(path, { bigint: true }));
  for (let index = 0; index < state.nodes.length; index += 1) {
    const node = state.nodes[index];
    if (!node || !node.stat || !node.mount) fail('generation_unproved');
    const current = directory(fstatSync(node.fd, { bigint: true }), index === 4);
    const named = directory(lstatSync(PATHS[index], { bigint: true }), index === 4);
    if (!same(current, node.stat) || !same(named, node.stat)
      || mountId(state, node.fd) !== node.mount
      || fstatfsSync(node.fd, { bigint: true }).type !== CGROUP2) fail('generation_unproved');
    // A bind-mount replacement can have the same dev/inode as the old object.
    // Reopen the fixed name and compare its mount identity as well.
    const fresh = openDescriptor(state, PATHS[index], DIRECTORY);
    try {
      if (!same(directory(fstatSync(fresh, { bigint: true }), index === 4), node.stat)
        || mountId(state, fresh) !== node.mount) fail('generation_unproved');
    } finally { closeDescriptor(state, fresh); }
  }
  if (text(state, '/proc/self/cgroup', PROC) !== SELF
    || !control(state, 3, 'cgroup.procs').split('\n').includes(String(process.pid))) fail('membership_unproved');
}
function children(state, index) {
  const names = [], iterator = opendirSync(`/proc/self/fd/${state.nodes[index].fd}`);
  try {
    for (let count = 0; ; count += 1) {
      const entry = iterator.readSync();
      if (entry === null) break;
      if (count >= 256 || entry.isSymbolicLink()) fail('children_unproved');
      if (entry.isDirectory()) names.push(entry.name);
    }
  } finally {
    try { iterator.closeSync(); } catch { state.closeUncertain = true; fail('close_unproved'); }
  }
  return names.sort();
}
function serviceEmpty(state, payloadPresent) {
  join(state);
  if (control(state, 2, 'cgroup.procs') !== ''
    || control(state, 3, 'cgroup.procs') !== `${process.pid}\n`
    || children(state, 3).length !== 0
    || children(state, 2).join(',') !== (payloadPresent ? 'payload,supervisor' : 'supervisor')) fail('service_busy');
  if (payloadPresent && (control(state, 4, 'cgroup.procs') !== '' || children(state, 4).length !== 0
    || !/^populated 0\n(?:frozen [01]\n)?$/u.test(control(state, 4, 'cgroup.events')))) fail('payload_busy');
}
function activate(state, index) {
  join(state);
  if (control(state, index, 'cgroup.procs') !== '' || tokens(control(state, index, 'cgroup.subtree_control')).length !== 0
    || !['memory', 'pids'].every(name => tokens(control(state, index, 'cgroup.controllers')).includes(name))) fail('activation_precondition');
  const fd = openDescriptor(state, childPath(state, index, 'cgroup.subtree_control'), constants.O_WRONLY | constants.O_NOFOLLOW | CLOEXEC);
  try {
    const stat = fstatSync(fd, { bigint: true });
    if (fstatfsSync(fd, { bigint: true }).type !== CGROUP2 || stat.dev !== state.nodes[index].stat.dev
      || mountId(state, fd) !== state.nodes[index].mount || !stat.isFile()
      || stat.uid !== 0n || stat.gid !== 0n || (stat.mode & 0o7022n) !== 0n) fail('control_detached');
    join(state);
    // One write only. A failed or short write is terminal, not retryable.
    state.activationAttempts.push(index);
    const value = Buffer.from('+memory +pids\n');
    if (writeSync(fd, value, 0, value.length, null) !== value.length) fail('activation_unproved');
    if (!same(stat, fstatSync(fd, { bigint: true }))) fail('control_detached');
  } finally { closeDescriptor(state, fd); }
  if (tokens(control(state, index, 'cgroup.subtree_control')).join(',') !== 'memory,pids') fail('activation_unproved');
  join(state);
}
function snapshot(state) {
  return Object.freeze({ schema: 'apc-private-installed-service-cgroup.v1',
    phase: state.phase, payloadCreated: state.created, payloadRemoved: state.removed,
    activationAttempts: Object.freeze([...state.activationAttempts]),
    descriptorCount: state.open.size, closeUncertain: state.closeUncertain,
    cleanupUnproved: state.cleanupUnproved, browserAuthority: false, installedProof: false });
}
function retire(state) {
  if (state.phase === 'closed') return snapshot(state);
  state.phase = 'stopping';
  if (state.created && !state.removed) {
    // Keep original custody if a child is still alive or any leaf remains.
    // The service manager is the final backstop; never recursively remove,
    // kill foreign groups, or adopt a replacement payload generation here.
    if (state.removalAttempted || !state.nodes[4]?.stat) fail('cleanup_unproved');
    serviceEmpty(state, true);
    state.removalAttempted = true;
    rmdirSync(childPath(state, 2, 'payload'));
    try { lstatSync(`${SERVICE}/payload`); fail('cleanup_unproved'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    state.removed = true;
  }
  for (const fd of [...state.open].reverse()) {
    try { closeDescriptor(state, fd); } catch { /* Try each original handle once. */ }
  }
  if (state.closeUncertain || state.cleanupUnproved) fail('cleanup_unproved');
  state.phase = 'closed';
  return snapshot(state);
}

/** No supplied path, descriptor, factory, environment routing, or authority.
 * The final service entrypoint owns this object until all child owners settle.
 * Failed partial construction retains the same cleanup owner on its error.
 */
export function prepareBrowserKernelPrivateInstalledServiceCgroup(...args) {
  if (args.length !== 0) fail('invalid');
  if (!isMainThread || process.platform !== 'linux' || process.arch !== 'arm64'
    || process.execPath !== '/usr/local/bin/node' || process.getuid?.() !== 0 || process.getgid?.() !== 0
    || process.geteuid?.() !== 0 || process.getegid?.() !== 0) fail('platform');
  if (issued) fail('replayed');
  issued = true;
  // This verifies fixed source/deployment files, not loaded-code attestation.
  readBrowserKernelPrivateInstalledDeploymentRecord();
  const state = { nodes: [], open: new Set(), phase: 'preparing', created: false, removed: false,
    removalAttempted: false, activationAttempts: [], closeUncertain: false, cleanupUnproved: false };
  const owner = Object.freeze({ inspect() { if (arguments.length) fail('invalid'); return snapshot(state); },
    destroy() { if (arguments.length) fail('invalid'); return retire(state); } });
  try {
    // Validate every fixed filesystem ancestor before opening the cgroup root.
    // Only the two delegated service directories are ever written below.
    for (const path of ['/', '/sys', '/sys/fs']) directory(lstatSync(path, { bigint: true }));
    for (let index = 0; index < 4; index += 1) capture(state, index);
    serviceEmpty(state, false);
    if (tokens(control(state, 2, 'cgroup.subtree_control')).length !== 0) fail('already_active');
    try { mkdirSync(childPath(state, 2, 'payload'), { mode: 0o700 }); }
    catch (error) {
      // A foreign existing payload is never adopted. Other errors may leave
      // uncertain mutation state; retain that debt instead of guessing.
      if (!['EEXIST', 'EACCES', 'EPERM', 'EROFS', 'ENOENT'].includes(error.code)) state.cleanupUnproved = true;
      throw error;
    }
    state.created = true;
    capture(state, 4);
    serviceEmpty(state, true);
    activate(state, 2);
    activate(state, 4);
    serviceEmpty(state, true);
    state.phase = 'ready';
    return owner;
  } catch (error) {
    state.phase = 'failed';
    throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error, Object.freeze({ destroy: owner.destroy }));
  }
}
