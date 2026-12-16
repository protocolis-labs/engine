import { constants as fsConstants } from 'node:fs';
import { lstat, open, statfs } from 'node:fs/promises';
import { types } from 'node:util';

import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const NSFS_MAGIC = 0x6e736673n;
const QUARANTINED_NAMESPACE_DESCRIPTORS = new Map();
let namespaceDescriptorDrainPromise = null;

export class BrowserKernelFirecrackerNetworkNamespaceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerNetworkNamespaceError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerNetworkNamespaceError(code, message);
}

async function closeNamespaceDescriptor(rawHandle, closeHandle) {
  try {
    const result = (await settleBrowserKernelPortValue(closeHandle())).value;
    if (result !== undefined) throw new Error('descriptor close returned active state');
    QUARANTINED_NAMESPACE_DESCRIPTORS.delete(rawHandle);
  } catch {
    // The exact handle must stay reachable: an open nsfs descriptor can retain
    // the namespace itself even after every pathname has disappeared.
    QUARANTINED_NAMESPACE_DESCRIPTORS.set(rawHandle, closeHandle);
    fail('browser_kernel_firecracker_netns_descriptor_close_unproved',
      'network namespace descriptor closure is unproved');
  }
}

async function drainQuarantinedNamespaceDescriptors() {
  if (namespaceDescriptorDrainPromise !== null) return namespaceDescriptorDrainPromise;
  const drain = (async () => {
    for (const [rawHandle, closeHandle] of [...QUARANTINED_NAMESPACE_DESCRIPTORS]) {
      try {
        const result = (await settleBrowserKernelPortValue(closeHandle())).value;
        if (result === undefined) QUARANTINED_NAMESPACE_DESCRIPTORS.delete(rawHandle);
      } catch { /* retain the exact handle and try every other quarantine */ }
    }
    if (QUARANTINED_NAMESPACE_DESCRIPTORS.size !== 0) {
      fail('browser_kernel_firecracker_netns_descriptor_close_unproved',
        'quarantined network namespace descriptor closure remains unproved');
    }
  })();
  namespaceDescriptorDrainPromise = drain;
  try {
    return await drain;
  } finally {
    if (namespaceDescriptorDrainPromise === drain) namespaceDescriptorDrainPromise = null;
  }
}

function checkedOptionalPorts(value, allowed, field) {
  const ports = snapshotBrowserKernelShallowRecord(value, {
    fail,
    code: 'browser_kernel_firecracker_netns_configuration_invalid',
    field,
  });
  if (Object.keys(ports).some(key => !allowed.includes(key))) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', `${field} is invalid`);
  }
  return ports;
}

function sameNode(left, right) {
  return left.dev === right.dev && left.ino === right.ino
    && left.uid === right.uid && left.gid === right.gid
    && left.mode === right.mode && left.nlink === right.nlink;
}

function checkedCallable(value, field) {
  if (typeof value !== 'function' || types.isProxy(value)) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedNamespaceNode(value, expectedOwnerUid) {
  const stat = snapshotBrowserKernelResourceRecord(value, {
    data: ['dev', 'ino', 'uid', 'gid', 'mode', 'nlink'],
    methods: ['isFile', 'isSymbolicLink'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_netns_unproved',
    field: 'network namespace stat',
  });
  if (['dev', 'ino', 'uid', 'gid', 'mode', 'nlink']
    .some(field => typeof stat[field] !== 'bigint')
    || stat.isFile() !== true || stat.isSymbolicLink() !== false
    || stat.uid !== BigInt(expectedOwnerUid) || (stat.mode & 0o022n) !== 0n) {
    fail('browser_kernel_firecracker_netns_unsafe', 'network namespace identity is unsafe');
  }
  return stat;
}

async function settlePort(operation, code, message) {
  try {
    // Preserve the source-owned wrapper across this async boundary. Returning
    // its raw value would make this helper's own Promise assimilate a hostile
    // synchronous thenable before the caller can validate it inertly.
    return await settleBrowserKernelPortValue(operation());
  } catch {
    fail(code, message);
  }
}

/**
 * Prove that one opened path is the same root-owned Linux nsfs object before
 * and after inspection. `/proc/self/fd/<fd>` resolves to the bind-mount path
 * for an `ip netns` handle, not `net:[inode]`; the namespace proof is the
 * descriptor identity joined to Linux NSFS_MAGIC instead.
 */
export async function inspectBrowserKernelNetworkNamespace(
  path,
  expectedOwnerUid = 0,
  portsValue = {},
) {
  await drainQuarantinedNamespaceDescriptors();
  if (typeof path !== 'string' || path.length < 2 || path.length > 400
    || !path.startsWith('/run/netns/') || path.includes('\0')
    || !Number.isSafeInteger(expectedOwnerUid) || expectedOwnerUid < 0) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', 'namespace inspection input is invalid');
  }
  const ports = checkedOptionalPorts(
    portsValue,
    ['lstatPath', 'openPath', 'statfsPath'],
    'namespace inspection ports',
  );
  const lstatPath = ports.lstatPath ?? lstat;
  const openPath = ports.openPath ?? open;
  const statfsPath = ports.statfsPath ?? statfs;
  checkedCallable(lstatPath, 'namespace inspection lstat port');
  checkedCallable(openPath, 'namespace inspection open port');
  checkedCallable(statfsPath, 'namespace inspection statfs port');
  const before = checkedNamespaceNode((await settlePort(
    () => lstatPath(path, { bigint: true }),
    'browser_kernel_firecracker_netns_unavailable',
    'network namespace is unavailable',
  )).value, expectedOwnerUid);
  const rawHandle = (await settlePort(
    () => openPath(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW),
    'browser_kernel_firecracker_netns_unproved',
    'kernel namespace identity is unproved',
  )).value;
  let closeHandle;
  try {
    closeHandle = snapshotBrowserKernelResourceRecord(rawHandle, {
      methods: ['close'],
    }, {
      fail,
      code: 'browser_kernel_firecracker_netns_unproved',
      field: 'network namespace descriptor',
    }).close;
  } catch {
    fail('browser_kernel_firecracker_netns_unproved', 'network namespace descriptor is invalid');
  }
  try {
    const handle = snapshotBrowserKernelResourceRecord(rawHandle, {
      data: ['fd'], methods: ['stat'],
    }, {
      fail,
      code: 'browser_kernel_firecracker_netns_unproved',
      field: 'network namespace descriptor',
    });
    if (!Number.isSafeInteger(handle.fd) || handle.fd < 0) {
      fail('browser_kernel_firecracker_netns_unproved', 'network namespace descriptor is invalid');
    }
    const openedBefore = checkedNamespaceNode((await settlePort(
      () => handle.stat({ bigint: true }),
      'browser_kernel_firecracker_netns_unproved',
      'kernel namespace identity is unproved',
    )).value, expectedOwnerUid);
    const filesystem = snapshotBrowserKernelResourceRecord((await settlePort(
      () => statfsPath(`/proc/self/fd/${handle.fd}`, { bigint: true }),
      'browser_kernel_firecracker_netns_unproved',
      'kernel namespace identity is unproved',
    )).value, { data: ['type'] }, {
      fail,
      code: 'browser_kernel_firecracker_netns_unproved',
      field: 'network namespace filesystem stat',
    });
    const after = checkedNamespaceNode((await settlePort(
      () => lstatPath(path, { bigint: true }),
      'browser_kernel_firecracker_netns_unproved',
      'kernel namespace identity is unproved',
    )).value, expectedOwnerUid);
    const openedAfter = checkedNamespaceNode((await settlePort(
      () => handle.stat({ bigint: true }),
      'browser_kernel_firecracker_netns_unproved',
      'kernel namespace identity is unproved',
    )).value, expectedOwnerUid);
    if (!sameNode(before, openedBefore) || !sameNode(openedBefore, after)
      || !sameNode(after, openedAfter) || typeof filesystem.type !== 'bigint'
      || filesystem.type !== NSFS_MAGIC) {
      fail('browser_kernel_firecracker_netns_unproved', 'path is not a network namespace');
    }
    return `net:[${openedAfter.ino}]`;
  } finally {
    // An unreachable nsfs descriptor can retain the namespace itself. Its
    // unproved closure therefore takes precedence over any inspection error.
    await closeNamespaceDescriptor(rawHandle, closeHandle);
  }
}
