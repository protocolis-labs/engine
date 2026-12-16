import { execFile as nodeExecFile } from 'node:child_process';
import { lstat } from 'node:fs/promises';
import { promisify, types } from 'node:util';

import {
  BrowserKernelFirecrackerNetworkNamespaceError,
  inspectBrowserKernelNetworkNamespace,
} from './browser-kernel-firecracker-network-namespace-inspection.mjs';
import {
  isBrowserKernelFirecrackerTrustedPlan,
  isInstalledBrowserKernelGuardianFirecrackerTrustedPlan,
  isInstalledBrowserKernelFirecrackerR3TrustedPlan,
  isInstalledBrowserKernelFirecrackerTrustedPlan,
  readBrowserKernelFirecrackerTrustedPlan,
  prepareBrowserKernelGuardianNetworkNamespaceBinding,
  provisionBrowserKernelGuardianNetworkNamespaceBinding,
  attestBrowserKernelGuardianNetworkNamespaceBinding,
  closeBrowserKernelGuardianNetworkNamespaceBinding,
  readBrowserKernelGuardianNetworkNamespaceBindingEvidence,
} from './browser-kernel-firecracker-native-transport.mjs';
import {
  settleBrowserKernelPortValue,
} from './browser-kernel-plain-snapshot.mjs';

export {
  BrowserKernelFirecrackerNetworkNamespaceError,
  inspectBrowserKernelNetworkNamespace,
};

const execFilePromise = promisify(nodeExecFile);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const NETNS_IDENTITY = /^net:\[(?:0|[1-9][0-9]*)\]$/u;
const MANAGERS = new WeakSet();
const INSTALLED_MANAGERS = new WeakSet();
const GUARDIAN_INSTALLED_MANAGERS = new WeakSet();

function fail(code, message) {
  throw new BrowserKernelFirecrackerNetworkNamespaceError(code, message);
}

function exactOwnRecord(
  value,
  keys,
  field,
  code = 'browser_kernel_firecracker_netns_configuration_invalid',
) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail(code, `${field} is invalid`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Object.keys(descriptors).sort().join(',') !== [...keys].sort().join(',')
    || Object.getOwnPropertySymbols(value).length !== 0
    || Object.values(descriptors).some(descriptor => !Object.hasOwn(descriptor, 'value')
      || descriptor.enumerable !== true)) {
    fail(code, `${field} is invalid`);
  }
  return Object.freeze(Object.fromEntries(keys.map(key => [key, descriptors[key].value])));
}

function checkedOptionalPorts(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || types.isProxy(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', `${field} is invalid`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Object.keys(descriptors).some(key => !allowed.includes(key))
    || Object.getOwnPropertySymbols(value).length !== 0
    || Object.values(descriptors).some(descriptor => !Object.hasOwn(descriptor, 'value')
      || descriptor.enumerable !== true)) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', `${field} is invalid`);
  }
  return Object.freeze(Object.fromEntries(
    Object.keys(descriptors).map(key => [key, descriptors[key].value]),
  ));
}

function checkedPlanCapability(value, { isTrustedPlan, readTrustedPlan }) {
  if (!isTrustedPlan(value)) {
    fail(
      'browser_kernel_firecracker_netns_plan_invalid',
      'network namespace requires an open source-owned trusted-plan capability',
    );
  }
  let plan;
  try {
    plan = readTrustedPlan(value);
  } catch {
    fail(
      'browser_kernel_firecracker_netns_plan_invalid',
      'network namespace trusted-plan capability is detached',
    );
  }
  if (!plan || typeof plan !== 'object' || !Object.isFrozen(plan)
    || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || !UUID.test(plan.instanceId ?? '') || !SHA256.test(plan.planSha256 ?? '')
    || plan.netnsPath !== `/run/netns/${plan.instanceId}`
    || plan.guestNetworkInterfaces !== 0 || plan.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_netns_plan_invalid',
      'network namespace plan capability does not carry the exact immutable plan',
    );
  }
  return Object.freeze({
    capability: value,
    instanceId: plan.instanceId,
    netnsPath: plan.netnsPath,
    planSha256: plan.planSha256,
  });
}

const defaultInspect = inspectBrowserKernelNetworkNamespace;

async function defaultAbsent(path) {
  try { await lstat(path); return false; } catch (error) { return error?.code === 'ENOENT'; }
}

async function defaultRun(argv) {
  try {
    await execFilePromise('/usr/sbin/ip', argv, {
      env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin' },
      timeout: 10_000, maxBuffer: 4_096, windowsHide: true,
    });
  } catch {
    fail('browser_kernel_firecracker_netns_operation_failed', 'network namespace operation failed');
  }
}

async function defaultInspectState(instanceId) {
  let links;
  let routes;
  try {
    const [linkResult, routeResult] = await Promise.all([
      execFilePromise('/usr/sbin/ip', ['-n', instanceId, '-j', 'link', 'show'], {
        env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin' },
        timeout: 10_000, maxBuffer: 32_768, windowsHide: true,
      }),
      execFilePromise('/usr/sbin/ip', ['-n', instanceId, '-j', 'route', 'show', 'table', 'all'], {
        env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin' },
        timeout: 10_000, maxBuffer: 32_768, windowsHide: true,
      }),
    ]);
    links = JSON.parse(linkResult.stdout);
    routes = JSON.parse(routeResult.stdout);
  } catch {
    fail('browser_kernel_firecracker_netns_state_unproved', 'network namespace state is unproved');
  }
  if (!Array.isArray(links) || !Array.isArray(routes)) {
    fail('browser_kernel_firecracker_netns_state_unproved', 'network namespace state is invalid');
  }
  const loopback = links.filter(link => link?.ifname === 'lo');
  const nonLoopback = links.filter(link => link?.ifname !== 'lo');
  return Object.freeze({
    loopbackInterfaceCount: loopback.length,
    nonLoopbackInterfaceCount: nonLoopback.length,
    routeCount: routes.length,
  });
}

function checkedEmptyState(value) {
  value = exactOwnRecord(value, [
    'loopbackInterfaceCount', 'nonLoopbackInterfaceCount', 'routeCount',
  ], 'network namespace state', 'browser_kernel_firecracker_netns_state_unproved');
  if (value.loopbackInterfaceCount !== 1
    || value.nonLoopbackInterfaceCount !== 0 || value.routeCount !== 0) {
    fail(
      'browser_kernel_firecracker_netns_state_unproved',
      'network namespace is not the exact loopback-only empty state',
    );
  }
  return Object.freeze({ ...value });
}

function checkedManagerOptions(value) {
  const options = checkedOptionalPorts(value, [
    'run', 'inspect', 'inspectState', 'absent', 'expectedOwnerUid',
  ], 'network namespace manager options');
  if (typeof options.run !== 'function' || typeof options.inspect !== 'function'
    || typeof options.inspectState !== 'function' || typeof options.absent !== 'function'
    || types.isProxy(options.run) || types.isProxy(options.inspect)
    || types.isProxy(options.inspectState) || types.isProxy(options.absent)
    || options.expectedOwnerUid !== undefined
      && (!Number.isSafeInteger(options.expectedOwnerUid) || options.expectedOwnerUid < 0)) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', 'namespace ports are invalid');
  }
  return Object.freeze({ ...options, expectedOwnerUid: options.expectedOwnerUid ?? 0 });
}

function checkedAbsent(value) {
  if (typeof value !== 'boolean') {
    fail('browser_kernel_firecracker_netns_unproved', 'namespace absence result is invalid');
  }
  return value;
}

async function checkedNamespaceIdentity(inspect, path, expectedOwnerUid) {
  const identity = (await settleBrowserKernelPortValue(
    inspect(path, expectedOwnerUid),
  )).value;
  if (typeof identity !== 'string' || !NETNS_IDENTITY.test(identity)) {
    fail('browser_kernel_firecracker_netns_unproved', 'network namespace identity is invalid');
  }
  return identity;
}

function attestationFor(record) {
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-netns-attestation.v1',
    instanceId: record.instanceId,
    planSha256: record.planSha256,
    kernelIdentity: record.kernelIdentity,
    loopbackInterfaceCount: 1,
    nonLoopbackInterfaceCount: 0,
    routeCount: 0,
    browserAuthority: false,
  });
}

function createNetworkNamespaceManager(options, { installed }) {
  const {
    run, inspect, inspectState, absent, expectedOwnerUid,
  } = checkedManagerOptions(options);
  const active = new Map();
  const transitions = new Map();
  const checkedManagedPlan = capability => checkedPlanCapability(capability, {
    isTrustedPlan: installed
      ? value => isInstalledBrowserKernelFirecrackerTrustedPlan(value)
        || isInstalledBrowserKernelFirecrackerR3TrustedPlan(value)
      : isBrowserKernelFirecrackerTrustedPlan,
    readTrustedPlan: readBrowserKernelFirecrackerTrustedPlan,
  });

  const serialized = (instanceId, operation) => {
    const previous = transitions.get(instanceId) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(operation);
    transitions.set(instanceId, current);
    return current.finally(() => {
      if (transitions.get(instanceId) === current) transitions.delete(instanceId);
    });
  };

  const requireRetained = plan => {
    const retained = active.get(plan.instanceId);
    if (!retained || retained.capability !== plan.capability
      || retained.path !== plan.netnsPath || retained.planSha256 !== plan.planSha256) {
      fail('browser_kernel_firecracker_netns_detached', 'network namespace is detached');
    }
    return retained;
  };

  const deleteOwnedEmptyNamespace = async record => {
    if (await checkedNamespaceIdentity(inspect, record.path, expectedOwnerUid)
      !== record.kernelIdentity) {
      fail('browser_kernel_firecracker_netns_detached', 'network namespace identity drifted');
    }
    checkedEmptyState((await settleBrowserKernelPortValue(
      inspectState(record.instanceId),
    )).value);
    try {
      await settleBrowserKernelPortValue(
        run(Object.freeze(['netns', 'delete', record.instanceId])),
      );
    } catch (error) {
      // `ip netns delete` may remove the namespace and still lose or reject
      // its acknowledgement.  Once the exact owned namespace was proved
      // empty, canonical absence is sufficient teardown evidence; otherwise
      // preserve the original failure and retain the guarded retry state.
      let absentAfterError = false;
      try {
        absentAfterError = checkedAbsent((await settleBrowserKernelPortValue(
          absent(record.path),
        )).value);
      } catch {}
      if (absentAfterError === true) return;
      throw error;
    }
    if (checkedAbsent((await settleBrowserKernelPortValue(
      absent(record.path),
    )).value) !== true) {
      fail('browser_kernel_firecracker_netns_teardown_unproved', 'namespace deletion is unproved');
    }
  };

  const manager = Object.freeze({
    async provision(capability) {
      const plan = checkedManagedPlan(capability);
      return serialized(plan.instanceId, async () => {
        if (active.has(plan.instanceId)
          || checkedAbsent((await settleBrowserKernelPortValue(
            absent(plan.netnsPath),
          )).value) !== true) {
          fail('browser_kernel_firecracker_netns_reused', 'network namespace path is not fresh');
        }
        const record = {
          state: 'provisioning',
          capability: plan.capability,
          instanceId: plan.instanceId,
          path: plan.netnsPath,
          planSha256: plan.planSha256,
          kernelIdentity: null,
          emptyState: null,
        };
        active.set(plan.instanceId, record);
        let created = false;
        try {
          await settleBrowserKernelPortValue(
            run(Object.freeze(['netns', 'add', plan.instanceId])),
          );
          created = true;
          record.kernelIdentity = await checkedNamespaceIdentity(
            inspect, record.path, expectedOwnerUid,
          );
          record.emptyState = checkedEmptyState((await settleBrowserKernelPortValue(
            inspectState(record.instanceId),
          )).value);
          record.state = 'active';
          return attestationFor(record);
        } catch (error) {
          // A failed add acknowledgement or an unproved post-add identity does
          // not establish ownership. Leave that path untouched and retain an
          // explicit failed state for fail-closed reconciliation.
          if (!created || record.kernelIdentity === null) {
            record.state = 'provision_failed';
            throw error;
          }
          record.state = 'cleanup_pending';
          try {
            await deleteOwnedEmptyNamespace(record);
            active.delete(record.instanceId);
          } catch {
            // The exact namespace identity was already captured.  Preserve
            // that ownership proof so release can retry the same guarded
            // identity-and-empty-state deletion path; do not strand a known
            // namespace as an unrecoverable orphan.
            record.state = 'release_failed';
            fail(
              'browser_kernel_firecracker_netns_cleanup_unproved',
              'failed namespace provisioning could not be contained',
            );
          }
          throw error;
        }
      });
    },
    attestation(capability) {
      const plan = checkedManagedPlan(capability);
      const retained = requireRetained(plan);
      if (retained.state !== 'active') {
        fail('browser_kernel_firecracker_netns_transition_invalid', 'network namespace is not active');
      }
      return attestationFor(retained);
    },
    async release(capability) {
      const plan = checkedManagedPlan(capability);
      return serialized(plan.instanceId, async () => {
        const retained = requireRetained(plan);
        if (!['active', 'release_failed'].includes(retained.state)) {
          fail('browser_kernel_firecracker_netns_transition_invalid', 'network namespace cannot be released');
        }
        retained.state = 'releasing';
        try {
          await deleteOwnedEmptyNamespace(retained);
          active.delete(retained.instanceId);
          return true;
        } catch (error) {
          retained.state = 'release_failed';
          throw error;
        }
      });
    },
    async reconcile(capability) {
      const plan = checkedManagedPlan(capability);
      return serialized(plan.instanceId, async () => {
        if (active.has(plan.instanceId)) {
          fail('browser_kernel_firecracker_netns_transition_invalid',
            'active namespace must be reconciled through release');
        }
        if (checkedAbsent((await settleBrowserKernelPortValue(
          absent(plan.netnsPath),
        )).value) !== true) {
          fail(
            'browser_kernel_firecracker_netns_recovery_unproved',
            'orphaned namespace cannot be attributed or removed after restart',
          );
        }
        return Object.freeze({
          schema: 'apc-browser-kernel-firecracker-netns-reconciliation.v1',
          instanceId: plan.instanceId,
          planSha256: plan.planSha256,
          state: 'absent',
          browserAuthority: false,
        });
      });
    },
  });
  MANAGERS.add(manager);
  if (installed) INSTALLED_MANAGERS.add(manager);
  return manager;
}

/** Candidate-only injected manager for deterministic tests. */
export function createBrowserKernelFirecrackerNetworkNamespaceManager(value) {
  return createNetworkNamespaceManager(value, { installed: false });
}

/** Non-injectable installed manager for authority-bearing native execution. */
export function createInstalledBrowserKernelFirecrackerNetworkNamespaceManager() {
  if (arguments.length !== 0) {
    fail('browser_kernel_firecracker_netns_configuration_invalid',
      'installed namespace manager does not accept injected ports');
  }
  return createNetworkNamespaceManager({
    run: defaultRun,
    inspect: defaultInspect,
    inspectState: defaultInspectState,
    absent: defaultAbsent,
    expectedOwnerUid: 0,
  }, { installed: true });
}

export function isBrowserKernelFirecrackerNetworkNamespaceManager(value) {
  return Boolean(value && typeof value === 'object' && MANAGERS.has(value));
}

export function isInstalledBrowserKernelFirecrackerNetworkNamespaceManager(value) {
  return Boolean(value && typeof value === 'object' && INSTALLED_MANAGERS.has(value));
}

/** Guardian has no named mount or injectable namespace port. Every operation
 * is tied to the original installed lease and its pre-published private binding. */
export function createInstalledBrowserKernelGuardianNetworkNamespaceManager() {
  if (arguments.length !== 0) {
    fail('browser_kernel_firecracker_netns_configuration_invalid', 'Guardian namespace manager accepts no arguments');
  }
  const records = new WeakMap();
  const instances = new Map();
  const retained = capability => {
    const record = records.get(capability);
    if (!record) fail('browser_kernel_firecracker_netns_recovery_unproved', 'original Guardian namespace binding was not retained');
    return record;
  };
  const release = capability => {
    const record = retained(capability);
    if (closeBrowserKernelGuardianNetworkNamespaceBinding(capability) !== true) {
      fail('browser_kernel_firecracker_netns_teardown_unproved', 'original Guardian namespace closure is unproved');
    }
    if (instances.get(record.plan.instanceId) === capability) instances.delete(record.plan.instanceId);
    return true;
  };
  const manager = Object.freeze({
    prepare(capability) {
      if (!isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(capability)) {
        fail('browser_kernel_firecracker_netns_plan_invalid', 'Guardian namespace requires the exact open installed lease');
      }
      const plan = readBrowserKernelFirecrackerTrustedPlan(capability);
      if (records.has(capability) || instances.has(plan.instanceId)) {
        fail('browser_kernel_firecracker_netns_reused', 'Guardian namespace lease or active instance is already bound');
      }
      const binding = prepareBrowserKernelGuardianNetworkNamespaceBinding(capability);
      records.set(capability, Object.freeze({ plan, binding }));
      instances.set(plan.instanceId, capability);
      return binding;
    },
    provision(capability) {
      retained(capability);
      return provisionBrowserKernelGuardianNetworkNamespaceBinding(capability);
    },
    attestation(capability) {
      retained(capability);
      return attestBrowserKernelGuardianNetworkNamespaceBinding(capability);
    },
    release,
    reconcile(capability) {
      const record = retained(capability); // Never recover from an empty manager map.
      release(capability);
      return readBrowserKernelGuardianNetworkNamespaceBindingEvidence(record.binding, record.plan);
    },
  });
  MANAGERS.add(manager);
  GUARDIAN_INSTALLED_MANAGERS.add(manager);
  return manager;
}

export function isInstalledBrowserKernelGuardianNetworkNamespaceManager(value) {
  return Boolean(value && typeof value === 'object' && GUARDIAN_INSTALLED_MANAGERS.has(value));
}

export function browserKernelFirecrackerNetworkNamespaceVersion() {
  return 'b4-browser-kernel-firecracker-network-namespace-v1';
}
