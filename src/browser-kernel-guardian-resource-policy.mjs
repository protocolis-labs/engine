// A private, source-owned projection of an already-consumed flow grant.  This
// policy deliberately creates a conservative guest charged-memory/task
// enforcement ceiling. It does not reinterpret sampled rssBytes/pids as
// cgroup usage or prove aggregate RSS stays within the new kernel ceiling.
import {
  BROWSER_KERNEL_HARD_BUDGETS,
  browserKernelFlowGrantDigest,
  validateBrowserKernelFlowGrant,
} from './browser-kernel-contract.mjs';
import { validateBrowserKernelTargetLaunchGrant } from './browser-kernel-private-target-grant.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

const SCHEMA = 'apc-browser-kernel-guardian-resource-policy.v1';
const SHA256 = /^[a-f0-9]{64}$/u;
const KEYS = Object.freeze(['schema', 'flowGrantSha256', 'memoryMaxBytes', 'tasksMax']);

export class BrowserKernelGuardianResourcePolicyError extends Error {
  constructor() {
    super('browser kernel guardian resource policy is invalid');
    this.name = 'BrowserKernelGuardianResourcePolicyError';
    this.code = 'browser_kernel_guardian_resource_policy_invalid';
  }
}

function fail() { throw new BrowserKernelGuardianResourcePolicyError(); }

function exact(value) {
  return snapshotBrowserKernelExactRecord(value, KEYS, {
    fail,
    code: 'browser_kernel_guardian_resource_policy_invalid',
    field: 'guardian resource policy',
  });
}

function integer(value, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 1 || value > maximum) fail();
  return value;
}

/** Validates inert policy data; it mints no native, source, or guest authority. */
export function validateBrowserKernelGuardianResourcePolicy(value) {
  if (arguments.length !== 1) fail();
  try {
    const policy = exact(value);
    if (policy.schema !== SCHEMA || typeof policy.flowGrantSha256 !== 'string'
      || !SHA256.test(policy.flowGrantSha256)) fail();
    return Object.freeze({
      schema: SCHEMA,
      flowGrantSha256: policy.flowGrantSha256,
      memoryMaxBytes: integer(policy.memoryMaxBytes, BROWSER_KERNEL_HARD_BUDGETS.rssBytes),
      tasksMax: integer(policy.tasksMax, BROWSER_KERNEL_HARD_BUDGETS.pids),
    });
  } catch {
    fail();
  }
}

/**
 * Projects only the original, validated authority held by the admission
 * coordinator. The target grant digest prevents a copied flow grant from
 * selecting a different guest policy. This inert utility alone does not turn
 * a copied public grant, hash, or policy into source authority.
 */
export function projectBrowserKernelGuardianResourcePolicy(flowGrant, targetGrant, nowMs) {
  if (arguments.length !== 3 || !Number.isSafeInteger(nowMs) || Object.is(nowMs, -0)) fail();
  try {
    const rawFlow = snapshotBrowserKernelPlainData(flowGrant, {
      fail, code: 'browser_kernel_guardian_resource_policy_invalid', field: 'guardian flow grant',
    });
    const rawTarget = snapshotBrowserKernelPlainData(targetGrant, {
      fail, code: 'browser_kernel_guardian_resource_policy_invalid', field: 'guardian target grant',
    });
    const flow = validateBrowserKernelFlowGrant(rawFlow, { nowMs });
    const target = validateBrowserKernelTargetLaunchGrant(rawTarget, { nowMs });
    const flowGrantSha256 = browserKernelFlowGrantDigest(flow);
    if (target.flowGrantSha256 !== flowGrantSha256 || target.leaseId !== flow.leaseId) fail();
    return validateBrowserKernelGuardianResourcePolicy({
      schema: SCHEMA,
      flowGrantSha256,
      memoryMaxBytes: flow.budgets.rssBytes,
      tasksMax: flow.budgets.pids,
    });
  } catch {
    fail();
  }
}
