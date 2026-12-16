// Private fresh-process ingress. No public socket listener, path, FD, clock,
// signing-key, policy or factory override. No user identity is inferred here.
import { closeSync, fstatSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { Socket } from 'node:net';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { snapshotBrowserKernelPrivateOwnerRequest,
  BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES } from './browser-kernel-private-owner-form-transfer.mjs';
import { readBrowserKernelPrivateInstalledParentDescriptors } from './browser-kernel-private-installed-parent-descriptors.mjs';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { preflightBrowserKernelPrivateInstalledCgroupParent } from './browser-kernel-private-installed-cgroup-parent.mjs';
import { createBrowserKernelPrivateInstalledCurrentIntentOwner } from './browser-kernel-private-installed-current-intent-owner.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
  browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const NOW = Date.now.bind(Date);
const MONOTONIC = performance.now.bind(performance);
const MAX_BYTES = BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES;
const HANDOFF_MS = 5000;
const FIELDS = Object.freeze(['schema', 'handoffExpiresAtMs', 'deploymentRecordSha256', 'request']);
let reserved = false;
function fail(suffix) {
  const error = new Error('private parent intent handoff failed');
  error.code = `browser_kernel_private_parent_intent_${suffix}`; throw error;
}
const options = { fail: () => fail('invalid'), code: 'browser_kernel_private_parent_intent_invalid', field: 'private parent handoff' };
function sameDescriptor(fd, expected) {
  try {
    const stat = fstatSync(fd, { bigint: true });
    return stat.isSocket() && String(stat.dev) === expected.dev && String(stat.ino) === expected.ino;
  } catch (error) { if (error.code === 'EBADF') return false; throw error; }
}
function closeOriginal(fd, expected) {
  // A closed/reused integer is not the original owned resource. Never close
  // a different current resource just because it has the same descriptor ID.
  if (sameDescriptor(fd, expected)) closeSync(fd);
}
async function readControl(expected) {
  if (!sameDescriptor(4, expected)) fail('detached');
  const bytes = Buffer.alloc(MAX_BYTES);
  const deadline = MONOTONIC() + HANDOFF_MS;
  let socket = null, length = 0, timer = null, ended = false, failure = null;
  try {
    socket = new Socket({ fd: 4, readable: true, writable: false });
    socket.pause();
    await new Promise((resolve, reject) => {
      const stop = suffix => {
        if (failure === null) { try { fail(suffix); } catch (error) { failure = error; } }
        socket.destroy();
      };
      socket.on('data', chunk => {
        try {
          if (failure !== null) return;
          if (MONOTONIC() >= deadline) { stop('timeout'); return; }
          if (length + chunk.length > MAX_BYTES) { stop('invalid'); return; }
          chunk.copy(bytes, length); length += chunk.length;
        } finally { chunk.fill(0); }
      });
      socket.on('error', () => stop('transport'));
      socket.once('end', () => { ended = true; socket.destroy(); });
      socket.once('close', () => {
        clearTimeout(timer);
        if (failure !== null) reject(failure);
        else if (!ended) { try { fail('transport'); } catch (error) { reject(error); } }
        else resolve();
      });
      timer = setTimeout(() => stop('timeout'), Math.max(0, deadline - MONOTONIC()));
      socket.resume();
    });
    if (MONOTONIC() >= deadline) fail('timeout');
    let text, decoded;
    try {
      // Preserve a leading BOM so it cannot disappear before exact canonical
      // comparison. JSON.parse rejects it as a non-JSON framing byte.
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, length));
      decoded = JSON.parse(text);
    }
    catch { fail('invalid'); }
    const record = snapshotBrowserKernelExactRecord(decoded, FIELDS, options);
    let request;
    try { request = snapshotBrowserKernelPrivateOwnerRequest(record.request); }
    catch { fail('invalid'); }
    const schema = request.schema === 'apc-private-owner-committed-start.v1' ? 'apc-private-parent-intent.v3'
      : Object.hasOwn(request, 'upstreamTlsTrust') ? 'apc-private-parent-intent.v2' : 'apc-private-parent-intent.v1';
    if (canonicalJson(record) !== text || record.schema !== schema
      || typeof record.deploymentRecordSha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(record.deploymentRecordSha256)
      || !Number.isSafeInteger(record.handoffExpiresAtMs) || record.handoffExpiresAtMs <= NOW()
      || record.handoffExpiresAtMs > NOW() + HANDOFF_MS) fail('invalid');
    return Object.freeze({ ...record, request });
  } finally {
    clearTimeout(timer); bytes.fill(0);
    // Socket closure is observed before this function settles. If adoption
    // failed, close only the exact original descriptor still present.
    if (socket === null) closeOriginal(4, expected);
  }
}

/**
 * Consume one inherited parent control transfer and compose the real owner.
 * Parent must own both socketpair endpoints exclusively and remain alive until
 * handoff completes. The record expiry bounds transfer freshness only; the
 * admitted owner's existing lifetime remains owned by the current-intent core.
 */
export function prepareBrowserKernelPrivateInstalledParentIntentOwner() {
  if (arguments.length !== 0) fail('invalid');
  if (reserved) fail('replayed');
  reserved = true;
  // Before this succeeds, arbitrary inherited handles have not been adopted.
  const peer = readBrowserKernelPrivateInstalledParentDescriptors();
  let deployment;
  try {
    deployment = readBrowserKernelPrivateInstalledDeploymentRecord();
    // The fixed deployment reader has already joined architecture to its exact
    // source flavor: ARM64 is Guardian, never a caller-selected fallback.
    // Before initialized/credential acceptance, reject an unavailable platform,
    // complete native release or addon ABI. This does NOT reserve/acquire the
    // cgroup parent or assert a provisioned hierarchy. The original foundation
    // repeats these checks and owns all later native acquisition and recovery.
    if (deployment.deployment.architecture === 'arm64') preflightBrowserKernelPrivateInstalledCgroupParent();
  }
  catch (error) {
    closeOriginal(3, peer.credential); closeOriginal(4, peer.control); throw error;
  }
  let accepted = false, closed = false;
  return Object.freeze({
    deploymentRecordSha256: deployment.deploymentRecordSha256,
    accept() {
      if (arguments.length !== 0) return Promise.reject(Object.assign(new Error('private parent accept is invalid'), {
        code: 'browser_kernel_private_parent_intent_invalid',
      }));
      if (accepted || closed) return Promise.reject(Object.assign(new Error('private parent accept was already used'), {
        code: 'browser_kernel_private_parent_intent_replayed',
      }));
      accepted = true;
      return acceptParentIntent(peer, deployment.deploymentRecordSha256);
    },
    close() {
      if (arguments.length !== 0) fail('invalid');
      if (closed || accepted) return;
      // After accept starts, its existing consume/cleanup path owns these FDs.
      // Before it starts, no control Socket or credential reader exists.
      closeOriginal(3, peer.credential); closeOriginal(4, peer.control); closed = true;
    },
  });
}

async function acceptParentIntent(peer, expectedDeploymentSha256) {
  let owner = null;
  try {
    const record = await readControl(peer.control);
    if (process.ppid !== peer.parentPid || !sameDescriptor(3, peer.credential)) fail('detached');
    const deployment = readBrowserKernelPrivateInstalledDeploymentRecord();
    if (deployment.deploymentRecordSha256 !== record.deploymentRecordSha256
      || deployment.deploymentRecordSha256 !== expectedDeploymentSha256) fail('deployment');
    if (record.handoffExpiresAtMs <= NOW()) fail('expired');
    // Durable consumption inside this factory precedes the fixed FD3 read.
    owner = await createBrowserKernelPrivateInstalledCurrentIntentOwner(record.request);
    if (process.ppid !== peer.parentPid) fail('detached');
    if (readBrowserKernelPrivateInstalledDeploymentRecord().deploymentRecordSha256 !== record.deploymentRecordSha256) fail('deployment');
    closeOriginal(3, peer.credential);
    closeOriginal(4, peer.control);
    // Correspondence only, not semantic readiness or broker authentication.
    // The child process sends this digest over its separately held lifetime
    // channel so its parent can bind the acknowledgement to the exact record.
    return Object.freeze({ ...owner,
      parentControlSha256: createHash('sha256').update(canonicalJson(record)).digest('hex') });
  } catch (error) {
    const recovery = owner ?? browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
    const close = async () => {
      const failures = [];
      for (const [fd, expected] of [[3, peer.credential], [4, peer.control]]) {
        try { closeOriginal(fd, expected); } catch (cause) { failures.push(cause); }
      }
      try { if (owner) await owner.close(); else if (recovery) await recovery.destroy(); }
      catch (cause) { failures.push(cause); }
      if (failures.length) throw new AggregateError(failures, 'parent ingress cleanup remains pending');
    };
    try { await close(); } catch (cleanupCause) {
      const pending = new Error('private parent owner cleanup remains pending');
      pending.code = 'browser_kernel_private_parent_intent_cleanup_pending';
      pending.cause = error; pending.cleanupCause = cleanupCause;
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(pending, Object.freeze({ destroy: close }));
    }
    throw error;
  }
}

/** Direct inherited-ingress compatibility path; no cold-launch orchestration. */
export async function createBrowserKernelPrivateInstalledParentIntentOwner() {
  if (arguments.length !== 0) fail('invalid');
  return prepareBrowserKernelPrivateInstalledParentIntentOwner().accept();
}
