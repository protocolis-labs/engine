// Private, non-authoritative failure observations. No request/provider values,
// callbacks, public configuration, replay permission or lifecycle proof.
import * as fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { types } from 'node:util';

const DIRECTORY = '/var/lib/apc/browser-kernel/journals';
// Append-only ordinal ABI. Never derive an event name from runtime text.
export const PRIVATE_OWNER_DIAGNOSTIC_EVENT = Object.freeze({
  ownerInitializing: 1, ownerReady: 2, commandFailed: 3, ownerFailed: 4,
  cleanupFailed: 5, capabilityConsuming: 6, capabilityConsumed: 7,
  capabilityFailed: 8, spawnEntered: 9, spawnSyncFailed: 10,
  spawnAsyncFailed: 11, spawnObserved: 12, spawnClosed: 13,
  nativeLaunchFailed: 14, artifactsStaged: 15, leafAdmitting: 16,
  leafAdmitted: 17, leafRefreshed: 18, leafConsumed: 19, trackerPrepared: 20,
  nativeLaunchPrimaryFailed: 21, nativeLaunchExecutableRetirementFailed: 22,
  controlGuestProcessUnavailable: 23, controlGuestDeadlineUnavailable: 24,
  guardianConnectPreconditionFailed: 25, guardianSocketConnectClosed: 26,
  guardianTransportDetached: 27, guardianSocketHandoffClosed: 28,
  // One-shot local control-flow boundaries, not readiness/lifecycle proofs.
  guardianControlAttemptEntered: 29, guardianControlReadinessReturned: 30,
  guardianConnectionAttemptEntered: 31, guardianConnectionReturned: 32,
  guardianNativeHandleReturning: 33, guardianWorkerInitializationEntered: 34,
  guardianWorkerInitializationReturned: 35,
});
// Only these exact source/OS categories can be retained. Strings are never
// serialized. Unknown errors, decorated getters and proxies map to zero.
const CODES = Object.freeze([
  'browser_kernel_firecracker_native_executable_spec_invalid',
  'browser_kernel_firecracker_native_executable_spec_authority_mismatch',
  'browser_kernel_firecracker_native_artifact_detached',
  'browser_kernel_firecracker_native_netns_unproved',
  'browser_kernel_private_installed_network_namespace_invalid',
  'browser_kernel_private_installed_network_namespace_terminal',
  'browser_kernel_private_installed_network_namespace_unproved',
  'browser_kernel_private_installed_network_namespace_drift',
  'browser_kernel_private_installed_network_namespace_detached',
  'browser_kernel_firecracker_installed_jailer_spawn_invocation_invalid',
  'browser_kernel_firecracker_installed_jailer_spawn_host_unsupported',
  'browser_kernel_firecracker_installed_jailer_spawn_failed',
  'browser_kernel_firecracker_installed_jailer_spawn_child_invalid',
  'browser_kernel_firecracker_installed_jailer_spawn_timeout',
  'browser_kernel_firecracker_process_plan_invalid',
  'browser_kernel_firecracker_process_detached',
  'browser_kernel_firecracker_process_cgroup_reused',
  'browser_kernel_firecracker_process_unavailable',
  'browser_kernel_firecracker_native_port_launch_timeout',
  'browser_kernel_firecracker_native_port_spawn_failed',
  'browser_kernel_firecracker_native_port_prelaunch_refused',
  'browser_kernel_firecracker_native_port_launch_invalid',
  'browser_kernel_firecracker_native_port_cleanup_unproved',
  'browser_kernel_firecracker_native_port_proxy_detached',
  'EACCES', 'EPERM', 'ENOENT', 'ENOEXEC', 'EAGAIN', 'ENOMEM', 'ELOOP', 'E2BIG',
  'browser_kernel_guardian_cgroup_leaf_unproved',
  'browser_kernel_guardian_cgroup_native_adapter_unproved',
  // Append-only launch frontier: original lifetime/registration/process joins,
  // executable retirement, then host control and Guardian handshakes. These
  // fixed source categories are observations, never successful stage proof.
  'browser_kernel_firecracker_installed_jailer_lifetime_unproved',
  'browser_kernel_firecracker_native_cleanup_failed',
  'browser_kernel_firecracker_native_port_process_invalid',
  'browser_kernel_firecracker_native_port_teardown_registration_invalid',
  'browser_kernel_firecracker_process_identity_invalid',
  'browser_kernel_firecracker_process_identity_unavailable',
  'browser_kernel_firecracker_process_executable_unavailable',
  'browser_kernel_guardian_launcher_lifetime_invalid',
  'browser_kernel_guardian_installed_lifecycle_invalid',
  'browser_kernel_guardian_outer_lifecycle_unproved',
  'browser_kernel_firecracker_outer_teardown_binding_detached',
  'browser_kernel_firecracker_native_port_guest_unavailable',
  'browser_kernel_firecracker_native_vsock_unavailable',
  'browser_kernel_firecracker_native_vsock_ack_invalid',
  'browser_kernel_firecracker_native_vsock_timeout',
  'browser_kernel_guardian_firecracker_transport_unavailable',
  'browser_kernel_guardian_firecracker_transport_ack_invalid',
  'browser_kernel_guardian_firecracker_transport_timeout',
  // Versioned startup barrier; prior ordinal values remain unchanged.
  'browser_kernel_guardian_startup_release_required',
  'browser_kernel_guardian_control_readiness_invalid',
  'browser_kernel_guardian_control_readiness_unavailable',
  'browser_kernel_guardian_control_readiness_clock_invalid',
  'browser_kernel_guardian_control_readiness_deadline_elapsed',
  'browser_kernel_guardian_control_readiness_timeout',
]);
const LIMIT = 32;
const events = new Uint16Array(LIMIT), codes = new Uint16Array(LIMIT);
let used = false, active = false, count = 0, overflow = false;
let file = null, directory = null;

/** Synchronous and nonthrowing; no I/O, await, callback or scheduling here. */
export function recordBrowserKernelPrivateOwnerDiagnostic(event, error = null) {
  try {
    if (!active || typeof event !== 'number' || !Number.isInteger(event)
      || event < 1 || event > 35) return;
    if (count === LIMIT) { overflow = true; return; }
    let ordinal = 0;
    if (error !== null && typeof error === 'object' && !types.isProxy(error)) {
      const descriptor = Object.getOwnPropertyDescriptor(error, 'code');
      if (descriptor && Object.hasOwn(descriptor, 'value') && typeof descriptor.value === 'string') {
        for (let i = 0; i < CODES.length; i += 1) {
          if (descriptor.value === CODES[i]) { ordinal = i + 1; break; }
        }
      }
    }
    events[count] = event; codes[count] = ordinal; count += 1;
  } catch { /* Diagnostics never alter the original source operation. */ }
}

const close = () => {
  for (const descriptor of [file, directory]) {
    if (descriptor !== null) try { fs.closeSync(descriptor); } catch { /* Never retry a possibly closed descriptor. */ }
  }
  file = null; directory = null;
};

/** Only the fixed installed child activates this one-shot process-local sink. */
export function beginBrowserKernelPrivateOwnerDiagnostics(...args) {
  if (args.length || used) return;
  used = true;
  try {
    if (process.platform !== 'linux' || process.getuid?.() !== 0 || process.getgid?.() !== 0) return;
    directory = fs.openSync(DIRECTORY, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
    const d = fs.fstatSync(directory);
    if (!d.isDirectory() || d.uid !== 0 || d.gid !== 0 || (d.mode & 0o7777) !== 0o700) throw new Error();
    // Anchor creation to the retained original directory, not a later pathname
    // lookup. The random filename contains no request, account or instance ID.
    file = fs.openSync(`/proc/self/fd/${directory}/owner-diagnostic-${randomUUID()}.json`,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.fchmodSync(file, 0o600);
    const f = fs.fstatSync(file);
    if (!f.isFile() || f.uid !== 0 || f.gid !== 0 || f.nlink !== 1 || (f.mode & 0o7777) !== 0o600) throw new Error();
    active = true;
  } catch { close(); }
}

/** Best effort, AFTER original cleanup; cannot change its result or IPC state.
 * A kill before this point may leave an empty file, never evidence of no work.
 * This does not open/reopen or modify the request's settlement SQLite journal.
 */
export function finishBrowserKernelPrivateOwnerDiagnostics(...args) {
  if (!active || args.length) return;
  active = false; // No retry, reactivation or late event can rewrite the file.
  try {
    const rows = [];
    for (let i = 0; i < count; i += 1) rows[i] = [events[i], codes[i]];
    const bytes = Buffer.from(JSON.stringify({ schema: 'apc-private-owner-diagnostic.v1',
      pid: process.pid, observations: rows, overflow, authority: false }) + '\n');
    let offset = 0;
    while (offset < bytes.length) {
      const written = fs.writeSync(file, bytes, offset, bytes.length - offset);
      if (!Number.isSafeInteger(written) || written < 1 || written > bytes.length - offset) throw new Error();
      offset += written;
    }
    fs.fsyncSync(file);
  } catch { /* Preserve an incomplete diagnostic; do not invent completion. */ }
  finally { close(); }
}
