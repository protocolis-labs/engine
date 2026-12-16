// Bounded parser for stdout from the already-owned, installed VZ host
// launcher. It performs no spawning, peer authentication, or authority work.
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { snapshotBrowserKernelPrivateBrokerListeningRecord } from './browser-kernel-private-broker-listening.mjs';

const LAUNCHER_SCHEMA = 'apc-vz-host-launcher-event.v1';
const HOST_SCHEMA = 'apc-vz-host-process-event.v1';
const LISTENING_SCHEMA = 'apc-private-broker-bridge-listening.v1';
const MAX_LINE_BYTES = 4096;
const MAX_TOTAL_BYTES = 64 * 1024;
const SHA256 = /^[a-f0-9]{64}$/u;
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
const LAUNCHER_IDENTITY_FIELDS = Object.freeze([
  'browserAuthority', 'childPid', 'deploymentSha256', 'hostCodeIdentity', 'ownerSettled', 'phase', 'schema',
]);
const LAUNCHER_REAPED_FIELDS = Object.freeze([
  'browserAuthority', 'childReaped', 'ownerSettled', 'phase', 'schema', 'waitStatus',
]);
const HOST_EVENT_FIELDS = Object.freeze(['browserAuthority', 'phase', 'schema']);
const HOST_CLEAN_FIELDS = Object.freeze(['browserAuthority', 'ownerSettled', 'phase', 'schema']);
const ACTIVE_HOST_PHASES = new Set(['owner_prepared', 'machine_running', 'broker_connected']);
const TERMINAL_HOST_PHASES = new Set([
  'adapter_unavailable', 'launch_failed', 'machine_start_failed', 'guest_readiness_timeout',
  'broker_connect_failed', 'broker_closed', 'signal_received', 'physical_stop_failed',
  'physical_stop_quarantined', 'physical_stop_clean', 'invalid_arguments', 'platform_unavailable',
]);
const REPEATED_TERMINAL_CAUSES = new Set([
  'machine_start_failed', 'guest_readiness_timeout', 'broker_connect_failed', 'broker_closed', 'signal_received',
]);
// APCVZBrokerConnection retains its VZ connect callback after close(). Its
// late onStart failure and onClosed callbacks are still emitted by the host
// process, even when closePhysical() has already made an earlier timeout or
// signal terminal. They remain lifecycle evidence, never a return to ready.
const LATE_BROKER_TERMINALS = new Set(['broker_connect_failed', 'broker_closed']);
const PHYSICAL_TERMINALS = new Set(['physical_stop_failed', 'physical_stop_quarantined', 'physical_stop_clean']);

export const BROWSER_KERNEL_PRIVATE_VZ_LAUNCHER_EVENT_MAX_LINE_BYTES = MAX_LINE_BYTES;
export const BROWSER_KERNEL_PRIVATE_VZ_LAUNCHER_EVENT_MAX_TOTAL_BYTES = MAX_TOTAL_BYTES;

export class BrowserKernelPrivateVZLauncherEventError extends Error {
  constructor() {
    super('private VZ launcher event stream is invalid');
    this.name = 'BrowserKernelPrivateVZLauncherEventError';
    this.code = 'browser_kernel_private_vz_launcher_event_invalid';
  }
}

const invalid = () => { throw new BrowserKernelPrivateVZLauncherEventError(); };
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, {
  fail: invalid, code: 'browser_kernel_private_vz_launcher_event_invalid', field,
});

function ordinaryBuffer(value) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid();
  let length;
  try { length = Reflect.apply(BYTE_LENGTH, value, []); } catch { invalid(); }
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_TOTAL_BYTES) invalid();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some(key => typeof key !== 'string')) invalid();
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || descriptor.enumerable !== true || descriptor.writable !== true || descriptor.configurable !== true) invalid();
  }
  return length;
}

function canonicalBase64(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') < 4 || Buffer.byteLength(value, 'utf8') > 88) invalid();
  const decoded = Buffer.from(value, 'base64');
  if (decoded.length < 1 || decoded.length > 64 || decoded.toString('base64') !== value) invalid();
  return value;
}

function canonicalLine(value, line) {
  let encoded;
  try { encoded = `${canonicalJson(value, { maxBytes: MAX_LINE_BYTES - 1 })}\n`; } catch { invalid(); }
  if (encoded !== line) invalid();
}

function launcherIdentity(value, line) {
  const record = exact(value, LAUNCHER_IDENTITY_FIELDS, 'launcher identity event');
  if (record.schema !== LAUNCHER_SCHEMA || record.phase !== 'child_identity_verified'
    || record.browserAuthority !== false || record.ownerSettled !== false
    || !Number.isSafeInteger(record.childPid) || record.childPid < 1 || record.childPid > 2_147_483_647
    || typeof record.deploymentSha256 !== 'string' || !SHA256.test(record.deploymentSha256)) invalid();
  canonicalBase64(record.hostCodeIdentity);
  canonicalLine(record, line);
  return Object.freeze({ deploymentSha256: record.deploymentSha256, hostCodeIdentity: record.hostCodeIdentity,
    childPid: record.childPid });
}

function launcherReaped(value, line) {
  const record = exact(value, LAUNCHER_REAPED_FIELDS, 'launcher reap event');
  if (record.schema !== LAUNCHER_SCHEMA || record.phase !== 'child_reaped'
    || record.browserAuthority !== false || record.ownerSettled !== false || record.childReaped !== true
    || !Number.isSafeInteger(record.waitStatus) || record.waitStatus < 0 || record.waitStatus > 2_147_483_647) invalid();
  canonicalLine(record, line);
  return record.waitStatus;
}

function hostEvent(value, line) {
  const clean = value?.phase === 'physical_stop_clean';
  const record = exact(value, clean ? HOST_CLEAN_FIELDS : HOST_EVENT_FIELDS, 'host process event');
  if (record.schema !== HOST_SCHEMA || record.browserAuthority !== false || typeof record.phase !== 'string'
    || (!ACTIVE_HOST_PHASES.has(record.phase) && !TERMINAL_HOST_PHASES.has(record.phase))
    || (clean && record.ownerSettled !== false)) invalid();
  canonicalLine(record, line);
  return record.phase;
}

function listening(value, line, deploymentSha256) {
  if (value?.schema !== LISTENING_SCHEMA) invalid();
  let record;
  try { record = snapshotBrowserKernelPrivateBrokerListeningRecord(value); } catch { invalid(); }
  if (record.deploymentSha256 !== deploymentSha256) invalid();
  canonicalLine(record, line);
  return record;
}

/**
 * Observes canonical launcher stdout from one root-owned installed host
 * process. `ready` means only that the three observed host metadata events
 * occurred; it is not VM/peer authentication, browser authority, settlement,
 * or a promise that the host remains live.
 */
export function createBrowserKernelPrivateVZLauncherEventObserver() {
  if (arguments.length !== 0) invalid();
  let pending = Buffer.alloc(0), totalBytes = 0, ended = false, failed = false;
  let first = true, terminal = false, ready = false, machineRunning = false, brokerConnected = false;
  let deploymentSha256 = null, hostCodeIdentity = null, childPid = null, listeningRecord = null;
  let childReaped = false, waitStatus = null, terminalCause = null;
  let physicalTerminalCount = 0;
  const activeCounts = new Map(), terminalCounts = new Map();

  const fail = () => {
    failed = true; terminal = true; ready = false;
    invalid();
  };

  const updateReady = () => {
    if (!terminal && machineRunning && listeningRecord !== null && brokerConnected) ready = true;
  };

  const receiveHostTerminal = phase => {
    const count = (terminalCounts.get(phase) ?? 0) + 1;
    terminalCounts.set(phase, count);
    if (!terminal) {
      terminal = true; ready = false; terminalCause = phase;
      if (PHYSICAL_TERMINALS.has(phase)) physicalTerminalCount = 1;
      return;
    }
    // Source can emit its triggering close phase once before and once inside
    // closePhysical(), then one physical close result. Nothing active may
    // follow a terminal host lifecycle record.
    if (PHYSICAL_TERMINALS.has(phase)) {
      physicalTerminalCount += 1;
      if (physicalTerminalCount === 1) return;
      fail();
    }
    if (phase === terminalCause && REPEATED_TERMINAL_CAUSES.has(phase) && count <= 2) return;
    if (LATE_BROKER_TERMINALS.has(phase) && count <= 2) return;
    fail();
  };

  const receive = lineBytes => {
    let line, value;
    try {
      line = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(lineBytes);
      if (!line.endsWith('\n') || line.length < 2 || line.slice(0, -1).includes('\n') || line.includes('\r')) fail();
      value = JSON.parse(line.slice(0, -1));
    } catch (error) {
      if (error instanceof BrowserKernelPrivateVZLauncherEventError) throw error;
      fail();
    }
    if (first) {
      first = false;
      const identity = launcherIdentity(value, line);
      deploymentSha256 = identity.deploymentSha256;
      hostCodeIdentity = identity.hostCodeIdentity;
      childPid = identity.childPid;
      return;
    }
    if (childReaped || failed) fail();
    if (value?.schema === LAUNCHER_SCHEMA) {
      waitStatus = launcherReaped(value, line);
      childReaped = true; terminal = true; ready = false;
      return;
    }
    if (value?.schema === LISTENING_SCHEMA) {
      if (terminal || listeningRecord !== null) fail();
      listeningRecord = listening(value, line, deploymentSha256);
      updateReady();
      return;
    }
    if (value?.schema !== HOST_SCHEMA) fail();
    const phase = hostEvent(value, line);
    if (ACTIVE_HOST_PHASES.has(phase)) {
      if (terminal || (activeCounts.get(phase) ?? 0) !== 0) fail();
      if (phase === 'machine_running') machineRunning = true;
      if (phase === 'broker_connected') {
        if (!machineRunning || listeningRecord === null) fail();
        brokerConnected = true;
      }
      activeCounts.set(phase, 1);
      updateReady();
      return;
    }
    receiveHostTerminal(phase);
  };

  const snapshot = () => Object.freeze({
    schema: 'apc-browser-kernel-private-vz-launcher-observer.v1',
    state: failed ? 'failed' : terminal ? 'terminal' : ready ? 'ready' : 'collecting',
    ready, terminal, browserAuthority: false, ownerSettled: false,
    deploymentSha256, hostCodeIdentity, childPid, listening: listeningRecord,
    machineRunning, brokerConnected, hostFailure: terminalCause !== null,
    childReaped, waitStatus,
  });

  return Object.freeze({
    push(bytes) {
      if (arguments.length !== 1 || ended || failed) fail();
      let length;
      try { length = ordinaryBuffer(bytes); } catch { fail(); }
      if (totalBytes + length > MAX_TOTAL_BYTES) fail();
      totalBytes += length;
      if (length === 0) return snapshot();
      pending = Buffer.concat([pending, Buffer.from(bytes)], pending.length + length);
      while (true) {
        const newline = pending.indexOf(10);
        if (newline < 0) {
          if (pending.length >= MAX_LINE_BYTES) fail();
          break;
        }
        const lineLength = newline + 1;
        if (lineLength > MAX_LINE_BYTES) fail();
        const line = pending.subarray(0, lineLength);
        pending = pending.subarray(lineLength);
        try {
          receive(line);
        } catch (error) {
          failed = true; terminal = true; ready = false;
          if (error instanceof BrowserKernelPrivateVZLauncherEventError) throw error;
          invalid();
        }
      }
      return snapshot();
    },
    end() {
      if (arguments.length !== 0 || ended || failed) fail();
      ended = true;
      if (!childReaped || pending.length !== 0) fail();
      return snapshot();
    },
    snapshot() {
      if (arguments.length !== 0) invalid();
      return snapshot();
    },
  });
}
