// Firecracker's UDS CONNECT/OK exchange only establishes a private transport
// candidate.  It is not VM provenance, guardian attestation, or containment.
import { types } from 'node:util';

import {
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const MAX_ACK_BYTES = 32;
const MAX_HANDSHAKE_MS = 30_000;
const USED_SOCKETS = new WeakSet();

export class BrowserKernelGuardianFirecrackerTransportError extends Error {
  constructor(code) {
    super('Firecracker guardian transport handshake failed');
    this.name = 'BrowserKernelGuardianFirecrackerTransportError';
    this.code = code;
  }
}

function fail(code) { throw new BrowserKernelGuardianFirecrackerTransportError(code); }

function disposeRaw(value) {
  try { value?.destroy?.(); } catch { /* source-owned socket is terminal */ }
}

function checkedSocket(value) {
  try {
    return snapshotBrowserKernelResourceRecord(value, {
      methods: ['write', 'destroy', 'on', 'removeListener', 'pause', 'resume'],
    }, {
      code: 'browser_kernel_guardian_firecracker_transport_invalid', field: 'guardian socket',
      fail: code => fail(code),
    });
  } catch (error) {
    if (error instanceof BrowserKernelGuardianFirecrackerTransportError) throw error;
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
}

function options(value) {
  let candidate;
  try {
    candidate = snapshotBrowserKernelShallowRecord(value, {
      code: 'browser_kernel_guardian_firecracker_transport_invalid', field: 'guardian transport options',
      fail: code => fail(code),
    });
  } catch (error) {
    if (error instanceof BrowserKernelGuardianFirecrackerTransportError) throw error;
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
  if (Object.keys(candidate).some(key => !['guestPort', 'deadlineAtMs', 'clock'].includes(key))
    || !Object.hasOwn(candidate, 'guestPort') || !Object.hasOwn(candidate, 'deadlineAtMs')) {
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
  if (!Number.isSafeInteger(candidate.guestPort) || candidate.guestPort < 1 || candidate.guestPort > 1023
    || !Number.isSafeInteger(candidate.deadlineAtMs)
    || candidate.clock !== undefined && (typeof candidate.clock !== 'function' || types.isProxy(candidate.clock))) {
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
  return Object.freeze({ guestPort: candidate.guestPort, deadlineAtMs: candidate.deadlineAtMs,
    clock: candidate.clock ?? Date.now });
}

function ackPort(bytes) {
  if (bytes.length < 6 || bytes.length > MAX_ACK_BYTES || bytes.some(byte => byte > 0x7f)) {
    fail('browser_kernel_guardian_firecracker_transport_ack_invalid');
  }
  const text = bytes.toString('ascii');
  const match = /^OK ([1-9][0-9]{0,9})\n$/u.exec(text);
  const port = match ? Number(match[1]) : 0;
  if (!Number.isSafeInteger(port) || port < 1 || port > 4_294_967_295) {
    fail('browser_kernel_guardian_firecracker_transport_ack_invalid');
  }
  return port;
}

/**
 * Complete only the Firecracker UDS CONNECT/OK handshake on a caller-owned,
 * already-connected socket. No pathname dialing or VM provenance occurs here.
 */
export async function connectBrowserKernelFirecrackerGuardian(socketValue, optionsValue = {}) {
  // This reservation deliberately precedes every caller-controlled getter,
  // options snapshot, clock read, and socket method call.
  if (!socketValue || (typeof socketValue !== 'object' && typeof socketValue !== 'function')
    || types.isProxy(socketValue)) {
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
  // A second caller poisons the one physical stream.  Letting the first call
  // complete would hand the same transport to two owners after reentry.
  if (USED_SOCKETS.has(socketValue)) {
    disposeRaw(socketValue);
    fail('browser_kernel_guardian_firecracker_transport_invalid');
  }
  USED_SOCKETS.add(socketValue);
  let socket;
  let closed = false;
  let listeners = null;
  let abort = null;
  let setupListeners = null;
  let detachSetupListeners = null;
  const retire = code => {
    if (closed) return;
    closed = true;
    // Keep error/close listeners until destroy completes: write failures can
    // surface asynchronously after the handshake has already failed.
    try { socket?.destroy(); } catch { /* terminal */ }
    if (!socket && !listeners) disposeRaw(socketValue);
    return code;
  };
  try {
    socket = checkedSocket(socketValue);
    const setupTerminal = () => {
      if (typeof abort === 'function') { abort('browser_kernel_guardian_firecracker_transport_unavailable'); return; }
      if (closed) return;
      closed = true;
      try { socket.destroy(); } catch { /* terminal drain */ }
    };
    const setupClose = () => {
      setupTerminal();
      // Close is the last late-error boundary. Removing now (never before
      // destroy) releases the handoff drain rather than retaining old abort
      // closures for the lifetime of a dead socket.
      try { detachSetupListeners?.(); } catch { /* closed socket */ }
    };
    setupListeners = Object.freeze({ error: setupTerminal, close: setupClose, end: setupTerminal });
    detachSetupListeners = () => {
      socket.removeListener('error', setupListeners.error); socket.removeListener('close', setupListeners.close);
      socket.removeListener('end', setupListeners.end);
    };
    // Install a content-blind terminal drain before options, clock, or any
    // other caller-controlled callback surface.
    socket.on('error', setupListeners.error); socket.on('close', setupListeners.close); socket.on('end', setupListeners.end);
    if (closed) fail('browser_kernel_guardian_firecracker_transport_unavailable');
    const input = options(optionsValue);
    let lastNow = null;
    const now = () => {
      let current;
      try { current = input.clock(); } catch { fail('browser_kernel_guardian_firecracker_transport_clock_invalid'); }
      if (!Number.isSafeInteger(current) || current < 0 || lastNow !== null && current < lastNow) {
        fail('browser_kernel_guardian_firecracker_transport_clock_invalid');
      }
      lastNow = current;
      return current;
    };
    const startedAtMs = now();
    if (input.deadlineAtMs <= startedAtMs) fail('browser_kernel_guardian_firecracker_transport_deadline_elapsed');
    const effectiveDeadlineAtMs = Math.min(input.deadlineAtMs, startedAtMs + MAX_HANDSHAKE_MS);
    const timeoutMs = effectiveDeadlineAtMs - startedAtMs;
    const command = Buffer.from(`CONNECT ${input.guestPort}\n`, 'ascii');
    const chunks = [];
    let total = 0;
    let pending;
    let timer;
    let detachSuccess;
    try {
      await new Promise((resolve, reject) => {
        pending = { resolve, reject, writeDone: false, ackReceived: false, assignedHostPort: null };
        const terminal = code => {
          if (closed) return;
          closed = true;
          clearTimeout(timer);
          if (typeof pending.reject === 'function') pending.reject(new BrowserKernelGuardianFirecrackerTransportError(code));
          try { socket.destroy(); } catch { /* terminal */ }
        };
        abort = terminal;
        detachSuccess = () => {
          try {
            socket.removeListener('data', listeners.data); socket.removeListener('error', listeners.error);
            socket.removeListener('close', listeners.close); socket.removeListener('end', listeners.end);
            // Keep the setup drain through close after handoff. It has no data
            // semantics, but consumes a late async socket error while the
            // caller installs the guardian channel on the paused stream.
          } catch { terminal('browser_kernel_guardian_firecracker_transport_unavailable'); }
        };
        const settle = () => {
          if (closed || !pending.writeDone || !pending.ackReceived) return;
          clearTimeout(timer);
          try { socket.pause(); } catch { terminal('browser_kernel_guardian_firecracker_transport_unavailable'); return; }
          // Keep every terminal/data listener through final clock validation
          // and publication. A late byte/error must still fail this attempt.
          resolve();
        };
        listeners = Object.freeze({
          error: () => terminal('browser_kernel_guardian_firecracker_transport_unavailable'),
          close: () => terminal('browser_kernel_guardian_firecracker_transport_unavailable'),
          end: () => terminal('browser_kernel_guardian_firecracker_transport_unavailable'),
          data: value => {
            try {
              if (closed || pending.ackReceived || (!Buffer.isBuffer(value) && !(value instanceof Uint8Array))) {
                terminal('browser_kernel_guardian_firecracker_transport_ack_invalid'); return;
              }
              const chunk = Buffer.from(value);
              total += chunk.length;
              if (total > MAX_ACK_BYTES) { chunk.fill(0); terminal('browser_kernel_guardian_firecracker_transport_ack_invalid'); return; }
              const newline = chunk.indexOf(0x0a);
              if (newline === -1) { chunks.push(chunk); return; }
              if (newline !== chunk.length - 1) { chunk.fill(0); terminal('browser_kernel_guardian_firecracker_transport_ack_invalid'); return; }
              chunks.push(chunk);
              const line = Buffer.concat(chunks, total);
              try { pending.assignedHostPort = ackPort(line); pending.ackReceived = true; }
              finally { line.fill(0); for (const item of chunks) item.fill(0); chunks.length = 0; }
              settle();
            } catch (error) {
              terminal(error?.code ?? 'browser_kernel_guardian_firecracker_transport_ack_invalid');
            }
          },
        });
        try {
          socket.pause();
          socket.on('error', listeners.error); socket.on('close', listeners.close);
          socket.on('end', listeners.end); socket.on('data', listeners.data);
          if (closed) return;
          timer = setTimeout(() => terminal('browser_kernel_guardian_firecracker_transport_timeout'), timeoutMs);
          socket.write(command, error => {
            // The public port command may still be retained by a downstream
            // queue after this callback. Do not mutate transferred bytes.
            if (error) { terminal('browser_kernel_guardian_firecracker_transport_unavailable'); return; }
            pending.writeDone = true;
            settle();
          });
          // Resume only to receive the handshake ACK; settle() pauses before
          // handoff, preventing an unsolicited guardian frame race.
          if (!closed && !pending.ackReceived) socket.resume();
        } catch {
          terminal('browser_kernel_guardian_firecracker_transport_unavailable');
        }
      });
      const finalNow = now();
      if (closed) fail('browser_kernel_guardian_firecracker_transport_unavailable');
      if (finalNow >= effectiveDeadlineAtMs || !pending.writeDone || !pending.ackReceived) {
        fail('browser_kernel_guardian_firecracker_transport_deadline_elapsed');
      }
      const result = Object.freeze({ stream: socketValue, guestPort: input.guestPort,
        assignedHostPort: pending.assignedHostPort, transport: 'guardian_unverified_candidate' });
      if (closed) fail('browser_kernel_guardian_firecracker_transport_unavailable');
      detachSuccess();
      if (closed) fail('browser_kernel_guardian_firecracker_transport_unavailable');
      return result;
    } finally { clearTimeout(timer); }
  } catch (error) {
    retire(error?.code ?? 'browser_kernel_guardian_firecracker_transport_unavailable');
    throw error;
  }
}
