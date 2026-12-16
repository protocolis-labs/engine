// Guardian-only startup synchronization. Neither the Firecracker ACK nor the
// fixed guest preamble is authority, attestation, or a successful lifecycle.
import { types } from 'node:util';
import {
  snapshotBrowserKernelResourceRecord,
  snapshotBrowserKernelShallowRecord,
} from './browser-kernel-plain-snapshot.mjs';

const READY = Buffer.from('APC-GUARDIAN-READY/1\n', 'ascii');
const MAX_ACK = 32;
const MAX_WAIT_MS = 30_000;
const USED = new WeakSet();
const INVALID = 'browser_kernel_guardian_control_readiness_invalid';
const UNAVAILABLE = 'browser_kernel_guardian_control_readiness_unavailable';
const ACK_INVALID = 'browser_kernel_firecracker_native_vsock_ack_invalid';
const PRE_ACK_UNAVAILABLE = 'browser_kernel_firecracker_native_vsock_unavailable';
const OWN_ERRORS = new WeakMap();
const ERROR_CODES = new Set([INVALID, UNAVAILABLE, ACK_INVALID, PRE_ACK_UNAVAILABLE,
  'browser_kernel_guardian_control_readiness_clock_invalid',
  'browser_kernel_guardian_control_readiness_deadline_elapsed',
  'browser_kernel_guardian_control_readiness_timeout']);

export class BrowserKernelGuardianControlReadinessError extends Error {
  constructor(code) {
    super('Guardian control startup synchronization failed');
    this.name = 'BrowserKernelGuardianControlReadinessError';
    this.code = ERROR_CODES.has(code) ? code : UNAVAILABLE;
    OWN_ERRORS.set(this, this.code);
  }
}
const fail = code => { throw new BrowserKernelGuardianControlReadinessError(code); };
const dispose = value => { try { value?.destroy?.(); } catch { /* Original stream is terminal. */ } };

function checkedOptions(value) {
  const out = snapshotBrowserKernelShallowRecord(value, { code: INVALID, field: 'Guardian control options', fail });
  if (Object.keys(out).some(k => !['guestPort', 'deadlineAtMs', 'clock'].includes(k))
    || !Number.isSafeInteger(out.guestPort) || out.guestPort < 1024 || out.guestPort > 65535
    || !Number.isSafeInteger(out.deadlineAtMs)
    || out.clock !== undefined && (typeof out.clock !== 'function' || types.isProxy(out.clock))) fail(INVALID);
  return { guestPort: out.guestPort, deadlineAtMs: out.deadlineAtMs, clock: out.clock ?? Date.now };
}

/**
 * Own one already-connected control socket from its first byte through ACK
 * and readiness. The caller must first select the matching pinned release
 * protocol. No pathname dial, retry, guest authority or automatic resume.
 */
export async function connectBrowserKernelGuardianControlReady(socketValue, optionsValue = {}) {
  if (!socketValue || !['object', 'function'].includes(typeof socketValue) || types.isProxy(socketValue)) fail(INVALID);
  if (USED.has(socketValue)) { dispose(socketValue); fail(INVALID); }
  USED.add(socketValue); // Before any caller-controlled getter, clock or socket method.
  let socket, closed = false, progress = false, rejectPending = null, timer, dataListener;
  let lastNow = null, ackBytes = 0, readyBytes = 0, ackReceived = false, hostPort = null;
  let writeDone = false;
  const ack = Buffer.alloc(MAX_ACK);
  const unavailable = () => progress ? UNAVAILABLE : PRE_ACK_UNAVAILABLE;
  const terminal = code => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    rejectPending?.(new BrowserKernelGuardianControlReadinessError(code));
    dispose(socket ?? socketValue);
  };
  const onError = () => terminal(unavailable());
  const onEnd = () => terminal(unavailable());
  const onClose = () => {
    terminal(unavailable());
    // Keep a content-blind drain until the original close notification, even
    // after successful handoff. Never remove it before an asynchronous error.
    try {
      socket.removeListener('error', onError); socket.removeListener('end', onEnd);
      socket.removeListener('close', onClose);
      if (dataListener) socket.removeListener('data', dataListener);
    } catch { /* Closed resource, no retry. */ }
  };
  try {
    socket = snapshotBrowserKernelResourceRecord(socketValue, {
      methods: ['write', 'destroy', 'on', 'removeListener', 'pause', 'resume'],
    }, { code: INVALID, field: 'Guardian control socket', fail });
    socket.on('error', onError); socket.on('end', onEnd); socket.on('close', onClose);
    if (closed) fail(unavailable());
    const input = checkedOptions(optionsValue);
    const now = () => {
      let value;
      try { value = input.clock(); } catch { fail('browser_kernel_guardian_control_readiness_clock_invalid'); }
      if (!Number.isSafeInteger(value) || value < 0 || lastNow !== null && value < lastNow) {
        fail('browser_kernel_guardian_control_readiness_clock_invalid');
      }
      lastNow = value; return value;
    };
    const started = now();
    if (closed) fail(unavailable());
    if (input.deadlineAtMs <= started) fail('browser_kernel_guardian_control_readiness_deadline_elapsed');
    const deadline = Math.min(input.deadlineAtMs, started + MAX_WAIT_MS);
    const command = Buffer.from(`CONNECT ${input.guestPort}\n`, 'ascii');
    await new Promise((resolve, reject) => {
      rejectPending = reject;
      const settle = () => {
        if (closed || !writeDone || !ackReceived || readyBytes !== READY.length) return;
        clearTimeout(timer);
        try { socket.pause(); } catch { terminal(UNAVAILABLE); return; }
        resolve();
      };
      dataListener = value => {
        if (closed) return;
        progress = true; // Even malformed/partial response progress is never retryable.
        try {
          if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) { terminal(ACK_INVALID); return; }
          // Bound before copying a possibly large incoming frame.
          if (value.byteLength === 0 || value.byteLength > MAX_ACK + READY.length - ackBytes - readyBytes) {
            terminal(ackReceived ? INVALID : ACK_INVALID); return;
          }
          const bytes = Buffer.from(value);
          try {
            for (const byte of bytes) {
              if (!ackReceived) {
                if (ackBytes === MAX_ACK || byte > 0x7f) { terminal(ACK_INVALID); return; }
                ack[ackBytes++] = byte;
                if (byte === 0x0a) {
                  const match = /^OK ([1-9][0-9]{0,9})\n$/u.exec(ack.subarray(0, ackBytes).toString('ascii'));
                  hostPort = match ? Number(match[1]) : 0;
                  if (!Number.isSafeInteger(hostPort) || hostPort < 1 || hostPort > 4294967295) {
                    terminal(ACK_INVALID); return;
                  }
                  ackReceived = true;
                }
              } else {
                if (readyBytes === READY.length || byte !== READY[readyBytes]) { terminal(INVALID); return; }
                readyBytes += 1;
              }
            }
            settle();
          } finally { bytes.fill(0); }
        } catch { terminal(ackReceived ? INVALID : ACK_INVALID); }
      };
      try {
        socket.pause(); socket.on('data', dataListener);
        if (closed) return;
        timer = setTimeout(() => terminal('browser_kernel_guardian_control_readiness_timeout'), deadline - started);
        socket.write(command, error => {
          // A downstream queue can retain command after its callback. Never
          // zero or reuse the buffer whose custody has been transferred.
          if (error) { terminal(unavailable()); return; }
          writeDone = true; settle();
        });
        if (!closed && readyBytes !== READY.length) socket.resume();
      } catch { terminal(UNAVAILABLE); } // A local method throw is never boot-wait evidence.
    });
    const finalNow = now();
    if (closed) fail(unavailable());
    if (finalNow >= deadline) fail('browser_kernel_guardian_control_readiness_deadline_elapsed');
    if (!writeDone || !ackReceived || readyBytes !== READY.length) fail(INVALID);
    const result = Object.freeze({ stream: socketValue, guestPort: input.guestPort,
      assignedHostPort: hostPort, transport: 'guardian_control_unverified_candidate' });
    try { socket.removeListener('data', dataListener); } catch { fail(UNAVAILABLE); }
    if (closed) fail(unavailable());
    return result;
  } catch (error) {
    // Do not inspect caller error properties or expose their runtime text.
    const code = error !== null && typeof error === 'object' ? OWN_ERRORS.get(error) : undefined;
    terminal(code ?? UNAVAILABLE);
    throw code === undefined ? new BrowserKernelGuardianControlReadinessError(UNAVAILABLE) : error;
  } finally { clearTimeout(timer); ack.fill(0); }
}
