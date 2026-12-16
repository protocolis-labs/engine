import { closeSync, fstatSync } from 'node:fs';
import { Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import {
  CredentialPacketError,
  readBrokerFormCredential,
  validateBrokerCredentialDescriptor,
} from './credential-packet.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const NOW = Date.now.bind(Date);
const MONOTONIC_NOW = performance.now.bind(performance);
const CLAIMED_DESCRIPTORS = new Set();
const HEADER_BYTES = 17;
const MAGIC_BYTES = Buffer.from('KVUWC001', 'ascii');
const MAX_USERNAME_BYTES = 4_096;
const MAX_PASSWORD_BYTES = 16_384;
const MAX_PACKET_BYTES = HEADER_BYTES + MAX_USERNAME_BYTES + MAX_PASSWORD_BYTES;
const MAX_READ_MS = 5_000;
const failure = (code, message) => new CredentialPacketError(code, message);

/**
 * Bounded asynchronous custody for one inherited pipe/socket generation.
 * There is no connect, path, environment, descriptor or clock callback input.
 * Local descriptor/ref binding is NOT authenticated broker-parent provenance.
 * A fresh private owner process supplies a fresh inherited descriptor; an
 * owned attempt is never refunded even if that integer is later reused.
 */
export async function readBrowserKernelPrivateInheritedFormCredential(value) {
  if (arguments.length !== 1) throw failure('credential_packet_invalid', 'one exact private credential request is required');
  return readCredential(value, false);
}

/** Fixed private-owner descriptor. Expected reference comes from admission,
 * never environment. Parent provenance is checked by the separate ingress. */
export async function readBrowserKernelPrivateFixedFormCredential(value) {
  if (arguments.length !== 1) throw failure('credential_packet_invalid', 'one exact private credential request is required');
  return readCredential(value, true);
}

async function readCredential(value, fixed) {
  const request = snapshotBrowserKernelExactRecord(value, ['credentialRef', 'expiresAtMs'], {
    fail: () => { throw failure('credential_packet_invalid', 'private credential request is not inert and exact'); },
    code: 'credential_packet_invalid', field: 'private credential request',
  });
  const now = NOW();
  if (!Number.isSafeInteger(request.expiresAtMs) || request.expiresAtMs <= now) {
    throw failure('credential_packet_expired', 'the credential read lifetime is not current');
  }
  const readDeadline = MONOTONIC_NOW() + Math.min(MAX_READ_MS, request.expiresAtMs - now);
  // Capture before the first await. Ref mismatch never adopts or closes an FD.
  const environment = Object.freeze({
    UWC_CREDENTIAL_REF: fixed ? request.credentialRef : process.env.UWC_CREDENTIAL_REF,
    UWC_CREDENTIAL_FD: fixed ? '3' : process.env.UWC_CREDENTIAL_FD,
  });
  const { fd } = validateBrokerCredentialDescriptor(request.credentialRef, environment);
  if (CLAIMED_DESCRIPTORS.has(fd)) throw failure('credential_fd_replayed', 'the inherited credential descriptor was already claimed');
  // Allocate before adoption so even an allocation failure cannot strand an
  // owned descriptor. No asynchronous work occurs before the claim below.
  const bytes = Buffer.alloc(MAX_PACKET_BYTES);
  CLAIMED_DESCRIPTORS.add(fd);
  let socket = null;
  let length = 0;
  let expectedLength = null;
  let ended = false;
  let outcome = null;
  let timer = null;
  try {
    try {
      const stat = fstatSync(fd);
      if (!stat.isFIFO() && !stat.isSocket()) {
        throw failure('credential_descriptor_type_invalid', 'credential transport must be an inherited pipe or socket');
      }
      socket = new Socket({ fd, readable: true, writable: false, highWaterMark: MAX_PACKET_BYTES });
      socket.pause();
    } catch (error) {
      // No wrapper owns this descriptor if construction did not return. Do
      // not retry or reopen it. A preexisting EBADF needs no second close.
      if (error?.code !== 'EBADF') {
        try { closeSync(fd); } catch (closeError) {
          if (closeError?.code !== 'EBADF') throw failure('credential_packet_close_failed', 'credential descriptor closure is unproved');
        }
      }
      throw error instanceof CredentialPacketError ? error
        : failure('credential_packet_read_failed', 'the inherited credential transport could not be adopted');
    }
    await new Promise((resolve, reject) => {
      const stop = error => {
        outcome ??= error;
        socket.destroy();
      };
      socket.on('data', chunk => {
        try {
          if (outcome !== null) return;
          if (MONOTONIC_NOW() >= readDeadline) {
            stop(failure('credential_packet_timeout', 'credential frame deadline elapsed'));
            return;
          }
          if (length + chunk.length > MAX_PACKET_BYTES) {
            stop(failure('credential_packet_invalid', 'credential frame exceeds its fixed bound'));
            return;
          }
          chunk.copy(bytes, length);
          length += chunk.length;
          if (expectedLength === null && length >= HEADER_BYTES) {
            const usernameLength = bytes.readUInt32BE(9);
            const passwordLength = bytes.readUInt32BE(13);
            if (!bytes.subarray(0, 8).equals(MAGIC_BYTES) || bytes[8] !== 3
              || usernameLength < 1 || usernameLength > MAX_USERNAME_BYTES
              || passwordLength < 1 || passwordLength > MAX_PASSWORD_BYTES) {
              stop(failure('credential_packet_invalid', 'credential frame header is invalid'));
              return;
            }
            expectedLength = HEADER_BYTES + usernameLength + passwordLength;
          }
          if (expectedLength !== null && length > expectedLength) {
            stop(failure('credential_packet_invalid', 'credential frame has trailing bytes'));
          }
        } finally { chunk.fill(0); }
      });
      socket.on('error', () => stop(failure('credential_packet_read_failed', 'credential transport failed')));
      socket.once('end', () => {
        ended = true;
        if (MONOTONIC_NOW() >= readDeadline) {
          stop(failure('credential_packet_timeout', 'credential frame deadline elapsed'));
        } else if (expectedLength === null || length !== expectedLength) {
          stop(failure('credential_packet_invalid', 'credential frame is truncated'));
        } else socket.destroy();
      });
      socket.once('close', () => {
        clearTimeout(timer);
        if (outcome !== null) reject(outcome);
        else if (MONOTONIC_NOW() >= readDeadline) reject(failure('credential_packet_timeout', 'credential frame deadline elapsed'));
        else if (!ended) reject(failure('credential_packet_read_failed', 'credential transport closed before EOF'));
        else resolve();
      });
      const remainingMs = readDeadline - MONOTONIC_NOW();
      timer = setTimeout(() => stop(failure('credential_packet_timeout', 'credential frame deadline elapsed')), Math.max(0, remainingMs));
      socket.resume();
    });
    if (NOW() >= request.expiresAtMs) throw failure('credential_packet_expired', 'credential admission expired before materialization');
    // Reuse the existing frame decoder only after bounded EOF and confirmed
    // descriptor closure. The internal callback cannot perform another read.
    return readBrokerFormCredential(request.credentialRef, {
      environment,
      readPacket: () => bytes.subarray(0, length),
    });
  } finally {
    clearTimeout(timer);
    bytes.fill(0);
  }
}
