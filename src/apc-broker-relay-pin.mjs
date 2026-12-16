// Relay-only PIN verification. The relay reads the current settings for each
// request (unless a caller injects synthetic settings) and keeps a small
// process-independent failure record beside the settings file. It stores no
// PIN, salt, hash, transfer value, origin, or browser state.
import {
  chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync,
} from 'node:fs';
import path from 'node:path';
import { apcSettingsPath, loadApcSettings, verifyBrokerPin } from './apc-settings.mjs';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
// HOSTEDSWITCH C3: no PIN on the hosted service; the relay PIN's state beside the settings file is not read there.
import { isHosted } from './apc-hosted.mjs';

export const APC_BROKER_RELAY_PIN_SCHEMA = 'apc-broker-relay-pin.v1';
const MAX_FAILURES = 5;
const LOCKOUT_MS = 5 * 60_000;

const defaultState = () => ({ schema: APC_BROKER_RELAY_PIN_SCHEMA, failures: 0, lockedUntil: null });

export function relayPinStatePath({ settingsPath = apcSettingsPath() } = {}) {
  return path.join(path.dirname(settingsPath), 'relay-pin-state.json');
}

function validState(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).length !== 3 || value.schema !== APC_BROKER_RELAY_PIN_SCHEMA
      || !Number.isSafeInteger(value.failures) || value.failures < 0 || value.failures > MAX_FAILURES
      || (value.lockedUntil !== null && (!Number.isSafeInteger(value.lockedUntil) || value.lockedUntil <= 0))) {
    return null;
  }
  return value;
}

function readState(filePath) {
  try {
    return validState(JSON.parse(readFileSync(filePath, 'utf8')));
  } catch (error) {
    return error?.code === 'ENOENT' ? defaultState() : null;
  }
}

function serial(state) {
  return `${JSON.stringify(state, null, 2)}\n`;
}

function configuredPin(settings, purpose) {
  const broker = settings?.broker;
  return (purpose === 'payment' ? ['pin', 'remember'].includes(broker?.paymentMode) : ['pin', 'sobriety', 'approval'].includes(broker?.transferMode)) && typeof broker.pinSalt === 'string' && typeof broker.pinHash === 'string';
}

function acquireLock(lockPath) {
  // Retaining a stale lock is safer than racing another verifier while
  // reclaiming it. Contention therefore fails closed and recovery is an
  // explicit operator action.
  return openSync(lockPath, 'wx', 0o600);
}

/**
 * Verify one PIN typed directly into `apc relay`.
 *
 * With no `settings` option this rereads the persisted settings on every
 * call, so a configure/change/clear made by another owner process is visible
 * immediately. `settings` exists only for synthetic callers and tests.
 * `filePath` optionally redirects the global relay lockout state.
 */
export function verifyRelayPin(pin, { settings, filePath = isHosted() ? null : relayPinStatePath(), purpose = 'login' } = {}) {
  if (isHosted()) return { allowed: false, code: 'broker_pin_unavailable' };
  let current;
  try { current = settings ?? loadApcSettings(); } catch { return { allowed: false, code: 'broker_pin_unavailable' }; }
  if (!configuredPin(current, purpose)) return { allowed: false, code: 'broker_pin_unavailable' };
  if (typeof filePath !== 'string' || filePath.length === 0) return { allowed: false, code: 'broker_pin_unavailable' };

  const directory = path.dirname(filePath);
  const lockPath = `${filePath}.lock`;
  let descriptor;
  let acquired = false;
  try {
    if (!existsSync(directory)) mkdirSync(directory, { recursive: true, mode: 0o700 });
    try { chmodSync(directory, 0o700); } catch { /* platform without chmod semantics */ }
    descriptor = acquireLock(lockPath);
    acquired = true;
    writeSync(descriptor, `${process.pid}\n`);
    const state = readState(filePath);
    if (state === null) return { allowed: false, code: 'broker_pin_unavailable' };
    const now = Date.now();
    if (state.lockedUntil !== null && state.lockedUntil > now) {
      return { allowed: false, code: 'broker_pin_locked' };
    }
    if (state.lockedUntil !== null) {
      state.failures = 0;
      state.lockedUntil = null;
    }
    if (verifyBrokerPin(pin, current, purpose)) {
      writeStateAtomic(filePath, serial(defaultState()), { mode: 0o600, durable: true });
      return { allowed: true };
    }
    state.failures += 1;
    if (state.failures >= MAX_FAILURES) state.lockedUntil = now + LOCKOUT_MS;
    writeStateAtomic(filePath, serial(state), { mode: 0o600, durable: true });
    return { allowed: false, code: state.lockedUntil === null ? 'broker_pin_incorrect' : 'broker_pin_locked' };
  } catch {
    return { allowed: false, code: 'broker_pin_unavailable' };
  } finally {
    if (acquired) {
      try { closeSync(descriptor); } catch { /* already closed */ }
      try { unlinkSync(lockPath); } catch { /* the owned lock was already released */ }
    }
  }
}
