// OWNERSTART0105 (0.10.5 reliability row 4): the owner that cannot start. Pure: no `node:` import.
// A. A socket path the system cannot hold is refused before anything is launched. POSIX keeps a socket's path in a
//    fixed sun_path: 104 bytes on macOS and the BSDs, 108 on Linux (measured on macOS, Node 22.23: 104 bytes listens;
//    105 and longer are silently cut to 104, so the owner listened on a name it never used again, failed its chmod,
//    and every replacement then found the cut name in use). Counted in UTF-8 BYTES, never characters.
// B. A start a restart cannot fix is not retried. The supervisor's ledger tells "the owner died" (a crash after a good
//    start: restarted as before) from "the owner cannot start for a reason that will repeat": a failure before the
//    owner ever answered, the same start failure twice in a row, or a start refusal the owner said itself. Restarts in a
//    row without a good start are bounded; the verdict says how many were made.
import { sha256Hex } from './sha256.mjs';

export const OWNER_START_FAILURE_SCHEMA = 'apc-owner-start-failure.v1';
export const OWNER_START_RESTARTS_IN_A_ROW = 3;
// A stopped start allows one fresh attempt this long after it stopped (a busy machine or a held port can clear).
export const OWNER_START_RETRY_AFTER_MS = 600_000;
const LIMIT_BYTES = Object.freeze({ darwin: 104, linux: 108 });
const SYSTEM_NAME = Object.freeze({ darwin: 'macOS', linux: 'Linux' });
const DETAIL_MAX = 240;

const bytesOf = text => new TextEncoder().encode(`${text}`).length;

/** The longest socket path this platform holds, in bytes; null where the address is a named pipe (Windows). */
export function socketPathLimitBytes(platform) {
  if (platform === 'win32') return null;
  return LIMIT_BYTES[platform] ?? 104;
}

/**
 * null when the path fits; otherwise the one refusal: the cause, the length in bytes, this system's limit and the
 * setting that shortens it (TMPDIR when the socket is made in the temporary directory, else the sessions folder).
 */
export function socketPathRefusal({ socketPath, platform, temporaryDirectory = '', label = 'default' }) {
  const limit = socketPathLimitBytes(platform);
  if (limit === null || typeof socketPath !== 'string') return null;
  const bytes = bytesOf(socketPath);
  if (bytes <= limit) return null;
  const temporary = typeof temporaryDirectory === 'string' && temporaryDirectory !== ''
    && socketPath.startsWith(temporaryDirectory.endsWith('/') ? temporaryDirectory : `${temporaryDirectory}/`);
  const setting = temporary ? 'TMPDIR' : 'EXP239_SESSIONS_ROOT';
  const where = temporary ? `a shorter temporary directory in ${setting}` : `a shorter sessions folder in ${setting}`;
  const error = `Session ${label} cannot start: its socket path is ${bytes} bytes, and this system (${SYSTEM_NAME[platform] ?? platform}) `
    + `holds at most ${limit} bytes in a socket path. No browser was started. Shorten it with ${where}, or a shorter session label. `
    + `Socket path: ${socketPath}`;
  return { ok: false, code: 'owner_socket_path_too_long', startRefusal: true, bytes, limit, setting, error };
}

/** A refusal line the owner printed before it answered (its own words), or null. */
export function startRefusalOf(line) {
  let row;
  try { row = JSON.parse(line); } catch { return null; }
  return row?.startRefusal === true && row.ok === false && typeof row.code === 'string' && typeof row.error === 'string'
    ? { code: row.code, error: row.error.slice(0, 1_000) } : null;
}

/** The first error line an owner wrote on stderr ("Error: listen EADDRINUSE: ..."), bounded; null for any other line. */
export function startErrorLineOf(line) {
  const text = `${line}`.trim();
  return /^[A-Za-z]*Error(?: \[[A-Z0-9_]+\])?: \S/u.test(text) ? text.slice(0, DETAIL_MAX) : null;
}

// The failure's code: the owner's refusal code, else the system error code its error line names (EADDRINUSE), else
// how it ended (exited 1, signal SIGKILL, hung).
const failureCode = ({ reason, detail, refusal }) => refusal?.code ?? /\b(E[A-Z0-9]{2,})\b/u.exec(detail ?? '')?.[1] ?? reason;

/** The plain words for a start failure. */
export function ownerStartReason({ reason, detail = null, refusal = null, readyTimeoutMs = 60_000 }) {
  if (refusal !== null) return refusal.error.replace(/^Session \S+ cannot start: /u, '');
  const what = reason === 'hung' ? `did not become ready within ${Math.round(readyTimeoutMs / 1_000)} s`
    : /^exited /u.test(reason) ? `exited with code ${reason.slice(7)}`
      : /^signal /u.test(reason) ? `was stopped by ${reason}` : reason;
  return `the owner ${what} before it answered${detail ? ` (${detail})` : ''}`;
}

/**
 * The supervisor's start ledger. ready() on every good start; ended() on every owner end the supervisor would replace
 * (not a clean close, not its own stop) returns { action: 'restart' } or { action: 'stop', restarts, reason }.
 */
export function createOwnerStartLedger({ maxRestartsInARow = OWNER_START_RESTARTS_IN_A_ROW, readyTimeoutMs = 60_000 } = {}) {
  let everReady = false, restartsInARow = 0, lastStartFailure = null;
  return {
    ready() { everReady = true; restartsInARow = 0; lastStartFailure = null; },
    ended({ ready, reason, detail = null, refusal = null }) {
      if (ready) { lastStartFailure = null; restartsInARow += 1; return { action: 'restart' }; }
      const signature = refusal !== null ? `refusal ${refusal.code}` : `${reason} ${detail ?? ''}`;
      if (refusal !== null || !everReady || signature === lastStartFailure || restartsInARow >= maxRestartsInARow) {
        return { action: 'stop', restarts: restartsInARow, maxRestarts: maxRestartsInARow,
          code: failureCode({ reason, detail, refusal }), step: everReady ? 'restart' : 'first_start',
          reason: ownerStartReason({ reason, detail, refusal, readyTimeoutMs }) };
      }
      lastStartFailure = signature;
      restartsInARow += 1;
      return { action: 'restart' };
    },
  };
}

// THE CAUSE (routing seat, 19 Nov, ROW 4 (1)): the record carries a fingerprint of what decides the start: the
// failure's code and step, the socket path, the browser executable, the engine version and the settings file's
// sha256 (null when there is none). An op whose fingerprint differs, or that comes OWNER_START_RETRY_AFTER_MS after the
// stop, gets one fresh start; a fresh start that fails the same way leaves a new record.
const INPUT_KEYS = Object.freeze(['socketPath', 'browserExecutable', 'engineVersion', 'settingsSha256']);
export function ownerStartInputsOf(inputs) {
  return Object.fromEntries(INPUT_KEYS.map(key => [key, typeof inputs?.[key] === 'string' ? inputs[key] : null]));
}
export function ownerStartFingerprint({ code, step, inputs }) {
  return sha256Hex(JSON.stringify({ code, step, ...ownerStartInputsOf(inputs) }));
}

/** The record a stopped supervisor leaves beside the session. */
export function ownerStartFailureRecord({ label, verdict, inputs, stoppedAtMs }) {
  const kept = ownerStartInputsOf(inputs);
  return { schema: OWNER_START_FAILURE_SCHEMA, label, code: verdict.code, step: verdict.step, reason: verdict.reason,
    restarts: verdict.restarts, maxRestarts: verdict.maxRestarts, stoppedAtMs, inputs: kept,
    fingerprint: ownerStartFingerprint({ code: verdict.code, step: verdict.step, inputs: kept }) };
}

/** A well-formed record, or null. */
export function validOwnerStartFailure(record, label) {
  return record?.schema === OWNER_START_FAILURE_SCHEMA && record.label === label && typeof record.reason === 'string'
    && typeof record.code === 'string' && ['first_start', 'restart'].includes(record.step)
    && Number.isSafeInteger(record.restarts) && record.restarts >= 0 && Number.isSafeInteger(record.maxRestarts)
    && Number.isSafeInteger(record.stoppedAtMs) && typeof record.fingerprint === 'string' ? record : null;
}

/** 'blocked' while the record stands for these inputs at this time; 'retry' (one fresh start) otherwise. */
export function ownerStartGate(record, { inputs, nowMs }) {
  if (nowMs - record.stoppedAtMs >= OWNER_START_RETRY_AFTER_MS) return 'retry';
  return ownerStartFingerprint({ code: record.code, step: record.step, inputs }) === record.fingerprint ? 'blocked' : 'retry';
}

/** The words every op answers while the record stands: what blocks, the restarts made, when the next attempt is allowed. */
export function ownerCannotStartMessage(record, { log }) {
  const next = new Date(record.stoppedAtMs + OWNER_START_RETRY_AFTER_MS).toISOString();
  return `Session ${record.label} cannot start: ${record.reason}. Restarts made: ${record.restarts} (at most ${record.maxRestarts} in a row). `
    + `The next attempt is allowed at ${next} (${OWNER_START_RETRY_AFTER_MS / 60_000} minutes after it stopped), or at once if the settings, `
    + `the socket path, the browser or the engine version change. Diagnostic log: ${log}`;
}
