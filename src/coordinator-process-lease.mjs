import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { DatabaseSync, StatementSync } from 'node:sqlite';
import { types } from 'node:util';

import { isAttemptJournal } from './attempt-journal.mjs';

const NATIVE_KILL = process.kill.bind(process);
const NATIVE_DATABASE_EXEC = DatabaseSync.prototype.exec;
const NATIVE_DATABASE_PREPARE = DatabaseSync.prototype.prepare;
const NATIVE_STATEMENT_GET = StatementSync.prototype.get;
const NATIVE_STATEMENT_ALL = StatementSync.prototype.all;
const NATIVE_STATEMENT_RUN = StatementSync.prototype.run;
const LEASE_BRAND = new WeakMap();
const MAX_OWNER_GENERATION_BYTES = 256;
const MAX_SOCKET_PATH_BYTES = 4_096;
const MAX_COORDINATOR_LEASE_LINEAGE = 4_096;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_SIGNED_PID = 0x7fff_ffff;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class CoordinatorProcessLeaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CoordinatorProcessLeaseError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new CoordinatorProcessLeaseError(code, message);
}

function checkedText(value, field, maximumBytes) {
  if (typeof value !== 'string' || value.length === 0
    || Buffer.byteLength(value, 'utf8') > maximumBytes) {
    fail('coordinator_process_lease_input_invalid', `${field} is invalid`);
  }
  return value;
}

function journalDatabase(journal) {
  if (!isAttemptJournal(journal) || types.isProxy(journal)) {
    fail('coordinator_process_lease_journal_invalid', 'coordinator lease requires an inert journal');
  }
  let descriptor;
  try {
    descriptor = Object.getOwnPropertyDescriptor(journal, 'database');
  } catch {
    fail('coordinator_process_lease_journal_invalid', 'coordinator journal cannot be inspected');
  }
  if (!descriptor || !Object.hasOwn(descriptor, 'value')
    || descriptor.writable !== false || descriptor.configurable !== false
    || !descriptor.value || typeof descriptor.value !== 'object'
    || types.isProxy(descriptor.value)
    || Object.getPrototypeOf(descriptor.value) !== DatabaseSync.prototype) {
    fail('coordinator_process_lease_journal_invalid', 'coordinator journal has no fixed database identity');
  }
  return descriptor.value;
}

const databaseExec = (database, sql) => Reflect.apply(NATIVE_DATABASE_EXEC, database, [sql]);
const databasePrepare = (database, sql) => Reflect.apply(NATIVE_DATABASE_PREPARE, database, [sql]);
const statementGet = (statement, ...values) => Reflect.apply(NATIVE_STATEMENT_GET, statement, values);
const statementAll = (statement, ...values) => Reflect.apply(NATIVE_STATEMENT_ALL, statement, values);
const statementRun = (statement, ...values) => Reflect.apply(NATIVE_STATEMENT_RUN, statement, values);

function installSchema(database) {
  databaseExec(database, `
    CREATE TABLE IF NOT EXISTS coordinator_process_lease_current (
      singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
      owner_generation TEXT NOT NULL,
      pid INTEGER NOT NULL CHECK(pid > 0),
      socket_path_sha256 TEXT NOT NULL CHECK(length(socket_path_sha256) = 64),
      acquired_ms INTEGER NOT NULL CHECK(acquired_ms >= 0),
      state TEXT NOT NULL CHECK(state IN ('active', 'released')),
      released_ms INTEGER
    ) STRICT;
    CREATE TABLE IF NOT EXISTS coordinator_process_lease_lineage (
      sequence INTEGER PRIMARY KEY,
      owner_generation TEXT NOT NULL UNIQUE,
      pid INTEGER NOT NULL CHECK(pid > 0),
      socket_path_sha256 TEXT NOT NULL CHECK(length(socket_path_sha256) = 64),
      acquired_ms INTEGER NOT NULL CHECK(acquired_ms >= 0),
      state TEXT NOT NULL CHECK(state IN ('active', 'released', 'retired')),
      retired_ms INTEGER
    ) STRICT;
  `);
}

function hasCurrentLeaseTable(database) {
  const row = statementGet(databasePrepare(database, `
    SELECT name FROM sqlite_master
    WHERE type = 'table' AND name = 'coordinator_process_lease_current'
  `));
  if (row === undefined || row === null) return false;
  if (row.name !== 'coordinator_process_lease_current') {
    fail('coordinator_process_lease_state_invalid', 'coordinator lease schema is invalid');
  }
  return true;
}

function currentRow(database) {
  return statementGet(databasePrepare(database, `
    SELECT owner_generation, pid, socket_path_sha256, acquired_ms, state, released_ms
    FROM coordinator_process_lease_current WHERE singleton = 1
  `)) ?? null;
}

function checkedCurrentRow(row) {
  if (row === null) return null;
  if (typeof row.owner_generation !== 'string'
    || !Number.isSafeInteger(Number(row.pid)) || Number(row.pid) <= 0
    || Number(row.pid) > MAX_SIGNED_PID
    || !SHA256_HEX.test(row.socket_path_sha256 ?? '')
    || !Number.isSafeInteger(Number(row.acquired_ms)) || Number(row.acquired_ms) < 0
    || !['active', 'released'].includes(row.state)
    || row.released_ms !== null && (!Number.isSafeInteger(Number(row.released_ms))
      || Number(row.released_ms) < Number(row.acquired_ms))) {
    fail('coordinator_process_lease_state_invalid', 'coordinator process lease row is invalid');
  }
  return {
    ownerGeneration: row.owner_generation,
    pid: Number(row.pid),
    socketPathSha256: row.socket_path_sha256,
    acquiredMs: Number(row.acquired_ms),
    state: row.state,
    releasedMs: row.released_ms === null ? null : Number(row.released_ms),
  };
}

function processIsCertainlyDead(pid) {
  try {
    NATIVE_KILL(pid, 0);
    return false;
  } catch (error) {
    return error?.code === 'ESRCH';
  }
}

function predecessorGenerations(database, currentGeneration) {
  const rows = statementAll(databasePrepare(database, `
    SELECT owner_generation FROM coordinator_process_lease_lineage
    WHERE owner_generation != ? AND state IN ('released', 'retired')
    ORDER BY sequence DESC LIMIT ?
  `), currentGeneration, MAX_COORDINATOR_LEASE_LINEAGE);
  if (!Array.isArray(rows) || rows.some(row => typeof row.owner_generation !== 'string')) {
    fail('coordinator_process_lease_state_invalid', 'coordinator lease lineage is invalid');
  }
  return Object.freeze(rows.map(row => row.owner_generation));
}

function sameLeaseRow(row, state) {
  return row?.state === 'active'
    && row.ownerGeneration === state.ownerGeneration
    && row.pid === state.pid
    && row.socketPathSha256 === state.socketPathSha256
    && row.acquiredMs === state.acquiredMs;
}

function releaseLease(lease) {
  const state = LEASE_BRAND.get(lease);
  if (!state) fail('coordinator_process_lease_invalid', 'coordinator process lease is invalid');
  if (state.released) return false;
  const nowMs = Date.now();
  databaseExec(state.database, 'BEGIN IMMEDIATE');
  try {
    const row = checkedCurrentRow(currentRow(state.database));
    if (!sameLeaseRow(row, state)) {
      fail('coordinator_process_lease_detached', 'coordinator process lease is no longer current');
    }
    const changed = statementRun(databasePrepare(state.database, `
      UPDATE coordinator_process_lease_current
      SET state = 'released', released_ms = ?
      WHERE singleton = 1 AND state = 'active' AND owner_generation = ?
        AND pid = ? AND socket_path_sha256 = ? AND acquired_ms = ?
    `), nowMs, state.ownerGeneration, state.pid, state.socketPathSha256, state.acquiredMs).changes;
    if (changed !== 1) fail('coordinator_process_lease_detached', 'coordinator process lease changed during release');
    const lineageChanged = statementRun(databasePrepare(state.database, `
      UPDATE coordinator_process_lease_lineage
      SET state = 'released', retired_ms = ?
      WHERE owner_generation = ? AND pid = ? AND socket_path_sha256 = ?
        AND acquired_ms = ? AND state = 'active'
    `), nowMs, state.ownerGeneration, state.pid, state.socketPathSha256, state.acquiredMs).changes;
    if (lineageChanged !== 1) fail('coordinator_process_lease_detached', 'coordinator lease lineage changed during release');
    databaseExec(state.database, 'COMMIT');
    state.released = true;
    return true;
  } catch (error) {
    try { databaseExec(state.database, 'ROLLBACK'); } catch {}
    throw error;
  }
}

/**
 * Acquires the one durable coordinator process owner for a journal.  Liveness
 * is intentionally conservative: only ESRCH permits replacing an active row;
 * permission failures, successful probes, and PID identity ambiguity refuse.
 */
export function acquireCoordinatorProcessLease({ journal, socketPath, ownerGeneration } = {}) {
  const database = journalDatabase(journal);
  const checkedSocketPath = checkedText(
    resolve(checkedText(socketPath, 'socket path', MAX_SOCKET_PATH_BYTES)),
    'socket path',
    MAX_SOCKET_PATH_BYTES,
  );
  const checkedOwnerGeneration = checkedText(
    ownerGeneration,
    'owner generation',
    MAX_OWNER_GENERATION_BYTES,
  );
  const socketPathSha256 = sha256(Buffer.from(checkedSocketPath, 'utf8'));
  const pid = process.pid;
  if (!Number.isSafeInteger(pid) || pid <= 0 || pid > MAX_SIGNED_PID) {
    fail('coordinator_process_lease_pid_invalid', 'coordinator process identity is invalid');
  }
  const acquiredMs = Date.now();
  databaseExec(database, 'BEGIN IMMEDIATE');
  try {
    if (hasCurrentLeaseTable(database)) {
      const current = checkedCurrentRow(currentRow(database));
      if (current?.state === 'active' && !processIsCertainlyDead(current.pid)) {
        fail('coordinator_process_lease_active', 'another coordinator process owner may still be live');
      }
    }
    installSchema(database);
    const seen = statementGet(databasePrepare(database, `
      SELECT owner_generation FROM coordinator_process_lease_lineage WHERE owner_generation = ?
    `), checkedOwnerGeneration);
    if (seen) {
      fail('coordinator_process_lease_generation_reused', 'coordinator owner generation was already used');
    }
    const lineageCount = statementGet(databasePrepare(database,
      'SELECT count(*) AS count FROM coordinator_process_lease_lineage'));
    if (!Number.isSafeInteger(Number(lineageCount?.count))
      || Number(lineageCount.count) >= MAX_COORDINATOR_LEASE_LINEAGE) {
      fail('coordinator_process_lease_lineage_capacity',
        'coordinator lease lineage capacity is exhausted');
    }
    const current = checkedCurrentRow(currentRow(database));
    if (current?.state === 'active') {
      // The pre-DDL check above already ruled out a live owner under the same
      // IMMEDIATE transaction.  Recheck only to preserve fail-closed behavior
      // if a future schema helper changes the transaction boundary.
      if (!processIsCertainlyDead(current.pid)) {
        fail('coordinator_process_lease_active', 'another coordinator process owner may still be live');
      }
      const retired = statementRun(databasePrepare(database, `
        UPDATE coordinator_process_lease_current
        SET state = 'released', released_ms = ?
        WHERE singleton = 1 AND state = 'active' AND owner_generation = ?
          AND pid = ? AND socket_path_sha256 = ? AND acquired_ms = ?
      `), acquiredMs, current.ownerGeneration, current.pid,
        current.socketPathSha256, current.acquiredMs).changes;
      const lineageRetired = statementRun(databasePrepare(database, `
        UPDATE coordinator_process_lease_lineage
        SET state = 'retired', retired_ms = ?
        WHERE owner_generation = ? AND pid = ? AND socket_path_sha256 = ?
          AND acquired_ms = ? AND state = 'active'
      `), acquiredMs, current.ownerGeneration, current.pid,
        current.socketPathSha256, current.acquiredMs).changes;
      if (retired !== 1 || lineageRetired !== 1) {
        fail('coordinator_process_lease_detached', 'active coordinator lease changed during dead-owner retirement');
      }
    }
    statementRun(databasePrepare(database, `
      INSERT INTO coordinator_process_lease_lineage(
        owner_generation, pid, socket_path_sha256, acquired_ms, state, retired_ms
      ) VALUES (?, ?, ?, ?, 'active', NULL)
    `), checkedOwnerGeneration, pid, socketPathSha256, acquiredMs);
    statementRun(databasePrepare(database, `
      INSERT INTO coordinator_process_lease_current(
        singleton, owner_generation, pid, socket_path_sha256, acquired_ms, state, released_ms
      ) VALUES (1, ?, ?, ?, ?, 'active', NULL)
      ON CONFLICT(singleton) DO UPDATE SET
        owner_generation = excluded.owner_generation,
        pid = excluded.pid,
        socket_path_sha256 = excluded.socket_path_sha256,
        acquired_ms = excluded.acquired_ms,
        state = 'active',
        released_ms = NULL
    `), checkedOwnerGeneration, pid, socketPathSha256, acquiredMs);
    databaseExec(database, 'COMMIT');
  } catch (error) {
    try { databaseExec(database, 'ROLLBACK'); } catch {}
    throw error;
  }
  const lease = Object.freeze({ release: () => releaseLease(lease) });
  LEASE_BRAND.set(lease, {
    journal,
    database,
    ownerGeneration: checkedOwnerGeneration,
    socketPathSha256,
    pid,
    acquiredMs,
    released: false,
  });
  return lease;
}

export function assertCoordinatorProcessLease(lease, journal) {
  const state = LEASE_BRAND.get(lease);
  if (!state || state.released) {
    fail('coordinator_process_lease_invalid', 'coordinator process lease is not active');
  }
  if (journal !== state.journal || journalDatabase(journal) !== state.database) {
    fail('coordinator_process_lease_journal_mismatch', 'coordinator process lease belongs to another journal');
  }
  const current = checkedCurrentRow(currentRow(state.database));
  if (!sameLeaseRow(current, state)) {
    fail('coordinator_process_lease_detached', 'coordinator process lease is no longer current');
  }
  return Object.freeze({
    ownerGeneration: state.ownerGeneration,
    recoverablePredecessorGenerations: predecessorGenerations(
      state.database,
      state.ownerGeneration,
    ),
  });
}
