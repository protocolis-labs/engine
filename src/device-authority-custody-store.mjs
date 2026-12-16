import {
  createHash,
  createHmac,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
} from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import {
  authenticatedSessionAuthorityAnchorFromRestoreAuthority,
  authenticatedSessionAuthorityAnchorSha256,
  validateAuthenticatedSessionAuthorityAnchor,
} from './authenticated-session-authority-head.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { defaultCredentialBrokerStateDirectory } from './credential-broker-store.mjs';
import {
  DEVICE_AUTHORITY_CUSTODY_LIMITS,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256,
  DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS,
  computeDeviceAuthorityCustodyMutationInputSha256,
  computeDeviceAuthorityCustodyScopeSha256,
  createDeviceAuthorityCustodyMutationReceipt,
  createDeviceAuthorityCustodyRecord,
  validateDeviceAuthorityCustodyRequest,
  validateDeviceAuthorityCustodyMutationReceipt,
  validateDeviceAuthorityCustodyRecord,
} from './device-authority-custody-protocol.mjs';

export const DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION = 1;
export const DEVICE_AUTHORITY_CUSTODY_STORE_APPLICATION_ID = 0x41504344;
export const DEVICE_AUTHORITY_CUSTODY_STORE_FILENAME = 'device-authority.sqlite';

const PRIVATE_DIRECTORY_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const PUBLIC_SYNTHETIC_MAC_KEY_DOMAIN = Buffer.from(
  'APC-PUBLIC-PROVIDER-OFF-CUSTODY-MAC-KEY-V1\0',
  'utf8',
);
const RECORD_MAC_DOMAIN = Buffer.from(
  'APC-SYNTHETIC-PROVIDER-OFF-CUSTODY-RECORD-MAC-V1\0',
  'utf8',
);
const RECEIPT_MAC_DOMAIN = Buffer.from(
  'APC-SYNTHETIC-PROVIDER-OFF-CUSTODY-RECEIPT-MAC-V1\0',
  'utf8',
);
export const DEVICE_AUTHORITY_CUSTODY_CONTRACT_SHA256 =
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256;

const SCHEMA_STATEMENTS = Object.freeze([
  `CREATE TABLE custody_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    installation_id TEXT NOT NULL UNIQUE,
    provider_mode TEXT NOT NULL CHECK (provider_mode = 'synthetic_provider_off'),
    custody_security_epoch INTEGER NOT NULL CHECK (custody_security_epoch = 1),
    next_scope_serial INTEGER NOT NULL CHECK (next_scope_serial >= 1),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL,
    runtime_component TEXT NOT NULL
  ) STRICT`,
  `CREATE TABLE authority_scopes (
    scope TEXT PRIMARY KEY,
    scope_serial INTEGER NOT NULL UNIQUE CHECK (scope_serial >= 1),
    lifecycle TEXT NOT NULL CHECK (lifecycle = 'active'),
    record_revision INTEGER NOT NULL CHECK (record_revision >= 1),
    selector_sha256 TEXT NOT NULL UNIQUE,
    record_json TEXT NOT NULL,
    record_mac_sha256 TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE INDEX authority_scope_inventory
    ON authority_scopes (scope COLLATE BINARY, scope_serial)`,
  `CREATE TABLE mutation_receipts (
    mutation_id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    scope TEXT NOT NULL,
    input_sha256 TEXT NOT NULL,
    record_revision INTEGER NOT NULL CHECK (record_revision >= 1),
    previous_selector_sha256 TEXT,
    current_selector_sha256 TEXT NOT NULL UNIQUE,
    receipt_json TEXT NOT NULL,
    receipt_mac_sha256 TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    acknowledged_at_ms INTEGER,
    UNIQUE (scope, record_revision),
    FOREIGN KEY (scope) REFERENCES authority_scopes (scope)
      ON UPDATE RESTRICT ON DELETE RESTRICT
  ) STRICT`,
  `CREATE INDEX mutation_receipt_scope
    ON mutation_receipts (scope COLLATE BINARY, created_at_ms, mutation_id)` ,
]);

const EXPECTED_SCHEMA_OBJECTS = Object.freeze([
  'index:authority_scope_inventory:authority_scopes',
  'index:mutation_receipt_scope:mutation_receipts',
  'table:authority_scopes:authority_scopes',
  'table:custody_meta:custody_meta',
  'table:mutation_receipts:mutation_receipts',
  'table:schema_migrations:schema_migrations',
]);
const EXPECTED_SCHEMA_SQL = new Map(SCHEMA_STATEMENTS.map(statement => {
  const match = statement.match(/^CREATE (?:TABLE|INDEX) ([A-Za-z0-9_]+)/u);
  return [match[1], statement];
}));

export class DeviceAuthorityCustodyStoreError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = 'DeviceAuthorityCustodyStoreError';
    this.code = code;
    if (options.stateChanged !== undefined) this.stateChanged = options.stateChanged;
    if (options.cause !== undefined) this.cause = options.cause;
  }
}

function fail(code, message, options = {}) {
  throw new DeviceAuthorityCustodyStoreError(code, message, options);
}

function modeBits(stat) {
  return stat.mode & 0o777;
}

function lstatIfPresent(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function assertOwnedByCurrentUser(stat, message) {
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    fail('unsafe_custody_store_owner', message);
  }
}

function assertPrivateDirectory(directory) {
  const stat = lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    fail('unsafe_custody_store_path', 'Custody state path must be a real directory');
  }
  assertOwnedByCurrentUser(stat, 'Custody state directory has an unsafe owner');
  if (process.platform !== 'win32' && (modeBits(stat) & 0o077) !== 0) {
    fail('unsafe_custody_store_permissions', 'Custody state directory must use mode 0700');
  }
}

function assertPrivateFile(
  file,
  kind = 'database',
  observedStat = null,
  { allowTransientUnlinkedSidecar = false } = {},
) {
  let stat = observedStat ?? lstatSync(file);
  const deadline = Date.now() + 100;
  for (;;) {
    if (!stat.isFile() || stat.isSymbolicLink()) {
      fail('unsafe_custody_store_path', `Custody ${kind} must be one private regular file`);
    }
    assertOwnedByCurrentUser(stat, `Custody ${kind} has an unsafe owner`);
    if (process.platform !== 'win32' && (modeBits(stat) & 0o177) !== 0) {
      fail('unsafe_custody_store_permissions', `Custody ${kind} must use mode 0600`);
    }
    if (stat.nlink === 1) return;
    if (!allowTransientUnlinkedSidecar || stat.nlink !== 0) {
      fail('unsafe_custody_store_path', `Custody ${kind} must be one private regular file`);
    }
    // Darwin/APFS can report nlink=0 for a regular SQLite sidecar whose
    // pathname is being unlinked between lstat and validation. Re-observe only
    // that sidecar entry: disappearance is safe, a replacement is validated
    // from scratch, and a persistent zero-link observation fails closed.
    if (Date.now() >= deadline) {
      fail('unsafe_custody_store_path', `Custody ${kind} did not settle safely`);
    }
    waitForSqliteRetry(1);
    stat = lstatIfPresent(file);
    if (stat === null) return;
  }
}

function ensureStateDirectory(directory, create) {
  if (!path.isAbsolute(directory)) {
    fail('unsafe_custody_store_path', 'Custody state directory must be absolute');
  }
  if (lstatIfPresent(directory) === null) {
    if (!create) return false;
    mkdirSync(directory, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  }
  assertPrivateDirectory(directory);
  return true;
}

function secureSqliteFiles(databasePath) {
  for (const file of [
    databasePath,
    `${databasePath}-journal`,
    `${databasePath}-wal`,
    `${databasePath}-shm`,
  ]) {
    const stat = lstatIfPresent(file);
    if (stat === null) continue;
    assertPrivateFile(
      file,
      file === databasePath ? 'database' : 'SQLite sidecar',
      stat,
      { allowTransientUnlinkedSidecar: file !== databasePath },
    );
  }
}

function createPrivateDatabaseFile(databasePath) {
  try {
    const descriptor = openSync(
      databasePath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY
        | (constants.O_NOFOLLOW ?? 0) | (constants.O_CLOEXEC ?? 0),
      PRIVATE_FILE_MODE,
    );
    closeSync(descriptor);
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    const stat = lstatIfPresent(databasePath);
    if (stat === null || !stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
      fail('unsafe_custody_store_path', 'Custody database path is unsafe');
    }
    assertPrivateFile(databasePath, 'database', stat);
  }
}

function waitForSqliteRetry(milliseconds) {
  const waitCell = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(waitCell, 0, 0, milliseconds);
}

function triggerSyntheticProcessKill(faultCut, phase) {
  if (faultCut !== phase) return;
  process.kill(process.pid, 'SIGKILL');
  fail('custody_process_kill_failed', 'Synthetic custody process kill did not terminate');
}

function preflightDatabaseHeader(databasePath) {
  const pathStat = lstatSync(databasePath);
  const descriptor = openSync(
    databasePath,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_CLOEXEC ?? 0),
  );
  const header = Buffer.alloc(100);
  const deadline = Date.now() + 2_000;
  try {
    for (;;) {
      const opened = fstatSync(descriptor);
      if (!opened.isFile() || opened.nlink !== 1
        || opened.dev !== pathStat.dev || opened.ino !== pathStat.ino) {
        fail('unsafe_custody_store_path', 'Custody database changed during validation');
      }
      if (opened.size === 0) return 'empty';
      header.fill(0);
      const validHeader = opened.size >= header.length
        && readSync(descriptor, header, 0, header.length, 0) === header.length
        && header.toString('binary', 0, 16) === 'SQLite format 3\u0000';
      if (validHeader) {
        const userVersion = header.readUInt32BE(60);
        const applicationId = header.readUInt32BE(68);
        if (applicationId === 0 && userVersion === 0) return 'candidate';
        if (applicationId === DEVICE_AUTHORITY_CUSTODY_STORE_APPLICATION_ID
          && userVersion === DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION) {
          return 'recognized';
        }
        const transientOwnedHeader = [0, DEVICE_AUTHORITY_CUSTODY_STORE_APPLICATION_ID]
          .includes(applicationId)
          && [0, DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION].includes(userVersion);
        if (!transientOwnedHeader) {
          fail(
            'unsupported_custody_store_schema',
            'Database header is not an owned APC custody store',
          );
        }
      }
      if (Date.now() < deadline) {
        waitForSqliteRetry(10);
        continue;
      }
      fail(
        'unsupported_custody_store_schema',
        'Database header is not an owned APC custody store',
      );
    }
  } finally {
    header.fill(0);
    closeSync(descriptor);
  }
}

function openDatabaseOnce(databasePath) {
  if (lstatIfPresent(databasePath) === null
    && (lstatIfPresent(`${databasePath}-journal`) !== null
      || lstatIfPresent(`${databasePath}-wal`) !== null
      || lstatIfPresent(`${databasePath}-shm`) !== null)) {
    // A concurrent initializer may create the main file between our first
    // observation and SQLite's sidecar creation. Re-observe the main entry
    // before declaring the sidecars orphaned; any symlink/nonregular entry is
    // still rejected by the exact file check below.
    const reobserved = lstatIfPresent(databasePath);
    if (reobserved === null) {
      fail('unsafe_custody_store_path', 'Custody database has orphaned SQLite sidecars');
    }
    assertPrivateFile(databasePath, 'database', reobserved);
  }
  secureSqliteFiles(databasePath);
  preflightDatabaseHeader(databasePath);
  const database = new DatabaseSync(databasePath, {
    timeout: 2_000,
    allowBareNamedParameters: false,
    allowUnknownNamedParameters: false,
  });
  try {
    database.exec(`
      PRAGMA busy_timeout = 2000;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA trusted_schema = OFF;
    `);
    return database;
  } catch (error) {
    database.close();
    throw error;
  }
}

function openDatabase(databasePath) {
  const deadline = Date.now() + 2_000;
  for (;;) {
    try {
      return openDatabaseOnce(databasePath);
    } catch (error) {
      if (!isSqliteBusy(error)
        || Date.now() >= deadline) throw error;
      waitForSqliteRetry(10);
    }
  }
}

function isSqliteBusy(error) {
  return ['ERR_SQLITE_BUSY', 'ERR_SQLITE_LOCKED'].includes(error?.code)
    || error?.code === 'ERR_SQLITE_ERROR'
      && /database is (?:busy|locked)/iu.test(error?.message ?? '');
}

function beginStoreTransaction(database, write) {
  try {
    database.exec(write ? 'BEGIN IMMEDIATE;' : 'BEGIN;');
  } catch (error) {
    if (isSqliteBusy(error)) {
      fail('custody_store_busy', 'Custody store did not acquire its bounded transaction lock', {
        stateChanged: false,
        cause: error,
      });
    }
    throw error;
  }
}

function commitStoreTransaction(database) {
  try {
    database.exec('COMMIT;');
  } catch (error) {
    fail('custody_commit_state_unknown', 'Custody commit result is ambiguous', {
      stateChanged: 'unknown',
      cause: error,
    });
  }
}

function rollbackStoreTransaction(database, originalError) {
  try {
    database.exec('ROLLBACK;');
  } catch (rollbackError) {
    fail('custody_rollback_state_unknown', 'Custody rollback result is ambiguous', {
      stateChanged: 'unknown',
      cause: originalError ?? rollbackError,
    });
  }
}

function ensureWalMode(database) {
  const deadline = Date.now() + 2_000;
  let lastBusyError = null;
  for (;;) {
    try {
      const observed = database.prepare('PRAGMA journal_mode').get().journal_mode;
      if (String(observed).toLowerCase() === 'wal') return;
      const selected = database.prepare('PRAGMA journal_mode = WAL').get().journal_mode;
      if (String(selected).toLowerCase() === 'wal') return;
    } catch (error) {
      if (!isSqliteBusy(error)) throw error;
      lastBusyError = error;
    }
    if (Date.now() >= deadline) {
      if (lastBusyError !== null) {
        fail('custody_store_busy', 'Custody WAL admission did not settle in time', {
          stateChanged: false,
          cause: lastBusyError,
        });
      }
      fail('unsupported_custody_store_journal', 'Custody store did not enter exact WAL mode');
    }
    waitForSqliteRetry(10);
  }
}

function initializeStore(database, create, nowMs) {
  const classificationDeadline = Date.now() + 2_000;
  let classification;
  for (;;) {
    try {
      classification = classifyStore(database);
      break;
    } catch (error) {
      if (error?.code !== 'unsupported_custody_store_schema'
        || Date.now() >= classificationDeadline) throw error;
      waitForSqliteRetry(10);
    }
  }
  if (classification === 'empty') {
    if (!create) fail('custody_setup_required', 'Custody store is not initialized');
    // Establish WAL before writing application/schema identity so an interrupted
    // first transaction is recovered from an admitted WAL, not a hot rollback
    // journal whose transient page-one header would fail the raw preflight.
    ensureWalMode(database);
    beginStoreTransaction(database, true);
    let transactionActive = true;
    try {
      classification = classifyStore(database);
      if (classification === 'empty') createSchema(database, nowMs);
      else if (classification !== 'recognized') {
        fail('unsupported_custody_store_schema', 'Custody store is not recognized');
      }
      commitStoreTransaction(database);
      transactionActive = false;
    } catch (error) {
      if (transactionActive && error?.stateChanged !== 'unknown') {
        rollbackStoreTransaction(database, error);
      }
      throw error;
    }
  }
  classification = classifyStore(database);
  if (classification !== 'recognized') {
    fail('unsupported_custody_store_schema', 'Custody store is not recognized');
  }
  ensureWalMode(database);
}

function withDatabase(stateDirectory, create, callback) {
  if (!ensureStateDirectory(stateDirectory, create)) return null;
  const databasePath = path.join(stateDirectory, DEVICE_AUTHORITY_CUSTODY_STORE_FILENAME);
  let databaseStat = lstatIfPresent(databasePath);
  if (databaseStat === null) {
    if (lstatIfPresent(`${databasePath}-journal`) !== null
      || lstatIfPresent(`${databasePath}-wal`) !== null
      || lstatIfPresent(`${databasePath}-shm`) !== null) {
      databaseStat = lstatIfPresent(databasePath);
      if (databaseStat === null) {
        fail('unsafe_custody_store_path', 'Custody database has orphaned SQLite sidecars');
      }
      assertPrivateFile(databasePath, 'database', databaseStat);
    }
    if (databaseStat === null) {
      if (!create) return null;
      createPrivateDatabaseFile(databasePath);
    }
  }
  secureSqliteFiles(databasePath);
  const database = openDatabase(databasePath);
  try {
    return callback(database, databasePath);
  } finally {
    database.close();
    secureSqliteFiles(databasePath);
  }
}

function schemaObjects(database) {
  return database.prepare(`
    SELECT type || ':' || name || ':' || tbl_name AS object
      FROM sqlite_schema
     WHERE name NOT LIKE 'sqlite_%'
     ORDER BY type, name, tbl_name
  `).all().map(row => row.object);
}

function normalizedSchemaSql(sql) {
  return sql.replace(/\s+/gu, ' ').trim().replace(/;$/u, '');
}

function validateExactSchema(database) {
  const rows = database.prepare(`
    SELECT name, sql
      FROM sqlite_schema
     WHERE name NOT LIKE 'sqlite_%'
     ORDER BY name
  `).all();
  if (rows.length !== EXPECTED_SCHEMA_SQL.size) {
    fail('unsupported_custody_store_schema', 'Custody schema object count is invalid');
  }
  for (const row of rows) {
    const expected = EXPECTED_SCHEMA_SQL.get(row.name);
    if (typeof row.sql !== 'string' || expected === undefined
      || normalizedSchemaSql(row.sql) !== normalizedSchemaSql(expected)) {
      fail(
        'unsupported_custody_store_schema',
        'Custody database does not have the exact table and constraint contract',
      );
    }
  }
}

function classifyStore(database) {
  const objects = schemaObjects(database);
  const applicationId = database.prepare('PRAGMA application_id').get().application_id;
  const userVersion = database.prepare('PRAGMA user_version').get().user_version;
  if (objects.length === 0 && applicationId === 0 && userVersion === 0) return 'empty';
  if (applicationId !== DEVICE_AUTHORITY_CUSTODY_STORE_APPLICATION_ID
    || userVersion !== DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION
    || canonicalJson(objects) !== canonicalJson(EXPECTED_SCHEMA_OBJECTS)) {
    fail(
      'unsupported_custody_store_schema',
      'Custody database does not have the exact recognized schema',
    );
  }
  validateExactSchema(database);
  return 'recognized';
}

function createSchema(database, nowMs) {
  for (const statement of SCHEMA_STATEMENTS) database.exec(statement);
  database.exec(`PRAGMA application_id = ${DEVICE_AUTHORITY_CUSTODY_STORE_APPLICATION_ID}`);
  database.exec(`PRAGMA user_version = ${DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION}`);
  const installationId = randomUUID();
  database.prepare(`
    INSERT INTO custody_meta (
      singleton, schema_version, installation_id, provider_mode,
      custody_security_epoch, next_scope_serial, created_at_ms, updated_at_ms
    ) VALUES (1, ?, ?, 'synthetic_provider_off', 1, 1, ?, ?)
  `).run(DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION, installationId, nowMs, nowMs);
  database.prepare(`
    INSERT INTO schema_migrations (version, applied_at_ms, runtime_component)
    VALUES (?, ?, 'apc-reference-device-authority-custody')
  `).run(DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION, nowMs);
}

function readMeta(database) {
  const row = database.prepare(`
    SELECT schema_version, installation_id, provider_mode,
           custody_security_epoch, next_scope_serial, created_at_ms, updated_at_ms
      FROM custody_meta WHERE singleton = 1
  `).get();
  if (!row || row.schema_version !== DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION
    || !UUID.test(row.installation_id ?? '')
    || row.provider_mode !== 'synthetic_provider_off'
    || row.custody_security_epoch !== 1
    || !Number.isSafeInteger(row.next_scope_serial) || row.next_scope_serial < 1
    || !Number.isSafeInteger(row.created_at_ms) || row.created_at_ms < 0
    || !Number.isSafeInteger(row.updated_at_ms) || row.updated_at_ms < row.created_at_ms) {
    fail('corrupt_custody_store', 'Custody store metadata is invalid');
  }
  return {
    schemaVersion: row.schema_version,
    installationId: row.installation_id,
    providerMode: row.provider_mode,
    custodySecurityEpoch: row.custody_security_epoch,
    nextScopeSerial: row.next_scope_serial,
    createdAtMs: row.created_at_ms,
    updatedAtMs: row.updated_at_ms,
  };
}

function validateStoreLedgerShape(database, meta) {
  const quickCheck = database.prepare('PRAGMA quick_check').all();
  const foreignKeyFailures = database.prepare('PRAGMA foreign_key_check').all();
  if (quickCheck.length !== 1 || quickCheck[0].quick_check !== 'ok'
    || foreignKeyFailures.length !== 0) {
    fail('corrupt_custody_store', 'Custody SQLite integrity check failed');
  }
  const migrationRows = database.prepare(`
    SELECT version, applied_at_ms, runtime_component
      FROM schema_migrations ORDER BY version
  `).all();
  if (migrationRows.length !== 1
    || migrationRows[0].version !== DEVICE_AUTHORITY_CUSTODY_STORE_SCHEMA_VERSION
    || migrationRows[0].applied_at_ms !== meta.createdAtMs
    || migrationRows[0].runtime_component !== 'apc-reference-device-authority-custody') {
    fail('corrupt_custody_store', 'Custody schema migration chain is invalid');
  }

  const scopeShape = database.prepare(`
    SELECT COUNT(*) AS count, MAX(scope_serial) AS maximum
      FROM authority_scopes
  `).get();
  const expectedCount = meta.nextScopeSerial - 1;
  if (!Number.isSafeInteger(scopeShape.count)
    || scopeShape.count !== expectedCount
    || (expectedCount === 0 ? scopeShape.maximum !== null : scopeShape.maximum !== expectedCount)) {
    fail('corrupt_custody_store', 'Custody permanent scope inventory is not contiguous');
  }

  const receiptCount = database.prepare(`
    SELECT COUNT(*) AS count FROM mutation_receipts
  `).get().count;
  if (!Number.isSafeInteger(receiptCount)
    || receiptCount > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxReceipts) {
    fail('corrupt_custody_store', 'Custody receipt inventory exceeds its fixed bound');
  }
  const invalidScopeChain = database.prepare(`
    SELECT s.scope
      FROM authority_scopes AS s
      LEFT JOIN mutation_receipts AS r ON r.scope = s.scope
     GROUP BY s.scope, s.record_revision
    HAVING COUNT(r.mutation_id) != s.record_revision
        OR MIN(r.record_revision) != 1
        OR MAX(r.record_revision) != s.record_revision
     LIMIT 1
  `).get();
  const orphanReceipt = database.prepare(`
    SELECT r.mutation_id
      FROM mutation_receipts AS r
      LEFT JOIN authority_scopes AS s ON s.scope = r.scope
     WHERE s.scope IS NULL
     LIMIT 1
  `).get();
  if (invalidScopeChain || orphanReceipt) {
    fail('corrupt_custody_store', 'Custody receipt inventory is not a permanent scope chain');
  }
}

function publicSyntheticMacKey(meta) {
  return createHash('sha256')
    .update(PUBLIC_SYNTHETIC_MAC_KEY_DOMAIN)
    .update(meta.installationId)
    .digest();
}

function mac(root, domain, text) {
  return createHmac('sha256', root).update(domain).update(text).digest('hex');
}

function receiptStateMac(root, receiptJson, createdAtMs, acknowledgedAtMs) {
  return mac(root, RECEIPT_MAC_DOMAIN, canonicalJson({
    receiptJson,
    createdAtMs,
    acknowledgedAtMs,
  }));
}

function equalHex(left, right) {
  if (!SHA256_HEX.test(left ?? '') || !SHA256_HEX.test(right ?? '')) return false;
  const leftBytes = Buffer.from(left, 'hex');
  const rightBytes = Buffer.from(right, 'hex');
  try {
    return timingSafeEqual(leftBytes, rightBytes);
  } finally {
    leftBytes.fill(0);
    rightBytes.fill(0);
  }
}

function readScopeRow(database, scope, root) {
  const row = database.prepare(`
    SELECT scope, scope_serial, lifecycle, record_revision, selector_sha256,
           record_json, record_mac_sha256, created_at_ms, updated_at_ms
      FROM authority_scopes WHERE scope = ?
  `).get(scope);
  if (!row) return null;
  if (!equalHex(row.record_mac_sha256, mac(root, RECORD_MAC_DOMAIN, row.record_json))) {
    fail('custody_record_authentication_failed', 'Custody authority record failed authentication');
  }
  let record;
  try {
    record = validateDeviceAuthorityCustodyRecord(JSON.parse(row.record_json));
  } catch (error) {
    fail('corrupt_custody_record', 'Custody authority record is invalid', { cause: error });
  }
  if (canonicalJson(record) !== row.record_json
    || row.scope !== record.body.scope
    || row.lifecycle !== record.body.lifecycle
    || row.record_revision !== record.body.recordRevision
    || row.selector_sha256 !== record.currentSelectorSha256
    || !Number.isSafeInteger(row.scope_serial) || row.scope_serial < 1) {
    fail('corrupt_custody_record', 'Custody authority index differs from its exact record');
  }
  return {
    scopeSerial: row.scope_serial,
    record,
    createdAtMs: row.created_at_ms,
    updatedAtMs: row.updated_at_ms,
  };
}

function readReceipt(database, mutationId, root) {
  const row = database.prepare(`
    SELECT mutation_id, operation, scope, input_sha256, record_revision,
           previous_selector_sha256, current_selector_sha256, receipt_json,
           receipt_mac_sha256, created_at_ms, acknowledged_at_ms
      FROM mutation_receipts WHERE mutation_id = ?
  `).get(mutationId);
  if (!row) return null;
  if (!Number.isSafeInteger(row.created_at_ms) || row.created_at_ms < 0
    || row.acknowledged_at_ms !== null
      && (!Number.isSafeInteger(row.acknowledged_at_ms)
        || row.acknowledged_at_ms < row.created_at_ms)
    || !equalHex(
      row.receipt_mac_sha256,
      receiptStateMac(
        root,
        row.receipt_json,
        row.created_at_ms,
        row.acknowledged_at_ms,
      ),
    )) {
    fail('custody_receipt_authentication_failed', 'Custody mutation receipt failed authentication');
  }
  let receipt;
  try {
    receipt = validateDeviceAuthorityCustodyMutationReceipt(JSON.parse(row.receipt_json));
  } catch (error) {
    fail('corrupt_custody_receipt', 'Custody mutation receipt is invalid', { cause: error });
  }
  if (canonicalJson(receipt) !== row.receipt_json
    || receipt.mutationId !== row.mutation_id
    || receipt.operation !== row.operation
    || receipt.scope !== row.scope
    || receipt.inputSha256 !== row.input_sha256
    || receipt.recordRevision !== row.record_revision
    || receipt.previousRecordSelectorSha256 !== row.previous_selector_sha256
    || receipt.currentRecordSelectorSha256 !== row.current_selector_sha256) {
    fail('corrupt_custody_receipt', 'Custody receipt index differs from its exact receipt');
  }
  return {
    receipt,
    acknowledgedAtMs: row.acknowledged_at_ms,
    createdAtMs: row.created_at_ms,
  };
}

function validateScopeReceiptChain(database, currentRow, root, targetSelectorSha256 = null) {
  if (currentRow === null) {
    fail('corrupt_custody_store', 'Custody receipt exists without its permanent scope');
  }
  let selector = currentRow.record.currentSelectorSha256;
  let revision = currentRow.record.body.recordRevision;
  let foundTarget = targetSelectorSha256 === null;
  while (revision > 0) {
    const index = database.prepare(`
      SELECT mutation_id FROM mutation_receipts
       WHERE scope = ? AND record_revision = ?
    `).get(currentRow.record.body.scope, revision);
    if (!index) {
      fail('corrupt_custody_store', 'Custody receipt chain has a missing revision');
    }
    const row = readReceipt(database, index.mutation_id, root);
    if (row.receipt.recordRevision !== revision
      || row.receipt.currentRecordSelectorSha256 !== selector) {
      fail('corrupt_custody_store', 'Custody receipt chain has a broken selector edge');
    }
    if (selector === targetSelectorSha256) foundTarget = true;
    selector = row.receipt.previousRecordSelectorSha256;
    revision -= 1;
  }
  if (selector !== null || !foundTarget) {
    fail('corrupt_custody_store', 'Custody receipt target is not retained in the current chain');
  }
}

function insertReceipt(database, receipt, root, nowMs) {
  const checked = validateDeviceAuthorityCustodyMutationReceipt(receipt);
  const receiptJson = canonicalJson(checked);
  const receiptCount = database.prepare(`
    SELECT COUNT(*) AS count FROM mutation_receipts
  `).get().count;
  if (!Number.isSafeInteger(receiptCount)
    || receiptCount >= DEVICE_AUTHORITY_CUSTODY_LIMITS.maxReceipts) {
    fail('custody_receipt_capacity_exhausted', 'Custody mutation receipt capacity is exhausted', {
      stateChanged: false,
    });
  }
  database.prepare(`
    INSERT INTO mutation_receipts (
      mutation_id, operation, scope, input_sha256, record_revision,
      previous_selector_sha256, current_selector_sha256, receipt_json,
      receipt_mac_sha256, created_at_ms, acknowledged_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
  `).run(
    checked.mutationId,
    checked.operation,
    checked.scope,
    checked.inputSha256,
    checked.recordRevision,
    checked.previousRecordSelectorSha256,
    checked.currentRecordSelectorSha256,
    receiptJson,
    receiptStateMac(root, receiptJson, nowMs, null),
    nowMs,
  );
}

function insertScope(database, scopeSerial, record, root, nowMs) {
  const checked = validateDeviceAuthorityCustodyRecord(record);
  const recordJson = canonicalJson(checked);
  database.prepare(`
    INSERT INTO authority_scopes (
      scope, scope_serial, lifecycle, record_revision, selector_sha256,
      record_json, record_mac_sha256, created_at_ms, updated_at_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    checked.body.scope,
    scopeSerial,
    checked.body.lifecycle,
    checked.body.recordRevision,
    checked.currentSelectorSha256,
    recordJson,
    mac(root, RECORD_MAC_DOMAIN, recordJson),
    nowMs,
    nowMs,
  );
}

function updateScope(database, current, record, root, nowMs) {
  const checked = validateDeviceAuthorityCustodyRecord(record);
  const recordJson = canonicalJson(checked);
  const result = database.prepare(`
    UPDATE authority_scopes
       SET lifecycle = ?, record_revision = ?, selector_sha256 = ?,
           record_json = ?, record_mac_sha256 = ?, updated_at_ms = ?
     WHERE scope = ? AND selector_sha256 = ? AND record_revision = ?
  `).run(
    checked.body.lifecycle,
    checked.body.recordRevision,
    checked.currentSelectorSha256,
    recordJson,
    mac(root, RECORD_MAC_DOMAIN, recordJson),
    nowMs,
    checked.body.scope,
    current.record.currentSelectorSha256,
    current.record.body.recordRevision,
  );
  if (result.changes !== 1) {
    fail('custody_cas_lost', 'Custody authority CAS lost its exact database predecessor');
  }
}

function selectedCustodySecurityEpoch(anchor) {
  const checked = validateAuthenticatedSessionAuthorityAnchor(anchor);
  const restore = checked.restoreAuthority;
  const checkpoint = restore.custodyHead.role === 'current'
    ? restore.current : restore.staged;
  return checkpoint.custodySecurityEpoch;
}

function initialRecord({ anchor, actorContextSha256 }) {
  const checkedAnchor = validateAuthenticatedSessionAuthorityAnchor(anchor);
  const ownerGenerationSha256 = checkedAnchor.restoreAuthority.flow.ownerGenerationSha256;
  return createDeviceAuthorityCustodyRecord({
    protocol: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
    protocolContractSha256: DEVICE_AUTHORITY_CUSTODY_PROTOCOL_CONTRACT_SHA256,
    providerOff: true,
    providerClass: 'synthetic_local_test',
    productionReady: false,
    realOriginAllowed: false,
    actorContextSha256,
    scope: checkedAnchor.restoreAuthority.scope,
    scopeSha256: computeDeviceAuthorityCustodyScopeSha256(
      actorContextSha256,
      checkedAnchor.restoreAuthority.scope,
    ),
    lifecycle: 'active',
    recordRevision: 1,
    previousRecordSelectorSha256: null,
    custodySecurityEpoch: selectedCustodySecurityEpoch(checkedAnchor),
    ownerSerial: 1,
    activeOwnerSerial: 1,
    pendingOwnerSerial: null,
    innerAuthorityRevision: checkedAnchor.restoreAuthority.authorityRevision,
    previousInnerAnchorSha256: checkedAnchor.previousAuthorityAnchorSha256,
    innerAnchorSha256: authenticatedSessionAuthorityAnchorSha256(checkedAnchor),
    innerOwnerGenerationSha256: ownerGenerationSha256,
    innerKeyIdSha256: (checkedAnchor.restoreAuthority.custodyHead.role === 'current'
      ? checkedAnchor.restoreAuthority.current
      : checkedAnchor.restoreAuthority.staged).keyIdSha256,
    issuedOwners: [{
      serial: 1,
      ownerGenerationSha256,
      disposition: 'active',
    }],
    innerAnchor: checkedAnchor,
  });
}

function nextRecord(current, changes) {
  return createDeviceAuthorityCustodyRecord({
    ...current.body,
    ...changes,
    recordRevision: current.body.recordRevision + 1,
    previousRecordSelectorSha256: current.currentSelectorSha256,
  });
}

function mutationReceipt(request, inputSha256, previous, target) {
  return createDeviceAuthorityCustodyMutationReceipt({
    mutationId: request.mutationId,
    operation: request.operation,
    inputSha256,
    record: target,
  });
}

function checkedExpected(current, expectedSelectorSha256) {
  if (current === null || current.record.currentSelectorSha256 !== expectedSelectorSha256) {
    fail('stale_custody_selector', 'Custody authority selector is stale', {
      stateChanged: false,
    });
  }
}

function verifyReplay(receiptRow, request, inputSha256) {
  if (receiptRow.receipt.operation !== request.operation
    || receiptRow.receipt.scope !== request.payload.scope
    || receiptRow.receipt.inputSha256 !== inputSha256) {
    fail(
      'custody_mutation_id_collision',
      'Custody mutation identity was reused with different exact input',
      { stateChanged: false },
    );
  }
  return receiptRow.receipt;
}

function validateIssuedOwnerProjection(record) {
  const projected = record.body.issuedOwners
    .filter(owner => ['retired', 'active'].includes(owner.disposition))
    .map(owner => owner.ownerGenerationSha256);
  const anchorLedger = record.body.innerAnchor.ownerGenerationLedger;
  if (canonicalJson(projected) !== canonicalJson(anchorLedger)) {
    fail(
      'custody_owner_ledger_mismatch',
      'Custody issued-owner history differs from the canonical J2 owner ledger',
    );
  }
}

function applyMutation(
  database,
  meta,
  request,
  actorContextSha256,
  root,
  nowMs,
  faultCut,
) {
  const inputSha256 = computeDeviceAuthorityCustodyMutationInputSha256(
    request.operation,
    request.payload,
  );
  if (request.inputSha256 !== inputSha256) {
    fail('custody_mutation_input_mismatch', 'Custody mutation input digest is invalid');
  }
  const scope = request.payload.scope;
  const currentRow = readScopeRow(database, scope, root);
  const replay = readReceipt(database, request.mutationId, root);
  if (replay !== null) {
    const checkedReplay = verifyReplay(replay, request, inputSha256);
    if (currentRow?.record.body.actorContextSha256 !== actorContextSha256) {
      fail(
        'custody_actor_migration_required',
        'Custody receipt belongs to another admitted artifact context',
        { stateChanged: false },
      );
    }
    validateScopeReceiptChain(
      database,
      currentRow,
      root,
      checkedReplay.currentRecordSelectorSha256,
    );
    return {
      receipt: checkedReplay,
      applied: false,
    };
  }

  if (currentRow !== null) validateScopeReceiptChain(database, currentRow, root);
  let target;
  if (request.operation === 'scope.enroll') {
    if (currentRow !== null) {
      fail('custody_scope_exists', 'Custody scope already exists and cannot be recreated', {
        stateChanged: false,
      });
    }
    if (request.payload.expectedSelectorSha256 !== null) {
      fail('custody_enrollment_predecessor_invalid', 'Custody enrollment predecessor is invalid');
    }
    if (meta.nextScopeSerial > DEVICE_AUTHORITY_CUSTODY_LIMITS.maxScopes) {
      fail('custody_scope_inventory_exhausted', 'Custody scope inventory is full', {
        stateChanged: false,
      });
    }
    target = initialRecord({ anchor: request.payload.anchor, actorContextSha256 });
    if (target.body.scope !== scope || target.body.innerAuthorityRevision !== 1
      || target.body.innerAnchor.previousAuthorityAnchorSha256 !== null) {
      fail('custody_enrollment_anchor_invalid', 'Custody enrollment anchor is not revision one');
    }
    insertScope(database, meta.nextScopeSerial, target, root, nowMs);
    database.prepare(`
      UPDATE custody_meta
         SET next_scope_serial = next_scope_serial + 1, updated_at_ms = ?
       WHERE singleton = 1 AND next_scope_serial = ?
    `).run(nowMs, meta.nextScopeSerial);
  } else {
    checkedExpected(currentRow, request.payload.expectedSelectorSha256);
    const current = currentRow.record;
    if (current.body.actorContextSha256 !== actorContextSha256) {
      fail(
        'custody_actor_migration_required',
        'Custody scope belongs to another admitted artifact context',
        { stateChanged: false },
      );
    }
    if (request.operation === 'owner.allocate') {
      if (current.body.pendingOwnerSerial !== null
        || current.body.issuedOwners.length >= DEVICE_AUTHORITY_CUSTODY_LIMITS.maxOwnersPerScope
        || current.body.issuedOwners.some(
          owner => owner.ownerGenerationSha256 === request.payload.ownerGenerationSha256,
        )) {
        fail('custody_owner_allocation_refused', 'Custody owner allocation is not permitted', {
          stateChanged: false,
        });
      }
      const serial = current.body.ownerSerial + 1;
      target = nextRecord(current, {
        ownerSerial: serial,
        pendingOwnerSerial: serial,
        issuedOwners: [...current.body.issuedOwners, {
          serial,
          ownerGenerationSha256: request.payload.ownerGenerationSha256,
          disposition: 'pending',
        }],
      });
    } else if (request.operation === 'owner.burn') {
      const pending = current.body.issuedOwners.at(-1);
      if (current.body.pendingOwnerSerial === null
        || pending.serial !== request.payload.ownerSerial
        || pending.ownerGenerationSha256 !== request.payload.ownerGenerationSha256
        || pending.disposition !== 'pending') {
        fail('custody_owner_burn_refused', 'Custody pending owner does not match exactly', {
          stateChanged: false,
        });
      }
      target = nextRecord(current, {
        pendingOwnerSerial: null,
        issuedOwners: current.body.issuedOwners.map(owner => owner.serial === pending.serial
          ? { ...owner, disposition: 'burned' } : owner),
      });
    } else if (request.operation === 'scope.advance') {
      const supplied = validateAuthenticatedSessionAuthorityAnchor(request.payload.anchor);
      let derived;
      try {
        derived = authenticatedSessionAuthorityAnchorFromRestoreAuthority(
          current.body.innerAnchor,
          supplied.restoreAuthority,
        );
      } catch (error) {
        fail('custody_j2_transition_refused', 'Custody J2 transition is invalid', {
          stateChanged: false,
          cause: error,
        });
      }
      if (canonicalJson(derived) !== canonicalJson(supplied)
        || supplied.restoreAuthority.scope !== scope) {
        fail('custody_j2_transition_refused', 'Custody J2 target is not the exact derived anchor', {
          stateChanged: false,
        });
      }
      const previousOwner = current.body.innerOwnerGenerationSha256;
      const nextOwner = supplied.restoreAuthority.flow.ownerGenerationSha256;
      let activeOwnerSerial = current.body.activeOwnerSerial;
      let pendingOwnerSerial = current.body.pendingOwnerSerial;
      let issuedOwners = current.body.issuedOwners;
      if (nextOwner !== previousOwner) {
        const pending = issuedOwners.at(-1);
        if (pendingOwnerSerial === null || pending.serial !== pendingOwnerSerial
          || pending.ownerGenerationSha256 !== nextOwner || pending.disposition !== 'pending') {
          fail('custody_owner_activation_refused', 'J2 owner change lacks the exact pending owner', {
            stateChanged: false,
          });
        }
        issuedOwners = issuedOwners.map(owner => {
          if (owner.serial === activeOwnerSerial) return { ...owner, disposition: 'retired' };
          if (owner.serial === pendingOwnerSerial) return { ...owner, disposition: 'active' };
          return owner;
        });
        activeOwnerSerial = pendingOwnerSerial;
        pendingOwnerSerial = null;
      }
      const custodySecurityEpoch = selectedCustodySecurityEpoch(supplied);
      if (custodySecurityEpoch < current.body.custodySecurityEpoch) {
        fail('custody_security_epoch_rollback', 'Custody security epoch rolled back', {
          stateChanged: false,
        });
      }
      target = nextRecord(current, {
        custodySecurityEpoch,
        activeOwnerSerial,
        pendingOwnerSerial,
        issuedOwners,
        innerAuthorityRevision: supplied.restoreAuthority.authorityRevision,
        previousInnerAnchorSha256: supplied.previousAuthorityAnchorSha256,
        innerAnchorSha256: authenticatedSessionAuthorityAnchorSha256(supplied),
        innerOwnerGenerationSha256: nextOwner,
        innerKeyIdSha256: (supplied.restoreAuthority.custodyHead.role === 'current'
          ? supplied.restoreAuthority.current
          : supplied.restoreAuthority.staged).keyIdSha256,
        innerAnchor: supplied,
      });
      validateIssuedOwnerProjection(target);
    } else {
      fail('unsupported_custody_operation', 'Custody mutation operation is unsupported');
    }
    updateScope(database, currentRow, target, root, nowMs);
  }
  triggerSyntheticProcessKill(faultCut, 'kill_after_scope_write');
  const receipt = mutationReceipt(request, inputSha256, currentRow?.record ?? null, target);
  insertReceipt(database, receipt, root, nowMs);
  triggerSyntheticProcessKill(faultCut, 'kill_after_receipt_write');
  return { receipt, applied: true };
}

function executeRead(database, root, request) {
  const current = readScopeRow(database, request.payload.scope, root);
  return {
    schema: 'apc-device-authority-custody-scope-read.v1',
    scope: request.payload.scope,
    found: current !== null,
    currentSelectorSha256: current?.record.currentSelectorSha256 ?? null,
    record: current?.record ?? null,
  };
}

function executeInventory(database, meta, root, request) {
  const { afterScope, limit } = request.payload;
  const snapshotMaxSerial = request.payload.snapshotMaxSerial
    ?? Math.max(0, meta.nextScopeSerial - 1);
  if (snapshotMaxSerial > meta.nextScopeSerial - 1) {
    fail('custody_inventory_snapshot_invalid', 'Custody inventory snapshot is from the future');
  }
  const rows = database.prepare(`
    SELECT scope
      FROM authority_scopes
     WHERE scope_serial <= ? AND (? IS NULL OR scope > ? COLLATE BINARY)
     ORDER BY scope COLLATE BINARY
     LIMIT ?
  `).all(snapshotMaxSerial, afterScope, afterScope, limit + 1);
  const selected = rows.slice(0, limit);
  const items = selected.map(row => {
    const current = readScopeRow(database, row.scope, root);
    return {
      scope: current.record.body.scope,
      scopeSha256: current.record.body.scopeSha256,
      serial: current.scopeSerial,
      recordRevision: current.record.body.recordRevision,
      currentSelectorSha256: current.record.currentSelectorSha256,
      innerAuthorityRevision: current.record.body.innerAuthorityRevision,
      custodySecurityEpoch: current.record.body.custodySecurityEpoch,
      lifecycle: current.record.body.lifecycle,
      pendingOwner: current.record.body.pendingOwnerSerial !== null,
    };
  });
  return {
    schema: 'apc-device-authority-custody-scope-inventory.v1',
    snapshotMaxSerial,
    entries: items,
    nextAfterScope: rows.length > limit ? items.at(-1).scope : null,
  };
}

function executeRecovery(database, root, request, actorContextSha256) {
  const current = readScopeRow(database, request.payload.scope, root);
  const expected = request.payload.expectedSelectorSha256;
  const actual = current?.record.currentSelectorSha256 ?? null;
  const classification = expected === null && actual === null
    ? 'absent'
    : expected !== null && actual === expected
      ? 'exact'
      : expected === null
        ? 'broker_ahead'
        : actual === null
          ? 'local_ahead'
          : 'conflict';
  return {
    schema: 'apc-device-authority-custody-recovery-classification.v1',
    scope: request.payload.scope,
    scopeSha256: computeDeviceAuthorityCustodyScopeSha256(
      current?.record.body.actorContextSha256 ?? actorContextSha256,
      request.payload.scope,
    ),
    classification,
    currentSelectorSha256: actual,
    recordRevision: current?.record.body.recordRevision ?? null,
    quarantineRequired: !['absent', 'exact'].includes(classification),
    automaticRepair: false,
    retirementAllowed: false,
  };
}

function acknowledgeReceipt(database, root, request, nowMs) {
  const row = readReceipt(database, request.payload.mutationId, root);
  if (row === null || row.receipt.inputSha256 !== request.payload.inputSha256) {
    fail('custody_receipt_not_found', 'Exact custody mutation receipt was not found', {
      stateChanged: false,
    });
  }
  if (row.acknowledgedAtMs === null) {
    const acknowledgedAtMs = Math.max(nowMs, row.createdAtMs);
    database.prepare(`
      UPDATE mutation_receipts
         SET acknowledged_at_ms = ?, receipt_mac_sha256 = ?
       WHERE mutation_id = ? AND acknowledged_at_ms IS NULL
    `).run(
      acknowledgedAtMs,
      receiptStateMac(
        root,
        canonicalJson(row.receipt),
        row.createdAtMs,
        acknowledgedAtMs,
      ),
      request.payload.mutationId,
    );
    database.prepare(`
      UPDATE custody_meta SET updated_at_ms = ?
       WHERE singleton = 1 AND updated_at_ms <= ?
    `).run(acknowledgedAtMs, acknowledgedAtMs);
  }
  return {
    schema: 'apc-device-authority-custody-receipt-ack.v1',
    mutationId: row.receipt.mutationId,
    inputSha256: row.receipt.inputSha256,
    status: row.acknowledgedAtMs === null ? 'acknowledged' : 'already_acknowledged',
  };
}

function initializedStatus(meta) {
  const publicMacKey = publicSyntheticMacKey(meta);
  try {
    const syntheticTagContextSha256 = createHash('sha256')
      .update(Buffer.from('APC-PUBLIC-CUSTODY-TAG-CONTEXT-SHA256-V1\0', 'utf8'))
      .update(publicMacKey)
      .digest('hex');
    return {
      initialized: true,
      schemaVersion: meta.schemaVersion,
      installationId: meta.installationId,
      providerMode: meta.providerMode,
      custodySecurityEpoch: meta.custodySecurityEpoch,
      syntheticTagContextSha256,
      syntheticTagAuthenticity: 'none_publicly_reproducible',
      privateRoot: false,
      rootApiExportAllowed: false,
      rootConfidentiality: false,
      rootNonExportable: false,
      productionReady: false,
      sameUidIsolation: false,
      realOriginAllowed: false,
      privateValueUse: false,
      retirementAllowed: false,
    };
  } finally {
    publicMacKey.fill(0);
  }
}

export function inspectDeviceAuthorityCustodyStore(stateDirectory) {
  const deadline = Date.now() + 2_000;
  let result;
  for (;;) {
    try {
      result = withDatabase(stateDirectory, false, database => {
        if (classifyStore(database) === 'empty') return null;
        return initializedStatus(readMeta(database));
      });
      break;
    } catch (error) {
      // Concurrent first-open handshakes may observe the winner between its
      // WAL/schema identity writes and COMMIT. Reopen and reclassify within a
      // fixed bound; unrelated headers, unsafe paths, and permission failures
      // are never converted into a transient status.
      if (![
        'unsupported_custody_store_schema',
        'corrupt_custody_store',
        'custody_store_busy',
      ].includes(error?.code) || Date.now() >= deadline) throw error;
      waitForSqliteRetry(10);
    }
  }
  return result ?? {
    initialized: false,
    privateRoot: false,
    rootApiExportAllowed: false,
    rootConfidentiality: false,
    rootNonExportable: false,
    productionReady: false,
    sameUidIsolation: false,
    realOriginAllowed: false,
    privateValueUse: false,
    retirementAllowed: false,
  };
}

function freshCommittedScopeReadback(stateDirectory, scope) {
  return withDatabase(stateDirectory, false, database => {
    if (classifyStore(database) !== 'recognized') {
      fail('unsupported_custody_store_schema', 'Custody store is not recognized');
    }
    ensureWalMode(database);
    beginStoreTransaction(database, false);
    let transactionActive = true;
    let key = null;
    try {
      const meta = readMeta(database);
      key = publicSyntheticMacKey(meta);
      validateStoreLedgerShape(database, meta);
      const row = readScopeRow(database, scope, key);
      commitStoreTransaction(database);
      transactionActive = false;
      return row;
    } catch (error) {
      if (transactionActive && error?.stateChanged !== 'unknown') {
        rollbackStoreTransaction(database, error);
      }
      throw error;
    } finally {
      key?.fill(0);
    }
  });
}

export function executeDeviceAuthorityCustodyStoreRequest(
  stateDirectory,
  request,
  {
    actorContextSha256,
    nowMs = Date.now(),
    faultCut = null,
  } = {},
) {
  request = validateDeviceAuthorityCustodyRequest(request);
  if (!SHA256_HEX.test(actorContextSha256 ?? '')
    || !Number.isSafeInteger(nowMs) || nowMs < 0
    || ![
      null,
      'before_apply',
      'after_commit_before_ack',
      'throw_after_commit_before_readback',
      'throw_during_fresh_readback',
      'kill_after_scope_write',
      'kill_after_receipt_write',
      'kill_after_commit_before_ack',
    ].includes(faultCut)) {
    fail('invalid_custody_store_context', 'Custody store execution context is invalid');
  }
  if (request.operation === 'handshake') {
    return { status: inspectDeviceAuthorityCustodyStore(stateDirectory) };
  }
  const mutation = ['scope.enroll', 'owner.allocate', 'owner.burn', 'scope.advance']
    .includes(request.operation);
  const replayableStateChange =
    DEVICE_AUTHORITY_CUSTODY_REPLAYABLE_STATE_CHANGE_OPERATIONS
      .includes(request.operation);
  const create = request.operation === 'scope.enroll';
  let replayableCommitReached = false;
  let result;
  try {
    result = withDatabase(stateDirectory, create, database => {
      initializeStore(database, create, nowMs);
      beginStoreTransaction(
        database,
        replayableStateChange,
      );
      let transactionActive = true;
      let root = null;
      try {
        if (classifyStore(database) !== 'recognized') {
          fail('unsupported_custody_store_schema', 'Custody store is not recognized');
        }
        const meta = readMeta(database);
        const effectiveNowMs = Math.max(nowMs, meta.updatedAtMs);
        root = publicSyntheticMacKey(meta);
        validateStoreLedgerShape(database, meta);
        if (faultCut === 'before_apply' && mutation) {
          fail('custody_ambiguous_cut_before_apply', 'Synthetic cut before custody apply', {
            stateChanged: false,
          });
        }
        let response;
        let mutationApplied = false;
        if (mutation) {
          const mutationResult = applyMutation(
            database,
            meta,
            request,
            actorContextSha256,
            root,
            effectiveNowMs,
            faultCut,
          );
          response = mutationResult.receipt;
          mutationApplied = mutationResult.applied;
          if (mutationApplied) {
            database.prepare(`
              UPDATE custody_meta SET updated_at_ms = ?
               WHERE singleton = 1 AND updated_at_ms <= ?
            `).run(effectiveNowMs, effectiveNowMs);
          }
        } else if (request.operation === 'scope.read') {
          response = executeRead(database, root, request);
        } else if (request.operation === 'scope.inventory') {
          response = executeInventory(database, meta, root, request);
        } else if (request.operation === 'scope.recovery.classify') {
          response = executeRecovery(database, root, request, actorContextSha256);
        } else if (request.operation === 'receipt.ack') {
          response = acknowledgeReceipt(database, root, request, effectiveNowMs);
        } else {
          fail('unsupported_custody_operation', 'Custody operation is not implemented');
        }
        commitStoreTransaction(database);
        transactionActive = false;
        replayableCommitReached = replayableStateChange;
        if (replayableStateChange) {
          triggerSyntheticProcessKill(faultCut, 'kill_after_commit_before_ack');
        }
        if (faultCut === 'after_commit_before_ack' && replayableStateChange) {
          fail('custody_ambiguous_cut_after_apply', 'Synthetic cut after custody apply', {
            stateChanged: 'unknown',
          });
        }
        if (faultCut === 'throw_after_commit_before_readback'
          && replayableStateChange) {
          throw new Error('synthetic untyped post-commit readback failure');
        }
        if (mutation && mutationApplied) {
          const readback = readScopeRow(database, request.payload.scope, root);
          if (readback === null
            || readback.record.currentSelectorSha256
              !== response.currentRecordSelectorSha256) {
            fail('custody_commit_readback_mismatch', 'Custody commit readback differs from receipt', {
              stateChanged: 'unknown',
            });
          }
        }
        return { response, mutationApplied };
      } catch (error) {
        if (transactionActive && error?.stateChanged !== 'unknown') {
          rollbackStoreTransaction(database, error);
        }
        if (!transactionActive && replayableStateChange
          && error?.stateChanged !== 'unknown') {
          fail('custody_post_commit_state_unknown', 'Custody failed after commit', {
            stateChanged: 'unknown',
            cause: error,
          });
        }
        throw error;
      } finally {
        root?.fill(0);
      }
    });
  } catch (error) {
    if (replayableCommitReached && error?.stateChanged !== 'unknown') {
      fail('custody_post_commit_state_unknown', 'Custody failed after commit', {
        stateChanged: 'unknown',
        cause: error,
      });
    }
    throw error;
  }
  if (result === null) fail('custody_setup_required', 'Custody store is not initialized');
  if (mutation && result.mutationApplied) {
    let readback;
    try {
      if (faultCut === 'throw_during_fresh_readback') {
        throw new Error('synthetic untyped fresh readback failure');
      }
      readback = freshCommittedScopeReadback(stateDirectory, request.payload.scope);
    } catch (error) {
      if (error?.stateChanged === 'unknown') throw error;
      fail('custody_post_commit_readback_unknown', 'Fresh custody readback failed after commit', {
        stateChanged: 'unknown',
        cause: error,
      });
    }
    if (readback === null
      || readback.record.currentSelectorSha256
        !== result.response.currentRecordSelectorSha256) {
      fail('custody_commit_readback_mismatch', 'Fresh custody readback differs from receipt', {
        stateChanged: 'unknown',
      });
    }
  }
  return result.response;
}

export function defaultDeviceAuthorityCustodyStateDirectory() {
  return defaultCredentialBrokerStateDirectory();
}

export const deviceAuthorityCustodyStoreVersion = () =>
  'provider-off-device-authority-custody-store-v1';
