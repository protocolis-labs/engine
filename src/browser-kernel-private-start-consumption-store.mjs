import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from 'node:fs';
import { isAbsolute, resolve, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const APPLICATION_ID = 0x41504353;
const SCHEMA_VERSION = 1;
const FILENAME = 'start-consumption.sqlite';
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const PRIVATE_DIRECTORY_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const MAX_ROWS = 1_000_000;
const STORES = new WeakMap();
const RECEIPTS = new WeakMap();
// Tracks live SQLite connections in this process by verified inode, not
// lexical path. `/var` and `/private/var` may name the same database on macOS;
// a second spelling must not preflight that inode with an independent
// open/close cycle. POSIX fcntl locks are process-scoped and that cycle can
// release the first connection's SQLite locks.
const LIVE_DATABASES = new Map();
const DATABASE_EXEC = DatabaseSync.prototype.exec;
const DATABASE_PREPARE = DatabaseSync.prototype.prepare;
const DATABASE_CLOSE = DatabaseSync.prototype.close;
const RECORD_KEYS = Object.freeze([
  'schema', 'approvalEnvelopeDigest', 'approvalTokenDigest', 'issuerEnvelopeSha256',
  'flowId', 'expectedStartSha256', 'controllerRunAdmissionSha256',
  'installedIdentitySha256', 'issuedAtMs', 'admittedAtMs', 'expiresAtMs',
]);
const SCHEMA_STATEMENTS = Object.freeze([
  `CREATE TABLE start_consumption_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    ledger_id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE TABLE start_consumptions (
    claim_sha256 TEXT PRIMARY KEY,
    approval_envelope_digest TEXT NOT NULL UNIQUE,
    approval_token_digest TEXT NOT NULL UNIQUE,
    issuer_envelope_sha256 TEXT NOT NULL UNIQUE,
    flow_id TEXT NOT NULL UNIQUE,
    expected_start_sha256 TEXT NOT NULL,
    controller_run_admission_sha256 TEXT NOT NULL,
    installed_identity_sha256 TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    admitted_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER NOT NULL
  ) STRICT`,
]);
const EXPECTED_SCHEMA_OBJECTS = new Set([
  'table:start_consumption_meta:start_consumption_meta',
  'table:start_consumptions:start_consumptions',
]);
const EXPECTED_SCHEMA_SQL = new Map(SCHEMA_STATEMENTS.map(statement => {
  const name = statement.match(/^CREATE TABLE ([A-Za-z0-9_]+)/u)?.[1];
  return [name, statement];
}));
const EXPECTED_COLUMNS = Object.freeze({
  start_consumption_meta: [
    ['singleton', 'INTEGER', 1], ['schema_version', 'INTEGER', 0],
    ['ledger_id', 'TEXT', 0], ['created_at_ms', 'INTEGER', 0],
  ],
  start_consumptions: [
    ['claim_sha256', 'TEXT', 1], ['approval_envelope_digest', 'TEXT', 0],
    ['approval_token_digest', 'TEXT', 0], ['issuer_envelope_sha256', 'TEXT', 0],
    ['flow_id', 'TEXT', 0], ['expected_start_sha256', 'TEXT', 0],
    ['controller_run_admission_sha256', 'TEXT', 0], ['installed_identity_sha256', 'TEXT', 0],
    ['issued_at_ms', 'INTEGER', 0], ['admitted_at_ms', 'INTEGER', 0],
    ['expires_at_ms', 'INTEGER', 0], ['consumed_at_ms', 'INTEGER', 0],
  ],
});

class StartConsumptionStoreError extends Error {
  constructor(code, message, { state } = {}) {
    super(message);
    this.name = 'StartConsumptionStoreError';
    this.code = code;
    if (state !== undefined) this.state = state;
  }
}

function fail(code, message, options) { throw new StartConsumptionStoreError(code, message, options); }
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function modeBits(stat) { return stat.mode & 0o777; }
function normalizedSql(value) {
  return typeof value === 'string' ? value.replace(/\s+/gu, ' ').trim().replace(/;$/u, '') : null;
}

function statIfPresent(path) {
  try { return lstatSync(path); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function assertCurrentUser(stat, subject) {
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    fail('browser_kernel_start_consumption_path_unsafe', `${subject} has an unsafe owner`);
  }
}

function assertPrivateDirectory(directoryPath) {
  const stat = lstatSync(directoryPath);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    fail('browser_kernel_start_consumption_path_unsafe', 'ledger parent must be a real directory');
  }
  assertCurrentUser(stat, 'ledger parent');
  if (process.platform !== 'win32' && modeBits(stat) !== PRIVATE_DIRECTORY_MODE) {
    fail('browser_kernel_start_consumption_permissions_unsafe', 'ledger parent must use mode 0700');
  }
  return stat;
}

function assertPrivateFile(path, expected = null) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
    fail('browser_kernel_start_consumption_path_unsafe', 'ledger database is not a private regular file');
  }
  assertCurrentUser(stat, 'ledger database');
  if (process.platform !== 'win32' && modeBits(stat) !== PRIVATE_FILE_MODE) {
    fail('browser_kernel_start_consumption_permissions_unsafe', 'ledger database must use mode 0600');
  }
  if (expected !== null && (stat.dev !== expected.dev || stat.ino !== expected.ino)) {
    fail('browser_kernel_start_consumption_replaced', 'ledger database was replaced');
  }
  return stat;
}

function createPrivateFile(databasePath) {
  try {
    const descriptor = openSync(databasePath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY
      | (constants.O_NOFOLLOW ?? 0) | (constants.O_CLOEXEC ?? 0),
      PRIVATE_FILE_MODE);
    closeSync(descriptor);
    return true;
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    assertPrivateFile(databasePath);
    return false;
  }
}

function inodeKey(stat) { return `${stat.dev}:${stat.ino}`; }

function liveDatabase(stat) {
  const value = LIVE_DATABASES.get(inodeKey(stat));
  if (value === undefined) return null;
  return value.dev === stat.dev && value.ino === stat.ino ? value : null;
}

function retainLiveDatabase(stat, ledgerId) {
  const current = liveDatabase(stat);
  if (current !== null) {
    if (current.ledgerId !== ledgerId) {
      fail('browser_kernel_start_consumption_replaced', 'ledger identity changed while live');
    }
    current.count += 1;
    return current;
  }
  const value = { key: inodeKey(stat), dev: stat.dev, ino: stat.ino, ledgerId, count: 1 };
  LIVE_DATABASES.set(value.key, value);
  return value;
}

function releaseLiveDatabase(binding) {
  if (LIVE_DATABASES.get(binding.key) !== binding) return;
  binding.count -= 1;
  if (binding.count === 0) LIVE_DATABASES.delete(binding.key);
}

function assertPrivateSidecars(databasePath) {
  for (const suffix of ['-journal', '-wal', '-shm']) {
    const sidecarPath = `${databasePath}${suffix}`;
    let sidecar = statIfPresent(sidecarPath);
    const deadline = Date.now() + 100;
    while (sidecar !== null && sidecar.nlink === 0) {
      // APFS can transiently expose an unlinked SQLite journal between its
      // unlink and lstat publication. Re-observe only this sidecar, bounded.
      if (Date.now() >= deadline) {
        fail('browser_kernel_start_consumption_path_unsafe', 'ledger SQLite sidecar did not settle safely');
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
      sidecar = statIfPresent(sidecarPath);
    }
    if (sidecar === null) continue;
    if (!sidecar.isFile() || sidecar.isSymbolicLink() || sidecar.nlink !== 1) {
      fail('browser_kernel_start_consumption_path_unsafe', 'ledger SQLite sidecar is unsafe');
    }
    assertCurrentUser(sidecar, 'ledger SQLite sidecar');
    if (process.platform !== 'win32' && modeBits(sidecar) !== PRIVATE_FILE_MODE) {
      fail('browser_kernel_start_consumption_permissions_unsafe', 'ledger SQLite sidecar must use mode 0600');
    }
  }
}

function preflightHeader(databasePath, expectedIdentity = null) {
  const pathStat = assertPrivateFile(databasePath, expectedIdentity);
  const descriptor = openSync(databasePath,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_CLOEXEC ?? 0));
  const header = Buffer.alloc(100);
  try {
    const opened = fstatSync(descriptor);
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== pathStat.dev
      || opened.ino !== pathStat.ino) {
      fail('browser_kernel_start_consumption_replaced', 'ledger database changed during header validation');
    }
    if (opened.size === 0) return 'empty';
    if (opened.size < header.length
      || readSync(descriptor, header, 0, header.length, 0) !== header.length
      || header.toString('binary', 0, 16) !== 'SQLite format 3\u0000') {
      fail('browser_kernel_start_consumption_schema_invalid', 'ledger database header is invalid');
    }
    const userVersion = header.readUInt32BE(60);
    const applicationId = header.readUInt32BE(68);
    if (applicationId === APPLICATION_ID && userVersion === SCHEMA_VERSION) return 'recognized';
    if (applicationId === 0 && userVersion === 0) return 'neutral';
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger database is not owned by this schema');
  } finally {
    header.fill(0);
    closeSync(descriptor);
  }
}

function exactSchema(database) {
  const applicationId = database.prepare('PRAGMA application_id').get().application_id;
  const userVersion = database.prepare('PRAGMA user_version').get().user_version;
  const objects = database.prepare(`
    SELECT type, name, tbl_name, sql FROM sqlite_schema
     WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name, tbl_name
  `).all();
  if (applicationId !== APPLICATION_ID || userVersion !== SCHEMA_VERSION
    || objects.length !== EXPECTED_SCHEMA_OBJECTS.size
    || objects.some(object => !EXPECTED_SCHEMA_OBJECTS.has(
      `${object.type}:${object.name}:${object.tbl_name}`,
    ))) {
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger schema is not recognized');
  }
  for (const object of objects) {
    if (normalizedSql(object.sql) !== normalizedSql(EXPECTED_SCHEMA_SQL.get(object.name))) {
      fail('browser_kernel_start_consumption_schema_invalid', 'ledger schema definition is invalid');
    }
  }
  for (const [table, expected] of Object.entries(EXPECTED_COLUMNS)) {
    const columns = database.prepare(`PRAGMA table_info(${table})`).all();
    if (columns.length !== expected.length || columns.some((column, index) => (
      column.name !== expected[index][0] || column.type !== expected[index][1]
      || column.pk !== expected[index][2]
    ))) {
      fail('browser_kernel_start_consumption_schema_invalid', 'ledger table shape is invalid');
    }
    const tableInfo = database.prepare('PRAGMA table_list').all().find(row => (
      row.schema === 'main' && row.name === table && row.type === 'table'
    ));
    if (!tableInfo || tableInfo.strict !== 1 || tableInfo.wr !== 0) {
      fail('browser_kernel_start_consumption_schema_invalid', 'ledger table mode is invalid');
    }
  }
  const meta = database.prepare(`
    SELECT schema_version, ledger_id, created_at_ms
      FROM start_consumption_meta WHERE singleton = 1
  `).get();
  if (!meta || meta.schema_version !== SCHEMA_VERSION || typeof meta.ledger_id !== 'string'
    || !UUID.test(meta.ledger_id) || !Number.isSafeInteger(meta.created_at_ms)
    || meta.created_at_ms < 0) {
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger metadata is invalid');
  }
  if (database.prepare('PRAGMA quick_check').get().quick_check !== 'ok') {
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger integrity check failed');
  }
  return Object.freeze({ ledgerId: meta.ledger_id, createdAtMs: meta.created_at_ms });
}

function classifyOrInitialize(database) {
  const applicationId = database.prepare('PRAGMA application_id').get().application_id;
  const userVersion = database.prepare('PRAGMA user_version').get().user_version;
  const objects = database.prepare(`
    SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name
  `).all();
  if (applicationId === APPLICATION_ID && userVersion === SCHEMA_VERSION) return exactSchema(database);
  if (applicationId !== 0 || userVersion !== 0 || objects.length !== 0) {
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger database is not an empty initial ledger');
  }
  database.exec(`${SCHEMA_STATEMENTS.join(';\n')};`);
  const nowMs = Date.now();
  database.prepare(`
    INSERT INTO start_consumption_meta (singleton, schema_version, ledger_id, created_at_ms)
    VALUES (1, ?, ?, ?)
  `).run(SCHEMA_VERSION, randomUUID(), nowMs);
  database.exec(`PRAGMA application_id = ${APPLICATION_ID}; PRAGMA user_version = ${SCHEMA_VERSION};`);
  return exactSchema(database);
}

function checkedRecord(value) {
  const record = snapshotBrowserKernelExactRecord(value, RECORD_KEYS, {
    fail, code: 'browser_kernel_start_consumption_record_invalid', field: 'start consumption record',
  });
  if (record.schema !== 'apc-browser-kernel-start-consumption-record.v1'
    || !UUID.test(record.flowId)
    || !Number.isSafeInteger(record.issuedAtMs) || record.issuedAtMs < 0
    || !Number.isSafeInteger(record.admittedAtMs) || record.admittedAtMs < record.issuedAtMs
    || !Number.isSafeInteger(record.expiresAtMs) || record.expiresAtMs <= record.admittedAtMs) {
    fail('browser_kernel_start_consumption_record_invalid', 'start consumption record is invalid');
  }
  for (const field of [
    'approvalEnvelopeDigest', 'approvalTokenDigest', 'issuerEnvelopeSha256',
    'expectedStartSha256', 'controllerRunAdmissionSha256', 'installedIdentitySha256',
  ]) {
    if (typeof record[field] !== 'string' || !SHA256.test(record[field])) {
      fail('browser_kernel_start_consumption_record_invalid', `${field} must be SHA-256`);
    }
  }
  return record;
}

function claimSha256(ledgerId, record) {
  return sha256(`APC-BROWSER-KERNEL-START-CONSUMPTION-CLAIM-V1\0${canonicalJson({ ledgerId, record })}`);
}

function dataVersion(state) {
  const value = state.prepare('PRAGMA data_version').get().data_version;
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_start_consumption_schema_invalid', 'ledger data version is invalid');
  }
  return value;
}

function checkState(state, { fullSchema = false } = {}) {
  if (state.closed) fail('browser_kernel_start_consumption_closed', 'ledger handle is closed');
  assertPrivateDirectory(state.directoryPath);
  assertPrivateFile(state.databasePath, state.fileIdentity);
  assertPrivateSidecars(state.databasePath);
  // Do not open and close another descriptor for this inode here. SQLite uses
  // process-scoped advisory locks; closing an unrelated descriptor can release
  // locks held by this live connection during a concurrent transaction. The
  // lstat-backed exact identity check above remains the path-replacement guard.
  let currentDataVersion = dataVersion(state);
  if (fullSchema || currentDataVersion !== state.schemaDataVersion) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const metadata = exactSchema(state.databaseApi);
      if (metadata.ledgerId !== state.ledgerId) {
        fail('browser_kernel_start_consumption_replaced', 'ledger identity changed');
      }
      const verifiedDataVersion = dataVersion(state);
      if (verifiedDataVersion === currentDataVersion) {
        // Cache only the exact version that the preceding schema pass saw.
        state.schemaDataVersion = currentDataVersion;
        return true;
      }
      currentDataVersion = verifiedDataVersion;
    }
    fail('browser_kernel_start_consumption_schema_changed', 'ledger changed during schema verification');
  }
  return true;
}

function receiptDetails(state, record, claim) {
  return Object.freeze({
    schema: 'apc-browser-kernel-start-consumption-claim.v1',
    ledgerId: state.ledgerId,
    claimSha256: claim,
    record: Object.freeze({ ...record }),
    executionPermit: false,
  });
}

function rowMatches(row, details) {
  const record = details.record;
  return row !== undefined && row !== null
    && row.claim_sha256 === details.claimSha256
    && row.approval_envelope_digest === record.approvalEnvelopeDigest
    && row.approval_token_digest === record.approvalTokenDigest
    && row.issuer_envelope_sha256 === record.issuerEnvelopeSha256
    && row.flow_id === record.flowId
    && row.expected_start_sha256 === record.expectedStartSha256
    && row.controller_run_admission_sha256 === record.controllerRunAdmissionSha256
    && row.installed_identity_sha256 === record.installedIdentitySha256
    && row.issued_at_ms === record.issuedAtMs
    && row.admitted_at_ms === record.admittedAtMs
    && row.expires_at_ms === record.expiresAtMs;
}

function uniqueConflict(error) {
  return error?.code === 'ERR_SQLITE_ERROR'
    && /UNIQUE constraint failed: start_consumptions\.(?:approval_envelope_digest|approval_token_digest|issuer_envelope_sha256|flow_id|claim_sha256)/iu
      .test(error.message ?? '');
}

function unavailable(error) {
  return error?.code === 'ERR_SQLITE_ERROR'
    && /(?:database|schema).*(?:busy|locked)|database is locked/iu.test(error.message ?? '');
}

export function createBrowserKernelPrivateStartConsumptionStore(value) {
  const configuration = snapshotBrowserKernelExactRecord(value, ['directoryPath'], {
    fail, code: 'browser_kernel_start_consumption_configuration_invalid',
    field: 'start consumption store configuration',
  });
  const directoryPath = configuration.directoryPath;
  if (typeof directoryPath !== 'string' || directoryPath.length < 2 || directoryPath.length > 2_048
    || directoryPath.includes('\0') || !isAbsolute(directoryPath) || resolve(directoryPath) !== directoryPath
    || directoryPath === '/') {
    fail('browser_kernel_start_consumption_configuration_invalid', 'ledger directory is invalid');
  }
  assertPrivateDirectory(directoryPath);
  const databasePath = join(directoryPath, FILENAME);
  if (statIfPresent(databasePath) === null
    && ['-journal', '-wal', '-shm'].some(suffix => statIfPresent(`${databasePath}${suffix}`) !== null)) {
    if (statIfPresent(databasePath) === null) {
      fail('browser_kernel_start_consumption_path_unsafe', 'ledger has orphaned SQLite sidecars');
    }
  }
  createPrivateFile(databasePath);
  const initialStat = assertPrivateFile(databasePath);
  assertPrivateSidecars(databasePath);
  const existingLiveDatabase = liveDatabase(initialStat);
  // A live same-process connection has already established this inode's
  // ownership. Avoid preflightHeader's separate descriptor, which would be
  // unsafe for its process-scoped SQLite locks; exactSchema below still checks
  // the actual schema through the new SQLite connection.
  const headerKind = existingLiveDatabase === null
    ? preflightHeader(databasePath, initialStat)
    : 'recognized';
  const database = new DatabaseSync(databasePath, {
    timeout: 2_000, allowBareNamedParameters: false, allowUnknownNamedParameters: false,
  });
  const databaseApi = Object.freeze({
    exec: DATABASE_EXEC.bind(database), prepare: DATABASE_PREPARE.bind(database),
  });
  let metadata;
  try {
    // Do not mutate pragmas before a pre-existing database has passed an
    // owned/neutral header check and exact schema validation.
    if (headerKind === 'recognized') {
      metadata = exactSchema(databaseApi);
    } else {
      databaseApi.exec('BEGIN IMMEDIATE;');
      try {
        metadata = classifyOrInitialize(databaseApi);
        databaseApi.exec('COMMIT;');
      } catch (error) {
        try { databaseApi.exec('ROLLBACK;'); } catch { /* preserve original failure */ }
        throw error;
      }
    }
    // Fresh SQLite files use the rollback-journal default (DELETE). Do not
    // rewrite journal mode on an already-recognized durable ledger.
    databaseApi.exec(`
      PRAGMA busy_timeout = 2000;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA trusted_schema = OFF;
    `);
    metadata = exactSchema(databaseApi);
    assertPrivateFile(databasePath, initialStat);
    assertPrivateSidecars(databasePath);
  } catch (error) {
    try { Reflect.apply(DATABASE_CLOSE, database, []); } catch { /* primary failure wins */ }
    if (error instanceof StartConsumptionStoreError) throw error;
    if (unavailable(error)) {
      fail('browser_kernel_start_consumption_unavailable', 'ledger initialization is busy', {
        state: 'unchanged',
      });
    }
    throw error;
  }
  const state = {
    directoryPath, databasePath, closed: false,
    fileIdentity: Object.freeze({ dev: initialStat.dev, ino: initialStat.ino }),
    ledgerId: metadata.ledgerId,
    databaseApi: Object.freeze({ prepare: databaseApi.prepare }),
    exec: databaseApi.exec, prepare: databaseApi.prepare,
    close: DATABASE_CLOSE.bind(database), schemaDataVersion: null, liveDatabase: null,
  };
  try {
    state.schemaDataVersion = dataVersion(state);
    state.liveDatabase = retainLiveDatabase(initialStat, metadata.ledgerId);
  } catch (error) {
    try { state.close(); } catch { /* publication failure remains primary */ }
    if (state.liveDatabase !== null) releaseLiveDatabase(state.liveDatabase);
    throw error;
  }
  const store = Object.freeze({
    destroy() {
      if (state.closed) return true;
      try {
        state.close();
        state.closed = true;
        releaseLiveDatabase(state.liveDatabase);
        return true;
      } catch (error) {
        fail('browser_kernel_start_consumption_close_failed', 'ledger close failed');
      }
    },
  });
  STORES.set(store, state);
  return store;
}

export function isBrowserKernelPrivateStartConsumptionStore(value) {
  return STORES.has(value);
}

export function consumeBrowserKernelPrivateStart(store, recordValue) {
  const record = checkedRecord(recordValue);
  const state = STORES.get(store);
  if (!state) fail('browser_kernel_start_consumption_store_required', 'a genuine start-consumption store is required');
  checkState(state, { fullSchema: true });
  const claim = claimSha256(state.ledgerId, record);
  let transactionBegan = false;
  let commitAttempted = false;
  let committed = false;
  let rollbackProved = false;
  try {
    state.exec('BEGIN IMMEDIATE;');
    transactionBegan = true;
    try {
      checkState(state);
      const count = state.prepare('SELECT COUNT(*) AS count FROM start_consumptions').get().count;
      if (!Number.isSafeInteger(count) || count < 0) {
        fail('browser_kernel_start_consumption_schema_invalid', 'ledger row count is invalid');
      }
      if (count >= MAX_ROWS) {
        fail('browser_kernel_start_consumption_capacity_exceeded', 'start-consumption ledger is at capacity', {
          state: 'unchanged',
        });
      }
      state.prepare(`
        INSERT INTO start_consumptions (
          claim_sha256, approval_envelope_digest, approval_token_digest, issuer_envelope_sha256,
          flow_id, expected_start_sha256, controller_run_admission_sha256,
          installed_identity_sha256, issued_at_ms, admitted_at_ms, expires_at_ms, consumed_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        claim, record.approvalEnvelopeDigest, record.approvalTokenDigest, record.issuerEnvelopeSha256,
        record.flowId, record.expectedStartSha256, record.controllerRunAdmissionSha256,
        record.installedIdentitySha256, record.issuedAtMs, record.admittedAtMs, record.expiresAtMs,
        Date.now(),
      );
      commitAttempted = true;
      state.exec('COMMIT;');
      committed = true;
    } catch (error) {
      if (transactionBegan && !commitAttempted) {
        try {
          state.exec('ROLLBACK;');
          rollbackProved = true;
        } catch { /* commit outcome is unknown if rollback cannot be proven */ }
      }
      throw error;
    }
  } catch (error) {
    if (commitAttempted || transactionBegan && !rollbackProved) {
      fail('browser_kernel_start_consumption_commit_unknown',
        'start-consumption commit outcome is unknown; do not retry automatically', { state: 'unknown' });
    }
    if (error instanceof StartConsumptionStoreError) {
      if (error.state === undefined) error.state = 'unchanged';
      throw error;
    }
    if (uniqueConflict(error)) {
      fail('browser_kernel_start_consumption_replayed', 'start consumption was already committed', {
        state: 'unchanged',
      });
    }
    fail('browser_kernel_start_consumption_unavailable',
      unavailable(error) ? 'start-consumption ledger is busy' : 'start-consumption ledger write failed',
      { state: 'unchanged' });
  }
  const details = receiptDetails(state, record, claim);
  try {
    if (!committed) {
      fail('browser_kernel_start_consumption_commit_unknown', 'start-consumption commit was not confirmed');
    }
    checkState(state, { fullSchema: true });
    const row = state.prepare(`
      SELECT claim_sha256, approval_envelope_digest, approval_token_digest, issuer_envelope_sha256,
             flow_id, expected_start_sha256, controller_run_admission_sha256,
             installed_identity_sha256, issued_at_ms, admitted_at_ms, expires_at_ms
        FROM start_consumptions WHERE claim_sha256 = ?
    `).get(claim);
    if (!rowMatches(row, details)) {
      fail('browser_kernel_start_consumption_commit_unknown', 'committed start claim could not be revalidated');
    }
  } catch (error) {
    fail('browser_kernel_start_consumption_commit_unknown',
      'start-consumption commit outcome is unknown; do not retry automatically', { state: 'unknown' });
  }
  const receipt = Object.freeze({
    schema: 'apc-browser-kernel-start-consumption-receipt.v1', claimSha256: claim,
    executionPermit: false,
  });
  RECEIPTS.set(receipt, Object.freeze({ state, details }));
  return receipt;
}

export function assertBrowserKernelPrivateStartConsumptionCurrent(receipt) {
  const binding = RECEIPTS.get(receipt);
  if (!binding) fail('browser_kernel_start_consumption_receipt_required', 'a genuine start-consumption receipt is required');
  checkState(binding.state);
  const row = binding.state.prepare(`
    SELECT claim_sha256, approval_envelope_digest, approval_token_digest, issuer_envelope_sha256,
           flow_id, expected_start_sha256, controller_run_admission_sha256,
           installed_identity_sha256, issued_at_ms, admitted_at_ms, expires_at_ms
      FROM start_consumptions WHERE claim_sha256 = ?
  `).get(binding.details.claimSha256);
  if (!rowMatches(row, binding.details)) {
    fail('browser_kernel_start_consumption_not_current', 'committed start claim is absent or altered');
  }
  return true;
}

export function readBrowserKernelPrivateStartConsumption(receipt) {
  const binding = RECEIPTS.get(receipt);
  if (!binding) fail('browser_kernel_start_consumption_receipt_required', 'a genuine start-consumption receipt is required');
  assertBrowserKernelPrivateStartConsumptionCurrent(receipt);
  return binding.details;
}
