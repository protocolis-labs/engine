import { randomUUID } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const CREDENTIAL_BROKER_STORE_SCHEMA_VERSION = 1;
export const CREDENTIAL_BROKER_STORE_FILENAME = 'broker.sqlite';
export const CREDENTIAL_BROKER_STORE_APPLICATION_ID = 0x41504342;

const PRIVATE_DIRECTORY_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const SAFE_LABEL_MAX_BYTES = 512;
const SAFE_METADATA_MAX_BYTES = 4 * 1024;
const ENTRY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const INSTALLATION_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const EXPECTED_SCHEMA_OBJECTS = new Set([
  'index:entry_metadata_catalog:entry_metadata',
  'table:broker_meta:broker_meta',
  'table:entry_metadata:entry_metadata',
  'table:field_label_metadata:field_label_metadata',
  'table:schema_migrations:schema_migrations',
]);
const EXPECTED_TABLE_COLUMNS = Object.freeze({
  broker_meta: [
    ['singleton', 'INTEGER', 1],
    ['schema_version', 'INTEGER', 0],
    ['installation_id', 'TEXT', 0],
    ['store_kind', 'TEXT', 0],
    ['created_at_ms', 'INTEGER', 0],
    ['updated_at_ms', 'INTEGER', 0],
  ],
  schema_migrations: [
    ['version', 'INTEGER', 1],
    ['applied_at_ms', 'INTEGER', 0],
    ['runtime_component', 'TEXT', 0],
  ],
  entry_metadata: [
    ['entry_id', 'TEXT', 1],
    ['display_label', 'TEXT', 0],
    ['group_path', 'TEXT', 0],
    ['entry_kind', 'TEXT', 0],
    ['provider_id', 'TEXT', 0],
    ['account_label', 'TEXT', 0],
    ['revision', 'INTEGER', 0],
    ['created_at_ms', 'INTEGER', 0],
    ['updated_at_ms', 'INTEGER', 0],
    ['deleted_at_ms', 'INTEGER', 0],
  ],
  field_label_metadata: [
    ['entry_id', 'TEXT', 1],
    ['ordinal', 'INTEGER', 2],
    ['field_label', 'TEXT', 0],
    ['role_hint', 'TEXT', 0],
  ],
});
const SCHEMA_STATEMENTS = Object.freeze([
  `CREATE TABLE broker_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    installation_id TEXT NOT NULL UNIQUE,
    store_kind TEXT NOT NULL CHECK (store_kind = 'metadata-only-provider-off'),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL,
    runtime_component TEXT NOT NULL
  ) STRICT`,
  `CREATE TABLE entry_metadata (
    entry_id TEXT PRIMARY KEY,
    display_label TEXT NOT NULL,
    group_path TEXT NOT NULL,
    entry_kind TEXT NOT NULL,
    provider_id TEXT,
    account_label TEXT,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    deleted_at_ms INTEGER
  ) STRICT`,
  `CREATE TABLE field_label_metadata (
    entry_id TEXT NOT NULL REFERENCES entry_metadata(entry_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0 AND ordinal <= 4096),
    field_label TEXT NOT NULL,
    role_hint TEXT,
    PRIMARY KEY (entry_id, ordinal),
    UNIQUE (entry_id, field_label)
  ) STRICT`,
  `CREATE INDEX entry_metadata_catalog
    ON entry_metadata (deleted_at_ms, group_path, display_label, entry_id)`,
]);
const EXPECTED_SCHEMA_SQL = new Map(SCHEMA_STATEMENTS.map(statement => {
  const name = statement.match(/^CREATE (?:TABLE|INDEX) ([A-Za-z0-9_]+)/u)?.[1];
  return [name, statement];
}));

export class CredentialBrokerStoreError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'CredentialBrokerStoreError';
    this.code = code;
    if (options.stateChanged !== undefined) this.stateChanged = options.stateChanged;
  }
}

function fail(code, message, options) {
  throw new CredentialBrokerStoreError(code, message, options);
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
    fail('unsafe_store_owner', message);
  }
}

function assertPrivateDirectory(directory) {
  const stat = lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    fail('unsafe_store_path', 'Credential-broker state path must be a real directory');
  }
  assertOwnedByCurrentUser(stat, 'Credential-broker state directory has an unsafe owner');
  if (process.platform !== 'win32' && (modeBits(stat) & 0o077) !== 0) {
    fail('unsafe_store_permissions', 'Credential-broker state directory must use mode 0700');
  }
}

function assertPrivateFile(
  file,
  observedStat = null,
  { sidecar = false } = {},
) {
  let stat = observedStat ?? lstatSync(file);
  const subject = sidecar ? 'SQLite sidecar' : 'database';
  const deadline = Date.now() + 100;
  for (;;) {
    if (!stat.isFile() || stat.isSymbolicLink()) {
      fail('unsafe_store_path', `Credential-broker ${subject} is unsafe`);
    }
    assertOwnedByCurrentUser(stat, `Credential-broker ${subject} has an unsafe owner`);
    if (process.platform !== 'win32' && (modeBits(stat) & 0o177) !== 0) {
      fail('unsafe_store_permissions', `Credential-broker ${subject} must use mode 0600`);
    }
    if (stat.nlink === 1) return;
    if (!sidecar || stat.nlink !== 0) {
      fail('unsafe_store_path', `Credential-broker ${subject} is unsafe`);
    }
    // Darwin/APFS can report nlink=0 for a regular SQLite sidecar whose
    // pathname is being unlinked between lstat and validation. Re-observe only
    // that sidecar entry: disappearance is safe, a replacement is validated
    // from scratch, and a persistent zero-link observation fails closed.
    if (Date.now() >= deadline) {
      fail('unsafe_store_path', 'Credential-broker SQLite sidecar did not settle safely');
    }
    waitForSqliteRetry(1);
    stat = lstatIfPresent(file);
    if (stat === null) return;
  }
}

function ensureStateDirectory(directory, create) {
  if (!path.isAbsolute(directory)) {
    fail('unsafe_store_path', 'Credential-broker state directory must be absolute');
  }
  if (lstatIfPresent(directory) === null) {
    if (!create) return false;
    mkdirSync(directory, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  }
  assertPrivateDirectory(directory);
  return true;
}

function sqliteSidecars(databasePath) {
  return [
    `${databasePath}-journal`,
    `${databasePath}-wal`,
    `${databasePath}-shm`,
  ];
}

function secureSqliteFiles(databasePath) {
  for (const file of [databasePath, ...sqliteSidecars(databasePath)]) {
    const stat = lstatIfPresent(file);
    if (stat === null) continue;
    assertPrivateFile(file, stat, { sidecar: file !== databasePath });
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
      fail('unsafe_store_path', 'Credential-broker database path is unsafe');
    }
    assertPrivateFile(databasePath, stat);
  }
}

function preflightDatabaseHeader(databasePath) {
  const pathStat = lstatSync(databasePath);
  const descriptor = openSync(
    databasePath,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_CLOEXEC ?? 0),
  );
  const header = Buffer.alloc(100);
  const deadline = Date.now() + 500;
  try {
    for (;;) {
      const openedStat = fstatSync(descriptor);
      if (!openedStat.isFile() || openedStat.nlink !== 1
        || openedStat.dev !== pathStat.dev || openedStat.ino !== pathStat.ino) {
        fail('unsafe_store_path', 'Credential-broker database changed during validation');
      }
      if (openedStat.size === 0) return 'empty';
      header.fill(0);
      const completeHeader = openedStat.size >= header.length
        && readSync(descriptor, header, 0, header.length, 0) === header.length
        && header.toString('binary', 0, 16) === 'SQLite format 3\u0000';
      if (completeHeader) {
        const userVersion = header.readUInt32BE(60);
        const applicationId = header.readUInt32BE(68);
        // A concurrent first initializer can have created a valid SQLite header while its
        // application-ID/schema transaction is still uncommitted. Admit only the neutral
        // (0, 0) header as a candidate; initialization classifies after BEGIN IMMEDIATE has
        // serialized writers.
        if (applicationId === 0 && userVersion === 0) return 'candidate';
        if (applicationId === CREDENTIAL_BROKER_STORE_APPLICATION_ID
          && userVersion === CREDENTIAL_BROKER_STORE_SCHEMA_VERSION) {
          return 'recognized';
        }
      }
      if (Date.now() < deadline) {
        // SQLite page one may be momentarily short or expose an intermediate header while a
        // concurrent first initializer commits. Retry only for a small bounded window.
        waitForSqliteRetry(10);
        continue;
      }
      if (!completeHeader) {
        fail('unsupported_store_schema', 'Credential-broker database header is invalid');
      }
      fail(
        'unsupported_store_schema',
        'SQLite database header is not an owned APC credential-broker store',
      );
    }
  } finally {
    header.fill(0);
    closeSync(descriptor);
  }
}

function waitForSqliteRetry(milliseconds) {
  const waitCell = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(waitCell, 0, 0, milliseconds);
}

function openDatabaseOnce(databasePath) {
  if (lstatIfPresent(databasePath) === null
    && sqliteSidecars(databasePath).some(file => lstatIfPresent(file) !== null)) {
    const reobserved = lstatIfPresent(databasePath);
    if (reobserved === null) {
      fail('unsafe_store_path', 'Credential-broker database has orphaned SQLite sidecars');
    }
    assertPrivateFile(databasePath, reobserved);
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
      const retryable = error?.code === 'ERR_SQLITE_ERROR'
        && /(?:database|schema).*(?:busy|locked)|database is locked/iu.test(error.message ?? '');
      if (!retryable || Date.now() >= deadline) throw error;
      waitForSqliteRetry(25);
    }
  }
}

function schemaObjects(database) {
  return database.prepare(`
    SELECT type, name, tbl_name, sql
      FROM sqlite_schema
     WHERE name NOT LIKE 'sqlite_%'
     ORDER BY type, name, tbl_name
  `).all();
}

function normalizedSchemaSql(sql) {
  return typeof sql === 'string' ? sql.replace(/\s+/gu, ' ').trim().replace(/;$/u, '') : null;
}

function validateExactStoreSchema(database) {
  const objects = schemaObjects(database);
  if (objects.length !== EXPECTED_SCHEMA_OBJECTS.size
    || objects.some(object => !EXPECTED_SCHEMA_OBJECTS.has(
      `${object.type}:${object.name}:${object.tbl_name}`,
    ))) {
    fail('invalid_store_schema', 'Credential-broker store schema objects are invalid');
  }
  for (const object of objects) {
    if (normalizedSchemaSql(object.sql)
      !== normalizedSchemaSql(EXPECTED_SCHEMA_SQL.get(object.name))) {
      fail('invalid_store_schema', 'Credential-broker store schema definition is invalid');
    }
  }
  for (const [table, expected] of Object.entries(EXPECTED_TABLE_COLUMNS)) {
    const tableList = database.prepare('PRAGMA table_list').all()
      .find(row => row.schema === 'main' && row.name === table && row.type === 'table');
    if (!tableList || tableList.strict !== 1 || tableList.wr !== 0) {
      fail('invalid_store_schema', 'Credential-broker store table mode is invalid');
    }
    const columns = database.prepare(`PRAGMA table_info(${table})`).all();
    if (columns.length !== expected.length || columns.some((column, index) => (
      column.name !== expected[index][0]
      || column.type !== expected[index][1]
      || column.pk !== expected[index][2]
    ))) {
      fail('invalid_store_schema', 'Credential-broker store table shape is invalid');
    }
  }
  const indexColumns = database.prepare('PRAGMA index_info(entry_metadata_catalog)')
    .all().map(row => row.name);
  if (JSON.stringify(indexColumns)
    !== JSON.stringify(['deleted_at_ms', 'group_path', 'display_label', 'entry_id'])) {
    fail('invalid_store_schema', 'Credential-broker store catalog index is invalid');
  }
  const foreignKeys = database.prepare('PRAGMA foreign_key_list(field_label_metadata)').all();
  if (foreignKeys.length !== 1
    || foreignKeys[0].table !== 'entry_metadata'
    || foreignKeys[0].from !== 'entry_id'
    || foreignKeys[0].to !== 'entry_id'
    || foreignKeys[0].on_delete !== 'CASCADE') {
    fail('invalid_store_schema', 'Credential-broker store foreign key is invalid');
  }
}

function classifyStore(database) {
  const applicationId = database.prepare('PRAGMA application_id').get().application_id;
  const userVersion = database.prepare('PRAGMA user_version').get().user_version;
  const objects = schemaObjects(database);
  if (applicationId === 0 && userVersion === 0 && objects.length === 0) return 'empty';
  if (applicationId !== CREDENTIAL_BROKER_STORE_APPLICATION_ID
    || userVersion !== CREDENTIAL_BROKER_STORE_SCHEMA_VERSION) {
    fail('unsupported_store_schema', 'SQLite database is not an owned APC credential-broker store');
  }
  validateExactStoreSchema(database);
  return 'recognized';
}

function createSchema(database, nowMs) {
  database.exec(`${SCHEMA_STATEMENTS.join(';\n')};`);
  const existing = database.prepare(`
    SELECT schema_version, installation_id, store_kind,
           created_at_ms, updated_at_ms
      FROM broker_meta
     WHERE singleton = 1
  `).get();
  let created = false;
  if (!existing) {
    const installationId = randomUUID();
    database.prepare(`
      INSERT INTO broker_meta (
        singleton, schema_version, installation_id,
        store_kind, created_at_ms, updated_at_ms
      ) VALUES (1, ?, ?, 'metadata-only-provider-off', ?, ?)
    `).run(
      CREDENTIAL_BROKER_STORE_SCHEMA_VERSION,
      installationId,
      nowMs,
      nowMs,
    );
    created = true;
  }
  database.prepare(`
    INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms, runtime_component)
    VALUES (?, ?, 'apc-reference-credential-broker')
  `).run(CREDENTIAL_BROKER_STORE_SCHEMA_VERSION, nowMs);
  database.exec(`PRAGMA application_id = ${CREDENTIAL_BROKER_STORE_APPLICATION_ID};`);
  database.exec(`PRAGMA user_version = ${CREDENTIAL_BROKER_STORE_SCHEMA_VERSION};`);
  return created;
}

function readStoreMetadata(database) {
  const applicationId = database.prepare('PRAGMA application_id').get().application_id;
  const userVersion = database.prepare('PRAGMA user_version').get().user_version;
  const meta = database.prepare(`
    SELECT schema_version, installation_id, store_kind,
           created_at_ms, updated_at_ms
      FROM broker_meta
     WHERE singleton = 1
  `).get();
  if (!meta
    || applicationId !== CREDENTIAL_BROKER_STORE_APPLICATION_ID
    || userVersion !== CREDENTIAL_BROKER_STORE_SCHEMA_VERSION
    || meta.schema_version !== CREDENTIAL_BROKER_STORE_SCHEMA_VERSION
    || meta.store_kind !== 'metadata-only-provider-off'
    || typeof meta.installation_id !== 'string'
    || !INSTALLATION_ID_PATTERN.test(meta.installation_id)
    || !Number.isSafeInteger(meta.created_at_ms) || meta.created_at_ms < 0
    || !Number.isSafeInteger(meta.updated_at_ms) || meta.updated_at_ms < meta.created_at_ms) {
    fail('invalid_store', 'Credential-broker store metadata is invalid');
  }
  const quickCheck = database.prepare('PRAGMA quick_check').get().quick_check;
  if (quickCheck !== 'ok') fail('invalid_store', 'Credential-broker store integrity check failed');
  return {
    schemaVersion: meta.schema_version,
    installationId: meta.installation_id,
    storeKind: meta.store_kind,
    createdAtMs: meta.created_at_ms,
    updatedAtMs: meta.updated_at_ms,
  };
}

function withDatabase(stateDirectory, create, callback) {
  const stateExists = ensureStateDirectory(stateDirectory, create);
  if (!stateExists) return null;
  const databasePath = path.join(stateDirectory, CREDENTIAL_BROKER_STORE_FILENAME);
  let databaseStat = lstatIfPresent(databasePath);
  if (databaseStat === null
    && sqliteSidecars(databasePath).some(file => lstatIfPresent(file) !== null)) {
    databaseStat = lstatIfPresent(databasePath);
    if (databaseStat === null) {
      fail('unsafe_store_path', 'Credential-broker database has orphaned SQLite sidecars');
    }
    assertPrivateFile(databasePath, databaseStat);
  }
  if (databaseStat === null && create) {
    createPrivateDatabaseFile(databasePath);
    databaseStat = lstatIfPresent(databasePath);
  }
  if (databaseStat === null && !create) return null;
  secureSqliteFiles(databasePath);
  const database = openDatabase(databasePath);
  try {
    const result = callback(database, databasePath);
    secureSqliteFiles(databasePath);
    return result;
  } finally {
    database.close();
    secureSqliteFiles(databasePath);
  }
}

function validateMetadataText(value, name, maxBytes = SAFE_METADATA_MAX_BYTES) {
  if (typeof value !== 'string' || value.length < 1
    || Buffer.byteLength(value, 'utf8') > maxBytes
    || /[\u0000-\u001f\u007f]/u.test(value)) {
    fail('invalid_metadata', `Credential ${name} is invalid`);
  }
  return value;
}

function labelCatalogRows(database, entryIds) {
  if (!entryIds) {
    return database.prepare(`
      SELECT e.entry_id, e.display_label, e.group_path, e.entry_kind,
             e.provider_id, e.account_label, e.revision,
             f.ordinal, f.field_label, f.role_hint
        FROM entry_metadata e
        LEFT JOIN field_label_metadata f ON f.entry_id = e.entry_id
       WHERE e.deleted_at_ms IS NULL
       ORDER BY e.group_path COLLATE BINARY,
                e.display_label COLLATE BINARY,
                e.entry_id COLLATE BINARY,
                f.ordinal,
                f.field_label COLLATE BINARY
    `).all();
  }
  const placeholders = entryIds.map(() => '?').join(', ');
  return database.prepare(`
    SELECT e.entry_id, e.display_label, e.group_path, e.entry_kind,
           e.provider_id, e.account_label, e.revision,
           f.ordinal, f.field_label, f.role_hint
      FROM entry_metadata e
      LEFT JOIN field_label_metadata f ON f.entry_id = e.entry_id
     WHERE e.deleted_at_ms IS NULL AND e.entry_id IN (${placeholders})
     ORDER BY e.group_path COLLATE BINARY,
              e.display_label COLLATE BINARY,
              e.entry_id COLLATE BINARY,
              f.ordinal,
              f.field_label COLLATE BINARY
  `).all(...entryIds);
}

function assembleCatalog(rows) {
  const entries = [];
  const byId = new Map();
  const canonicalLabelsByEntry = new Map();
  for (const row of rows) {
    if (!ENTRY_ID_PATTERN.test(row.entry_id)) {
      fail('invalid_metadata', 'Credential entry identifier is invalid');
    }
    let entry = byId.get(row.entry_id);
    if (!entry) {
      entry = {
        entryId: row.entry_id,
        displayLabel: validateMetadataText(row.display_label, 'display label'),
        groupPath: validateMetadataText(row.group_path, 'group path'),
        entryKind: validateMetadataText(row.entry_kind, 'entry kind', 128),
        providerId: row.provider_id === null
          ? null : validateMetadataText(row.provider_id, 'provider identifier', 128),
        accountLabel: row.account_label === null
          ? null : validateMetadataText(row.account_label, 'account label'),
        revision: row.revision,
        fieldLabels: [],
      };
      if (!Number.isSafeInteger(entry.revision) || entry.revision < 1) {
        fail('invalid_metadata', 'Credential metadata revision is invalid');
      }
      byId.set(row.entry_id, entry);
      canonicalLabelsByEntry.set(row.entry_id, new Set());
      entries.push(entry);
    }
    if (row.field_label === null) continue;
    const label = validateMetadataText(row.field_label, 'field label', SAFE_LABEL_MAX_BYTES);
    const canonical = label.normalize('NFC');
    const canonicalLabels = canonicalLabelsByEntry.get(row.entry_id);
    if (canonicalLabels.has(canonical)) {
      fail(
        'metadata_label_conflict',
        'Credential metadata contains canonically conflicting exact field labels',
      );
    }
    canonicalLabels.add(canonical);
    entry.fieldLabels.push({
      label,
      roleHint: row.role_hint === null
        ? null : validateMetadataText(row.role_hint, 'role hint', 128),
      ordinal: row.ordinal,
    });
  }
  return entries;
}

export function defaultCredentialBrokerStateDirectory() {
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'APC', 'credential-broker');
  }
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA
      || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'APC', 'credential-broker');
  }
  const stateHome = process.env.XDG_STATE_HOME
    || path.join(os.homedir(), '.local', 'state');
  return path.join(stateHome, 'apc', 'credential-broker');
}

export function inspectCredentialBrokerStore(stateDirectory) {
  const result = withDatabase(stateDirectory, false, database => {
    const classification = classifyStore(database);
    return classification === 'empty' ? null : readStoreMetadata(database);
  });
  return result === null ? { initialized: false } : { initialized: true, ...result };
}

export function initializeCredentialBrokerStore(
  stateDirectory,
  nowMs = Date.now(),
  { faultCut = null } = {},
) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('invalid_store_time', 'Credential-broker initialization time is invalid');
  }
  if (![null, 'throw_after_commit'].includes(faultCut)) {
    fail('invalid_store_fault_cut', 'Credential-broker store fault cut is invalid');
  }
  let commitAttempted = false;
  try {
    return withDatabase(stateDirectory, true, database => {
      database.exec('BEGIN IMMEDIATE;');
      let created;
      try {
        const classification = classifyStore(database);
        created = classification === 'empty' ? createSchema(database, nowMs) : false;
        commitAttempted = true;
        database.exec('COMMIT;');
      } catch (error) {
        try {
          database.exec('ROLLBACK;');
        } catch {
          // Preserve the original safe failure.
        }
        throw error;
      }
      if (faultCut === 'throw_after_commit') {
        fail('synthetic_store_post_commit_cut', 'Synthetic cut after credential-store commit');
      }
      database.exec('PRAGMA journal_mode = WAL;');
      validateExactStoreSchema(database);
      return { created, ...readStoreMetadata(database) };
    });
  } catch (error) {
    if (commitAttempted && error?.stateChanged !== 'unknown') {
      fail(
        'store_initialize_state_unknown',
        'Credential-broker initialization settlement requires a fresh status read',
        { stateChanged: 'unknown', cause: error },
      );
    }
    throw error;
  }
}

export function listCredentialBrokerLabels(stateDirectory, scope) {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)
    || scope.mode !== 'provider-off-metadata-only'
    || Object.keys(scope).some(key => !['mode', 'entryIds'].includes(key))
    || (scope.entryIds !== undefined && (
      !Array.isArray(scope.entryIds)
      || scope.entryIds.length < 1
      || scope.entryIds.length > 64
      || scope.entryIds.some(id => typeof id !== 'string' || !ENTRY_ID_PATTERN.test(id))
      || new Set(scope.entryIds).size !== scope.entryIds.length
    ))) {
    fail('invalid_metadata_scope', 'Credential metadata scope is invalid');
  }
  const result = withDatabase(stateDirectory, false, database => {
    if (classifyStore(database) !== 'recognized') {
      fail('setup_required', 'Credential-broker store is not initialized');
    }
    const store = readStoreMetadata(database);
    const entryIds = scope.entryIds;
    const entries = assembleCatalog(labelCatalogRows(database, entryIds));
    return {
      schema: 'apc-credential-metadata-label-catalog.v1',
      store: {
        installationId: store.installationId,
        schemaVersion: store.schemaVersion,
      },
      scope: {
        mode: 'provider-off-metadata-only',
        entryIds: entryIds ?? null,
      },
      entryCount: entries.length,
      fieldLabelCount: entries.reduce((sum, entry) => sum + entry.fieldLabels.length, 0),
      entries,
      privateValuesReturned: false,
    };
  });
  if (result === null) fail('setup_required', 'Credential-broker store is not initialized');
  return result;
}
