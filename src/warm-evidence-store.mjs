import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
} from 'node:fs';
import { link, lstat, mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { canonicalJson } from './canonical-json.mjs';

const DOMAIN = 'APC-WARM-EVIDENCE-V1\0';
const SCHEMA_VERSION = 2;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_VALIDATOR_BYTES = 1_024;
const MAX_VARY_BYTES = 4_096;
const DEFAULT_MAX_OBJECT_BYTES = 32 * 1024 * 1024;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class WarmEvidenceStoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WarmEvidenceStoreError';
    this.code = code;
  }
}

function checkedDigest(value, name) {
  if (!SHA256_HEX.test(value ?? '')) {
    throw new WarmEvidenceStoreError('warm_binding_invalid', `${name} must be a SHA-256 digest`);
  }
  return value;
}

function checkedUrl(value, name) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new WarmEvidenceStoreError('warm_binding_invalid', `${name} must be a valid URL`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    throw new WarmEvidenceStoreError('warm_binding_invalid', `${name} must be HTTPS without userinfo or a fragment`);
  }
  return parsed;
}

function checkedOrigin(value) {
  const parsed = checkedUrl(`${value}/`, 'exactOrigin');
  if (parsed.origin !== value || parsed.pathname !== '/') {
    throw new WarmEvidenceStoreError('warm_binding_invalid', 'exactOrigin must be one canonical HTTPS origin');
  }
  return parsed.origin;
}

function checkedHeader(value, name, maximumBytes = MAX_VALIDATOR_BYTES) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > maximumBytes || /[\r\n]/u.test(value)) {
    throw new WarmEvidenceStoreError('warm_response_invalid', `${name} response header is invalid`);
  }
  return value;
}

function entityTag(value) {
  if (!value) return null;
  const match = /^(W\/)?("[!#-~\u0080-\u00ff]*")$/u.exec(value);
  return match ? { weak: Boolean(match[1]), opaque: match[2] } : null;
}

function weakEntityTagEqual(left, right) {
  const first = entityTag(left);
  const second = entityTag(right);
  return Boolean(first && second && first.opaque === second.opaque);
}

function publicHeaders(value = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new WarmEvidenceStoreError('warm_response_invalid', 'response headers must be an object');
  }
  const etag = checkedHeader(value.etag, 'ETag');
  return {
    etag: entityTag(etag) ? etag : null,
    etagInvalid: Boolean(etag && !entityTag(etag)),
    lastModified: checkedHeader(value['last-modified'], 'Last-Modified'),
    cacheControl: checkedHeader(value['cache-control'], 'Cache-Control', MAX_VARY_BYTES),
    contentType: checkedHeader(value['content-type'], 'Content-Type', MAX_VARY_BYTES),
    vary: checkedHeader(value.vary, 'Vary', MAX_VARY_BYTES),
  };
}

function ensurePrivateDirectory(path) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new WarmEvidenceStoreError('warm_store_path_invalid', 'warm store path must be a real directory');
  }
  chmodSync(path, 0o700);
}

function bindingCore({ exactOrigin, requestUrl, requestVariantSha256, reuseScopeSha256 = null }) {
  const variant = checkedDigest(requestVariantSha256, 'requestVariantSha256');
  return {
    exactOrigin: checkedOrigin(exactOrigin),
    requestUrl: checkedUrl(requestUrl, 'requestUrl').href,
    requestVariantSha256: variant,
    reuseScopeSha256: checkedDigest(reuseScopeSha256 ?? variant, 'reuseScopeSha256'),
  };
}

function recordKeyFor(binding) {
  return sha256(`${DOMAIN}resource\0${canonicalJson({
    exactOrigin: binding.exactOrigin,
    requestUrl: binding.requestUrl,
    requestVariantSha256: binding.requestVariantSha256,
  })}`);
}

function validationDigest(value) {
  return sha256(`${DOMAIN}validation\0${canonicalJson(value)}`);
}

function receiptDigest(value) {
  return sha256(`${DOMAIN}receipt\0${canonicalJson(value)}`);
}

function rowPublic(row) {
  if (!row) return null;
  return {
    recordKey: row.record_key,
    exactOrigin: row.exact_origin,
    requestUrl: row.request_url,
    finalUrl: row.final_url,
    requestVariantSha256: row.request_variant_sha256,
    reuseScopeSha256: row.reuse_scope_sha256,
    objectSha256: row.object_sha256,
    objectBytes: row.object_bytes,
    etag: row.etag,
    lastModified: row.last_modified,
    cacheControl: row.cache_control,
    contentType: row.content_type,
    vary: row.vary_value,
    firstSeenGeneration: row.first_seen_generation,
    currentGeneration: row.current_generation,
    observedMs: row.observed_ms,
    lastValidatedMs: row.last_validated_ms,
    tombstoneReason: row.tombstone_reason,
  };
}

export class WarmEvidenceStore {
  constructor(root, {
    maximumObjectBytes = DEFAULT_MAX_OBJECT_BYTES,
    maximumRecordsPerScope = 16,
    maximumHistoryPerRecord = 64,
    now = () => Date.now(),
  } = {}) {
    if (!Number.isInteger(maximumObjectBytes) || maximumObjectBytes < 1
      || maximumObjectBytes > 256 * 1024 * 1024) {
      throw new WarmEvidenceStoreError('warm_store_limit_invalid', 'maximum object bytes is invalid');
    }
    if (!Number.isInteger(maximumRecordsPerScope) || maximumRecordsPerScope < 1
      || maximumRecordsPerScope > 1_024
      || !Number.isInteger(maximumHistoryPerRecord) || maximumHistoryPerRecord < 1
      || maximumHistoryPerRecord > 4_096) {
      throw new WarmEvidenceStoreError('warm_store_limit_invalid', 'warm evidence retention limit is invalid');
    }
    this.root = resolve(root);
    this.objectsRoot = join(this.root, 'objects', 'sha256');
    this.quarantineRoot = join(this.root, 'quarantine');
    this.databasePath = join(this.root, 'index.sqlite');
    this.maximumObjectBytes = maximumObjectBytes;
    this.maximumRecordsPerScope = maximumRecordsPerScope;
    this.maximumHistoryPerRecord = maximumHistoryPerRecord;
    this.now = now;
    ensurePrivateDirectory(this.root);
    ensurePrivateDirectory(join(this.root, 'objects'));
    ensurePrivateDirectory(this.objectsRoot);
    ensurePrivateDirectory(this.quarantineRoot);
    this.database = new DatabaseSync(this.databasePath, {
      timeout: 1_000,
      allowBareNamedParameters: false,
      allowUnknownNamedParameters: false,
    });
    chmodSync(this.databasePath, 0o600);
    this.database.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA trusted_schema = OFF;
    `);
    const version = this.database.prepare('PRAGMA user_version').get().user_version;
    if (version > SCHEMA_VERSION) {
      this.database.close();
      throw new WarmEvidenceStoreError('warm_store_schema_newer', 'warm store schema is newer than this compiler');
    }
    if (version === 0) {
      this.database.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE warm_origins (
          exact_origin TEXT PRIMARY KEY,
          generation INTEGER NOT NULL CHECK(generation >= 0)
        ) STRICT;
        CREATE TABLE warm_resources (
          record_key TEXT PRIMARY KEY,
          exact_origin TEXT NOT NULL REFERENCES warm_origins(exact_origin),
          request_url TEXT NOT NULL,
          final_url TEXT NOT NULL,
          request_variant_sha256 TEXT NOT NULL,
          reuse_scope_sha256 TEXT NOT NULL,
          object_sha256 TEXT NOT NULL,
          object_bytes INTEGER NOT NULL CHECK(object_bytes >= 0),
          etag TEXT,
          last_modified TEXT,
          cache_control TEXT,
          content_type TEXT,
          vary_value TEXT,
          first_seen_generation INTEGER NOT NULL,
          current_generation INTEGER NOT NULL,
          observed_ms INTEGER NOT NULL,
          last_validated_ms INTEGER NOT NULL,
          tombstone_reason TEXT,
          UNIQUE(exact_origin, request_url, request_variant_sha256)
        ) STRICT;
        CREATE TABLE warm_resource_history (
          record_key TEXT NOT NULL REFERENCES warm_resources(record_key),
          generation INTEGER NOT NULL,
          object_sha256 TEXT NOT NULL,
          final_url TEXT NOT NULL,
          observed_ms INTEGER NOT NULL,
          observation_kind TEXT NOT NULL CHECK(observation_kind IN ('body', 'not_modified')),
          PRIMARY KEY(record_key, generation)
        ) STRICT;
        CREATE INDEX warm_history_object
          ON warm_resource_history(record_key, object_sha256, generation);
        CREATE INDEX warm_resource_reuse_scope
          ON warm_resources(exact_origin, request_url, reuse_scope_sha256, last_validated_ms DESC);
        PRAGMA user_version = 2;
        COMMIT;
      `);
    }
    if (version === 1) {
      this.database.exec(`
        BEGIN IMMEDIATE;
        ALTER TABLE warm_resources ADD COLUMN reuse_scope_sha256 TEXT;
        UPDATE warm_resources
          SET reuse_scope_sha256 = request_variant_sha256
          WHERE reuse_scope_sha256 IS NULL;
        CREATE INDEX warm_resource_reuse_scope
          ON warm_resources(exact_origin, request_url, reuse_scope_sha256, last_validated_ms DESC);
        PRAGMA user_version = 2;
        COMMIT;
      `);
    }
    const quick = this.database.prepare('PRAGMA quick_check').all().map(row => Object.values(row)[0]);
    if (quick.length !== 1 || quick[0] !== 'ok') {
      this.database.close();
      throw new WarmEvidenceStoreError('warm_store_corrupt', 'warm store database failed quick_check');
    }
  }

  objectPath(digest) {
    checkedDigest(digest, 'objectSha256');
    return join(this.objectsRoot, digest.slice(0, 2), digest.slice(2));
  }

  async #writeObject(bytes, digest) {
    const target = this.objectPath(digest);
    const shard = dirname(target);
    await mkdir(shard, { recursive: true, mode: 0o700 });
    const verifyExisting = async () => {
      const stat = await lstat(target);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        throw new WarmEvidenceStoreError('warm_object_corrupt', 'existing CAS object is not a regular file');
      }
      const existing = await readFile(target);
      if (existing.length !== bytes.length || sha256(existing) !== digest) {
        throw new WarmEvidenceStoreError('warm_object_corrupt', 'existing CAS object does not match its digest');
      }
    };
    try {
      await verifyExisting();
      return;
    } catch (error) {
      if (error instanceof WarmEvidenceStoreError) {
        const quarantine = join(this.quarantineRoot, `${digest}-${randomUUID()}`);
        try {
          await rename(target, quarantine);
        } catch (renameError) {
          if (renameError?.code !== 'ENOENT') throw renameError;
        }
      } else if (error?.code !== 'ENOENT') {
        throw error;
      }
    }
    const temporary = join(shard, `.tmp-${process.pid}-${randomUUID()}`);
    const handle = await open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await link(temporary, target);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      await verifyExisting();
    } finally {
      await unlink(temporary).catch(() => {});
    }
  }

  #transaction(callback) {
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const result = callback();
      this.database.exec('COMMIT');
      return result;
    } catch (error) {
      try { this.database.exec('ROLLBACK'); } catch {}
      throw error;
    }
  }

  #nextGeneration(exactOrigin) {
    const row = this.database.prepare(
      'SELECT generation FROM warm_origins WHERE exact_origin = ?',
    ).get(exactOrigin);
    const generation = (row?.generation ?? 0) + 1;
    this.database.prepare(`
      INSERT INTO warm_origins(exact_origin, generation) VALUES (?, ?)
      ON CONFLICT(exact_origin) DO UPDATE SET generation = excluded.generation
    `).run(exactOrigin, generation);
    return generation;
  }

  #row(recordKey) {
    return this.database.prepare('SELECT * FROM warm_resources WHERE record_key = ?').get(recordKey) ?? null;
  }

  #pruneHistory(recordKey) {
    this.database.prepare(`
      DELETE FROM warm_resource_history
      WHERE record_key = ? AND generation NOT IN (
        SELECT generation FROM warm_resource_history
        WHERE record_key = ?
        ORDER BY generation DESC LIMIT ?
      )
    `).run(recordKey, recordKey, this.maximumHistoryPerRecord);
  }

  #pruneScope(binding) {
    const stale = this.database.prepare(`
      SELECT record_key FROM warm_resources
      WHERE exact_origin = ? AND request_url = ? AND reuse_scope_sha256 = ?
      ORDER BY last_validated_ms DESC, current_generation DESC
      LIMIT -1 OFFSET ?
    `).all(
      binding.exactOrigin,
      binding.requestUrl,
      binding.reuseScopeSha256,
      this.maximumRecordsPerScope,
    );
    for (const row of stale) {
      this.database.prepare('DELETE FROM warm_resource_history WHERE record_key = ?').run(row.record_key);
      this.database.prepare('DELETE FROM warm_resources WHERE record_key = ?').run(row.record_key);
    }
  }

  #tombstoneNoStore(binding) {
    return this.#transaction(() => {
      const matching = this.database.prepare(`
        SELECT record_key FROM warm_resources
        WHERE exact_origin = ? AND request_url = ? AND reuse_scope_sha256 = ?
      `).all(binding.exactOrigin, binding.requestUrl, binding.reuseScopeSha256);
      if (matching.length === 0) return 0;

      // One generation fences every already-issued conditional validation for
      // this resource/scope.  Do not delete CAS objects here: another scope or
      // an in-flight writer can still own the same content-addressed bytes.
      const generation = this.#nextGeneration(binding.exactOrigin);
      const observedMs = this.now();
      this.database.prepare(`
        UPDATE warm_resources
        SET current_generation = ?, last_validated_ms = ?, etag = NULL,
            last_modified = NULL, tombstone_reason = 'response_no_store'
        WHERE exact_origin = ? AND request_url = ? AND reuse_scope_sha256 = ?
      `).run(
        generation, observedMs,
        binding.exactOrigin, binding.requestUrl, binding.reuseScopeSha256,
      );
      return matching.length;
    });
  }

  async observeResponse({
    exactOrigin,
    requestUrl,
    finalUrl,
    requestVariantSha256,
    reuseScopeSha256 = null,
    status,
    headers,
    body,
  } = {}) {
    const binding = bindingCore({
      exactOrigin, requestUrl, requestVariantSha256, reuseScopeSha256,
    });
    const final = checkedUrl(finalUrl, 'finalUrl').href;
    const responseHeaders = publicHeaders(headers);
    if (status !== 200 || !Buffer.isBuffer(body)) {
      throw new WarmEvidenceStoreError('warm_response_invalid', 'warm evidence admits only a complete HTTP 200 body');
    }
    if (body.length > this.maximumObjectBytes) {
      throw new WarmEvidenceStoreError('warm_object_too_large', 'response exceeds the warm object byte limit');
    }
    if (/(?:^|,)\s*no-store\s*(?:,|$)/iu.test(responseHeaders.cacheControl ?? '')) {
      this.#tombstoneNoStore(binding);
      return {
        schema: 'apc-warm-evidence-observation.v1',
        stored: false,
        reasonCode: 'response_no_store',
        authority: false,
        dispatchAuthority: false,
      };
    }
    if ((responseHeaders.vary ?? '').split(',').map(value => value.trim()).includes('*')) {
      return {
        schema: 'apc-warm-evidence-observation.v1',
        stored: false,
        reasonCode: 'response_vary_star',
        authority: false,
        dispatchAuthority: false,
      };
    }
    const objectSha256 = sha256(body);
    await this.#writeObject(body, objectSha256);
    const recordKey = recordKeyFor(binding);
    const observedMs = this.now();
    const result = this.#transaction(() => {
      const previous = this.#row(recordKey);
      if (previous && previous.reuse_scope_sha256 !== binding.reuseScopeSha256) {
        throw new WarmEvidenceStoreError(
          'warm_reuse_scope_conflict',
          'exact request variant is already bound to another reuse scope',
        );
      }
      const historical = previous && previous.object_sha256 !== objectSha256
        ? this.database.prepare(`
            SELECT generation FROM warm_resource_history
            WHERE record_key = ? AND object_sha256 = ?
            ORDER BY generation DESC LIMIT 1
          `).get(recordKey, objectSha256) : null;
      const generation = this.#nextGeneration(binding.exactOrigin);
      const firstSeenGeneration = previous?.first_seen_generation ?? generation;
      this.database.prepare(`
        INSERT INTO warm_resources(
          record_key, exact_origin, request_url, final_url, request_variant_sha256, reuse_scope_sha256,
          object_sha256, object_bytes, etag, last_modified, cache_control,
          content_type, vary_value, first_seen_generation, current_generation,
          observed_ms, last_validated_ms, tombstone_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
        ON CONFLICT(record_key) DO UPDATE SET
          reuse_scope_sha256 = excluded.reuse_scope_sha256,
          final_url = excluded.final_url,
          object_sha256 = excluded.object_sha256,
          object_bytes = excluded.object_bytes,
          etag = excluded.etag,
          last_modified = excluded.last_modified,
          cache_control = excluded.cache_control,
          content_type = excluded.content_type,
          vary_value = excluded.vary_value,
          current_generation = excluded.current_generation,
          observed_ms = excluded.observed_ms,
          last_validated_ms = excluded.last_validated_ms,
          tombstone_reason = NULL
      `).run(
        recordKey, binding.exactOrigin, binding.requestUrl, final,
        binding.requestVariantSha256, binding.reuseScopeSha256, objectSha256, body.length,
        responseHeaders.etag, responseHeaders.lastModified, responseHeaders.cacheControl,
        responseHeaders.contentType, responseHeaders.vary, firstSeenGeneration,
        generation, observedMs, observedMs,
      );
      this.database.prepare(`
        INSERT INTO warm_resource_history(
          record_key, generation, object_sha256, final_url, observed_ms, observation_kind
        ) VALUES (?, ?, ?, ?, ?, 'body')
      `).run(recordKey, generation, objectSha256, final, observedMs);
      this.#pruneHistory(recordKey);
      this.#pruneScope(binding);
      return {
        previousObjectSha256: previous?.object_sha256 ?? null,
        currentGeneration: generation,
        deploymentRollbackObserved: Boolean(historical),
        historicalGeneration: historical?.generation ?? null,
      };
    });
    const core = {
      schema: 'apc-warm-evidence-observation.v1',
      stored: true,
      recordKey,
      exactOrigin: binding.exactOrigin,
      requestUrl: binding.requestUrl,
      finalUrl: final,
      requestVariantSha256: binding.requestVariantSha256,
      reuseScopeSha256: binding.reuseScopeSha256,
      objectSha256,
      objectBytes: body.length,
      ...result,
      planningReuseEligible: result.previousObjectSha256 === null
        || (result.previousObjectSha256 === objectSha256 && !result.deploymentRollbackObserved),
      authority: false,
      dispatchAuthority: false,
    };
    return { ...core, receiptSha256: receiptDigest(core) };
  }

  async #verifiedObject(row) {
    let bytes;
    try {
      const path = this.objectPath(row.object_sha256);
      const stat = await lstat(path);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        this.tombstone(row.record_key, 'object_corrupt');
        throw new WarmEvidenceStoreError('warm_object_corrupt', 'CAS object is not a regular file');
      }
      bytes = await readFile(path);
    } catch (error) {
      if (error?.code === 'ENOENT') {
        this.tombstone(row.record_key, 'object_missing');
        throw new WarmEvidenceStoreError('warm_object_missing', 'CAS object is missing');
      }
      throw error;
    }
    if (bytes.length !== row.object_bytes || sha256(bytes) !== row.object_sha256) {
      this.tombstone(row.record_key, 'object_corrupt');
      throw new WarmEvidenceStoreError('warm_object_corrupt', 'CAS object failed size or digest verification');
    }
    return bytes;
  }

  async prepareConditional(bindingInput, { allowRebind = false } = {}) {
    const binding = bindingCore(bindingInput);
    const targetRecordKey = recordKeyFor(binding);
    let row = this.#row(targetRecordKey);
    if (row && row.reuse_scope_sha256 !== binding.reuseScopeSha256) {
      throw new WarmEvidenceStoreError(
        'warm_reuse_scope_conflict',
        'exact request variant is already bound to another reuse scope',
      );
    }
    if ((!row || row.tombstone_reason) && allowRebind) {
      row = this.database.prepare(`
        SELECT * FROM warm_resources
        WHERE exact_origin = ? AND request_url = ? AND reuse_scope_sha256 = ?
          AND tombstone_reason IS NULL
        ORDER BY last_validated_ms DESC, current_generation DESC
        LIMIT 1
      `).get(binding.exactOrigin, binding.requestUrl, binding.reuseScopeSha256) ?? null;
    }
    if (!row || row.tombstone_reason || (!row.etag && !row.last_modified)) return null;
    await this.#verifiedObject(row);
    const core = {
      schema: 'apc-warm-conditional-validation.v2',
      sourceRecordKey: row.record_key,
      targetRecordKey,
      exactOrigin: row.exact_origin,
      requestUrl: row.request_url,
      finalUrl: row.final_url,
      sourceRequestVariantSha256: row.request_variant_sha256,
      requestVariantSha256: binding.requestVariantSha256,
      reuseScopeSha256: binding.reuseScopeSha256,
      sessionRebind: row.request_variant_sha256 !== binding.requestVariantSha256,
      objectSha256: row.object_sha256,
      objectBytes: row.object_bytes,
      etag: row.etag,
      lastModified: row.etag ? null : row.last_modified,
      vary: row.vary_value,
      expectedGeneration: row.current_generation,
      authority: false,
      dispatchAuthority: false,
    };
    return { ...core, validationSha256: validationDigest(core) };
  }

  async admitNotModified(validation, response) {
    if (!validation || validation.schema !== 'apc-warm-conditional-validation.v2') {
      throw new WarmEvidenceStoreError('warm_validation_invalid', 'conditional validation artifact is invalid');
    }
    const { validationSha256: claimedDigest, ...core } = validation;
    if (validationDigest(core) !== claimedDigest
      || !SHA256_HEX.test(validation.sourceRecordKey ?? '')
      || !SHA256_HEX.test(validation.targetRecordKey ?? '')
      || !SHA256_HEX.test(validation.requestVariantSha256 ?? '')
      || !SHA256_HEX.test(validation.reuseScopeSha256 ?? '')) {
      throw new WarmEvidenceStoreError('warm_validation_invalid', 'conditional validation digest is invalid');
    }
    if (!response || response.status !== 304 || checkedUrl(response.finalUrl, 'response.finalUrl').href !== validation.finalUrl) {
      throw new WarmEvidenceStoreError('warm_not_modified_invalid', 'response is not an exact bound 304');
    }
    const responseHeaders = publicHeaders(response.headers);
    if (responseHeaders.etagInvalid
      || (responseHeaders.etag && !weakEntityTagEqual(responseHeaders.etag, validation.etag))
      || (responseHeaders.lastModified && validation.lastModified
        && responseHeaders.lastModified !== validation.lastModified)) {
      throw new WarmEvidenceStoreError('warm_not_modified_conflict', '304 metadata conflicts with the stored representation');
    }
    if (/(?:^|,)\s*no-store\s*(?:,|$)/iu.test(responseHeaders.cacheControl ?? '')
      || (responseHeaders.vary ?? '').split(',').map(value => value.trim()).includes('*')) {
      this.tombstone(validation.sourceRecordKey, 'not_modified_storage_forbidden');
      throw new WarmEvidenceStoreError(
        'warm_not_modified_storage_forbidden',
        '304 metadata no longer permits stored representation reuse',
      );
    }
    const row = this.#row(validation.sourceRecordKey);
    if (!row || row.tombstone_reason
      || row.current_generation !== validation.expectedGeneration
      || row.exact_origin !== validation.exactOrigin
      || row.request_url !== validation.requestUrl
      || row.final_url !== validation.finalUrl
      || row.request_variant_sha256 !== validation.sourceRequestVariantSha256
      || row.reuse_scope_sha256 !== validation.reuseScopeSha256
      || row.object_sha256 !== validation.objectSha256
      || row.object_bytes !== validation.objectBytes
      || row.etag !== validation.etag
      || (validation.etag === null && row.last_modified !== validation.lastModified)
      || row.vary_value !== validation.vary) {
      throw new WarmEvidenceStoreError('warm_validation_stale', 'conditional validation no longer matches the active record');
    }
    const body = await this.#verifiedObject(row);
    const validatedMs = this.now();
    const generation = this.#transaction(() => {
      const current = this.#row(validation.sourceRecordKey);
      if (!current || current.current_generation !== validation.expectedGeneration
        || current.object_sha256 !== validation.objectSha256 || current.tombstone_reason) {
        throw new WarmEvidenceStoreError('warm_validation_stale', 'conditional validation changed before admission');
      }
      const next = this.#nextGeneration(validation.exactOrigin);
      const etag = responseHeaders.etag ?? current.etag;
      const lastModified = responseHeaders.lastModified ?? current.last_modified;
      const cacheControl = responseHeaders.cacheControl ?? current.cache_control;
      const contentType = responseHeaders.contentType ?? current.content_type;
      const vary = responseHeaders.vary ?? current.vary_value;
      if (validation.sessionRebind) {
        const existingTarget = this.#row(validation.targetRecordKey);
        if (existingTarget && (existingTarget.exact_origin !== validation.exactOrigin
          || existingTarget.request_url !== validation.requestUrl
          || existingTarget.request_variant_sha256 !== validation.requestVariantSha256
          || existingTarget.reuse_scope_sha256 !== validation.reuseScopeSha256)) {
          throw new WarmEvidenceStoreError('warm_reuse_scope_conflict', 'session rebind target conflicts with an existing record');
        }
        this.database.prepare(`
          INSERT INTO warm_resources(
            record_key, exact_origin, request_url, final_url, request_variant_sha256,
            reuse_scope_sha256, object_sha256, object_bytes, etag, last_modified,
            cache_control, content_type, vary_value, first_seen_generation,
            current_generation, observed_ms, last_validated_ms, tombstone_reason
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
          ON CONFLICT(record_key) DO UPDATE SET
            final_url = excluded.final_url,
            reuse_scope_sha256 = excluded.reuse_scope_sha256,
            object_sha256 = excluded.object_sha256,
            object_bytes = excluded.object_bytes,
            etag = excluded.etag,
            last_modified = excluded.last_modified,
            cache_control = excluded.cache_control,
            content_type = excluded.content_type,
            vary_value = excluded.vary_value,
            current_generation = excluded.current_generation,
            observed_ms = excluded.observed_ms,
            last_validated_ms = excluded.last_validated_ms,
            tombstone_reason = NULL
        `).run(
          validation.targetRecordKey, validation.exactOrigin, validation.requestUrl,
          validation.finalUrl, validation.requestVariantSha256, validation.reuseScopeSha256,
          validation.objectSha256, validation.objectBytes, etag, lastModified,
          cacheControl, contentType, vary, existingTarget?.first_seen_generation ?? next,
          next, validatedMs, validatedMs,
        );
      } else {
        this.database.prepare(`
          UPDATE warm_resources
          SET current_generation = ?, last_validated_ms = ?, etag = ?,
              last_modified = ?, cache_control = ?, content_type = ?, vary_value = ?
          WHERE record_key = ?
        `).run(
          next, validatedMs, etag, lastModified, cacheControl, contentType, vary,
          validation.sourceRecordKey,
        );
      }
      this.database.prepare(`
        INSERT INTO warm_resource_history(
          record_key, generation, object_sha256, final_url, observed_ms, observation_kind
        ) VALUES (?, ?, ?, ?, ?, 'not_modified')
      `).run(validation.targetRecordKey, next, validation.objectSha256, validation.finalUrl, validatedMs);
      this.#pruneHistory(validation.targetRecordKey);
      this.#pruneScope({
        exactOrigin: validation.exactOrigin,
        requestUrl: validation.requestUrl,
        reuseScopeSha256: validation.reuseScopeSha256,
      });
      return next;
    });
    const receipt = {
      schema: 'apc-warm-not-modified-receipt.v2',
      sourceRecordKey: validation.sourceRecordKey,
      recordKey: validation.targetRecordKey,
      exactOrigin: validation.exactOrigin,
      requestUrl: validation.requestUrl,
      finalUrl: validation.finalUrl,
      requestVariantSha256: validation.requestVariantSha256,
      sourceRequestVariantSha256: validation.sourceRequestVariantSha256,
      reuseScopeSha256: validation.reuseScopeSha256,
      sessionRebind: validation.sessionRebind,
      objectSha256: validation.objectSha256,
      objectBytes: validation.objectBytes,
      priorGeneration: validation.expectedGeneration,
      currentGeneration: generation,
      responseStatus: 304,
      locallyVerified: true,
      responseBodyBytes: 0,
      authority: false,
      dispatchAuthority: false,
    };
    return { body, receipt: { ...receipt, receiptSha256: receiptDigest(receipt) } };
  }

  tombstone(recordKey, reason) {
    checkedDigest(recordKey, 'recordKey');
    if (typeof reason !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/u.test(reason)) {
      throw new WarmEvidenceStoreError('warm_tombstone_invalid', 'tombstone reason is invalid');
    }
    this.database.prepare('UPDATE warm_resources SET tombstone_reason = ? WHERE record_key = ?')
      .run(reason, recordKey);
  }

  current(bindingInput) {
    const binding = bindingCore(bindingInput);
    const row = this.#row(recordKeyFor(binding));
    return row?.reuse_scope_sha256 === binding.reuseScopeSha256 ? rowPublic(row) : null;
  }

  async readVerified(bindingInput) {
    const binding = bindingCore(bindingInput);
    const row = this.#row(recordKeyFor(binding));
    if (!row || row.tombstone_reason || row.reuse_scope_sha256 !== binding.reuseScopeSha256) return null;
    return this.#verifiedObject(row);
  }

  integrity({ full = false } = {}) {
    const pragma = full ? 'PRAGMA integrity_check' : 'PRAGMA quick_check';
    const messages = this.database.prepare(pragma).all().map(row => Object.values(row)[0]);
    const rows = this.database.prepare(`
      SELECT object_sha256, object_bytes FROM warm_resources WHERE tombstone_reason IS NULL
    `).all();
    const objectFailures = [];
    for (const row of rows) {
      try {
        const path = this.objectPath(row.object_sha256);
        const stat = lstatSync(path);
        if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('not a regular file');
        const bytes = readFileSync(path);
        if (bytes.length !== row.object_bytes || sha256(bytes) !== row.object_sha256) {
          objectFailures.push(row.object_sha256);
        }
      } catch {
        objectFailures.push(row.object_sha256);
      }
    }
    return {
      schema: 'apc-warm-store-integrity.v1',
      databaseOk: messages.length === 1 && messages[0] === 'ok',
      databaseMessages: messages,
      checkedObjects: rows.length,
      objectFailures: [...new Set(objectFailures)].sort(),
      status: messages.length === 1 && messages[0] === 'ok' && objectFailures.length === 0
        ? 'passed' : 'failed',
    };
  }

  close() {
    this.database.close();
  }
}
