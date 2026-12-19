// Session-local procedure data. A digest detects damage; it is never authority
// to release credentials. Only the owner calls the counter writer.
import fs from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { createHash, createHmac, randomUUID, randomBytes } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { flowCapabilityKey } from './browser-kernel-capability-cache.mjs';
import { RECIPE_SHAPE_MIN_VERSION, RECIPE_LIMITS, recipeDigest, recipeReplayableBeforeStop, validateRecipe } from './apc-recipe.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { recipeStartMatches } from './apc-recipe-replay.mjs';
import { commandMayContainBrokerRef } from './apc-broker-blind-fill-guard.mjs';
import { blockedTeacherSteps, makeWarmEvidence, matchesWarmClaim, readWarmEvidence, releaseWarmClaim, takeWarmClaim, warmDirectories, warmProfileKey, warmSeal, warmSidecars, writeWarmEvidence } from './apc-warm-route-store.mjs';

export const MAX_AUTOMATIC_RECORDINGS = 64;
const validEnvelope = record => Object.keys(record).every(key => ['recipe', 'sealedAt', 'automatic'].includes(key))
  && (!Object.hasOwn(record, 'automatic') || record.automatic === true);
const ID = /^recipe-[a-f0-9]{24}$/u;
const ENTRY_KEY_DIRECTORY = /^[a-f0-9]{64}$/u;
const TRANSIENT_KEY_ERRORS = new Set(['EMFILE', 'ENFILE', 'EAGAIN', 'EBUSY', 'EIO', 'EINTR']);
const KEY_CLAIM_MAX_AGE_MS = 30_000;
const sameFile = (left, right) => ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs'].every(key => left[key] === right[key]);
const COUNTERS = ['completed', 'completedWithAgentSteps', 'handback', 'abandoned', 'barrier', 'gap'];
const emptyCounters = () => Object.fromEntries(COUNTERS.map(key => [key, 0]));
const publicCounters = counters => Object.fromEntries(COUNTERS.filter(key => !['gap', 'completedWithAgentSteps'].includes(key) || counters[key] > 0).map(key => [key, counters[key]]));
const SAFETY_REASONS = new Set(['page_replaced', 'unexpected_write',
  'page_wrote_before_input', 'write_unobservable', 'unexpected_window']);
const validCounterRaw = raw => raw !== null && typeof raw === 'object' && !Array.isArray(raw)
  && COUNTERS.every(key => raw[key] === undefined || Number.isSafeInteger(raw[key]) && raw[key] >= 0)
  && (raw.handbacksSinceCompletion === undefined || raw.handbacksSinceCompletion === null
    || Number.isSafeInteger(raw.handbacksSinceCompletion) && raw.handbacksSinceCompletion >= 0)
  && (raw.lastCompletedAt === undefined || raw.lastCompletedAt === null
    || Number.isSafeInteger(raw.lastCompletedAt) && raw.lastCompletedAt >= 0)
  && (raw.safetyLock === undefined || raw.safetyLock === null || SAFETY_REASONS.has(raw.safetyLock));
// For already validated sidecars only. A streak without an ordering mark
// cannot supersede the aggregate handbacks, including in the passive UI.
const orderedCounters = raw => raw?.deterministic !== false && Number.isSafeInteger(raw?.handbacksSinceCompletion)
  && (raw.lastCompletedAt === null || Number.isSafeInteger(raw.lastCompletedAt));
const RECIPE_OPS = new Set(['find', 'navigate', 'back', 'forward', 'clickPhrase', 'fill', 'check', 'search', 'refine',
  'scroll', 'hover', 'waitFor', 'dismiss', 'dismissConsent', 'submit', 'press', 'describe', 'read', 'extract']);
// Instances reached through relative paths or directory aliases share one
// mutation queue. Resolve the existing ancestor without creating an empty store.
const storeMutations = new Map();
function canonicalDirectory(location) {
  let ancestor = path.resolve(location);
  const suffix = [];
  for (;;) {
    try { return path.join(realpathSync.native(ancestor), ...suffix); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const parent = path.dirname(ancestor);
      if (parent === ancestor) throw error;
      suffix.unshift(path.basename(ancestor)); ancestor = parent;
    }
  }
}

// Diagnostics refine a refusal already established by I1. This helper never
// admits a recipe, replaces validation, or grants a stored record authority.
export function recipeRefusalReason(recipe, valid = validateRecipe(recipe)) {
  if (valid.ok) return null;
  if (valid.reason !== 'schema') return valid.reason;
  const steps = Array.isArray(recipe?.steps) ? recipe.steps : [];
  if (steps.length > RECIPE_LIMITS.steps) return 'step_limit_exceeded';
  if (steps.some(step => [step?.op, step?.template?.op, step?.template?.then?.op]
    .some(op => typeof op === 'string' && !RECIPE_OPS.has(op)))) return 'forbidden_op';
  const slotNames = Array.isArray(recipe?.slots) ? recipe.slots.map(slot => slot?.name) : [];
  if (commandMayContainBrokerRef(steps) || commandMayContainBrokerRef(slotNames)) return 'broker_ref';
  return valid.reason;
}

// Flow keys contain path-shape colons. Hashing their exact bytes preserves
// grouping while making every directory portable and bounded in length.
// The warm cache accepts fewer origins than recipes: preserve its semantics
// there and use a namespaced origin/path key for other valid HTTP(S) origins.
export function recipeStoreDirectoryName(origin, pathShape) {
  let key;
  try { key = flowCapabilityKey(origin, pathShape); }
  catch {
    const url = new URL(origin);
    if (url.origin !== origin || !['http:', 'https:'].includes(url.protocol)) throw new TypeError('invalid recipe origin');
    key = `recipe-origin-path-v1\0${origin}\0${pathShape}`;
  }
  return createHash('sha256').update(key).digest('hex');
}

async function atomicJson(directory, filename, value, exclusive = false) {
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = path.join(directory, `.${filename}.${randomUUID()}.tmp`);
  try {
    // Mode bits are best-effort on filesystems without POSIX permissions.
    await fs.writeFile(temporary, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
    const destination = path.join(directory, filename);
    if (!exclusive) await fs.rename(temporary, destination);
    else await withFileLock(path.join(directory, `.${filename}.install`), async () => {
      try { await fs.lstat(destination); throw Object.assign(new Error('exists'), { code: 'EEXIST' }); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      await fs.rename(temporary, destination);
    });
  } finally {
    await fs.rm(temporary, { force: true }).catch(() => {});
  }
}

async function reclaimAbandonedKeyClaim(claimFile, depth = 0) {
  try {
    const info = await fs.lstat(claimFile);
    if (!info.isFile() || info.size > 1024) return false;
    let record;
    try { record = JSON.parse(await fs.readFile(claimFile, 'utf8')); }
    catch (error) { if (!(error instanceof SyntaxError)) throw error; }
    if (Number.isSafeInteger(record?.pid) && record.pid > 0) {
      // Age never overrides a live holder, including an uncertain permission
      // failure. Signal zero probes existence without delivering a signal.
      try { process.kill(record.pid, 0); return false; }
      catch (error) { if (error.code !== 'ESRCH') return false; }
    } else {
      // Empty claims from the previous writer, or a crash before metadata was
      // written, have no pid. Give those claims the full publication grace.
      const createdAt = Number.isSafeInteger(record?.createdAt) ? record.createdAt : 0;
      if (Date.now() - Math.max(info.mtimeMs, createdAt) <= KEY_CLAIM_MAX_AGE_MS) return false;
    }
    // Serialize removal of this exact stale generation. A plain stat/unlink
    // pair lets two recoverers inspect the old file and the second then unlink
    // the first publisher's new live claim. The recovery claim is itself
    // recoverable after a crash, with a bounded chain of distinct identities.
    if (depth >= 16) return false;
    const generation = createHash('sha256').update(JSON.stringify([path.basename(claimFile),
      info.dev, info.ino, info.size, info.mtimeMs, info.ctimeMs])).digest('hex');
    const recoveryFile = path.join(path.dirname(claimFile), `.shape-key.recovery-${generation}.lock`);
    let recovery;
    try { recovery = await fs.open(recoveryFile, 'wx', 0o600); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      await reclaimAbandonedKeyClaim(recoveryFile, depth + 1);
      return false;
    }
    let recoveryIdentity;
    try {
      recoveryIdentity = await recovery.stat();
      await recovery.writeFile(JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
      recoveryIdentity = await recovery.stat();
      // Another contender may already have replaced the inspected claim.
      if (!sameFile(info, await fs.lstat(claimFile))) return false;
      await fs.rm(claimFile, { force: true });
      return true;
    } finally {
      try { await recovery.close(); }
      finally { await releaseKeyClaim(recoveryFile, recoveryIdentity); }
    }
  } catch (error) {
    if (error.code === 'ENOENT') return true;
    throw error;
  }
}

async function releaseKeyClaim(claimFile, identity) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      if (!identity || !sameFile(identity, await fs.lstat(claimFile))) return;
      await fs.rm(claimFile, { force: true });
      return;
    } catch (error) {
      if (error.code === 'ENOENT' || attempt === 2) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
  }
}

// A short-lived publication lock can be recovered when its writer has died.
// This never inspects or reclaims a route's in-flight input claim.
async function withFileLock(lock, fn) {
  let handle;
  for (let attempt = 0; attempt < 25; attempt++) {
    try { handle = await fs.open(lock, 'wx', 0o600); break; }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (!await reclaimAbandonedKeyClaim(lock)) await new Promise(resolve => setTimeout(resolve, 10));
    }
  }
  if (!handle) throw Object.assign(new Error('store_busy'), { code: 'EBUSY' });
  let identity;
  try {
    await handle.writeFile(JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
    identity = await handle.stat();
    return await fn();
  } finally {
    await handle.close();
    await releaseKeyClaim(lock, identity);
  }
}

// (`guard`, KNOWLEDGE32: called before a mutation or the key's first write; it throws to refuse. Absent, nothing changes.)
export function createRecipeStore({ sessionScopeRoot, shapeKey: injectedKey, guard = null, warmProfileRoot = sessionScopeRoot, forgetGeneration = null } = {}) {
  if (typeof sessionScopeRoot !== 'string' || !sessionScopeRoot) throw new TypeError('sessionScopeRoot required');
  const directory = path.join(sessionScopeRoot, 'procedure-store');
  if (injectedKey !== undefined && (!Buffer.isBuffer(injectedKey) || injectedKey.length !== 32)) throw new TypeError('shape_key');
  const initialKey = injectedKey === undefined ? null : Buffer.from(injectedKey);
  // (KNOWLEDGE32: every write of this store, wherever it enters, asks the guard for its target directory first.)
  const atomicJsonGuarded = (target, filename, value, exclusive) => { guard?.(target); return atomicJson(target, filename, value, exclusive); };
  const keyFile = path.join(directory, 'shape-key');
  const generationFile = path.join(directory, 'generation.json');
  const validated = new Map();
  let mutations, mutationContext, savesByOrigin, marksById, badRecords;
  const mutationState = () => {
    guard?.read?.();
    if (!mutations) {
      // Construction, including an off-mode owner, does no store IO. Resolve
      // the canonical queue only when the first actual store operation begins.
      const canonical = canonicalDirectory(directory);
      if (!storeMutations.has(canonical)) storeMutations.set(canonical, {
        pending: Promise.resolve(), context: new AsyncLocalStorage(), savesByOrigin: new Map(),
        marksById: new Map(), badRecords: new Map(),
      });
      mutations = storeMutations.get(canonical);
      ({ context: mutationContext, savesByOrigin, marksById, badRecords } = mutations);
    }
    return mutations;
  };
  let startIndex = null;
  const serialize = work => {
    mutationState();
    const run = () => { guard?.(); return mutationContext.run(true, work); };
    const result = mutations.pending.then(run, run);
    mutations.pending = result.catch(() => {});
    return result;
  };
  const mutate = work => mutationState().context.getStore() ? work() : serialize(work);
  const trackMark = (id, work) => {
    if (!marksById.has(id)) marksById.set(id, new Set());
    const marks = marksById.get(id);
    marks.add(work);
    const clear = () => { marks.delete(work); if (!marks.size) marksById.delete(id); };
    work.then(clear, clear);
    return work;
  };
  async function bumpGeneration() {
    startIndex = null;
    // Atomic replacement changes inode even when two writes share a clock tick.
    await atomicJsonGuarded(directory, 'generation.json', { schema: 'apc-recipe-generation.v1', generation: randomUUID() });
  }
  async function generationStamp() {
    try {
      const info = await fs.lstat(generationFile);
      if (!info.isFile()) throw new Error('store_generation');
      return ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs'].map(key => info[key]).join(':');
    } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  }
  const entries = async location => {
    try { return await fs.readdir(location, { withFileTypes: true }); }
    catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  };
  async function quarantine(location, inspected) {
    return mutate(async () => {
      validated.delete(location);
      // A rebuild can inspect damage while a save is queued. Moving a pathname
      // later must not quarantine the valid generation that save published.
      if (!inspected) return;
      try {
        if (!sameFile(inspected, await fs.lstat(location))) return;
        guard?.(path.dirname(location));
        await fs.rename(location, path.join(path.dirname(location), `${path.basename(location)}.quarantine-${randomUUID()}`));
      } catch { return; } // Individual damaged records never disable other offers.
      badRecords.delete(location);
      await bumpGeneration();
    });
  }
  const recipeTrees = async () => (await entries(directory)).filter(entry => entry.isDirectory()
    && ENTRY_KEY_DIRECTORY.test(entry.name));
  async function quarantineRecipeTrees(trees) {
    return mutate(async () => { for (const entry of trees) {
      const location = path.join(directory, entry.name);
      validated.delete(location);
      // A key fault must not rebind records. Unlike damaged individual
      // records, failure to move a whole active tree is not ignorable.
      guard?.(directory);
      await fs.rename(location, path.join(directory, `${entry.name}.quarantine-${randomUUID()}`));
      await bumpGeneration();
    } });
  }
  async function quarantineMalformedKey() {
    // Preserve a malformed file, link, or directory exactly as found. The
    // owner-only store directory makes this a bounded, private rename.
    return mutate(async () => {
      guard?.(directory);
      await fs.rename(keyFile, path.join(directory, `shape-key.quarantine-${randomUUID()}`));
      await bumpGeneration();
    });
  }
  // This is private owner state, not recipe data. A missing or malformed key
  // cannot rebind an active recipe tree. Once those trees are quarantined, a
  // later call may initialize an empty store with a fresh key.
  async function shapeKey(create = true) {
    mutationState();
    let info;
    try {
      info = await fs.lstat(keyFile);
    } catch (error) {
      // A key read can fail transiently under descriptor or filesystem
      // pressure. Refuse this call without touching durable recipe state.
      if (TRANSIENT_KEY_ERRORS.has(error.code)) throw error;
      if (error.code !== 'ENOENT') throw error;
      const trees = await recipeTrees();
      // An initial ENOENT can precede another instance's first publication
      // and save. Do not quarantine that valid tree using the stale result.
      if (trees.length) {
        try {
          await fs.lstat(keyFile);
          return shapeKey(false);
        } catch (recheck) {
          if (TRANSIENT_KEY_ERRORS.has(recheck.code) || recheck.code !== 'ENOENT') throw recheck;
        }
        await quarantineRecipeTrees(trees);
        throw new Error('shape_key');
      }
      if (!create) return null;
      guard?.(directory);
      await fs.mkdir(directory, { recursive: true, mode: 0o700 });
      // Serialize first publication across instances without requiring hard
      // links. A contending reader waits for complete bytes, never a partial
      // final key. A crashed publisher's claim can be recovered independently
      // of the recipe trees, which still cannot be rebound to a new key.
      const claimFile = path.join(directory, '.shape-key.lock');
      let claim;
      for (let attempt = 0; !claim; attempt++) {
        try { claim = await fs.open(claimFile, 'wx', 0o600); }
        catch (claimError) {
          if (claimError.code !== 'EEXIST') throw claimError;
          try { await fs.lstat(keyFile); return shapeKey(false); }
          catch (recheck) { if (recheck.code !== 'ENOENT') throw recheck; }
          if (await reclaimAbandonedKeyClaim(claimFile)) continue;
          if (attempt >= 99) throw Object.assign(new Error('shape_key_busy'), { code: 'EBUSY' });
          await new Promise(resolve => setTimeout(resolve, 10));
        }
      }
      const temporary = path.join(directory, `.shape-key.${randomUUID()}.tmp`);
      let claimIdentity;
      try {
        claimIdentity = await claim.stat();
        await claim.writeFile(JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
        claimIdentity = await claim.stat();
        // Another publisher may have completed before this claim was won.
        try { await fs.lstat(keyFile); return shapeKey(false); }
        catch (recheck) { if (recheck.code !== 'ENOENT') throw recheck; }
        await fs.writeFile(temporary, initialKey ?? randomBytes(32), { flag: 'wx', mode: 0o600 });
        if (!sameFile(claimIdentity, await fs.lstat(claimFile))) throw Object.assign(new Error('shape_key_busy'), { code: 'EBUSY' });
        await fs.rename(temporary, keyFile);
      } finally {
        await fs.rm(temporary, { force: true }).catch(() => {});
        try { await claim.close(); }
        finally { await releaseKeyClaim(claimFile, claimIdentity); }
      }
      return shapeKey(false);
    }

    if (!info.isFile() || info.size !== 32) {
      await quarantineRecipeTrees(await recipeTrees());
      // Move the malformed private key only after the active trees are safe.
      // The next call then creates a clean empty store.
      await quarantineMalformedKey();
      throw new Error('shape_key');
    }
    // Windows does not expose POSIX permission bits through libuv. The store
    // directory is owner-only there; retain the 0600 check where it is real.
    if (process.platform !== 'win32' && (info.mode & 0o077) !== 0) throw new Error('shape_key');
    const key = await fs.readFile(keyFile);
    if (key.length !== 32) {
      await quarantineRecipeTrees(await recipeTrees());
      await quarantineMalformedKey();
      throw new Error('shape_key');
    }
    return key;
  }
  const safetyRecords = new Map();
  async function readRecord(location, id, expectedKey) {
    let info, bytesRead = false, processing = false;
    const reject = async reason => {
      processing = false;
      if (info && bytesRead) badRecords.set(location, { info, reason });
      await quarantine(location, info);
      return { ok: false, reason };
    };
    try {
      info = await fs.lstat(location);
      const bad = badRecords.get(location);
      if (bad && sameFile(bad.info, info)) return { ok: false, reason: bad.reason };
      badRecords.delete(location);
      if (!info.isFile() || info.size > RECIPE_LIMITS.bytes + 512) {
        return await reject('schema');
      }
      const cached = validated.get(location);
      if (cached && sameFile(cached.info, info)) return structuredClone(cached.record);
      validated.delete(location);
      const bytes = await fs.readFile(location, 'utf8');
      bytesRead = true;
      processing = true;
      let record;
      try { record = JSON.parse(bytes); }
      catch (error) { if (error instanceof SyntaxError) return await reject('schema'); throw error; }
      const recipe = record?.recipe;
      if (!recipe || recipe.recordDigest !== recipeDigest(recipe)) {
        return await reject('digest');
      }
      // A valid digest from an older writer is version skew, not corruption.
      // Leave both the record and its lock/counter sidecar in place. Version 5 still loads.
      if (Number.isSafeInteger(recipe.shapeVersion) && recipe.shapeVersion < RECIPE_SHAPE_MIN_VERSION) {
        processing = false;
        badRecords.set(location, { info, reason: 'schema' });
        return { ok: false, reason: 'schema' };
      }
      const valid = validateRecipe(recipe);
      if (!valid.ok || recipe.id !== id || recipeStoreDirectoryName(recipe.origin, recipe.entryKey) !== expectedKey
        || !validEnvelope(record)
        || !Number.isSafeInteger(record.sealedAt) || record.sealedAt < 0) {
        return await reject(valid.ok ? 'schema' : recipeRefusalReason(recipe, valid));
      }
      const result = { ok: true, ...record, location };
      validated.set(location, { info, record: structuredClone(result) });
      while (validated.size > 512) validated.delete(validated.keys().next().value);
      return result;
    } catch (error) {
      validated.delete(location);
      // Parsing, digesting and validating bytes already read can throw (for
      // example on deeply nested JSON). That is confirmed record damage.
      // Keep quarantine/publication IO outside this phase so its failures
      // remain transient, just like lstat/readFile failures below.
      if (processing) return await reject('schema');
      if (error.code === 'ENOENT' && !info) return { ok: false, reason: 'not_found' };
      // Unread bytes are not damage. Abort an index rebuild as well, so an
      // incomplete scan cannot cache away a valid record after IO recovers.
      startIndex = null;
      throw error;
    }
  }
  async function find(id) {
    if (typeof id !== 'string' || !ID.test(id)) return { ok: false, reason: 'id' };
    for (const entry of await entries(directory)) {
      if (!entry.isDirectory() || !ENTRY_KEY_DIRECTORY.test(entry.name)) continue;
      const result = await readRecord(path.join(directory, entry.name, `${id}.json`), id, entry.name);
      if (result.ok || result.reason !== 'not_found') return result;
    }
    return { ok: false, reason: 'not_found' };
  }
  async function recordsFor(origin, pathShape) {
    const key = recipeStoreDirectoryName(origin, pathShape), rows = [];
    for (const entry of await entries(path.join(directory, key))) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
      const id = entry.name.slice(0, -5);
      if (!ID.test(id)) continue;
      const result = await readRecord(path.join(directory, key, entry.name), id, key);
      if (result.ok && result.recipe.origin === origin && result.recipe.entryKey === pathShape) rows.push(result);
    }
    return rows.sort((a, b) => b.sealedAt - a.sealedAt || a.recipe.id.localeCompare(b.recipe.id));
  }
  async function allRecords() {
    const rows = [];
    for (const entry of await entries(directory)) {
      // Store keys are fixed SHA-256 names. This also leaves quarantined trees
      // out of discovery rather than repeatedly trying to quarantine them.
      if (!entry.isDirectory() || !ENTRY_KEY_DIRECTORY.test(entry.name)) continue;
      for (const child of await entries(path.join(directory, entry.name))) {
        if (!child.isFile() || !child.name.endsWith('.json')) continue;
        const id = child.name.slice(0, -5);
        if (!ID.test(id)) continue;
        const result = await readRecord(path.join(directory, entry.name, child.name), id, entry.name);
        if (result.ok) rows.push(result);
      }
    }
    return rows;
  }
  async function indexedStarts() {
    // A warm empty or nonmatching lookup does exactly this one lstat. Loading
    // the private key and scanning record directories belong only to rebuilds.
    const stamp = await generationStamp();
    if (startIndex?.stamp === stamp) return startIndex;
    const key = await shapeKey(false);
    const records = key ? await allRecords() : [];
    const next = { stamp, key, rows: records.map(record => ({ record,
      shape: record.recipe.steps[0]?.shapes?.before,
      origin: record.recipe.steps[0]?.shapes?.before?.origin ?? record.recipe.origin,
      stale: null, safetyLock: null })) };
    // A concurrent publisher or quarantine must invalidate a scan made during
    // its mutation. The next lookup rebuilds rather than certifying stale rows.
    if (await generationStamp() === stamp) startIndex = next;
    return next;
  }
  async function currentIndexedRecords(rows) {
    const records = [];
    for (const row of rows) {
      // Actual matches retain tamper detection. Nonmatches never touch record
      // files or counter sidecars, even for a large populated store.
      const result = await readRecord(row.record.location, row.record.recipe.id,
        recipeStoreDirectoryName(row.record.recipe.origin, row.record.recipe.entryKey));
      if (result.ok) records.push({ ...result, indexRow: row });
    }
    return records;
  }
  function unknownCounterState(record, safetyLock = 'write_unobservable') {
    return { target: path.join(directory, recipeStoreDirectoryName(record.recipe.origin, record.recipe.entryKey)),
      filename: `${record.recipe.id}.counters.json`, counters: emptyCounters(),
      handbacksSinceCompletion: null, lastCompletedAt: null, deterministic: false, unknown: true, safetyLock };
  }
  async function recoverCounters(record) {
    return mutate(async () => {
      const state = unknownCounterState(record), location = path.join(state.target, state.filename);
      const bytes = await fs.readFile(location, 'utf8');
      // Recheck under the mutation queue: a queued writer may have repaired it.
      try {
        const value = JSON.parse(bytes);
        if (validCounterRaw(value)) return counterState(record);
        if (SAFETY_REASONS.has(value?.safetyLock)) state.safetyLock = value.safetyLock;
      }
      catch (error) { if (!(error instanceof SyntaxError)) throw error; }
      // Copy before replacement: there is never an unlocked ENOENT window,
      // including after interruption between quarantine and recovery.
      guard?.(path.dirname(location)); // the quarantine copy is a mutation of this leaf: the guard before it, not after
      await fs.writeFile(`${location}.quarantine-${randomUUID()}`, bytes, { flag: 'wx', mode: 0o600 });
      await atomicJsonGuarded(state.target, state.filename, { ...state.counters, deterministic: false, safetyLock: state.safetyLock });
      await bumpGeneration();
      return state;
    });
  }
  async function counterState(record) {
    const target = path.join(directory, recipeStoreDirectoryName(record.recipe.origin, record.recipe.entryKey));
    const filename = `${record.recipe.id}.counters.json`;
    const counters = emptyCounters();
    let raw = null;
    try {
      raw = JSON.parse(await fs.readFile(path.join(target, filename), 'utf8'));
      if (!validCounterRaw(raw)) return recoverCounters(record);
    }
    catch (error) {
      if (error instanceof SyntaxError) return recoverCounters(record);
      // Only absence is an empty history. IO errors never authorize a write.
      if (error.code !== 'ENOENT') throw error;
    }
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      for (const key of COUNTERS) if (Number.isSafeInteger(raw[key]) && raw[key] >= 0) counters[key] = raw[key];
    }
    const hasStreak = raw && Number.isSafeInteger(raw.handbacksSinceCompletion) && raw.handbacksSinceCompletion >= 0;
    const hasCompletedAt = raw && (raw.lastCompletedAt === null || Number.isSafeInteger(raw.lastCompletedAt) && raw.lastCompletedAt >= 0);
    return {
      target,
      filename,
      counters,
      // An old sidecar has no ordering proof between its counts. Preserve that
      // uncertainty: its aggregate handbacks make it stale at two or more.
      handbacksSinceCompletion: hasStreak ? raw.handbacksSinceCompletion : counters.handback === 0 ? 0 : null,
      lastCompletedAt: hasCompletedAt ? raw.lastCompletedAt : null,
      deterministic: orderedCounters(raw),
      unknown: raw?.deterministic === false,
      safetyLock: SAFETY_REASONS.has(raw?.safetyLock) ? raw.safetyLock : null,
    };
  }
  const recordedAt = recipe => {
    const value = Date.parse(recipe.provenance.recordedAt);
    return Number.isSafeInteger(value) && value >= 0 ? value : 0;
  };
  const stale = state => state.deterministic
    ? state.handbacksSinceCompletion >= 2
    : state.counters.handback >= 2;
  // REPLAYFIX26: keyed digests of identity slots' recorded values (see recipeSlotRecorded). Optional: a
  // missing or malformed sidecar is no record, never a refusal, and never part of identity or replay checks.
  async function recordedSlotsFor(recipe) {
    try {
      const raw = JSON.parse(await fs.readFile(path.join(directory, recipeStoreDirectoryName(recipe.origin, recipe.entryKey),
        `${recipe.id}.slots.json`), 'utf8'));
      const names = new Set(recipe.slots.filter(slot => slot.kind === 'identity').map(slot => slot.name));
      const digests = {};
      for (const [name, value] of Object.entries(raw?.digests ?? {})) {
        if (names.has(name) && typeof value === 'string' && /^~[a-f0-9]{16}$/u.test(value)) digests[name] = value;
      }
      return digests;
    } catch { return {}; }
  }
  // A caller may classify a fresh, unclassified seal at its delivery boundary.
  // Neither another owner nor an old record acquired by ID can be a teacher.
  const freshSeals = new Map(), heldClaims = new Map();
  let profileStampKey;
  function warmProfileStamp() {
    profileStampKey ??= randomBytes(32);
    return warmProfileKey(profileStampKey, warmProfileRoot).then(key => key.toString('hex'), error => {
      if (error.code === 'ENOENT') return null;
      throw error;
    });
  }
  const remember = (table, id, value) => {
    table.delete(id); table.set(id, value);
    if (table.size > MAX_AUTOMATIC_RECORDINGS) table.delete(table.keys().next().value);
  };
  async function removeRecord(record, reserved = false) {
    const { id } = record.recipe, target = path.dirname(record.location);
    guard?.(target);
    // Eviction competes with admission on the same exclusive marker. Never
    // remove another owner's in-flight, uncertain, or interrupted claim.
    if (record.automatic && !reserved && !await takeWarmClaim(record, guard)) return false;
    validated.delete(record.location); freshSeals.delete(id); heldClaims.delete(id);
    // Remove the visible envelope before removing the claim and its proof.
    const suffixes = ['json', 'counters.json', 'slots.json', ...warmSidecars];
    for (const suffix of suffixes) await fs.rm(path.join(target, `${id}.${suffix}`), { force: true });
    // The hashed directory itself records an entry. Remove it after its last
    // record is evicted; leave quarantines and other people's records alone.
    try { await fs.rmdir(target); } catch (error) { if (!['ENOTEMPTY', 'EEXIST', 'ENOENT'].includes(error.code)) throw error; }
    return true;
  }
  async function pruneAutomaticRecordings() {
    const byAge = (a, b) => b.sealedAt - a.sealedAt || a.recipe.id.localeCompare(b.recipe.id);
    const rows = (await allRecords()).filter(row => row.automatic).sort(byAge);
    let excess = rows.length - MAX_AUTOMATIC_RECORDINGS, removed = 0;
    for (const old of rows.reverse()) {
      if (excess <= 0) break;
      if (await removeRecord(old)) { excess--; removed++; }
    }
    // A sidecar is only an orphan after rechecking under the same id's
    // publication lock. A publisher in another process may just have written
    // the proof and still be installing the envelope.
    for (const tree of await recipeTrees()) {
      const target = path.join(directory, tree.name);
      const names = new Set((await entries(target)).map(item => item.name));
      // A claim goes first: with its recording gone it is stale (rollback, a reviewer 1 Dec 18:13Z), and only then can the
      // orphaned proof beside it go.
      for (const name of [...names].sort((a, b) => b.endsWith('.warm-claim') - a.endsWith('.warm-claim'))) {
        // (A v1.5 minor 5, restored at the stack: an orphaned slots file too, under the same lock and checks; and B's own
        // claim, successor and retirement files once their recording is gone.)
        const match = /^(recipe-[a-f0-9]{24})\.(warm\.json|slots\.json|warm-claim|warm-next|warm-retired)$/u.exec(name);
        if (!match || names.has(`${match[1]}.json`)) continue;
        const record = { recipe: { id: match[1] }, location: path.join(target, `${match[1]}.json`) };
        guard?.(target);
        await withFileLock(recordLock(record), () => discardOrphanProof(record, match[2]));
      }
    }
    return removed;
  }
  const recordLock = record => path.join(path.dirname(record.location), `.${record.recipe.id}.json.install`);
  async function exists(file) {
    try { await fs.lstat(file); return true; }
    catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  }
  async function discardOrphanProof(record, suffix = 'warm.json') {
    const target = path.dirname(record.location), id = record.recipe.id;
    if (await exists(record.location) || suffix !== 'warm-claim' && await exists(path.join(target, `${id}.warm-claim`))) return false;
    guard?.(target);
    await fs.rm(path.join(target, `${id}.${suffix}`), { force: true });
    return true;
  }
  // A family marker names the recording its claim was taken on. With that recording gone from every entry directory
  // (no envelope anywhere), nothing can be dispatched under it any more: it is stale and is removed. A marker that cannot
  // be read, or whose recording still exists (a held or doubtful claim), stays, as before.
  async function clearStaleMarker(marker) {
    let data;
    try { data = JSON.parse(await fs.readFile(marker, 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return true; if (error instanceof SyntaxError) return false; throw error; }
    if (typeof data?.id !== 'string' || !ID.test(data.id)) return false;
    const record = await find(data.id);
    if (record.ok || record.reason !== 'not_found') return false;
    guard?.(directory);
    await fs.rm(marker, { force: true });
    return true;
  }
  // Serialize replacement and clean release for this exact profile and teaching
  // key across processes. Publication locks protect metadata only and can be
  // recovered from a dead writer. A route claim is never recovered by PID.
  const familyKey = (profileKey, startKey, fingerprint) => createHmac('sha256', profileKey)
    .update(JSON.stringify(['publication', startKey, fingerprint])).digest('hex');
  const activeFamily = (profileKey, startKey, fingerprint) => path.join(directory, `.warm-active-${familyKey(profileKey, startKey, fingerprint)}`);
  async function withPublicationLock(profileKey, startKey, fingerprint, fn) {
    const bucket = familyKey(profileKey, startKey, fingerprint);
    const lock = path.join(directory, `.warm-publish-${bucket}`);
    guard?.(directory);
    return withFileLock(lock, fn);
  }
  const pendingName = old => `${old.recipe.id}.warm-next`;
  // RULE SET 6 (re-teach; attack 7's named change). A QUIET retirement (the route's input went as recorded and its outcome
  // is known, but the page was then not what the recording says: `changed` after a confirmed input, an unrecorded write
  // of the landing) is written as re-teachable: an ordinary visit's recording of the same task from the same start, by
  // the same person, replaces the retired one. Every other retirement is for good, as before.
  // The budget is the task FAMILY's (profile, start, task), kept beside the family's other files
  // (`.warm-drift-<family>`, { n, at, origin }): it is spent at the retirement itself, before the marker is written;
  // no completed route and no replacement gives it back; only time does (one per WARM_DRIFT_DECAY_MS without a quiet
  // retirement), and forgetting the site. At WARM_DRIFT_LIMIT the next quiet retirement is for good. A count that
  // cannot be read is the limit, and a re-teachable marker whose family has no count is for good (both fail closed).
  // The marker's `drift` is a keyed word over the retired recording's seal: an edited marker is for good.
  const WARM_DRIFT_LIMIT = 2, WARM_DRIFT_DECAY_MS = 7 * 24 * 60 * 60 * 1000;
  const driftFamily = (profileKey, startKey, fingerprint) => `.warm-drift-${familyKey(profileKey, startKey, fingerprint)}`;
  const driftWord = (profileKey, seal) => createHmac('sha256', profileKey).update(JSON.stringify(['warm-drift.v1', seal])).digest('hex');
  // The family's spent re-teachings as of now: 0 with no file; the limit when it cannot be read.
  async function driftSpent(profileKey, startKey, fingerprint) {
    const file = path.join(directory, driftFamily(profileKey, startKey, fingerprint));
    try {
      const stat = await fs.lstat(file);
      if (!stat.isFile() || stat.size > 512) return { n: WARM_DRIFT_LIMIT, written: true };
      const data = JSON.parse(await fs.readFile(file, 'utf8'));
      if (!Number.isSafeInteger(data?.n) || data.n < 1 || data.n > WARM_DRIFT_LIMIT || !Number.isSafeInteger(data.at) || data.at < 0) return { n: WARM_DRIFT_LIMIT, written: true };
      const back = Math.floor(Math.max(0, Date.now() - data.at) / WARM_DRIFT_DECAY_MS);
      return { n: Math.max(0, data.n - back), written: true };
    } catch (error) { return error.code === 'ENOENT' ? { n: 0, written: false } : { n: WARM_DRIFT_LIMIT, written: true }; }
  }
  // True when this record's retirement is a re-teachable one: its keyed word under its own seal, and its family's count
  // on file (the count is written before the marker; without it the marker is for good).
  async function driftRetired(old, profileKey, startKey, fingerprint) {
    try {
      const file = path.join(path.dirname(old.location), `${old.recipe.id}.warm-retired`), stat = await fs.lstat(file);
      if (!stat.isFile() || stat.size > 1024) return false;
      const data = JSON.parse(await fs.readFile(file, 'utf8')), seal = warmSeal(old);
      if (data?.seal !== seal || typeof data.drift !== 'string' || data.drift !== driftWord(profileKey, seal)) return false;
      return (await driftSpent(profileKey, startKey, fingerprint)).written === true;
    } catch { return false; }
  }
  const forgotten = epoch => forgetGeneration !== null && forgetGeneration() !== epoch;
  const pendingSignature = (old, next, proof, epoch, key) => createHmac('sha256', key)
    .update(JSON.stringify(['warm-next.v2', warmSeal(old), warmSeal(next), proof.routeSignature ?? proof.signature, epoch])).digest('hex');

  // The sole visibility point is the new envelope. No competing automatic or
  // requested recording can be overwritten by a stale publisher of this id.
  async function expose(record, proof, profileKey, epoch, recordedSlots = proof.recordedSlots ?? {}) {
    const { recipe, sealedAt } = record, target = path.dirname(record.location);
    guard?.(target);
    await fs.mkdir(target, { recursive: true, mode: 0o700 });
    await warmDirectories(record);
    return withFileLock(recordLock(record), async () => {
      // Rollback (a reviewer 1 Dec 18:13Z): B's own files left for this id by a release that forgot its recording (no
      // envelope) are stale: the claim first, then its successor and retirement, then the orphaned proof.
      for (const suffix of ['warm-claim', 'warm-next', 'warm-retired']) await discardOrphanProof(record, suffix);
      if (!await discardOrphanProof(record)) return false;
      const binding = proof.taskFingerprint ? proof : proof.startKey ? { startKey: proof.startKey } : null;
      if (!await writeWarmEvidence(record, proof.blocked, profileKey, guard, binding)) return false;
      if (Object.keys(recordedSlots).length) {
        await atomicJsonGuarded(target, `${recipe.id}.slots.json`, { schema: 'apc-recipe-recorded-slots.v1', digests: recordedSlots });
      }
      if (forgotten(epoch)) throw Object.assign(new Error('forgotten'), { code: 'WARM_FORGOTTEN' });
      await atomicJsonGuarded(target, `${recipe.id}.json`, { recipe, sealedAt, automatic: true });
      return true;
    });
  }
  async function publishTeaching(record, teaching, profileKey, epoch) {
    const { recipe, sealedAt } = record;
    const blocked = blockedTeacherSteps(recipe, teaching.anySiteWrites);
    if (!blocked || !profileKey) return { ok: false, reason: 'no_evidence' };
    const { taskFingerprint, startKey, landingKey = null, recordedSlots = {}, slotSpans = null, linkNames = {} } = teaching;
    if (!recordedSlots || typeof recordedSlots !== 'object' || Array.isArray(recordedSlots)
      || Object.entries(recordedSlots).some(([name, digest]) => !recipe.slots.some(slot => slot.name === name && slot.kind === 'identity' && !slot.source)
        || typeof digest !== 'string' || !/^~[a-f0-9]{16}$/u.test(digest))) return { ok: false, reason: 'no_evidence' };
    const binding = taskFingerprint ? { taskFingerprint, startKey, landingKey, recordedSlots, slotSpans: landingKey ? slotSpans : null,
      linkNames, principalCommitment: teaching.principalCommitment,
      // B3 rule set 3: the rule set the recording was taught under, and its inputs' recorded allowances.
      ...(teaching.rules === 6 ? { rules: 6, landing: teaching.landing ?? {}, looks: teaching.looks ?? {}, ...(teaching.finds !== undefined ? { finds: teaching.finds } : {}),
        ...(teaching.moves !== undefined ? { moves: teaching.moves } : {}) } : {}) } : null;
    // Release A v1.5 (stack 0.10.15, C1): with no task stated, the key is the first-landed start and the profile alone,
    // and the newest automatic recording for it replaces the older one at publication. B's C5 stands beside it: a
    // task's own family (start, task, profile) is a different key, so neither kind ever replaces the other.
    const unnamedStart = !taskFingerprint && teaching.unnamed === true && /^[a-f0-9]{64}$/u.test(startKey ?? '') ? startKey : null;
    const proof = makeWarmEvidence(record, blocked, profileKey, binding ?? (unnamedStart ? { startKey: unnamedStart } : null));
    if (!proof) return { ok: false, reason: 'no_evidence' };
    return withPublicationLock(profileKey, startKey, taskFingerprint ?? (unnamedStart ? null : recipe.id), async () => {
      const reserved = [], older = [], drifted = [];
      let visible = false;
      try {
        if (forgotten(epoch)) return { ok: false, reason: 'forgotten' };
        if (unnamedStart) {
          // Code-mode's ruling (1 Dec): an older automatic recording with no task and NO signed start (sealed release A's
          // plain evidence, verified under this profile) is matched by release A's own rule, the same start page as A
          // keyed it (the recipe's own origin and entry), and replaced too. Requested recordings are never touched.
          const sameAPage = new Set((await recordsFor(recipe.origin, recipe.entryKey)).map(row => row.location));
          for (const old of await allRecords()) {
            if (!old.automatic || old.recipe.id === recipe.id) continue;
            const evidence = await readWarmEvidence(old, profileKey, { includeClaimed: true, unnamedStart: true }).catch(() => null);
            if (!evidence) continue;
            if (evidence.unnamedStartKey === unnamedStart
              || evidence.unnamedStartKey === undefined && evidence.taskFingerprint === undefined && sameAPage.has(old.location)) older.push(old);
          }
        }
        if (binding) for (const old of await allRecords()) {
          if (!old.automatic) continue;
          const evidence = await readWarmEvidence(old, profileKey, { includeClaimed: true });
          if (evidence?.taskFingerprint !== taskFingerprint || evidence.startKey !== startKey) continue;
          const claim = await takeWarmClaim(old, guard);
          if (!claim) {
            // Keep at most one complete, authenticated successor behind the
            // incumbent. Discovery only sees published envelopes. An orphan or
            // a retirement can never promote this file.
            if (await exists(path.join(path.dirname(old.location), `${old.recipe.id}.warm-retired`))) {
              // Rule set 6: a quiet retirement is replaced by this recording (an ordinary visit's: a visit a route
              // sent an input in is never recorded). Any other retirement refuses it, as before.
              // The same person only: another account's recording never brings a retired one back.
              if (evidence.principalCommitment !== binding.principalCommitment
                || !await driftRetired(old, profileKey, startKey, taskFingerprint)) return { ok: false, reason: 'retired' };
              drifted.push({ old });
              continue;
            }
            // This family lock also guards clean release. Replace only the
            // waiting successor; the claimed envelope and both claims stay put.
            await atomicJsonGuarded(path.dirname(old.location), pendingName(old),
              { recipe, sealedAt, proof, epoch, signature: pendingSignature(old, record, proof, epoch, profileKey) });
            return { ok: false, reason: 'claimed', pending: true, id: recipe.id,
              queued: { id: recipe.id, seal: warmSeal(record), epoch, predecessor: old.recipe.id, predecessorSeal: warmSeal(old) } };
          }
          reserved.push({ old, claim });
        }
        if (binding) {
          // The family marker survives even if a claimed predecessor's recipe
          // or evidence becomes unreadable. Losing its proof cannot reopen a
          // different generation while the earlier dispatch is unresolved.
          // Rollback (a reviewer 1 Dec 18:13Z): a marker whose recording no longer exists (forgotten by a release that does
          // not know these files) is stale, and is cleared here, under the family's own publication lock.
          // Rule set 6: the retired recording goes first, with its closed claim and proofs (a recording made again on
          // the same page can have the same id); its family marker is then stale and is cleared just below.
          for (const { old } of drifted) await removeRecord(old, true);
          const marker = activeFamily(profileKey, startKey, taskFingerprint);
          if (await exists(marker) && !await clearStaleMarker(marker)) return { ok: false, reason: 'claimed' };
        }
        visible = await expose(record, proof, profileKey, epoch, recordedSlots);
        if (!visible) return { ok: false, reason: await exists(record.location) ? 'id' : 'store' };
        // C2: a replacement is reported as one, so the recorder counts it as "replaced", not as "saved" (A v1.5).
        let replaced = drifted.length;
        for (const { old } of reserved) { await removeRecord(old, true); replaced++; }
        // An older recording with no task is removed as eviction removes one: under its own claim marker, so one that
        // is held is never removed (B's C5); none is a route candidate.
        for (const old of older) if (await removeRecord(old)) replaced++;
        return { ok: true, id: recipe.id, seal: warmSeal(record), replaced };
      } finally {
        // A visible successor permanently excludes incomplete predecessors.
        if (!visible) for (const { old, claim } of reserved) await releaseWarmClaim(old, claim, guard);
      }
    });
  }
  async function releaseAndPublish(old, held, claim) {
    return withPublicationLock(held.profileKey, held.startKey, held.taskFingerprint ?? old.recipe.id, async () => {
      if (!await matchesWarmClaim(old, claim)) return { ok: false };
      const locked = await readWarmEvidence(old, held.profileKey, { includeClaimed: true });
      if (!locked?.slotSpans || held.expectedPrincipal !== undefined && locked.principalCommitment !== held.expectedPrincipal) return { ok: false };
      const marker = activeFamily(held.profileKey, held.startKey, held.taskFingerprint);
      const active = await fs.lstat(marker);
      if (!active.isFile() || active.size > 1024) return { ok: false };
      const familyClaim = JSON.parse(await fs.readFile(marker, 'utf8'));
      if (familyClaim?.claim !== claim || familyClaim.id !== old.recipe.id || familyClaim.origin !== old.recipe.origin)
        return { ok: false };
      const target = path.dirname(old.location), pending = path.join(target, pendingName(old));
      async function releaseOnly() {
        if (!await releaseWarmClaim(old, claim, guard)) return { ok: false };
        guard?.(directory);
        await fs.unlink(marker);
        return { ok: true };
      }
      let data;
      try {
        const stat = await fs.lstat(pending);
        if (!stat.isFile() || stat.size > RECIPE_LIMITS.bytes + 10_240) return { ok: false };
        data = JSON.parse(await fs.readFile(pending, 'utf8'));
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        return releaseOnly();
      }
      const { recipe, sealedAt, proof, signature, epoch } = data;
      if (!validateRecipe(recipe).ok || !Number.isSafeInteger(sealedAt) || !proof
        || !held.taskFingerprint || proof.taskFingerprint !== held.taskFingerprint || proof.startKey !== held.startKey)
        return { ok: false };
      const next = { recipe, sealedAt, automatic: true, location: path.join(directory,
        recipeStoreDirectoryName(recipe.origin, recipe.entryKey), `${recipe.id}.json`) };
      const blocked = blockedTeacherSteps(recipe, Object.fromEntries(proof.blocked.map(k => [k, 1])));
      const verified = blocked && makeWarmEvidence(next, blocked, held.profileKey, proof);
      if (!verified || verified.signature !== proof.signature || verified.routeSignature !== proof.routeSignature
        || !Number.isSafeInteger(epoch) || signature !== pendingSignature(old, next, verified, epoch, held.profileKey)) return { ok: false };
      try {
        if (!forgotten(epoch)) {
          if (!await expose(next, verified, held.profileKey, epoch)) return { ok: false };
          await removeRecord(old, true);
          await bumpGeneration();
          guard?.(directory);
          await fs.unlink(marker);
          return { ok: true };
        }
      } catch (error) { if (error.code !== 'WARM_FORGOTTEN') throw error; }
      // A forget of a live label can keep the incumbent's files. Its queued
      // successor nevertheless belongs to the earlier forget generation.
      guard?.(target);
      await fs.unlink(pending);
      return releaseOnly();
    });
  }
  async function automaticRecord(id) {
    const record = await find(id);
    if (!record.ok || !record.automatic) return null;
    const state = await counterState(record);
    return stale(state) || state.safetyLock || state.unknown ? null : record;
  }
  const warmMutation = work => serialize(work).catch(() => ({ ok: false, reason: 'store_io' }));
  async function offerRecords(records, shapeKey) {
    const rows = [];
    let profileKey = null;
    for (const record of records) {
      let state;
      try { state = await counterState(record); }
      catch { continue; } // A failed sidecar read excludes only this recipe.
      const isStale = stale(state);
      if (record.indexRow) {
        record.indexRow.stale = isStale;
        record.indexRow.safetyLock = state.safetyLock;
      }
      if (isStale || state.safetyLock) continue;
      let warmEvidence;
      if (record.automatic && !state.unknown && shapeKey) {
        profileKey ??= await warmProfileKey(shapeKey, warmProfileRoot).catch(() => null);
        if (profileKey) warmEvidence = await readWarmEvidence(record, profileKey).catch(() => null);
      }
      rows.push({ ...(record.automatic ? { automatic: true } : {}), ...(warmEvidence ? { warmEvidence } : {}),
        recipe: record.recipe, counters: publicCounters(state.counters), sealedAt: record.sealedAt,
        lastCompletedAt: state.lastCompletedAt, handbacksSinceCompletion: state.handbacksSinceCompletion, stale: isStale,
        rank: { score: state.counters.completed - state.counters.handback,
          recency: Math.max(state.lastCompletedAt ?? 0, recordedAt(record.recipe)) } });
    }
    return rows.sort((a, b) => b.rank.score - a.rank.score || b.rank.recency - a.rank.recency
      || a.recipe.id.localeCompare(b.recipe.id)).map(({ rank, ...row }) => row);
  }
  return Object.freeze({
    directory,
    shapeKey,
    warmProfileStamp,
    async summary() {
      try {
        await mutationState().pending;
        // A closed label can be forgotten outside this process. Recheck the
        // indexed envelopes before reporting how many still exist.
        const rows = await currentIndexedRecords((await indexedStarts()).rows), counts = new Map();
        for (const record of rows) {
          const site = siteOfAddress(record.recipe.origin) ?? 'unknown';
          counts.set(site, (counts.get(site) ?? 0) + 1);
        }
        return { count: rows.length, automatic: rows.filter(row => row.automatic).length, bySite: Object.fromEntries(counts), cap: MAX_AUTOMATIC_RECORDINGS };
      } catch { return { count: null, automatic: null, bySite: {}, cap: MAX_AUTOMATIC_RECORDINGS, unreadable: true }; }
    },
    async save(input, { automatic, teaching, profileStamp, forgetAt, anySiteWrites, slots } = {}) {
      // Release A's worker callers publish without task-bound route evidence.
      if (automatic === true && anySiteWrites !== undefined && !teaching)
        teaching = { anySiteWrites, recordedSlots: slots ?? {} };
      // Take the validated snapshot before queueing: a caller cannot mutate it
      // into a different object between validation and the atomic write.
      let recipe;
      try { recipe = structuredClone(input); teaching = teaching && structuredClone(teaching); } catch { return { ok: false, reason: 'schema' }; }
      const valid = validateRecipe(recipe);
      if (!valid.ok) return { ok: false, reason: recipeRefusalReason(recipe, valid) };
      const save = serialize(async () => {
        try {
          const key = recipeStoreDirectoryName(recipe.origin, recipe.entryKey);
          const target = path.join(directory, key);
          if (automatic === true) await warmDirectories({ location: path.join(target, `${recipe.id}.json`) }, true);
          const shape = await shapeKey();
          const profileKey = automatic === true ? await warmProfileKey(shape, warmProfileRoot).catch(() => null) : null;
          if (profileStamp !== undefined && profileStamp !== await warmProfileStamp()) return { ok: false, reason: 'profile' };
          const previous = await recordsFor(recipe.origin, recipe.entryKey);
          const sealedAt = Math.max(Date.now(), (previous[0]?.sealedAt ?? 0) + 1);
          const existing = previous.find(row => row.recipe.id === recipe.id);
          const freshGeneration = () => {
            // Identical workers can finish in the same millisecond. The
            // automatic generation gets independent counters, proof and claim;
            // the caller's recipe and the incumbent are kept intact.
            recipe = { ...recipe, id: `recipe-${randomBytes(12).toString('hex')}` };
            recipe.recordDigest = recipeDigest(recipe);
          };
          const collides = existing || (automatic && teaching && (await find(recipe.id)).ok);
          if (collides && (automatic || existing?.automatic)) {
            if (!automatic || !teaching?.taskFingerprint) return { ok: false, reason: 'id' };
            freshGeneration();
          }
          const record = { recipe, sealedAt, ...(automatic === true ? { automatic: true } : {}) };
          if (automatic === true && teaching) {
            // A recording can still be held in custody without a browser
            // profile. It can never become a task-bound candidate there.
            const epoch = forgetAt ?? forgetGeneration?.() ?? 0;
            if (!Number.isSafeInteger(epoch) || epoch < 0) return { ok: false, reason: 'forgotten' };
            const proof = { ...(profileKey ? teaching : { ...teaching, taskFingerprint: null }), unnamed: !teaching.taskFingerprint };
            const key = profileKey ?? await warmProfileKey(shape, sessionScopeRoot);
            const publish = () => publishTeaching({ ...record, recipe, location: path.join(target, `${recipe.id}.json`) }, proof, key, epoch);
            let result = await publish();
            // A different process can win this id after the first check.
            if (result.reason === 'id' && teaching.taskFingerprint) {
              freshGeneration();
              result = await publish();
            }
            if (result.ok) await bumpGeneration();
            return result;
          }
          const location = path.join(target, `${recipe.id}.json`);
          const inspected = badRecords.get(location);
          if (inspected) {
            // A concurrent cold index can have inspected damage while this
            // save owns the mutation queue. Move just that generation aside.
            try { await fs.lstat(path.join(target, `${recipe.id}.warm-claim`)); return { ok: false, reason: 'claimed' }; }
            catch (error) { if (error.code !== 'ENOENT') throw error; }
            await quarantine(location, inspected.info);
          }
          await atomicJsonGuarded(target, `${recipe.id}.json`, record, !previous.some(row => row.recipe.id === recipe.id));
          try {
            validated.delete(path.join(target, `${recipe.id}.json`));
            freshSeals.delete(recipe.id);
            if (automatic === undefined || profileKey) remember(freshSeals, recipe.id, { seal: warmSeal(record), profileKey });
            // Keep the stock three requested recordings per entry. Automatic
            // recording has its own three per entry and a scope-wide cap.
            for (const old of previous.filter(row => row.recipe.id !== recipe.id && !!row.automatic === !!record.automatic).slice(2)) {
              await removeRecord(old);
            }
            if (record.automatic) await pruneAutomaticRecordings();
          } finally { await bumpGeneration(); }
          return { ok: true, id: recipe.id, ...(profileKey ? { seal: warmSeal(record) } : {}) };
        } catch (error) { return { ok: false, reason: error.code === 'WARM_FORGOTTEN' ? 'forgotten' : error.message === 'shape_key' ? 'shape_key' : 'store_io' }; }
      });
      const origins = new Set([recipe.origin, recipe.steps[0]?.shapes?.before?.origin].filter(Boolean));
      for (const origin of origins) {
        if (!savesByOrigin.has(origin)) savesByOrigin.set(origin, new Set());
        savesByOrigin.get(origin).add(save);
      }
      try {
        const result = await save;
        if (result.ok && automatic && teaching) serialize(async () => {
          if (await pruneAutomaticRecordings()) await bumpGeneration();
        }).catch(() => {});
        return result;
      }
      finally { for (const origin of origins) {
        const saves = savesByOrigin.get(origin);
        saves.delete(save);
        if (!saves.size) savesByOrigin.delete(origin);
      } }
    },
    teachWarm(id, evidence, expectedSeal = evidence?.seal) {
      if (evidence?.automatic !== true) return Promise.resolve({ ok: evidence?.automatic === false });
      return warmMutation(async () => {
        const key = await shapeKey(false);
        if (!key) return { ok: false };
        const record = await find(id);
        if (!record.ok) return record;
        await warmDirectories(record);
        const seal = warmSeal(record);
        const fresh = freshSeals.get(id);
        if (!fresh || fresh.seal !== seal || expectedSeal !== undefined && expectedSeal !== seal) return { ok: false };
        const profileKey = await warmProfileKey(key, warmProfileRoot);
        if (record.automatic && (!fresh.profileKey?.equals(profileKey) || expectedSeal !== seal)) return { ok: false };
        const blocked = blockedTeacherSteps(record.recipe, evidence.anySiteWrites);
        if (!blocked) return { ok: false };
        // A recording that was asked for never becomes automatic (VERIFY-WARM-APPLY minor 3): only an envelope published
        // as automatic is taught.
        if (!record.automatic) return { ok: false };
        freshSeals.delete(id);
        return { ok: await writeWarmEvidence(record, blocked, profileKey, guard) };
      });
    },
    async queuedWarmStatus(token) {
      try {
        await mutationState().pending;
        if (!ID.test(token?.id) || !ID.test(token?.predecessor)) return 'unknown';
        const published = await find(token.id);
        if (published?.automatic && warmSeal(published) === token.seal) return 'saved';
        if (forgotten(token.epoch)) return 'forgotten';
        const old = await find(token.predecessor);
        if (!old?.automatic || warmSeal(old) !== token.predecessorSeal) return 'unknown';
        const target = path.dirname(old.location);
        if (await exists(path.join(target, `${old.recipe.id}.warm-retired`))) return 'retired';
        const pending = path.join(target, pendingName(old)), stat = await fs.lstat(pending);
        if (!stat.isFile() || stat.size > RECIPE_LIMITS.bytes + 10_240) return 'unknown';
        const next = JSON.parse(await fs.readFile(pending, 'utf8'));
        const shape = await shapeKey(false), profile = shape && await warmProfileKey(shape, warmProfileRoot);
        if (!profile || next.signature !== pendingSignature(old, next, next.proof, next.epoch, profile)) return 'unknown';
        return next.recipe.id === token.id && warmSeal(next) === token.seal ? 'waiting' : 'superseded';
      } catch { return 'unknown'; }
    },
    async loadWarm(id) {
      try {
        await mutationState().pending;
        const key = await shapeKey(false);
        const record = key && await automaticRecord(id);
        const evidence = record && await readWarmEvidence(record, await warmProfileKey(key, warmProfileRoot));
        return evidence ? { ok: true, recipe: record.recipe, ...evidence } : { ok: false };
      } catch { return { ok: false }; }
    },
    claimWarm(id, seal, expectedPrincipal) {
      return warmMutation(async () => {
        const key = await shapeKey(false);
        const record = key && await automaticRecord(id);
        const profileKey = record && await warmProfileKey(key, warmProfileRoot);
        const evidence = record && await readWarmEvidence(record, profileKey);
        if (!evidence?.slotSpans || evidence.seal !== seal
          || expectedPrincipal !== undefined && evidence.principalCommitment !== expectedPrincipal) return { ok: false };
        const claim = await takeWarmClaim(record, guard);
        if (!claim) return { ok: false };
        // A different process can replace a recording between our first read
        // and acquiring this marker. Re-read the exact generation under claim.
        const current = await automaticRecord(id);
        const locked = current && warmSeal(current) === seal && await readWarmEvidence(current, profileKey, { includeClaimed: true });
        if (!locked || expectedPrincipal !== undefined && locked.principalCommitment !== expectedPrincipal) {
          await releaseWarmClaim(record, claim, guard);
          return { ok: false };
        }
        const { startKey, taskFingerprint } = evidence;
        const marker = activeFamily(profileKey, startKey, taskFingerprint);
        guard?.(directory);
        try { await fs.writeFile(marker, JSON.stringify({ id, claim, origin: record.recipe.origin }), { flag: 'wx', mode: 0o600, flush: true }); }
        catch (error) {
          if (error.code !== 'EEXIST') throw error;
          await releaseWarmClaim(record, claim, guard);
          return { ok: false };
        }
        heldClaims.set(id, { claim, seal, profileKey, startKey, taskFingerprint, expectedPrincipal });
        return { ok: true, claim };
      });
    },
    async checkWarmClaim(id, claim, seal) {
      try {
        await mutationState().pending;
        const held = heldClaims.get(id);
        if (!held || held.claim !== claim || held.seal !== seal) return { ok: false };
        const key = await shapeKey(false);
        if (!key || !held.profileKey.equals(await warmProfileKey(key, warmProfileRoot))) return { ok: false };
        const record = await automaticRecord(id);
        const locked = record && warmSeal(record) === seal && await readWarmEvidence(record, held.profileKey, { includeClaimed: true });
        if (!locked?.slotSpans || held.expectedPrincipal !== undefined && locked.principalCommitment !== held.expectedPrincipal) return { ok: false };
        guard?.(path.dirname(record.location)); // recheck live custody before another dispatch
        return { ok: await matchesWarmClaim(record, claim) };
      } catch { return { ok: false }; }
    },
    // `drift`: this retirement is a quiet one (rule set 6).
    finishWarm(id, claim, { retire = false, drift = false } = {}) {
      return warmMutation(async () => {
        const held = heldClaims.get(id);
        if (!held || held.claim !== claim) return { ok: false };
        // An interruption or failed release permanently leaves the marker
        // closed. No later call can turn a retirement into a clean release.
        heldClaims.delete(id);
        const key = await shapeKey(false);
        if (!key || !held.profileKey.equals(await warmProfileKey(key, warmProfileRoot))) return { ok: false };
        const record = await find(id);
        if (!record.ok || warmSeal(record) !== held.seal) return { ok: false };
        if (!retire) return releaseAndPublish(record, held, claim);
        if (!await matchesWarmClaim(record, claim)) return { ok: false };
        // Rule set 6: the family's budget is spent first; a death after it leaves the claim closed and the count spent.
        const spent = drift === true && held.taskFingerprint ? (await driftSpent(held.profileKey, held.startKey, held.taskFingerprint)).n : WARM_DRIFT_LIMIT;
        const again = spent < WARM_DRIFT_LIMIT;
        if (again) await atomicJsonGuarded(directory, driftFamily(held.profileKey, held.startKey, held.taskFingerprint), { n: spent + 1, at: Date.now(), origin: record.recipe.origin });
        await atomicJsonGuarded(path.dirname(record.location), `${record.recipe.id}.warm-retired`,
          again ? { seal: held.seal, drift: driftWord(held.profileKey, held.seal) } : { seal: held.seal });
        return { ok: true, ...(again ? { drift: true } : {}) };
      });
    },
    // Rule set 6: a retirement first written as re-teachable is made final when something later in the same run was not a
    // quiet stop. Only ever tightens; a recording already replaced or gone is left alone.
    hardenWarm(id, seal) {
      return warmMutation(async () => {
        const record = await find(id);
        if (!record.ok || warmSeal(record) !== seal) return { ok: false };
        const target = path.dirname(record.location), name = `${record.recipe.id}.warm-retired`;
        if (!await exists(path.join(target, name))) return { ok: false };
        await atomicJsonGuarded(target, name, { seal });
        return { ok: true };
      });
    },
    async saveRecordedSlots(recipe, digests, expectedSeal) {
      try {
        if (!recipe?.id || !digests || typeof digests !== 'object' || !Object.keys(digests).length) return false;
        if (Object.values(digests).some(value => typeof value !== 'string' || !/^~[a-f0-9]{16}$/u.test(value))) return false;
        const write = async () => {
          await atomicJsonGuarded(path.join(directory, recipeStoreDirectoryName(recipe.origin, recipe.entryKey)), `${recipe.id}.slots.json`,
            { schema: 'apc-recipe-recorded-slots.v1', digests });
          return true;
        };
        if (expectedSeal === undefined) return await write();
        return await mutate(async () => {
          const record = await find(recipe.id);
          if (!record.ok || !record.automatic || warmSeal(record) !== expectedSeal) return false;
          await warmDirectories(record);
          return write();
        });
      } catch { return false; }
    },
    async load(id) {
      try {
        await mutationState().pending;
        await shapeKey(false);
        const result = await find(id);
        if (!result.ok) return result;
        const state = await counterState(result);
        const recordedSlots = await recordedSlotsFor(result.recipe);
        return { ok: true, recipe: result.recipe, ...(result.automatic === true ? { automatic: true } : {}), ...(Object.keys(recordedSlots).length ? { recordedSlots } : {}), ...(state.safetyLock ? { safetyLock: state.safetyLock } : {}) };
      } catch (error) { return { ok: false, reason: error.message === 'shape_key' ? 'shape_key' : 'store_io' }; }
    },
    async list(origin, pathShape) {
      try { await mutationState().pending; await shapeKey(false); return (await recordsFor(origin, pathShape)).slice(0, 3).map(row => row.recipe); }
      catch { return []; }
    },
    async listForStart(origin, pathname) {
      try {
        // A complete URL is accepted directly. The compatibility pair assigns
        // pathname after parsing the origin, so // and backslashes cannot
        // resolve an attacker-controlled hostname.
        const page = new URL(origin);
        if (pathname !== undefined) {
          if (page.origin !== origin) return [];
          page.pathname = pathname;
        }
        const saves = mutationState().savesByOrigin.get(page.origin);
        if (saves?.size) await Promise.all([...saves]);
        const index = await indexedStarts();
        if (!index.rows.length) return [];
        const matches = index.rows.filter(row => recipeStartMatches(page.href, row.shape, index.key));
        // Wait only for marks affecting these starts. Unrelated warm lookups
        // retain their single generation lstat and never join the writer queue.
        const marks = matches.flatMap(row => [...(marksById.get(row.record.recipe.id) ?? [])]);
        if (marks.length) await Promise.all(marks);
        return offerRecords(await currentIndexedRecords(matches), index.key);
      } catch { return []; }
    },
    async listForOrigin(origin) {
      try {
        await mutationState().pending;
        const key = await shapeKey(false);
        if (!key) return [];
        return (await offerRecords((await allRecords()).filter(record =>
          recipeReplayableBeforeStop(record.recipe) > 0 &&
          (record.recipe.steps.find(step => step.shapes?.before)?.shapes.before.origin ?? record.recipe.origin) === origin), key)).slice(0, 16);
      } catch { return []; }
    },
    setSafetyLock(id, reason) {
      if (!SAFETY_REASONS.has(reason)) return Promise.resolve({ ok: false, reason: 'safety_reason' });
      return trackMark(id, serialize(async () => {
        let record;
        try {
          await shapeKey(false);
          record = safetyRecords.get(id) ?? await find(id);
          if (!record.ok) return record;
          let state;
          try { state = await counterState(record); }
          catch { state = unknownCounterState(record, reason); }
          // A safety stop must survive even when counter history is unreadable.
          // Counter totals are explicitly unknown, never asserted as a fresh history.
          await atomicJsonGuarded(state.target, state.filename, { ...state.counters, ...(state.unknown ? { deterministic: false } : {}),
            ...(state.deterministic ? { handbacksSinceCompletion: state.handbacksSinceCompletion,
              lastCompletedAt: state.lastCompletedAt } : {}), safetyLock: reason });
          await bumpGeneration();
          return { ok: true };
        } catch (error) {
          // Rename the known record even when creating the sidecar is impossible.
          // It stays excluded from every reader after restart; never restore it.
          record ??= [...validated.values()].find(value => value.record.recipe.id === id)?.record;
          if (record?.location) {
            try {
              guard?.(path.dirname(record.location));
              await fs.rename(record.location, `${record.location}.safety-${reason}`);
              safetyRecords.set(id, record); validated.delete(record.location); startIndex = null;
            } catch (renameError) {
              if (renameError.code !== 'ENOENT') console.error('recipe safety record rename failed');
            }
          }
          return { ok: false, reason: error.message === 'shape_key' ? 'shape_key' : 'store_io' };
        }
      }));
    },
    count(id, kind) {
      if (kind !== undefined && !COUNTERS.includes(kind)) return Promise.resolve({ ok: false, reason: 'counter_kind' });
      const work = serialize(async () => {
        try {
          await shapeKey(false);
          const record = await find(id);
          if (!record.ok) return record;
          const state = await counterState(record), { target, filename, counters } = state;
          if (kind !== undefined) {
            counters[kind] = Math.min(Number.MAX_SAFE_INTEGER, counters[kind] + 1);
            // Only successful completion re-baselines offer staleness. A
            // barrier is an expected stop and every other count is inert.
            const completion = kind === 'completed' || kind === 'completedWithAgentSteps';
            const next = { ...counters, ...(!completion && state.unknown ? { deterministic: false } : {}), ...(state.safetyLock && !completion ? { safetyLock: state.safetyLock } : {}) };
            if (completion) {
              next.handbacksSinceCompletion = 0;
              next.lastCompletedAt = Math.max(Date.now(), (state.lastCompletedAt ?? 0) + 1);
            } else if (kind === 'handback') {
              next.handbacksSinceCompletion = Math.min(Number.MAX_SAFE_INTEGER,
                (state.handbacksSinceCompletion ?? counters.handback - 1) + 1);
              next.lastCompletedAt = state.lastCompletedAt;
            } else if (state.deterministic) {
              next.handbacksSinceCompletion = state.handbacksSinceCompletion;
              next.lastCompletedAt = state.lastCompletedAt;
            }
            await atomicJsonGuarded(target, filename, next);
            await bumpGeneration();
          }
          return { ok: true, counters: publicCounters(counters) };
        } catch (error) { return { ok: false, reason: error.message === 'shape_key' ? 'shape_key' : 'store_io' }; }
      });
      return kind === undefined ? work : trackMark(id, work);
    },
  });
}

/** Passive human listing. Unlike load/list, this never initializes a key,
 * repairs an index, quarantines bytes, or returns executable templates. */
export async function listRecordedProcedures({ sessionScopeRoot } = {}) {
  const directory = path.join(sessionScopeRoot, 'procedure-store');
  const rows = [];
  const entries = async dir => { try { return await fs.readdir(dir, { withFileTypes: true }); } catch (error) { if (error.code === 'ENOENT') return []; throw error; } };
  const read = async file => {
    const info = await fs.lstat(file);
    if (!info.isFile() || info.size > RECIPE_LIMITS.bytes + 512) throw Error('schema');
    return JSON.parse(await fs.readFile(file, 'utf8'));
  };
  const words = value => typeof value === 'string' && !commandMayContainBrokerRef(value)
    ? value.replace(/[\x00-\x1f\x7f-\x9f]/gu, ' ').slice(0, 120) : '';
  let keyOK = false;
  try { const info = await fs.lstat(path.join(directory, 'shape-key')); keyOK = info.isFile() && info.size === 32; } catch {}
  for (const tree of (await entries(directory)).filter(item => item.isDirectory() && ENTRY_KEY_DIRECTORY.test(item.name))) {
    for (const file of (await entries(path.join(directory, tree.name))).filter(item => item.isFile() && /^recipe-[a-f0-9]{24}\.json(?:\.(?:safety-|quarantine-).+)?$/u.test(item.name))) {
      const id = file.name.slice(0, 31);
      let recipe, record, reason = null, counters = {};
      try {
        record = await read(path.join(directory, tree.name, file.name)); recipe = record?.recipe;
        const valid = validateRecipe(recipe);
        reason = recipeRefusalReason(recipe, valid);
        if (!reason && recipe.recordDigest !== recipeDigest(recipe)) reason = 'digest';
        if (!reason && (recipe.id !== id || recipeStoreDirectoryName(recipe.origin, recipe.entryKey) !== tree.name
          || !validEnvelope(record) || !Number.isSafeInteger(record.sealedAt))) reason = 'schema';
      } catch { reason = 'schema'; }
      try {
        const raw = await read(path.join(directory, tree.name, `${id}.counters.json`));
        if (validCounterRaw(raw)) counters = raw;
        else reason ??= 'store_io';
      }
      catch (error) { if (error.code !== 'ENOENT') reason ??= 'store_io'; }
      reason ??= file.name.includes('.safety-') ? file.name.split('.safety-')[1] : file.name.includes('.quarantine-') ? 'schema' : null;
      if (!keyOK) reason ??= 'shape_key';
      reason ??= counters.safetyLock ?? null;
      if (!reason && (orderedCounters(counters) ? counters.handbacksSinceCompletion : counters.handback ?? 0) >= 2) reason = 'stale';
      if (!reason && recipeReplayableBeforeStop(recipe) === 0) reason = recipe?.barrier?.kind === 'credential' ? 'credential_barrier' : 'recipe_barrier';
      // Only target words: no value/text/query, slot bindings, URLs or refs.
      const steps = Array.isArray(recipe?.steps) ? recipe.steps.slice(0, 32).map(step => ({
        kind: RECIPE_OPS.has(step.op) ? step.op : 'agent step',
        target: words(step.template?.label) || words(step.template?.phrase),
        // REPLAYDESIGN27: a step whose landing page wrote on its own replays only with the agent's permission.
        ...(step.safety?.landingWrote === true ? { landingWrites: true } : {}),
      })) : [];
      let site = null;
      try { const url = new URL(recipe?.origin); if (/^https?:$/u.test(url.protocol)) site = url.origin; } catch {}
      rows.push({ id, site, name: steps.map(step => `${step.kind}${step.target ? ` ${step.target}` : ''}`).slice(0, 2).join(' → ') || 'Unreadable procedure',
        steps, stepsCount: steps.length, slotsCount: Array.isArray(recipe?.slots) ? recipe.slots.length : 0, recordedAt: record?.sealedAt ?? null, lastUsed: counters.lastCompletedAt ?? null,
        // A saved recipe can be replayable without covering the complete procedure. Full here
        // describes this saved recording only, not runtime permission or a verified live start.
        replayExtent: reason || counters.deterministic === false ? 'unavailable' : record.automatic ? 'opening'
          : recipe.barrier || recipe.steps.some(step => step.gap || step.barrier || step.safety?.landingWrote) ? 'partial' : 'full',
        replayable: reason === null, refusal: reason ? reason.replaceAll('_', ' ') : null });
    }
  }
  return rows;
}
