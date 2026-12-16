// MEM29 (PAIR29 cut 2b, reader 1): the exact-control memory of confirmations under the recipe store's
// custody. One small file per exact act on one exact page, under `<sessionScopeRoot>/confirm-memory/<site-dir>/<pre>.json`
// (directories 0700 — one found with other modes is chmod'ed to 0700 or refused — and never a symbolic link; files 0600,
// owned by this user, one link, read through the verified descriptor (open, then fstat), anything else damage removed on
// sight; a temporary file renamed into place, one serialized write queue, a bounded size checked on write and on read;
// crash leftovers, retired-key and expired entries swept at the store's start, on the first access to a site in the
// process, and when a site reaches its cap — never per learn): the confirmation an agent named with an act that settled
// confirmed, with the distribution of what followed and the page's origin (for the site-memory inventory, so the
// Sessions tab lists and forgets it). Keyed by the failure log's memory keys (the log computes both under its own key;
// this store has no digest of its own). Private to the installation: never in the log, never exported; the stored
// predicate's words are never echoed to the agent — a remembered read that holds reports its evidence line in
// `confirm.shows` with the closed token `source: 'learned'`, only after the complete learned evidence and every field
// added or changed by its assembly pass both typed-input containment checks; otherwise the derived reply stands unchanged. A read that does not hold
// leaves the reply as the derived reads left it. Nothing here grants anything: a remembered predicate is read against
// the live page by cut 1's machinery, never applied. ACCOUNT33: an entry of the account lane holds no words: its spec is keyed digests, a
// length and a closed form (src/pure/account-lane.mjs), and `sealSite` turns a site's plain entries into that form when the site turns out to
// be an account site.
//
// The store's state is in memory and authoritative: learn and settle change it synchronously, before their write is
// persisted (a recall right after sees the new state), and the file follows on the write queue. What a recall costs on
// the act path (fix round 5): three lstats — the store's two directories, re-verified on every recall against the
// identity they had when first verified (same device and inode, a real directory, never a link, mode 0700 off Windows,
// this user's: a mismatch is damage — the cached verdict dropped, the recall null, the directory verified from scratch
// on the next access; the same directory found loosened is tightened again: a chmod on the act path, once per
// loosening), and the entry file (it must still exist, under custody, with the identity it had when loaded, else it is
// dropped and read again; missing: not bindable) — and a cold recall adds one verified read (open, fstat, read of at
// most 4 KiB) and one lstat for the entry's tombstone (below; absent in the ordinary case; present: one read). An entry
// whose write failed is dirty: its state wins over the disk for the rest of the process (recalls answer from memory,
// the write is retried at the next mutation, its file is never reloaded); a removal that failed (anything but a file
// already gone) leaves a dirty null tombstone the same way, so a discarded entry's positive file is never reloaded; a
// dirty entry past the retention ceiling is expired in memory too (a null tombstone until its file can go). Physical
// writes are serialized per key (fix round 5): a write that hangs past 10 s is given up for the store's queue — the
// entry dirty, other keys' writes go on — but keeps its own key's order: the key's later writes wait behind it (queued,
// not waited for), and when it lands at last — or fails — the key's current state (or its deletion) is persisted over
// whatever it left. Every file carries the monotonic generation of the state it holds; a file read with a generation
// below the one this process last persisted or read for that key is stale: never bound, removed on sight, the state in
// memory persisted again. A deletion is durable (fix round 6): a removal that cannot land now — refused (a file another
// program holds open), hung, or waiting behind the key's chain — leaves a tombstone `<pre>.gone` beside the entry,
// carrying the removal's generation; an entry at or below its tombstone is stale to this store and to the next process
// (both removed when they can be; a tombstone whose entry is gone is swept; the inventory lists no buried entry), and
// deletion registers its stone at the state change, outside the store queue, including known forgets. Forget's
// individual file operations share the write hang limit; a whole multi-file scan can take longer. A forget settles only
// after every stone it started has landed or failed, its stone waits sharing one more hang limit: a stone still
// unsettled then answers ok:false (FORGETRACE36). A key the scan proved absent then owes nothing (its stone keeps
// landing; flush and close wait for it); a key still owed keeps its deletion, which, when the key's stone is still
// unsettled as the forget answers, never removes a stone at or above that forget's own generation.
// Entry unlinks retain their physical key order after timeout; the OS call itself is not cancelled. A close waits
// an operation in flight out, up to the remainder of the write's hang bound, then awaits outstanding
// burials within the same total close deadline. A crash before burial, or a disk refusing/hanging through that whole
// deadline, can leave the preceding disk state; durability requires a successfully persisted stone. A hung positive
// rewrite can likewise leave the next process the state before it. The memory
// keeps its own set of the values typed in this session (fed by the act arms at the dispatch of every act that types,
// navigates or sends caller text — a key run per consumer, the session's for a client with none): a predicate whose
// words carry one is never learned and never recalled; once the set is lost (a reply the log shed, a capture that
// threw) the memory is silent for the rest of the process.
import fs from 'node:fs/promises';
import { constants, chmodSync, closeSync, fstatSync, lstatSync, openSync, readFileSync, unlinkSync } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { confirmError } from './apc-agent-command.mjs';
import { CONFIRM_MEMORY_MAX_BYTES, CONFIRM_MEMORY_OUTCOMES, CONFIRM_MEMORY_SITE_LIMIT, confirmMemoryBindable, confirmMemoryEntry, confirmMemoryExpired,
  confirmMemoryOrigin, confirmMemoryValid, confirmSpecRememberable, confirmSpecWords, createConfirmTypedSet, foldConfirmMemory, learnedConfirmSpec,
  sameConfirmSpec, sealedSpecValid } from './pure/confirm-memory.mjs';
// SHAPE29 (fix round 10): the shape-level learner's rules validator, loaded by a dynamic import rather than a static one, so
// a copy of this module that resolves only MEM29's own relative imports (a `data:` URL test loader) still loads. Where it
// cannot load, the rules file is neither read nor written (fail closed: every form stays a candidate).
const shapeRulesValid = await import('./pure/shape-learner.mjs').then(module => module.shapeRulesValid, () => null);
const routeRulesValid = await import('./pure/shape-learner.mjs').then(module => module.routeRulesValid, () => null);
const backupStatus = await import('./apc-failure-backup.mjs').then(module => module.backupStatus, () => null);
const createSealedTypedIndex = await import('./apc-sealed-typed.mjs').then(module => module.createSealedTypedIndex, () => null);
const failureUrlComponents = await import('./pure/failure-address.mjs').then(module => module.failureUrlComponents, () => null);

const HEX16 = /^[0-9a-f]{16}$/u, HEX4 = /^[0-9a-f]{4}$/u;
const ENTRY_NAME = /^[0-9a-f]{16}\.json$/u;
// An entry's tombstone (fix round 6): `<pre>.gone` beside it, carrying the generation of a removal that could not land
// now (refused, hung, or waiting behind the key's chain): an entry at or below it is stale. A few bytes of JSON.
const GONE_NAME = /^[0-9a-f]{16}\.gone$/u;
const GONE_MAX_BYTES = 64;
const SITE_NAME = /^[0-9a-f]{64}$/u;
// A write's temporary file: `.<pre>.json.<uuid>.tmp` (a tombstone's: `.<pre>.gone.<uuid>.tmp`); one older than this is
// a crash's leftover — unless its key has an operation in flight, whose landing renames or removes it.
const TEMPORARY_NAME = /^\.[0-9a-f]{16}\.(?:json|gone)\.[0-9a-f-]{36}\.tmp$/u;
const TEMPORARY_STALE_MS = 60_000;
// A write (or a removal) that has not settled in this long is given up: its entry stays dirty, the queue goes on.
const WRITE_HANG_MS = 10_000;
const CACHE_LIMIT = 512;
// Both known and completed generations share this retention limit, beyond the entries cached. Active state,
// physical operations and their queued late repairs retain their keys until they finish, then trim again.
const GENERATION_LIMIT = 4096;
const WINDOWS = process.platform === 'win32';
const uid = () => (typeof process.getuid === 'function' ? process.getuid() : null);
const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
const digestOf = entry => createHash('sha256').update(JSON.stringify(canonical({ ...entry, digest: undefined }))).digest('hex');
export { digestOf as confirmEntryDigest };
const siteOK = site => typeof site === 'string' && site.length > 0 && site.length <= 256;
const specOf = spec => typeof spec === 'string' ? { shows: spec } : spec;
// A file under custody: a regular file (never a link), one link, this user's, mode 0600 (not on Windows), within the bound.
const custodyOK = info => info.isFile() && !info.isSymbolicLink() && info.nlink === 1 && (uid() === null || info.uid === uid())
  && (WINDOWS || (info.mode & 0o777) === 0o600) && info.size <= CONFIRM_MEMORY_MAX_BYTES;
const identityOf = info => ({ ino: info.ino, dev: info.dev, mtimeMs: info.mtimeMs, size: info.size });
// The same file as when loaded: absent then and now, or the same inode (or the same mtime and size).
const sameIdentity = (a, b) => (a === null || b === null ? a === b : a.ino === b.ino && a.dev === b.dev || a.mtimeMs === b.mtimeMs && a.size === b.size);
// The entry as written: its generation and its digest beside it; null when it would exceed the bound.
const storedOf = (entry, gen = 0) => {
  const stored = { ...entry }; delete stored.digest;
  stored.gen = gen;
  stored.digest = digestOf(stored);
  const text = JSON.stringify(stored);
  return Buffer.byteLength(text) <= CONFIRM_MEMORY_MAX_BYTES ? { stored, text } : null;
};

/** The site directory: the log's public site template hashed (bounded, portable, never a page word in a name). */
export function confirmMemoryDirectoryName(site) {
  if (!siteOK(site)) throw new TypeError('confirm memory site');
  return createHash('sha256').update(`apc-confirm-memory-v1\0${site}`).digest('hex');
}

// (`guard`, KNOWLEDGE32: called before a write makes or opens a directory; it throws to refuse. Absent, nothing changes.)
export function createConfirmMemory({ sessionScopeRoot, now = Date.now, validateSpec: validatePlainSpec = spec => confirmError(spec) === null, writeTimeoutMs = WRITE_HANG_MS, guard = null, backupStatus: requestBackup = backupStatus } = {}) {
  if (typeof sessionScopeRoot !== 'string' || !sessionScopeRoot) throw new TypeError('sessionScopeRoot required');
  // ACCOUNT33: an account-lane entry's spec holds digests and closed tokens (src/pure/account-lane.mjs); the command validator is for words.
  const validateSpec = spec => sealedSpecValid(spec) || validatePlainSpec(spec);
  const directory = path.join(sessionScopeRoot, 'confirm-memory');
  // Sealed entries keep only the log's masked site. The keyed page key still binds the exact page.
  const maskedOrigin = site => confirmMemoryOrigin(`https://${site}`) ? `https://${site}` : null;
  const originFor = (site, origin, spec) => sealedSpecValid(spec) ? maskedOrigin(site) : origin;
  let backupRequested = false;
  const excludeBackup = () => {
    if (!backupRequested && typeof requestBackup === 'function') {
      backupRequested = true;
      try { guard?.(directory); void Promise.resolve(requestBackup(directory, true)).catch(() => {}); } catch { /* best effort (KNOWLEDGE32: the guard first) */ }
    }
  };
  // The state: `latest` keeps every id whose write is still queued (never evicted before its file follows); `dirty`
  // every id whose last write or removal failed or was given up (its state wins over the disk until one succeeds; a
  // null entry is a tombstone: nothing, whatever the file says); `cache` the rest (bounded), each with the identity of
  // the file it was read from (null: there was none), checked again at every recall. `custody` retains verified
  // directory identities for live state; each is re-verified on recall. Cleanup retries re-probe cached refusals.
  // `known` is the generation of each key's state as this process last persisted or read it (fix round 5: a file below
  // it is stale); `written` the generation the key's last landed operation carried, `queued` the highest one still on
  // its chain; `chains` the key's own order of physical operations (one that hangs holds it); `hung` the keys whose
  // chain holds an operation given up.
  const cache = new Map(), latest = new Map(), dirty = new Map(), custody = new Map();
  const known = new Map(), written = new Map(), queued = new Map(), chains = new Map(), hung = new Map(), burials = new Map(), burying = new Map();
  const repairs = new Map();
  // FORGETRACE36 (round 1c): per key, the generation of a forget whose stone missed its bound while the key's deletion was
  // still owed. A removal at or below it never takes a stone at or above it (`disinter`); a later landed operation clears it.
  const stoneFloors = new Map();
  // FORGETRACE36 (round 1e): burial runs whose work has finished (landed or failed), marked synchronously as that work ends,
  // so a forget can tell at one exact moment whether a stone has settled (a reaction to the run would come a job later).
  const stoneDone = new WeakSet();
  const siteSeals = new Map(), sealingSites = new Set(); // failed migrations stay unread until a successful retry
  const activeSites = new Map();
  const releaseSite = dir => {
    if (activeSites.has(dir)) return;
    const prefix = `${path.basename(dir)}/`;
    for (const states of [cache, latest, dirty, chains, burials]) {
      for (const id of states.keys()) if (id.startsWith(prefix)) return;
    }
    custody.delete(dir);
  };
  const enterSite = dir => activeSites.set(dir, (activeSites.get(dir) ?? 0) + 1);
  const leaveSite = dir => {
    const count = activeSites.get(dir);
    if (count > 1) activeSites.set(dir, count - 1); else activeSites.delete(dir);
    releaseSite(dir);
  };
  // `flying`: when each bounded operation began (fix round 6: a close waits out the remainder of a hang's bound).
  const swept = new Set(), flying = new Set();
  const typed = createConfirmTypedSet();
  const sealedTypedIndex = typeof createSealedTypedIndex === 'function' && typeof failureUrlComponents === 'function'
    ? createSealedTypedIndex() : { bind() {}, note() {}, lose() {}, hit: () => true, contains: () => true };
  // Input registration stays on main's path. Sealed spellings and hashes are made only in a
  // delivered account callback. The bounded transient queue is never written to the store.
  const sealedPending = [];
  let sealedSequence = 0, sealedPendingChars = 0, sealedPendingNodes = 0, sealedScope = false, sealedPendingLost = false;
  const loseSealed = () => {
    sealedPendingLost = true; sealedPending.length = 0; sealedPendingChars = 0; sealedPendingNodes = 0; sealedTypedIndex.lose();
  };
  const queueSealed = value => {
    if (sealedPendingLost) return;
    try {
      let chars = 0, nodes = 0, present = false;
      const copy = (item, depth = 0) => {
        if (++nodes > 4096 || depth > 12) throw new Error('sealed input overflow');
        if (typeof item === 'string') { chars += item.length; present ||= item.length > 0; if (item.length > 8192 || chars > 65536) throw new Error('sealed input overflow'); return item; }
        if (typeof item === 'number') { if (!Number.isFinite(item)) throw new Error('sealed input malformed'); present = true; return item; }
        if (typeof item === 'boolean') { present = true; return item; }
        if (item === null || item === undefined) return item;
        if (Array.isArray(item)) { if (item.length > 256) throw new Error('sealed input overflow'); return item.map(next => copy(next, depth + 1)); }
        if (typeof item === 'object' && (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null)) {
          const values = Object.values(item); if (values.length > 256) throw new Error('sealed input overflow');
          return values.map(next => copy(next, depth + 1));
        }
        throw new Error('sealed input malformed');
      };
      const values = copy(value);
      if (!present) return;
      if (sealedPending.length >= 256 || sealedPendingChars + chars > 65536 || sealedPendingNodes + nodes > 4096) throw new Error('sealed input overflow');
      sealedPending.push({ sequence: ++sealedSequence, values, chars, nodes });
      sealedPendingChars += chars; sealedPendingNodes += nodes;
    } catch { loseSealed(); }
  };
  const counts = { written: 0, removed: 0, damaged: 0, stale: 0, refused: 0, failed: 0, hung: 0, custodyLost: 0, tombstoned: 0 };
  let pending = Promise.resolve(), generation = Date.now();
  const serialize = work => { const run = () => work(); const result = pending.then(run, run); pending = result.catch(() => {}); return result; };
  // Bound each forget file operation and each wait for burial. The physical call is not cancelled: entry mutations
  // retain their key chain, and an open that resolves after timeout closes its otherwise unowned descriptor.
  const limit = (op, late = null) => {
    let timer, expired = false;
    const timeout = new Error('confirm memory file operation hung');
    op.then(value => { if (expired && late) void Promise.resolve(late(value)).catch(() => {}); }, () => {});
    return Promise.race([op, new Promise((_resolve, reject) => {
      timer = setTimeout(() => { expired = true; reject(timeout); }, writeTimeoutMs); timer.unref?.();
    })]).finally(() => clearTimeout(timer));
  };
  const remember = (id, state) => {
    cache.delete(id); cache.set(id, state);
    while (cache.size > CACHE_LIMIT) {
      const evicted = cache.keys().next().value;
      cache.delete(evicted);
      trimGenerations();
      releaseSite(path.join(directory, evicted.slice(0, 64)));
    }
    return state.entry;
  };
  // The next generation: above every one this process persisted or read (and the wall clock, so a later process on the
  // same directory starts above an earlier one's).
  const nextGeneration = () => (generation = Math.max(generation + 1, Date.now()));
  const knownOf = id => known.get(id) ?? 0;
  const trimGenerations = (keep = null) => {
    if (known.size <= GENERATION_LIMIT) return;
    for (const id of known.keys()) {
      if (known.size <= GENERATION_LIMIT) break;
      if (id === keep || cache.has(id) || chains.has(id) || latest.has(id) || dirty.has(id) || queued.has(id)
        || hung.has(id) || burials.has(id) || burying.has(id) || repairs.has(id)) continue;
      known.delete(id); written.delete(id); stoneFloors.delete(id);
    }
  };
  const noteKnown = (id, gen) => {
    const value = Math.max(gen, knownOf(id));
    known.delete(id); known.set(id, value);
    if (gen > generation) generation = gen;
    trimGenerations(id); // the caller may not yet have registered its new state or operation
  };
  const custodyReset = () => custody.clear();
  const counted = why => { if (why === 'tombstone') return; counts.removed += 1; if (why === 'damaged') counts.damaged += 1; if (why === 'stale') counts.stale += 1; };
  // A removal ignores only a file already gone (ENOENT); any other failure is the caller's to keep (a discard that could
  // not land stays a dirty null tombstone, retried at the next mutation) and makes the directories' custody suspect.
  // (The synchronous one answers whether the file is gone.)
  // (KNOWLEDGE32: every removal, cleanup, sweep and tombstone included, goes through the guard first; refused, nothing is unlinked.)
  const removeSync = (file, why) => { try { guard?.(); unlinkSync(file); counted(why); return true; } catch (error) { if (error?.code === 'ENOENT') return true; custodyReset(); return false; } };
  const remove = async (file, why) => {
    try { guard?.(); await fs.unlink(file); counted(why); } catch (error) { if (error?.code === 'ENOENT') return; custodyReset(); throw error; }
  };
  // A sweep removes only the file it judged: one replaced since it looked (another writer on the directory) is left
  // alone; one that cannot be removed is left for the next sweep.
  const removeSame = async (file, info, why) => {
    try { const current = await fs.lstat(file); if (current.ino !== info.ino || current.dev !== info.dev || current.mtimeMs !== info.mtimeMs) return false; } catch { return false; }
    try { await remove(file, why); return true; } catch { return false; }
  };
  // A key's place: its site directory, its entry file, its tombstone (fix round 6) and its id.
  const placeOf = (dir, pre) => ({ dir, file: path.join(dir, `${pre}.json`), gone: path.join(dir, `${pre}.gone`), id: `${path.basename(dir)}/${pre}` });
  const locate = (site, pre) => (siteOK(site) && HEX16.test(pre) ? placeOf(path.join(directory, confirmMemoryDirectoryName(site)), pre) : null);
  // The store's own directories: a real directory of this user's with mode 0700 (one found with another mode is chmod'ed
  // to 0700), verified from scratch — its identity (device and inode) kept; null, absent; false, anything else (a link,
  // a file, another user's, a mode that cannot be tightened): refused, never followed, never read through. A refusal is
  // retried by cleanup; ordinary reads keep refusing it until an error/reset, while absence is looked at again.
  const directoryCustody = info => info.isDirectory() && !info.isSymbolicLink() && (uid() === null || info.uid === uid());
  const directoryStateNow = dir => {
    guard?.read?.();
    let info;
    try { info = lstatSync(dir); } catch (error) { return error?.code === 'ENOENT' ? null : false; }
    if (!directoryCustody(info)) return false;
    if (WINDOWS || (info.mode & 0o777) === 0o700) return { dev: info.dev, ino: info.ino };
    try { guard?.(dir); chmodSync(dir, 0o700); info = lstatSync(dir); } catch { return false; } // a repair is a mutation: the guard first, for this directory
    return directoryCustody(info) && (info.mode & 0o777) === 0o700 ? { dev: info.dev, ino: info.ino } : false;
  };
  // A verified directory, on every access (fix round 5: one lstat): still the same device and inode, a real directory,
  // never a link, this user's, private (the same directory found loosened is tightened again, as a write tightens it).
  // Anything else is damage: the verdict is dropped, this access refused, the directory verified from scratch on the next.
  const directoryStill = (dir, verdict) => {
    guard?.read?.();
    let info;
    try { info = lstatSync(dir); } catch { return false; }
    if (!directoryCustody(info) || info.dev !== verdict.dev || info.ino !== verdict.ino) return false;
    if (WINDOWS || (info.mode & 0o777) === 0o700) return true;
    try { guard?.(dir); chmodSync(dir, 0o700); info = lstatSync(dir); } catch { return false; }
    return directoryCustody(info) && info.dev === verdict.dev && info.ino === verdict.ino && (info.mode & 0o777) === 0o700;
  };
  const directoryState = (dir, retryRefused = false) => {
    guard?.read?.();
    if (retryRefused && custody.get(dir) === false) custody.delete(dir);
    if (custody.has(dir)) {
      const verdict = custody.get(dir);
      if (verdict === false) return false;
      if (directoryStill(dir, verdict)) { if (dir === directory) excludeBackup(); return true; }
      custody.delete(dir); counts.custodyLost += 1;
      return false;
    }
    const state = directoryStateNow(dir);
    if (state !== null) custody.set(dir, state);
    if (dir === directory && state !== null && state !== false) excludeBackup();
    return state === null ? null : state !== false;
  };
  // The verdict an access just took (the sweeps, which the recall or the write that asked for them has verified for;
  // no lstat), else verified now.
  const directoryKnown = dir => { guard?.read?.(); return custody.has(dir) ? custody.get(dir) !== false : directoryState(dir); };
  const placeRefused = place => {
    const refused = directoryState(directory) === false || directoryState(place.dir) === false;
    if (refused) releaseSite(place.dir); // an unknown refused site has no live identity to retain
    return refused;
  };
  // The entry file as it is now (one lstat): null when absent.
  const fileInfo = file => { try { return lstatSync(file); } catch { return null; } };
  // An entry's tombstone (fix round 6), read through a descriptor that follows no link: null when there is none, else
  // the generation it carries — Infinity when it cannot be read (damage: it buries the entry until both are removed).
  // Tombstones require a regular bounded file; unlike entries, ownership, mode and link count are not checked.
  const tombstoneOf = text => { try { const gone = JSON.parse(text); return Number.isSafeInteger(gone?.gen) && gone.gen >= 0 ? gone.gen : Infinity; } catch { return Infinity; } };
  const tombstoneSync = gone => {
    try { lstatSync(gone); } catch (error) { return error?.code === 'ENOENT' ? null : Infinity; }
    try {
      const fd = openSync(gone, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      try { const info = fstatSync(fd); return info.isFile() && info.size <= GONE_MAX_BYTES ? tombstoneOf(readFileSync(fd, 'utf8')) : Infinity; } finally { closeSync(fd); }
    } catch (error) { return error?.code === 'ENOENT' ? null : Infinity; }
  };
  // A fail-closed read is not proof that a durable stone exists. Burial may skip a rewrite only after the
  // descriptor actually supplied an unbounded stone; an I/O-error Infinity still requires the attempted write.
  const tombstoneState = async gone => {
    try { await fs.lstat(gone); } catch (error) { return { gen: error?.code === 'ENOENT' ? null : Infinity, read: false }; }
    let handle;
    try {
      handle = await fs.open(gone, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const info = await handle.stat();
      return info.isFile() && info.size <= GONE_MAX_BYTES
        ? { gen: tombstoneOf(await handle.readFile('utf8')), read: true } : { gen: Infinity, read: false };
    } catch (error) { return { gen: error?.code === 'ENOENT' ? null : Infinity, read: false }; }
    finally { await handle?.close().catch(() => {}); }
  };
  const tombstone = async gone => (await tombstoneState(gone)).gen;
  // One entry as its file holds it, read through the verified descriptor: a file under custody whose digest, shape, spec,
  // name, key period, age and generation agree; anything else is damage (or retired, expired, or stale: a generation
  // below the one this process knows for the key, or — fix round 6 — at or below the key's tombstone) and is removed.
  // `entry` null when there is none; `file` the identity read, for the cache's check; `gen` the generation read; `stale`
  // when the file held an older state than this process knows. (The caller has verified the store's directories for
  // this access.)
  function readEntrySync(place, pre, keyId) {
    const none = { entry: null, file: null, gen: knownOf(place.id) };
    const info = fileInfo(place.file);
    if (info === null) return none;
    if (!custodyOK(info)) { removeSync(place.file, 'damaged'); return none; }
    let text, opened;
    try {
      const fd = openSync(place.file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      try {
        opened = fstatSync(fd);
        if (opened.ino !== info.ino || opened.dev !== info.dev || !custodyOK(opened)) { removeSync(place.file, 'damaged'); return none; }
        text = readFileSync(fd, 'utf8');
      } finally { closeSync(fd); }
    } catch (error) { if (error?.code !== 'ENOENT') { custodyReset(); removeSync(place.file, 'damaged'); } return none; }
    let entry;
    try { entry = JSON.parse(text); } catch { removeSync(place.file, 'damaged'); return none; }
    if (!confirmMemoryValid(entry) || entry.digest !== digestOf(entry) || entry.pre !== pre || !validateSpec(entry.spec)) { removeSync(place.file, 'damaged'); return none; }
    const gen = Number.isSafeInteger(entry.gen) ? entry.gen : 0;
    if (gen < knownOf(place.id)) { removeSync(place.file, 'stale'); return { ...none, stale: true }; }
    // Fix round 6: an entry at or below its tombstone — a removal that could not land when this or an earlier process
    // deleted the key — is stale: never bound, both removed when they can be (the tombstone only once the entry is gone;
    // the key's generation noted above it, so the key's next write lands above and takes the tombstone with it). A
    // tombstone below the entry is moot: removed.
    const buried = tombstoneSync(place.gone);
    if (buried !== null && gen <= buried) {
      if (removeSync(place.file, 'stale')) removeSync(place.gone, 'tombstone');
      if (Number.isFinite(buried)) noteKnown(place.id, buried);
      return { ...none, gen: knownOf(place.id), stale: true };
    }
    if (buried !== null) removeSync(place.gone, 'tombstone');
    if (keyId !== null && entry.k !== keyId) { removeSync(place.file, 'retired'); return none; }
    if (confirmMemoryExpired(entry, now())) { removeSync(place.file, 'expired'); return none; }
    noteKnown(place.id, gen);
    const { digest: _digest, gen: _gen, ...plain } = entry;
    return { entry: plain, file: identityOf(opened), gen };
  }
  // The same, asynchronously, for the sweeps: the entry (null when the file is no entry), whether the file is damage or
  // stale (`id`: its generation below the one this process knows; or at or below its tombstone, fix round 6), the file as
  // it was looked at (`info`: a sweep removes only that file) and its tombstone's path when it has one (`gone`).
  async function readEntry(file, id = null) {
    const gone = file.replace(/\.json$/u, '.gone'), none = { entry: null, damaged: false, stale: false, info: null, gone: null };
    let info;
    try { info = await fs.lstat(file); } catch { return none; }
    if (!custodyOK(info)) return { ...none, damaged: true, info };
    let handle;
    try {
      handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const opened = await handle.stat();
      if (opened.ino !== info.ino || opened.dev !== info.dev || !custodyOK(opened)) return { ...none, damaged: true, info };
      const entry = JSON.parse(await handle.readFile('utf8'));
      if (!confirmMemoryValid(entry) || entry.digest !== digestOf(entry)) return { ...none, damaged: true, info };
      const gen = Number.isSafeInteger(entry.gen) ? entry.gen : 0, buried = await tombstone(gone);
      const stale = id !== null && gen < knownOf(id) || buried !== null && gen <= buried;
      return { entry: stale ? null : entry, damaged: false, stale, info, gone: buried !== null ? gone : null };
    } catch { return { ...none, damaged: true, info }; }
    finally { await handle?.close().catch(() => {}); }
  }
  // A dirty entry past the retention ceiling, or under a retired key period, is expired in memory too: its item becomes a
  // null tombstone (a recall finds nothing; the retry removes the file). The item as it stands after that.
  const expireDirty = (id, keyId = null) => {
    const item = dirty.get(id);
    if (item !== undefined && item.entry !== null && (confirmMemoryExpired(item.entry, now()) || keyId !== null && item.entry.k !== keyId)) {
      const tombstone = { place: item.place, entry: null, text: undefined, gen: nextGeneration() };
      noteKnown(id, tombstone.gen);
      dirty.set(id, tombstone);
      void entomb(tombstone.place, tombstone.gen);
      return tombstone;
    }
    return item;
  };
  // The state of one id: as last changed (a write may still be queued, or failed: memory wins), else as last read while
  // its file is still the one it was read from and still under custody, else its file — unless the file holds an older
  // generation than the state cached (fix round 5: stale, removed; the cached state answers and is persisted again).
  function stateOf(place, pre, keyId) {
    const period = entry => (entry === null || entry.k === keyId ? entry : null);
    if (latest.has(place.id)) { const entry = latest.get(place.id); return entry !== null && confirmMemoryExpired(entry, now()) ? null : period(entry); }
    if (dirty.has(place.id)) return period(expireDirty(place.id, keyId).entry);
    sweepSoon(place, keyId);
    const cached = cache.get(place.id);
    if (cached !== undefined) {
      const info = fileInfo(place.file);
      if (info !== null && !custodyOK(info)) { removeSync(place.file, 'damaged'); return remember(place.id, { entry: null, file: null, gen: cached.gen }); }
      if (sameIdentity(cached.file, info === null ? null : identityOf(info))) {
        if (cached.entry !== null && cached.entry.k !== keyId) { removeSync(place.file, 'retired'); return remember(place.id, { entry: null, file: null, gen: cached.gen }); }
        if (cached.entry !== null && confirmMemoryExpired(cached.entry, now())) { removeSync(place.file, 'expired'); return remember(place.id, { entry: null, file: null, gen: cached.gen }); }
        return cached.entry;
      }
      cache.delete(place.id);
      const read = readEntrySync(place, pre, keyId);
      if (read.stale === true && cached.entry !== null && cached.gen === knownOf(place.id)) {
        // The file held an older state than the one cached (a write that landed late, a copy put back): the cached
        // state stands and its file is written again.
        remember(place.id, { entry: cached.entry, file: null, gen: cached.gen });
        void persist(place, cached.entry, storedOf(cached.entry, cached.gen)?.text, cached.gen);
        return period(cached.entry);
      }
      return remember(place.id, read);
    }
    return remember(place.id, readEntrySync(place, pre, keyId));
  }
  // A crash between a write and its rename leaves a temporary file: one older than a minute is removed.
  async function sweepTemporaries(place) {
    let names;
    try { names = await fs.readdir(place.dir); } catch { return; }
    for (const name of names.filter(name => TEMPORARY_NAME.test(name))) {
      // Fix round 6: a key with an operation in flight owns its temporary file — the landing renames or removes it.
      if (chains.has(`${path.basename(place.dir)}/${name.slice(1, 17)}`)) continue;
      const file = path.join(place.dir, name);
      // (A file's time is the wall clock's, whatever clock the entries are stamped with.)
      try { const info = await fs.lstat(file); if (info.isFile() && Date.now() - info.mtimeMs >= TEMPORARY_STALE_MS) await remove(file, 'leftover'); } catch { /* gone, or left for the next sweep */ }
    }
  }
  // One site directory swept: crash leftovers, damaged files, entries under a retired key period (when the period is
  // known), entries past the retention ceiling, stale files (fix round 6: one under the key's current cached state is
  // written over, never counted out of the cache; one under a tombstone goes with it) and tombstones whose entry is
  // gone. An id with a write of its own queued or in flight is left to it; a dirty one is judged in memory (expired or
  // retired: a null tombstone, its file removed here when it can be).
  async function sweepSite(place, keyId) {
    enterSite(place.dir);
    try {
      if (directoryKnown(directory) !== true || directoryKnown(place.dir) !== true) return;
      await sweepTemporaries(place);
      let listing;
      try { listing = await fs.readdir(place.dir); } catch { return; }
      for (const name of listing.filter(name => ENTRY_NAME.test(name))) {
        const file = path.join(place.dir, name), own = placeOf(place.dir, name.slice(0, 16)), id = own.id;
        if (latest.has(id) || chains.has(id)) continue; // a write of its own is queued or in flight: left to it
        if (dirty.has(id)) {
          const item = expireDirty(id, keyId);
          if (item.entry === null) { try { await remove(file, 'expired'); dirty.delete(id); remember(id, { entry: null, file: null, gen: item.gen }); await disinter(own, item.gen, true); } catch { /* still owed */ } }
          continue;
        }
        const { entry, damaged, stale, info, gone } = await readEntry(file, id);
        if (latest.has(id) || chains.has(id) || dirty.has(id)) continue; // a state change during the read owns its cleanup
        const why = damaged ? 'damaged' : stale ? 'stale' : entry === null ? null : keyId !== null && entry.k !== keyId ? 'retired' : confirmMemoryExpired(entry, now()) ? 'expired' : null;
        if (why === null) { if (gone !== null && entry !== null) await sweepStone(own, entry.gen ?? 0); continue; } // a tombstone below a live entry is moot
        if (info === null) continue;
        if (why === 'stale') {
          // Fix round 6 (lens 3): a stale file never ends a newer cached state — when the cached entry is the key's current
          // one it stands and is written over the file (as a recall does); otherwise the file goes and the cache is left alone.
          const cached = cache.get(id);
          if (cached !== undefined && cached.entry !== null && cached.gen === knownOf(id)) { void persist(own, cached.entry, storedOf(cached.entry, cached.gen)?.text, cached.gen); continue; }
          if (await removeSame(file, info, why) && gone !== null) await sweepStone(own);
          continue;
        }
        if (await removeSame(file, info, why) && cache.has(id)) remember(id, { entry: null, file: null, gen: cache.get(id).gen });
      }
      // Fix round 6: a tombstone whose entry is gone is swept — unless its key has an operation in flight or a removal
      // owed (the landing, or the retry, removes the entry it buries and then the tombstone). Only ENOENT proves the
      // entry absent: EIO, EACCES and every other probe failure leave its durable removal in place (fix round 8).
      for (const name of listing.filter(name => GONE_NAME.test(name))) {
        const own = placeOf(place.dir, name.slice(0, 16));
        if (latest.has(own.id) || chains.has(own.id) || dirty.has(own.id)) continue;
        await sweepStone(own);
      }
    } finally { leaveSite(place.dir); }
  }
  function sweepSoon(place, keyId) {
    if (swept.has(place.dir)) return;
    swept.add(place.dir);
    void serialize(() => sweepSite(place, keyId)).catch(() => {});
  }
  // At the store's start: every site directory swept of its leftovers, damage and expired entries (the key period is
  // not known yet: retired entries go on the first access to their site).
  function sweepStart() {
    void serialize(async () => {
      if (directoryState(directory) !== true) return;
      let names;
      try { names = (await fs.readdir(directory)).filter(name => SITE_NAME.test(name)); } catch { return; }
      for (const name of names) await sweepSite({ dir: path.join(directory, name) }, null);
      await sweepRulesTemporaries();
    }).catch(() => {});
  }
  // SHAPE29 (PAIR29 cut 3, reader 3): the shape-level learner's promotion states, one small file under the store's root
  // (`shape-rules.json`) under the custody of an entry: 0600, this user's, one link, never a link followed, read through the
  // verified descriptor (open, then fstat), bounded (64 KiB), anything else damage removed on sight; written as a temporary
  // file renamed into place on the store's own queue (a crash's leftover swept at the start). The failure log reads it once
  // at its first need and writes it on every promotion or demotion; its content is closed tokens and counts only.
  const SHAPE_RULES_MAX_BYTES = 65536;
  const RULES_TEMPORARY_NAME = /^\.(?:shape|route)-rules\.json\.[0-9a-f-]{36}\.tmp$/u;
  const rulesCustodyOK = info => info.isFile() && !info.isSymbolicLink() && info.nlink === 1 && (uid() === null || info.uid === uid())
    && (WINDOWS || (info.mode & 0o777) === 0o600) && info.size <= SHAPE_RULES_MAX_BYTES;
  async function sweepRulesTemporaries() {
    let names;
    try { names = await fs.readdir(directory); } catch { return; }
    for (const name of names.filter(name => RULES_TEMPORARY_NAME.test(name))) {
      const file = path.join(directory, name);
      try { const info = await fs.lstat(file); if (info.isFile() && Date.now() - info.mtimeMs >= TEMPORARY_STALE_MS) await remove(file, 'leftover'); } catch { /* gone, or left for the next sweep */ }
    }
  }
  // ACTUATE30: each family has its own file and physical queue key; both use the landed rules custody and hang bound.
  function rulesStore(name, valid, migrate = null) {
    const rulesFile = path.join(directory, name);
    function readRules() {
      if (typeof valid !== 'function' || directoryState(directory) !== true) return null;
      const info = fileInfo(rulesFile);
      if (info === null) return null;
      if (!rulesCustodyOK(info)) { removeSync(rulesFile, 'damaged'); return null; }
      let text;
      try {
        const fd = openSync(rulesFile, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        try {
          const opened = fstatSync(fd);
          if (opened.ino !== info.ino || opened.dev !== info.dev || !rulesCustodyOK(opened)) { removeSync(rulesFile, 'damaged'); return null; }
          text = readFileSync(fd, 'utf8');
        } finally { closeSync(fd); }
      } catch (error) { if (error?.code !== 'ENOENT') { custodyReset(); removeSync(rulesFile, 'damaged'); } return null; }
      let doc;
      try { doc = JSON.parse(text); } catch { removeSync(rulesFile, 'damaged'); return null; }
      if (!valid(doc) && typeof migrate === 'function') {
        const migrated = migrate(doc);
        if (valid(migrated)) { doc = migrated; void writeRulesDocument(doc); }
      }
      if (!valid(doc)) { removeSync(rulesFile, 'damaged'); return null; }
      return doc;
    }
    // A reserved key keeps physical rules writes in order without blocking unrelated entry keys after the hang bound.
    const rulesPlace = { id: name };
    let rulesState = null, rulesWritten = null, rulesQueued = null;
    function writeRulesDocument(doc) {
      if (typeof valid !== 'function' || !valid(doc)) return Promise.resolve({ ok: false, reason: 'input' });
      const text = JSON.stringify(doc);
      if (Buffer.byteLength(text) > SHAPE_RULES_MAX_BYTES) return Promise.resolve({ ok: false, reason: 'size' });
      // Queued obsolete states need only their identity; an in-flight write has already captured its own text.
      if (rulesState !== null) rulesState.text = null;
      rulesState = { text }; // snapshot the caller's document before any await
      return persistRules(rulesState);
    }
    async function writeRules(state) {
      const text = state.text;
      guard?.();
      await fs.mkdir(directory, { recursive: true, mode: 0o700 });
      custody.delete(directory);
      if (directoryState(directory) !== true) throw new Error(`${name} directory is not under custody`);
      excludeBackup();
      const existing = fileInfo(rulesFile);
      if (existing !== null && !rulesCustodyOK(existing)) removeSync(rulesFile, 'damaged');
      const temporary = path.join(directory, `.${name}.${randomUUID()}.tmp`);
      try {
        await fs.writeFile(temporary, text, { flag: 'wx', mode: 0o600 });
        await fs.rename(temporary, rulesFile);
        counts.written += 1;
        rulesWritten = state;
      } finally { await fs.rm(temporary, { force: true }).catch(() => {}); }
    }
    function repairRules() {
      if (!hung.has(rulesPlace.id) && rulesState !== rulesWritten && rulesState !== rulesQueued) void persistRules(rulesState);
    }
    function persistRules(state) {
      const busy = new Error(`${name} queued behind a hung write`);
      return serialize(() => {
        rulesQueued = state;
        const behindHang = hung.has(rulesPlace.id);
        // A held write can accumulate transitions: only the newest snapshot needs to follow it to disk.
        const op = onKey(rulesPlace.id, () => state === rulesState ? writeRules(state) : false);
        const clear = () => { if (rulesQueued === state) rulesQueued = null; };
        op.then(clear, () => {
          clear();
          // The hung predecessor's repair deferred to this queued state. If it fails too, try the current state once
          // under its own bound; an ordinary failed retry does not loop (it was not queued behind a hang).
          if (behindHang) repairRules();
        });
        if (behindHang) {
          op.catch(() => {});
          throw busy;
        }
        return bounded(op, rulesPlace, repairRules);
      }).then(wrote => wrote === false ? ({ ok: false, reason: 'superseded' }) : ({ ok: true }), error => {
        counts.failed += 1;
        if (error !== busy) custodyReset();
        return { ok: false, reason: 'store_io' };
      });
    }
    return { id: name, read: readRules, write: writeRulesDocument };
  }
  const shapeRules = rulesStore('shape-rules.json', shapeRulesValid, doc => {
    // A prior ACTUATE30 build wrote routes in the form file. Salvage valid forms even when that route half is damaged,
    // and rewrite the strict base envelope. The form reader never writes route states (including with the route
    // lever off); that family rebuilds its states from its own rows under the log's route policy.
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !Object.hasOwn(doc, 'routes')
      || !Object.keys(doc).every(key => ['schema', 'rules', 'routes'].includes(key))) return null;
    const forms = { schema: doc.schema, rules: doc.rules };
    if (typeof shapeRulesValid !== 'function' || !shapeRulesValid(forms)) return null;
    return forms;
  });
  const routeRules = rulesStore('route-rules.json', routeRulesValid);
  // The file follows the state: written (a temporary file renamed into place) or removed, in the order the state changed.
  // A write verifies its two directories afresh (created 0700, tightened to 0700 when found otherwise, refused when they
  // cannot be): one lstat each, off the act path; the verdict is kept for the recalls that follow.
  async function ensureDirectories(place) {
    guard?.(place.dir);
    for (const dir of [directory, place.dir]) {
      await fs.mkdir(dir, { recursive: true, mode: 0o700 });
      custody.delete(dir);
      if (directoryState(dir) !== true) throw Object.assign(new Error('confirm memory directory is not under custody'), { code: 'ELINK' });
      if (dir === directory) excludeBackup();
    }
  }
  async function writeOrRemove(place, entry, text, gen) {
    if (entry === null) {
      // The state change registered burial before joining the store queue. Recheck custody even if burial refused:
      // an intermediate site symlink must never turn a discard into an unlink through somebody else's directory.
      if (placeRefused(place)) throw Object.assign(new Error('confirm memory directory is not under custody'), { code: 'ELINK' });
      await remove(place.file, 'discarded');
      await disinter(place, gen, true);
      return null;
    }
    await ensureDirectories(place);
    const temporary = path.join(place.dir, `.${path.basename(place.file)}.${randomUUID()}.tmp`);
    try {
      await fs.writeFile(temporary, text, { flag: 'wx', mode: 0o600 });
      await fs.rename(temporary, place.file);
      counts.written += 1;
    } finally { await fs.rm(temporary, { force: true }).catch(() => {}); }
    await disinter(place, gen); // a tombstone below this write is moot
    try { return identityOf(await fs.lstat(place.file)); } catch { return null; }
  }
  // Fix round 6: a key's deletion made durable when its removal cannot land now — refused (a file another program holds
  // open), hung, or waiting behind the key's chain — by a tombstone `<pre>.gone` beside the entry carrying the removal's
  // generation (a new file, written and renamed when the entry itself is held): this store and the next process read the
  // entry as stale. Never fails its caller: without it the deletion is this process's memory alone.
  const onBurial = (place, work) => {
    const run = (burials.get(place.id) ?? Promise.resolve()).then(work, work);
    burials.set(place.id, run);
    const finished = () => { if (burials.get(place.id) === run) burials.delete(place.id); trimGenerations(); releaseSite(place.dir); };
    void run.then(finished, finished);
    return run;
  };
  function entomb(place, gen) {
    const current = burying.get(place.id);
    if (current?.open) { current.gen = Math.max(current.gen, gen); return current.run; }
    const requested = { gen, run: null, open: true };
    // Separate from the entry chain (whose removal may await us); reads, writes and disinter all share this order.
    // Coalesce an overlapping stronger request, but check again after rename in case it arrived during that write.
    const run = onBurial(place, async () => {
      try {
        await ensureDirectories(place);
        do {
          // JSON null reads as Infinity. Even a later refused retry cannot lower an unbounded burial to our clock.
          const { gen: buried, read } = await tombstoneState(place.gone);
          if (read && buried !== null && buried >= requested.gen) return;
          gen = Math.max(requested.gen, buried ?? 0);
          const temporary = path.join(place.dir, `.${path.basename(place.gone)}.${randomUUID()}.tmp`);
          try { await fs.writeFile(temporary, JSON.stringify({ gen }), { flag: 'wx', mode: 0o600 }); await fs.rename(temporary, place.gone); counts.tombstoned += 1; }
          finally { await fs.rm(temporary, { force: true }).catch(() => {}); }
        } while (gen < requested.gen);
      } catch { /* the deletion stays in memory: the residual */ }
      finally { requested.open = false; stoneDone.add(requested.run); }
    });
    requested.run = run; burying.set(place.id, requested);
    void run.then(() => { if (burying.get(place.id) === requested) burying.delete(place.id); trimGenerations(); });
    return run;
  }
  // A landed removal may remove only a stone at or below its own generation. A late positive write keeps a newer
  // deletion's stone too. An unbounded unreadable-file stone is removable only by the newest known deletion.
  // Serialize the probe and unlink with burial so a new stone cannot land between them.
  function disinter(place, above, removal = false) {
    burying.delete(place.id);
    return onBurial(place, async () => {
      try {
        if (placeRefused(place)) return;
        const buried = await tombstone(place.gone), floor = removal ? stoneFloors.get(place.id) : undefined;
        if (buried === null || (removal ? buried > above && !(buried === Infinity && above >= knownOf(place.id)) : buried >= above && above < knownOf(place.id))) return;
        if (floor !== undefined && above <= floor && buried >= floor) return; // a missed forget's stone outlives its own deletion
        await remove(place.gone, 'tombstone');
      } catch { /* gone already, or left for a sweep */ }
    });
  }
  // Sweeps do not own a mutation generation. A cleanup must be idle both before and after its probe, and either
  // prove absence or prove a stone below the live entry it read. Keep the probe/unlink in the burial order: a slow
  // old cleanup cannot unlink a replacement stone that a newly discarded state writes outside the store queue.
  function sweepStone(place, above = null) {
    const busy = () => latest.has(place.id) || chains.has(place.id) || dirty.has(place.id);
    return onBurial(place, async () => {
      try {
        if (busy() || placeRefused(place)) return;
        if (above === null) {
          if (!await fs.lstat(place.file).then(() => false, error => error?.code === 'ENOENT')) return;
        } else {
          const buried = await tombstone(place.gone);
          if (buried === null || buried >= above) return;
        }
        if (busy() || placeRefused(place)) return;
        await remove(place.gone, 'tombstone');
      } catch { /* retain the stone for a later sweep */ }
    });
  }
  // Physical operations are serialized per key (fix round 5): one key's writes and removals run in the order queued, each
  // after the one before — a hung one included — whatever the store's queue does meanwhile.
  const onKey = (id, work) => {
    const prior = chains.get(id) ?? Promise.resolve();
    const run = prior.then(work, work);
    const done = run.then(() => undefined, () => undefined);
    chains.set(id, done);
    void done.then(() => { if (chains.get(id) === done) { chains.delete(id); queued.delete(id); } trimGenerations(); releaseSite(path.join(directory, id.slice(0, 64))); });
    return run;
  };
  // One operation of a key, on its chain: when it lands, the file's identity is remembered for the state it carried —
  // if that is still the key's state (queued in `latest`, dirty, or cached under the same generation) — and its
  // generation noted as the file's. One that fails leaves the state dirty (memory wins; tried again at the next
  // mutation) and makes the directories' custody suspect.
  const operate = (place, entry, text, gen, burial = null) => {
    const op = onKey(place.id, async () => { if (burial) await burial; return writeOrRemove(place, entry, text, gen); });
    queued.set(place.id, Math.max(queued.get(place.id) ?? 0, gen));
    op.then(file => {
      written.set(place.id, gen);
      if (stoneFloors.get(place.id) < gen) stoneFloors.delete(place.id);
      if (latest.has(place.id) && latest.get(place.id) === entry && knownOf(place.id) === gen) { latest.delete(place.id); dirty.delete(place.id); remember(place.id, { entry, file, gen }); }
      else if (dirty.has(place.id) && dirty.get(place.id).gen === gen) { dirty.delete(place.id); remember(place.id, { entry, file, gen }); }
      else if (cache.get(place.id)?.gen === gen) remember(place.id, { entry: cache.get(place.id).entry, file, gen });
    }, () => {
      custodyReset();
      if (latest.has(place.id) && latest.get(place.id) === entry && knownOf(place.id) === gen) { latest.delete(place.id); dirty.set(place.id, { place, entry, text, gen }); }
    });
    return op;
  };
  // An operation that hangs past the bound (a wedged disk, a network volume): its step ends for the store's queue — the
  // entry dirty (memory wins), other keys' writes go on — but its key's chain holds it: the key's later operations queue
  // behind it (not waited for), and when it lands at last the key's current state is persisted over what it left.
  // Deletions register tombstones at their state change, before joining the store queue or starting a close timer.
  const bounded = (op, place, repair = repersist) => {
    let timer;
    const expired = new Error('confirm memory write hung'); // private identity: native ETIMEDOUT is an ordinary failure
    const flight = { at: Date.now() };
    flying.add(flight);
    op.then(() => flying.delete(flight), () => flying.delete(flight));
    const late = new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(expired), writeTimeoutMs);
      timer.unref?.();
    });
    return Promise.race([op.finally(() => clearTimeout(timer)), late]).catch(error => {
      if (error === expired) {
        counts.hung += 1; hung.set(place.id, (hung.get(place.id) ?? 0) + 1);
        op.then(() => landedLate(place, repair), () => landedLate(place, repair));
      }
      throw error;
    });
  };
  // The hung operation has landed — or failed (fix round 6: a temporary file removed from outside, a disk that gave up):
  // either way the key's current state is persisted again (`repersist` is idempotent: nothing when the file holds it).
  const landedLate = (place, repair = repersist) => {
    const left = (hung.get(place.id) ?? 1) - 1;
    if (left > 0) hung.set(place.id, left); else hung.delete(place.id);
    void repair(place);
  };
  // After a late landing: the key's current authoritative state persisted again — from `latest` (a newer write is
  // queued: it does this itself), dirty, or the cache — unless the landed operation carried it already or one still on
  // the chain carries it. When none is known (evicted), the file's generation tells the next read it is stale.
  const repersist = place => {
    repairs.set(place.id, (repairs.get(place.id) ?? 0) + 1);
    return serialize(() => {
      if (latest.has(place.id) || hung.has(place.id)) return;
      const gen = knownOf(place.id);
      if (gen === 0 || written.get(place.id) === gen || (queued.get(place.id) ?? 0) >= gen) return;
      const item = dirty.has(place.id) ? dirty.get(place.id) : cache.has(place.id) ? cache.get(place.id) : null;
      if (item === null || item.gen !== gen) return;
      const text = item.entry === null ? undefined : item.text ?? storedOf(item.entry, gen)?.text;
      if (!dirty.has(place.id)) dirty.set(place.id, { place, entry: item.entry, text, gen });
      return bounded(operate(place, item.entry, text, gen, item.entry === null ? entomb(place, gen) : null), place).catch(() => { /* still dirty: memory wins */ });
    }).catch(() => {}).finally(() => {
      const left = repairs.get(place.id) - 1;
      if (left > 0) repairs.set(place.id, left); else repairs.delete(place.id);
      trimGenerations();
    });
  };
  // A dirty entry's write (or removal) tried again, at the next mutation of any entry: its state as it stands — expired
  // in memory first — unless a newer write of the same id is queued (that one carries the state) or the key's chain is
  // held by a hung operation (its landing persists the current state).
  const retry = (id, deadline = Infinity) => serialize(() => {
    if (Date.now() >= deadline) return;
    const item = expireDirty(id);
    if (item === undefined || latest.has(id) || hung.has(id)) return;
    return bounded(operate(item.place, item.entry, item.text, item.gen, item.entry === null ? entomb(item.place, item.gen) : null), item.place).catch(() => { counts.failed += 1; /* still dirty: memory wins */ });
  }).catch(() => {});
  // A state change persisted: its generation (the next, unless the same state is written again) noted as the key's,
  // the file following on the key's chain in the store's order.
  function persist(place, entry, text, gen = nextGeneration()) {
    noteKnown(place.id, gen);
    latest.set(place.id, entry); remember(place.id, { entry, file: cache.get(place.id)?.file ?? null, gen });
    const burial = entry === null ? entomb(place, gen) : null;
    for (const id of [...dirty.keys()]) if (id !== place.id) retry(id);
    const queuedBehind = new Error('confirm memory write queued behind a hung one');
    const work = serialize(() => {
      const op = operate(place, entry, text, gen, burial);
      // The key's chain is held by a hung operation: this one is queued behind it, not waited for (memory wins meanwhile).
      // Fix round 6: a removal so queued is made durable now — a tombstone beside the entry — so a close or crash before
      // the landing never hands the next process the entry it deleted.
      if (hung.has(place.id)) {
        op.catch(() => {});
        return burial ? limit(burial).then(() => Promise.reject(queuedBehind)) : Promise.reject(queuedBehind);
      }
      return bounded(op, place);
    });
    // Written or removed: the cache keeps the state with the file's identity (`operate`). Not (no space, a directory that
    // turned into a link, a removal refused, a write that hung or waits behind one): the state stays, dirty — memory
    // wins over the disk, tried again at the next mutation, or when the key's hung operation lands.
    return work.then(() => true, error => {
      counts.failed += 1; if (error !== queuedBehind) custodyReset();
      if (latest.has(place.id) && latest.get(place.id) === entry && knownOf(place.id) === gen) { latest.delete(place.id); dirty.set(place.id, { place, entry, text, gen }); }
      return false;
    });
  }
  // A site directory never exceeds its limit: one listing per created learn (names only, no file read); at the limit the
  // site is swept — retired-period and damaged entries go first — then the oldest evicted.
  async function sweepAtLimit(place, keyId) {
    const list = async () => (await fs.readdir(place.dir)).filter(name => ENTRY_NAME.test(name));
    let names;
    try { names = await list(); } catch { return; }
    if (names.length < CONFIRM_MEMORY_SITE_LIMIT) return;
    await sweepSite(place, keyId);
    try { names = await list(); } catch { return; }
    if (names.length < CONFIRM_MEMORY_SITE_LIMIT) return;
    const rows = [];
    for (const name of names) {
      const file = path.join(place.dir, name), id = `${path.basename(place.dir)}/${name.slice(0, 16)}`;
      if (latest.has(id) || dirty.has(id) || chains.has(id)) continue; // a write of its own is queued, owed or in flight: never evicted under it
      const { entry, stale, info, gone } = await readEntry(file, id);
      if (info === null) continue;
      // Fix round 6 (lens 3): a stale file under the key's current cached state is written over, never counted out.
      const cached = stale ? cache.get(id) : undefined;
      if (cached !== undefined && cached.entry !== null && cached.gen === knownOf(id)) { void persist(placeOf(place.dir, name.slice(0, 16)), cached.entry, storedOf(cached.entry, cached.gen)?.text, cached.gen); continue; }
      rows.push({ file, id, info, stale, gone, retired: entry === null || entry.k !== keyId, lastAt: entry === null ? 0 : entry.lastAt });
    }
    rows.sort((a, b) => Number(b.retired) - Number(a.retired) || a.lastAt - b.lastAt);
    const room = Math.max(names.length - CONFIRM_MEMORY_SITE_LIMIT + 1, rows.filter(row => row.retired).length);
    for (const row of rows.slice(0, room)) {
      if (!(await removeSame(row.file, row.info, row.stale ? 'stale' : row.retired ? 'retired' : 'evicted'))) continue;
      if (row.gone !== null) await sweepStone(placeOf(place.dir, row.id.slice(-16)));
      if (row.stale) continue; // the cache is left alone: its state is newer than the file's
      if (cache.has(row.id)) remember(row.id, { entry: null, file: null, gen: cache.get(row.id).gen });
    }
  }
  function forget({ site, origin } = {}, allOrigins = false, siteDirectory = null) {
    // FORGETRACE36 (FC-0331): forget settles only after every stone it started has landed or failed. Its stone waits share
    // one hang bound (the time spent waiting counts against it), so a wedged disk costs one bound, not one per key. A stone
    // still unsettled when the bound is spent is a miss: ok:false. Round 1c: a key the scan proved absent queues no
    // deletion on a miss (nothing is there to delete; the stone write keeps running and flush waits for it). A key whose
    // deletion is owed (present, unreadable, unknown, or with a write in flight) keeps it, and the floor makes sure that
    // deletion never removes a stone at or above this forget's generation. Round 1d: the floor is this forget's own
    // generation for the key (`ownGen`, taken when forget sets the key's state, before any wait), and it is set only for
    // a key whose stone is still unsettled when forget answers: a stone that landed by then leaves main's end state.
    // Round 1e (Sol, r1d P1): "when forget answers" is exact. A wait that returns false at once still yields, and its stone
    // can settle meanwhile; so the misses are decided in one synchronous pass after every wait, and the floors at the
    // answer itself, each only for a stone whose write has not finished at that moment (`stoneDone`).
    const stones = new Map(), settledRuns = new WeakSet(), ownGen = new Map(), floorAtAnswer = [];
    const settled = run => stoneDone.has(run) || settledRuns.has(run);
    // A stone still unsettled at this moment settles later, and the key's deletion reads its floor only after that and two
    // file operations (the entry's removal, then the stone's probe): so the floor is in place before it can be read.
    const answering = result => {
      for (const { id, gen, run } of floorAtAnswer) if (!settled(run)) holdFloor(id, gen);
      return result;
    };
    const claim = id => { ownGen.set(id, knownOf(id)); };
    let stoneBound = writeTimeoutMs, stoneMiss = null;
    const holdFloor = (id, gen) => { if (Number.isFinite(gen)) stoneFloors.set(id, Math.max(stoneFloors.get(id) ?? 0, gen)); };
    const bury = (place, gen) => {
      const run = entomb(place, gen);
      stones.set(place.id, { place, run }); void run.then(() => settledRuns.add(run), () => settledRuns.add(run));
      return run;
    };
    const landed = async run => {
      if (settled(run)) return true;
      if (stoneBound <= 0) return false;
      const began = Date.now();
      let timer;
      try {
        return await Promise.race([run.then(() => true, () => true),
          new Promise(resolve => { timer = setTimeout(() => resolve(false), stoneBound); timer.unref?.(); })]);
      } finally { clearTimeout(timer); stoneBound -= Date.now() - began; }
    };
    const settleStones = async () => {
      if (stoneMiss !== null) return stoneMiss;
      for (const { run } of stones.values()) await landed(run);
      // One synchronous pass after every wait: a stone that settled while a wait's continuation was queued is no miss. Still
      // unsettled: owed by the scan (and counted there), its deletion stays, and it is floored at this forget's own
      // generation if its stone is still unsettled at the answer; otherwise proven absent, nothing owed.
      let missed = false;
      for (const [id, { run }] of stones) {
        if (settled(run)) continue;
        missed = true;
        if (dirty.has(id)) { if (dirty.get(id).entry === null && ownGen.has(id)) floorAtAnswer.push({ id, gen: ownGen.get(id), run }); continue; }
        counts.failed += 1;
      }
      return (stoneMiss = missed);
    };
    try {
      if ((siteDirectory === null ? !siteOK(site) : !SITE_NAME.test(siteDirectory)) || !allOrigins && !confirmMemoryOrigin(origin)) return answer({ ok: false, reason: 'input' });
      const dir = path.join(directory, siteDirectory ?? confirmMemoryDirectoryName(site)), tree = path.basename(dir);
      const matches = entry => allOrigins || entry?.origin === origin || sealedSpecValid(entry?.spec);
      // Every id of that origin the state knows is emptied now, as a mutation of its own (queued: its file's removal
      // follows below; until then the empty state answers, never the file).
      const nulled = [];
      const empty = id => { latest.set(id, null); noteKnown(id, nextGeneration()); claim(id); nulled.push(id); void bury(placeOf(dir, id.slice(-16)), knownOf(id)); };
      for (const [id, state] of cache) if (id.startsWith(`${tree}/`) && state.entry !== null && matches(state.entry) && !latest.has(id)) empty(id);
      for (const [id, item] of dirty) if (id.startsWith(`${tree}/`) && matches(item.entry)) { dirty.delete(id); if (!latest.has(id)) empty(id); }
      for (const [id, entry] of latest) if (id.startsWith(`${tree}/`) && matches(entry) && !nulled.includes(id)) empty(id);
      return serialize(async () => {
        enterSite(dir);
        // `removed`: entry files of the origin removed now; `failed`: entry files still there — a removal refused, or one
        // left to the key's operation in flight — each buried under a tombstone and a dirty null in memory (fix round 6:
        // removed at the landing or the next mutation, stale to this store and to the next process meanwhile).
        let removed = 0, failed = 0, scanIncomplete = false;
        const failedIds = new Set();
        const owed = async (id, burial = knownOf(id)) => { const own = placeOf(dir, id.slice(-16)); dirty.set(id, { place: own, entry: null, text: undefined, gen: knownOf(id) }); await landed(bury(own, burial)); };
        const erase = async (file, id, temporary, burial = knownOf(id)) => {
          if (temporary) return limit(remove(file, 'forgotten'));
          const own = placeOf(dir, id.slice(-16)), gen = knownOf(id);
          return bounded(operate(own, null, undefined, gen, bury(own, burial)), own);
        };
        // Every answer waits for the stones first: a miss turns it into ok:false (FORGETRACE36).
        const done = async result => (await settleStones() ? { ...result, ok: false } : result);
        const incomplete = async (id, burial) => { if (!failedIds.has(id)) { failedIds.add(id); failed += 1; counts.failed += 1; } await owed(id, burial); };
        try {
          // A hung first write may not have created even the root yet. Its later landing is still owed: bury it
          // before treating a presently absent directory as a complete forget. entomb verifies custody itself.
          for (const id of nulled) if (chains.has(id) && latest.get(id) === null) await incomplete(id);
          const rootState = directoryState(directory, true), siteState = rootState === true ? directoryState(dir, true) : rootState;
          if (rootState !== true || siteState !== true) {
            // A refused directory is not proof of absence either. Keep known deletions retryable; entomb itself
            // verifies custody and will refuse an unsafe path rather than following it.
            if (rootState === false || siteState === false) {
              for (const id of nulled) await incomplete(id);
              if (nulled.length === 0) counts.failed += 1;
              return await done({ ok: false, removed, failed });
            }
            return await done({ ok: failed === 0, removed, failed });
          }
          let names;
          try { names = await limit(fs.readdir(dir)); }
          catch (error) {
            // Round 9: an unreadable listing must not turn known matching entries into forgotten clean misses.
            if (error?.code !== 'ENOENT') {
              for (const id of nulled) await incomplete(id);
              if (nulled.length === 0) counts.failed += 1;
              // Unknown disk keys cannot be attributed without a listing: these counts cover known keys only,
              // and the failed scan must not report a complete origin-wide forget.
              return await done({ ok: false, removed, failed });
            }
            return await done({ ok: failed === 0, removed, failed });
          }
          for (const name of names) {
            const temporary = TEMPORARY_NAME.test(name);
            if (!ENTRY_NAME.test(name) && !temporary) continue;
            const file = path.join(dir, name), id = `${tree}/${temporary ? name.slice(1, 17) : name.slice(0, 16)}`;
            // A temporary file of a key with an operation in flight is the landing's (fix round 6): never unlinked under
            // it; what it lands, the landing's re-persist removes, the tombstone above it meanwhile.
            if (temporary && chains.has(id)) continue;
            let entry = null, handle, unreadable = false;
            try {
              const info = await limit(fs.lstat(file));
              if (custodyOK(info)) {
                handle = await limit(fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)), opened => opened.close());
                const opened = await limit(handle.stat());
                if (custodyOK(opened) && opened.ino === info.ino && opened.dev === info.dev) entry = JSON.parse(await limit(handle.readFile('utf8')));
                else unreadable = true;
              } else unreadable = true;
            } catch (error) { unreadable = error?.code !== 'ENOENT'; } finally { if (handle) await limit(handle.close()).catch(() => {}); }
            // Only ENOENT proves absence. An unreadable entry cannot be attributed to an origin or generation:
            // delete it conservatively, even if it belongs to another origin. Bury every generation before unlink
            // (Infinity serializes as null), keeping the dirty null only if deletion cannot complete now. A dead
            // writer's unreadable temporary needs no read to unlink; active writers were excluded above.
            if (unreadable) {
              if (!temporary) {
                noteKnown(id, nextGeneration()); claim(id);
                await owed(id, Infinity);
                if (chains.has(id)) { await incomplete(id, Infinity); continue; }
              }
              try { await erase(file, id, temporary, Infinity); }
              catch { if (!temporary) await incomplete(id, Infinity); else { scanIncomplete = true; counts.failed += 1; } continue; }
              if (!temporary) {
                removed += 1;
                dirty.delete(id);

                if (!latest.has(id)) remember(id, { entry: null, file: null, gen: knownOf(id) });
              }
              continue;
            }
            if (!matches(entry)) continue;
            if (!temporary) {
              const valid = confirmMemoryValid(entry) && entry.digest === digestOf(entry) && entry.pre === name.slice(0, 16) && validateSpec(entry.spec);
              const fileGen = valid && Number.isSafeInteger(entry.gen) && entry.gen >= 0 ? entry.gen : 0;
              if (!nulled.includes(id) || knownOf(id) <= fileGen) { noteKnown(id, Math.max(nextGeneration(), fileGen + 1)); claim(id); }
            }
            if (!temporary && chains.has(id)) { await incomplete(id); continue; }
            // A readable cold entry needs the same crash protection as an unreadable one before a possibly hung unlink.
            if (!temporary) await owed(id, knownOf(id));
            try { await erase(file, id, temporary); }
            catch { if (!temporary) await incomplete(id); else { scanIncomplete = true; counts.failed += 1; } continue; }
            if (temporary) continue;
            removed += 1;
            dirty.delete(id);

            if (!latest.has(id)) remember(id, { entry: null, file: null, gen: knownOf(id) });
          }
          return await done({ ok: failed === 0 && !scanIncomplete, removed, failed });
        } finally {
          await settleStones(); // an unexpected throw still waits for the stones before the forget settles
          // The writes queued before this one have run: an id it emptied keeps its empty state in the cache only (or
          // as a tombstone, when its file could not go).
          for (const id of nulled) if (latest.get(id) === null) { latest.delete(id); if (!dirty.has(id)) remember(id, { entry: null, file: null, gen: knownOf(id) }); }
          // Wildcard overflow already silences the whole store and retains the entire failed cycle. Disk-only
          // failures need no per-key in-memory obligation: the next cycle re-enumerates their files. Keep only keys
          // with a physical chain/newer queued state, whose late landing still needs its own repair.
          if (allForgetting) for (const [id, item] of dirty) {
            if (id.startsWith(`${tree}/`) && item.entry === null && !chains.has(id) && !latest.has(id)) dirty.delete(id);
          }
          trimGenerations();
          leaveSite(dir);
        }
      }).catch(() => ({ ok: false, reason: 'store_io' })).then(answering);
    } catch { return settleStones().then(() => ({ ok: false, reason: 'store_io' }), () => ({ ok: false, reason: 'store_io' })).then(answering); }
  }
  let allForgetting = false, allCursor = null, allFlight = null, allDone = false;
  let allKnown = null, allKnownRemaining = 0, allCycleFailed = false, allCloseRequested = false;
  const beginAllCycle = () => { allKnown = dirty.keys(); allKnownRemaining = dirty.size; };
  const closeAllCursor = async () => {
    const cursor = allCursor; allCursor = null;
    if (cursor) await limit(cursor.close()).catch(() => {});
  };
  function forgetAllStep() {
    if (!allForgetting) {
      allForgetting = true; typed.lose();
      // Overflow is permanently silent in this process. Null every known positive synchronously, including one whose
      // first write has not created its directory yet. The steps below bury and remove these before disk-only sites.
      const empty = (id, entry) => {
        if (entry === null) return;
        const place = placeOf(path.join(directory, id.slice(0, 64)), id.slice(-16)), gen = nextGeneration();
        noteKnown(id, gen); latest.delete(id); dirty.set(id, { place, entry: null, text: undefined, gen });
        remember(id, { entry: null, file: null, gen });
        void entomb(place, gen);
      };
      for (const [id, state] of [...cache]) if (state.entry !== null) empty(id, state.entry);
      for (const [id, item] of dirty) if (item.entry !== null) empty(id, item.entry);
      for (const [id, entry] of latest) if (entry !== null) empty(id, entry);
      beginAllCycle();
    }
    if (allFlight) return allFlight;
    if (allDone) return Promise.resolve({ ok: true, done: true });
    const endCycle = async () => {
      await closeAllCursor();
      // A chain can still create a positive file after an absent-directory scan. Completion requires a clean cycle
      // with no pending state or physical operation; failed cycles restart later, never silently discard their debt.
      // Reserved rules chains cannot create entries and do not belong to this entry-only obligation.
      const entryChains = chains.size - [shapeRules, routeRules].filter(store => chains.has(store.id)).length;
      if (allCycleFailed || dirty.size || latest.size || entryChains || burials.size) {
        allCycleFailed = false; beginAllCycle();
        return { ok: false, done: false, cycleDone: true };
      }
      allDone = true; return { ok: true, done: true };
    };
    const run = async () => {
      try {
        let tree = null;
        if (allKnownRemaining > 0) {
          allKnownRemaining--;
          const next = allKnown.next();
          if (!next.done) tree = next.value.slice(0, 64);
          else allKnownRemaining = 0;
        }
        if (tree === null) {
          const state = directoryState(directory, true);
          if (state === false) { allCycleFailed = true; return endCycle(); }
          if (state === null) return endCycle();
          if (allCursor === null) allCursor = await limit(fs.opendir(directory), cursor => cursor.close());
          const cursor = allCursor;
          const reading = cursor.read();
          let entry;
          try { entry = await limit(reading); }
          catch (error) {
            if (allCursor === cursor) allCursor = null;
            // A rejected read also owns a descriptor. Close once after either physical outcome, even if that
            // outcome arrives after timeout; closing while a read is active can itself be refused by the OS.
            await limit(reading.then(() => cursor.close(), () => cursor.close())).catch(() => {});
            throw error;
          }
          // At most one directory entry admitted per step; a late timed-out read only closes its retired cursor.
          if (entry === null) return endCycle();
          if (!SITE_NAME.test(entry.name)) return { ok: true, done: false };
          tree = entry.name;
        }
        const result = await forget({}, true, tree);
        if (result.ok !== true) allCycleFailed = true; // advance so a refused site cannot starve healthy sites
        return { ok: result.ok === true, done: false };
      } catch { allCycleFailed = true; return endCycle(); }
    };
    allFlight = run().finally(async () => {
      try {
        if (allCloseRequested) {
          allCloseRequested = false; await closeAllCursor();
          if (!allDone) beginAllCycle();
        }
      } finally { allFlight = null; }
    });
    return allFlight;
  }
  const answer = value => Promise.resolve(value);
  sweepStart();
  return Object.freeze({
    directory,
    status: () => ({ ...counts, cached: cache.size, queued: latest.size, dirty: dirty.size, chained: chains.size, typedLost: typed.lost }),
    /** SHAPE29: the shape-level learner's promotion states as persisted (null: none, or damage removed); and their write, queued. */
    readShapeRules() { try { return shapeRules.read(); } catch { return null; } },
    writeShapeRules(doc) { try { return shapeRules.write(doc); } catch { return Promise.resolve({ ok: false, reason: 'store_io' }); } },
    /** ACTUATE30: route states persist independently of the base-compatible form states. */
    readRouteRules() { try { return routeRules.read(); } catch { return null; } },
    writeRouteRules(doc) { try { return routeRules.write(doc); } catch { return Promise.resolve({ ok: false, reason: 'store_io' }); } },
    /**
     * Settles the queue and retries dirty removals within one total hang bound (fix round 7), including time waiting
     * behind other work. Retries not started before that deadline remain owed. Within it, wait for a key's in-flight
     * operation only through the remainder of its own hang bound (one given up already is not waited for), so a close
     * lets a late landing's repair run without multiplying the wait by the number of keys. Timeout-owed burials are
     * awaited as well, using the same deadline, even when every physical chain has already outlasted its own bound.
     */
    flush: async () => {
      const until = Date.now() + writeTimeoutMs;
      const waitUntil = async (work, deadline = until) => {
        const remaining = deadline - Date.now();
        if (remaining <= 0) return false;
        let timer;
        try {
          return await Promise.race([work.then(() => true, () => true),
            new Promise(resolve => { timer = setTimeout(() => resolve(false), remaining); timer.unref?.(); })]);
        } finally { clearTimeout(timer); }
      };
      try {
        for (const [id, item] of [...dirty]) if (item.entry === null) retry(id, until);
        for (;;) {
          if (!await waitUntil(pending)) return;
          if (chains.size === 0) return;
          const deadline = Math.min(until, flying.size > 0 ? Math.max(...[...flying].map(flight => flight.at)) + writeTimeoutMs : until);
          if (!await waitUntil(Promise.allSettled([...chains.values()]), deadline)) return;
        }
      } finally {
        // Chains may be hung or absent while an outstanding burial is still writing. In particular, a close
        // after settle returned store_io must not return immediately and race the first stone with process exit.
        while (burials.size && await waitUntil(Promise.allSettled([...burials.values()]))) { /* include later queued stones */ }
        if (allFlight) allCloseRequested = true; // the admitted step releases its cursor when it eventually settles
        else {
          const closing = closeAllCursor();
          if (allForgetting && !allDone) beginAllCycle();
          await waitUntil(closing);
        }
      }
    },
    /**
     * What an act typed, at its dispatch (a fill's or a submit's value, a dispatch's caller values, a refine's bounds
     * (`values`); a primed address (`urls`: its path and query words); a press's key — one printable character extends
     * its consumer's key run, any other act of that consumer ends it): fed synchronously by the arms, before the input is
     * sent. `consumer` names the run: the envelope's consumer id, else the session identity (fix round 5).
     */
    noteTyped(input) {
      try {
        const prior = input?.op === 'press' ? typed.runOf(input.consumer) : '';
        typed.note(input);
        if (!input || typeof input !== 'object' || Array.isArray(input)) { loseSealed(); return; }
        if (input.op === 'press' && typeof input.key === 'string' && input.key.length === 1 && prior.length >= 256) loseSealed();
        queueSealed([input.values, input.urls, input.op === 'press' ? input.key : null, typed.runOf(input.consumer)]);
      } catch { typed.lose(); loseSealed(); }
    },
    // Vault values, including short ones, stay out of the ordinary typed-word pools.
    noteSealedTyped(values) {
      try {
        const list = Array.isArray(values) ? values : [values];
        if (list.length > 256 || list.some(value => value === null || value === undefined ||
          !['string', 'number', 'boolean'].includes(typeof value) || typeof value === 'number' && !Number.isFinite(value))) { loseSealed(); return; }
        queueSealed(list);
      } catch { loseSealed(); }
    },
    sealedTypedCheckpoint() { return sealedSequence; },
    withSealedTyped(through, work) {
      if (!Number.isSafeInteger(through) || through < 0 || through > sealedSequence || typeof work !== 'function') { loseSealed(); return; }
      const previous = sealedScope;
      sealedScope = true;
      try {
        while (sealedPending.length && sealedPending[0].sequence <= through) {
          const next = sealedPending.shift();
          sealedPendingChars -= next.chars; sealedPendingNodes -= next.nodes;
          sealedTypedIndex.note(next.values);
        }
        return work();
      } finally { sealedScope = previous; }
    },
    bindSealedDigest(fn) { sealedTypedIndex.bind(fn); },
    sealedTyped(spec) { return !sealedScope || sealedPending.length > 0 || typed.lost || sealedTypedIndex.hit(spec); },
    sealedTypedContains(words) { return !sealedScope || sealedPending.length > 0 || typed.lost || sealedTypedIndex.contains(words); },
    /** The typed values are no longer known (a reply the log shed, a capture that threw): the memory is silent from now on. */
    typedLost() { typed.lose(); loseSealed(); },
    /** Whether words carry a value typed in this session (true whenever the memory cannot tell). */
    typedWords(words) { try { return typed.hit(words); } catch { return true; } },
    typedContains(words) { try { return typed.contains(words); } catch { return true; } },
    /**
     * The entry for a pre-act key on a site, with whether it binds and the read a bound entry takes (`read`: its words, its
     * wait bounded by the learned limit); null when the memory has nothing for it, what it has was learned on another
     * origin (an entry never binds off the page origin it was learned on), its words carry a value typed in this session,
     * or the typed values are no longer known.
     */
    /**
     * BUNDLE31: whether this site has any memory at all (its directory exists under custody): one lstat, so a describe of a
     * site with no memory looks nothing up. False whenever the memory cannot tell (a refused directory, the typed set lost).
     */
    hasSite({ site } = {}) {
      try {
        if (typed.lost || !siteOK(site)) return false;
        const state = directoryStateNow(path.join(directory, confirmMemoryDirectoryName(site)));
        return state !== null && state !== false;
      } catch { return false; }
    },
    recall({ site, pre, keyId, origin } = {}) {
      try {
        if (typed.lost) return answer(null);
        const place = locate(site, pre);
        if (!place || sealingSites.has(place.dir) || !HEX4.test(keyId) || !confirmMemoryOrigin(origin) || placeRefused(place)) return answer(null);
        const entry = stateOf(place, pre, keyId);
        if (!entry || entry.origin !== originFor(site, origin, entry.spec) || typed.contains(confirmSpecWords(entry.spec))) return answer(null);
        return answer({ ...entry, bindable: confirmMemoryBindable(entry), read: learnedConfirmSpec(entry.spec) });
      } catch { return answer(null); }
    },
    /**
     * A named read settled: confirmed creates the entry (or replaces one of another predicate or control, or counts one
     * of the same); not observed counts against the same predicate on the same control and nothing else. The state
     * changes now; the promise settles when the file has followed.
     */
    learn({ site, origin, pre, control, keyId, spec, settlement } = {}) {
      try {
        const place = locate(site, pre);
        if (!place || !HEX16.test(control) || control === pre || !HEX4.test(keyId) || !['confirmed', 'not_observed'].includes(settlement)) return answer({ ok: false, reason: 'input' });
        if (!confirmMemoryOrigin(origin)) return answer({ ok: false, reason: 'origin' });
        const named = specOf(spec);
        if (sealingSites.has(place.dir) && !sealedSpecValid(named)) return answer({ ok: false, reason: 'sealing' });
        if (!named || typeof named !== 'object' || !(confirmSpecRememberable(named) || sealedSpecValid(named)) || !validateSpec(named)) return answer({ ok: false, reason: 'spec' });
        const storedOrigin = originFor(site, origin, named);
        if (!storedOrigin) return answer({ ok: false, reason: 'origin' });
        if (typed.lost || typed.contains(confirmSpecWords(named))) return answer({ ok: false, reason: 'typed' });
        if (placeRefused(place)) { counts.refused += 1; return answer({ ok: false, reason: 'link' }); }
        const existing = stateOf(place, pre, keyId);
        const same = existing !== null && existing.control === control && existing.origin === storedOrigin && sameConfirmSpec(existing.spec, named);
        let next, action;
        if (settlement === 'not_observed') {
          if (!same) return answer({ ok: true, action: 'ignored' });
          next = foldConfirmMemory(existing, { outcome: 'not_observed', at: now() }); action = next === null ? 'discarded' : 'counted';
        } else if (same) {
          next = foldConfirmMemory(existing, { outcome: 'confirmed', at: now() }); action = next === null ? 'discarded' : 'counted';
        } else {
          next = confirmMemoryEntry({ pre, control, keyId, origin: storedOrigin, spec: named, at: now() }); action = existing === null ? 'created' : 'replaced';
        }
        const gen = nextGeneration(), written = next === null ? null : storedOf(next, gen);
        if (next !== null && written === null) {
          // Over the bound: never written. A fresh predicate is refused (the state as it was); a count that would
          // outgrow the bound discards the entry.
          if (action === 'created' || action === 'replaced') return answer({ ok: false, reason: 'size' });
          next = null; action = 'discarded';
        }
        if (action === 'created') void serialize(() => sweepAtLimit(place, keyId)).catch(() => {});
        return persist(place, next, written?.text, gen).then(ok => (ok ? { ok: true, action } : { ok: false, reason: 'store_io', action }));
      } catch { return answer({ ok: false, reason: 'store_io' }); }
    },
    /** A learned read settled on the entry it bound (confirmed, not observed, unknown), or the live act did not key to it (mismatch). */
    settle({ site, pre, control, keyId, outcome } = {}) {
      try {
        if (allForgetting) return answer({ ok: true, action: 'ignored' });
        const place = locate(site, pre);
        if (!place || !HEX16.test(control) || !HEX4.test(keyId) || !CONFIRM_MEMORY_OUTCOMES.includes(outcome)) return answer({ ok: false, reason: 'input' });
        if (placeRefused(place)) return answer({ ok: false, reason: 'link' });
        const existing = stateOf(place, pre, keyId);
        if (existing === null || existing.control !== control) return answer({ ok: true, action: 'ignored' });
        let next = foldConfirmMemory(existing, { outcome, at: now() });
        const gen = nextGeneration(), written = next === null ? null : storedOf(next, gen);
        if (written === null) next = null;
        return persist(place, next, written?.text, gen).then(ok => (ok ? { ok: true, action: next === null ? 'discarded' : 'counted' } : { ok: false, reason: 'store_io' }));
      } catch { return answer({ ok: false, reason: 'store_io' }); }
    },
    /**
     * ACCOUNT33: what was kept in words for a site before the log knew it as an account site, sealed: each plain entry under
     * the current key rewritten through the store's own state and write (`seal(spec)`: the sealed spec; null: its words may
     * not be kept, the entry goes). Answers how many were sealed and how many could not be (`failed`: retried by the caller).
     */
    sealSite({ site, keyId, seal, discardLegacy = false } = {}) {
      if (!siteOK(site) || !maskedOrigin(site) || !HEX4.test(keyId) || typeof seal !== 'function') return answer({ ok: false, reason: 'input' });
      if (allForgetting) return answer({ ok: true, sealed: 0, failed: 0 });
      const dir = path.join(directory, confirmMemoryDirectoryName(site));
      if (siteSeals.has(dir)) return siteSeals.get(dir);
      sealingSites.add(dir);
      const flight = (async () => {
        try {
          const rootState = directoryState(directory, true), siteState = rootState === true ? directoryState(dir, true) : rootState;
          if (rootState === false || siteState === false) return { ok: false, reason: 'link' };
          // Authoritative entries can precede both directories and filenames. Disk alone is not the inventory.
          const names = new Set(), prefix = `${path.basename(dir)}/`;
          for (const states of [latest, dirty, cache]) {
            for (const id of states.keys()) if (id.startsWith(prefix)) names.add(`${id.slice(-16)}.json`);
          }
          if (rootState === true && siteState === true) {
            try { for (const name of await limit(fs.readdir(dir))) if (ENTRY_NAME.test(name)) names.add(name); }
            catch (error) { if (error?.code !== 'ENOENT') return { ok: false, reason: 'store_io' }; }
          }
          let sealed = 0, failed = 0, looked = 0;
          for (const name of names) {
            if (++looked % 16 === 0) await new Promise(resolve => { setImmediate(resolve); });
            const pre = name.slice(0, 16), place = placeOf(dir, pre), entry = stateOf(place, pre, keyId);
            if (entry === null) continue;
            const legacy = sealedSpecValid(entry.spec) && entry.spec.sealed.v !== 2;
            if (sealedSpecValid(entry.spec) && entry.origin === maskedOrigin(site) && !(legacy && discardLegacy)) continue;
            let spec = null;
            try { spec = legacy && discardLegacy ? null : sealedSpecValid(entry.spec) ? entry.spec : seal(entry.spec); } catch { spec = null; }
            const next = sealedSpecValid(spec) ? { ...entry, origin: maskedOrigin(site), spec } : null;
            const gen = nextGeneration(), written = next === null ? null : storedOf(next, gen);
            if (await persist(place, written === null ? null : next, written?.text, gen)) sealed += 1; else failed += 1;
          }
          if (failed === 0) sealingSites.delete(dir);
          return { ok: failed === 0, sealed, failed };
        } catch { return { ok: false, reason: 'store_io' }; }
      })().finally(() => siteSeals.delete(dir));
      siteSeals.set(dir, flight);
      return flight;
    },
    /**
     * Every entry of one origin on a site removed. The state forgets them now; the files follow (one that cannot go now — refused, or a key with an
     * operation in flight — is buried under a tombstone and stays a dirty null until it can: fix round 6). Answers what
     * it removed and what it could not (`removed`, `failed`: entry files; a temporary file is neither). A failed scan
     * retains known matching deletions too (round 9). Round 10: every unreadable entry is owed, even a cold key whose
     * origin is unknown; its unbounded tombstone buries any generation. Custody is checked before reading. Every
     * incomplete forget answers ok:false; failed counts entry files only (not temporaries or an unreadable listing).
     */
    forgetOrigin: input => forget(input),
    /** Every origin on a site, coalesced into one deletion scan. */
    forgetSite: ({ site } = {}) => forget({ site }, true),
    /** Overflow cleanup: permanently silent, one known/disk site per call, failed work retained for the next pass. */
    forgetAllStep,
  });
}
