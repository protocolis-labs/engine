import { constants, createReadStream, createWriteStream, existsSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, renameSync, statSync, unlinkSync } from 'node:fs';
import { copyFile } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { assertAgentDownloadPath, dropExecuteBits, markDownloaded, publishDownload, DOWNLOAD_PLACE_REFUSED } from './apc-download-write.mjs';

const MAX_BYTES = 256 * 1024 * 1024;
const HOLD_MS = 30_000;
const STALLED_MS = 3_000;
const safeName = value => `${value ?? ''}`.normalize('NFKC').replace(/[/\\:\u0000-\u001f]+/gu, '_')
  .replace(/^\.+/u, '_').slice(0, 180) || 'download';
const remove = target => { try { unlinkSync(target); } catch (error) { if (error.code !== 'ENOENT') throw error; } };

// DLACCT29: the account lane names a download the same way, and clears only this slot's own files.
export function suggestedDownloadFilename(download) {
  try { return safeName(download.suggestedFilename()); }
  catch { return 'download'; }
}

// Only files owned by this slot: never sweep unrelated download-directory data.
export function clearDownloadFiles(directory) {
  let files;
  try { files = readdirSync(directory, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  for (const file of files) {
    if ((file.isFile() || file.isSymbolicLink()) && (file.name === 'held-download'
      || /^held-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(file.name))) {
      remove(path.join(directory, file.name));
    }
  }
}

// Only the exact APC slot in a dead sibling owner's directory is ours to
// remove. Unknown processes, symlinks and every other file stay untouched.
function removeDeadOwnerSlots(directory) {
  const root = path.dirname(directory);
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const match = /^warm-[a-z0-9]+-([1-9][0-9]*)$/u.exec(entry.name);
    if (!entry.isDirectory() || !match) continue;
    const pid = Number(match[1]);
    if (!Number.isSafeInteger(pid) || pid === process.pid) continue;
    try { process.kill(pid, 0); continue; }
    catch (error) { if (error.code !== 'ESRCH') continue; }
    const stale = path.join(root, entry.name, 'held-download');
    try { if (lstatSync(stale).isFile()) remove(stale); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

export function createDownloadSlot(directory, { supersededMs = Number(process.env.APC_DOWNLOAD_SUPERSEDED_MS ?? 8_000) } = {}) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  removeDeadOwnerSlots(directory);
  const slot = path.join(directory, 'held-download');
  let generation = 0;
  let closed = false;
  let held = null;
  let active = null;
  let latest = null;
  // A later act may hand the browser a file after its own reply. Only saves
  // wait for that possibility; ordinary acts keep their existing settlement.
  const windowMs = Number.isFinite(supersededMs) ? Math.min(30_000, Math.max(0, supersededMs)) : 8_000;
  let lastAct = null;
  let changed = Promise.withResolvers();
  const notify = () => { changed.resolve(); changed = Promise.withResolvers(); };
  const pending = new Set();
  // A new session cannot inherit an orphaned slot or its temporaries from an earlier owner.
  clearDownloadFiles(directory);

  function beginAct(op) {
    lastAct = { fromAct: { op, at: new Date().toISOString() }, generation, end: Infinity };
    notify();
    return lastAct;
  }

  function endAct(act) {
    if (!act || act.end !== Infinity) return;
    act.end = Date.now() + windowMs;
    notify();
  }

  function invalidate() {
    generation += 1;
    held = null;
    latest = null;
    active?.abort('the download was replaced by a newer download');
    active = null;
    remove(slot);
    notify();
  }

  // Receipt publication is immediate. Retention is independent of an act's
  // deadline, so a caller may finish its notice and return while bytes arrive.
  function receive(download, options = {}) {
    invalidate();
    const suggestedFilename = suggestedDownloadFilename(download);
    const fromAct = options.fromAct ?? lastAct?.fromAct;
    const handle = { receipt: { received: true, suggestedFilename, ...(fromAct ? { fromAct } : {}),
      saved: false, held: false, pending: true } };
    // DOCREAD0105: the download itself, kept beside the file (its address is asked of it only when readDocument reads it),
    // and this download's own handle (what a receipt's readDocument call names; never in a receipt's JSON): random, so
    // never the same for two downloads of a session, a restarted slot's included (the generation restarts at 0).
    handle.download = download;
    handle.token = randomUUID().replaceAll('-', '').slice(0, 16);
    latest = handle;
    const controller = new AbortController();
    active = controller;
    const completion = Promise.withResolvers();
    handle.done = completion.promise;
    let started = false;
    handle.start = () => {
      if (started) return handle.done;
      started = true;
      controller.signal.removeEventListener('abort', handle.start);
      retain(download, handle, controller, current, options).then(receipt => {
        handle.receipt = receipt;
        completion.resolve(receipt);
      });
      return handle.done;
    };
    const current = generation;
    // An act starts retention after collecting its notice. Replacement or
    // close must still cancel and release a download that has not started.
    controller.signal.addEventListener('abort', handle.start, { once: true });
    if (!options.defer) handle.start();
    return handle;
  }

  async function retain(download, handle, controller, current, { deadlineAtMs, signal, progress } = {}) {
    // The local drivers expose their artifact path before path() finishes.
    // Chromium writes the partial sibling; no protocol policy is changed.
    const artifactPath = download?._artifact?._initializer?.absolutePath;
    if (typeof progress !== 'function' && typeof artifactPath === 'string' && path.isAbsolute(artifactPath)) {
      progress = () => {
        let receivedBytes = 0;
        for (const candidate of [artifactPath, `${artifactPath}.crdownload`]) {
          try { receivedBytes = Math.max(receivedBytes, statSync(candidate).size); }
          catch (error) { if (error.code !== 'ENOENT') throw error; }
        }
        return { receivedBytes };
      };
    }
    const { pending: _pending, ...receipt } = handle.receipt;
    const end = Math.min(Number.isFinite(deadlineAtMs) ? deadlineAtMs : Infinity, Date.now() + HOLD_MS);
    let timer, monitor;
    let lastBytes = 0, lastProgress = Date.now();
    const aborted = Symbol('aborted');
    const cancel = () => controller.abort('the download was cancelled');
    const onAbort = () => { Promise.resolve().then(() => download.cancel?.()).catch(() => {}); };
    controller.signal.addEventListener('abort', onAbort, { once: true });
    const failed = error => ({ ...receipt, code: 'download_failed', error: String(error).slice(0, 160) });
    const cancelled = () => failed(controller.signal.reason ?? 'the download was cancelled');
    const observe = () => {
      let value;
      try { value = typeof progress === 'function' ? progress() : null; } catch { return; }
      if (!value) return;
      if (value.totalBytes > MAX_BYTES || value.receivedBytes > MAX_BYTES) {
        controller.abort(`the download exceeds ${MAX_BYTES} bytes`);
      } else if (value.state === 'canceled' || value.state === 'cancelled' || value.state === 'interrupted') {
        controller.abort('the download was interrupted before it finished');
      } else if (value.receivedBytes > lastBytes || value.state === 'completed') {
        lastBytes = value.receivedBytes ?? lastBytes;
        lastProgress = Date.now();
      } else if (Date.now() - lastProgress >= STALLED_MS) {
        controller.abort('the download made no progress for 3 seconds and was cancelled');
      }
    };
    try {
      if (controller.signal.aborted) { onAbort(); return cancelled(); }
      if (closed) return failed('the session is closed');
      if (signal?.aborted) cancel();
      else if (end <= Date.now()) controller.abort('the download exceeded its retention time limit and was cancelled');
      else {
        signal?.addEventListener?.('abort', cancel, { once: true });
        timer = setTimeout(() => controller.abort('the download exceeded its retention time limit and was cancelled'), end - Date.now());
        if (typeof progress === 'function') {
          observe();
          monitor = setInterval(observe, 100);
        }
      }
      if (controller.signal.aborted) return cancelled();
      const source = await Promise.race([
        Promise.resolve().then(() => download.path()),
        new Promise(resolve => controller.signal.addEventListener('abort', () => resolve(aborted), { once: true })),
      ]);
      if (source === aborted || controller.signal.aborted || closed || current !== generation) return cancelled();
      if (typeof source !== 'string') return failed('the download has no local file');
      const stat = statSync(source);
      if (!stat.isFile()) return failed('the download is not a regular file');
      if (stat.size > MAX_BYTES) {
        controller.abort(`the download exceeds ${MAX_BYTES} bytes`);
        return { ...cancelled(), bytes: stat.size };
      }
      const temporary = path.join(directory, `held-${randomUUID()}`);
      let bytes = 0;
      pending.add(temporary);
      try {
        const fd = openSync(temporary, 'wx', 0o600);
        const limit = new Transform({ transform(chunk, _encoding, callback) {
          bytes += chunk.length;
          callback(bytes > MAX_BYTES ? new Error(`larger than ${MAX_BYTES} bytes`) : null, chunk);
        } });
        await pipeline(createReadStream(source), limit, createWriteStream(temporary, { fd, autoClose: true }), { signal: controller.signal });
        if (controller.signal.aborted || closed || current !== generation) return cancelled();
        renameSync(temporary, slot);
        held = { suggestedFilename: receipt.suggestedFilename, fromAct: receipt.fromAct, bytes, download: handle.download ?? null, token: handle.token };
        return { ...receipt, bytes, held: true };
      } finally { pending.delete(temporary); remove(temporary); }
    } catch (error) {
      return controller.signal.aborted ? cancelled()
        : failed(`the download could not be retained: ${error?.message ?? error}`);
    } finally {
      clearTimeout(timer);
      clearInterval(monitor);
      signal?.removeEventListener?.('abort', cancel);
      controller.signal.removeEventListener('abort', onAbort);
      if (active === controller) active = null;
      Promise.resolve().then(() => download.delete?.()).catch(() => {});
    }
  }

  async function wait(handle, timeoutMs = 300) {
    if (!handle) return null;
    if (handle.receipt.pending !== true) return handle.receipt;
    let timer;
    try {
      return await Promise.race([handle.done, new Promise(resolve => {
        timer = setTimeout(() => resolve(handle.receipt), Math.max(0, timeoutMs));
      })]);
    } finally { clearTimeout(timer); }
  }

  async function save(destination, { timeoutMs = windowMs + 1_000, deadlineAtMs, signal } = {}) {
    const opEnd = Number.isFinite(deadlineAtMs) ? deadlineAtMs : Infinity;
    const stopped = () => signal?.aborted || Date.now() >= opEnd;
    const refusal = () => ({ ok: false, saved: false, code: 'download_save_stopped',
      error: 'the download save was stopped before publication; nothing was saved' });
    const aborted = Promise.withResolvers();
    const onAbort = () => aborted.resolve();
    // Both the superseded window and a pending transfer belong to this save's
    // operation. Cancelling the save leaves retention available for a later op.
    const waitFor = async (promise, end) => {
      let timer;
      try {
        await Promise.race([promise, aborted.promise, new Promise(resolve => {
          timer = setTimeout(resolve, Math.max(0, end - Date.now()));
        })]);
      } finally { clearTimeout(timer); }
    };
    try {
      signal?.addEventListener?.('abort', onAbort, { once: true });
      if (stopped()) return refusal();
      assertAgentDownloadPath(destination);
      const saveEnd = Math.min(opEnd, Date.now() + Math.min(windowMs + 1_000, Math.max(0, timeoutMs)));
      const superseded = () => lastAct && lastAct.generation === generation && Date.now() < lastAct.end;
      let transferEnd = null;
      while (!closed && !stopped() && Date.now() < saveEnd) {
        if (superseded()) {
          await waitFor(changed.promise, Math.min(lastAct.end, saveEnd));
        } else if (latest?.receipt.pending === true) {
          // Replacements share this bound; they never restart a slow save.
          transferEnd ??= Math.min(saveEnd, Date.now() + 1_000);
          if (Date.now() >= transferEnd) break;
          await waitFor(latest.done, transferEnd);
        } else break;
      }
      if (stopped()) return refusal();
      if (!closed && superseded()) return { ok: false, code: 'download_pending',
        error: 'a later act may still produce a download; try saving again after its download window closes' };
      if (closed || latest === null) return { ok: false, code: 'no_held_download', error: 'there is no held download' };
      if (latest.receipt.pending === true) return { ok: false, ...latest.receipt, code: 'download_pending',
        error: 'the latest download is still pending; try saving it again after it finishes' };
      if (held === null) return { ok: false, ...latest.receipt, code: 'download_failed' };
      let target = destination;
      if (existsSync(destination) && statSync(destination).isDirectory()) {
        const { name, ext } = path.parse(held.suggestedFilename);
        target = path.join(destination, held.suggestedFilename);
        for (let copy = 1; existsSync(target) && copy < 1_000; copy += 1) {
          target = path.join(destination, `${name} (${copy})${ext}`);
        }
      }
      if (existsSync(target)) return { ok: false, code: 'download_target_exists', error: 'the target file exists; name a new file or a directory' };
      assertAgentDownloadPath(target);
      if (stopped()) return refusal();
      if (Date.now() >= saveEnd) return { ok: false, saved: false, code: 'download_pending',
        error: 'the download save reached its time limit; nothing was saved' };
      const saving = held;
      const current = generation;
      const temporary = path.join(path.dirname(target), `.apc-download-${randomUUID()}.tmp`);
      let owned = true, published = false, identity;
      const rollback = () => {
        if (!published) return;
        // Never remove a different file installed by another writer.
        try {
          const now = lstatSync(target, { bigint: true });
          if (now.dev === identity.dev && now.ino === identity.ino) remove(target);
        } catch (error) { if (error.code !== 'ENOENT') throw error; }
        published = false;
      };
      try {
        // Native asynchronous copy keeps deadline/socket callbacks runnable.
        // It cannot be interrupted in the worker pool: drain it before cleanup,
        // and use the op's signal to forbid publication after cancellation.
        // Nothing at the caller's destination exists while copying.
        try { await copyFile(slot, temporary, constants.COPYFILE_EXCL); }
        catch (error) { if (error.code === 'EEXIST') owned = false; throw error; }
        if (stopped() || closed || current !== generation) return refusal();
        identity = lstatSync(temporary, { bigint: true });
        if (!identity.isFile() || identity.size > BigInt(MAX_BYTES) || identity.size !== BigInt(saving.bytes)) {
          throw new Error('the held download changed while copying');
        }
        dropExecuteBits(temporary); // DOWNLOADPLACES01431: a saved download is never executable
        assertAgentDownloadPath(target);
        if (stopped()) return refusal();
        // Only these metadata operations are synchronous. No await separates
        // the live-op check, exclusive publication, cleanup and success reply.
        // DOWNLOADPLACES01431 round 2: a hard link, else (FAT, exFAT) an exclusive copy; rollback knows the file it made.
        identity = publishDownload(temporary, target);
        published = true;
        remove(temporary);
        if (stopped()) { rollback(); return refusal(); }
        markDownloaded(target); // DOWNLOADPLACES01431 ruling 7
        return { ok: true, path: target, bytes: saving.bytes, suggestedFilename: saving.suggestedFilename, fromAct: saving.fromAct, saved: true };
      } catch (error) {
        rollback();
        if (stopped()) return refusal();
        throw error;
      } finally { if (owned) remove(temporary); }
    } catch (error) {
      // DOWNLOADPLACES01431: the place refusal keeps its own code, its whole line and the place it suggests.
      if (error?.code === DOWNLOAD_PLACE_REFUSED) return { ok: false, code: DOWNLOAD_PLACE_REFUSED, error: String(error.message).slice(0, 400),
        ...(typeof error.suggestedPath === 'string' ? { suggestedPath: error.suggestedPath } : {}) };
      return { ok: false, code: error.code === 'EEXIST' ? 'download_target_exists' : 'download_save_failed',
        error: String(error?.message ?? error).slice(0, 160) }; }
    finally { signal?.removeEventListener?.('abort', onAbort); }
  }

  // DLACCT29: the account lane drops what it held (a new document) without closing the slot.
  function clear() {
    invalidate();
    for (const temporary of pending) { try { remove(temporary); } catch {} }
  }

  function close() { closed = true; clear(); }

  function busy() { return !closed && (active !== null || pending.size > 0 || latest?.receipt?.pending === true); }
  function hasHeld() { return !closed && held !== null; }

  // DOCREAD0105: what the slot holds now, for readDocument to read in place (never copied, never saved): the file and its
  // facts, waited for while the latest download still arrives (to the caller's deadline, 10 s at most); null when nothing
  // is held. It starts nothing and changes nothing: an act's own retention and every receipt stay as they are.
  async function current({ deadlineAtMs } = {}) {
    if (closed || latest === null) return null;
    if (latest.receipt.pending === true && latest.done) {
      const end = Math.min(Number.isFinite(deadlineAtMs) ? deadlineAtMs : Infinity, Date.now() + 10_000);
      let timer;
      try { await Promise.race([latest.done, new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, end - Date.now())); })]); }
      finally { clearTimeout(timer); }
    }
    if (closed || held === null || latest.receipt.pending === true) return null;
    let url = null;
    try { url = typeof held.download?.url === 'function' ? `${held.download.url()}`.slice(0, 4096) : null; } catch { url = null; }
    return { path: slot, bytes: held.bytes, suggestedFilename: held.suggestedFilename, fromAct: held.fromAct, url, token: held.token };
  }

  return { beginAct, endAct, receive, wait, invalidate, clear, hold: (download, options) => receive(download, options).done, save, close, busy, hasHeld, current };
}

// Runtime replacement keeps the session's file. Owner exit is the session's
// close boundary; synchronous cleanup also covers signal-driven shutdown.
const sessions = new Map();
process.once('exit', () => {
  for (const slot of sessions.values()) { try { slot.close(); } catch {} }
});
export function sessionDownloadSlot(directory) {
  if (!sessions.has(directory)) sessions.set(directory, createDownloadSlot(directory));
  return sessions.get(directory);
}
