// REQUEST33: the store of settled pairs, out of the warm owner: writes run in the coordinator, which has no failure log.
// Keyed on the method and both address templates under this installation's key, so a rebuild of the client code keeps
// the history (an operation token moves with its source offset). Rows hold the keyed digest and closed tokens only.
// Private to the installation: account-lane by nature, never exported, imported or shared; there is no path out of here.
import { createHmac, randomBytes } from 'node:crypto';
import { appendFileSync, chmodSync, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, writeSync } from 'node:fs';
import path from 'node:path';

import { apcSettingsPath } from './apc-settings.mjs';
import { drainSteps } from './after-delivery-slices.mjs';
import { requestPairing, requestPairingAddress, requestPairingBundles, requestPairingHistoryBuilder, requestPairingProvenance } from './pure/request-pairing-record.mjs';

const MAX_BYTES = 8 * 1024 * 1024;
const owned = (stat, kind) => (kind === 'dir' ? stat.isDirectory() : stat.isFile()) && !stat.isSymbolicLink()
  && (stat.mode & 0o077) === 0 && stat.uid === process.getuid?.() && (kind === 'dir' || stat.nlink === 1);

export function requestPairingStoreDirectory({ settingsPath = apcSettingsPath() } = {}) {
  return path.join(path.dirname(settingsPath), 'request-pairing');
}
function checkedDirectory(root) {
  mkdirSync(root, { recursive: true, mode: 0o700 });
  try { chmodSync(root, 0o700); } catch { /* platform without chmod semantics */ }
  if (!owned(lstatSync(root), 'dir')) throw Object.assign(new Error('store directory'), { code: 'request_pairing_store_unsafe' });
}
function installationKey(root) {
  const file = path.join(root, 'key');
  let fd;
  try { fd = openSync(file, 'wx', 0o600); writeSync(fd, randomBytes(32).toString('hex')); closeSync(fd); fd = undefined; } catch (error) { if (fd !== undefined) closeSync(fd); if (error?.code !== 'EEXIST') throw error; }
  if (!owned(lstatSync(file), 'file')) throw Object.assign(new Error('store key'), { code: 'request_pairing_store_unsafe' });
  return Buffer.from(readFileSync(file, 'utf8').trim(), 'hex');
}
/** The pair's identity: method and templates, the origin inside them. No token, no argument value. */
export function requestPairingKey(key, { writeMethod, writeTemplate, readTemplate }) {
  const write = requestPairingAddress(writeTemplate);
  const read = requestPairingAddress(readTemplate);
  if (!write || !read || write.origin !== read.origin || !/^[A-Z]{3,7}$/u.test(writeMethod ?? '')) return null;
  return createHmac('sha256', key).update(JSON.stringify(['apc-request-pairing.v2', write.origin, writeMethod, write.template, read.template])).digest('hex').slice(0, 16);
}
const VERDICT = { confirmed: 'ok', not_observed: 'unconfirmed', unknown: 'unknown' };
const MAX_CANDIDATE_ROWS = 256;
// PROBE33: the file is read, folded and keyed in pieces this size, so a caller that can stop between them stops about
// every millisecond of work. The synchronous forms drain the same pieces.
const READ_CHUNK_BYTES = 64 * 1024;
const FOLD_BATCH_ROWS = 512;
const KEY_BATCH = 32;

export function createRequestPairingStore({ root = requestPairingStoreDirectory(), clock = Date.now } = {}) {
  const file = path.join(root, 'pairs.ndjson');
  let revision = 0;
  const listeners = new Set();
  // Every row of the file, or none when it cannot be read whole, and how many bytes that was. Chunks are cut at newlines
  // before they are decoded.
  function* readRowsSteps() {
    let fd;
    try {
      if (!owned(lstatSync(file), 'file')) return { rows: [], bytes: 0 };
      fd = openSync(file, 'r');
      const buffer = Buffer.allocUnsafe(READ_CHUNK_BYTES);
      const rows = [];
      let tail = null, total = 0;
      const parse = bytes => {
        for (const line of bytes.toString('utf8').split('\n')) {
          if (!line) continue;
          try { rows.push(JSON.parse(line)); } catch { /* a torn or foreign line is skipped, as before */ }
        }
      };
      for (;;) {
        const count = readSync(fd, buffer, 0, READ_CHUNK_BYTES, null);
        if (count === 0) break;
        total += count;
        let chunk = Buffer.from(buffer.subarray(0, count));
        if (tail) { chunk = Buffer.concat([tail, chunk]); tail = null; }
        const end = chunk.lastIndexOf(0x0a);
        if (end < 0) { tail = chunk; continue; }
        if (end < chunk.length - 1) tail = chunk.subarray(end + 1);
        parse(chunk.subarray(0, end));
        yield;
      }
      if (tail?.length) parse(tail);
      return { rows, bytes: total };
    } catch { return { rows: [], bytes: 0 }; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } }
  }
  const read = () => drainSteps(readRowsSteps()).rows;
  function* historiesSteps(pairs) {
    try {
      checkedDirectory(root);
      const key = installationKey(root);
      yield;
      const { rows } = yield* readRowsSteps();
      const builder = requestPairingHistoryBuilder();
      for (let index = 0; index < rows.length; index += 1) {
        builder.add(rows[index]);
        if ((index + 1) % FOLD_BATCH_ROWS === 0) yield;
      }
      builder.prepare();
      yield;
      while (!builder.fold(FOLD_BATCH_ROWS)) yield;
      const fold = builder.result();
      const histories = [];
      for (const pair of pairs) {
        const control = requestPairingKey(key, pair);
        const entry = control ? fold.get(control) ?? null : null;
        histories.push(entry ? { ...entry, bundles: requestPairingBundles(entry), provenance: requestPairingProvenance({ history: entry }) } : null);
        if (histories.length % KEY_BATCH === 0) yield;
      }
      return histories;
    } catch { return pairs.map(() => null); }
  }
  // The control keys of the rows between two offsets: what another writer added since a read.
  function keysBetween(from, to) {
    const keys = new Set();
    let fd;
    try {
      fd = openSync(file, 'r');
      const bytes = Buffer.alloc(Math.max(0, to - from));
      const count = readSync(fd, bytes, 0, bytes.length, from);
      for (const line of bytes.subarray(0, count).toString('utf8').split('\n')) {
        try { const key = JSON.parse(line)?.control?.key; if (key) keys.add(key); } catch { /* torn or foreign */ }
      }
    } catch { /* nothing more to learn */ } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } }
    return keys;
  }
  function* recordCandidatesSteps(candidates) {
    try {
      checkedDirectory(root);
      const key = installationKey(root);
      yield;
      const { rows, bytes } = yield* readRowsSteps();
      const seen = new Set();
      for (let index = 0; index < rows.length; index += 1) {
        seen.add(rows[index]?.control?.key);
        if ((index + 1) % FOLD_BATCH_ROWS === 0) yield;
      }
      const lines = [];
      const list = (Array.isArray(candidates) ? candidates : []).slice(0, MAX_CANDIDATE_ROWS);
      for (const [position, item] of list.entries()) {
        const control = requestPairingKey(key, item);
        const pairing = requestPairing({ source: 'probed', settlement: 'candidate', relation: item.relation, verdict: 'unconfirmed', basis: item.basis, context: 'explore' });
        if (control && pairing && !seen.has(control)) {
          seen.add(control);
          lines.push({ control, text: JSON.stringify({ kind: 'request', at: new Date(clock()).toISOString(), control: { key: control, role: 'request' }, pairing }) });
        }
        if ((position + 1) % KEY_BATCH === 0) yield;
      }
      if (lines.length === 0) return 0;
      // From here to the write there is no suspension. If the file is not the size it was read at, another writer got in
      // between two slices: what it wrote is read and not written twice.
      const fd = openSync(file, 'a', 0o600);
      try {
        const stat = fstatSync(fd);
        if (!owned(stat, 'file')) return 0;
        const known = stat.size === bytes ? null : keysBetween(stat.size < bytes ? 0 : bytes, stat.size);
        const fresh = known ? lines.filter(line => !known.has(line.control)) : lines;
        if (fresh.length === 0) return 0;
        appendFileSync(fd, `${fresh.map(line => line.text).join('\n')}\n`);
        return fresh.length;
      } finally { closeSync(fd); }
    } catch { return 0; }
  }
  return Object.freeze({
    // In-memory settlement generation; reading it never touches disk or folds rows.
    get revision() { return revision; },
    // Weak listeners belong to live session/page snapshots, not the installation lifetime.
    onRecord(listener) {
      for (const reference of listeners) if (!reference.deref()) listeners.delete(reference);
      listeners.add(new WeakRef(listener));
    },
    /** One settled pair. Answers false, never throws: the record does not answer for the act. */
    record(outcome) {
      try {
        const facts = outcome?.facts;
        if (!requestPairingAddress(facts?.writeTemplate) || !requestPairingAddress(facts?.readTemplate)) return false;
        checkedDirectory(root);
        const control = requestPairingKey(installationKey(root), facts ?? {});
        const pairing = requestPairing({ source: facts?.source, settlement: outcome?.settlement, heldBefore: outcome?.heldBefore,
          waitedMs: outcome?.waitedMs, relation: facts?.relation, form: outcome?.form, verdict: outcome?.writeRefused ? 'refused' : VERDICT[outcome?.settlement] });
        if (!control || !pairing) return false;
        try { if (lstatSync(file).size > MAX_BYTES) renameSync(file, `${file}.1`); } catch { /* first row */ }
        const row = { kind: 'request', at: new Date(clock()).toISOString(), control: { key: control, role: 'request' }, pairing };
        const fd = openSync(file, 'a', 0o600);
        try {
          if (!owned(fstatSync(fd), 'file')) return false;
          appendFileSync(fd, `${JSON.stringify(row)}\n`);
        } finally { closeSync(fd); }
        revision += 1;
        for (const reference of listeners) {
          const listener = reference.deref();
          if (!listener) listeners.delete(reference);
          else { try { listener(); } catch { /* Learning cannot fail settlement. */ } }
        }
        return true;
      } catch { return false; }
    },
    /**
     * PROBE33: pairs the identity-slot probe established, each written once. `context: explore`: no task asked for them.
     * Answers how many rows it wrote; never throws, and nothing waits on it.
     */
    recordCandidates(candidates) { return drainSteps(recordCandidatesSteps(candidates)); },
    recordCandidatesSteps,
    /** PROBE33: the history of many pairs on one read of the file, in their order; null where a pair has none. */
    histories(pairs) { return drainSteps(historiesSteps(pairs)); },
    historiesSteps,
    /** History of one pair, for the compile (COMPILE33) and the selector: counts in closed tokens, nothing else. */
    history(pair) {
      try {
        checkedDirectory(root);
        const control = requestPairingKey(installationKey(root), pair);
        const builder = requestPairingHistoryBuilder();
        for (const row of read()) builder.add(row);
        builder.prepare(); builder.fold(Infinity);
        const entry = control ? builder.result().get(control) ?? null : null;
        return entry ? { ...entry, bundles: requestPairingBundles(entry),
          provenance: requestPairingProvenance({ history: entry }) } : null;
      } catch { return null; }
    },
  });
}
