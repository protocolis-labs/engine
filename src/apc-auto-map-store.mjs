// Encrypted storage for automatic-map traces and drafts. The envelope is intentionally
// opaque at rest, using the same per-state AES-256-GCM custody-key pattern as mapped-site sessions.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, writeSync } from 'node:fs';
import path from 'node:path';

const VERSION = 1;
const KEY_NAME = 'custody.key';
const ENVELOPE = 'apc-auto-map-record.v1';

function stateRoot(file) {
  let current = path.resolve(file);
  for (;;) {
    const name = path.basename(current);
    if (name === 'drafts' || name === 'traces') return path.dirname(current);
    const parent = path.dirname(current);
    if (parent === current) throw new Error('auto_map_state_root_unavailable');
    current = parent;
  }
}
function custodyKey(stateDir) {
  const root = path.resolve(stateDir);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  chmodSync(root, 0o700);
  const file = path.join(root, KEY_NAME);
  if (!existsSync(file)) {
    try { const fd = openSync(file, 'wx', 0o600); try { writeSync(fd, randomBytes(32)); fsyncSync(fd); } finally { closeSync(fd); } }
    catch (error) { if (error?.code !== 'EEXIST') throw error; }
  }
  const deadline = Date.now() + 10_000;
  for (;;) {
    const stat = statSync(file);
    if ((stat.mode & 0o077) !== 0) throw new Error('auto_map_custody_key_exposed');
    const key = readFileSync(file);
    if (key.length === 32) return key;
    if (Date.now() >= deadline) throw new Error('auto_map_custody_key_invalid');
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
  }
}
export function custodyKeyFor(stateDir) { return custodyKey(stateDir); }
function atomic(file, data) {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  chmodSync(path.dirname(file), 0o700);
  const temporary = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const fd = openSync(temporary, 'wx', 0o600);
  try { writeSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, file);
}
export function writeRecord(file, record) {
  const target = path.resolve(file), key = custodyKey(stateRoot(target)), iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(path.basename(target)));
  const data = Buffer.concat([cipher.update(JSON.stringify(record), 'utf8'), cipher.final()]);
  atomic(target, JSON.stringify({ schema: ENVELOPE, v: VERSION, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') }));
  return target;
}
export function readRecord(file) {
  const target = path.resolve(file);
  try {
    const envelope = JSON.parse(readFileSync(target, 'utf8'));
    if (envelope?.schema !== ENVELOPE || envelope.v !== VERSION) return null;
    const decipher = createDecipheriv('aes-256-gcm', custodyKey(stateRoot(target)), Buffer.from(envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(path.basename(target)));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    return JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.data, 'base64')), decipher.final()]).toString('utf8'));
  } catch { return null; }
}
function filesUnder(root) {
  try {
    return readdirSync(root, { withFileTypes: true }).flatMap(entry => {
      const file = path.join(root, entry.name);
      return entry.isDirectory() ? filesUnder(file) : entry.isFile() && entry.name.endsWith('.json') ? [file] : [];
    });
  } catch { return []; }
}
export function listRecords(root) {
  return filesUnder(root).flatMap(file => { const record = readRecord(file); return record ? [{ file, record }] : []; });
}
