import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { hostfactsDir } from './paths.mjs';
export { hostfactsDir } from './paths.mjs';

export const HOSTFACTS_TTL_MS = 30 * 60 * 1000;
export const HOSTFACTS_FUTURE_SKEW_MS = 5 * 60 * 1000;
// RFC 3339 calendar/time with an explicit zone. Leap seconds are conservatively
// unsupported because Date.parse cannot represent them without normalization.
export function isRFC3339(value) {
  if (typeof value !== 'string') return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/.exec(value);
  if (!m) return false;
  const [, year, month, day, hour, minute, second, , zoneHour = '0', zoneMinute = '0'] = m;
  const y = Number(year), mo = Number(month), d = Number(day);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return mo >= 1 && mo <= 12 && d >= 1 && d <= days[mo - 1] && Number(hour) < 24 && Number(minute) < 60 && Number(second) < 60 && Number(zoneHour) < 24 && Number(zoneMinute) < 60 && Number.isFinite(Date.parse(value));
}
export const validTimestamp = (value, now, binding) => isRFC3339(value)
  && Date.parse(value) - now < HOSTFACTS_FUTURE_SKEW_MS
  && (binding !== 'call' || now - Date.parse(value) <= HOSTFACTS_TTL_MS);

export const HOSTFACTS_MAX_BYTES = 4 * 1024;
const schema = JSON.parse(fs.readFileSync(new URL('./hostfacts.v1.schema.json', import.meta.url), 'utf8'));
export const EFFORT_VOCABULARY = Object.freeze({
  'claude-code': Object.freeze({ scale: 'claude-effort', values: Object.freeze(['low', 'medium', 'high', 'xhigh', 'max']) }),
  codex: Object.freeze({ scale: 'openai-reasoning', values: Object.freeze(['none', 'minimal', 'low', 'medium', 'high', 'xhigh']) }),
  hermes: Object.freeze({ scale: 'hermes-wire', values: Object.freeze(['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']) }),
});
const unknownEffort = () => null;

// APC_AGENT_EFFORT accepts a host-local token or an explicit JSON triple. Never
// compare ordinal values across host vocabularies or infer effort from timing.
export function normalizeEffort(value, host = 'unknown') {
  try {
  if (typeof value === 'string' && value.trim().startsWith('{')) {
    try { value = JSON.parse(value); } catch { return unknownEffort(); }
  }
  const record = value && typeof value === 'object' && !Array.isArray(value);
  const selectedHost = record ? value.host : host;
  const row = EFFORT_VOCABULARY[selectedHost];
  const token = record ? value.value : value;
  if (!row || record && (Object.keys(value).some(key => !['host', 'scale', 'value'].includes(key))
    || value.scale !== row.scale) || !row.values.includes(token)) return unknownEffort();
  return { host: selectedHost, scale: row.scale, value: token };
  } catch { return null; }
}

// The schema is the contract, not a parallel handwritten field allowlist.
// This intentionally small evaluator implements every keyword used by v1.
function conforms(value, node) {
  if (node.anyOf && !node.anyOf.some(option => conforms(value, option))) return false;
  if (node.allOf && !node.allOf.every(option => conforms(value, option))) return false;
  if (node.if && conforms(value, node.if) && node.then && !conforms(value, node.then)) return false;
  if (Object.hasOwn(node, 'const') && value !== node.const) return false;
  if (node.enum && !node.enum.includes(value)) return false;
  if (node.type) {
    const types = Array.isArray(node.type) ? node.type : [node.type];
    if (!types.some(type => type === 'null' ? value === null
      : type === 'object' ? value !== null && typeof value === 'object' && !Array.isArray(value)
        : type === 'integer' ? Number.isSafeInteger(value)
          : type === 'number' ? typeof value === 'number' && Number.isFinite(value) : typeof value === type)) return false;
  }
  if (typeof value === 'string') {
    if (node.maxLength !== undefined && value.length > node.maxLength) return false;
    if (node.minLength !== undefined && value.length < node.minLength) return false;
    if (node.format === 'date-time' && !isRFC3339(value)) return false;
  }
  if (typeof value === 'number' && (node.minimum !== undefined && value < node.minimum
    || node.maximum !== undefined && value > node.maximum)) return false;
  if (node.properties && value !== null && typeof value === 'object') {
    if (node.required?.some(key => !Object.hasOwn(value, key))) return false;
    if (node.additionalProperties === false && Object.keys(value).some(key => !Object.hasOwn(node.properties, key))) return false;
    if (Object.entries(node.properties).some(([key, sub]) => Object.hasOwn(value, key) && !conforms(value[key], sub))) return false;
  }
  return true;
}

export function validateHostfacts(value) {
  try { return conforms(value, schema) && Buffer.byteLength(JSON.stringify(value)) <= HOSTFACTS_MAX_BYTES; }
  catch { return false; }
}

export const HOSTFACTS_REASONS = Object.freeze(['unreadable', 'not-regular', 'too-large', 'not-owned',
  'invalid-json', 'schema', 'host-mismatch', 'agent-mismatch', 'session-mismatch',
  'future-dated', 'stale', 'epoch-regressed']);
const omitted = reason => ({ facts: null, reason });

// Shared owner/client checks. Session records end at SessionEnd or a newer
// record; only per-call records expire by wall time.
export function inspectHostfacts(value, { now = Date.now(), minUpdatedAt = 0, minEpoch,
  hostCtx, consumerId } = {}) {
  try {
    if (value === undefined || value === null) return omitted(null);
    if (Buffer.byteLength(JSON.stringify(value) ?? '') > HOSTFACTS_MAX_BYTES) return omitted('too-large');
    if (!validateHostfacts(value)) return omitted('schema');
    const updated = Date.parse(value.updatedAt);
    if (updated - now >= HOSTFACTS_FUTURE_SKEW_MS) return omitted('future-dated');
    if (value.binding === 'call' && now - updated > HOSTFACTS_TTL_MS) return omitted('stale');
    if (updated < minUpdatedAt || minEpoch !== undefined && value.epoch < minEpoch) return omitted('epoch-regressed');
    if (hostCtx) {
      if (!hostCtx.host || hostCtx.host === 'unknown' || value.host !== hostCtx.host) return omitted('host-mismatch');
      if (value.binding === 'call' && (!consumerId || value.agentId !== consumerId)) return omitted('agent-mismatch');
      if (value.binding === 'session' && (!hostCtx.sessionKey || value.hostSession !== hostCtx.sessionKey)) return omitted('session-mismatch');
    }
    return { facts: value, reason: null };
  } catch { return omitted('schema'); }
}

export function hostfactsKeyHash(key) { return createHash('sha256').update(key).digest('hex'); }
export function hostfactsFile(key) { return `${hostfactsKeyHash(key)}.json`; }

// One bounded descriptor reader for engine lookups, setup status and writer history.
// Missing files have no rejection reason so only absence allows session fallback.
export function readHostfactsFile(filename, { platform = process.platform,
  fsApi = fs, uid = typeof process.getuid === 'function' ? process.getuid() : undefined,
  ...options } = {}) {
  let descriptor;
  try {
    let before;
    try { before = fsApi.lstatSync(filename); }
    catch (error) { return omitted(error.code === 'ENOENT' ? null : 'unreadable'); }
    if (!before.isFile() || before.isSymbolicLink()) return omitted('not-regular');
    if (before.size > HOSTFACTS_MAX_BYTES) return omitted('too-large');
    if (platform !== 'win32' && uid !== undefined && before.uid !== uid) return omitted('not-owned');
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
    descriptor = fsApi.openSync(filename, flags);
    const opened = fsApi.fstatSync(descriptor);
    if (!opened.isFile()) return omitted('not-regular');
    if (opened.size > HOSTFACTS_MAX_BYTES) return omitted('too-large');
    if (platform !== 'win32' && uid !== undefined && opened.uid !== uid) return omitted('not-owned');
    if (opened.ino !== before.ino || opened.dev !== before.dev || opened.size !== before.size) return omitted('unreadable');
    const buffer = Buffer.alloc(HOSTFACTS_MAX_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = fsApi.readSync(descriptor, buffer, length, buffer.length - length, length);
      if (!count) break;
      length += count;
    }
    if (length > HOSTFACTS_MAX_BYTES || fsApi.fstatSync(descriptor).size > HOSTFACTS_MAX_BYTES) return omitted('too-large');
    fsApi.closeSync(descriptor); descriptor = undefined;
    let value;
    try { value = JSON.parse(buffer.subarray(0, length).toString('utf8')); }
    catch { return omitted('invalid-json'); }
    // A present JSON null is invalid, never the missing-file fallback signal.
    if (value === null) return omitted('schema');
    return inspectHostfacts(value, options);
  } catch { return omitted('unreadable'); }
  finally { if (descriptor !== undefined) { try { fsApi.closeSync(descriptor); } catch { /* optional metadata */ } } }
}

// Status has no caller context; bind the validated record to its hashed filename.
// This compatibility API also serves writer history and contains no parser.
export function readFacts(filename, options = {}) {
  const { facts } = readHostfactsFile(filename, options);
  if (!facts) return null;
  const key = facts.agentId || facts.hostSession;
  return key && path.basename(filename) === hostfactsFile(key) ? facts : null;
}

// Probe at most two exact candidates. Only an absent agent file permits the
// session candidate; malformed or mismatched agent facts never use a parent.
export function readHostfacts({ env = process.env, platform = process.platform, home,
  consumerId, hostCtx = {}, ...options } = {}) {
  try {
    const validKey = value => typeof value === 'string' && value.trim() && value.length <= 256;
    const candidates = [...new Set([validKey(consumerId) && consumerId.length <= 128 ? consumerId : null,
      validKey(hostCtx.sessionKey) ? hostCtx.sessionKey : null].filter(Boolean))];
    const directory = hostfactsDir({ env, platform, home });
    for (const key of candidates) {
      const result = readHostfactsFile(path.join(directory, hostfactsFile(key)), { ...options, platform, consumerId, hostCtx });
      if (result.facts || result.reason) return result;
    }
    return omitted(null);
  } catch { return omitted('unreadable'); }
}
