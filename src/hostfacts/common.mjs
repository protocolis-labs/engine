// Adapter support only; all facts reads and validation belong to the engine reader.
import { readFileSync, mkdirSync, openSync, writeFileSync, closeSync, renameSync, unlinkSync, lstatSync, fchmodSync, fstatSync, constants, rmdirSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import { resolveApcPaths } from '../apc-paths.mjs';
import { hostfactsDir } from './paths.mjs';
import { readFacts, validTimestamp } from './reader.mjs';
import { readInstallationReceipt } from './installation.mjs';
export { readFacts, isRFC3339, HOSTFACTS_TTL_MS as FACTS_TTL_MS,
  HOSTFACTS_FUTURE_SKEW_MS as FUTURE_SKEW_MS } from './reader.mjs';
export const HOSTS = ['claude-code', 'codex', 'opencode', 'hermes'];
export const EFFORT_SCALES = Object.freeze({
  'reasoning-effort': ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'],
  'hermes-wire': ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'],
  'claude-effort': ['low', 'medium', 'high', 'xhigh', 'max'],
  'openai-reasoning': ['none', 'minimal', 'low', 'medium', 'high', 'xhigh'],
  'anthropic-effort': ['low', 'medium', 'high', 'max'],
  'gemini-thinking': ['minimal', 'low', 'medium', 'high'],
});
export const token = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$/.test(value) ? value : null;
export const identity = value => typeof value === 'string' && value.length <= 128 ? token(value) : null;
export const effortValue = (host, scale, value) => HOSTS.includes(host) && EFFORT_SCALES[scale]?.includes(value) ? { host, scale, value } : null;
export const stateRoot = options => resolveApcPaths(options).stateRoot;
export const factsPath = (key, options = {}) => (options.platform === 'win32' ? path.win32 : path).join(hostfactsDir(options), `${createHash('sha256').update(key).digest('hex')}.json`);
export const debug = (env = process.env, reason = 'invalid-or-unavailable-event') => { if (env.APC_HOSTFACTS_DEBUG === '1') process.stderr.write(`apc-hostfacts-v1: ${reason}\n`); };
const iso = (value, now, binding) => validTimestamp(value, Date.parse(now), binding) ? value : null;
const integer = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
function project(p, now) {
  if (!HOSTS.includes(p.host) || !['call', 'session'].includes(p.binding)) throw Error('invalid host');
  const hostSession = identity(p.hostSession), agentId = identity(p.agentId);
  if (!(agentId || hostSession) || (p.binding === 'call' && !agentId)) throw Error('missing identity');
  return { schema: 'apc-hostfacts.v1', host: p.host, hostSession, agentId, binding: p.binding,
    requestModel: token(p.requestModel), responseModel: token(p.responseModel),
    effort: p.effort?.host === p.host ? effortValue(p.host, p.effort.scale, p.effort.value) : null,
    epoch: integer(p.epoch) ?? 0,
    lastSwitch: p.lastSwitch && (p.lastSwitch.at === undefined || iso(p.lastSwitch.at, now, p.binding)) ? { from: token(p.lastSwitch.from), to: token(p.lastSwitch.to), source: token(p.lastSwitch.source), at: iso(p.lastSwitch.at, now, p.binding) ?? now } : null,
    condition: p.condition ? { lastError: token(p.condition.lastError), retry: integer(p.condition.retry), limitPct: typeof p.condition.limitPct === 'number' && p.condition.limitPct >= 0 && p.condition.limitPct <= 100 ? p.condition.limitPct : null, at: iso(p.condition.at, now, p.binding) } : null,
    subagentActive: p.subagentActive === true, updatedAt: now };
}
// The same-directory rename publishes a complete private replacement. fchmod
// enforces 0600 even under a more restrictive process umask on POSIX.
export function atomicWrite(target, value) {
  const temp = `${target}.${randomUUID()}.tmp`;
  try {
    const fd = openSync(temp, 'wx', 0o600);
    try {
      if (process.platform !== 'win32') fchmodSync(fd, 0o600);
      writeFileSync(fd, `${JSON.stringify(value)}\n`);
    } finally { closeSync(fd); }
    renameSync(temp, target);
  } finally { try { unlinkSync(temp); } catch {} }
}
// Inspect every absolute component before creating anything below it. Do not
// realpath the supplied directory: that would conceal a symlink refusal.
export function privateDirectory(directory) {
  const absolute = path.resolve(directory), root = path.parse(absolute).root;
  const createdDirectories = [];
  let current = root;
  for (const component of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, component);
    let created = false, stat;
    try { stat = lstatSync(current); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      try { mkdirSync(current, { mode: 0o700 }); created = true; createdDirectories.push(current); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
      stat = lstatSync(current);
    }
    if (stat.isSymbolicLink()) throw Object.assign(Error('symlink directory'), { reason: 'symlink-directory' });
    if (!stat.isDirectory()) throw Object.assign(Error('not a directory'), { reason: 'non-directory' });
    if (created && process.platform !== 'win32') {
      // Chmod only a descriptor for a directory this invocation created; never
      // chmod pre-existing directories or a symlink's referent.
      const fd = openSync(current, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try {
        const opened = fstatSync(fd);
        if (!opened.isDirectory() || opened.dev !== stat.dev || opened.ino !== stat.ino) throw Error('directory changed');
        fchmodSync(fd, 0o700);
      } finally { closeSync(fd); }
    }
  }
  return createdDirectories;
}
// Each sidecar owns one (host, hostSession) namespace; counts owns agentId.
export const activityPath = (host, hostSession, options = {}) => `${factsPath(hostSession, options)}.${host}.activity`;
function activityCounts(file, seed, now) {
  try {
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.size > 16384) throw Error('unsafe activity file');
    const state = JSON.parse(readFileSync(file, 'utf8'));
    if (state.host !== seed.host || state.hostSession !== seed.hostSession || !validTimestamp(state.updatedAt, now, 'session') || !state.counts || typeof state.counts !== 'object' || Array.isArray(state.counts)) return null;
    if (!Object.entries(state.counts).every(([id, count]) => identity(id) && Number.isSafeInteger(count) && count > 0)) return null;
    return state.counts;
  } catch { return null; }
}
export function writeFacts(patch, options = {}) {
  const env = options.env ?? process.env;
  let lock;
  try {
    if (!readInstallationReceipt(patch?.host, options)) return null;
    const now = new Date().toISOString();
    const seed = project(patch, now), key = seed.agentId || seed.hostSession;
    const target = factsPath(key, options);
    privateDirectory(path.dirname(target));
    // Serialize independent hook processes for a key. A stranded lock fails open
    // after one second; never steal another writer's lock or emit partial facts.
    for (let attempt = 0; ; attempt++) {
      try { mkdirSync(`${target}.lock`, { mode: 0o700 }); lock = `${target}.lock`; break; }
      catch (error) { if (error.code !== 'EEXIST' || attempt >= 100) throw error; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); }
    }
    try { if (!lstatSync(target).isFile()) throw Error('unsafe file'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const old = readFacts(target, { now: Date.parse(now) });
    const previous = old?.host === seed.host && old.agentId === seed.agentId && old.hostSession === seed.hostSession ? old : {};
    const merged = { ...previous, ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)) };
    if (patch.lastSwitch && patch.epoch === undefined) merged.epoch = (integer(previous.epoch) ?? 0) + 1;
    else if (patch.requestModel && previous.requestModel && patch.requestModel !== previous.requestModel && patch.epoch === undefined) {
      merged.epoch = (integer(previous.epoch) ?? 0) + 1;
      merged.lastSwitch = { from: previous.requestModel, to: patch.requestModel, source: 'host', at: now };
      merged.responseModel = null; merged.effort = patch.effort ?? null;
    }
    // Parent events keep activity state fresh alongside the facts they refresh.
    const activityFile = activityPath(seed.host, seed.hostSession || key, options);
    const savedCounts = seed.binding === 'session' ? activityCounts(activityFile, seed, Date.parse(now)) : null;
    // A child SessionStart can carry resetActivity, but its call record must
    // never reset the parent session's shared child counts.
    if (seed.binding === 'session' && (patch.activity || patch.resetActivity || savedCounts !== null)) {
      const counts = Object.assign(Object.create(null), patch.resetActivity ? {} : savedCounts);
      const id = identity(patch.activity?.agentId), delta = patch.activity?.delta;
      if (id && (delta === 1 || delta === -1)) {
        const count = Math.max(0, (counts[id] ?? 0) + delta);
        if (count) counts[id] = count; else delete counts[id];
      }
      merged.subagentActive = Object.values(counts).some(count => count > 0);
      atomicWrite(activityFile, { host: seed.host, hostSession: seed.hostSession, counts, updatedAt: now });
    }
    const facts = project(merged, now);
    atomicWrite(target, facts);
    return facts;
  } catch (error) {
    const reason = ['symlink-directory', 'non-directory'].includes(error.reason) ? error.reason : 'invalid-or-unavailable-event';
    // A refused directory cannot host its own journal. Send a content-free
    // reason to the caller's journal, or stderr for the host's hook log.
    let journaled = false;
    try { if (typeof options.journal === 'function') { options.journal({ component: 'hostfacts', event: 'write-refused', reason }); journaled = true; } } catch {}
    try {
      if (!journaled && reason === 'symlink-directory') process.stderr.write(`apc-hostfacts-v1: write-refused: ${reason}\n`);
      else debug(env, reason);
    } catch {}
    return null;
  }
  finally { if (lock) { try { rmdirSync(lock); } catch {} } }
}
export async function runHook(handler, { protocolOutput = false } = {}) {
  try {
    let input = ''; for await (const chunk of process.stdin) { input += chunk; if (input.length > 1048576) return; }
    const event = JSON.parse(input);
    if (!event || typeof event !== 'object' || Array.isArray(event)) return;
    const result = await handler(event);
    if (protocolOutput && result) process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch { debug(); }
}
