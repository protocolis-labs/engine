// Mapped sites: APC runs pre-mapped sites without a browser. A person installs a site map
// (src/pure/site-map.mjs); this runtime signs in with the vault's values over plain HTTP, keeps the session (cookies,
// captured tokens) encrypted in its own custody, and runs the map's named operations. A caller names a site, a login,
// an operation and its inputs, and gets back a typed outcome and the result. No credential, cookie, token or sign-in
// body is ever in a result, an error or the audit.
//
// Custody: one record per site and login, AES-256-GCM under a key this runtime keeps 0600 beside it, written with
// rename. One operation at a time per login (a lock file). Sign-in attempts, operation counts and latched stops are kept
// in the same record, so a ceiling holds whoever calls.
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync,
  writeFileSync, writeSync, appendFileSync, chmodSync } from 'node:fs';
import path from 'node:path';

import { LATCHED_OUTCOMES, checkOperationInput, checkSiteMap, getPath, insideWindow, localDay, matches, parsePath, renderJson,
  renderString, setPath, siteMapDigest, siteMapSummary, answerTests, testOfDocumentAnswer, withoutValue, unmet, CODE_OUTCOMES, SiteInputError, SiteMapError } from './pure/mapped-site.mjs';
import { SiteTransportError, createJar, exchange, jarCookieCount, jarHas, jarValue, cookieValues, keepCookies, serializeJar } from './apc-mapped-site-http.mjs';
import { Cookie } from 'tough-cookie';
import { maskSecrets, secretForms, unsafeEnvironment } from './apc-credentials-http.mjs';
import { refOfEntryId } from './apc-credentials-cli.mjs';
import { loadApcSettings } from './apc-settings.mjs';
import { answerMatchesShape } from './apc-auto-map.mjs';
import { listRecords, readRecord, writeRecord } from './apc-auto-map-store.mjs';

const RECORD_VERSION = 1;
const PENDING_LIFETIME_MS = 10 * 60_000;
// Code tries for one challenge. Two, then APC stops and a person decides; never a third by itself (sites lock accounts).
const CODE_TRIES = 2;
// What the vault says when the login's one-time code cannot be made at all (a person adds or names the entry): latched with
// the vault's revision, and cleared by a change to the entries for the site.
const OTP_CONFIG_REASONS = ['otp_absent', 'otp_ambiguous', 'otp_unconfigured'];
// A held lock is refreshed every LOCK_BEAT_MS; one not refreshed for LOCK_STALE_MS (its holder died or hung) is taken over.
const LOCK_BEAT_MS = 15_000;
const LOCK_STALE_MS = 90_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const WRITE_ATTEMPT_LIFETIME_MS = 24 * HOUR_MS;
// An attempt whose process lives is under way, not "unknown", for as long as a run may take: told to look and send it
// again, a caller would look too early and book twice. (After that a process number may have been given out anew.)
const WRITE_ATTEMPT_RUNNING_MS = 15 * 60_000;
const SITE_RE = /^[a-z0-9][a-z0-9-]{0,62}$/u;

export class SiteRuntimeError extends Error {
  constructor(code, message) { super(message); this.name = 'SiteRuntimeError'; this.code = code; }
}
/** A stop with a typed outcome, raised inside a run and turned into a value-free result. */
class Stop extends Error {
  constructor(outcome, { reason = null, step = null, status = null, sent = null, latch = false, by = null } = {}) {
    super(outcome);
    this.outcome = outcome;
    // Who decided: 'site' (its answer matched a rule or missed an expectation), 'apc' (APC refused before or without
    // sending: release gates, ceilings, latches, the map's bounds) or 'network' (no answer arrived).
    this.by = by;
    this.latch = latch || LATCHED_OUTCOMES.includes(outcome);
    this.reason = reason;
    this.step = step;
    this.status = status;
    this.sent = sent;
    this.left = false; // the map's own request of this exchange left, or may have (send() says it)
  }
}
const loginKey = login => createHash('sha256').update(String(login)).digest('hex').slice(0, 16);
// The transfer gate's own word for a run without a browser. The untouched setting lets the broker sign in on the login's
// own site; approval or PIN, set by a person, refuses. Said with the refusal, so nobody reads a bare code as the site's fault.
const PROTECTION_NEXT = {
  broker_relay_required: 'A person has set the transfer gate to ask before a password is used, and a run without a browser cannot ask. No password was sent. The person can change it in Settings, Transfer gate.',
  broker_sobriety_unavailable: 'The transfer protection is on without a route that can approve a release here, so the vault gives nothing. A person can turn the transfer protection off.',
  broker_settings_unavailable: 'The broker settings could not be read, so the vault gives nothing. Open the app once, then run again.',
};
const protectionNext = (outcome, reason) => outcome === 'refused' && typeof reason === 'string' && PROTECTION_REASONS.has(reason) ? PROTECTION_NEXT[reason] : null;
const PROTECTION_REASONS = new Set(Object.keys(PROTECTION_NEXT));
const learnedSessionDigest = map => createHash('sha256').update(JSON.stringify({ schema: map.schema, site: map.site, origins: map.origins, credential: map.credential,
  binding: map.binding, userAgent: map.userAgent, headers: map.headers, limits: map.limits, signIn: map.signIn, session: map.session })).digest('hex');
// A challenge latches only where a map's rule asked for it (`explicit`). A challenge latch a record
// still carries from before that rule is not a stop any more.
const heldLatch = record => (record.latch && !(record.latch.outcome === 'challenge' && record.latch.explicit !== true) ? record.latch : null);
const latchOf = (outcome, fields) => ({ outcome, ...fields, ...(outcome === 'challenge' ? { explicit: true } : {}) });
const statusClass = status => Number.isInteger(status) ? `${Math.floor(status / 100)}xx` : null;
const adoptionReasonClass = (outcome, reason) => outcome === 'unexpected_page' && /^probe:403(?::|$)/u.test(reason ?? '') ? 'browser_required'
  : outcome === 'unexpected_page' && /^expected_/u.test(reason ?? '') ? 'session_check_failed'
    : outcome === 'unavailable' && /^engine_rule:5xx/u.test(reason ?? '') ? 'upstream_unavailable' : null;
const sleepFor = ms => new Promise(resolve => setTimeout(resolve, ms));

function writeAtomic(file, data, mode = 0o600) {
  const temporary = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const fd = openSync(temporary, 'wx', mode);
  try { writeSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, file);
}

/**
 * credentials: { describe(login) -> { revision } ; release(login, label, url) -> string ; oneTimeCode(login, url) -> string ;
 * peekOneTimeCode(login, url) -> { ok, reason? } } (the last two for a sign-in whose code comes from the vault; the look is optional).
 * release is called only for a request to one of the map's credential origins, right before that request is built; it may
 * refuse by throwing an error with a `code` (the vault's gates). Nothing it returns is kept after the run.
 * oneTimeCode (T5) is the same for a sign-in whose code comes from the vault: the code is made for exactly that URL, at the
 * moment it is sent, inside the port; it is dropped as soon as the request has left.
 */
export function createSiteRuntime({ stateDir, credentials = null, fetchImpl = undefined, now = () => Date.now(),
  sleep = sleepFor, environment = process.env, lockWaitMs = 120_000 } = {}) {
  if (typeof stateDir !== 'string' || !path.isAbsolute(stateDir)) throw new SiteRuntimeError('usage', 'stateDir is an absolute path');
  const mapsDir = path.join(stateDir, 'maps');
  const sessionsDir = path.join(stateDir, 'sessions');
  const ensureDirs = () => { for (const dir of [stateDir, mapsDir, sessionsDir]) { mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o700); } };

  // ------------------------------------------------------------------------------------------- the custody key
  let key = null;
  function custodyKey() {
    if (key) return key;
    ensureDirs();
    const file = path.join(stateDir, 'custody.key');
    if (!existsSync(file)) {
      try { const fd = openSync(file, 'wx', 0o600); try { writeSync(fd, randomBytes(32)); fsyncSync(fd); } finally { closeSync(fd); } }
      catch (error) { if (error?.code !== 'EEXIST') throw error; }
    }
    const stat = statSync(file);
    if ((stat.mode & 0o077) !== 0) throw new SiteRuntimeError('custody_key_exposed', 'the custody key is readable by others; nothing was read');
    key = readFileSync(file);
    if (key.length !== 32) throw new SiteRuntimeError('custody_key_invalid', 'the custody key is damaged');
    return key;
  }
  const sessionFile = (site, login) => path.join(sessionsDir, `${site}~${loginKey(login)}.session`);
  function emptyRecord(site, login) {
    return { v: RECORD_VERSION, site, login, mapSha256: null, state: 'signed_out', jar: null, vars: {}, secrets: {},
      signedInAt: null, expiresAt: null, signIns: [], latch: null, pending: null, operations: {}, lastRequestAt: 0 };
  }
  function loadRecord(site, login) {
    const file = sessionFile(site, login);
    if (!existsSync(file)) return emptyRecord(site, login);
    try {
      const envelope = JSON.parse(readFileSync(file, 'utf8'));
      const decipher = createDecipheriv('aes-256-gcm', custodyKey(), Buffer.from(envelope.iv, 'base64'));
      decipher.setAAD(Buffer.from(`${site}~${loginKey(login)}`));
      decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
      const record = JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.data, 'base64')), decipher.final()]).toString('utf8'));
      if (record.v !== RECORD_VERSION || record.site !== site || record.login !== login) throw new Error('mismatch');
      return { ...emptyRecord(site, login), ...record };
    } catch {
      // A record that cannot be opened is a lost session, not a lost latch: keep the stop until a person clears it.
      return { ...emptyRecord(site, login), latch: { outcome: 'unexpected_page', reason: 'session_record_unreadable', at: now() } };
    }
  }
  // The locks this process holds, by session file: a run whose lock was taken over (it paused past the stale time)
  // sends and saves nothing more.
  const held = new Map();
  const stillHeld = (site, login) => { const check = held.get(sessionFile(site, login)); return !check || check(); };
  function saveRecord(record) {
    if (!stillHeld(record.site, record.login)) throw new Stop('budget', { reason: 'lock_lost', by: 'apc' });
    ensureDirs();
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', custodyKey(), iv);
    cipher.setAAD(Buffer.from(`${record.site}~${loginKey(record.login)}`));
    const data = Buffer.concat([cipher.update(JSON.stringify(record), 'utf8'), cipher.final()]);
    writeAtomic(sessionFile(record.site, record.login), JSON.stringify({ v: RECORD_VERSION, iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') }));
  }
  async function withLock(site, login, work) {
    ensureDirs();
    const file = `${sessionFile(site, login)}.lock`;
    const started = now();
    const token = randomBytes(8).toString('hex');
    const mine = () => { try { return readFileSync(file, 'utf8').split(' ')[2] === token; } catch { return false; } };
    for (;;) {
      try {
        const fd = openSync(file, 'wx', 0o600);
        try { writeSync(fd, `${process.pid} ${now()} ${token}`); } finally { closeSync(fd); }
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        let stale = false;
        try {
          const [pid, at] = readFileSync(file, 'utf8').split(' ').map(Number);
          if (!Number.isInteger(pid) || now() - at > LOCK_STALE_MS) stale = true;
          else { try { process.kill(pid, 0); } catch (probe) { stale = probe?.code === 'ESRCH'; } }
        } catch { stale = true; }
        if (stale) { try { unlinkSync(file); } catch { /* another caller took it */ } continue; }
        if (now() - started >= lockWaitMs) throw new Stop('budget', { reason: 'login_busy', by: 'apc' });
        await sleep(200);
      }
    }
    // The holder keeps the lock fresh for as long as it works, however long a run takes; it refreshes
    // and removes only its own lock, so a holder that lost it (paused past the stale time) never touches the next one's.
    const beat = setInterval(() => { if (mine()) { try { writeFileSync(file, `${process.pid} ${now()} ${token}`, { mode: 0o600 }); } catch { /* next taker checks */ } } else clearInterval(beat); }, LOCK_BEAT_MS);
    beat.unref?.();
    held.set(sessionFile(site, login), mine);
    try { return await work(); } finally {
      clearInterval(beat);
      held.delete(sessionFile(site, login));
      if (mine()) { try { unlinkSync(file); } catch { /* gone */ } }
    }
  }

  // ------------------------------------------------------------------------------------------- maps
  const mapFile = site => path.join(mapsDir, `${site}.json`);
  const canonicalInput = value => (Array.isArray(value) ? `[${value.map(canonicalInput).join(',')}]`
    : value !== null && typeof value === 'object' ? `{${Object.keys(value).sort().map(name => `${JSON.stringify(name)}:${canonicalInput(value[name])}`).join(',')}}`
      : JSON.stringify(value) ?? 'null');
  const agentWriteGuardFile = (site, login, operation, input) => path.join(stateDir, 'agent-write-guards',
    `${createHash('sha256').update(`${site}~${loginKey(login)}~${operation}~${canonicalInput(input)}`).digest('hex')}.json`);
  const guardAlive = pid => {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try { process.kill(pid, 0); return true; } catch (error) { return error?.code !== 'ESRCH'; }
  };
  function readAgentWriteNote(file) {
    let raw;
    try { raw = readFileSync(file, 'utf8'); }
    catch (error) { return error?.code === 'ENOENT' ? null : { unreadable: true }; }
    let value;
    try { value = JSON.parse(raw); } catch { value = null; }
    const valid = value !== null && typeof value === 'object' && !Array.isArray(value)
      && (value.status === 'unknown' || value.status === 'in_progress')
      && Number.isFinite(value.at) && value.at > 0 && value.at <= now();
    if (valid) return value;
    let at = now();
    try { at = Math.min(statSync(file).mtimeMs, now()); } catch { /* use current observation time */ }
    return { status: 'unknown', at, malformed: true };
  }
  function beginAgentWriteGuard(site, login, operation, input, { again = false } = {}) {
    const file = agentWriteGuardFile(site, login, operation, input);
    try { mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 }); }
    catch { return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'write_attempt_not_recorded', sent: 'no', requests: 0, bytes: 0 } }; }
    // The note is read, judged and replaced while this caller alone holds the mutex. Creating the file takes it; what is
    // in it does not matter, so there is no moment at which it is held but cannot be read. The work under it is a few
    // file calls: one that is older than the stale time was left by a killed process and is removed by age alone.
    const mutex = `${file}.mutex`;
    const takeMutex = () => {
      let fd;
      try {
        fd = openSync(mutex, 'wx', 0o600);
        writeSync(fd, JSON.stringify({ pid: process.pid, at: Date.now(), token: randomUUID() })); fsyncSync(fd); closeSync(fd); return true;
      } catch { if (fd !== undefined) { try { closeSync(fd); } catch { /* closed */ } try { unlinkSync(mutex); } catch { /* gone */ } } return false; }
    };
    const reclaimMutex = () => {
      const recovery = `${mutex}.recovery`;
      let fd;
      try { fd = openSync(recovery, 'wx', 0o600); closeSync(fd); }
      catch {
        let staleRecovery = false;
        try { staleRecovery = Date.now() - statSync(recovery).mtimeMs > LOCK_STALE_MS; } catch { /* it was released */ }
        if (!staleRecovery) return false;
        try { unlinkSync(recovery); } catch { /* another caller reclaimed it */ }
        try { fd = openSync(recovery, 'wx', 0o600); closeSync(fd); }
        catch { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } return false; }
      }
      try {
        let abandoned = false;
        try { abandoned = Date.now() - statSync(mutex).mtimeMs > LOCK_STALE_MS; } catch { /* it was released */ }
        if (abandoned) { try { unlinkSync(mutex); } catch { /* another owner won */ } }
        return abandoned;
      } finally { try { unlinkSync(recovery); } catch { /* gone */ } }
    };
    if (!takeMutex()) {
      const abandoned = reclaimMutex();
      if (!abandoned || !takeMutex()) return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'in_progress', sent: 'no', requests: 0, bytes: 0 } };
    }
    try {
      const prior = readAgentWriteNote(file);
      if (prior?.unreadable) return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'write_attempt_not_recorded', sent: 'no', requests: 0, bytes: 0 } };
      if (prior && prior.status === 'in_progress' && now() - prior.at <= WRITE_ATTEMPT_RUNNING_MS && guardAlive(prior.pid)) return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'in_progress', sent: 'no', requests: 0, bytes: 0 } };
      if (prior?.status === 'in_progress') prior.status = 'unknown';
      const open = prior && prior.status === 'unknown' && now() - prior.at < WRITE_ATTEMPT_LIFETIME_MS;
      if (open && !again) return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'earlier_attempt_unknown', sent: 'no', firstAttemptAt: new Date(prior.at).toISOString(), action: 'inspect_the_site_then_retry_with_again_true', requests: 0, bytes: 0 } };
      if (again && !open) return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'again_without_earlier_attempt', sent: 'no', requests: 0, bytes: 0 } };
      const previousUnknownAt = open ? prior.at : null;
      const guard = { pid: process.pid, at: now(), status: 'in_progress', token: randomUUID(), previousUnknownAt };
      // Synced and put in the old note's place in one step: a kill leaves the one or the other, never neither.
      try { writeAtomic(file, JSON.stringify(guard)); }
      catch { return { refused: { outcome: 'refused', decidedBy: 'apc', reason: 'write_attempt_not_recorded', sent: 'no', requests: 0, bytes: 0 } }; }
      return { file, guard };
    } finally { try { unlinkSync(mutex); } catch { /* gone */ } }
  }
  function agentWriteGuardOpen(site, login, operation, input, token = null) {
    try {
      const guard = readAgentWriteNote(agentWriteGuardFile(site, login, operation, input));
      return (guard?.status === 'unknown' && now() - guard.at < WRITE_ATTEMPT_LIFETIME_MS)
        || (token !== null && guard?.status === 'in_progress' && guard?.token === token);
    } catch { return false; }
  }
  function settleAgentWriteGuard(entry, result) {
    if (!entry?.file) return;
    try {
      const current = readAgentWriteNote(entry.file);
      if (!current || current.unreadable || current.token !== entry.guard.token) return;
      // Not sent this time: an earlier attempt that is still unknown stays unknown, with its own time; without one there
      // is nothing to remember, and the same write may go out as soon as the caller is signed in.
      // (A sign-in that stopped before the write is such a case, also when it is the sign-in whose result is unknown.)
      const notSent = result?.sent === 'no' || result?.signIn === true || (result?.sent === undefined && !['ok', 'unknown'].includes(result?.outcome) && !Number.isInteger(result?.status));
      const at = notSent ? current.previousUnknownAt ?? null : result?.outcome === 'unknown' ? now() : null;
      if (at !== null) writeAtomic(entry.file, JSON.stringify({ ...current, at, status: 'unknown', pid: null }));
      else unlinkSync(entry.file);
    } catch { /* conservative: an unreadable guard remains */ }
  }
  function checkSite(site) { if (typeof site !== 'string' || !SITE_RE.test(site)) throw new SiteRuntimeError('usage', 'a site is a lower-case name'); }
  function loadInstalled(site) {
    checkSite(site);
    let installed;
    try { installed = JSON.parse(readFileSync(mapFile(site), 'utf8')); } catch { throw new SiteRuntimeError('site_unknown', `no map is installed for ${site}`); }
    // The installed copy is re-checked on every use: a hand-edited map must still be a valid map.
    const map = checkSiteMap(installed.source);
    const logins = [...new Set([...(installed.logins ?? []), ...(installed.login ? [installed.login] : []), ...Object.keys(installed.bindings ?? {})])];
    return { map, sha256: siteMapDigest(map), login: installed.login ?? null, installedAt: installed.installedAt, bindings: installed.bindings ?? {}, logins, learned: false };
  }
  function decryptSessionEnvelope(site, file) {
    try {
      const envelope = JSON.parse(readFileSync(file, 'utf8'));
      const aad = path.basename(file).replace(/\.session$/u, '');
      const decipher = createDecipheriv('aes-256-gcm', custodyKey(), Buffer.from(envelope.iv, 'base64'));
      decipher.setAAD(Buffer.from(aad)); decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
      return JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.data, 'base64')), decipher.final()]).toString('utf8'));
    } catch { return null; }
  }
  function recoverLearnedLogins(site, keys) {
    const wanted = new Set(keys);
    if (!existsSync(sessionsDir)) return [];
    const found = [];
    for (const name of readdirSync(sessionsDir)) {
      if (!name.startsWith(`${site}~`) || !name.endsWith('.session')) continue;
      const key = name.slice(site.length + 1, -'.session'.length);
      if (!/^[a-f0-9]{16}$/u.test(key) || !wanted.has(key)) continue;
      const record = decryptSessionEnvelope(site, path.join(sessionsDir, name));
      if (record?.site === site && typeof record.login === 'string' && loginKey(record.login) === key) found.push({ key, login: record.login });
    }
    return found;
  }
  function learnedFiles(site, login = null, states = ['runnable']) {
    checkSite(site);
    const root = path.join(stateDir, 'drafts', site);
    if (!existsSync(root)) return [];
    const keys = login === null ? readdirSync(root) : [loginKey(login)];
    const rows = [];
    for (const account of keys) {
      const dir = path.join(root, account);
      if (!existsSync(dir)) continue;
      for (const { file, record: draft } of listRecords(dir)) {
        try {
          if (!states.includes(draft.state) || draft.source?.schema !== 'apc-mapped-site.v1' || draft.source?.site !== site) continue;
          const map = checkSiteMap(draft.source);
          rows.push({ file, draft, map, loginKey: account });
        } catch { /* malformed or no-longer-valid drafts are not executable */ }
      }
    }
    return rows;
  }
  function learnedRequestKey(operation) {
    return JSON.stringify({ method: operation?.request?.method, url: operation?.request?.url, query: operation?.request?.query ?? null,
      headers: operation?.request?.headers ?? null, form: operation?.request?.form ?? null, json: operation?.request?.json ?? null,
      jsonFrom: operation?.request?.jsonFrom ?? null, jsonSet: operation?.request?.jsonSet ?? null, body: operation?.request?.body ?? null });
  }
  function learnedFor(site, login, operationName = null, states = ['runnable']) {
    const all = learnedFiles(site, login, states);
    if (all.length === 0) throw new SiteRuntimeError('site_unknown', `no runnable learned map is available for ${site}${login ? ' and this login' : ''}`);
    const keys = [...new Set(all.map(row => row.loginKey))];
    let chosen = login;
    if (chosen === null || chosen === undefined) {
      const known = recoverLearnedLogins(site, keys);
      if (keys.length !== 1 || known.length !== 1) throw new SiteRuntimeError('login_required_argument', 'name the login for this learned site');
      chosen = known[0].login;
    }
    const rows = all.filter(row => row.loginKey === loginKey(chosen));
    if (rows.length === 0) throw new SiteRuntimeError('site_unknown', `no runnable learned map is available for ${site} and this login`);
    const accountKeys = [...new Set(rows.map(row => row.draft.accountKey ?? row.draft.evidence?.accountKey).filter(value => typeof value === 'string'))];
    if (accountKeys.length > 1) throw new SiteRuntimeError('learned_ambiguous', `learned drafts for ${site} do not share one account`);
    const operations = {}, operationRows = {}, sourceMaps = [];
    for (const row of rows) {
      sourceMaps.push(row);
      for (const [name, operation] of Object.entries(row.map.operations)) {
        const existing = operations[name];
        if (existing && learnedRequestKey(existing) !== learnedRequestKey(operation)) throw new SiteRuntimeError('learned_ambiguous', `learned operation ${name} has different requests`);
        if (!existing) operations[name] = operation;
        (operationRows[name] ??= []).push(row);
      }
    }
    const supportNames = new Set(sourceMaps.map(row => row.map.session?.check).filter(Boolean));
    if (operationName !== null && (supportNames.has(operationName) || !Object.hasOwn(operations, operationName))) throw new SiteRuntimeError('operation_unknown', `${site} has no operation ${operationName}`);
    const base = sourceMaps.find(row => row.map.signIn?.browser || row.map.session?.check)?.map ?? sourceMaps[0].map;
    const map = { ...base, operations };
    const shapes = {};
    for (const [name, rows] of Object.entries(operationRows)) {
      const shape = rows.map(row => row.draft.evidence?.answerShapes?.[name] ?? row.draft.evidence?.answerShape).find(Boolean);
      if (shape) shapes[name] = shape;
    }
    return { map, sha256: learnedSessionDigest(map), login: chosen, installedAt: sourceMaps[0].draft.createdAt ?? null,
      bindings: {}, logins: [chosen], learned: true, learnedAccountKey: accountKeys[0] ?? null, draftFile: sourceMaps[0].file, draftFiles: [...new Set(sourceMaps.map(row => row.file))], drafts: sourceMaps.map(row => row.draft), draft: sourceMaps[0].draft, learnedShapes: shapes, learnedOperationRows: operationRows };
  }
  function loadCandidateDraft(file, login = null) {
    const root = path.join(stateDir, 'drafts') + path.sep;
    if (typeof file !== 'string' || !path.isAbsolute(file) || !file.startsWith(root)) throw new SiteRuntimeError('draft_invalid', 'the learned candidate is not in APC draft custody');
    const draft = readRecord(file);
    if (!draft) throw new SiteRuntimeError('draft_invalid', 'the learned candidate cannot be read');
    if (!['candidate', 'proving'].includes(draft.state) || draft.source?.schema !== 'apc-mapped-site.v1') throw new SiteRuntimeError('draft_invalid', 'only a learned candidate can be proved');
    const site = draft.source.site;
    const map = checkSiteMap(draft.source);
    if (login !== null && loginKey(login) !== draft.loginKey) throw new SiteRuntimeError('login_not_allowed', 'that login does not own this learned candidate');
    const chosen = login;
    if (typeof chosen !== 'string' || !chosen) throw new SiteRuntimeError('login_required_argument', 'name the login for this learned candidate');
    const accountKey = draft.accountKey ?? draft.evidence?.accountKey ?? null;
    return { map, sha256: learnedSessionDigest(map), login: chosen, installedAt: draft.createdAt ?? null, bindings: {}, logins: [chosen], learned: true,
      learnedAccountKey: accountKey, draftFile: file, draftFiles: [file], drafts: [draft], draft, draftState: draft.state, learnedShapes: draft.evidence?.answerShapes ?? {}, learnedOperationRows: {}, candidate: true };
  }
  function candidateCookies(map, cookies) {
    const jar = createJar(null), hosts = map.origins.map(origin => new URL(origin));
    let kept = 0;
    for (const item of Array.isArray(cookies) ? cookies : []) {
      if (!item || typeof item.name !== 'string' || typeof item.value !== 'string' || typeof item.domain !== 'string') continue;
      const domain = item.domain.toLowerCase().replace(/^\./u, ''), hostOnly = !item.domain.startsWith('.');
      const target = hosts.find(url => (hostOnly ? url.hostname === domain : url.hostname === domain || url.hostname.endsWith(`.${domain}`)));
      if (!target) continue;
      const cookie = new Cookie({ key: item.name, value: item.value, ...(hostOnly ? {} : { domain }), path: typeof item.path === 'string' && item.path.startsWith('/') ? item.path : '/',
        secure: item.secure === true, httpOnly: item.httpOnly === true, expires: Number.isFinite(item.expires) && item.expires > 0 ? new Date(item.expires * 1000) : 'Infinity' });
      try { jar.setCookieSync(cookie, `${target.protocol}//${target.host}/`, { ignoreError: false, now: new Date(now()) }); kept += 1; } catch { /* refuse foreign or malformed cookies */ }
    }
    return { jar, kept };
  }
  function loadForLogin(site, login) {
    try { return loadInstalled(site); } catch (error) { if (error?.code !== 'site_unknown') throw error; return learnedFor(site, login); }
  }
  function loadForOperation(site, operationName, login) {
    let installed;
    try { installed = loadInstalled(site); }
    catch (error) { if (error?.code !== 'site_unknown') throw error; return learnedFor(site, login, operationName); }
    if (Object.hasOwn(installed.map.operations, operationName)) return installed;
    if (typeof login === 'string' && !installed.logins.includes(login)) throw new SiteRuntimeError('login_not_allowed', 'that login is not installed for this site (apc site add --login or apc site allow)');
    let learned;
    try { learned = learnedFor(site, login, operationName); }
    catch (error) {
      if (error?.code === 'site_unknown') throw new SiteRuntimeError('operation_unknown', `${site} has no operation ${operationName}`);
      throw error;
    }
    // Learned operations join an installed map but never replace its sign-in,
    // bindings or map digest. A person-installed operation always wins by name.
    return { ...installed, learned: true, learnedJoinedInstalled: true, learnedAccountKey: learned.learnedAccountKey, draftFile: learned.draftFile, draftFiles: learned.draftFiles, drafts: learned.drafts,
      draft: learned.draft, learnedShapes: learned.learnedShapes, learnedOperationRows: learned.learnedOperationRows,
      map: { ...installed.map, operations: { ...installed.map.operations, [operationName]: learned.map.operations[operationName] } } };
  }
  function learnedOperationAllowed(installed, operationName) {
    if (!installed.learned || !Object.hasOwn(installed.map.operations, operationName)) return true;
    const operation = installed.map.operations[operationName];
    return ['GET', 'HEAD'].includes(`${operation.request?.method ?? ''}`.toUpperCase()) && operation.kind !== 'write';
  }
  function learnedMarkStale(installed, operationName, reason) {
    const files = installed.learnedOperationRows?.[operationName]?.map(row => row.file) ?? installed.draftFiles ?? (installed.draftFile ? [installed.draftFile] : []);
    for (const file of files) try {
      const record = JSON.parse(readFileSync(file, 'utf8'));
      record.state = 'stale'; record.updatedAt = new Date(now()).toISOString(); record.staleReason = reason;
      writeRecord(file, record);
    } catch { /* the typed stop remains safe even if the draft cannot be rewritten */ }
  }
  function learnedAnswerGuard(installed, operationName, result) {
    if (!installed.learned || result?.outcome !== 'ok') return result;
    const shape = installed.learnedShapes?.[operationName] ?? installed.draft?.evidence?.answerShapes?.[operationName] ?? installed.draft?.evidence?.answerShape ?? null;
    if (!shape || result.result === undefined) return result;
    const check = answerMatchesShape(shape, result.result);
    if (check.ok) return result;
    learnedMarkStale(installed, operationName, check.reason);
    return { outcome: 'stale', decidedBy: 'site', reason: check.reason,
      next: { op: 'navigate', url: installed.map.origins[0], page: true }, requests: result.requests ?? 0, bytes: result.bytes ?? 0 };
  }
  function learnedAccountPath(installed) {
    for (const draft of installed.drafts ?? [installed.draft]) {
      if (typeof draft?.evidence?.accountPath === 'string') return draft.evidence.accountPath;
      const name = draft?.source?.session?.check, check = name ? draft.source.operations?.[name] : null;
      const found = Object.entries(check?.expect?.json ?? {}).find(([, value]) => typeof value === 'string' && /\{\{\s*binding\./u.test(value));
      if (found) return found[0];
    }
    const name = installed.map.session?.check, check = name ? installed.map.operations?.[name] : null;
    return Object.entries(check?.expect?.json ?? {}).find(([, value]) => typeof value === 'string' && /\{\{\s*binding\./u.test(value))?.[0] ?? null;
  }
  function learnedCheckOperation(installed) {
    const name = installed.map.session?.check ?? installed.draft?.source?.session?.check;
    const operation = name ? installed.map.operations?.[name] : null;
    if (!operation) return null;
    const expect = operation.expect ? { ...operation.expect } : {};
    if (expect.json && typeof expect.json === 'object') {
      const json = Object.fromEntries(Object.entries(expect.json).filter(([, value]) => !(typeof value === 'string' && /\{\{\s*binding\./u.test(value))));
      if (Object.keys(json).length) expect.json = json; else delete expect.json;
    }
    return { name, operation: { ...operation, expect, result: { as: 'json' } } };
  }
  function learnedAccountDigest(value) {
    return createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
  }
  function learnedBindingName(installed) {
    for (const draft of installed.drafts ?? []) {
      const name = draft.source?.session?.check, check = name ? draft.source.operations?.[name] : null;
      const found = Object.values(check?.expect?.json ?? {}).map(value => typeof value === 'string' ? /\{\{\s*binding\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/u.exec(value)?.[1] : null).find(Boolean);
      if (found) return found;
    }
    const check = installed.map.session?.check ? installed.map.operations?.[installed.map.session.check] : null;
    return Object.values(check?.expect?.json ?? {}).map(value => typeof value === 'string' ? /\{\{\s*binding\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/u.exec(value)?.[1] : null).find(Boolean) ?? 'account';
  }
  function learnedJoinedBindingCheck(installed, login) {
    if (!installed.learnedJoinedInstalled) return null;
    if (!installed.learnedAccountKey) return installed.map.signIn ? { reason: 'account_unknown' } : null;
    const binding = installed.bindings?.[login];
    const name = learnedBindingName(installed);
    if (!binding || binding[name] === undefined) return { reason: 'binding_account_missing' };
    if (!installed.learnedAccountKey || learnedAccountDigest(binding[name]) !== installed.learnedAccountKey) return { reason: 'other_account' };
    return null;
  }
  // The account a learned read is bound to: what its own check answered for this session, kept in the encrypted session
  // record only. It is used when its digest is the one the read was learned with.
  function boundToLearnedAccount(installed, login, account) {
    if (!installed.learned || installed.learnedJoinedInstalled || typeof account !== 'string' || learnedAccountDigest(account) !== installed.learnedAccountKey) return installed;
    return { ...installed, bindings: { ...(installed.bindings ?? {}), [login]: { [learnedBindingName(installed)]: account } } };
  }
  function checkBinding(map, binding) {
    try { return checkOperationInput(map.binding, binding); }
    catch (error) { if (error instanceof SiteInputError) throw new SiteRuntimeError('binding_invalid', error.message.replace(/^input/u, 'binding')); throw error; }
  }
  /** Install or update a map. A login's binding (account number, account name...) is kept across updates. */
  function install(source, { login = null, binding = null } = {}) {
    const map = checkSiteMap(source);
    ensureDirs();
    const sha256 = siteMapDigest(map);
    let bindings = {};
    let logins = [];
    try { const previous = JSON.parse(readFileSync(mapFile(map.site), 'utf8')); bindings = previous.bindings ?? {}; logins = previous.logins ?? []; } catch { bindings = {}; }
    if (login) logins = [...new Set([...logins, login])];
    if (binding !== null) {
      if (!login) throw new SiteRuntimeError('usage', 'a binding belongs to a login');
      bindings[login] = checkBinding(map, binding);
    }
    writeAtomic(mapFile(map.site), JSON.stringify({ schema: 'apc-mapped-site-install.v1', source, sha256, login, logins, bindings, installedAt: new Date(now()).toISOString() }, null, 2));
    audit({ action: 'install', site: map.site, mapSha256: sha256 });
    return { ok: true, ...siteMapSummary(map, sha256), defaultLogin: login !== null, allowedLogins: logins.length, boundLogins: Object.keys(bindings).length };
  }
  /** Allow another login for a site (each site uses only the logins installed for it, whoever calls). */
  function allow(site, { login }) {
    loadInstalled(site);
    if (typeof login !== 'string' || !/^keevault:\/\/[A-Za-z0-9_-]{8,64}$/u.test(login)) throw new SiteRuntimeError('usage', 'a login is a vault reference (keevault://...)');
    const file = JSON.parse(readFileSync(mapFile(site), 'utf8'));
    file.logins = [...new Set([...(file.logins ?? []), ...(file.login ? [file.login] : []), login])];
    writeAtomic(mapFile(site), JSON.stringify(file, null, 2));
    audit({ action: 'allow', site, login: loginKey(login) });
    return { ok: true, site, allowedLogins: file.logins.length };
  }
  /** Set the binding a person enrols with one login. A changed binding ends that login's session. */
  function bind(site, { login = null, binding } = {}) {
    const installed = loadInstalled(site);
    const chosen = login ?? installed.login;
    if (typeof chosen !== 'string' || !chosen) throw new SiteRuntimeError('login_required_argument', 'name the login (a vault reference) for this site');
    const file = JSON.parse(readFileSync(mapFile(site), 'utf8'));
    file.bindings = { ...(file.bindings ?? {}), [chosen]: checkBinding(installed.map, binding) };
    file.logins = [...new Set([...(file.logins ?? []), chosen])];
    writeAtomic(mapFile(site), JSON.stringify(file, null, 2));
    audit({ action: 'bind', site, login: loginKey(chosen) });
    return { ok: true, site, bound: Object.keys(installed.map.binding) };
  }
  const bindingDigest = (installed, login) => createHash('sha256').update(JSON.stringify(installed.bindings?.[login] ?? null)).digest('hex').slice(0, 16);
  function remove(site) {
    checkSite(site);
    const learnedRoot = path.join(stateDir, 'drafts', site), learnedFilesForSite = existsSync(learnedRoot) ? listRecords(learnedRoot) : [];
    if (!existsSync(mapFile(site)) && learnedFilesForSite.length === 0) throw new SiteRuntimeError('site_unknown', `no map or learned site is available for ${site}`);
    if (existsSync(mapFile(site))) unlinkSync(mapFile(site));
    if (existsSync(learnedRoot)) rmSync(learnedRoot, { recursive: true, force: true });
    const learnedTraces = path.join(stateDir, 'traces', site);
    if (existsSync(learnedTraces)) rmSync(learnedTraces, { recursive: true, force: true });
    // A latched stop outlives the map: removing and installing it again must not clear what a person has to decide
    //. Latched records stay (cookies dropped); a person clears them with apc site clear.
    let sessions = 0;
    let latchesKept = 0;
    if (existsSync(sessionsDir)) for (const name of readdirSync(sessionsDir)) {
      if (!name.startsWith(`${site}~`) || !name.endsWith('.session')) continue;
      const file = path.join(sessionsDir, name);
      let held = null;
      try {
        const envelope = JSON.parse(readFileSync(file, 'utf8'));
        const decipher = createDecipheriv('aes-256-gcm', custodyKey(), Buffer.from(envelope.iv, 'base64'));
        decipher.setAAD(Buffer.from(name.slice(0, -'.session'.length)));
        decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
        held = JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.data, 'base64')), decipher.final()]).toString('utf8'));
      } catch { held = { latch: { outcome: 'unexpected_page', reason: 'session_record_unreadable' } }; }
      if (held?.latch) {
        if (held.site) { Object.assign(held, { state: 'signed_out', jar: null, vars: {}, secrets: {}, pending: null }); saveRecord({ ...emptyRecord(held.site, held.login), ...held }); }
        latchesKept += 1;
        continue;
      }
      unlinkSync(file);
      sessions += 1;
    }
    audit({ action: 'remove', site, latchesKept, learnedRemoved: learnedFilesForSite.length });
    return { ok: true, site, sessionsRemoved: sessions, latchesKept, learnedRemoved: learnedFilesForSite.length };
  }
  // Learned tasks, kept for the person (the recorder's drafts of a task seen done in the browser). A task becomes a
  // map only by a person's word: never offered, never run, by itself.
  const TASK_RECORD = 'apc-auto-map.v1';
  // The owner knows a login as the vault's entry id; a person and the site runtime name it by its reference. The same
  // entry under two names: shown by its reference, found by either.
  const loginRef = value => (typeof value === 'string' && /^keevault:\/\/[A-Za-z0-9_-]{22}$/u.test(value)) ? value : null;
  const refOfLogin = value => loginRef(value) ?? (typeof value === 'string' && /^[A-Za-z0-9+/]{22}={0,2}$/u.test(value) ? refOfEntryId(value) : null);
  function taskDraftRecords(site, login = null, pick = null) {
    checkSite(site);
    const root = path.join(stateDir, 'drafts', site);
    if (!existsSync(root)) return [];
    return listRecords(root).filter(({ record }) => {
      if (record?.schema !== TASK_RECORD || record.state !== 'task' || record.site !== site) return false;
      if (pick !== null && record.operation !== pick) return false;
      if (login === null) return true;
      const ref = refOfLogin(record.login);
      return loginKey(login) === record.loginKey || (ref !== null && loginKey(login) === loginKey(ref));
    });
  }
  function taskDrafts() {
    const draftsRoot = path.join(stateDir, 'drafts');
    const rows = [];
    if (existsSync(draftsRoot)) for (const site of readdirSync(draftsRoot).sort()) for (const { file, record } of taskDraftRecords(site)) {
      const draft = record.task ?? {};
      rows.push({ site, loginKey: record.loginKey, ...(refOfLogin(record.login) ? { login: refOfLogin(record.login) } : {}), operation: record.operation, state: draft.state ?? null, notReadyBecause: draft.notReadyBecause ?? [], inputs: (draft.inputs ?? []).map(field => field.name),
        ...(draft.confirmation ? { confirmation: draft.confirmation.text } : {}), createdAt: record.createdAt ?? null, file });
    }
    return { ok: true, drafts: rows };
  }
  function taskDraft(site, { login = null, draft: pick = null } = {}) {
    const rows = taskDraftRecords(site, login, pick);
    if (rows.length === 0) throw new SiteRuntimeError('draft_unknown', `no task draft is kept for ${site}${login ? ' and this login' : ''}${pick ? ` named ${pick}` : ''}`);
    if (rows.length > 1) throw new SiteRuntimeError('draft_ambiguous', `${site} keeps ${rows.length} task drafts for this login (${rows.map(row => row.record.operation).join(', ')}); name one with --draft`);
    const { file, record } = rows[0], draft = record.task ?? {};
    // Said before the install: a commit proven by the site's own answer rests on that answer alone (a read-back looks again).
    const commitStep = draft.state === 'ready' ? Object.values(draft.map?.operations ?? {}).flatMap(operation => operation.steps ?? []).find(step => step.commit) : null;
    const proof = !commitStep ? null : commitStep.readBack ? 'read_back' : 'site_answer';
    return { ok: true, site, loginKey: record.loginKey, ...(refOfLogin(record.login) ? { login: refOfLogin(record.login) } : {}), operation: record.operation, draft: record.task, createdAt: record.createdAt ?? null, file,
      ...(proof ? { proof: proof === 'site_answer' ? { by: proof, note: 'APC takes the site\'s own answer as proof. It does not look a second time.' } : { by: proof } } : {}) };
  }
  // The draft's map, added to the site's own map when there is one (its sign-in and its reads stay), else installed as
  // it is. Not ready: refused with its reasons. An operation of that name already there: refused by name.
  function addTaskDraft(site, { login = null, draft: pick = null, name = null } = {}) {
    const rows = taskDraftRecords(site, login, pick);
    if (rows.length === 0) throw new SiteRuntimeError('draft_unknown', `no task draft is kept for ${site}${login ? ' and this login' : ''}${pick ? ` named ${pick}` : ''}`);
    if (rows.length > 1) throw new SiteRuntimeError('draft_ambiguous', `${site} keeps ${rows.length} task drafts for this login (${rows.map(row => row.record.operation).join(', ')}); name one with --draft`);
    const { file, record } = rows[0], draft = record.task ?? {};
    const operationName = name ?? record.operation;
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u.test(`${operationName ?? ''}`)) throw new SiteRuntimeError('usage', 'an operation is a name (a letter, then letters, digits, . _ -)');
    const because = (draft.notReadyBecause ?? []).map(code => code === 'confirmation_misses_inputs' && draft.confirmation?.missing?.length ? `${code} (the proof line does not name ${draft.confirmation.missing.join(', ')})` : code).join(', ');
    if (draft.state !== 'ready' || !draft.map?.operations?.[record.operation]) throw new SiteRuntimeError('task_draft_not_ready', `${record.operation} is not ready, because ${because || 'the task was not seen whole'}`);
    // The person's own words, not the engine's checked copy of them: the raw source is what install takes again.
    try { checkSiteMap(draft.map); } catch (error) { throw new SiteRuntimeError('task_draft_invalid', `the draft's map is not a valid map: ${error.message}`); }
    const learned = draft.map.operations[record.operation];
    let own = null;
    try { loadInstalled(site); own = JSON.parse(readFileSync(mapFile(site), 'utf8')).source; } catch (error) { if (error?.code !== 'site_unknown') throw error; }
    let source;
    if (own) {
      if (Object.hasOwn(own.operations, operationName)) throw new SiteRuntimeError('operation_exists', `${site} already has an operation ${operationName}; name another with --name`);
      // The task's own contacts must be the person's map's; a learned sign-in stays the person's when the map has one.
      const taskOrigins = [...new Set(Object.values(learned.steps ?? {}).flatMap(step => [step.request?.url]).filter(url => typeof url === 'string').map(url => { try { return new URL(url).origin; } catch { return null; } }).filter(Boolean))];
      for (const origin of taskOrigins) if (!(own.origins ?? []).includes(origin)) throw new SiteRuntimeError('origin_differs', `the draft contacts ${origin}, which the map of ${site} does not name`);
      source = { ...own, operations: { ...own.operations, [operationName]: learned } };
    } else source = { ...draft.map, operations: { [operationName]: learned } };
    // The installed map's login: the person's word (a reference), else the site's own map's, else the draft's by reference.
    const chosen = [login, own?.login, record.login].map(refOfLogin).find(item => item !== null) ?? null;
    const reply = install(source, { login: chosen });
    audit({ action: 'addTaskDraft', site, operation: operationName, draft: path.basename(file), merged: Boolean(own) });
    try { unlinkSync(file); } catch { /* installed all the same */ }
    return { ...reply, added: operationName, fromTaskDraft: record.operation, merged: Boolean(own) };
  }
  function list() {
    const sites = [];
    if (existsSync(mapsDir)) for (const name of readdirSync(mapsDir).filter(item => item.endsWith('.json')).sort()) {
      try {
        const installed = loadInstalled(name.slice(0, -5));
        sites.push({ site: installed.map.site, title: installed.map.title, operations: Object.keys(installed.map.operations), mapSha256: installed.sha256, learned: false });
      } catch (error) { sites.push({ site: name.slice(0, -5), error: error.code ?? 'site_map_invalid', learned: false }); }
    }
    const draftsRoot = path.join(stateDir, 'drafts');
    if (existsSync(draftsRoot)) for (const site of readdirSync(draftsRoot).sort()) {
      const rows = listRecords(path.join(draftsRoot, site)).filter(({ record }) => record.source?.schema === 'apc-mapped-site.v1' && record.source?.site === site);
      if (!rows.length) continue;
      const installed = sites.find(row => row.site === site && row.learned === false);
      const learned = { site, title: site, operations: [...new Set(rows.flatMap(({ record }) => Object.keys(record.source.operations ?? {})))], learned: true,
        states: Object.fromEntries(rows.map(({ record }) => record.state).map(state => [state, (rows.filter(({ record }) => record.state === state).length)])) };
      if (installed) installed.learned = true; else sites.push(learned);
    }
    for (const draft of existsSync(draftsRoot) ? taskDrafts().drafts : []) {
      let row = sites.find(item => item.site === draft.site && !item.error);
      if (!row) { row = { site: draft.site, title: draft.site, operations: [], learned: false }; sites.push(row); }
      (row.taskDrafts ??= []).push({ operation: draft.operation, state: draft.state, ...(draft.state === 'ready' ? {} : { notReadyBecause: draft.notReadyBecause }) });
    }
    return { ok: true, sites };
  }
  /**
   * Return the operation offer for an exact origin without opening custody or
   * contacting the network.  The front door uses this before a browser/session
   * exists.  A map is eligible only when its installed default login is
   * unambiguous; allowed-but-not-default logins are deliberately not selected.
   */
  function offer(url) {
    let origin;
    try { origin = new URL(url).origin; } catch { return null; }
    const matches = [];
    for (const name of (existsSync(mapsDir) ? readdirSync(mapsDir) : []).filter(item => item.endsWith('.json')).sort()) {
      try {
        // Cheap origin prefilter: an unmapped miss must not fully validate all
        // installed maps. Full validation remains mandatory for a match.
        const raw = JSON.parse(readFileSync(path.join(mapsDir, name), 'utf8'));
        if (!Array.isArray(raw?.source?.origins) || !raw.source.origins.includes(origin)) continue;
        const installed = loadInstalled(name.slice(0, -5));
        if (!installed.map.origins.includes(origin)) continue;
        const summary = siteMapSummary(installed.map, installed.sha256);
        const learned = [];
        const learnedRoot = path.join(stateDir, 'drafts', installed.map.site);
        const learnedAccounts = installed.login ? [loginKey(installed.login)] : (existsSync(learnedRoot) ? readdirSync(learnedRoot) : []);
        if (learnedAccounts.length > 0) for (const account of learnedAccounts) {
          const accountDir = path.join(learnedRoot, account);
          if (!existsSync(accountDir)) continue;
          for (const { record: draft } of listRecords(accountDir)) {
            try {
              if (draft.state !== 'runnable' || draft.source?.site !== installed.map.site) continue;
              for (const [name, operation] of Object.entries(draft.source.operations ?? {})) {
                if (name === draft.source.session?.check) continue;
                if (summary.operations.some(row => row.name === name) || learned.some(row => row.name === name)) continue;
                learned.push({ name, learned: true, kind: 'read', description: operation.description ?? `Read ${operation.request?.method ?? 'GET'} ${operation.request?.url ?? ''}`, method: operation.request?.method ?? null,
                  input: Object.fromEntries(Object.entries(operation.input ?? {}).map(([key, spec]) => [key, { type: spec.type, ...(spec.optional ? { optional: true } : {}) }])), result: operation.result?.as ?? 'json' });
              }
            } catch { /* malformed learned drafts are not offers */ }
          }
        }
        matches.push({ site: installed.map.site, title: installed.map.title, operations: [...summary.operations, ...learned],
          ...(typeof installed.login !== 'string' || installed.login === '' ? { loginRequired: true, loginOptions: installed.logins } : {}) });
      } catch { /* an invalid map is not an offer */ }
    }
    if (matches.length === 0) {
      const draftsRoot = path.join(stateDir, 'drafts');
      if (existsSync(draftsRoot)) for (const siteName of readdirSync(draftsRoot)) {
        const siteRoot = path.join(draftsRoot, siteName);
        if (!existsSync(siteRoot)) continue;
        const learned = [];
        let title = siteName;
        const accounts = readdirSync(siteRoot);
        for (const account of accounts) for (const { record: draft } of listRecords(path.join(siteRoot, account))) {
          try {
            if (draft.state !== 'runnable' || !draft.source?.origins?.includes(origin)) continue;
            for (const [name, operation] of Object.entries(draft.source.operations ?? {})) if (name !== draft.source.session?.check && !learned.some(row => row.name === name)) learned.push({ name, learned: true, kind: 'read', description: operation.description ?? `Read ${operation.request?.method ?? 'GET'} ${operation.request?.url ?? ''}`, method: operation.request?.method ?? null, input: operation.input ?? {}, result: operation.result?.as ?? 'json' });
          } catch { /* malformed learned drafts are not offers */ }
        }
        if (learned.length) { matches.push({ site: siteName, title, operations: learned, learnedOnly: true,
          ...(accounts.length > 1 ? { loginRequired: true, loginOptions: [] } : {}) }); break; }
      }
    }
    return matches.length === 1 ? { ok: true, ...matches[0] } : null;
  }
  function show(site, { login = null } = {}) {
    let installed;
    try { installed = loadInstalled(site); }
    catch (error) {
      if (error?.code !== 'site_unknown') throw error;
      installed = learnedFor(site, login);
    }
    return { ok: true, ...siteMapSummary(installed.map, installed.sha256), installedAt: installed.installedAt };
  }
  function resolveLogin(installed, login) {
    const chosen = login ?? installed.login;
    if (typeof chosen !== 'string' || !chosen) throw new SiteRuntimeError('login_required_argument', 'name the login (a vault reference) for this site');
    // Only a login installed for this site: no caller can point a map's sign-in at another vault entry.
    if (!installed.logins.includes(chosen)) throw new SiteRuntimeError('login_not_allowed', 'that login is not installed for this site (apc site add --login or apc site allow)');
    return chosen;
  }

  /** A challenge latch left by the earlier rule is lifted where the record is next used, and the audit says so. */
  function dropChallengeLatch(record) {
    if (!record.latch || heldLatch(record)) return;
    audit({ action: 'latch_dropped', site: record.site, login: loginKey(record.login), outcome: 'challenge', reason: 'a challenge does not latch' });
    record.latch = null;
  }

  // ------------------------------------------------------------------------------------------- audit
  function audit(line) {
    try { ensureDirs(); appendFileSync(path.join(stateDir, 'audit.jsonl'), `${JSON.stringify({ time: new Date(now()).toISOString(), ...line })}\n`, { mode: 0o600 }); }
    catch { /* the audit never blocks a result */ }
  }

  // ------------------------------------------------------------------------------------------- one request
  function sessionUsable(record, installed) {
    if (record.state !== 'signed_in' || record.mapSha256 !== installed.sha256) return false;
    if (installed.learned && !installed.learnedJoinedInstalled) {
      const accountKey = installed.learnedAccountKey ?? installed.drafts?.map(draft => draft.accountKey ?? draft.evidence?.accountKey).find(value => typeof value === 'string');
      if (!accountKey || record.bindingSha !== accountKey) return false;
    } else if ((record.bindingSha ?? null) !== bindingDigest(installed, record.login)) return false;
    if (record.expiresAt !== null && record.expiresAt <= now() + 5_000) return false;
    return true;
  }
  /** Bounds of a run: the caller's (a combined read) plus this operation's own; one shared request counter. */
  function boundFor(parent, operation) {
    const { maxRequests, deadlineSeconds } = operation.limits ?? {};
    if (!parent && !maxRequests && !deadlineSeconds) return null;
    const counter = parent?.counter ?? { used: 0 };
    const levels = [...(parent?.levels ?? [])];
    if (maxRequests || deadlineSeconds) levels.push({ start: counter.used, max: maxRequests ?? Infinity, deadlineAt: deadlineSeconds ? now() + deadlineSeconds * 1000 : Infinity });
    return { counter, levels };
  }
  function boundStop(bound, upcoming = 1) {
    for (const level of bound?.levels ?? []) {
      if (bound.counter.used - level.start + upcoming > level.max) return 'max_requests';
      if (now() >= level.deadlineAt) return 'deadline';
    }
    return null;
  }
  const boundRemainingMs = bound => Math.min(Infinity, ...(bound?.levels ?? []).map(level => level.deadlineAt - now()));
  /** Build and send one request of the map, inside a run context. */
  async function send(run, spec, options) {
    run.asked = 0; // requests of this one exchange handed to the transport: the map's own, then its redirects
    try { return await sendChecked(run, spec, options); }
    catch (error) {
      if (!(error instanceof Stop)) throw error;
      if (error.by === null) error.by = 'apc';
      // A stop before the first request is handed over (a value missing, the bound used up, the lock lost) is one before
      // anything left. A stop at a later hop is not: the request itself was answered.
      error.left = run.asked > 1 || error.answered === true || (run.asked === 1 && error.sent !== false);
      throw error;
    }
  }
  async function sendChecked(run, spec, { follow, maxBytes, stepName = null }) {
    const { map } = run.installed;
    const used = new Set();
    const resolve = segments => resolveValue(run, segments, stepName);
    const urlText = spec.literal ? spec.url : renderString(spec.url, resolve, { used, defaultFilter: root => (root === 'input' ? 'url' : 'raw') });
    let url;
    try { url = new URL(urlText); } catch { throw new Stop('unexpected_page', { step: stepName, reason: 'url_invalid' }); }
    url.hash = '';
    if (!map.origins.includes(url.origin)) throw new Stop('refused', { step: stepName, reason: 'origin_not_in_map' });
    if (spec.query) for (const [name, item] of Object.entries(spec.query)) url.searchParams.append(name, renderString(item, resolve, { used }));
    // The vault's values go only to the map's credential origins, and are released for exactly that URL.
    const credentialBearing = spec.roots.includes('login') || spec.roots.includes('otp');
    if (credentialBearing && !map.credential?.origins.includes(url.origin)) throw new Stop('refused', { step: stepName, reason: 'credential_origin' });
    run.requestUrl = url;
    // The vault releases each value for exactly this URL, after the origin is known and checked.
    for (const name of loginNamesOf(spec)) {
      // A sign-in can cross several map origins. Releasing once and reusing the
      // plaintext would let a later credential-bearing request bypass the
      // vault's destination gate (the first request may have been on the saved
      // login site). Cache only within the same origin; a new origin must pass
      // the broker gate again before the value is rendered into its body.
      if (run.released.has(name) && run.releasedOrigins?.get(name) === url.origin) continue;
      const label = map.credential?.fields[name];
      if (!label) throw new Stop('unexpected_page', { step: stepName, reason: `missing_login_${name}` });
      if (!credentials) throw new Stop('refused', { step: stepName, reason: 'no_credential_source' });
      let value;
      try { value = await credentials.release(run.login, label, url.href); }
      catch (error) { throw new Stop('refused', { step: stepName, reason: [error?.code, error?.error, error?.reason].find(name => typeof name === 'string' && /^[a-z][a-z_]{2,47}$/u.test(name)) ?? 'vault_refused' }); }
      if (typeof value !== 'string' || !value) throw new Stop('refused', { step: stepName, reason: 'vault_value_empty' });
      run.released.set(name, value);
      (run.releasedOrigins ??= new Map()).set(name, url.origin);
    }
    // The vault's one-time code (T5): made for exactly this URL, now that the origin is known and checked and the vault's
    // other values are released, inside the credential port. Kept only while this request is built and sent (run.otp).
    let derived = false;
    if (spec.roots.includes('otp') && run.codeFrom === 'vault' && !(typeof run.otp === 'string' && run.otp)) {
      if (!credentials?.oneTimeCode) throw new Stop('refused', { step: stepName, reason: 'no_code_source' });
      try { run.otp = await credentials.oneTimeCode(run.login, url.href); derived = true; }
      catch (error) { throw new Stop('refused', { step: stepName, reason: [error?.code, error?.error, error?.reason].find(name => typeof name === 'string' && /^[a-z][a-z_]{2,47}$/u.test(name)) ?? 'vault_refused' }); }
      if (typeof run.otp !== 'string' || !run.otp) { run.otp = null; throw new Stop('refused', { step: stepName, reason: 'vault_value_empty' }); }
      run.codeTries = (run.codeTries ?? 0) + 1;
    }
    // Header order is part of how a client looks to a site's firewall. Sent as: user-agent, accept-encoding (gzip unless
    // the map says otherwise), the map's fixed headers, the body's content-type, the step's headers in the map's order;
    // the cookie jar's cookie, content-length, host and connection follow the map's header order.
    const headers = {};
    // An adopted browser session continues as that browser (its own user agent, recorded at adoption); else the map's.
    const agent = run.record.userAgent ?? map.userAgent;
    if (agent) headers['user-agent'] = agent;
    headers['accept-encoding'] = map.headers?.['accept-encoding'] ?? 'gzip';
    for (const [name, value] of Object.entries(map.headers ?? {})) if (name !== 'accept-encoding') headers[name] = value;
    let body = null;
    let contentType = null;
    if (spec.form) {
      body = new URLSearchParams(Object.entries(spec.form).map(([name, item]) => [name, renderString(item, resolve, { used })])).toString();
      contentType = spec.contentType ?? 'application/x-www-form-urlencoded; charset=UTF-8';
    } else if (spec.json !== undefined) {
      body = JSON.stringify(renderJson(spec.json, resolve, used));
      contentType = spec.contentType ?? 'application/json';
    } else if (spec.jsonFrom) {
      const base = resolve(parsePath(spec.jsonFrom));
      if (base === undefined || base === null || typeof base !== 'object') throw new Stop('unexpected_page', { step: stepName, reason: 'json_from_missing' });
      const document = structuredClone(base);
      for (const [where, item] of Object.entries(spec.jsonSet ?? {})) setPath(document, parsePath(where), renderJson(item, resolve, used));
      body = JSON.stringify(document);
      contentType = spec.contentType ?? 'application/json';
    } else if (spec.body !== undefined) {
      body = spec.literal ? spec.body : renderString(spec.body, resolve, { used });
      contentType = spec.contentType ?? 'text/plain; charset=UTF-8';
    } else if (spec.multipart) {
      const fileSpec = spec.multipart.file;
      const filePath = run.input?.[fileSpec.input];
      if (typeof filePath !== 'string' || !path.isAbsolute(filePath) || /[\r\n\0]/u.test(filePath)) throw new Stop('refused', { step: stepName, reason: 'upload_path_invalid' });
      let fileBytes;
      try { const size = statSync(filePath).size; const max = fileSpec.maxBytes ?? 64_000_000; if (size > max) throw new Stop('refused', { step: stepName, reason: 'upload_too_large' }); fileBytes = readFileSync(filePath); }
      catch (error) { if (error instanceof Stop) throw error; throw new Stop('refused', { step: stepName, reason: 'upload_unreadable' }); }
      const boundary = `----apc-${randomBytes(12).toString('hex')}`; const chunks = [];
      const part = (name, value) => { chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`)); };
      for (const [name, item] of Object.entries(spec.multipart.fields ?? {})) part(name, renderString(item, resolve, { used }));
      const filename = fileSpec.filename ? renderString(fileSpec.filename, resolve, { used }) : path.basename(filePath);
      if (!/^[^\r\n\0"]{1,255}$/u.test(filename)) throw new Stop('refused', { step: stepName, reason: 'upload_filename_invalid' });
      chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${fileSpec.field}"; filename="${filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`), fileBytes, Buffer.from(`\r\n--${boundary}--\r\n`));
      body = Buffer.concat(chunks); contentType = `multipart/form-data; boundary=${boundary}`; fileBytes = null;
    }
    if (contentType && !Object.hasOwn(spec.headers ?? {}, 'content-type')) headers['content-type'] = contentType;
    for (const [name, item] of Object.entries(spec.headers ?? {})) {
      const value = renderString(item, resolve, { used });
      if (/[\r\n\0]/u.test(value)) throw new Stop('unexpected_page', { step: stepName, reason: `header_${name}_invalid` });
      headers[name] = value;
    }
    const unsafe = unsafeEnvironment(environment);
    if (unsafe) throw new Stop('refused', { step: stepName, reason: `environment_${unsafe}` });
    const interval = map.limits.minRequestIntervalMs;
    // A run's request and time bounds (maxRequests, deadlineSeconds): checked before the request is built to leave, and
    // its timeout is cut to what is left, so the answer comes inside the caller's wait.
    let timeoutMs = map.limits.timeoutMs;
    let deadline = null;
    if (run.bound) {
      const over = boundStop(run.bound, 1);
      if (over) throw new Stop('budget', { step: stepName, reason: over, by: 'apc' });
      const left = boundRemainingMs(run.bound) - Math.max(0, run.record.lastRequestAt + interval - now());
      if (left < 1000) throw new Stop('budget', { step: stepName, reason: 'deadline', by: 'apc' });
      timeoutMs = Math.min(timeoutMs, left);
      // One signal across every hop, pause and body read of this request.
      if (Number.isFinite(left)) deadline = AbortSignal.timeout(Math.ceil(left));
    }
    const beforeSend = async () => {
      const wait = run.record.lastRequestAt + interval - now();
      if (wait > 0) await sleep(wait);
      if (run.bound && boundStop(run.bound, 1)) throw new Stop('budget', { step: stepName, reason: boundStop(run.bound, 1), by: 'apc' });
      // Checked again right before each request leaves (a pause may have cost this run its lock).
      if (!stillHeld(run.record.site, run.record.login)) throw new Stop('budget', { step: stepName, reason: 'lock_lost', by: 'apc' });
      run.record.lastRequestAt = now();
      run.asked += 1;
    };
    if (!stillHeld(run.record.site, run.record.login)) throw new Stop('budget', { step: stepName, reason: 'lock_lost', by: 'apc' });
    if (credentialBearing) run.credentialSent = true;
    let response;
    try {
      response = await exchange({ ...(fetchImpl ? { fetchImpl } : {}), jar: run.jar, request: { method: spec.method, url, headers, body },
        origins: new Set(map.origins), follow, timeoutMs, maxBytes, beforeSend, now, ...(deadline ? { signal: deadline } : {}),
        crossOriginHeaders: { ...(agent ? { 'user-agent': agent } : {}), 'accept-encoding': map.headers?.['accept-encoding'] ?? 'gzip',
          ...Object.fromEntries(Object.entries(map.headers ?? {}).filter(([name]) => name !== 'accept-encoding')) } });
    } catch (error) {
      if (error instanceof SiteTransportError && run.bound) {
        run.bound.counter.used += 1;
        if (deadline?.aborted || boundRemainingMs(run.bound) <= 0) { run.requests += 1; throw Object.assign(new Stop('budget', { step: stepName, reason: 'deadline', sent: error.sent, by: 'apc' }), { answered: error.answered }); }
      }
      if (error instanceof SiteTransportError) { run.requests += 1; throw Object.assign(new Stop('unavailable', { step: stepName, reason: error.code === 'aborted' ? 'aborted' : 'network', sent: error.sent, by: 'network' }), { answered: error.answered }); }
      throw error;
    } finally { body = null; if (derived) run.otp = null; }
    run.requests += response.requests;
    run.bytes += response.bytes;
    if (run.bound) run.bound.counter.used += response.requests;
    return viewOf(run, response);
  }
  function viewOf(run, response) {
    let text = null;
    let json;
    let parsed = false;
    const contentType = response.headers.get('content-type') ?? '';
    return {
      status: response.status, contentType, url: response.url, location: response.location, body: response.body,
      requests: response.requests, hops: response.hops, truncated: response.truncated, redirectBlocked: response.redirectBlocked,
      header: name => response.headers.get(name),
      text() { text ??= response.body.toString('utf8'); return text; },
      json() {
        if (!parsed) { parsed = true; try { json = JSON.parse(this.text()); } catch { json = undefined; } }
        return json;
      },
      hasCookie: (name, host) => jarHas(run.jar, name, host, now()),
      cookie: (name, host) => jarValue(run.jar, name, host, now()),
    };
  }
  function resolveValue(run, segments, stepName) {
    const [root, name] = segments;
    const missing = what => new Stop('unexpected_page', { step: stepName, reason: `missing_${what}` });
    switch (root) {
      case 'login':
        if (!run.released.has(name)) throw missing(`login_${name}`);
        return run.released.get(name);
      case 'otp':
        if (name !== 'code' || typeof run.otp !== 'string') throw missing('otp');
        return run.otp;
      case 'input': {
        const value = getPath(run.input ?? {}, segments.slice(1));
        if (value === undefined) throw missing(`input_${name}`);
        return value;
      }
      case 'binding': {
        const value = run.installed.bindings?.[run.login]?.[name];
        if (value === undefined) throw new Stop('refused', { step: stepName, reason: `binding_${name}_missing` });
        return value;
      }
      case 'vars': {
        const value = getPath(run.record.vars, segments.slice(1));
        if (value === undefined) throw missing(`vars_${name}`);
        return value;
      }
      case 'secret': {
        const value = run.record.secrets[name];
        if (typeof value !== 'string') throw missing(`secret_${name}`);
        return value;
      }
      case 'pkce': {
        run.record.pkce ??= (() => { const verifier = randomBytes(32).toString('base64url');
          return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') }; })();
        if (!['verifier', 'challenge'].includes(name)) throw missing(`pkce_${name}`);
        return run.record.pkce[name];
      }
      case 'random': {
        run.record.random ??= {};
        const make = { uuid: () => randomUUID(), hex: () => randomBytes(16).toString('hex'), state: () => randomBytes(16).toString('base64url'),
          nonce: () => randomBytes(16).toString('base64url') }[name];
        if (!make) throw missing(`random_${name}`);
        run.record.random[name] ??= make();
        return run.record.random[name];
      }
      case 'page':
        if (!run.page || !['number', 'size'].includes(name)) throw missing(`page_${name}`);
        return run.page[name];
      case 'now':
        if (name === 'ms') return now();
        if (name === 's') return Math.floor(now() / 1000);
        if (name === 'iso') return new Date(now()).toISOString();
        throw missing(`now_${name}`);
      default: throw missing(root);
    }
  }
  /** The engine's own tests on every response, after the map's fail rules: rate limits, server failures, bot walls. */
  function defaultOutcome(map, view, { write = false } = {}) {
    return engineRule(map, view, { write })?.outcome ?? null;
  }
  /** The engine's own rule that decided, with the marker that matched (a fixed pattern literal, never page text). */
  function engineRule(map, view, { write = false } = {}) {
    if (view.status === 429) return { outcome: 'rate_limited', reason: 'engine_rule:429' };
    if (view.status >= 500) return { outcome: write ? 'unknown' : 'unavailable', reason: 'engine_rule:5xx' };
    if (/^challenge$/iu.test(view.header('cf-mitigated') ?? '')) return { outcome: 'challenge', reason: 'engine_rule:cf-mitigated' };
    if (map.detectChallenges && !view.document && /text\/html/iu.test(view.contentType)) {
      const match = new RegExp(map.detectChallenges, 'iu').exec(view.text());
      if (match) {
        const marker = match[0].toLowerCase().slice(0, 48);
        return { outcome: 'challenge', reason: /^[a-z0-9 ./_:#-]+$/u.test(marker) ? `engine_rule:${marker}` : 'engine_rule' };
      }
    }
    return null;
  }
  // Expectations may compare with the run's inputs, binding and captured values ({{binding.account}}).
  const renderFor = (run, stepName = null) => value => (typeof value === 'string' && value.includes('{{')
    ? renderString(value, segments => resolveValue(run, segments, stepName)) : value);
  // A `fail` or sign-in test. Of an answer that holds the PDF asked for, what tests a page does not apply.
  const applies = (matcher, view, render) => { const asked = view.document ? testOfDocumentAnswer(matcher, { around: view.around === true }) : matcher; return asked !== null && matches(asked, view, render); };
  /**
   * A write that met the sign-in was not taken where the site said so at the door: the write's own answer is the sign-in
   * page (or a 401), or sends straight to it. Straight to it means the map knows that address: a sign-in test names it
   * (`url`), or it is a page of the map's own sign-in. Any other way there leads over a page that came after the write.
   */
  function turnedAway(map, view, render) {
    if (view.requests === 1) return true;
    if (view.requests !== 2) return false;
    const here = `${view.url.origin}${view.url.pathname}`;
    return map.session.loginRequired.some(matcher => matcher.url !== undefined && applies(matcher, view, render))
      || (map.signIn?.steps ?? []).some(step => { try { const page = new URL(step.request.url); return `${page.origin}${page.pathname}` === here; } catch { return false; } });
  }
  function firstRule(rules, view, render) { return (rules ?? []).find(rule => applies(rule.when, view, render)) ?? null; }
  /** An answer a map reads as a document: its PDF beside it (`document`), or why there is none (`documentMissing`). Not parsed yet. */
  async function findDocument(spec, view) {
    const { documentBytes } = await import('./apc-mapped-site-document.mjs');
    const found = { ...view, json: () => view.json() };
    try { found.document = documentBytes(spec, view, (value, where) => getPath(value, parsePath(where))); }
    catch (error) { found.documentMissing = error.code ?? 'document_not_pdf'; }
    // JSON around a file is not a page: what it says beside the file is tested as ever, without the file's own letters.
    if (found.document && spec.from === 'json') { const around = withoutValue(view.text(), getPath(view.json(), parsePath(spec.path))); found.around = true; found.text = () => around; }
    return found;
  }
  /**
   * That answer as its tests and captures see it: json is { pages, text }, body is the text. Nothing else of it goes on.
   * One that already fails a test of the answer itself (a 404) comes back as it is, and the caller names that test.
   */
  async function readDocument(run, expect, view, render, stepName = null) {
    if (unmet(answerTests(expect), view, render)) return view;
    const stopped = (outcome, reason, by) => new Stop(outcome, { step: stepName, reason, status: view.status, by });
    // A PDF that comes with a 404 or a redirect is no receipt, unless the map says it expects that status.
    if (expect?.status === undefined && !expect?.anyOf && (view.status < 200 || view.status > 299)) throw stopped('unexpected_page', 'document_not_2xx', 'site');
    if (!view.document) throw stopped('unexpected_page', view.documentMissing, 'site');
    // The reading may take as long as one request may, inside what is left of the run's own time.
    const left = boundRemainingMs(run.bound);
    if (left < 1000) throw stopped('budget', 'deadline', 'apc');
    const { documentText } = await import('./apc-mapped-site-document.mjs');
    let read;
    try { read = await documentText(view.document, { timeoutMs: Math.min(run.installed.map.limits.timeoutMs, left) }); }
    catch (error) {
      if (['document_locked', 'document_damaged', 'document_no_text', 'document_too_many_pages'].includes(error.code)) throw stopped('unexpected_page', error.code, 'site');
      if (error.code === 'document_timeout' && boundRemainingMs(run.bound) <= 0) throw stopped('budget', 'deadline', 'apc');
      throw stopped('unavailable', error.code === 'document_timeout' ? 'document_timeout' : 'document_parser_stopped', 'apc');
    }
    return { ...view, body: null, document: null, documentRead: read, text: () => read.text, json: () => read };
  }
  function extractAll(run, step, view) {
    for (const [name, spec] of Object.entries(step.extract ?? {})) {
      let value;
      if (spec.from === 'body') {
        const match = new RegExp(spec.regex, 'su').exec(view.text());
        value = match ? match[spec.group ?? (match.length > 1 ? 1 : 0)] : undefined;
      } else if (spec.from === 'json') {
        const body = view.json();
        if (spec.where) {
          if (!Array.isArray(body)) throw new Stop('unexpected_page', { step: step.name, reason: `capture_${name}_not_list`, status: view.status });
          const [field, expectedTemplate] = Object.entries(spec.where)[0];
          const expected = typeof expectedTemplate === 'string' ? renderString(expectedTemplate, segments => resolveValue(run, segments, step.name)) : expectedTemplate;
          const matches = body.filter(item => getPath(item, parsePath(field)) !== undefined && String(getPath(item, parsePath(field))) === String(expected));
          if (matches.length !== 1) throw new Stop('refused', { step: step.name, reason: matches.length === 0 ? `capture_${name}_no_match` : `capture_${name}_multiple_matches`, status: view.status });
          value = spec.path ? getPath(matches[0], parsePath(spec.path)) : matches[0];
        } else value = getPath(body, parsePath(spec.path));
      } else if (spec.from === 'html') {
        const html = view.text();
        if (spec.select) value = htmlSelect(html, spec.select);
        else if (spec.table) {
          const where = spec.where ? Object.fromEntries(Object.entries(spec.where).map(([field, expected]) => [field, typeof expected === 'string' ? renderString(expected, segments => resolveValue(run, segments, step.name)) : expected])) : null;
          value = htmlTableCell(html, spec.table, spec.cell, where);
          if (value?.__error) throw new Stop('refused', { step: step.name, reason: value.__error, status: view.status });
        } else value = hiddenInput(html, spec.input, spec.form, { action: typeof spec.action === 'string' ? renderString(spec.action, segments => resolveValue(run, segments, step.name)) : null, button: spec.button ?? null, base: view.url,
          fields: spec.fields && typeof spec.fields === 'object' ? Object.fromEntries(Object.entries(spec.fields).map(([field, value]) => [field, renderString(value, segments => resolveValue(run, segments, step.name))])) : null });
      } else if (spec.from === 'header') value = view.header(spec.name) ?? undefined;
      else if (spec.from === 'cookie') value = view.cookie(spec.name, view.url.hostname) ?? undefined;
      else if (spec.from === 'url' || spec.from === 'location') {
        const url = spec.from === 'url' ? view.url : view.location;
        value = url ? (spec.query ? url.searchParams.get(spec.query) ?? undefined : url.href) : undefined;
      } else if (spec.from === 'var') {
        const segments = parsePath(spec.path);
        value = getPath(segments[0] === 'secret' ? run.record.secrets : run.record.vars, segments[0] === 'secret' || segments[0] === 'vars' ? segments.slice(1) : segments);
      }
      if (value !== undefined && spec.parse === 'json' && typeof value === 'string') { try { value = JSON.parse(value); } catch { value = undefined; } }
      if (value !== undefined && spec.parse === 'jwt') value = jwtClaims(value);
      if (value !== undefined && spec.path !== undefined && !['json', 'var'].includes(spec.from)) value = getPath(value, parsePath(spec.path));
      // optional covers absence only: a value that is there but not of the expected form always stops.
      if (value !== undefined && value !== null && value !== '' && spec.pattern !== undefined
        && (!['string', 'number'].includes(typeof value) || !new RegExp(spec.pattern, spec.ignoreCase ? 'iu' : 'u').test(String(value)))) {
        throw new Stop('unexpected_page', { step: step.name, reason: `capture_${name}_invalid`, status: view.status });
      }
      if (value === undefined || value === null || value === '') {
        if (spec.optional) continue;
        throw new Stop('unexpected_page', { step: step.name, reason: `capture_${name}_missing`, status: view.status });
      }
      if (spec.secret) {
        if (typeof value !== 'string' && typeof value !== 'number') throw new Stop('unexpected_page', { step: step.name, reason: `capture_${name}_not_text` });
        run.record.secrets[name] = String(value);
      } else run.record.vars[name] = value;
    }
  }

  // ------------------------------------------------------------------------------------------- sign-in
  function newRun(installed, record, login, extra = {}) {
    return { installed, record, login, jar: createJar(record.jar), released: new Map(), requests: 0, bytes: 0, requestUrl: null, ...extra };
  }
  async function revisionOf(login) {
    if (!credentials?.describe) return null;
    try { return (await credentials.describe(login))?.revision ?? null; } catch { return null; }
  }
  /** Run the sign-in exchange inside a lock. Mutates the record; the caller saves it. */
  async function signInLocked(installed, record, login, { otp = null, force = false, bound = null, challenge = null, explicit = false } = {}) {
    const { map } = installed;
    if (!map.signIn) {
      record.state = 'signed_in'; record.mapSha256 = installed.sha256; record.signedInAt = now(); record.expiresAt = null;
      return { outcome: 'signed_in', requests: 0, bytes: 0 };
    }
    // A browser-only sign-in is never attempted here: a browser signs in and the session is adopted (adopt()).
    if (!map.signIn.steps.length) return { outcome: 'login_required', decidedBy: 'apc', reason: 'browser_sign_in', browserStart: map.signIn.browser.start, requests: 0, bytes: 0 };
    const steps = map.signIn.steps;
    const code = typeof otp === 'string' && otp ? otp : null;
    // The ask (T5): a parked exchange with a reference of its own. A code continues the ask it answers, and nothing else:
    // with no live ask, or with one named that is not the live one (a new challenge began in between), the code is refused
    // here, before any request is built. It belongs to an older challenge and would use up one of its tries.
    const park = record.pending && record.pending.expiresAt > now() && record.pending.mapSha256 === installed.sha256 ? record.pending : null;
    if (code !== null && !steps.some(step => step.needs === 'otp')) return { outcome: 'refused', decidedBy: 'apc', reason: 'no_code_step', requests: 0, bytes: 0 };
    // With a stop standing (the two tries spent, or a request the site may have taken), the code is not sent and the reply is
    // the stop's own. An ask that merely ended (its time, a sign-out) is not a stop: a code for it has expired.
    const stopped = record.latch && record.pending === null && !(record.latch.outcome === 'mfa' && record.latch.reason === 'code_needed') ? record.latch : null;
    if (code !== null && !park && stopped) {
      return { outcome: stopped.outcome, decidedBy: 'apc', reason: stopped.reason ?? null, step: stopped.step ?? steps.find(step => step.needs === 'otp')?.name ?? null, ...(stopped.tries !== undefined ? { tries: stopped.tries } : {}), latched: true, requests: 0, bytes: 0 };
    }
    if (code !== null && !park) return { outcome: 'mfa', decidedBy: 'apc', reason: 'code_expired', step: steps.find(step => step.needs === 'otp')?.name ?? null, tries: 0, latched: false, requests: 0, bytes: 0 };
    if (code !== null && challenge !== null && park.challenge !== challenge) return { outcome: 'mfa', decidedBy: 'apc', reason: 'code_stale', step: steps[park.step]?.name ?? null, challenge: park.challenge, tries: park.tries ?? 0, latched: false, requests: 0, bytes: 0 };
    const continuing = code !== null && park !== null;
    // Asked again while the ask stands (a person, an agent, a read's own sign-in): the same ask is answered again, nothing
    // is sent, and no second challenge begins. The ask ends by its time, by a sign-out, or by a person's clear.
    if (!continuing && park && code === null && park.step < steps.length) {
      record.state = 'pending';
      return { outcome: 'mfa', decidedBy: 'site', step: steps[park.step].name, reason: 'code_needed', latched: Boolean(record.latch), challenge: park.challenge,
        ...(park.needsCode ? { needsCode: park.needsCode } : {}), requests: 0, bytes: 0 };
    }
    dropChallengeLatch(record);
    // A person's or an agent's own sign-in, with the ask ended (a sign-out, its ten minutes) and nothing spent: a new
    // challenge begins. The stop after two tries is not an ask: it stands until a person clears it.
    if (explicit && !continuing && !park && ((record.latch?.outcome === 'mfa' && record.latch.reason === 'code_needed') || record.latch?.outcome === 'unknown')) record.latch = null;
    if (record.latch && !continuing) {
      // A refused password latches until the vault entry changes (a person saved a new one) or a person clears it; so does a
      // missing or ambiguous one-time-code entry, until the vault's entries for the site change (a latch carrying a revision).
      const revision = record.latch.revision != null ? await revisionOf(login) : null;
      if (!(revision !== null && record.latch.revision !== null && revision !== record.latch.revision)) {
        return { outcome: record.latch.outcome, decidedBy: 'apc', latched: true, reason: record.latch.reason ?? null, step: record.latch.step ?? null, requests: 0, bytes: 0 };
      }
      record.latch = null;
    }
    if (!continuing) {
      // A sign-in whose code comes from the vault is looked for first: with no usable entry nothing is sent, not the password
      // (the site would begin a challenge for a code that can never come). Said so, by name; latched until the vault changes.
      const vaultStep = steps.find(step => step.codeFrom === 'vault');
      if (vaultStep && typeof credentials?.peekOneTimeCode === 'function') {
        const look = await credentials.peekOneTimeCode(login, vaultStep.request.url);
        if (!look.ok) {
          record.state = 'latched'; record.latch = latchOf('refused', { step: vaultStep.name, reason: look.reason, at: now(), revision: await revisionOf(login) });
          saveRecord(record);
          return { outcome: 'refused', decidedBy: 'apc', latched: true, step: vaultStep.name, reason: look.reason, requests: 0, bytes: 0 };
        }
      }
      // Every try of the last 24 hours is kept: the hour's ceiling counts the last hour's, the day's (signInsPerDay,
      // where the map has one) all of them. A try counts whatever became of it.
      record.signIns = record.signIns.filter(at => at > now() - DAY_MS);
      const lastHour = record.signIns.filter(at => at > now() - HOUR_MS);
      if (lastHour.length >= map.limits.signInsPerHour && !force) {
        return { outcome: 'budget', decidedBy: 'apc', reason: 'sign_ins_per_hour', retryAfterSeconds: Math.ceil((lastHour[0] + HOUR_MS - now()) / 1000), requests: 0, bytes: 0 };
      }
      if (map.limits.signInsPerDay !== undefined && record.signIns.length >= map.limits.signInsPerDay && !force) {
        return { outcome: 'budget', decidedBy: 'apc', reason: 'sign_ins_per_day', retryAfterSeconds: Math.ceil((record.signIns[0] + DAY_MS - now()) / 1000), requests: 0, bytes: 0 };
      }
      record.signIns.push(now());
      record.jar = keptJar(record, map); // only the cookies the map keeps across sessions (a remembered device) stay
      record.vars = {}; record.secrets = {}; record.pkce = null; record.random = null; record.pending = null; record.userAgent = null;
      record.facts = Object.fromEntries(Object.entries(record.facts ?? {}).filter(([name]) => name.startsWith('count:')));
      record.state = 'signed_out';
      saveRecord(record); // the attempt counts even if this process dies mid-exchange
    }
    // Inside a bounded read the sign-in's requests count against its bounds too.
    const run = newRun(installed, record, login, { otp: code, bound });
    if (continuing) {
      run.jar = createJar(park.jar);
      record.vars = park.vars; record.secrets = park.secrets; record.pkce = park.pkce; record.random = park.random;
    }
    const askStep = park ? steps[park.step] : null;
    // What the page says about where the code went, as the site shows it (masked). Never a number whole: if the site shows
    // one, APC shows nothing.
    const needsCodeOf = step => {
      if (!step?.sentTo) return null;
      let shown = null;
      try { shown = renderString(step.sentTo, segments => resolveValue(run, segments, step.name)); } catch { shown = null; }
      return shown && !/[0-9]{5,}/u.test(shown) ? { sentTo: shown.slice(0, 120) } : null;
    };
    const parkNow = (index, extra = {}) => {
      record.pending = { step: index, expiresAt: park?.expiresAt ?? now() + PENDING_LIFETIME_MS, mapSha256: installed.sha256, jar: serializeJar(run.jar),
        vars: record.vars, secrets: record.secrets, pkce: record.pkce ?? null, random: record.random ?? null,
        challenge: park?.challenge ?? randomBytes(12).toString('base64url'), tries: park?.tries ?? 0, ...(park?.needsCode ? { needsCode: park.needsCode } : {}), ...extra };
      return record.pending;
    };
    record.pending = null;
    let lastStatus = null;
    let lastView = null; // the page the step before left the exchange on (a step's `when` is checked against it)
    const retryOf = (step, reason) => (step?.retry?.[reason] ?? []).map(name => steps.findIndex(item => item.name === name)).filter(index => index >= 0);
    const runStep = async index => {
      const step = steps[index];
      if (step.set) {
        for (const [name, template] of Object.entries(step.set)) record.vars[name] = renderString(template, segments => resolveValue(run, segments, step.name));
        return;
      }
      const view = await send(run, step.request, { follow: step.follow, maxBytes: map.limits.maxBytes, stepName: step.name });
      lastStatus = view.status;
      if (view.truncated) throw new Stop('unexpected_page', { step: step.name, reason: 'too_large', status: view.status, by: 'site' });
      const render = renderFor(run, step.name);
      const rule = firstRule(step.fail, view, render);
      if (rule) throw new Stop(rule.outcome, { step: step.name, reason: rule.reason ?? (CODE_OUTCOMES.includes(rule.outcome) ? rule.outcome : 'rule'), status: view.status, latch: rule.latch, by: 'site' });
      const fallback = engineRule(map, view);
      if (fallback) throw new Stop(fallback.outcome, { step: step.name, reason: fallback.reason, status: view.status, by: 'site' });
      lastView = view;
      if (step.expect) {
        const missing = unmet(step.expect, view, render);
        // At the code step, a page that is not the one a good code lands on is the site not taking the code.
        if (missing) throw new Stop(step.needs === 'otp' ? 'code_refused' : 'unexpected_page', { step: step.name, reason: `expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, status: view.status, by: step.needs === 'otp' ? 'apc' : 'site' });
      }
      try { extractAll(run, step, view); }
      catch (error) { if (error instanceof Stop) error.by ??= 'site'; throw error; }
    };
    try {
      // The plan: from the start, or from the parked step; on a retry after a refused code, first the steps a person would redo.
      // The steps a code step names for its retries run only there, never on the way down (a resend is not part of a first sign-in).
      const retryOnly = new Set(steps.flatMap(step => ['code_refused', 'code_expired'].flatMap(reason => step.retry?.[reason] ?? []).map(name => steps.findIndex(item => item.name === name))).filter(index => index >= 0));
      const plan = [];
      // After a refused code the next try begins with the steps the map names for that; after an expired one the site has been
      // asked again already, and the next try is the code alone.
      if (continuing && (park.tries ?? 0) > 0 && park.lastStop === 'code_refused') plan.push(...retryOf(askStep, 'code_refused'));
      for (let index = continuing ? park.step : 0; index < steps.length; index += 1) if (!retryOnly.has(index)) plan.push(index);
      for (const index of plan) {
        const step = steps[index];
        // A step that happens only where the previous one landed (the code step of a site that skips it for a remembered
        // device). On a parked continuation the condition was met when the ask was made, or there would be no ask.
        if (step.when && !continuing) {
          if (!lastView) throw new Stop('unexpected_page', { step: step.name, reason: 'when_without_page', by: 'apc' });
          if (!matches(step.when, lastView, renderFor(run, step.name))) continue;
        }
        if (step.needs === 'otp' && step.codeFrom !== 'vault' && !(typeof run.otp === 'string' && run.otp)) {
          parkNow(index, { ...(step.sentTo ? { needsCode: needsCodeOf(step) } : {}) });
          throw new Stop('mfa', { step: step.name, reason: 'code_needed', by: 'site' });
        }
        if (step.codeFrom === 'vault') {
          run.codeFrom = 'vault'; // send() makes the code for this one request, inside the credential port
          // The vault's code needs nobody: refused once, one more is made (the port holds it to the next window); refused
          // twice, that is the two tries, and a person decides.
          for (let attempt = 1; ; attempt += 1) {
            try { await runStep(index); break; }
            catch (error) {
              if (!(error instanceof Stop) || !CODE_OUTCOMES.includes(error.outcome) || attempt >= CODE_TRIES) throw error;
              for (const again of retryOf(step, error.outcome)) await runStep(again);
            }
          }
          continue;
        }
        await runStep(index);
      }
    } catch (error) {
      run.released.clear(); run.otp = null;
      if (!(error instanceof Stop)) throw error;
      record.jar = null;
      record.state = error.outcome === 'mfa' ? 'pending' : 'signed_out';
      // The site did not take the code (T5). A refused or expired code is not a refused password: the password is not sent
      // again, and the challenge is kept for one more try with the login not latched. At two tries APC stops, and the login
      // latches: a person decides whether to go on (never a third try by itself; sites lock accounts).
      if (CODE_OUTCOMES.includes(error.outcome)) {
        const tries = Math.max((park?.tries ?? 0) + 1, run.codeTries ?? 0);
        const again = error.outcome === 'code_expired' ? retryOf(askStep ?? steps.find(step => step.needs === 'otp'), 'code_expired') : [];
        const step = askStep ?? steps.find(item => item.needs === 'otp');
        // An expired code with a way to ask the site again: APC asks once more inside the same challenge, and asks for the
        // new code. No password again.
        if (error.outcome === 'code_expired' && again.length && tries < CODE_TRIES && step.codeFrom !== 'vault') {
          // If the site will not ask again either (the sign-in has ended on its side), the code's stop is the answer.
          let askedAgain = true;
          try { for (const index of again) await runStep(index); } catch (againError) { if (!(againError instanceof Stop)) throw againError; askedAgain = false; }
          if (!askedAgain) return settleCodeStop(error);
          const parked = parkNow(step === askStep ? park.step : steps.indexOf(step), { tries, needsCode: needsCodeOf(step), lastStop: 'code_expired' });
          record.state = 'pending'; record.latch = null;
          saveRecord(record);
          return { outcome: 'mfa', decidedBy: 'site', step: step.name, reason: 'code_needed', status: lastStatus, latched: false, again: true, tries,
            challenge: parked.challenge, ...(parked.needsCode ? { needsCode: parked.needsCode } : {}), requests: run.requests, bytes: run.bytes };
        }
        return settleCodeStop(error);
      }
      if (error.outcome !== 'mfa') { record.vars = {}; record.secrets = {}; }
      // A sign-in request that carried a credential may have reached the site when the connection was lost: whether the site
      // took it is not known (a password accepted and a code sent; a code accepted and the session lost with the answer). So it
      // is unknown, and it latches: a read's own sign-in does not send the credential again by itself. A person's or an
      // agent's own sign-in goes on.
      if (error.outcome === 'unavailable' && error.sent !== false && run.credentialSent) { error.outcome = 'unknown'; error.reason = 'network'; }
      // Once a vault value has gone out, any stop but a transient one latches: the next attempt would send the
      // password again into whatever the site answered.
      // A challenge is not such a stop: the next try is held back by the sign-in ceiling, not a latch.
      if (run.credentialSent && !['unavailable', 'rate_limited', 'budget', 'challenge'].includes(error.outcome)) error.latch = true;
      if (error.latch) {
        record.latch = latchOf(error.outcome, { step: error.step, reason: error.reason, at: now(),
          revision: error.outcome === 'credential_refused' || OTP_CONFIG_REASONS.includes(error.reason) ? await revisionOf(login) : null });
      }
      const protection = protectionNext(error.outcome, error.reason);
      return { outcome: error.outcome, decidedBy: error.by ?? 'apc', step: error.step, reason: error.reason, status: error.status ?? lastStatus,
        latched: error.latch, ...(error.sent !== undefined ? { sent: error.sent } : {}), ...(protection ? { next: protection } : {}),
        ...(error.outcome === 'mfa' && record.pending ? { challenge: record.pending.challenge, ...(record.pending.needsCode ? { needsCode: record.pending.needsCode } : {}) } : {}),
        requests: run.requests, bytes: run.bytes };
    }
    // Values other than the password (a user name, an account code) are kept, encrypted with the session, so later
    // results can be masked for them; the password is never kept.
    // Decided by the vault field, not the placeholder name: only the entry's UserName is kept.
    record.maskValues = [...run.released.entries()].filter(([name]) => map.credential?.fields[name] === 'UserName').map(([, value]) => value);
    run.released.clear(); run.otp = null;
    record.jar = serializeJar(run.jar);
    record.state = 'signed_in';
    record.latch = null;
    record.mapSha256 = installed.sha256;
    record.bindingSha = bindingDigest(installed, login);
    record.signedInAt = now();
    record.expiresAt = sessionExpiry(map, record);
    return { outcome: 'signed_in', requests: run.requests, bytes: run.bytes, expiresAt: record.expiresAt };

    function settleCodeStop(stop) {
      const tries = Math.max((park?.tries ?? 0) + 1, run.codeTries ?? 0);
      const step = askStep ?? steps.find(item => item.needs === 'otp');
      const spent = tries >= CODE_TRIES;
      record.vars = {}; record.secrets = {};
      if (!spent && stop.outcome === 'code_refused') {
        // One more try in the same challenge: the same cookies as now (the site may have set some on its refusal page).
        parkNow(park.step, { tries, lastStop: 'code_refused' });
        record.state = 'pending'; record.latch = null;
        saveRecord(record);
        return { outcome: 'mfa', decidedBy: stop.by ?? 'site', step: stop.step, reason: 'code_refused', status: stop.status ?? lastStatus, latched: false, tries,
          challenge: record.pending.challenge, ...(record.pending.needsCode ? { needsCode: record.pending.needsCode } : {}), requests: run.requests, bytes: run.bytes };
      }
      // The challenge is over: two tries spent (a person decides whether to go on: latched), or an expired code with no way
      // to ask again inside this challenge (not latched: a new sign-in asks again, the password and all).
      record.pending = null;
      if (!spent) { record.state = 'signed_out'; record.latch = null; }
      else { record.state = 'latched'; record.latch = latchOf('mfa', { step: stop.step, reason: stop.reason, at: now(), revision: null, tries }); }
      saveRecord(record);
      return { outcome: 'mfa', decidedBy: stop.by ?? 'site', step: stop.step, reason: stop.reason ?? 'code_refused', status: stop.status ?? lastStatus, latched: spent, tries,
        requests: run.requests, bytes: run.bytes };
    }
  }
  // The jar a new sign-in starts from: nothing, but for the cookies the map keeps across sessions (T5: a remembered device).
  function keptJar(record, map) { return keepCookies(record.jar, map.session?.keepCookies ?? [], now()); }
  function sessionExpiry(map, record) {
    if (map.session.expiresFrom) {
      const [root, name] = parsePath(map.session.expiresFrom);
      const value = root === 'secret' ? record.secrets[name] : record.vars[name];
      const claims = typeof value === 'string' ? jwtClaims(value) : null;
      if (Number.isSafeInteger(claims?.exp)) return claims.exp * 1000;
    }
    if (map.session.maxAgeMinutes) return now() + map.session.maxAgeMinutes * 60_000;
    return null;
  }

  // ------------------------------------------------------------------------------------------- operations
  const historyKey = (operation, input) => (operation.limits?.key
    ? `${operation.name}#${createHash('sha256').update(JSON.stringify(operation.limits.key.map(name => input?.[name] ?? null))).digest('hex').slice(0, 16)}`
    : operation.name);
  function operationBudget(operation, record, input, { again = false } = {}) {
    const limits = operation.limits;
    if (!limits) return null;
    const history = record.operations[historyKey(operation, input)] ?? { times: [] };
    const times = history.times.filter(at => at > now() - 25 * HOUR_MS);
    if (limits.window && !insideWindow(limits.window, now())) return { reason: 'outside_window' };
    // A gap between any two runs of the operation on this login, whatever the key.
    const last = record.operations[operation.name]?.last ?? 0;
    if (limits.minGapSeconds && now() - last < limits.minGapSeconds * 1000) {
      return { reason: 'min_gap', retryAfterSeconds: Math.ceil((last + limits.minGapSeconds * 1000 - now()) / 1000) };
    }
    if (limits.minIntervalSeconds && times.length && now() - times.at(-1) < limits.minIntervalSeconds * 1000) {
      return { reason: 'min_interval', retryAfterSeconds: Math.ceil((times.at(-1) + limits.minIntervalSeconds * 1000 - now()) / 1000) };
    }
    if (limits.perHour && times.filter(at => at > now() - HOUR_MS).length >= limits.perHour) return { reason: 'per_hour' };
    if (limits.perDay) {
      const zone = limits.window?.timeZone ?? 'UTC';
      const today = localDay(zone, now());
      if (times.filter(at => localDay(zone, at) === today).length >= limits.perDay) return { reason: 'per_day' };
    }
    if (operation.steps && !again && limits.perSession && !(record.pendingTask?.operation === operation.name && JSON.stringify(record.pendingTask.input) === JSON.stringify(input))
      && (record.facts?.[`count:${historyKey(operation, input)}`] ?? 0) >= limits.perSession) return { reason: 'per_session' };
    return null;
  }
  function noteOperation(operation, record, input) {
    const key = historyKey(operation, input);
    const history = record.operations[key] ?? { times: [] };
    history.times = [...history.times.filter(at => at > now() - 25 * HOUR_MS), now()].slice(-100_000);
    record.operations[key] = history;
    record.operations[operation.name] = { ...(record.operations[operation.name] ?? { times: [] }), ...(key === operation.name ? history : {}), last: now() };
    // Keys not used for a day are dropped, so the record stays small.
    for (const [name, item] of Object.entries(record.operations)) if (!(item.times ?? []).some(at => at > now() - 25 * HOUR_MS) && !(item.last > now() - 25 * HOUR_MS)) delete record.operations[name];
  }
  function maskForms(run) {
    const forms = [];
    for (const value of run.released.values()) forms.push(...secretForms(value));
    for (const value of run.record.maskValues ?? []) if (typeof value === 'string' && value.length >= 3) forms.push(...secretForms(value));
    for (const value of Object.values(run.record.secrets)) if (typeof value === 'string' && value.length >= 8) forms.push(...secretForms(value));
    // Every cookie value of 8 or more characters, HttpOnly or not.
    for (const value of cookieValues(run.jar, now())) forms.push(...secretForms(value));
    return forms;
  }
  /** Turn an operation's response into its result. */
  function resultOf(run, operation, view) {
    const contentType = view.contentType.split(';')[0].trim().toLowerCase() || null;
    if (view.documentRead) return { result: { pages: view.documentRead.pages }, contentType };
    if (operation.result.as === 'bytes') {
      if (view.truncated) throw new Stop('unexpected_page', { reason: 'too_large', status: view.status });
      const sha256 = createHash('sha256').update(view.body).digest('hex');
      if (run.downloadPath !== undefined) {
        if (typeof run.downloadPath !== 'string' || !path.isAbsolute(run.downloadPath) || existsSync(run.downloadPath) || /[\r\n\0]/u.test(run.downloadPath)) throw new Stop('refused', { reason: 'download_path_invalid' });
        try { writeAtomic(run.downloadPath, view.body, 0o600); } catch { throw new Stop('refused', { reason: 'download_write_failed' }); }
        return { download: { path: run.downloadPath, sha256, size: view.body.length, contentType } };
      }
      return { document: { bytes: view.body, sha256, size: view.body.length, contentType } };
    }
    const masked = maskSecrets(view.text(), maskForms(run), { references: PAGE_REFERENCES });
    if (operation.result.as === 'text') return { result: masked.text, contentType, truncated: view.truncated, credentialMasked: masked.masked };
    if (view.truncated) throw new Stop('unexpected_page', { reason: 'too_large', status: view.status });
    let value;
    try { value = JSON.parse(masked.text); } catch { throw new Stop('unexpected_page', { reason: 'not_json', status: view.status }); }
    if (operation.result.select) value = getPath(value, parsePath(operation.result.select));
    if (value === undefined) throw new Stop('unexpected_page', { reason: 'select_missing', status: view.status });
    return { result: value, contentType, credentialMasked: masked.masked };
  }
  function mappedPaymentNeedsBrowser(operation) {
    if (!operation.money) return false;
    try { return (loadApcSettings({ env: environment }).broker?.paymentMode ?? 'off') !== 'off'; }
    catch { return true; }
  }
  async function settleReadBack(installed, record, login, step, input, run) {
    if (!step.readBack || !installed.map.operations[step.readBack.operation]) return { status: 'not_read' };
    const operation = installed.map.operations[step.readBack.operation], seen = {};
    let read;
    try { read = await runOperationLocked(installed, record, login, operation, input, { autoSignIn: true, persist: false, bound: run.bound, seen }); }
    catch { return { status: 'not_read' }; }
    if (read.outcome !== 'ok') return { status: 'not_read', read, ...(operation.document && read.reason ? { why: read.reason } : {}) };
    // A document's text comes here beside the read's result, which never holds it.
    const actual = operation.document ? seen.document : read.result;
    const view = { status: 200, contentType: 'application/json', url: new URL('http://127.0.0.1/'), location: null,
      header: () => null, text: () => JSON.stringify(actual), json: () => actual, hasCookie: () => false };
    try { return { status: matches({ json: step.readBack.expect }, view, renderFor(run, step.name)) ? 'proven' : 'different', read }; }
    catch { return { status: 'not_read', read }; }
  }
  function confirmationMatches(answer, view, render) {
    if (answer.json && !matches({ json: answer.json }, view, render)) return false;
    if (answer.text) {
      const expected = render(answer.text);
      if (!view.text().includes(expected)) return false;
    }
    return true;
  }
  // A task's steps, and the one rule over all of them: once the commit has left, the steps are not begun again, and nothing
  // that happens then is a plain failure. A caller takes "unavailable" or "login_required" for "not done" and would send the
  // commit a second time; so every end but a proven one is `unknown`, with its own reason.
  async function runStepsLocked(installed, record, login, operation, input, options) {
    const commit = options.commit ?? { left: false };
    let result;
    try { result = await runEachStep(installed, record, login, operation, input, { ...options, commit }); }
    catch (error) {
      if (!commit.left || !(error instanceof Stop)) throw error;
      result = { outcome: error.outcome, decidedBy: error.by ?? 'apc', reason: error.reason, requests: 0, bytes: 0 };
    }
    // (A commit that was proven before a later step failed is said to be: nobody has to guess whether it is there.)
    return commit.left && result.outcome !== 'ok' ? { ...result, outcome: 'unknown', ...(commit.provenBy ? { commit: 'proven', confirmedBy: commit.provenBy } : {}) } : result;
  }
  async function runEachStep(installed, record, login, operation, input, { commit, autoSignIn, continueRun = false, restart = false, persist = true, downloadPath = undefined, bound: parentBound = null, code = null, challenge = null }) {
    const map = installed.map;
    const totals = { requests: 0, bytes: 0 };
    if (!continueRun && !restart) {
      record.facts ??= {};
      const sessionCountKey = `count:${historyKey(operation, input)}`;
      if (operation.limits?.perSession) record.facts[sessionCountKey] = (record.facts[sessionCountKey] ?? 0) + 1;
      noteOperation(operation, record, input);
      if (persist) saveRecord(record);
    }
    if (map.signIn && (!map.session.reuse || !sessionUsable(record, installed))) {
      if (!autoSignIn) return { outcome: 'login_required', decidedBy: 'apc', reason: 'no_session', ...totals };
      const signedIn = await signInLocked(installed, record, login, { otp: code, challenge, bound: boundFor(parentBound, operation) });
      totals.requests += signedIn.requests ?? 0; totals.bytes += signedIn.bytes ?? 0;
      if (signedIn.outcome !== 'signed_in') return { ...signedIn, signIn: true, ...totals };
      saveRecord(record);
    }
    const prior = record.pendingTask;
    let start = 0;
    if (continueRun) {
      if (!prior || prior.expiresAt <= now() || prior.operation !== operation.name || JSON.stringify(prior.input) !== JSON.stringify(input)) return { outcome: 'refused', decidedBy: 'apc', reason: 'continue_without_matching_review', requests: 0, bytes: 0 };
      start = prior.step;
      if (operation.steps.slice(0, start).some(step => step.commit)) commit.left = true;
      record.vars = prior.vars; record.secrets = prior.secrets; record.jar = prior.jar; record.pendingTask = null;
      // Used up on disk before anything is sent: a process that dies after the commit leaves no review to go on from.
      if (persist) saveRecord(record);
    } else if (prior && prior.expiresAt > now() && prior.operation === operation.name) return { outcome: 'review', decidedBy: 'apc', reason: 'review_pending', review: prior.review, requests: 0, bytes: 0 };
    const run = newRun(installed, record, login, { input, downloadPath, bound: boundFor(parentBound, operation) });
    let lastView = null, confirmedBy = null; // how a commit was proven: a read-back, else the site's own answer
    const safeValue = value => typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? value : value === null ? null : undefined;
    for (let index = start; index < operation.steps.length; index += 1) {
      const step = operation.steps[index];
      if (step.needs === 'browser') return { outcome: 'needs_browser', decidedBy: 'apc', step: step.name, reason: 'step_requires_browser', ...totals };
      if (step.set) { for (const [name, template] of Object.entries(step.set)) record.vars[name] = renderString(template, segments => resolveValue(run, segments, step.name)); continue; }
      let view;
      try { view = await send(run, step.request, { follow: step.follow, maxBytes: operation.maxBytes ?? map.limits.maxBytes, stepName: step.name }); }
      catch (error) {
        totals.requests += run.requests; totals.bytes += run.bytes;
        if (!(error instanceof Stop)) throw error;
        if (step.commit && error.left) commit.left = true;
        return { outcome: error.outcome, decidedBy: error.by ?? 'network', reason: error.reason, step: step.name, ...totals };
      }
      if (step.commit) commit.left = true;
      totals.requests = run.requests; totals.bytes = run.bytes;
      if (step.document) view = await findDocument(step.document, view);
      lastView = view;
      const base = { status: view.status, statusClass: statusClass(view.status), contentType: view.contentType.split(';')[0].trim().toLowerCase() || null, step: step.name };
      const rule = firstRule(step.fail, view, renderFor(run, step.name));
      if (rule) return { outcome: step.commit ? 'unknown' : rule.outcome, decidedBy: 'site', reason: rule.reason ?? 'rule', ...base, ...totals };
      const ruled = engineRule(map, view, { write: !!step.commit });
      if (ruled) return { outcome: step.commit ? 'unknown' : ruled.outcome, decidedBy: 'site', reason: ruled.reason, ...base, ...totals };
      if (map.signIn && map.session.loginRequired.some(matcher => applies(matcher, view, renderFor(run, step.name)))) {
        record.state = 'signed_out';
        if (step.commit) {
          // Turned away at the door: the site did not take the commit.
          if (view.requests === 1 && view.status === 401) commit.left = false;
          if (!commit.left) return { outcome: 'login_required', decidedBy: 'site', reason: 'session_ended_at_commit', ...base, ...totals };
          const settled = await settleReadBack(installed, record, login, step, input, run);
          totals.requests += settled.read?.requests ?? 0; totals.bytes += settled.read?.bytes ?? 0;
          if (settled.status === 'proven') return { outcome: 'ok', decidedBy: 'site', reason: 'commit_settled_by_read_back', confirmedBy: 'read_back', ...base, ...totals };
          return { outcome: 'unknown', decidedBy: 'site', reason: 'session_ended_after_commit', ...base, ...totals };
        }
        if (!autoSignIn || restart || commit.left) return { outcome: 'login_required', decidedBy: 'site', reason: restart ? 'task_session_ended' : 'session_ended', ...base, ...totals };
        const signedIn = await signInLocked(installed, record, login, { otp: code, challenge, bound: run.bound });
        totals.requests += signedIn.requests ?? 0; totals.bytes += signedIn.bytes ?? 0;
        if (signedIn.outcome !== 'signed_in') return { ...signedIn, signIn: true, ...totals };
        return runEachStep(installed, record, login, operation, input, { commit, autoSignIn, restart: true, persist, downloadPath, bound: parentBound, code, challenge });
      }
      if (step.document) {
        try { lastView = view = await readDocument(run, step.expect, view, renderFor(run, step.name), step.name); }
        catch (error) { if (!(error instanceof Stop)) throw error; return { outcome: error.outcome, decidedBy: error.by, reason: error.reason, ...base, ...totals }; }
      }
      if (step.expect) { const missing = unmet(step.expect, view, renderFor(run, step.name)); if (missing) return { outcome: step.commit ? 'unknown' : 'unexpected_page', decidedBy: 'site', reason: `expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, ...base, ...totals }; }
      try { extractAll(run, step, view); } catch (error) { if (!(error instanceof Stop)) throw error; return { outcome: step.commit ? 'unknown' : error.outcome, decidedBy: error.by ?? 'site', reason: error.reason, ...base, ...totals }; }
      if (step.review && !continueRun) {
        const review = { fields: step.review.fields.map(name => ({ name, value: safeValue(getPath(record.vars, parsePath(name))) ?? safeValue(getPath(input, parsePath(name))) ?? null })) };
        record.pendingTask = { operation: operation.name, input, step: index + 1, expiresAt: now() + PENDING_LIFETIME_MS, vars: record.vars, secrets: record.secrets, jar: serializeJar(run.jar), review };
        return { outcome: 'review', decidedBy: 'apc', review, ...totals };
      }
      if (step.commit) {
        if (step.confirm && !confirmationMatches(step.confirm.answer, view, renderFor(run, step.name))) return { outcome: 'unknown', decidedBy: 'site', reason: 'confirmation_mismatch', ...base, ...totals };
        if (step.readBack && !map.operations[step.readBack.operation]) return { outcome: 'unknown', decidedBy: 'apc', reason: 'read_back_unknown', ...base, ...totals };
        if (step.readBack) {
          const settled = await settleReadBack(installed, record, login, step, input, run);
          totals.requests += settled.read?.requests ?? 0; totals.bytes += settled.read?.bytes ?? 0;
          if (settled.status !== 'proven') return { outcome: 'unknown', decidedBy: 'site', reason: settled.status === 'different' ? 'read_back_mismatch' : 'read_back_missing', readBack: settled.status, ...(settled.why ? { readBackReason: settled.why } : {}), ...base, ...totals };
        }
        // The reply says what the ok rests on: a read-back looked a second time; the site's own answer (a line of its page, its JSON) did not.
        confirmedBy = commit.provenBy = step.readBack ? 'read_back' : 'site_answer';
      }
    }
    record.pendingTask = null;
    if (operation.kind !== 'write' && lastView) {
      const values = Object.fromEntries((operation.captureNames ?? []).filter(name => Object.hasOwn(record.vars, name)).map(name => [name, record.vars[name]]));
      try {
        const result = operation.resultDeclared || Object.keys(values).length === 0 ? resultOf(run, operation, lastView) : {};
        return { outcome: 'ok', ...(Object.keys(values).length ? { values } : {}), ...result, ...totals };
      }
      catch (error) { if (error instanceof Stop) return { outcome: error.outcome, decidedBy: 'site', reason: error.reason, ...totals }; throw error; }
    }
    return { outcome: 'ok', ...(confirmedBy ? { confirmedBy } : {}), ...totals };
  }
  // A code handed in with the command (T5) goes to the sign-in this run needs, and names the ask it answers.
  async function runOperationLocked(installed, record, login, operation, input, { autoSignIn, continueRun = false, again = false, persist = true, downloadPath = undefined, bound: parentBound = null, code = null, challenge = null, seen = null }) {
    const { map } = installed;
    if (mappedPaymentNeedsBrowser(operation)) return { outcome: 'needs_browser', decidedBy: 'apc', reason: 'payment_mode_requires_browser', next: 'open_the_site_in_a_browser_session', requests: 0, bytes: 0 };
    const totals = { requests: 0, bytes: 0, signedIn: false };
    // A stop held from earlier: APC refuses before sending anything (the original decision is in latch.step/reason). A code
    // handed in with the task is the answer to the ask the latch holds: the sign-in takes it and goes on (and with a stop
    // that is not an ask, the sign-in answers with the stop and sends nothing).
    dropChallengeLatch(record);
    // For an ask, the reply is the ask: its reference and what the page said, so the agent has what it must name.
    const park = code === null && record.pending && record.pending.expiresAt > now() ? record.pending : null;
    if (record.latch && code === null) return { outcome: record.latch.outcome, decidedBy: 'apc', latched: true, step: record.latch.step ?? null, reason: record.latch.reason ?? null,
      ...(park && record.latch.outcome === 'mfa' && record.latch.reason === 'code_needed' ? { challenge: park.challenge, ...(park.needsCode ? { needsCode: park.needsCode } : {}) } : {}), ...totals };
    const budget = operationBudget(operation, record, input, { again });
    if (budget) return { outcome: 'budget', decidedBy: 'apc', ...budget, ...totals };
    const bound = boundFor(parentBound, operation);
    if (operation.steps) return runStepsLocked(installed, record, login, operation, input, { autoSignIn, continueRun, persist, downloadPath, bound: parentBound, code, challenge });
    if (operation.combine) return runCombinedLocked(installed, record, login, operation, input, { autoSignIn, persist, totals, bound });
    let noted = false;
    const factKey = (name, keyNames, values) => `${name}#${createHash('sha256').update(JSON.stringify(keyNames.map(item => values?.[item] ?? null))).digest('hex').slice(0, 16)}`;
    const write = operation.kind === 'write';
    const reuse = map.session.reuse;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (map.signIn && (!reuse || !sessionUsable(record, installed))) {
        if (!autoSignIn) return { outcome: 'login_required', decidedBy: 'apc', reason: 'no_session', ...totals };
          if (totals.signedIn) return { outcome: 'login_required', decidedBy: 'site', reason: 'session_not_kept', ...totals };
          const signedIn = await signInLocked(installed, record, login, { otp: code, challenge, bound });
          totals.requests += signedIn.requests; totals.bytes += signedIn.bytes;
          if (signedIn.outcome !== 'signed_in') { const { requests: _r, bytes: _b, ...rest } = signedIn; return { ...rest, signIn: true, ...totals }; }
          totals.signedIn = true;
          saveRecord(record);
      }
      record.facts ??= {};
      // Allowed only after the named operation answered as stated, in this session, for the same key; used once.
      const needed = operation.requires ? factKey(operation.name, operation.requires.key, input) : null;
      if (needed && record.facts[needed] !== true) return { outcome: 'refused', decidedBy: 'apc', reason: `requires_${operation.requires.operation}`, ...totals };
      if (operation.limits?.perSession && !again) {
        const counted = `count:${historyKey(operation, input)}`;
        if ((record.facts[counted] ?? 0) >= operation.limits.perSession) return { outcome: 'budget', decidedBy: 'apc', reason: 'per_session', ...totals };
        record.facts[counted] = (record.facts[counted] ?? 0) + 1;
      }
      if (needed) delete record.facts[needed];
      // Once per call, even when a re-sign-in restarts it.
      if (!noted) { noteOperation(operation, record, input); noted = true; }
      // The use is on disk before anything is sent: a process that dies mid-write still counts it.
      if (persist) saveRecord(record);
      const run = newRun(installed, record, login, { input, downloadPath, bound });
      const render = renderFor(run);
      if (operation.pages) {
        const retry = !(operation.once || !autoSignIn || totals.signedIn || attempt > 0);
        const paged = await runPages(run, operation, render, { retry });
        record.jar = serializeJar(run.jar);
        totals.requests += run.requests; totals.bytes += run.bytes;
        if (paged.relogin) continue;
        return { ...paged.answer, ...totals };
      }
      let view;
      try {
        view = await send(run, operation.request, { follow: operation.follow, maxBytes: operation.maxBytes ?? map.limits.maxBytes, stepName: null });
      } catch (error) {
        record.jar = serializeJar(run.jar);
        totals.requests += run.requests; totals.bytes += run.bytes;
        if (!(error instanceof Stop)) throw error;
        // A write that may have reached the site is never called failed: its result is unknown and it is not replayed.
        const outcome = write && error.left ? 'unknown' : error.outcome;
        return { outcome, decidedBy: error.by ?? 'apc', reason: error.reason, ...totals };
      }
      record.jar = serializeJar(run.jar);
      totals.requests += run.requests; totals.bytes += run.bytes;
      if (operation.document) view = await findDocument(operation.document, view);
      // The answer's status and media type (value-free) travel with every result, so a stop says what came back.
      const base = { status: view.status, statusClass: statusClass(view.status), contentType: view.contentType.split(';')[0].trim().toLowerCase() || null };
      const rule = firstRule(operation.fail, view, render);
      if (rule) {
        // A write that met a challenge after its request left is not known to have failed: unknown, and never sent again.
        const challenged = write && rule.outcome === 'challenge';
        // Nor one whose landing could not be shown: a 404 or 429 there is about that page, not about the write.
        const astray = write && view.requests > 1 && (view.status < 200 || view.status > 299);
        const outcome = write && (rule.outcome === 'unavailable' || challenged || astray) ? 'unknown' : rule.outcome;
        const reason = rule.reason ?? (challenged ? 'challenge' : 'rule');
        if (rule.latch) record.latch = latchOf(outcome, { step: operation.name, reason, at: now(), revision: null });
        return { outcome, decidedBy: 'site', reason, latched: rule.latch, ...base, ...totals };
      }
      const ruled = engineRule(map, view, { write });
      if (ruled) {
        const fallback = write && (ruled.outcome === 'challenge' || view.requests > 1) ? 'unknown' : ruled.outcome;
        if (LATCHED_OUTCOMES.includes(fallback)) record.latch = { outcome: fallback, step: operation.name, reason: ruled.reason, at: now(), revision: null };
        return { outcome: fallback, decidedBy: 'site', reason: ruled.reason, latched: LATCHED_OUTCOMES.includes(fallback), ...base, ...totals };
      }
      if (map.signIn && map.session.loginRequired.some(matcher => applies(matcher, view, render))) {
        record.state = 'signed_out';
        // A write whose answer led on to a page that asks for a sign-in may have been taken: only the page after it is closed.
        if (write && !turnedAway(map, view, render)) return { outcome: 'unknown', decidedBy: 'site', reason: 'session_ended_after_write', ...base, ...totals };
        // One automatic re-sign-in and one retry, for reads only; a write, or an operation sent once, never twice.
        if (write || operation.once || !autoSignIn || totals.signedIn || attempt > 0) return { outcome: 'login_required', decidedBy: 'site', reason: 'session_ended', ...base, ...totals };
        continue;
      }
      if (write && !operation.expect && (view.status < 200 || view.status > 299)) {
        return { outcome: 'unknown', decidedBy: 'site', reason: 'write_not_2xx', ...base, ...totals };
      }
      if (operation.document) {
        try { view = await readDocument(run, operation.expect, view, render); }
        catch (error) { if (!(error instanceof Stop)) throw error; return { outcome: error.outcome, decidedBy: error.by, reason: error.reason, ...base, ...totals }; }
      }
      if (operation.expect) {
        const missing = unmet(operation.expect, view, render);
        if (missing) return { outcome: write ? 'unknown' : 'unexpected_page', decidedBy: 'site', reason: `expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, ...base, ...totals };
      }
      try {
        const result = resultOf(run, operation, view);
        if (seen && view.documentRead) seen.document = view.documentRead;
        // Facts for operations that require this one (a document after its view said AVAILABLE).
        for (const dependent of Object.values(map.operations)) {
          if (dependent.requires?.operation !== operation.name) continue;
          const holds = dependent.requires.json === null || matches({ json: dependent.requires.json }, view, render);
          record.facts[factKey(dependent.name, dependent.requires.key, input)] = holds;
        }
        return { outcome: 'ok', ...base, ...result, ...totals };
      }
      catch (error) {
        if (!(error instanceof Stop)) throw error;
        return { outcome: write ? 'unknown' : error.outcome, decidedBy: 'site', reason: error.reason, ...base, ...totals };
      }
    }
    return { outcome: 'login_required', decidedBy: 'site', reason: 'session_ended', ...totals };
  }

  /**
   * A paged read: count, then every page, judged like any operation response; rows only when the pages are complete
   * (every page but the last full, the total equal to the count). A zero count sends no page request.
   */
  async function runPages(run, operation, render, { retry }) {
    const { map } = run.installed;
    const { pages } = operation;
    const maxBytes = operation.maxBytes ?? map.limits.maxBytes;
    let masked = false;
    let lastStatus = null;
    const unexpected = (reason, step, extra = {}) => ({ answer: { outcome: 'unexpected_page', decidedBy: 'site', reason, step, status: lastStatus, statusClass: statusClass(lastStatus), ...extra } });
    const judge = (view, step) => {
      lastStatus = view.status;
      const base = { step, status: view.status, statusClass: statusClass(view.status) };
      const rule = firstRule(operation.fail, view, render);
      if (rule) {
        if (rule.latch) run.record.latch = latchOf(rule.outcome, { step: operation.name, reason: rule.reason ?? 'rule', at: now(), revision: null });
        return { answer: { outcome: rule.outcome, decidedBy: 'site', reason: rule.reason ?? 'rule', latched: rule.latch, ...base } };
      }
      const ruled = engineRule(map, view);
      if (ruled) {
        const latched = LATCHED_OUTCOMES.includes(ruled.outcome);
        if (latched) run.record.latch = { outcome: ruled.outcome, step: operation.name, reason: ruled.reason, at: now(), revision: null };
        return { answer: { outcome: ruled.outcome, decidedBy: 'site', reason: ruled.reason, latched, ...base } };
      }
      if (map.signIn && map.session.loginRequired.some(matcher => matches(matcher, view, render))) {
        run.record.state = 'signed_out';
        return retry ? { relogin: true } : { answer: { outcome: 'login_required', decidedBy: 'site', reason: 'session_ended', ...base } };
      }
      if (view.truncated) return unexpected('too_large', step);
      return null;
    };
    const parsed = view => {
      const text = maskSecrets(view.text(), maskForms(run), { references: PAGE_REFERENCES });
      masked ||= text.masked;
      try { return JSON.parse(text.text); } catch { return undefined; }
    };
    try {
      const counted = await send(run, pages.count.request, { follow: operation.follow, maxBytes, stepName: 'count' });
      const stopped = judge(counted, 'count');
      if (stopped) return stopped;
      if (pages.count.expect) {
        const missing = unmet(pages.count.expect, counted, render);
        if (missing) return unexpected(`count_expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, 'count');
      }
      const recordCount = getPath(parsed(counted), parsePath(pages.count.path));
      if (!Number.isSafeInteger(recordCount) || recordCount < 0) return unexpected('count_invalid', 'count');
      if (recordCount > pages.maxRows) return { answer: { outcome: 'budget', decidedBy: 'apc', reason: 'too_many_rows', recordCount } };
      const rows = [];
      const total = Math.ceil(recordCount / pages.size);
      // Refused before any page when the pages (and the recount) would pass the run's request bound.
      const extra = (pages.recount ? 1 : 0) + (pages.verify ? Math.max(0, total - 1) : 0);
      const over = boundStop(run.bound, total + extra);
      if (over === 'max_requests') return { answer: { outcome: 'budget', decidedBy: 'apc', reason: 'max_requests', recordCount } };
      // And when the pacing alone would pass the deadline, fail closed before the request.
      if ((total + extra) * map.limits.minRequestIntervalMs > boundRemainingMs(run.bound)) {
        return { answer: { outcome: 'budget', decidedBy: 'apc', reason: 'deadline', recordCount } };
      }
      const fetchPage = async (number, step) => {
        run.page = { number, size: pages.size };
        const view = await send(run, operation.request, { follow: operation.follow, maxBytes, stepName: step });
        const halted = judge(view, step);
        if (halted) return halted;
        if (operation.expect) {
          const missing = unmet(operation.expect, view, render);
          if (missing) return unexpected(`expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, step);
        }
        const body = parsed(view);
        if (body === undefined) return unexpected('not_json', step);
        const list = pages.rows.map(item => (item === '$' ? body : getPath(body, parsePath(item)))).find(Array.isArray);
        if (!list) return unexpected('rows_missing', step);
        // Every page but the last is full, and none is larger: anything else means the set moved or the size was capped.
        if (list.length > pages.size || (number < total && list.length !== pages.size)) return unexpected('incomplete_pages', step, { recordCount });
        return { list };
      };
      for (let number = 1; number <= total; number += 1) {
        const page = await fetchPage(number, `page_${number}`);
        if (!page.list) return page;
        rows.push(...page.list);
      }
      if (rows.length !== recordCount) return unexpected('incomplete_pages', `page_${total}`, { recordCount });
      if (pages.key) {
        const segments = parsePath(pages.key);
        const keys = new Set();
        for (const row of rows) {
          const value = getPath(row, segments);
          if (!((typeof value === 'string' && value) || Number.isFinite(value))) return unexpected('row_key_missing', `page_${total}`, { recordCount });
          if (keys.has(String(value))) return unexpected('duplicate_rows', `page_${total}`, { recordCount });
          keys.add(String(value));
        }
      }
      if (pages.verify) {
        const segments = parsePath(pages.key);
        for (let number = 1; number < total; number += 1) {
          const page = await fetchPage(number, `verify_${number}`);
          if (!page.list) return page;
          const first = rows.slice((number - 1) * pages.size, number * pages.size);
          if (page.list.some((row, index) => String(getPath(row, segments)) !== String(getPath(first[index], segments)))) return unexpected('moved_set', `verify_${number}`, { recordCount });
        }
      }
      if (pages.recount) {
        const again = await send(run, pages.count.request, { follow: operation.follow, maxBytes, stepName: 'recount' });
        const halted = judge(again, 'recount');
        if (halted) return halted;
        if (pages.count.expect) {
          const missing = unmet(pages.count.expect, again, render);
          if (missing) return unexpected(`count_expected_${missing.replace(/[^A-Za-z0-9_.]+/gu, '_')}`, 'recount');
        }
        if (getPath(parsed(again), parsePath(pages.count.path)) !== recordCount) return unexpected('count_moved', 'recount', { recordCount });
      }
      return { answer: { outcome: 'ok', status: lastStatus, statusClass: statusClass(lastStatus), result: { recordCount, rows }, contentType: 'application/json', credentialMasked: masked } };
    } catch (error) {
      if (!(error instanceof Stop)) throw error;
      return { answer: { outcome: error.outcome, decidedBy: error.by ?? 'apc', reason: error.reason, ...(error.step ? { step: error.step } : {}) } };
    } finally { run.page = null; }
  }
  /** A combined read: each part in turn on the same session; the first part that is not ok is the answer (no partial result). */
  async function runCombinedLocked(installed, record, login, operation, input, { autoSignIn, persist, totals, bound }) {
    const { map } = installed;
    // Noted before anything is sent (a process that dies mid-read still counts it); given back when nothing was sent
    // (no session, a part's own ceiling), so a refusal does not use up the caller's cycle.
    const own = name => name === operation.name || name.startsWith(`${operation.name}#`);
    const before = structuredClone(Object.fromEntries(Object.entries(record.operations).filter(([name]) => own(name))));
    noteOperation(operation, record, input);
    if (persist) saveRecord(record);
    const giveBack = answer => {
      if (totals.requests === 0) {
        for (const name of Object.keys(record.operations)) if (own(name)) delete record.operations[name];
        Object.assign(record.operations, before);
      }
      return answer;
    };
    const result = {};
    let masked = false;
    let status = null;
    for (const [key, target] of Object.entries(operation.combine)) {
      const part = map.operations[target];
      let partInput;
      try { partInput = checkOperationInput(part.input, Object.fromEntries(Object.keys(part.input).filter(name => input?.[name] !== undefined).map(name => [name, input[name]]))); }
      catch { return giveBack({ outcome: 'refused', decidedBy: 'apc', reason: `input_invalid_${key}`, part: key, ...totals }); }
      const answer = await runOperationLocked(installed, record, login, part, partInput, { autoSignIn, persist, bound });
      totals.requests += answer.requests ?? 0; totals.bytes += answer.bytes ?? 0;
      if (answer.signedIn) totals.signedIn = true;
      if (answer.outcome !== 'ok') {
        const { requests: _r, bytes: _b, signedIn: _s, ...rest } = answer;
        return giveBack({ ...rest, part: key, ...totals });
      }
      masked ||= answer.credentialMasked === true;
      result[key] = answer.result;
      status = answer.status ?? status;
    }
    return { outcome: 'ok', status, statusClass: statusClass(status), result, contentType: 'application/json', credentialMasked: masked, ...totals };
  }

  // ------------------------------------------------------------------------------------------- public surface
  function finish(action, site, login, operation, result) {
    audit({ action, site, login: loginKey(login), ...(operation ? { operation } : {}), outcome: result.outcome,
      requests: result.requests ?? 0, bytes: result.bytes ?? 0, ...(result.statusClass || result.status ? { statusClass: result.statusClass ?? statusClass(result.status) } : {}),
      ...(result.reason ? { reason: result.reason } : {}), ...(result.reasonClass ? { reasonClass: result.reasonClass } : {}),
      ...(typeof result.latched === 'boolean' ? { latched: result.latched } : {}) });
    const { requests, bytes, ...rest } = result;
    return { ok: result.outcome === 'ok' || result.outcome === 'signed_in', site, ...(operation ? { operation } : {}), ...rest, requests, bytes };
  }
  async function guarded(action, site, login, operation, work) {
    try { return await work(); }
    catch (error) {
      if (error instanceof Stop) return finish(action, site, login, operation, { outcome: error.outcome, decidedBy: error.by ?? 'apc', reason: error.reason, requests: 0, bytes: 0 });
      throw error;
    }
  }
  async function signIn(site, { login = null, otp = null, challenge = null, force = false } = {}) {
    const installed = loadInstalled(site);
    const chosen = resolveLogin(installed, login);
    return guarded('signin', site, chosen, null, () => withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      const result = await signInLocked(installed, record, chosen, { otp, challenge, force, explicit: true });
      saveRecord(record);
      return finish('signin', site, chosen, null, result);
    }));
  }
  function preflight(site, operationName, input = {}, { login = null } = {}) {
    const installed = loadForOperation(site, operationName, login);
    const operation = installed.map.operations[operationName];
    if (!operation || !Object.hasOwn(installed.map.operations, operationName)) throw new SiteRuntimeError('operation_unknown', `${site} has no operation ${operationName}`);
    if (!learnedOperationAllowed(installed, operationName)) throw new SiteRuntimeError('learned_write_refused', 'learned drafts can run reads only');
    try { checkOperationInput(operation.input, input); }
    catch (error) { if (error instanceof SiteInputError) throw new SiteRuntimeError('input_invalid', error.message); throw error; }
    const chosen = resolveLogin(installed, login);
    let origin = null;
    try { origin = new URL(operation.request?.url).origin; } catch {
      if (typeof operation.request?.url === 'string') origin = installed.map.origins.find(candidate => operation.request.url.includes(candidate)) ?? null;
    }
    return { installed, operation, chosen, origin };
  }
  async function run(site, operationName, input = {}, { login = null, autoSignIn = true, again = false, guardWrites = false, guardToken = null, continueRun = false, downloadPath = undefined, code = null, challenge = null } = {}) {
    const installed = loadForOperation(site, operationName, login);
    const operation = installed.map.operations[operationName];
    if (!operation || !Object.hasOwn(installed.map.operations, operationName)) throw new SiteRuntimeError('operation_unknown', `${site} has no operation ${operationName}`);
    if (!learnedOperationAllowed(installed, operationName)) throw new SiteRuntimeError('learned_write_refused', 'learned drafts can run reads only');
    let checked;
    try { checked = checkOperationInput(operation.input, input); }
    catch (error) { if (error instanceof SiteInputError) throw new SiteRuntimeError('input_invalid', error.message); throw error; }
    const chosen = resolveLogin(installed, login);
    if (operation.kind === 'write' && again && !guardWrites) {
      return finish('run', site, chosen, operationName, { outcome: 'refused', decidedBy: 'apc', reason: 'again_requires_agent_guard', sent: 'no', requests: 0, bytes: 0 });
    }
    if (operation.kind === 'write' && guardWrites && again && !agentWriteGuardOpen(site, chosen, operationName, checked, guardToken)) {
      return finish('run', site, chosen, operationName, { outcome: 'refused', decidedBy: 'apc', reason: 'again_without_earlier_attempt', sent: 'no', requests: 0, bytes: 0 });
    }
    return guarded('run', site, chosen, operationName, async () => {
      const bindingIssue = learnedJoinedBindingCheck(installed, chosen);
      if (bindingIssue) return finish('run', site, chosen, operationName, { outcome: 'refused', decidedBy: 'apc', reason: bindingIssue.reason, requests: 0, bytes: 0 });
      return withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      const result = learnedAnswerGuard(installed, operationName,
        await runOperationLocked(boundToLearnedAccount(installed, chosen, record.learnedAccount), record, chosen, operation, checked, { autoSignIn, continueRun, again, downloadPath, code, challenge }));
      if (!installed.map.session.reuse) { record.state = 'signed_out'; record.jar = keptJar(record, installed.map); record.vars = {}; record.secrets = {}; }
      // A write that is over is answered by what it came to, also when this run has lost its lock meanwhile and saves nothing:
      // "the lock was lost, nothing was sent" would send it a second time.
      try { saveRecord(record); } catch (error) { if (!(error instanceof Stop) || operation.kind !== 'write') throw error; }
      return finish('run', site, chosen, operationName, result);
      });
    });
  }
  /** A direct request on the signed-in session, where the map allows it: map origins and methods only. */
  async function sendDirect(site, { method = 'GET', url, headers = {}, body = null } = {}, { login = null } = {}) {
    const installed = loadInstalled(site);
    if (!installed.map.send) throw new SiteRuntimeError('send_not_allowed', `the ${site} map does not allow direct requests`);
    const upper = String(method).toUpperCase();
    if (!installed.map.send.methods.includes(upper)) throw new SiteRuntimeError('send_not_allowed', `the ${site} map does not allow ${upper}`);
    let parsed;
    try { parsed = new URL(url); } catch { throw new SiteRuntimeError('usage', 'url is an absolute URL'); }
    if (!installed.map.origins.includes(parsed.origin)) throw new SiteRuntimeError('send_not_allowed', 'url is not on one of the map\'s origins');
    const headerTemplates = {};
    for (const [name, value] of Object.entries(headers)) {
      if (!/^[A-Za-z0-9-]{1,64}$/u.test(name) || ['cookie', 'host', 'content-length', 'connection', 'transfer-encoding'].includes(name.toLowerCase())) throw new SiteRuntimeError('usage', `header ${name} cannot be set`);
      if (typeof value !== 'string' || /[\r\n\0]/u.test(value)) throw new SiteRuntimeError('usage', `header ${name} is one line of text`);
      // Only a captured secret may be named in a header ({{secret.NAME}}); nothing else is a template here.
      if (value.replace(/\{\{\s*secret\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}/gu, '').includes('{{')) throw new SiteRuntimeError('usage', 'a header may name only {{secret.NAME}}');
      headerTemplates[name.toLowerCase()] = value;
    }
    // The URL and body are sent as given (literal); only header values may name a captured secret.
    const operation = { name: 'send', kind: ['GET', 'HEAD'].includes(upper) ? 'read' : 'write', input: {}, follow: 0, result: { as: 'text' },
      request: { method: upper, url: parsed.href, literal: true, headers: headerTemplates, ...(body !== null ? { body: String(body) } : {}), roots: ['secret'] } };
    const chosen = resolveLogin(installed, login);
    return guarded('send', site, chosen, 'send', () => withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      const result = await runOperationLocked(installed, record, chosen, operation, {}, { autoSignIn: true });
      saveRecord(record);
      const { result: text, ...rest } = result;
      return finish('send', site, chosen, 'send', { ...rest, ...(text !== undefined ? { body: text } : {}) });
    }));
  }
  function status(site, { login = null } = {}) {
    const installed = loadForLogin(site, login);
    const chosen = resolveLogin(installed, login);
    const record = loadRecord(site, chosen);
    const usable = sessionUsable(record, installed);
    // A view only: nothing is saved here. An earlier challenge latch is lifted, with its audit line, at the next sign-in or run.
    record.latch = heldLatch(record);
    return { ok: true, site, state: record.latch ? 'latched' : usable ? 'signed_in' : record.state === 'pending' ? 'pending' : 'signed_out',
      ...(record.latch ? { latch: { outcome: record.latch.outcome, step: record.latch.step ?? null, reason: record.latch.reason ?? null, at: new Date(record.latch.at).toISOString() } } : {}),
      signedInAt: record.signedInAt ? new Date(record.signedInAt).toISOString() : null,
      expiresAt: record.expiresAt ? new Date(record.expiresAt).toISOString() : null,
      signInsLastHour: record.signIns.filter(at => at > now() - HOUR_MS).length, signInsPerHour: installed.map.limits.signInsPerHour,
      ...(installed.map.limits.signInsPerDay !== undefined ? { signInsLastDay: record.signIns.filter(at => at > now() - DAY_MS).length, signInsPerDay: installed.map.limits.signInsPerDay } : {}),
      cookies: record.jar ? jarCookieCount(createJar(record.jar), now()) : 0, mapCurrent: record.mapSha256 === installed.sha256 };
  }
  async function signOut(site, { login = null } = {}) {
    const installed = loadForLogin(site, login);
    const chosen = resolveLogin(installed, login);
    return withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      // A sign-out ends the session and any ask; the cookies the map keeps across sessions (a remembered device) stay.
      Object.assign(record, { state: 'signed_out', jar: keptJar(record, installed.map), vars: {}, secrets: {}, pending: null, signedInAt: null, expiresAt: null });
      saveRecord(record);
      return finish('signout', site, chosen, null, { outcome: 'ok', requests: 0, bytes: 0 });
    });
  }
  /**
   * Adopt a signed-in browser session: `cookies` as a browser context reports them ({name, value, domain, path, expires
   * (seconds, -1 for a session cookie), httpOnly, secure}). Only cookies for the map's origins are kept; the session is
   * proved with the map's session.check operation before it is used, and nothing of it is returned.
   */
  async function runProvisionalDraft(file, operationName, input = {}, { login = null, cookies = [], userAgent = null, rawResult = false } = {}) {
    const installed = loadCandidateDraft(file, login);
    if (installed.draftState !== 'proving') throw new SiteRuntimeError('draft_not_proving', 'only a provisional proof draft can run');
    const proofInstalled = { ...installed, map: { ...installed.map, limits: { ...(installed.map.limits ?? {}), timeoutMs: Math.min(installed.map.limits?.timeoutMs ?? 30_000, 5_000) } } };
    const operation = proofInstalled.map.operations[operationName];
    if (!operation) throw new SiteRuntimeError('operation_unknown', `${installed.map.site} has no operation ${operationName}`);
    if (!['GET', 'HEAD'].includes(`${operation.request?.method ?? ''}`.toUpperCase()) || operation.kind === 'write') throw new SiteRuntimeError('learned_write_refused', 'learned candidates can prove reads only');
    let checked;
    try { checked = checkOperationInput(operation.input, input); } catch (error) { if (error instanceof SiteInputError) throw new SiteRuntimeError('input_invalid', error.message); throw error; }
    const chosen = resolveLogin(installed, login);
    return guarded('prove', installed.map.site, chosen, operationName, () => withLock(installed.map.site, chosen, async () => {
      const record = emptyRecord(installed.map.site, chosen);
      let learnedAccount = null;
      const candidate = { ...record, state: 'signed_in', mapSha256: installed.sha256, bindingSha: installed.learnedAccountKey, vars: {}, secrets: {}, facts: {}, userAgent, jar: serializeJar(candidateCookies(installed.map, cookies).jar) };
      if (proofInstalled.map.signIn?.browser) {
        const check = learnedCheckOperation(proofInstalled);
        if (!check) return finish('prove', installed.map.site, chosen, operationName, { outcome: 'refused', decidedBy: 'apc', reason: 'binding_account_missing', requests: 0, bytes: 0 });
        const checkInstalled = { ...proofInstalled, map: { ...proofInstalled.map, operations: { ...proofInstalled.map.operations, [check.name]: check.operation } } };
        const checkedSession = await runOperationLocked(checkInstalled, candidate, chosen, check.operation, {}, { autoSignIn: false, persist: false });
        if (checkedSession.outcome !== 'ok') return finish('prove', installed.map.site, chosen, operationName, { ...checkedSession, reason: checkedSession.outcome === 'login_required' ? 'adopted_session_not_signed_in' : checkedSession.reason });
        const accountPath = learnedAccountPath(installed), account = accountPath ? getPath(checkedSession.result, parsePath(accountPath)) : undefined;
        if (account === undefined || account === null || typeof account === 'object') return finish('prove', installed.map.site, chosen, operationName, { outcome: 'refused', decidedBy: 'apc', reason: `binding_account_missing_${account === undefined ? 'undefined' : typeof account}`, requests: checkedSession.requests, bytes: checkedSession.bytes });
        if (learnedAccountDigest(account) !== installed.learnedAccountKey) return finish('prove', installed.map.site, chosen, operationName, { outcome: 'refused', decidedBy: 'site', reason: 'other_account', requests: checkedSession.requests, bytes: checkedSession.bytes });
        learnedAccount = String(account);
      }
      const effectiveOperation = rawResult && operation.result?.as === 'json' ? { ...operation, result: { as: 'json' } } : operation;
      const result = learnedAnswerGuard(installed, operationName, await runOperationLocked(boundToLearnedAccount(proofInstalled, chosen, learnedAccount), candidate, chosen, effectiveOperation, checked, { autoSignIn: false, persist: false }));
      return finish('prove', installed.map.site, chosen, operationName, result);
    }));
  }
  async function adopt(site, { login = null, cookies = [], userAgent = null } = {}) {
    let installed;
    try { installed = loadInstalled(site); }
    catch (error) {
      if (error?.code !== 'site_unknown') throw error;
      installed = learnedFor(site, login, null, ['runnable', 'proving']);
    }
    const { map } = installed;
    if (!map.signIn?.browser) throw new SiteRuntimeError('adopt_not_supported', `the ${site} map declares no browser sign-in`);
    if (!map.session.check) throw new SiteRuntimeError('adopt_not_supported', `the ${site} map names no session.check operation`);
    if (!Array.isArray(cookies) || cookies.length > 500) throw new SiteRuntimeError('usage', 'cookies is a list of at most 500');
    if (userAgent !== null && (typeof userAgent !== 'string' || !/^[\x20-\x7e]{1,512}$/u.test(userAgent))) throw new SiteRuntimeError('usage', 'userAgent is printable text');
    const chosen = resolveLogin(installed, login);
    return guarded('adopt', site, chosen, null, () => withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      // A browser sign-in answers a robot check, nothing else: a locked, reset, refused or unexplained stop stays for a
      // person.
      if (record.latch && record.latch.outcome !== 'challenge') {
        return finish('adopt', site, chosen, null, { outcome: record.latch.outcome, decidedBy: 'apc', latched: true, step: record.latch.step ?? null,
          reason: record.latch.reason ?? null, requests: 0, bytes: 0 });
      }
      const jar = createJar(null);
      const hosts = map.origins.map(origin => new URL(origin));
      let kept = 0;
      for (const item of cookies) {
        if (!item || typeof item.name !== 'string' || typeof item.value !== 'string' || typeof item.domain !== 'string') continue;
        const domain = item.domain.toLowerCase().replace(/^\./u, '');
        const hostOnly = !item.domain.startsWith('.');
        const target = hosts.find(url => (hostOnly ? url.hostname === domain : url.hostname === domain || url.hostname.endsWith(`.${domain}`)));
        if (!target) continue; // a cookie of any other site is never taken
        // A host-only cookie takes its host from the URL it is set for (a Domain on an address would be refused).
        const cookie = new Cookie({ key: item.name, value: item.value, ...(hostOnly ? {} : { domain }), path: typeof item.path === 'string' && item.path.startsWith('/') ? item.path : '/',
          secure: item.secure === true, httpOnly: item.httpOnly === true,
          expires: Number.isFinite(item.expires) && item.expires > 0 ? new Date(item.expires * 1000) : 'Infinity' });
        try { jar.setCookieSync(cookie, `${target.protocol}//${target.host}/`, { ignoreError: false, now: new Date(now()) }); kept += 1; } catch { /* refused by the jar */ }
      }
      const check = map.operations[map.session.check];
      let checkInstalled = installed, learnedCheck = null, learnedAccountKey = null;
      if (installed.learned) {
        learnedCheck = learnedCheckOperation(installed);
        learnedAccountKey = installed.drafts?.map(draft => draft.accountKey ?? draft.evidence?.accountKey).find(value => typeof value === 'string');
        if (!learnedCheck || typeof learnedAccountKey !== 'string') {
          return finish('adopt', site, chosen, null, { outcome: 'refused', decidedBy: 'apc', reason: 'binding_account_missing', cookies: kept, requests: 0, bytes: 0 });
        }
        checkInstalled = { ...installed, map: { ...map, operations: { ...map.operations, [learnedCheck.name]: learnedCheck.operation } }, bindings: {} };
      }
      let candidate = { ...record, jar: serializeJar(jar), state: 'signed_in', mapSha256: installed.sha256,
        bindingSha: installed.learned ? learnedAccountKey : bindingDigest(checkInstalled, chosen), latch: null, vars: {}, secrets: {}, facts: {}, expiresAt: null, userAgent };
      // The check runs on the adopted session only; it never signs in over HTTP.
      let result = await runOperationLocked(checkInstalled, candidate, chosen, installed.learned ? checkInstalled.map.operations[learnedCheck.name] : check, {}, { autoSignIn: false, persist: false });
      if (installed.learned && result.outcome === 'ok') {
        const accountPath = learnedAccountPath(installed);
        const account = accountPath ? getPath(result.result, parsePath(accountPath)) : undefined;
        const bindingName = Object.values(map.operations[map.session.check]?.expect?.json ?? {}).map(value => typeof value === 'string' ? /\{\{\s*binding\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/u.exec(value)?.[1] : null).find(Boolean) ?? 'account';
        if (account === undefined || account === null || typeof account === 'object') result = { outcome: 'refused', reason: 'binding_account_missing', requests: result.requests, bytes: result.bytes };
        else if (learnedAccountDigest(account) !== learnedAccountKey) result = { outcome: 'refused', reason: 'other_account', requests: result.requests, bytes: result.bytes };
        else {
          checkInstalled = { ...installed, bindings: { [chosen]: { [bindingName]: String(account) } }, map: { ...map, operations: { ...map.operations, [learnedCheck.name]: learnedCheck.operation } } };
          candidate.bindingSha = learnedAccountKey; candidate.learnedAccount = String(account);
        }
      }
      if (result.outcome !== 'ok') {
        const reason = result.outcome === 'login_required' ? 'adopted_session_not_signed_in' : result.reason ?? null;
        return finish('adopt', site, chosen, null, { outcome: result.outcome === 'login_required' ? 'login_required' : result.outcome,
          reason, ...(adoptionReasonClass(result.outcome, reason) ? { reasonClass: adoptionReasonClass(result.outcome, reason) } : {}), cookies: kept,
          ...(result.status ? { status: result.status, statusClass: result.statusClass ?? statusClass(result.status) } : {}),
          ...(result.contentType ? { contentType: result.contentType } : {}), requests: result.requests, bytes: result.bytes });
      }
      Object.assign(record, candidate, { jar: candidate.jar, signedInAt: now(), expiresAt: map.session.maxAgeMinutes ? now() + map.session.maxAgeMinutes * 60_000 : null,
        latch: null, pending: null, operations: candidate.operations });
      saveRecord(record);
      return finish('adopt', site, chosen, null, { outcome: 'signed_in', cookies: kept, requests: result.requests, bytes: result.bytes });
    }));
  }
  /** Clear a latched stop. Person-only: the CLI asks for an interactive terminal before calling this. */
  async function clearLatch(site, { login = null } = {}) {
    const installed = loadInstalled(site);
    const chosen = resolveLogin(installed, login);
    return withLock(site, chosen, async () => {
      const record = loadRecord(site, chosen);
      const had = record.latch?.outcome ?? null;
      record.latch = null; record.pending = null;
      if (record.state === 'pending') record.state = 'signed_out';
      saveRecord(record);
      return finish('clear', site, chosen, null, { outcome: 'ok', cleared: had, requests: 0, bytes: 0 });
    });
  }
  return Object.freeze({ install, allow, bind, remove, list, offer, show, preflight, signIn, run, runProvisionalDraft, send: sendDirect, status, signOut, clearLatch, adopt, taskDrafts, taskDraft, addTaskDraft,
    beginAgentWrite: (site, login, operation, input, options) => beginAgentWriteGuard(site, login, operation, input, options),
    settleAgentWrite: settleAgentWriteGuard });
}

function loginNamesOf(spec) {
  return [...new Set([...JSON.stringify(spec).matchAll(/\{\{\s*login\.([A-Za-z_][A-Za-z0-9_]*)/gu)].map(match => match[1]))];
}
// Character references as a browser reads them: by number (servers write `_`, `-` or `+` as &#x5F; and so on) and the five
// named ones of markup itself. Read once, left to right: what a decoded ampersand seems to begin is text.
const NAMED_REFERENCES = Object.freeze({ quot: '"', apos: "'", lt: '<', gt: '>', amp: '&' });
const REFERENCE = /&(?:#[xX]([0-9a-fA-F]+)|#([0-9]+)|(quot|apos|lt|gt|amp));/gu;
function htmlDecode(value) {
  return String(value).replace(REFERENCE, (whole, hex, decimal, name) => {
    if (name) return NAMED_REFERENCES[name];
    const code = hex ? Number.parseInt(hex, 16) : Number(decimal);
    if (code === 0 || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) return '\uFFFD';
    return code >= 0x80 && code <= 0x9F ? new TextDecoder('windows-1252').decode(Uint8Array.of(code)) : String.fromCodePoint(code);
  });
}
// A captured secret is kept decoded; a page that says it again writes it in references (maskSecrets looks at both).
const PAGE_REFERENCES = Object.freeze({ pattern: REFERENCE, decode: htmlDecode });
// The map's word for a name or a cell, as a person reads it, or as the page's source writes it (maps from before the
// references were read hold it so).
const wordsOf = word => [...new Set([String(word), htmlDecode(word)])];
// A tag's attributes by name, decoded. Of one given twice the first counts. (A name is tried from its first letter only:
// one long bare word would otherwise be tried from each of its letters.)
function htmlAttrs(tag) {
  const out = Object.create(null);
  for (const match of String(tag).matchAll(/(?<![\w:.-])([A-Za-z_:][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gu)) out[match[1].toLowerCase()] ??= htmlDecode(match[2] ?? match[3] ?? match[4]);
  return out;
}
/** What stands inside the first ELEMENT of which one of these attributes says `wanted` (upper and lower case alike). */
function htmlInside(html, element, attributes, wanted) {
  const words = wordsOf(wanted).map(word => word.toLowerCase());
  for (const tag of html.matchAll(new RegExp(`<${element}\\b[^>]*>`, 'giu'))) {
    const attrs = htmlAttrs(tag[0]);
    if (!attributes.some(name => words.includes(attrs[name]?.toLowerCase()))) continue;
    const rest = html.slice(tag.index + tag[0].length), end = rest.search(new RegExp(`</${element}>`, 'iu'));
    if (end !== -1) return rest.slice(0, end);
  }
  return undefined;
}
function htmlSelect(html, name) {
  const wanted = htmlInside(html, 'select', ['name'], name);
  if (wanted === undefined) return undefined;
  const options = [...wanted.matchAll(/<option\b([^>]*)>([\s\S]*?)<\/option>/giu)].map(match => {
    const attrs = htmlAttrs(match[1]); const label = htmlDecode(match[2].replace(/<[^>]+>/gu, '').trim()); return { value: attrs.value ?? label, label };
  });
  return options.length ? options : undefined;
}
function htmlTableCell(html, table, cell, where = null) {
  // (A table told only by its data-id or data-class was found before too: without it the whole page would be read instead.)
  const tableText = htmlInside(html, 'table', ['id', 'class'], table) ?? htmlInside(html, 'table', ['data-id', 'data-class'], table) ?? html;
  const rows = [...tableText.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/giu)].map(match => [...match[1].matchAll(/<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/giu)].map(item => htmlDecode(item[1].replace(/<[^>]+>/gu, '').replace(/\s+/gu, ' ').trim())));
  if (!rows.length) return undefined;
  const headers = rows[0];
  let selected = rows.slice(1);
  if (where) {
    const [field, expected] = Object.entries(where)[0]; const names = wordsOf(field).map(word => word.toLowerCase()), index = headers.findIndex(item => names.includes(item.toLowerCase()));
    const values = wordsOf(expected), matches = selected.filter(items => index >= 0 && values.includes(String(items[index] ?? '')));
    if (matches.length !== 1) return { __error: matches.length === 0 ? 'html_table_no_match' : `html_table_multiple_matches_${matches.length}` };
    selected = matches;
  }
  if (cell && typeof cell === 'string') { const words = wordsOf(cell), row = selected.find(items => items.some(item => words.some(word => item.includes(word)))); return row?.join(' | '); }
  return selected;
}
// The hidden input of one form: by the form's id or name, or by the form's action and its button (the form a person
// pressed, among the page's forms: a page with a form per row has a token per form). The action is compared as an
// address, a relative action resolved against the page. Not exactly one form answers: nothing is found.
function hiddenInput(html, name, form = null, { action = null, button = null, base = null, fields = null } = {}) {
  let source;
  if (action) {
    const forms = [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/giu)].map(match => ({ tag: match[0].slice(0, match[0].indexOf('>') + 1), body: match[1] }));
    const answering = forms.filter(item => {
      const target = htmlAttrs(item.tag).action;
      let address; try { address = new URL(target === undefined ? base ?? '' : target, base ?? 'http://localhost/').href.split('#')[0]; } catch { return false; }
      if (address !== action.split('#')[0]) return false;
      if (fields) {
        // The form's own inputs hold the given values (a hidden record number that tells rows apart).
        const holds = Object.entries(fields).every(([field, value]) => [...item.body.matchAll(/<input\b[^>]*>/giu)].some(tag => {
          const attrs = htmlAttrs(tag[0]);
          return wordsOf(field).includes(attrs.name) && wordsOf(value).includes(attrs.value ?? '');
        }));
        if (!holds) return false;
      }
      if (!button) return true;
      // A form's controls that press it: a button's words, or a submit input's value, compared as the page shows them.
      const controls = [...item.body.matchAll(/<button\b[^>]*>([\s\S]*?)<\/button>|<input\b[^>]*\btype\s*=\s*(?:"(?:submit|image|button)"|'(?:submit|image|button)'|(?:submit|image|button)(?=[\s>]))[^>]*>/giu)];
      const shown = words => words.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase(), wanted = wordsOf(button).map(shown);
      return controls.some(control => {
        const tag = control[0];
        const text = /^<button/iu.test(tag) ? htmlDecode(/<button[^>]*>([\s\S]*?)<\/button>/iu.exec(tag)?.[1] ?? '') : htmlAttrs(tag).value ?? '';
        return wanted.includes(shown(text));
      });
    });
    if (answering.length !== 1) return undefined;
    source = answering[0].body;
  } else source = form ? htmlInside(html, 'form', ['id', 'name'], form) ?? '' : html;
  const names = wordsOf(name);
  for (const tag of source.matchAll(/<input\b[^>]*>/giu)) {
    const attrs = htmlAttrs(tag[0]);
    if (names.includes(attrs.name)) return attrs.value;
  }
  return undefined;
}
function jwtClaims(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  try { const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); return claims && typeof claims === 'object' ? claims : null; }
  catch { return null; }
}
export { SiteMapError };
