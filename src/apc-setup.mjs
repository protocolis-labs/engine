import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import AdmZip from 'adm-zip'; // Director: declare direct dependency 0.6.1 after L1.
import manifest, { makeDigestReceipt, assertAssetOrigin } from './apc-release-manifest.mjs';
import { previousCamoufoxDir } from './apc-paths.mjs';
import { apcSettingsPath, loadEngineSettings, updateApcSettings } from './apc-settings.mjs';
import { CHROME_FOR_TESTING_TARGETS, readChromeExecutableVersion,
  resolveEngineChromeExecutable, resolvePinnedChromeExecutable } from './browser-kernel-pinned-browser.mjs';

export { receiptMatchesPin } from './apc-release-manifest.mjs';
import { chromeTarget, camoufoxVersion, addonDirectory, addonVersion, installedReceiptMatches, criticalBinarySizes,
  installedGeoip, GEOIP_TAG } from './apc-install-receipt.mjs';
export { chromeTarget, camoufoxVersion, addonDirectory, addonVersion, installedReceiptMatches, assertInstalledCamoufox } from './apc-install-receipt.mjs';
const pathTools = platform => platform === 'win32' ? path.win32 : path.posix;
// One Camoufox directory function for setup, paths and the launch (apc-paths.mjs).
export { camoufoxDir } from './apc-paths.mjs';
export const settingsFile = options => apcSettingsPath(options);
// Until P1 changes both consumers, this is exactly owner.mjs's Chrome root.
export function browserCacheDir({ repositoryRoot, platform = process.platform }) {
  if (!repositoryRoot) throw Error('repositoryRoot is required');
  return pathTools(platform).join(engineHome({ packageRoot: repositoryRoot, platform }), 'browser-kernel-b0');
}
export function setupDependencies(options = {}) {
  const deps = { platform: process.platform, arch: process.arch, env: process.env,
    fs, fetch: globalThis.fetch, exec: execFileSync, spawn, nodeVersion: process.versions.node,
    uid: process.geteuid?.() ?? process.getuid?.(), pid: process.pid, hostname: os.hostname(),
    kill: process.kill.bind(process), signals: process, log: message => process.stderr.write(message + '\n'),
    clock: { now: Date.now, setTimeout, clearTimeout, sleep: ms => new Promise(resolve => setTimeout(resolve, ms)) },
    manifest, ...options };
  for (const key of ['settingsFile', 'browserCacheDir', 'camoufoxDir', 'stateRoot']) {
    if (typeof deps.paths?.[key] !== 'string' || !deps.paths[key]) throw Error(`setup paths.${key} is required`);
  }
  deps.join = pathTools(deps.platform).join;
  return deps;
}
export const supportedNode = version => {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version ?? '');
  if (!match) return false;
  const [major, minor] = match.slice(1).map(Number);
  return major > 22 || major === 22 && minor >= 19;
};
// Never let Windows process creation search the current directory.
export function system32(d, name) {
  const root = Object.entries(d.env).find(([key]) => key.toUpperCase() === 'SYSTEMROOT')?.[1];
  if (!root || !path.win32.isAbsolute(root)) throw Error('Windows SystemRoot is required for System32 tools.');
  if (!/^[a-z0-9-]+\.exe$/i.test(name)) throw Error('Invalid System32 tool name');
  return path.win32.join(root, 'System32', name);
}
export const windowsTar = d => system32(d, 'tar.exe');
export function lookupExecutable(name, { env, platform, existsSync }) {
  const p = pathTools(platform);
  if (platform === 'win32' && p.extname(name) && !/\.exe$/i.test(name)) return null;
  if (p.isAbsolute(name)) return (platform !== 'win32' || /\.exe$/i.test(name)) && existsSync(name) ? name : null;
  if (/[\\/]/.test(name)) return null;
  const get = key => Object.entries(env).find(([k]) => k.toUpperCase() === key)?.[1];
  const extensions = platform === 'win32' ? (p.extname(name) ? [''] : (get('PATHEXT') || '.EXE').split(';')
    .filter(ext => /^\.exe$/i.test(ext))) : [''];
  for (const directory of (get('PATH') || '').split(p.delimiter)) {
    if (!directory || directory.includes('"') || directory === '.' || !p.isAbsolute(directory)) continue;
    for (const ext of extensions) {
      const candidate = p.join(directory, name + ext);
      if (existsSync(candidate)) return candidate;
    }
  }
  return null;
}
export function privilegeLevel(d) {
  if (d.platform !== 'win32') return (d.euid ?? d.uid) === 0 ? 'root' : 'normal';
  const groups = String(d.exec(system32(d, 'whoami.exe'), ['/groups'], { encoding: 'utf8', timeout: 5000, windowsHide: true }));
  if (/S-1-16-16384\b/.test(groups)) return 'system';
  if (/S-1-16-12288\b/.test(groups)) return 'high';
  if (/S-1-16-(?:4096|8192|8448)\b/.test(groups)) return 'normal';
  throw Error('unable to determine Windows privilege level');
}
export const elevated = d => ['root', 'system'].includes(privilegeLevel(d));
// SIGNINLANE01419 seal fix (routing seat 15:25Z): a Chrome at or above the pin's MAJOR version, as a host Chrome is judged.
export function atOrAbovePinMajor(version, pinned) {
  const major = value => Number(`${value ?? ''}`.split('.')[0]);
  return typeof version === 'string' && Number.isSafeInteger(major(version)) && major(version) >= major(pinned);
}
export function chromeVersion(d, executable, { timeoutMs = 5_000 } = {}) {
  if (!executable || !d.fs.existsSync(executable)) return null;
  if (d.platform === 'win32') {
    try {
      const names = d.fs.readdirSync(path.win32.dirname(executable));
      return names.map(name => /^(\d+\.\d+\.\d+\.\d+)(?:\.manifest)?$/.exec(name)?.[1]).find(Boolean) ?? null;
    } catch { return null; }
  }
  return readChromeExecutableVersion(executable, { platform: d.platform,
    readFile: d.fs.readFileSync.bind(d.fs), readDirectory: d.fs.readdirSync.bind(d.fs), run: d.exec, timeoutMs });
}
// Linux: the system libraries Chrome needs. A missing one is said as such, with the command that brings them.
function chromeLibraries(d, executable) {
  if (d.platform !== 'linux') return;
  let output;
  try { output = String(d.exec('ldd', [executable], { encoding: 'utf8', timeout: 5000 })); }
  catch { throw Error('Check Linux libraries, then run npx playwright install-deps chromium.'); }
  if (/not found/.test(output)) throw Error('Missing Linux libraries: run npx playwright install-deps chromium.');
}
export function resolveChrome(d) {
  const target = chromeTarget(d.platform, d.arch);
  const found = resolveEngineChromeExecutable({ root: d.paths.browserCacheDir, env: d.env,
    platform: d.platform, arch: target.slice(target.indexOf('-') + 1),
    exists: d.fs.existsSync.bind(d.fs), readFile: d.fs.readFileSync.bind(d.fs),
    readDirectory: directory => d.fs.readdirSync(directory).map(name => d.platform === 'win32' ? name.replace(/^(\d+\.\d+\.\d+\.\d+)\.manifest$/, '$1') : name), run: d.exec });
  const version = chromeVersion(d, found.executablePath);
  if (!version) return null;
  return { executable: found.executablePath, version, source: found.source };
}
export function hostChrome(d) {
  const found = resolveChrome(d);
  return found && found.source !== 'pinned' && Number(found.version.split('.')[0]) >= Number(d.manifest.chrome.version.split('.')[0]) ? found : null;
}
export function appArmorRestricted(d, chrome) {
  if (d.platform !== 'linux' || chrome?.source !== 'pinned') return false;
  const file = '/proc/sys/kernel/apparmor_restrict_unprivileged_userns';
  return d.fs.existsSync(file) && String(d.fs.readFileSync(file, 'utf8')).trim() === '1';
}
// Pure entry validation is independently mutation-testable without ZIP parsing.
export function assertArchiveEntries(entries, platform = process.platform) {
  const seen = new Set();
  for (const { name, target } of entries) {
    const normalized = path.posix.normalize(name);
    if (!name || name.includes('\0') || name.includes('\\') || name.startsWith('/') || /^[a-z]:/i.test(name)
        || normalized === '..' || normalized.startsWith('../')) throw Error('archive entry escapes install directory');
    const key = platform === 'darwin' || platform === 'win32' ? normalized.toLowerCase() : normalized;
    if (seen.has(key)) throw Error('archive duplicate entry');
    seen.add(key);
    if (target !== undefined && (!target || target.includes('\0') || target.startsWith('/') || /^[a-z]:/i.test(target)
        || target.includes('\\') || target.split('/').includes('..'))) throw Error('archive symlink escapes install directory');
  }
}
function assertArchive(file, d) {
  const zip = new AdmZip(d.fs.readFileSync(file));
  assertArchiveEntries(zip.getEntries().map(entry => ({ name: entry.entryName,
    ...((entry.attr >>> 16 & 0xf000) === 0xa000 ? { target: entry.getData().toString('utf8') } : {}) })), d.platform);
}
export function assertAsset(asset, role, pin = manifest) {
  if (!asset?.url || !/^[a-f0-9]{64}$/i.test(asset.sha256 ?? '') || !Number.isSafeInteger(asset.bytes) || asset.bytes <= 0 || asset.bytes > 8 * 1024 ** 3) {
    throw Error(`release manifest has no verified ${role} asset for this platform`);
  }
  assertAssetOrigin(asset, role, pin);
}
// All transfer errors retain their original cause; callers never mutate DOMExceptions.
function setupError(error) {
  if (error.code === 'apc_setup_failed') {
    if (!Number.isInteger(error.exitCode)) error.exitCode = 5;
    return error;
  }
  const message = error.name === 'TimeoutError' ? `Setup download timed out: ${error.message}`
    : error.name === 'AbortError' ? `Setup aborted: ${error.message}` : `Setup failed: ${error.message}`;
  return Object.assign(new Error(message, { cause: error }), { code: 'apc_setup_failed', causeCode: error.code, exitCode: 5 });
}
// Race even non-cooperating injected fetch/iterator waits against cancellation.
function abortable(operation, signal) {
  return new Promise((resolve, reject) => {
    const abort = () => { signal.removeEventListener('abort', abort); reject(signal.reason); };
    if (signal.aborted) return abort();
    signal.addEventListener('abort', abort, { once: true });
    Promise.resolve().then(() => { signal.throwIfAborted(); return operation(); }).then(
      value => { signal.removeEventListener('abort', abort); resolve(value); },
      error => { signal.removeEventListener('abort', abort); reject(error); });
  });
}
export async function downloadAsset(d, asset, role, file, { firstCapture = false } = {}) {
  let stall, ceiling, fd, created = false, response, iterator;
  const controller = new AbortController(), signal = controller.signal, clock = d.clock;
  const abort = () => controller.abort(d.signal.reason);
  const resetStall = () => {
    if (stall !== undefined) clock.clearTimeout(stall);
    stall = clock.setTimeout(() => controller.abort(new DOMException('No download bytes for 60 seconds', 'TimeoutError')), 60_000);
  };
  try {
    if (firstCapture === true) {
      assertAssetOrigin(asset, role, d.manifest);
      if (asset.bytes !== null && (!Number.isSafeInteger(asset.bytes) || asset.bytes <= 0 || asset.bytes > 8 * 1024 ** 3)) throw Error('Invalid capture asset size');
      if (asset.sha256 !== null && !/^[a-f0-9]{64}$/i.test(asset.sha256 ?? '')) throw Error('Invalid capture asset digest');
    } else assertAsset(asset, role, d.manifest);
    if (d.signal?.aborted) abort();
    else d.signal?.addEventListener('abort', abort, { once: true });
    signal.throwIfAborted();
    ceiling = clock.setTimeout(() => controller.abort(new DOMException('Download size-derived deadline exceeded', 'TimeoutError')),
      asset.bytes === null ? 24 * 60 * 60 * 1000 : Math.max(600_000, Math.ceil(asset.bytes / (64 * 1024) * 1000)));
    resetStall();
    let url = new URL(asset.url);
    const redirectHosts = new Set(['objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'addons.cdn.mozilla.net']);
    for (let hop = 0; ; hop++) {
      response = await abortable(() => d.fetch(url.href, { redirect: role === 'chrome' ? 'error' : 'manual', signal }), signal);
      if (response.status < 300 || response.status >= 400) break;
      await abortable(() => response.body?.cancel?.(), signal);
      if (role === 'chrome' || hop >= 4) throw Error('release asset redirect refused');
      const next = new URL(response.headers.get('location'), url);
      if (next.protocol !== 'https:' || next.username || next.password || next.port || !redirectHosts.has(next.hostname)) throw Error('release asset redirect refused');
      url = next;
    }
    if (!response.ok) throw Object.assign(Error(`${role} download failed with HTTP ${response.status}`), { status: response.status });
    const length = response.headers.get('content-length');
    const maximum = asset.bytes ?? 8 * 1024 ** 3;
    if (length !== null && (!/^\d+$/.test(length) || !Number.isSafeInteger(Number(length)) || Number(length) <= 0
        || Number(length) > maximum || (asset.bytes !== null && Number(length) !== asset.bytes))) throw Error(`${role} asset size mismatch`);
    if (!response.body) throw Error(`${role} download has no body`);
    fd = d.fs.openSync(file, 'wx', 0o600); created = true;
    const hash = createHash('sha256');
    let total = 0;
    iterator = response.body[Symbol.asyncIterator]();
    for (;;) {
      const { value, done } = await abortable(() => iterator.next(), signal);
      if (done) break;
      const bytes = Buffer.from(value);
      if (bytes.length) resetStall();
      total += bytes.length;
      if (total > maximum) throw Error(`${role} asset size mismatch`);
      hash.update(bytes);
      let offset = 0;
      while (offset < bytes.length) {
        const written = d.fs.writeSync(fd, bytes, offset, bytes.length - offset);
        if (written <= 0) throw Error(`Cannot write download: ${file}`);
        offset += written;
      }
    }
    signal.throwIfAborted();
    if ((asset.bytes !== null && total !== asset.bytes) || (length !== null && total !== Number(length))) throw Error(`${role} asset size mismatch`);
    if (asset.sha256 !== null && hash.digest('hex') !== asset.sha256.toLowerCase()) throw Error(`${role} asset digest mismatch`);
    d.fs.closeSync(fd); fd = undefined;
    return file;
  } catch (error) {
    if (fd !== undefined) { try { d.fs.closeSync(fd); } catch { /* Preserve original error. */ } }
    if (created) { try { await removeWithRetry(d, file); } catch { /* Stage cleanup retries. */ } }
    // Cancellation must not wait for an uncooperative stream to finish closing.
    try { Promise.resolve(iterator?.return?.()).catch(() => {}); } catch { /* Already closed. */ }
    try { Promise.resolve(response?.body?.cancel?.()).catch(() => {}); } catch { /* Reader owns stream. */ }
    throw setupError(signal.aborted ? signal.reason : error);
  } finally {
    if (stall !== undefined) clock.clearTimeout(stall);
    if (ceiling !== undefined) clock.clearTimeout(ceiling);
    d.signal?.removeEventListener('abort', abort);
  }
}
export const WINDOWS_RETRY_BUDGET_MS = 60_000;
// `budget` ({ remaining }) makes several operations draw on ONE retry allowance
// instead of one each; without it an operation has its own.
export async function withWindowsRetry(d, operation, { signal, budget } = {}) {
  const start = d.clock.now();
  let attempt = 0;
  for (;;) {
    signal?.throwIfAborted();
    try { return operation(); }
    catch (error) {
      const remaining = budget ? budget.remaining : WINDOWS_RETRY_BUDGET_MS - (d.clock.now() - start);
      if (d.platform !== 'win32' || !['EACCES', 'EPERM', 'EBUSY', 'ENOTEMPTY'].includes(error.code) || remaining <= 0) throw error;
      signal?.throwIfAborted();
      const wait = Math.min(remaining, 50 * 2 ** Math.min(attempt++, 5));
      if (budget) budget.remaining -= wait;
      await d.clock.sleep(wait);
    }
  }
}
export const renameWithRetry = (d, from, to, options) => withWindowsRetry(d, () => d.fs.renameSync(from, to), options);
const removeWithRetry = (d, file, options) => withWindowsRetry(d, () => d.fs.rmSync(file, { recursive: true, force: true }), options);
export async function replaceOwnedInstall(d, temporary, destination, publication = { signal: d.signal, committed: false }) {
  const retry = { signal: publication.committed ? undefined : publication.signal };
  retry.signal?.throwIfAborted();
  const backup = destination + '.previous', existed = d.fs.existsSync(destination);
  if (existed) {
    await removeWithRetry(d, backup);
    await renameWithRetry(d, destination, backup, retry);
  }
  try {
    await withWindowsRetry(d, () => {
      d.fs.renameSync(temporary, destination);
      // One successful publishing rename commits setup, including the other tree.
      // Later signals must not undo publication or interrupt completion/cleanup.
      publication.committed = true;
    }, retry);
  }
  catch (error) {
    if (existed) {
      try { await renameWithRetry(d, backup, destination); }
      catch (restoreError) { throw Object.assign(new Error(`Publish failed; restore failed. Previous install remains at ${backup}: ${restoreError.message}`, { cause: error }), { restoreError }); }
    }
    throw error;
  }
  const parent = pathTools(d.platform).dirname(destination), base = pathTools(d.platform).basename(destination);
  for (const name of d.fs.readdirSync(parent)) {
    if (name.startsWith(base + '.previous-') && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(name.slice(base.length + 10))) {
      await removeWithRetry(d, d.join(parent, name));
    }
  }
}
function stagePrefix(d, destination) { return '.apc-setup-' + pathTools(d.platform).basename(destination) + '-'; }
function stageDirectory(d, destination) {
  const parent = pathTools(d.platform).dirname(destination);
  d.fs.mkdirSync(parent, { recursive: true });
  return d.fs.mkdtempSync(d.join(parent, stagePrefix(d, destination)));
}
// Leftover stages of earlier runs. The sweep is hygiene: it stops when setup is
// aborted, draws on the caller's one retry allowance for all its entries, and
// removes at most SWEEP_ENTRY_LIMIT entries per destination (the rest wait for
// the next run).
export const SWEEP_ENTRY_LIMIT = 16;
async function sweepStages(d, destination, budget) {
  const parent = pathTools(d.platform).dirname(destination);
  if (!d.fs.existsSync(parent)) return;
  const prefix = stagePrefix(d, destination);
  let swept = 0;
  for (const name of d.fs.readdirSync(parent)) {
    if (!name.startsWith(prefix)) continue;
    if (swept++ >= SWEEP_ENTRY_LIMIT) { d.log(`Leaving further leftover setup stages under ${parent} for the next run.`); break; }
    await removeWithRetry(d, d.join(parent, name), { signal: d.signal, budget });
  }
}
// Bounds, as they are and as the tests pin them.
// - Each extractor: its runtime limit, then the escalation delay and the close
//   deadline.
// - After a failure, cleanup runs with the lock held and draws on ONE retry
//   allowance (WINDOWS_RETRY_BUDGET_MS) for every stage directory and the lock
//   together. The stuck extractor's own stage is left for the sweep. A lock
//   that is still busy when the allowance is spent is left in place; a later
//   run takes it over as stale once the process that held it has exited, and
//   is refused as busy until then.
// - So a failed setup settles at most EXTRACTOR_ESCALATION_DELAY_MS +
//   EXTRACTOR_CLOSE_DEADLINE_MS + WINDOWS_RETRY_BUDGET_MS after the abort or
//   the limit that stopped its extractor.
// - No fixed bound is claimed for a whole setup: its downloads and its (at
//   most three) extractions run one after another, each within its own limits.
export const EXTRACTOR_RUNTIME_LIMIT_MS = 15 * 60_000;
export const EXTRACTOR_ESCALATION_DELAY_MS = 1000;
export const EXTRACTOR_CLOSE_DEADLINE_MS = 5000;
// `stage` is the caller's own stage path: cleanup compares it by identity, never a path derived from the archive.
async function extract(d, archive, destination, stage = pathTools(d.platform).dirname(archive)) {
  d.signal.throwIfAborted();
  assertArchive(archive, d);
  d.fs.mkdirSync(destination, { recursive: true });
  await new Promise((resolve, reject) => {
    let child, runtime, escalation, closeDeadline, stopReason, settled = false;
    const finish = error => {
      if (settled) return;
      settled = true;
      d.signal.removeEventListener('abort', abort);
      for (const timer of [runtime, escalation, closeDeadline]) if (timer !== undefined) d.clock.clearTimeout(timer);
      error ? reject(error) : resolve();
    };
    const stop = reason => {
      if (settled || stopReason) return;
      stopReason = reason;
      if (runtime !== undefined) d.clock.clearTimeout(runtime);
      // Wait for close before deleting files the extractor might still write.
      escalation = d.clock.setTimeout(() => {
        closeDeadline = d.clock.setTimeout(() => {
          const preserveStage = stage;
          finish(Object.assign(new Error(`Archive extractor could not be stopped (pid ${child.pid}); leaving stage ${preserveStage}.`,
            { cause: stopReason }), { preserveStage }));
        }, EXTRACTOR_CLOSE_DEADLINE_MS);
        try { child.kill('SIGKILL'); } catch { /* Still wait for close or its deadline. */ }
      }, EXTRACTOR_ESCALATION_DELAY_MS);
      try { child.kill('SIGTERM'); } catch {
        // Escalation remains scheduled; do not clean files under a running child.
      }
    };
    const abort = () => stop(d.signal.reason);
    try {
      child = d.spawn(d.platform === 'win32' ? windowsTar(d) : 'unzip',
        d.platform === 'win32' ? ['-xf', archive, '-C', destination] : ['-q', archive, '-d', destination],
        { windowsHide: true, shell: false, stdio: 'ignore' });
      // Failed kill requests can emit error without close. Keep a listener for
      // late errors even if the bounded stop deadline has already settled setup.
      child.on('error', error => { if (!stopReason) finish(error); });
      child.once('close', (code, signal) => finish(stopReason ?? (d.signal.aborted ? d.signal.reason
        : code === 0 ? undefined : Error(`Archive extractor failed (${signal ?? code}): ${archive}`))));
      runtime = d.clock.setTimeout(() => stop(Error(`Archive extractor exceeded 15 minute runtime limit (pid ${child.pid}): ${archive}`)), EXTRACTOR_RUNTIME_LIMIT_MS);
      d.signal.addEventListener('abort', abort, { once: true });
      if (d.signal.aborted) abort();
    } catch (error) { finish(error); }
  });
}

export function setupLockPath(d) {
  const p = pathTools(d.platform);
  return p.resolve(p.dirname(d.paths.camoufoxDir), `.${p.basename(d.paths.camoufoxDir)}.setup.lock`);
}
function readLock(d, lock) {
  const stat = d.fs.statSync(lock);
  let record = {}, content;
  try {
    content = d.fs.readFileSync(lock, 'utf8');
    const parsed = JSON.parse(content);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) record = parsed;
  } catch { /* Empty/truncated records use the file timestamp. */ }
  return { stat, record, content };
}
const sameFile = (a, b) => a.ino === b.ino && a.dev === b.dev;
function busyLock(lock, record = {}) {
  return Error(`apc setup is busy: ${lock} (pid ${record.pid ?? 'unknown'}).`);
}
function canRecover(d, { stat, record }) {
  if (record.host === d.hostname && Number.isSafeInteger(record.pid) && record.pid > 0) {
    try { d.kill(record.pid, 0); return false; }
    catch (error) {
      if (error.code === 'EPERM') return false;
      if (error.code === 'ESRCH') return true;
    }
  }
  const times = [record.startedAt, stat.mtimeMs].filter(Number.isFinite);
  return times.length > 0 && d.clock.now() - Math.min(...times) > 6 * 60 * 60 * 1000;
}
function createLock(d, lock) {
  const fd = d.fs.openSync(lock, 'wx', 0o600);
  const token = JSON.stringify({ pid: d.pid, host: d.hostname, startedAt: d.clock.now(), nonce: randomUUID() });
  let owned;
  try {
    owned = d.fs.fstatSync(fd);
    d.fs.writeFileSync(fd, token);
    const current = readLock(d, lock);
    if (!sameFile(owned, current.stat) || JSON.stringify(current.record) !== token) throw busyLock(lock, current.record);
    return { fd, token };
  } catch (error) {
    try { if (owned) removeOwnedLock(d, lock, owned, token); } catch { /* Keep the original error. */ }
    try { d.fs.closeSync(fd); } catch { /* Keep the original error. */ }
    throw error;
  }
}
function removeOwnedLock(d, lock, owned, token) {
  try {
    const current = d.fs.statSync(lock);
    const content = d.fs.readFileSync(lock, 'utf8');
    // Plain files cannot rule out replacement between this comparison and unlink.
    // Well-behaved contenders cannot reach that race: they never take over a lock
    // whose owner is alive on this host. The nonce also guards inode/PID reuse.
    if (sameFile(owned, current) && content === token) d.fs.unlinkSync(lock);
    else {
      d.log(`Leaving setup lock ${lock}: it belongs to another owner.`);
      return false;
    }
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  return true;
}
async function releaseOwnedLock(d, lock, { fd, token }, options) {
  let owned;
  try { owned = d.fs.fstatSync(fd); }
  finally { d.fs.closeSync(fd); }
  // Re-read and compare the token on every removal attempt, including retries.
  await withWindowsRetry(d, () => removeOwnedLock(d, lock, owned, token), options);
}
async function acquireLock(d, lock, depth = 0) {
  const parent = pathTools(d.platform).dirname(lock);
  try { d.fs.mkdirSync(parent, { recursive: true }); }
  catch (error) { throw new Error(`Cannot create setup lock directory ${parent}: ${error.message}`, { cause: error }); }
  let recoveryFd, acquiredFd;
  const recovery = lock + '.recovery';
  try {
    try { return createLock(d, lock); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    let first;
    try { first = readLock(d, lock); }
    catch (error) {
      if (error.code === 'ENOENT') return createLock(d, lock);
      throw error;
    }
    if (!canRecover(d, first)) throw busyLock(lock, first.record);
    // Serialize stale removers. An inode check alone is not compare-and-unlink.
    // Recovery locks follow the same pid/age rule; a crashed remover therefore
    // cannot permanently strand the install. Bound adversarial recovery chains.
    if (depth >= 8) throw busyLock(lock, first.record);
    recoveryFd = await acquireLock(d, recovery, depth + 1);
    let current;
    try { current = readLock(d, lock); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (current) {
      if (!canRecover(d, current)) throw busyLock(lock, current.record);
      // Plain files cannot rule out replacement between this comparison and unlink.
      // Well-behaved contenders cannot reach that race: they never take over a lock
      // whose owner is alive on this host. The nonce also guards inode/PID reuse.
      if (!removeOwnedLock(d, lock, current.stat, current.content)) {
        let contender;
        try { contender = readLock(d, lock); } catch (error) { if (error.code !== 'ENOENT') throw error; }
        throw busyLock(lock, contender?.record);
      }
    }
    try { acquiredFd = createLock(d, lock); return acquiredFd; }
    catch (error) {
      if (error.code === 'EEXIST') throw busyLock(lock, readLock(d, lock).record);
      throw error;
    }
  } catch (error) {
    if (error.code === 'EEXIST') {
      try { error = busyLock(lock, readLock(d, lock).record); } catch { /* Keep the original error. */ }
    }
    throw new Error(`Setup lock ${lock}: ${error.message}`, { cause: error });
  } finally {
    if (recoveryFd !== undefined) {
      try { await releaseOwnedLock(d, recovery, recoveryFd); }
      catch (error) {
        // The caller has not received acquiredFd yet. Release it here on error.
        if (acquiredFd !== undefined) {
          try { await releaseOwnedLock(d, lock, acquiredFd); }
          catch (cleanupError) { error = new AggregateError([error, cleanupError], `Cannot release setup locks ${lock} and ${recovery}`); }
        }
        throw new Error(`Cannot release setup recovery lock ${recovery}: ${error.message}`, { cause: error });
      }
    }
  }
}
export function syncInstallTree(d, directory) {
  const directories = [];
  const sync = (file, directory = false) => {
    // Windows cannot fsync a directory, and fsync on a read-only file handle
    // fails with EPERM. Files remain protected by sync; only directory sync is
    // skipped on Windows, after every file has been synced through a writable handle.
    if (directory && d.platform === 'win32') return;
    let fd;
    try { fd = d.fs.openSync(file, d.platform === 'win32' ? 'r+' : 'r'); d.fs.fsyncSync(fd); }
    catch (error) {
      if (!directory || !['EINVAL', 'ENOTSUP', 'EOPNOTSUPP', 'EBADF', 'EISDIR', ...(d.platform === 'win32' ? ['EPERM', 'EACCES'] : [])].includes(error.code)) {
        throw new Error(`Cannot sync install file ${file}: ${error.message}`, { cause: error });
      }
    }
    finally { if (fd !== undefined) d.fs.closeSync(fd); }
  };
  const visit = dir => {
    directories.push(dir);
    for (const name of d.fs.readdirSync(dir)) {
      const file = d.join(dir, name), stat = d.fs.lstatSync(file);
      if (stat.isDirectory()) visit(file);
      else if (stat.isFile()) sync(file);
    }
  };
  visit(directory);
  for (const dir of directories.reverse()) sync(dir, true);
}
function probeExtractor(d) {
  try { d.exec(d.platform === 'win32' ? windowsTar(d) : 'unzip',
    [d.platform === 'win32' ? '--version' : '-v'], { encoding: 'utf8', timeout: 5000, windowsHide: true }); }
  catch (error) { throw new Error(d.platform === 'win32'
    ? 'Archive extractor unavailable: install Windows System32 tar.exe (Windows 10 1803 or newer).'
    : 'Archive extractor unavailable: install unzip, then run apc setup.', { cause: error }); }
}

// The GitHub API's answer, bounded like a download: the caller's abort, 60 s, 1 MiB.
async function fetchJson(d, url) {
  const controller = new AbortController(), signal = controller.signal;
  const abort = () => controller.abort(d.signal.reason);
  if (d.signal.aborted) abort();
  else d.signal.addEventListener('abort', abort, { once: true });
  const timer = d.clock.setTimeout(() => controller.abort(new DOMException('No answer from the GitHub API for 60 seconds', 'TimeoutError')), 60_000);
  try {
    const response = await abortable(() => d.fetch(url, { redirect: 'error', signal,
      headers: { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } }), signal);
    if (!response.ok) {
      Promise.resolve(response.body?.cancel?.()).catch(() => {});
      throw Error(`the GitHub API answered HTTP ${response.status}`);
    }
    const text = await abortable(() => response.text(), signal);
    if (text.length > 1024 * 1024) throw Error('the GitHub API answer is too large');
    try { return JSON.parse(text); } catch { throw Error('the GitHub API answered no JSON'); }
  } finally {
    d.clock.clearTimeout(timer);
    d.signal.removeEventListener('abort', abort);
  }
}

// The publisher's current release of the pinned GeoIP asset: the same repository
// and asset name, only the tag differs, and only with GitHub's published sha256.
async function currentGeoipAsset(d) {
  const [, owner, repository, , name] = /^\/([^/]+)\/([^/]+)\/releases\/download\/([^/]+)\/([^/]+)$/
    .exec(new URL(d.manifest.geoip.asset.url).pathname) ?? [];
  if (!name) throw Error('the pinned GeoIP address names no GitHub release asset');
  const release = await fetchJson(d, `https://api.github.com/repos/${owner}/${repository}/releases/latest`);
  const tag = release?.tag_name;
  if (typeof tag !== 'string' || !GEOIP_TAG.test(tag) || tag === d.manifest.geoip.tag) {
    throw Error('GitHub names no other usable current release');
  }
  const asset = Array.isArray(release.assets) ? release.assets.find(entry => entry?.name === name) : undefined;
  if (!asset) throw Error(`the current release ${tag} has no ${name}`);
  const digest = /^sha256:([a-f0-9]{64})$/.exec(typeof asset.digest === 'string' ? asset.digest.toLowerCase() : '')?.[1];
  if (!digest) throw Error(`GitHub publishes no sha256 digest for ${name} ${tag}`);
  return { tag, asset: { url: `https://github.com/${owner}/${repository}/releases/download/${tag}/${name}`,
    sha256: digest, bytes: asset.size } };
}

// GeoIP (H6): the pinned tag first. When that is gone (HTTP 404 or 410, and only
// then), the publisher's current release, accepted only on its published digest.
// Any other failure, a pinned file that does not match its checksum included, and
// no verifiable current release: none. Camoufox installs without it, the receipt
// records `absent`, and a later setup tries GeoIP again, alone. GeoLite2 is always
// fetched on the target, never hosted or shipped (its licence).
// Returns undefined (the pin), the installed { tag, sha256, bytes }, or 'absent'.
const brief = error => `${error?.message ?? error}`.split('\n')[0].slice(0, 120);
async function fetchGeoip(d, file, messages) {
  const say = message => { messages.push(message); d.log(message); };
  const absent = why => {
    say(`GeoIP is not installed: ${why}. Camoufox is installed without it; the Firefox kernel runs with GeoIP off `
      + '(no location from the network address) until a later apc setup adds it.');
    return 'absent';
  };
  const pinned = d.manifest.geoip;
  say(`Downloading geoip (${pinned.asset.bytes} bytes).`);
  try {
    await downloadAsset(d, pinned.asset, 'geoip', file);
    return undefined;
  } catch (error) {
    if (d.signal.aborted) throw error;
    const status = error.cause?.status;
    if (status !== 404 && status !== 410) {
      return absent(/ asset (?:size|digest) mismatch$/.test(error.message)
        ? `the pinned database ${pinned.tag} did not match its checksum, so it was not installed`
        : `the pinned database ${pinned.tag} could not be downloaded (${brief(error).replace(/^Setup failed:\s*/u, '')})`);
    }
    // SIGNINLANE01419 D1 (a reviewer 14:27Z): unattended means pinned. The account lane's own install takes only what the
    // package carries a digest for; the publisher's current release is for a person's own `apc setup`.
    if (d.unattended === true) {
      return absent(`the pinned database ${pinned.tag} is no longer published (HTTP ${status}), and an unattended install takes only pinned versions; apc setup can fetch the current one`);
    }
    say(`The pinned GeoIP database ${pinned.tag} is no longer published (HTTP ${status}); asking GitHub for the publisher's current release.`);
  }
  try {
    const current = await currentGeoipAsset(d);
    say(`Downloading geoip ${current.tag} (${current.asset.bytes} bytes), checked against the sha256 GitHub publishes for it.`);
    await downloadAsset({ ...d, manifest: { ...d.manifest, geoip: { ...pinned, tag: current.tag, asset: current.asset } } },
      current.asset, 'geoip', file);
    return { tag: current.tag, sha256: current.asset.sha256, bytes: current.asset.bytes };
  } catch (error) {
    if (d.signal.aborted) throw error;
    return absent(`no verifiable current release could be fetched (${brief(error)})`);
  }
}

// H6: GeoIP added to an install recorded without it (Camoufox is not downloaded
// again). The database, then the receipt that records it (last), each moved in
// from the stage beside the install.
async function addGeoipToInstall(d, stage, geoip, target) {
  const live = d.paths.camoufoxDir, receiptFile = d.join(live, 'digest-receipt.json');
  const receipt = JSON.parse(d.fs.readFileSync(receiptFile, 'utf8'));
  const record = geoip ?? makeDigestReceipt(d.manifest, target).geoip;
  d.fs.writeFileSync(d.join(stage, 'digest-receipt.json'), JSON.stringify({ ...receipt, geoip: record }));
  syncInstallTree(d, stage);
  await renameWithRetry(d, d.join(stage, 'geoip.mmdb'), d.join(live, 'GeoLite2-City.mmdb'));
  await renameWithRetry(d, d.join(stage, 'digest-receipt.json'), receiptFile);
  return `GeoIP ${record.tag} was added to the Camoufox install.`;
}

// macOS (H6): a valid install left in the previous directory (Caches, which macOS
// may purge) moves here in one rename, verified, or moved back; when it cannot
// move it is used where it is. Nothing is deleted and nothing is downloaded again.
function adoptPreviousCamoufox(d, previous, messages) {
  const say = message => { messages.push(message); d.log(message); };
  const destination = d.paths.camoufoxDir;
  let reason;
  if (d.fs.existsSync(destination) && d.fs.readdirSync(destination).length > 0) reason = `${destination} already holds files`;
  else {
    try { d.fs.renameSync(previous, destination); }
    catch (error) { reason = `it could not be moved there (${error.code ?? error.message})`; }
    if (reason === undefined) {
      if (installedReceiptMatches(d)) {
        say(`Moved the Camoufox install from ${previous} to ${destination}, where macOS does not clear it; nothing was downloaded.`);
        return d;
      }
      d.fs.renameSync(destination, previous);
      reason = 'it did not verify after the move, so it was moved back';
    }
  }
  say(`Camoufox stays at ${previous} and is used there: ${reason}.`);
  return { ...d, paths: { ...d.paths, camoufoxDir: previous } };
}

export async function setupApc(options) {
  let d, lock, lockFd, failure, onSignal, externalAbort, preserveStage;
  let signalNames = [];
  const stages = [], messages = [];
  try {
    d = setupDependencies(options);
    const privilege = privilegeLevel(d);
    if (privilege === 'root' || privilege === 'system') throw Error('Run apc setup as a normal user, not root or System integrity.');
    if (privilege === 'high') {
      const message = `Warning: Windows High integrity; profile paths: ${JSON.stringify(d.paths)}`;
      messages.push(message); d.log(message);
    }
    if (typeof d.manifest.ubo?.enabled !== 'boolean') throw Error('uBO enabled must be a strict boolean.');
    const controller = new AbortController();
    externalAbort = () => controller.abort(options.signal.reason);
    if (options.signal?.aborted) externalAbort();
    else options.signal?.addEventListener('abort', externalAbort, { once: true });
    onSignal = () => controller.abort(new DOMException('Setup interrupted by signal', 'AbortError'));
    signalNames = d.platform === 'win32' ? ['SIGINT', 'SIGBREAK'] : ['SIGINT', 'SIGTERM', 'SIGHUP'];
    for (const signal of signalNames) d.signals.on(signal, onSignal);
    d.signal = controller.signal;
    d.signal.throwIfAborted();
    if (!supportedNode(d.nodeVersion)) throw Error('Install user-level Node 22.19.0 or newer.');
    if (!['darwin', 'linux', 'win32'].includes(d.platform)) throw Error('This platform has no supported Chrome release.');
    // Existing reader preserves APC's typed invalid-settings errors and all bytes.
    loadEngineSettings({ filePath: d.paths.settingsFile });
    // SIGNINLANE01419 (VERIFY-2f91dc8af 1): unattended (the account lane's own install) takes Camoufox and GeoIP ONLY. The
    // engine's Chrome is the person's own `apc setup`'s business: never asked for, swept, replaced or moved here.
    const withChrome = d.unattended !== true;
    if (withChrome) for (const target of Object.keys(manifest.chrome.assets)) assertAsset(d.manifest.chrome.assets?.[target], 'chrome', d.manifest);
    lock = setupLockPath(d);
    lockFd = await acquireLock(d, lock);
    const target = chromeTarget(d.platform, d.arch), layout = CHROME_FOR_TESTING_TARGETS[target];
    const chromeDestination = withChrome && layout ? d.join(d.paths.browserCacheDir, layout.folder) : null;
    const sweepBudget = { remaining: WINDOWS_RETRY_BUDGET_MS };
    for (const dest of [d.paths.camoufoxDir, chromeDestination].filter(Boolean)) await sweepStages(d, dest, sweepBudget);
    let chrome = withChrome ? hostChrome(d) : null;
    let chromeStage;
    const needed = [];
    if (withChrome && !chrome) {
      const asset = d.manifest.chrome.assets[target];
      if (!layout || !asset) throw Error('No official Chrome for Testing asset for this architecture; install supported host Chrome.');
      // An unresolved pin is a refusal even when an older local install exists.
      assertAsset(asset, 'chrome', d.manifest);
      const root = d.paths.browserCacheDir;
      const executable = resolvePinnedChromeExecutable({ root, platform: d.platform, arch: target.split('-')[1], exists: d.fs.existsSync.bind(d.fs) });
      chrome = { executable, version: chromeVersion(d, executable), source: 'pinned' };
      if (appArmorRestricted(d, chrome)) throw Error('Chrome for Testing requires a Chrome AppArmor profile that permits user namespaces; ask the administrator to configure that profile.');
      // A Chrome already in the pinned folder at or above the pin's major is kept, as a host Chrome is (the owner's engine
      // holds 156 over a pin of 148: a person's own apc setup never downgrades it). Below that, or none, the pin is fetched.
      if (!atOrAbovePinMajor(chrome.version, d.manifest.chrome.version)) {
        chromeStage = stageDirectory(d, chromeDestination); stages.push(chromeStage);
        needed.push({ role: 'chrome', asset, file: d.join(chromeStage, 'chrome.zip') });
      }
    }
    const previous = previousCamoufoxDir({ directory: d.paths.camoufoxDir, platform: d.platform, env: d.env,
      home: d.home ?? d.env?.HOME ?? os.homedir });
    if (previous !== null && !installedReceiptMatches(d)
      && installedReceiptMatches({ ...d, paths: { ...d.paths, camoufoxDir: previous } })) {
      d = adoptPreviousCamoufox(d, previous, messages);
    }
    let camStage, geoipStage;
    if (!installedReceiptMatches(d)) {
      if (d.manifest.geoip.route !== 'fetch-on-target') throw Error('GeoIP route requires a release manifest reviewed for that route.');
      camStage = stageDirectory(d, d.paths.camoufoxDir); stages.push(camStage);
      needed.push({ role: 'camoufox', asset: d.manifest.camoufox.assets[target], file: d.join(camStage, 'camoufox.zip') });
      if (d.manifest.ubo.enabled) needed.push({ role: 'ubo', asset: d.manifest.ubo.asset, file: d.join(camStage, 'ubo.zip') });
      needed.push({ role: 'geoip', asset: d.manifest.geoip.asset, file: d.join(camStage, 'geoip.mmdb') });
    } else if (d.manifest.geoip.route === 'fetch-on-target' && installedGeoip(d) === 'absent') {
      // H6: installed without GeoIP: this setup tries GeoIP again, alone.
      geoipStage = stageDirectory(d, d.paths.camoufoxDir); stages.push(geoipStage);
      needed.push({ role: 'geoip', asset: d.manifest.geoip.asset, file: d.join(geoipStage, 'geoip.mmdb') });
    }
    for (const item of needed) assertAsset(item.asset, item.role, d.manifest);
    if (needed.some(item => item.role !== 'geoip')) probeExtractor(d);
    // Verify EVERY asset before parsing, extracting or executing downloaded bytes.
    let geoip;
    for (const item of needed) {
      if (item.role === 'geoip') { geoip = await fetchGeoip(d, item.file, messages); continue; }
      const message = `Downloading ${item.role} (${item.asset.bytes} bytes).`;
      messages.push(message); d.log(message);
      await downloadAsset(d, item.asset, item.role, item.file);
    }
    let chromeTree;
    if (chromeStage) {
      chromeTree = d.join(chromeStage, 'extracted');
      await extract(d, d.join(chromeStage, 'chrome.zip'), chromeTree, chromeStage);
      const executable = resolvePinnedChromeExecutable({ root: chromeTree, platform: d.platform,
        arch: target.split('-')[1], exists: d.fs.existsSync.bind(d.fs) });
      // Its libraries first: without them it cannot say its version, and that is not a wrong version.
      chromeLibraries(d, executable);
      const version = chromeVersion(d, executable, { timeoutMs: 30_000 });
      if (version === null) throw Error('The downloaded Chrome did not start to say its version within 30 seconds. Run apc setup again; if it stays, start it by hand with --version to see why.');
      if (version !== d.manifest.chrome.version) throw Error(`Downloaded Chrome is version ${version}, not the release's ${d.manifest.chrome.version}.`);
      chrome = { executable, version, source: 'pinned' };
    }
    if (chrome) chromeLibraries(d, chrome.executable);
    let camTree;
    if (camStage) {
      camTree = d.join(camStage, 'extracted');
      await extract(d, d.join(camStage, 'camoufox.zip'), camTree, camStage);
      const staged = { ...d, paths: { ...d.paths, camoufoxDir: camTree } };
      if (d.manifest.ubo.enabled) {
        const addon = addonDirectory(staged);
        await removeWithRetry(d, addon);
        await extract(d, d.join(camStage, 'ubo.zip'), addon, camStage);
        if (addonVersion(staged) !== d.manifest.ubo.version) throw Error('Downloaded uBlock Origin version differs from the release pin.');
      }
      if (geoip !== 'absent') d.fs.copyFileSync(d.join(camStage, 'geoip.mmdb'), d.join(camTree, 'GeoLite2-City.mmdb'));
      const split = d.manifest.camoufox.version.indexOf('-');
      d.fs.writeFileSync(d.join(camTree, 'version.json'), JSON.stringify({ version: d.manifest.camoufox.version.slice(0, split), release: d.manifest.camoufox.version.slice(split + 1) }));
      // Last write in the staged tree. H3 must require this receipt as well as metadata.
      d.fs.writeFileSync(d.join(camTree, 'digest-receipt.json'), JSON.stringify({ ...makeDigestReceipt(d.manifest, target), binaries: criticalBinarySizes(staged),
        ...(geoip !== undefined ? { geoip } : {}) })); // H6: GeoIP as installed (the pin unless recorded otherwise)
    }
    d.signal.throwIfAborted();
    if (chromeTree) syncInstallTree(d, chromeTree);
    if (camTree) syncInstallTree(d, camTree);
    d.signal.throwIfAborted();
    const publication = { signal: d.signal, committed: false };
    if (chromeTree) {
      await replaceOwnedInstall(d, chromeTree, chromeDestination, publication);
      chrome.executable = resolvePinnedChromeExecutable({ root: d.paths.browserCacheDir, platform: d.platform,
        arch: target.split('-')[1], exists: d.fs.existsSync.bind(d.fs) });
    }
    if (camTree) await replaceOwnedInstall(d, camTree, d.paths.camoufoxDir, publication);
    if (geoipStage && geoip !== 'absent') {
      const message = await addGeoipToInstall(d, geoipStage, geoip, target);
      messages.push(message); d.log(message);
    }
    let createdSettings = false;
    if (!d.fs.existsSync(d.paths.settingsFile)) {
      class ExistingSettings extends Error {}
      try {
        updateApcSettings(current => {
          if (d.fs.existsSync(d.paths.settingsFile)) throw new ExistingSettings();
          createdSettings = true;
          return current; // New settings inherit the six-hour engine default.
        }, { filePath: d.paths.settingsFile });
      } catch (error) { if (!(error instanceof ExistingSettings)) throw error; }
    }
    const settings = loadEngineSettings({ filePath: d.paths.settingsFile });
    messages.push(`Idle timeout: ${settings.engine.idleTimeoutMs === null ? 'disabled' : settings.engine.idleTimeoutMs === 21_600_000 ? '6 hours (21600000 ms)' : settings.engine.idleTimeoutMs + ' ms'}.`);
    if (d.platform === 'win32' && d.arch === 'arm64') messages.push('Chrome for Testing win64 uses Windows emulation.');
    return { chrome, camoufox: camoufoxVersion(d), ubo: d.manifest.ubo.enabled ? addonVersion(d) : null, createdSettings, messages };
  } catch (error) {
    preserveStage = error.preserveStage;
    if (error.code === 'apc_settings_invalid' || error.code === 'apc_settings_busy') failure = error;
    else failure = setupError(error);
    throw failure;
  } finally {
    if (d) {
      // One retry allowance for the stages and the lock together (see "Bounds").
      const cleanupErrors = [], cleanupBudget = { remaining: WINDOWS_RETRY_BUDGET_MS };
      for (const stage of stages) {
        if (stage === preserveStage) continue;
        try { await removeWithRetry(d, stage, { budget: cleanupBudget }); }
        catch (error) { cleanupErrors.push(error); }
      }
      if (lockFd !== undefined) {
        try { await releaseOwnedLock(d, lock, lockFd, { budget: cleanupBudget }); }
        catch (error) { cleanupErrors.push(error); }
      }
      if (onSignal) for (const signal of signalNames) d.signals.removeListener(signal, onSignal);
      if (externalAbort) options.signal?.removeEventListener('abort', externalAbort);
      if (cleanupErrors.length) {
        if (failure) failure.cleanupErrors = cleanupErrors;
        else throw Object.assign(new AggregateError(cleanupErrors, 'Setup finished but temporary-file cleanup failed.'), { code: 'apc_setup_cleanup_failed' });
      }
    }
  }
}
