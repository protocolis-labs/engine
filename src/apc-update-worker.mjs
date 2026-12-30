#!/usr/bin/env node
// Node-only update worker. It is copied into the state-owned worker folder before execution.
import { execFile } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { checkForUpdate, compareVersions, stageUpdate, UPDATE_BUTTON_PLATFORMS, UPDATE_BUTTON_UNTESTED } from './apc-update.mjs';
import { runningBrowserSessions } from './apc-browser-session-status.mjs';

const DAY = 24 * 60 * 60 * 1000;
const STALE_PROGRESS_MS = 60 * 1000;
const atomic = (file, value) => { mkdirSync(path.dirname(file), { recursive: true }); const tmp = `${file}.tmp-${process.pid}`; writeFileSync(tmp, `${JSON.stringify(value)}\n`, { mode: 0o600 }); renameSync(tmp, file); };
const readJson = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
const stateFile = (dir, name) => path.join(dir, name);
function npmCli() {
  const node = path.dirname(process.execPath);
  const candidates = process.platform === 'win32'
    ? [path.join(node, 'node_modules', 'npm', 'bin', 'npm-cli.js')]
    : [path.join(node, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'), path.join(node, 'node_modules', 'npm', 'bin', 'npm-cli.js')];
  for (const candidate of candidates) { try { if (statSync(candidate).isFile()) return candidate; } catch {} }
  return null;
}
function writeProgress(stateDir, value, startedAt = null) {
  const file = stateFile(stateDir, 'progress.json');
  const prior = readJson(file);
  const version = value.version ?? prior?.version;
  const started = Number.isFinite(Number(startedAt)) ? Number(startedAt) : Number.isFinite(Number(prior?.startedAt)) ? Number(prior.startedAt) : Date.now();
  const progress = { ...value, pid: process.pid, startedAt: started, at: Date.now() };
  if (typeof version === 'string') progress.version = version;
  atomic(file, progress);
}
function staleDownload(progress, now) {
  const at = Number(progress?.at);
  return progress?.phase === 'downloading' && (!Number.isFinite(at) || now - at > STALE_PROGRESS_MS);
}
const arg = (args, flag, fallback = null) => { const at = args.indexOf(flag); return at >= 0 ? args[at + 1] ?? fallback : fallback; };
function pathHasNoLinks(value) {
  const absolute = path.resolve(value), parsed = path.parse(absolute); let cursor = parsed.root;
  for (const part of absolute.slice(parsed.root.length).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    try { if (lstatSync(cursor).isSymbolicLink()) return false; } catch (error) { if (error?.code !== 'ENOENT') return false; }
  }
  return true;
}
export function safeRemoveStagingParent(stateDir, stagingDir) {
  if (typeof stateDir !== 'string' || typeof stagingDir !== 'string' || !stateDir || !stagingDir) return false;
  let state, staging;
  try { state = realpathSync(stateDir); staging = realpathSync(path.dirname(stagingDir)); } catch { return false; }
  const target = path.join(staging, path.basename(stagingDir));
  if (staging !== path.join(state, 'staging') || target === staging || !pathHasNoLinks(staging) || !pathHasNoLinks(target)) return false;
  rmSync(target, { recursive: true, force: true });
  rmSync(staging, { recursive: true, force: true });
  return true;
}

export async function updateCheck({ stateDir, current, registryUrl, enabled = true, hosted = false, fetchImpl, now = Date.now() } = {}) {
  if (!UPDATE_BUTTON_PLATFORMS.includes(process.platform)) {
    const status = { current, latest: current, eligible: false, reason: UPDATE_BUTTON_UNTESTED, releaseNotes: null, checkedAt: now, attemptedAt: now };
    atomic(stateFile(stateDir, 'status.json'), status);
    return status;
  }
  const rawPrior = readJson(stateFile(stateDir, 'status.json'));
  const prior = rawPrior?.current === current ? rawPrior : null;
  let oldProgress = readJson(stateFile(stateDir, 'progress.json'));
  if (staleDownload(oldProgress, now)) {
    try { safeRemoveStagingParent(stateDir, oldProgress.stagingDir); } catch {}
    try { rmSync(stateFile(stateDir, 'progress.json'), { force: true }); } catch {}
    oldProgress = null;
  }
  const progressRelation = oldProgress?.version ? compareVersions(oldProgress.version, current) : null;
  if (oldProgress?.version && (progressRelation === null || progressRelation <= 0)) { try { safeRemoveStagingParent(stateDir, oldProgress.stagingDir); } catch {} try { rmSync(stateFile(stateDir, 'progress.json'), { force: true }); } catch {} }
  const deferred = prior?.reason === 'later' && Number.isFinite(prior.laterUntil) && now < prior.laterUntil ? prior.latest : null;
  const metadataUrl = typeof registryUrl === 'string' && registryUrl !== '' && !/@protocolis%2fengine(?:$|\/)/iu.test(registryUrl)
    ? `${registryUrl.replace(/\/$/u, '')}/@protocolis%2Fengine` : registryUrl;
  const result = await checkForUpdate({ currentVersion: current, registryUrl: metadataUrl, enabled, hosted, fetchImpl, now, lastCheckedAt: prior?.checkedAt ?? 0, laterVersion: deferred });
  const keepAnswer = result.status === 'not-due' || result.status === 'offline';
  const answer = keepAnswer && prior && ['found', 'later'].includes(prior.reason) ? prior : null;
  const latest = answer?.latest ?? result.version ?? prior?.latest ?? current;
  const status = { current, latest, eligible: answer ? answer.reason !== 'later' : result.status === 'found', reason: answer?.reason ?? result.status, releaseNotes: answer?.releaseNotes ?? result.releaseNotes ?? prior?.releaseNotes ?? null, checkedAt: result.checkedAt ?? prior?.checkedAt ?? now, attemptedAt: now,
    ...(answer?.reason === 'later' || result.status === 'later' ? { laterUntil: answer?.laterUntil ?? prior?.laterUntil } : {}) };
  atomic(stateFile(stateDir, 'status.json'), status);
  return status;
}

function workerRun({ stateDir, onProgress, onHeartbeat }) {
  return (command, args, options) => new Promise((resolve, reject) => {
    let settled = false, cancelRequested = false;
    const stop = () => {
      try { if (process.platform !== 'win32' && child.pid) process.kill(-child.pid, 'SIGKILL'); } catch {}
      try { child.kill('SIGKILL'); } catch {}
    };
    const finish = (error, value) => {
      if (settled) return;
      settled = true; clearInterval(timer); clearInterval(heartbeat);
      if (error) { error.stdout = value?.stdout ?? ''; error.stderr = value?.stderr ?? ''; reject(error); }
      else resolve(value);
    };
    const child = execFile(command, args, { windowsHide: true, detached: process.platform !== 'win32', maxBuffer: 16 * 1024 * 1024 }, (error, stdout = '', stderr = '') => {
      if (error) finish(cancelRequested ? Object.assign(new Error('update canceled'), { code: 'canceled' }) : error, { stdout, stderr });
      else finish(null, { stdout, stderr });
    });
    const timer = setInterval(() => {
      if (!settled && existsSync(stateFile(stateDir, 'cancel'))) { cancelRequested = true; stop(); }
    }, 100).unref();
    const heartbeat = setInterval(() => {
      if (!settled) onHeartbeat?.();
    }, 5_000).unref();
    child.on('exit', (code, signal) => {
      if (!settled && (cancelRequested || code !== 0)) {
        if (cancelRequested) finish(Object.assign(new Error('update canceled'), { code: 'canceled' }), {});
        else finish(Object.assign(new Error(`npm exited ${signal || code}`), { code: 'npm_exit' }), {});
      }
    });
    child.stdout?.on('data', chunk => onProgress(String(chunk)));
    child.stderr?.on('data', chunk => onProgress(String(chunk)));
  });
}

function checkedStagingDir(stateDir, version) {
  if (typeof stateDir !== 'string' || !stateDir || typeof version !== 'string' || compareVersions(version, version) === null) throw Object.assign(new Error('invalid update version'), { code: 'invalid_version' });
  mkdirSync(path.join(stateDir, 'staging'), { recursive: true });
  let state, staging;
  try { state = realpathSync(stateDir); staging = realpathSync(path.join(state, 'staging')); } catch { throw Object.assign(new Error('invalid update staging path'), { code: 'invalid_staging_path' }); }
  const target = path.join(staging, version);
  if (staging !== path.join(state, 'staging') || !pathHasNoLinks(staging) || !pathHasNoLinks(target) || path.dirname(target) !== staging) throw Object.assign(new Error('invalid update staging path'), { code: 'invalid_staging_path' });
  return target;
}
export async function updateStage({ stateDir, version, registryUrl, npm = 'npm', nodePath = process.execPath, run = null } = {}) {
  if (!UPDATE_BUTTON_PLATFORMS.includes(process.platform)) throw Object.assign(new Error(UPDATE_BUTTON_UNTESTED), { code: UPDATE_BUTTON_UNTESTED });
  const platform = process.platform;
  const stagingDir = checkedStagingDir(stateDir, version);
  const startedAt = Date.now();
  rmSync(stagingDir, { recursive: true, force: true });
  writeProgress(stateDir, { phase: 'downloading', line: '', done: false, error: null, version }, startedAt);
  const onProgress = line => writeProgress(stateDir, { phase: 'downloading', line: line.slice(-2000), done: false, error: null, version }, startedAt);
  const onHeartbeat = () => writeProgress(stateDir, { phase: 'downloading', done: false, error: null, version }, startedAt);
  try {
    const cli = npmCli();
    if (cli === null && platform === 'win32') throw Object.assign(new Error('npm was not found beside this Node'), { code: 'npm_missing' });
    const result = await stageUpdate({ version, stagingDir, registry: registryUrl, npm: cli ? nodePath : npm, npmCli: cli, platform, nodePath, run: run ?? workerRun({ stateDir, onProgress, onHeartbeat }), onProgress });
    writeProgress(stateDir, { phase: 'ready', line: `staged ${version}`, done: true, error: null, stagingDir: result.stagingDir, packageDir: result.packageDir, version }, startedAt);
    return result;
  } catch (error) {
    safeRemoveStagingParent(stateDir, stagingDir);
    writeProgress(stateDir, { phase: error.code === 'canceled' ? 'canceled' : 'error', line: '', done: true, error: error.message, version }, startedAt);
    if (error.code === 'canceled') return { canceled: true };
    throw error;
  } finally { try { rmSync(stateFile(stateDir, 'cancel'), { force: true }); } catch {} }
}

export function updateReady({ stateDir, sessions = null } = {}) {
  const source = sessions ?? readJson(stateFile(stateDir, 'sessions.json')) ?? [];
  const open = (Array.isArray(source) ? source : []).filter(row => row?.open === true || row?.running === true || row?.closed !== true).map(row => row.name ?? row.id ?? 'unnamed');
  const result = { sessions: open, ready: open.length === 0 };
  atomic(stateFile(stateDir, 'ready.json'), result);
  return result;
}
export async function updateReadyLive({ stateDir, env = process.env } = {}) {
  const discovered = await runningBrowserSessions({ env, includeUnresponsive: true });
  return updateReady({ stateDir, sessions: discovered.filter(row => row?.state !== 'stopped').map(row => ({ name: row.label, open: true })) });
}

const directInvocation = process.argv[1] && (() => {
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; }
})();
if (directInvocation) {
  const args = process.argv.slice(2), command = args[0], stateDir = arg(args, '--state', path.join(process.cwd(), 'update-worker'));
  try {
    if (command === 'check') console.log(JSON.stringify(await updateCheck({ stateDir, current: arg(args, '--current'), registryUrl: arg(args, '--registry') }))); 
    else if (command === 'stage') console.log(JSON.stringify(await updateStage({ stateDir, version: args[1], registryUrl: arg(args, '--registry') }))); 
    else if (command === 'ready') console.log(JSON.stringify(await updateReadyLive({ stateDir })));
    else throw new Error('usage: update-worker check|stage VERSION|ready --state DIR');
  } catch (error) { console.error(`update-worker: ${error.message}`); process.exitCode = 1; }
  finally { try { rmSync(stateFile(stateDir, 'check-started'), { force: true }); } catch {} }
}
