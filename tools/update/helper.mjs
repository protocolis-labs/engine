#!/usr/bin/env node
// U1 update helper. This file is copied outside the package before it runs.
// It owns only the final, reversible package-directory swap; it never reads a vault.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const JOURNAL_SCHEMA = 'protocolis-update-journal.v1';
const WAIT_MS = 30_000;
const START_WAIT_MS = 60_000;
const START_WRAPPER_GRACE_MS = 15_000;
const START_STABLE_MS = 1_500;
const POLL_MS = 100;
const RETRYABLE_RENAME_CODES = new Set(['EACCES', 'EBUSY', 'EPERM']);

function fail(message, code = 1) { const error = new Error(message); error.code = code; throw error; }
function processStartToken(pid) {
  try {
    const text = readFileSync(`/proc/${pid}/stat`, 'utf8'), rest = text.slice(text.lastIndexOf(')') + 2).trim().split(/\s+/u);
    return rest[19] ?? null;
  } catch { return null; }
}
function readInput(file) {
  const input = JSON.parse(readFileSync(file, 'utf8'));
  for (const key of ['livePackage', 'stagedPackage', 'backupPackage', 'version', 'node', 'startCommand', 'pid']) {
    if (input[key] === undefined || input[key] === null) fail(`update helper input is missing ${key}`, 'input_invalid');
  }
  if (!path.isAbsolute(input.livePackage) || !path.isAbsolute(input.stagedPackage) || !path.isAbsolute(input.backupPackage)) fail('update helper package paths must be absolute', 'input_invalid');
  if (input.stagingDir !== undefined && input.stagingDir !== '' && (!path.isAbsolute(input.stagingDir) || !exists(input.stagingDir))) fail('update helper staging path is invalid', 'input_invalid');
  return input;
}
function journalPath(input) { return `${input.livePackage}.update-journal.json`; }
function startRecordPath(input) { return path.join(typeof input.stateDir === 'string' && input.stateDir ? input.stateDir : path.dirname(input.livePackage), 'start.json'); }
function writeStartRecord(input, value) {
  try {
    const file = startRecordPath(input), prior = readJournal(file), record = { schema: 'protocolis-update-start.v1', ...value, at: Date.now() };
    writeJournal(file, { ...record, attempts: [...(Array.isArray(prior?.attempts) ? prior.attempts : []), record].slice(-12) });
  } catch {}
}
function writeJournal(file, value) {
  const tmp = `${file}.tmp-${process.pid}`;
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(tmp, `${JSON.stringify(value)}\n`, { mode: 0o600 });
  renameSync(tmp, file);
}
function readJournal(file) { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } }
function remove(file) { try { rmSync(file, { recursive: true, force: true }); } catch {} }
function exists(file) { try { return existsSync(file); } catch { return false; } }
function pathHasNoLinks(value) {
  const absolute = path.resolve(value), parsed = path.parse(absolute); let cursor = parsed.root;
  for (const part of absolute.slice(parsed.root.length).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    try { if (lstatSync(cursor).isSymbolicLink()) return false; } catch (error) { if (error?.code !== 'ENOENT') return false; }
  }
  return true;
}
function safeRemoveStagingParent(input) {
  if (typeof input.stateDir !== 'string' || !input.stateDir || typeof input.stagingDir !== 'string' || !input.stagingDir) return false;
  let state, staging;
  try { state = realpathSync(input.stateDir); staging = realpathSync(path.dirname(input.stagingDir)); } catch { return false; }
  const target = path.join(staging, path.basename(input.stagingDir));
  if (staging !== path.join(state, 'staging') || target === staging || !pathHasNoLinks(staging) || !pathHasNoLinks(target)) return false;
  remove(target); remove(staging); return true;
}
function commandOf(value) {
  if (Array.isArray(value) && value.length) return { command: value[0], args: value.slice(1) };
  if (value && typeof value === 'object' && typeof value.command === 'string') return { command: value.command, args: Array.isArray(value.args) ? value.args : [] };
  fail('startCommand must be [command,...args] or {command,args}', 'input_invalid');
}
function waitForPid(pid, timeoutMs = WAIT_MS) {
  if (!Number.isInteger(pid) || pid <= 0) return;
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    try { process.kill(pid, 0); } catch (error) { if (error.code === 'ESRCH') return; }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, POLL_MS);
  }
  fail(`process ${pid} did not exit before the update`, 'process_running');
}
function verify(input, packageDir = input.livePackage) {
  const entry = path.join(packageDir, 'src', 'apc.mjs');
  if (!exists(entry)) fail('new package has no apc entry point', 'new_package_invalid');
  const result = execFileSync(input.node, [entry, '--version'], {
    cwd: packageDir,
    env: { ...process.env },
    encoding: 'utf8', timeout: 30_000,
  }).trim();
  if (result !== String(input.version) && result !== `apc ${input.version}`) fail(`new package reported the wrong version: ${result}`, 'new_package_invalid');
  return result;
}
function processAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}
function stopProcess(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return;
  try { process.kill(-pid, 'SIGKILL'); } catch { try { process.kill(pid, 'SIGKILL'); } catch {} }
}
function packageVersion(packageDir) {
  try { return JSON.parse(readFileSync(path.join(packageDir, 'package.json'), 'utf8')).version ?? null; } catch { return null; }
}
async function restartOld(input) {
  if (processAlive(Number(input.pid))) return;
  await start(input, { expectedVersion: packageVersion(input.livePackage), requireReady: false, role: 'rollback' }).catch(rollbackError => {
    writeStartRecord(input, { role: 'rollback', phase: 'spawn-failed', error: String(rollbackError?.message ?? rollbackError) });
  });
}
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
async function renameWithRetry(from, to, timeoutMs = WAIT_MS) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    try { renameSync(from, to); return; }
    catch (error) {
      if (!RETRYABLE_RENAME_CODES.has(error?.code) || Date.now() >= until) throw error;
      await sleep(POLL_MS);
    }
  }
}
async function removeWithRetry(file, timeoutMs = WAIT_MS) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    try { rmSync(file, { recursive: true, force: true }); return; }
    catch (error) {
      if (!RETRYABLE_RENAME_CODES.has(error?.code) || Date.now() >= until) throw error;
      await sleep(POLL_MS);
    }
  }
}
function writeProgressError(input, error) {
  if (typeof input.stateDir !== 'string' || !input.stateDir) return;
  try { writeJournal(path.join(input.stateDir, 'progress.json'), { phase: 'error', line: '', done: true, error: String(error?.message ?? error), version: String(input.version), at: Date.now() }); } catch {}
}
async function start(input, { expectedVersion = input.version, requireReady = true, role = 'new' } = {}) {
  const command = commandOf(input.startCommand);
  const stateRoot = typeof input.stateDir === 'string' && input.stateDir ? input.stateDir : path.dirname(input.livePackage);
  const readyFile = path.join(stateRoot, `start-${process.pid}.json`), logFile = path.join(stateRoot, `start-${process.pid}.log`);
  remove(readyFile);
  let child;
  try {
    mkdirSync(stateRoot, { recursive: true });
    const log = openSync(logFile, 'a');
    child = spawn(command.command, command.args, {
      detached: true, stdio: ['ignore', log, log], windowsHide: true, cwd: os.homedir(),
      env: { ...process.env, PROTOCOLIS_UPDATE_READY_FILE: readyFile, PROTOCOLIS_UPDATE_EXPECTED_VERSION: String(expectedVersion ?? '') }
    });
    await new Promise((resolve, reject) => { child.once('error', reject); child.once('spawn', resolve); });
  } catch (error) {
    writeStartRecord(input, { role, phase: 'spawn-failed', error: String(error?.message ?? error) });
    throw error;
  }
  child.unref();
  writeStartRecord(input, { role, phase: 'spawned', pid: child.pid, readyFile, logFile, expectedVersion });
  if (!requireReady) return { pid: child.pid, readyFile, verified: false };
  const until = Date.now() + START_WAIT_MS;
  let ready = null, wrapperExitedAt = null;
  while (Date.now() < until) {
    ready = readJournal(readyFile);
    if (ready?.ready === true) break;
    // `apc desktop` is a Node wrapper that can exit after spawning the
    // detached native app. The native app's own ready signal, not the wrapper
    // PID, is the liveness authority. Give the detached child a bounded grace
    // after the wrapper exits, then fail instead of waiting the full minute.
    if (child.exitCode !== null) { wrapperExitedAt ??= Date.now(); if (Date.now() - wrapperExitedAt > START_WRAPPER_GRACE_MS) break; }
    await sleep(POLL_MS);
  }
  const readyPid = Number(ready?.pid) || child.pid;
  const versionMatches = typeof ready?.version === 'string' && ready.version !== '' && ready.version === String(expectedVersion);
  if (!ready?.ready || !versionMatches || !processAlive(readyPid)) {
    const reason = !ready?.ready ? 'the new desktop did not report that its window was ready' : !versionMatches ? `the new desktop reported version ${ready.version}, expected ${expectedVersion}` : 'the new desktop exited before its ready signal';
    writeStartRecord(input, { role, phase: 'failed', pid: child.pid, nativePid: readyPid, readyFile, expectedVersion, reason });
    stopProcess(child.pid); stopProcess(readyPid); remove(readyFile);
    fail(reason, 'new_app_not_ready');
  }
  await sleep(START_STABLE_MS);
  if (!processAlive(readyPid)) {
    const reason = 'the new desktop exited immediately after its ready signal';
    writeStartRecord(input, { role, phase: 'failed', pid: child.pid, nativePid: readyPid, readyFile, expectedVersion, reason });
    remove(readyFile); fail(reason, 'new_app_not_ready');
  }
  writeStartRecord(input, { role, phase: 'ready', pid: child.pid, nativePid: readyPid, readyFile, expectedVersion, verified: true });
  remove(readyFile);
  return { pid: child.pid, readyFile, verified: true };
}
async function restoreBackup(input, journalFile) {
  if (!exists(input.backupPackage)) { await removeWithRetry(input.stagedPackage); await removeWithRetry(journalFile); return false; }
  const aside = `${input.livePackage}.unverified-${process.pid}`;
  if (exists(input.livePackage)) await renameWithRetry(input.livePackage, aside);
  await renameWithRetry(input.backupPackage, input.livePackage);
  await removeWithRetry(aside); await removeWithRetry(input.stagedPackage); await removeWithRetry(journalFile);
  return true;
}
async function recover(input, journalFile, journal) {
  if (!journal || journal.schema !== JOURNAL_SCHEMA) return null;
  if (journal.phase === 'verified') { remove(input.backupPackage); remove(journalFile); return 'verified'; }
  await restoreBackup(input, journalFile);
  return 'repaired';
}
export async function runUpdate(input) {
  const journalFile = journalPath(input);
  const prior = readJournal(journalFile);
  const recovery = await recover(input, journalFile, prior);
  if (recovery) return { ok: true, recovered: recovery === 'verified', journal: journalFile };
  try {
    waitForPid(Number(input.pid));
    if (!exists(input.stagedPackage)) fail('staged package does not exist', 'staged_missing');
    // Prove the staged package before moving the working program at all.
    verify(input, input.stagedPackage);
  } catch (error) {
    writeProgressError(input, error);
    await restartOld(input);
    throw error;
  }
  const journal = { schema: JOURNAL_SCHEMA, livePackage: input.livePackage, stagedPackage: input.stagedPackage, backupPackage: input.backupPackage, version: input.version, node: input.node, startCommand: input.startCommand, pid: input.pid, helperPid: process.pid, helperStartToken: processStartToken(process.pid), helperStartedAt: Date.now(), phase: 'prepared', at: Date.now() };
  writeJournal(journalFile, journal);
  let oldMoved = false;
  let rollbackStarted = false;
  try {
    try { process.chdir(os.homedir()); } catch {}
    await removeWithRetry(input.backupPackage);
    mkdirSync(path.dirname(input.backupPackage), { recursive: true });
    await renameWithRetry(input.livePackage, input.backupPackage); oldMoved = true;
    writeJournal(journalFile, { ...journal, phase: 'old_moved', at: Date.now() });
    if (Number.isFinite(input.pauseAfterOldRenameMs) && input.pauseAfterOldRenameMs > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, input.pauseAfterOldRenameMs);
    await renameWithRetry(input.stagedPackage, input.livePackage);
    const newLive = { ...journal, phase: 'new_live', helperHeartbeatAt: Date.now(), at: Date.now() };
    writeJournal(journalFile, newLive);
    const heartbeat = setInterval(() => {
      try { writeJournal(journalFile, { ...newLive, helperHeartbeatAt: Date.now(), at: Date.now() }); } catch {}
    }, 1_000);
    heartbeat.unref();
    try {
      const version = verify(input);
      try {
        await start(input, { expectedVersion: input.version, role: 'new' });
      } catch (error) {
        // Never delete the only known-good package after a spawned app fails its
        // own readiness/stability check. Restore it and leave it running while
        // the helper reports the failed update to its caller.
        await restoreBackup(input, journalFile);
        await restartOld(input);
        rollbackStarted = true;
        throw error;
      }
      writeJournal(journalFile, { ...journal, phase: 'verified', at: Date.now() });
      remove(input.backupPackage); remove(journalFile);
      safeRemoveStagingParent(input);
      return { ok: true, recovered: false, version };
    } finally { clearInterval(heartbeat); }
  } catch (error) {
    try {
      if (oldMoved) await restoreBackup(input, journalFile);
      else { await removeWithRetry(input.stagedPackage); await removeWithRetry(journalFile); }
      if (!rollbackStarted) await restartOld(input);
    } catch {}
    writeProgressError(input, error);
    throw error;
  }
}
const directInvocation = process.argv[1] && (() => {
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; }
})();
if (directInvocation) {
  try { const result = await runUpdate(readInput(process.argv[2])); process.stdout.write(`${JSON.stringify(result)}\n`); }
  catch (error) { process.stderr.write(`update helper: ${error.message}\n`); process.exitCode = 1; }
}
