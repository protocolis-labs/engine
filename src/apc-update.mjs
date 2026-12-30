// Safe, person-started package update primitives. The desktop UI owns presentation; this module owns
// registry privacy, staging verification, session fences and the reversible final swap.
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import path from 'node:path';

export const UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000;
export const LATER_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000;
export const UPDATE_BUTTON_PLATFORMS = Object.freeze(['linux']);
export const UPDATE_BUTTON_UNTESTED = 'update_button_untested_here';
export const PACKAGE_NAME = '@protocolis/engine';

function versionParts(value) {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/u.exec(String(value ?? '').trim());
  if (!match) return null;
  const prerelease = match[4] ? match[4].split('.') : [];
  if (prerelease.some(part => /^0\d+$/u.test(part))) return null;
  return [match[1], match[2], match[3], prerelease];
}
function compareNumericText(left, right) {
  const a = left.replace(/^0+(?=\d)/u, ''), b = right.replace(/^0+(?=\d)/u, '');
  if (a.length !== b.length) return a.length > b.length ? 1 : -1;
  return a === b ? 0 : a > b ? 1 : -1;
}
export function compareVersions(a, b) {
  const left = versionParts(a), right = versionParts(b);
  if (!left || !right) return null;
  for (let i = 0; i < 3; i++) { const comparison = compareNumericText(left[i], right[i]); if (comparison) return comparison; }
  const lp = left[3], rp = right[3];
  if (!lp.length && !rp.length) return 0;
  if (!lp.length) return 1;
  if (!rp.length) return -1;
  for (let i = 0; i < Math.max(lp.length, rp.length); i++) {
    if (i >= lp.length) return -1;
    if (i >= rp.length) return 1;
    const l = lp[i], r = rp[i], ln = /^\d+$/u.test(l), rn = /^\d+$/u.test(r);
    if (ln && rn) { const comparison = compareNumericText(l, r); if (comparison) return comparison; }
    else if (ln !== rn) return ln ? -1 : 1;
    else if (l !== r) return l > r ? 1 : -1;
  }
  return 0;
}

export function releaseNotesUrl(version) {
  return `https://github.com/protocolis-labs/engine/releases/tag/v${encodeURIComponent(version)}`;
}

export async function checkForUpdate({ currentVersion, registryUrl = 'https://registry.npmjs.org/@protocolis%2Fengine', fetchImpl = globalThis.fetch,
  now = Date.now(), lastCheckedAt = 0, enabled = true, hosted = false, laterVersion = null, timeoutMs = 10_000 } = {}) {
  if (!enabled) return { status: 'disabled', checkedAt: lastCheckedAt };
  if (hosted) return { status: 'hosted', checkedAt: lastCheckedAt };
  if (Number.isFinite(lastCheckedAt) && now - lastCheckedAt < UPDATE_INTERVAL_MS) return { status: 'not-due', checkedAt: lastCheckedAt };
  if (typeof fetchImpl !== 'function') return { status: 'offline', checkedAt: now };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs); timer.unref?.();
  try {
    const response = await fetchImpl(registryUrl, { headers: { accept: 'application/vnd.npm.install-v1+json' }, signal: controller.signal });
    if (!response?.ok) return { status: 'offline', checkedAt: now };
    const body = await response.json();
    const latest = body?.['dist-tags']?.latest;
    if (!versionParts(latest) || compareVersions(latest, currentVersion) === null) return { status: 'offline', checkedAt: now };
    const found = compareVersions(latest, currentVersion) > 0;
    return { status: found ? (laterVersion === latest ? 'later' : 'found') : 'current', checkedAt: now,
      ...(found ? { version: latest, releaseNotes: releaseNotesUrl(latest) } : {}) };
  } catch { return { status: 'offline', checkedAt: now }; }
  finally { clearTimeout(timer); }
}

export function openSessions(sessions = []) {
  return (Array.isArray(sessions) ? sessions : []).filter(session => session?.open === true || session?.running === true || session?.closed !== true);
}
export function assertUpdateSafe({ sessions = [] } = {}) {
  const open = openSessions(sessions);
  if (open.length) throw Object.assign(new Error('close named sessions before restarting to apply the update'), { code: 'sessions_open', sessions: open.map(row => row.name ?? row.id ?? 'unnamed') });
  return true;
}

function runCommand(command, args, { cwd, onProgress = () => {}, exec = execFile } = {}) {
  return new Promise((resolve, reject) => {
    const child = exec(command, args, { cwd, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }, (error, stdout = '', stderr = '') => {
      if (error) { error.stdout = stdout; error.stderr = stderr; reject(error); return; }
      resolve({ stdout, stderr });
    });
    child.stdout?.on('data', chunk => onProgress(String(chunk)));
    child.stderr?.on('data', chunk => onProgress(String(chunk)));
  });
}

export function globalPackageDir(prefix, packageName = PACKAGE_NAME, platform = process.platform) {
  const suffix = path.join('node_modules', ...packageName.split('/'));
  const candidates = platform === 'win32'
    ? [path.join(prefix, suffix)]
    : [path.join(prefix, 'lib', suffix), path.join(prefix, suffix)];
  return candidates.find(existsSync) ?? candidates[0];
}

export async function stageUpdate({ version, stagingDir, npm = 'npm', npmCli = null, nodePath = process.execPath, registry, onProgress, run = runCommand, packageName = PACKAGE_NAME, platform = process.platform } = {}) {
  if (!versionParts(version)) throw new Error('invalid update version');
  mkdirSync(stagingDir, { recursive: true });
  const args = ['install', '-g', '--prefix', stagingDir, '--package-lock=false', '--allow-scripts=@protocolis/engine', `${packageName}@${version}`];
  if (registry) args.push('--registry', registry);
  const cli = npmCli ?? (platform === 'win32' && npm === 'npm' ? path.join(path.dirname(nodePath), 'node_modules', 'npm', 'bin', 'npm-cli.js') : null);
  const command = cli ? nodePath : npm;
  const commandArgs = cli ? [cli, ...args] : args;
  await run(command, commandArgs, { onProgress });
  const packageDir = globalPackageDir(stagingDir, packageName, platform);
  const packageFile = path.join(packageDir, 'package.json');
  if (!existsSync(packageFile)) throw Object.assign(new Error('staged package is missing'), { code: 'staged_missing' });
  const installed = JSON.parse(readFileSync(packageFile, 'utf8')).version;
  if (installed !== version) throw Object.assign(new Error('staged package version does not match the requested version'), { code: 'staged_version_mismatch' });
  onProgress?.(`staged ${packageName}@${version}\n`);
  return { stagingDir, version, packageDir, packageFile };
}

export function verifyStagedInstall({ stagingDir, version, required = [], read = file => readFileSync(file, 'utf8'), platform = process.platform } = {}) {
  const packageFile = path.join(globalPackageDir(stagingDir, PACKAGE_NAME, platform), 'package.json');
  const installed = JSON.parse(read(packageFile)).version;
  if (installed !== version) throw Object.assign(new Error('staged version verification failed'), { code: 'staged_version_mismatch' });
  const missing = required.filter(file => !existsSync(path.join(stagingDir, file)));
  if (missing.length) throw Object.assign(new Error(`staged install is missing: ${missing.join(', ')}`), { code: 'staged_required_missing', missing });
  return { ok: true, version, packageFile };
}

export function swapStagedInstall({ liveDir, stagingDir, backupDir, sessions = [], rename = renameSync, remove = rmSync } = {}) {
  assertUpdateSafe({ sessions });
  let movedOld = false;
  try {
    remove(backupDir, { recursive: true, force: true });
    rename(liveDir, backupDir); movedOld = true;
    rename(stagingDir, liveDir);
    return { ok: true, backupDir, rollback: () => rollbackSwap({ liveDir, backupDir, rename, remove }) };
  } catch (error) {
    if (movedOld) { try { rename(backupDir, liveDir); } catch {} }
    throw Object.assign(error, { code: error.code ?? 'swap_failed', rolledBack: movedOld });
  }
}

export function rollbackSwap({ liveDir, backupDir, failedDir = `${liveDir}.failed`, rename = renameSync, remove = rmSync } = {}) {
  try { remove(failedDir, { recursive: true, force: true }); } catch {}
  rename(liveDir, failedDir);
  rename(backupDir, liveDir);
  return { ok: true, liveDir, failedDir };
}

export function discardBackup(backupDir, remove = rmSync) {
  remove(backupDir, { recursive: true, force: true });
  return { ok: true };
}
