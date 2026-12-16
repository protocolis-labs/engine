import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, readlinkSync, unlinkSync } from 'node:fs';
import { hostname } from 'node:os';
import path from 'node:path';

const processOptions = { encoding: 'utf8', timeout: 1000, maxBuffer: 8 * 1024 * 1024,
  stdio: ['ignore', 'pipe', 'pipe'] };

// macOS ps substitutes [comm] when argv cannot be obtained. Such output
// identifies a process, but cannot establish which profile it holds.
const unavailableCommand = command => !command.trim() || /^\s*\[.*\](?: \(.*\))?\s*$/u.test(command);

function holdsProfile(command, profile, platform) {
  if (platform === 'linux') {
    const args = command.split('\0');
    return args.some((arg, index) => arg === `--user-data-dir=${profile}`
      || (arg === '--user-data-dir' && args[index + 1] === profile));
  }
  // ps renders argv as text, including unquoted spaces in profile paths. Match
  // the whole profile with argument boundaries; an ambiguous match stays held.
  const escaped = profile.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return new RegExp(`(?:^|\\s)["']?--user-data-dir(?:=|\\s+)["']?${escaped}(?:["']?(?:\\s|$))`, 'u').test(command);
}

export function browserProfileProcessStatus(pid, profile, {
  platform = process.platform, readFile = readFileSync, run = execFileSync, kill = process.kill,
} = {}) {
  let command;
  try {
    if (platform === 'linux') command = readFile(`/proc/${pid}/cmdline`, 'utf8');
    else if (platform === 'darwin') command = run('ps', ['-ww', '-p', String(pid), '-o', 'command='], processOptions).trimEnd();
    else return 'unknown';
  } catch {
    // A failed read is not proof of death. Only ESRCH establishes absence.
    try { kill(pid, 0); } catch (error) { if (error?.code === 'ESRCH') return 'absent'; }
    return 'unknown';
  }
  if (typeof command !== 'string' || (platform !== 'linux' && unavailableCommand(command))) return 'unknown';
  return holdsProfile(command, profile, platform) ? 'holder' : 'other';
}

const unknown = profile => Object.assign(new Error(`Cannot determine whether the browser profile lock belongs to a live browser: ${profile}. The lock was preserved.`),
  { code: 'browser_profile_lock_unverified', exitCode: 5 });
const held = (profile, pid) => Object.assign(new Error(`Browser profile is held by a live process on this host (pid ${pid}, --user-data-dir=${profile}). Stop that process before clearing the lock or starting this session.`),
  { code: 'browser_profile_locked', exitCode: 5 });

function readLock(profile, readlink) {
  let target;
  try { target = readlink(path.join(profile, 'SingletonLock')); }
  catch (error) { if (error?.code === 'ENOENT') return null; throw unknown(profile); }
  const match = /^(.+)-(\d+)$/u.exec(target);
  const pid = Number(match?.[2]);
  if (!match || !Number.isSafeInteger(pid) || pid < 1 || pid > 2147483647) throw unknown(profile);
  return { target, host: match[1], pid };
}

// The compositor needs the browser for this session's profile, including after a relaunch.
export function localBrowserProfilePid(profile) {
  const claim = readLock(profile, readlinkSync);
  if (!claim || claim.host !== hostname() || process.platform !== 'linux') return null;
  try {
    const command = readFileSync(`/proc/${claim.pid}/cmdline`, 'utf8');
    if (holdsProfile(command, profile, 'linux')) return claim.pid;
    // Chrome can rewrite argv as one title beginning with its executable,
    // followed by switches and a final about:blank. Match a whole switch.
    const parts = command.split('\0').filter(Boolean);
    const exe = readlinkSync(`/proc/${claim.pid}/exe`);
    if (parts.length !== 1 || !parts[0].startsWith(`${exe} --`)) return null;
    const switches = parts[0].replace(/ about:blank$/u, '').split(' --').slice(1);
    return switches.includes(`user-data-dir=${profile}`) ? claim.pid : null;
  } catch { return null; }
}

function removeSingletons(profile, claim, readlink, log, processStatus) {
  // Another launcher can replace the lock. This recheck is not mutual exclusion.
  const current = readLock(profile, readlink);
  if (current?.target !== claim?.target) return false;
  log({ event: 'browser_profile_lock_reclaim', profile, host: claim?.host ?? null,
    pid: claim?.pid ?? null, processStatus });
  for (const name of ['SingletonSocket', 'SingletonCookie', 'SingletonLock']) {
    try { unlinkSync(path.join(profile, name)); }
    catch (error) { if (error?.code !== 'ENOENT') throw error; }
  }
  return true;
}

export function prepareBrowserProfileLock(profile, {
  inspectProcess = browserProfileProcessStatus, readlink = readlinkSync, host = hostname(),
  // Match the owner's label normalization when it calls without CLI options.
  label = `${process.env.APC_SESSION_LABEL ?? 'default'}`.normalize('NFKC').replace(/[^A-Za-z0-9._-]+/gu, '-').slice(0, 48) || 'default',
  log = row => process.stderr.write(`${JSON.stringify(row)}\n`),
} = {}) {
  const claim = readLock(profile, readlink);
  if (!claim) return;
  if (claim.host !== host) {
    throw Object.assign(new Error(`Browser profile lock names another host (${claim.host}, pid ${claim.pid}); the lock was preserved. If that host or container is gone for good, run apc clear-profile-lock --session ${label} on this host. Give recreated containers a stable hostname so Chrome's own stale-lock handling applies.`),
      { code: 'browser_profile_lock_foreign_host', exitCode: 5 });
  }
  let status;
  try { status = inspectProcess(claim.pid, profile); } catch { throw unknown(profile); }
  if (status === 'holder') throw held(profile, claim.pid);
  if (!['absent', 'other'].includes(status)) throw unknown(profile);
  removeSingletons(profile, claim, readlink, log, status);
}

// Operator-only recovery checks every visible local process: a foreign host's
// pid is unrelated to the pid of a local holder. Never exposed as a JSON op.
export function assertNoLocalProfileHolder(profile, {
  platform = process.platform, readdir = readdirSync, run = execFileSync,
  inspectProcess = browserProfileProcessStatus,
} = {}) {
  try {
    if (platform === 'linux') {
      for (const entry of readdir('/proc')) {
        if (!/^[1-9]\d*$/u.test(entry)) continue;
        const status = inspectProcess(Number(entry), profile);
        if (status === 'holder') throw held(profile, Number(entry));
        if (!['absent', 'other'].includes(status)) throw unknown(profile);
      }
    } else if (platform === 'darwin') {
      const table = run('ps', ['-axww', '-o', 'pid=', '-o', 'command='], processOptions);
      if (typeof table !== 'string' || !table.trim()) throw unknown(profile);
      for (const line of table.trimEnd().split('\n')) {
        const match = /^\s*(\d+)\s+(.+)$/u.exec(line);
        if (!match || unavailableCommand(match[2])) throw unknown(profile);
        if (holdsProfile(match[2], profile, platform)) throw held(profile, Number(match[1]));
      }
    } else throw unknown(profile);
  } catch (error) {
    if (error?.code === 'browser_profile_locked') throw error;
    throw unknown(profile);
  }
}

export function clearBrowserProfileLock(profile, {
  assertNoHolder = assertNoLocalProfileHolder, readlink = readlinkSync,
  log = row => process.stderr.write(`${JSON.stringify(row)}\n`),
} = {}) {
  const claim = readLock(profile, readlink);
  assertNoHolder(profile);
  return removeSingletons(profile, claim, readlink, log, 'operator_verified_local');
}
