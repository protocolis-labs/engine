import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readdirSync, readlinkSync, unlinkSync } from 'node:fs';
import { hostname } from 'node:os';
import path from 'node:path';

const processOptions = { encoding: 'utf8', timeout: 1000, maxBuffer: 8 * 1024 * 1024,
  stdio: ['ignore', 'pipe', 'pipe'] };
const windowsProcessOptions = { ...processOptions, timeout: 5_000 };

// macOS ps substitutes [comm] when argv cannot be obtained. Such output
// identifies a process, but cannot establish which profile it holds.
const unavailableCommand = command => !command.trim() || /^\s*\[.*\](?: \(.*\))?\s*$/u.test(command);

function holdsProfile(command, profile, platform) {
  if (platform === 'linux') {
    const args = command.split('\0');
    const nonempty = args.filter(Boolean);
    if (args.some((arg, index) => arg === `--user-data-dir=${profile}`
      || (arg === '--user-data-dir' && args[index + 1] === profile))) return true;
    // Chrome rewrites argv into one title argument. Keep the switch boundary
    // exact: /a/p must not hold /a/p2 or /a/p x.
    if (nonempty.length === 1) {
      const match = /(?:^|\s)--user-data-dir=(.*?)(?:\s--|\sabout:blank|$)/u.exec(nonempty[0]);
      return match?.[1] === profile;
    }
    return false;
  }
  // ps renders argv as text, including unquoted spaces in profile paths. Match
  // the whole profile with argument boundaries; an ambiguous match stays held.
  const escaped = profile.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return new RegExp(`(?:^|\\s)["']?--user-data-dir(?:=|\\s+)["']?${escaped}(?:["']?(?:\\s|$))`, platform === 'win32' ? 'iu' : 'u').test(command);
}

const browserName = name => typeof name === 'string' && /(?:chrome|chromium|firefox|msedge)/iu.test(name);
const windowsProcessCommand = (pid, run) => {
  const output = `${run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `(Get-CimInstance Win32_Process -Filter \"ProcessId = ${Number(pid)}\") | Select-Object Name,CommandLine | ConvertTo-Json -Compress`], windowsProcessOptions)}`.trim();
  if (!output) return { name: null, command: '' };
  try { const value = JSON.parse(output); return { name: value?.Name ?? null, command: value?.CommandLine ?? '' }; }
  catch { return { name: null, command: output }; }
};

function linuxProfileStatus(pid, profile, { readFile, readlink, kill, strictPid }) {
  let command;
  try { command = readFile(`/proc/${pid}/cmdline`, 'utf8'); }
  catch (error) {
    if (error?.code === 'ESRCH') return 'absent';
    if (error?.code === 'ENOENT' && !strictPid) return 'absent';
    // The process a lock names (strictPid): an entry that cannot be read is no proof of death, only ESRCH is, and
    // anything else leaves the lock alone. In a scan of all processes such an entry says nothing about this profile
    // and is passed over, or a system that hides other users' processes could never use a free one.
    try { return browserName(path.basename(readlink(`/proc/${pid}/exe`))) ? 'unknown' : 'other'; }
    catch {
      if (!strictPid) return 'other';
      try { kill(pid, 0); } catch (probe) { if (probe?.code === 'ESRCH') return 'absent'; }
      return 'unknown';
    }
  }
  if (holdsProfile(command, profile, 'linux')) return 'holder';
  const args = command.split('\0').filter(Boolean);
  if (args.length === 0) {
    try { return browserName(path.basename(readlink(`/proc/${pid}/exe`))) ? 'unknown' : 'other'; }
    catch { return 'other'; } // A readable, empty command line: a kernel thread or an ended process, never a holder.
  }
  if (args.length !== 1) return 'other';
  // A one-part title with no readable browser executable is not this user's browser.
  // An empty or unclear title from a browser is unknown, never evidence of death.
  let executable;
  try { executable = readlink(`/proc/${pid}/exe`); } catch { return 'other'; }
  if (!browserName(path.basename(executable))) return 'other';
  return args[0].startsWith(`${executable} --`) || /\s--[a-z0-9-]+(?:=|\s|$)/iu.test(args[0]) ? 'other' : 'unknown';
}

export function browserProfileProcessStatus(pid, profile, {
  platform = process.platform, readFile = readFileSync, readlink = readlinkSync, run = execFileSync, kill = process.kill, strictPid = true,
} = {}) {
  let command;
  try {
    if (platform === 'linux') return linuxProfileStatus(pid, profile, { readFile, readlink, kill, strictPid });
    else if (platform === 'darwin') command = run('ps', ['-ww', '-p', String(pid), '-o', 'command='], processOptions).trimEnd();
    else if (platform === 'win32') {
      const info = windowsProcessCommand(pid, run);
      if (!info.command.trim()) return browserName(info.name) ? 'unknown' : 'other';
      command = info.command;
    }
    else return 'unknown';
  } catch {
    // A failed read is not proof of death. A browser whose command line cannot
    // be read is unknown; an unrelated process remains skippable.
    if (platform === 'linux') {
      try { return browserName(path.basename(readlink(`/proc/${pid}/exe`))) ? 'unknown' : 'other'; } catch { /* fall through */ }
    }
    try { kill(pid, 0); } catch (error) { if (error?.code === 'ESRCH') return 'absent'; }
    return 'unknown';
  }
  if (typeof command !== 'string' || unavailableCommand(command)) return 'unknown';
  return holdsProfile(command, profile, platform) ? 'holder' : 'other';
}

const unknown = profile => Object.assign(new Error(`Cannot determine whether the browser profile lock belongs to a live browser: ${profile}. The lock was preserved.`),
  { code: 'browser_profile_lock_unverified', exitCode: 5 });
const held = (profile, pid) => Object.assign(new Error(`Browser profile is held by a live process on this host (pid ${pid}, --user-data-dir=${profile}). Stop that process before clearing the lock or starting this session.`),
  { code: 'browser_profile_locked', exitCode: 5 });

function readLock(profile, readlink, platform = process.platform) {
  if (platform === 'win32') {
    try { lstatSync(path.join(profile, 'lockfile')); return { target: 'lockfile', host: hostname(), pid: null, windows: true }; }
    catch (error) { if (error?.code === 'ENOENT') return null; throw unknown(profile); }
  }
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
  try { return linuxProfileStatus(claim.pid, profile, { readFile: readFileSync, readlink: readlinkSync, kill: process.kill, strictPid: true }) === 'holder' ? claim.pid : null; }
  catch { return null; }
}

function removeSingletons(profile, claim, readlink, log, processStatus) {
  // Another launcher can replace the lock. This recheck is not mutual exclusion.
  const current = readLock(profile, readlink, process.platform);
  if (current?.target !== claim?.target) return false;
  log({ event: 'browser_profile_lock_reclaim', profile, host: claim?.host ?? null,
    pid: claim?.pid ?? null, processStatus });
  for (const name of [claim?.windows ? 'lockfile' : 'SingletonSocket', ...(claim?.windows ? [] : ['SingletonCookie', 'SingletonLock'])]) {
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
  const claim = readLock(profile, readlink, process.platform);
  if (!claim) return;
  if (claim.windows) {
    assertNoLocalProfileHolder(profile);
    removeSingletons(profile, claim, readlink, log, 'operator_verified_local');
    return;
  }
  if (claim.host !== host) {
    throw Object.assign(new Error(`Browser profile lock names another host (${claim.host}, pid ${claim.pid}); the lock was preserved. If that host or container is gone for good, run apc clear-profile-lock --session ${label} on this host. Give recreated containers a stable hostname so Chrome's own stale-lock handling applies.`),
      { code: 'browser_profile_lock_foreign_host', exitCode: 5 });
  }
  let status;
  try { status = inspectProcess(claim.pid, profile, { strictPid: true }); } catch { throw unknown(profile); }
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
        const status = inspectProcess(Number(entry), profile, { strictPid: false });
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
    } else if (platform === 'win32') {
      const table = `${run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
        'Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress'], windowsProcessOptions)}`;
      let rows;
      try { const parsed = JSON.parse(table); rows = Array.isArray(parsed) ? parsed : [parsed]; }
      catch { throw unknown(profile); }
      for (const row of rows) {
        if (!row || typeof row !== 'object') throw unknown(profile);
        if (typeof row.CommandLine !== 'string' || !row.CommandLine.trim()) {
          if (browserName(row.Name)) throw unknown(profile);
          continue;
        }
        if (holdsProfile(row.CommandLine, profile, platform)) throw held(profile, Number(row.ProcessId));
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
