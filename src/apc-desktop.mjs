// `apc desktop` (1.0.1, the owner: the desktop app comes with the main install). Opens the native desktop app that the
// release packs for this platform under vendor/desktop/<platform>/. The app reviews the terms itself, in its own window,
// before it starts the local viewer: this command neither accepts terms nor runs a terms step first.
// The app is launched directly, with no arguments, inheriting this environment plus three facts about this install:
// PROTOCOLIS_APC (this engine's own src/apc.mjs), PROTOCOLIS_NODE (this Node) and APC_SETTINGS_ROOT (this settings
// folder). PROTOCOLIS_ACCEPT_TERMS is removed, so nothing upstream can pre-accept for the person.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { resolveApcSettingsPath } from './apc-paths.mjs';
import { configureDesktopMenu, desktopMenuEnabled, desktopMenuPaths, installDesktopMenu } from './apc-desktop-menu.mjs';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXECUTABLES = Object.freeze({
  'darwin-arm64': ['Protocolis.app', 'Contents', 'MacOS', 'protocolis-desktop'],
  'linux-x64': ['protocolis-desktop'],
  'win32-x64': ['protocolis-desktop.exe'],
});

export function desktopPlatform({ platform = process.platform, arch = process.arch } = {}) {
  const key = `${platform}-${arch}`;
  return Object.hasOwn(EXECUTABLES, key) ? key : null;
}

export function desktopExecutable({ packageRoot = PACKAGE_ROOT, platform, arch } = {}) {
  const key = desktopPlatform({ platform, arch });
  return key ? path.join(packageRoot, 'vendor', 'desktop', key, ...EXECUTABLES[key]) : null;
}

export function desktopEnvironment({ env = process.env, packageRoot = PACKAGE_ROOT, execPath = process.execPath, platform = process.platform } = {}) {
  const next = { ...env };
  delete next.PROTOCOLIS_ACCEPT_TERMS;
  next.PROTOCOLIS_APC = path.join(packageRoot, 'src', 'apc.mjs');
  next.PROTOCOLIS_NODE = execPath;
  next.PROTOCOLIS_VIEWER_BRIDGE = path.join(packageRoot, 'vendor', 'desktop', desktopPlatform({ platform, arch: process.arch }) ?? '', 'resources', 'viewer-bridge.cjs');
  // The settings folder as the app will see it: the same environment, its HOME included.
  next.APC_SETTINGS_ROOT = path.dirname(resolveApcSettingsPath({ env, platform, ...(env.HOME ? { home: () => env.HOME } : {}) }));
  return next;
}

function processStartToken(pid) {
  try {
    const text = readFileSync(`/proc/${pid}/stat`, 'utf8'), rest = text.slice(text.lastIndexOf(')') + 2).trim().split(/\s+/u);
    return rest[19] ?? null;
  } catch { return null; }
}
function updateHelperIsActive(journal) {
  const heartbeat = Number(journal?.helperHeartbeatAt), now = Date.now();
  // The heartbeat is portable: it remains authoritative when process identity
  // cannot be read (macOS/Windows). A boundedly fresh pulse means the helper
  // is still waiting for the app it launched.
  if (Number.isFinite(heartbeat) && heartbeat <= now + 2_000 && now - heartbeat < 15_000) return true;
  const pid = Number(journal?.helperPid), expected = journal?.helperStartToken;
  if (!Number.isInteger(pid) || pid <= 0 || typeof expected !== 'string' || !expected) return false;
  try { process.kill(pid, 0); } catch { return false; }
  return processStartToken(pid) === expected;
}
function recoverInterruptedUpdate({ packageRoot, env = process.env, nodePath = process.execPath } = {}) {
  const journalFile = `${packageRoot}.update-journal.json`;
  if (!existsSync(journalFile)) return null;
  let journal;
  try { journal = JSON.parse(readFileSync(journalFile, 'utf8')); } catch { throw new Error('The desktop update journal is unreadable; the old installation was not started.'); }
  // The helper that is currently swapping the package owns this journal. Its
  // child desktop must not mistake the in-flight update for a crash and roll
  // the package back under its own feet. A dead/reused PID still repairs.
  if (updateHelperIsActive(journal)) return { recovered: false, updateInProgress: true };
  const backup = `${packageRoot}.backup`;
  const helper = [path.join(packageRoot, 'tools/update/helper.mjs'), path.join(backup, 'tools/update/helper.mjs')].find(existsSync);
  if (!helper) throw new Error('The desktop update helper is missing; the old installation was not started.');
  const input = `${packageRoot}.update-recovery-${process.pid}.json`;
  writeFileSync(input, JSON.stringify({ ...journal, livePackage: packageRoot, backupPackage: backup, pid: 0 }), { mode: 0o600 });
  try { execFileSync(nodePath, [helper, input], { cwd: packageRoot, env, timeout: 30_000, stdio: 'pipe' }); }
  catch (error) { throw new Error(`The interrupted desktop update could not be repaired: ${error?.stderr?.toString().trim() || error?.message || 'unknown error'}`); }
  finally { try { unlinkSync(input); } catch {} }
  return { recovered: true };
}

export { updateHelperIsActive };

export const DESKTOP_HELP = `apc desktop — open the installed Protocolis desktop app

Opens the desktop app shipped with this installation. It uses the same local vault and settings as the CLI.
Usage: apc desktop [--help] [--menu on|off]
The first successful launch adds a per-user app-menu entry. Use --menu off to remove it.
If this install has no native app for this platform, use apc viewer instead.
`;

export async function runDesktop(args = [], { stdout = process.stdout, stderr = process.stderr, launch = spawn, exists = existsSync,
  platform = process.platform, arch = process.arch, env = process.env, menu = installDesktopMenu } = {}) {
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) { stdout.write(DESKTOP_HELP); return 0; }
  if (args[0] === '--menu') {
    if (args.length !== 2 || !['on', 'off'].includes(args[1])) { stderr.write('apc desktop --menu takes on or off.\n'); return 2; }
    const result = configureDesktopMenu(args[1], { platform, home: env.HOME, paths: desktopMenuPaths({ platform, home: env.HOME, env }) });
    if (!result.ok) { stderr.write(`The desktop menu entry was not changed (${result.reason}).\n`); return 2; }
    stdout.write(args[1] === 'on' ? 'Protocolis desktop menu entry installed. Remove it with `apc desktop --menu off`.\n' : 'Protocolis desktop menu entry removed.\n');
    return 0;
  }
  if (args.length) { stderr.write('apc desktop takes no arguments. No command ran.\n'); return 2; }
  const executable = desktopExecutable({ platform, arch });
  if (!executable || !exists(executable)) {
    stderr.write(`The desktop app is not included for ${platform}-${arch} in this install. Use \`apc viewer\` for the same interface in a browser.\n`);
    return 2;
  }
  try { recoverInterruptedUpdate({ packageRoot: PACKAGE_ROOT, env, nodePath: process.execPath }); }
  catch (error) { stderr.write(`${error.message}\n`); return 2; }
  // Linux: the app draws through the desktop session. Without one (a server, an SSH shell) it cannot show and would exit
  // unseen after this command had said it was opening.
  if (platform === 'linux' && !env.DISPLAY && !env.WAYLAND_DISPLAY) {
    stderr.write('No graphical session here (neither DISPLAY nor WAYLAND_DISPLAY is set). Use `apc viewer` for the same interface in a browser.\n');
    return 2;
  }
  let child;
  try {
    child = launch(executable, [], { env: desktopEnvironment({ env, platform }), detached: true, stdio: 'ignore', cwd: os.homedir(),
      ...(platform === 'win32' ? { windowsHide: false } : {}) });
  } catch (error) {
    stderr.write(`The desktop app did not start (${error?.code ?? 'error'}). Use \`apc viewer\` for the same interface in a browser.\n`);
    return 2;
  }
  // Said as started only once the system has started it: an app that cannot be run (permissions, a missing library
  // loader) answers with an error event instead.
  return new Promise(resolve => {
    child.once?.('error', error => {
      stderr.write(`The desktop app did not start (${error?.code ?? 'error'}). Use \`apc viewer\` for the same interface in a browser.\n`);
      resolve(2);
    });
    child.once?.('spawn', () => {
      child.unref?.();
      stdout.write('Opening the Protocolis desktop app.\n');
      if (desktopMenuEnabled({ paths: desktopMenuPaths({ platform, home: env.HOME, env }) })) {
        try {
          const entry = menu({ platform, home: env.HOME, env, packageRoot: PACKAGE_ROOT, nodePath: process.execPath, paths: desktopMenuPaths({ platform, home: env.HOME, env }) });
          if (entry?.ok === true && entry.announced !== false) stdout.write('Protocolis desktop menu entry installed. Remove it with `apc desktop --menu off`.\n');
          else if (entry?.ok === false && entry.reason !== 'foreign_entry') stderr.write(`Protocolis desktop menu entry was not installed (${entry.reason}).\n`);
        } catch { /* launching the app remains successful when menu registration is unavailable */ }
      }
      resolve(0);
    });
  });
}
