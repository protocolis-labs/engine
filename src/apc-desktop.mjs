// `apc desktop` (1.0.1, the owner: the desktop app comes with the main install). Opens the native desktop app that the
// release packs for this platform under vendor/desktop/<platform>/. The app reviews the terms itself, in its own window,
// before it starts the local viewer: this command neither accepts terms nor runs a terms step first.
// The app is launched directly, with no arguments, inheriting this environment plus three facts about this install:
// PROTOCOLIS_APC (this engine's own src/apc.mjs), PROTOCOLIS_NODE (this Node) and APC_SETTINGS_ROOT (this settings
// folder). PROTOCOLIS_ACCEPT_TERMS is removed, so nothing upstream can pre-accept for the person.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveApcSettingsPath } from './apc-paths.mjs';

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
  // The settings folder as the app will see it: the same environment, its HOME included.
  next.APC_SETTINGS_ROOT = path.dirname(resolveApcSettingsPath({ env, platform, ...(env.HOME ? { home: () => env.HOME } : {}) }));
  return next;
}

export async function runDesktop(args = [], { stdout = process.stdout, stderr = process.stderr, launch = spawn, exists = existsSync,
  platform = process.platform, arch = process.arch, env = process.env } = {}) {
  if (args.length) { stderr.write('apc desktop takes no arguments. No command ran.\n'); return 2; }
  const executable = desktopExecutable({ platform, arch });
  if (!executable || !exists(executable)) {
    stderr.write(`The desktop app is not included for ${platform}-${arch} in this install. Use \`apc viewer\` for the same interface in a browser.\n`);
    return 2;
  }
  // Linux: the app draws through the desktop session. Without one (a server, an SSH shell) it cannot show and would exit
  // unseen after this command had said it was opening.
  if (platform === 'linux' && !env.DISPLAY && !env.WAYLAND_DISPLAY) {
    stderr.write('No graphical session here (neither DISPLAY nor WAYLAND_DISPLAY is set). Use `apc viewer` for the same interface in a browser.\n');
    return 2;
  }
  let child;
  try {
    child = launch(executable, [], { env: desktopEnvironment({ env, platform }), detached: true, stdio: 'ignore',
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
      resolve(0);
    });
  });
}
