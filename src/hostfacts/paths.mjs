import path from 'node:path';
import os from 'node:os';

// Dependency-free writer/reader rendezvous. Never depends on an installation
// or owner state root; APC_SETTINGS_ROOT also isolates harness attempts.
export function hostfactsDir({ env = process.env, platform = process.platform, home = os.homedir() } = {}) {
  const tools = platform === 'win32' ? path.win32 : path.posix;
  const override = env?.APC_HOSTFACTS_DIR;
  if (typeof override === 'string' && override.trim() && tools.isAbsolute(override)) return override;
  const settings = env?.APC_SETTINGS_ROOT;
  let directory;
  if (typeof settings === 'string' && settings.trim()) directory = settings;
  else if (platform === 'darwin') directory = tools.join(home, 'Library', 'Application Support', 'apc');
  else if (platform === 'win32') directory = tools.join(env?.APPDATA || home, 'apc');
  else {
    const xdg = env?.XDG_CONFIG_HOME;
    directory = platform === 'linux' && typeof xdg === 'string' && xdg && tools.isAbsolute(xdg)
      ? tools.join(xdg, 'apc') : tools.join(home, '.config', 'apc');
  }
  return tools.join(directory, 'hostfacts');
}
