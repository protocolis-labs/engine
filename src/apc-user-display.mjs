// CAPTCHAHANDOFF1112 (HANDOFFDISPLAY1112; Advisor ruling 159): the screen a person-facing viewer window may use, for the
// viewer process ONLY. The session's browser never gets these values: it stays headless whatever this returns.
//
// Everything is read through the session's own XDG_RUNTIME_DIR. It must be an absolute path to a real directory (not a
// link), owned by this uid, mode 0700; otherwise there is no screen. The resolver never goes to /run/user/<uid> by itself.
// Sources, in order:
//   1. the session's own WAYLAND_DISPLAY (or, with no Wayland at all, its own DISPLAY, exactly as before);
//   2. the user service manager's environment (`systemctl --user show-environment`, same uid by construction);
//   3. a scan of the runtime directory for wayland-* sockets, used only when it finds exactly one.
// Whatever the source, a Wayland socket must resolve inside that directory (no `..`, no link out of it) and be a socket
// owned by this uid. Resolved again on every show. macOS and Windows keep today's rule (src/apc-handoff-local.mjs).
import { execFile } from 'node:child_process';
import { lstatSync, readdirSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { hostHasDisplay } from './apc-handoff-local.mjs';

export const NO_SCREEN_WHY = 'No screen is available to this session: give the person the picture in chat '
  + '(challenge show --picture), or start the session from the desktop.';

const none = reason => ({ ok: false, reason, env: null, source: null });

function ownedPrivateDirectory(dir, uid, fs) {
  if (typeof dir !== 'string' || !path.isAbsolute(dir)) return null;
  let stat;
  try { stat = fs.lstatSync(dir); } catch { return null; }
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== uid || (stat.mode & 0o777) !== 0o700) return null;
  return path.resolve(dir);
}

// A Wayland display value (a name relative to the runtime directory, or an absolute path) that resolves to a socket
// inside `dir`, owned by `uid`. Returns the socket's name inside `dir`, or null.
function waylandSocketIn(value, dir, uid, fs) {
  if (typeof value !== 'string' || !value || value.includes('\0')) return null;
  const candidate = path.isAbsolute(value) ? path.resolve(value) : path.resolve(dir, value);
  if (path.dirname(candidate) !== dir) return null;
  let real;
  try { real = fs.realpathSync(candidate); } catch { return null; }
  if (path.dirname(real) !== fs.realpathSync(dir)) return null;
  let stat;
  try { stat = fs.lstatSync(candidate); } catch { return null; }
  if (!stat.isSocket() || stat.uid !== uid) return null;
  return path.basename(candidate);
}

const parseEnvironment = text => Object.fromEntries(`${text ?? ''}`.split('\n')
  .map(line => line.match(/^([A-Z_][A-Z0-9_]*)=(.*)$/u)).filter(Boolean).map(match => [match[1], match[2]]));

function userManagerEnvironment(env, timeoutMs) {
  return new Promise(resolve => {
    try {
      // No DBUS_SESSION_BUS_ADDRESS: OpenRig seats start with it set to `disabled:`, which makes this call fail; without
      // it systemctl uses $XDG_RUNTIME_DIR/bus. A hung call is killed at the timeout and the scan decides.
      execFile('systemctl', ['--user', 'show-environment'], { timeout: timeoutMs, killSignal: 'SIGKILL',
        env: { PATH: env.PATH ?? '/usr/bin:/bin', XDG_RUNTIME_DIR: env.XDG_RUNTIME_DIR } },
      (error, stdout) => resolve(error ? null : parseEnvironment(stdout)));
    } catch { resolve(null); }
  });
}

/**
 * The viewer's screen: `{ ok: true, env, source }` with only the screen variables to add to the viewer process, or
 * `{ ok: false, reason }`. `source` is 'session', 'user-manager' or 'scan' (Linux), 'host' elsewhere.
 */
export async function resolveUserDisplay({ env = process.env, platform = process.platform, uid = process.getuid?.(),
  fs = { lstatSync, readdirSync, realpathSync }, readUserManager = userManagerEnvironment, timeoutMs = 2000 } = {}) {
  if (platform === 'darwin' || platform === 'win32') {
    return hostHasDisplay({ platform, env }) ? { ok: true, env: {}, source: 'host' } : none('no_display');
  }
  if (!Number.isSafeInteger(uid)) return none('no_display');
  const dir = ownedPrivateDirectory(env.XDG_RUNTIME_DIR, uid, fs);
  if (!dir) return none('no_display');
  // 1. The session's own values. With no Wayland value at all, its own plain X DISPLAY is used as before.
  if (env.WAYLAND_DISPLAY) {
    const socket = waylandSocketIn(env.WAYLAND_DISPLAY, dir, uid, fs);
    if (socket) return { ok: true, source: 'session', env: screenEnv(dir, socket, env.DISPLAY, env.XAUTHORITY) };
  } else if (typeof env.DISPLAY === 'string' && /^:\d+(?:\.\d+)?$/u.test(env.DISPLAY)) {
    return { ok: true, source: 'session', env: { XDG_RUNTIME_DIR: dir, DISPLAY: env.DISPLAY,
      ...(typeof env.XAUTHORITY === 'string' && path.isAbsolute(env.XAUTHORITY) ? { XAUTHORITY: env.XAUTHORITY } : {}) } };
  }
  // 2. The user service manager's environment, checked by the same rules.
  const manager = await readUserManager(env, timeoutMs).catch(() => null);
  if (manager?.WAYLAND_DISPLAY) {
    const socket = waylandSocketIn(manager.WAYLAND_DISPLAY, dir, uid, fs);
    if (socket) return { ok: true, source: 'user-manager', env: screenEnv(dir, socket, manager.DISPLAY, manager.XAUTHORITY) };
  }
  // 3. Exactly one wayland-* socket of this uid in the runtime directory.
  let names = [];
  try { names = fs.readdirSync(dir).filter(name => /^wayland-[A-Za-z0-9_-]+$/u.test(name)); } catch { names = []; }
  const sockets = names.map(name => waylandSocketIn(name, dir, uid, fs)).filter(Boolean);
  if (sockets.length === 1) return { ok: true, source: 'scan', env: screenEnv(dir, sockets[0], null) };
  return none(sockets.length > 1 ? 'several_displays' : 'no_display');
}

// With a Wayland socket, an X DISPLAY (Xwayland) and its XAUTHORITY come along only from the same source.
const screenEnv = (dir, socket, display, xauthority) => {
  const x = typeof display === 'string' && /^:\d+(?:\.\d+)?$/u.test(display);
  return { XDG_RUNTIME_DIR: dir, WAYLAND_DISPLAY: socket, XDG_SESSION_TYPE: 'wayland', ...(x ? { DISPLAY: display } : {}),
    ...(x && typeof xauthority === 'string' && path.isAbsolute(xauthority) ? { XAUTHORITY: xauthority } : {}) };
};
