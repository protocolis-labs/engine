// DAEMONSCOPE01419 (opus-1, 3 Dec 2026; routing seat 16:10Z, 16:14Z): a daemon the engine starts (the identity kernel,
// the warm-session supervisor and everything it starts) must outlive the command that started it. `detached` gives it its
// own session and process group, but on Linux with systemd it stays in the starter's CONTROL GROUP: a reviewer runs each thread's
// agent in a transient scope (t3code-claude-*.scope, KillMode=control-group) and stops it about two minutes after the
// thread's turn; systemd then kills everything in it. At 16:03:49Z that stopped the owner's identity kernel and his warm
// session li-out together; at 14:07:52Z his approved LinkedIn session. His words: "do you keep closing the session".
//
// So a daemon, as its first act, moves ITSELF into a transient scope of its own (systemd's StartTransientUnit with its
// own pid, through busctl on the user bus): a sibling of the starter's scope, which stopping that scope no longer
// reaches; whatever it starts afterwards starts there. The starter's spawn is unchanged byte for byte. Anywhere else
// (macOS, Windows, a container, no user manager, no busctl) nothing happens and the daemon runs as before; the answer
// says which, so a caller can be told.
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

// The user's runtime directory: XDG_RUNTIME_DIR, else the standard /run/user/<uid> (a daemon started with a bare
// environment still reaches its user manager).
function runtimeDirectory(env) {
  if (typeof env.XDG_RUNTIME_DIR === 'string' && path.isAbsolute(env.XDG_RUNTIME_DIR)) return env.XDG_RUNTIME_DIR;
  const uid = process.getuid?.();
  return Number.isSafeInteger(uid) ? `/run/user/${uid}` : null;
}

const sleepSync = ms => { try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* no wait */ } };

/** The unit name: apc-<kind>-<hash of key>-<pid>-<random> (never reused). */
export function ownScopeUnit({ kind = 'daemon', key = '', pid = process.pid } = {}) {
  return `apc-${`${kind}`.replace(/[^a-z0-9-]+/giu, '-').slice(0, 32)}-${createHash('sha256').update(`${key}`).digest('hex').slice(0, 10)}`
    + `-${pid}-${randomBytes(3).toString('hex')}.scope`;
}

/** The busctl call that starts a transient scope holding `pid` (collected once it is empty). */
export function ownScopeCall({ unit, pid = process.pid }) {
  return ['--user', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager',
    'StartTransientUnit', 'ssa(sv)a(sa(sv))', unit, 'fail', '2', 'PIDs', 'au', '1', String(pid),
    'CollectMode', 's', 'inactive-or-failed', '0'];
}

/**
 * Move this process into a transient systemd scope of its own. Returns { scoped: true, unit } or { scoped: false, reason }
 * ('not_linux', 'no_user_bus', 'already_own', 'busctl_failed', 'not_moved'). Never throws, never prints.
 */
export function enterOwnScope({ kind = 'daemon', key = '', env = process.env, platform = process.platform, pid = process.pid,
  run = spawnSync, exists = existsSync, read = readFileSync } = {}) {
  if (platform !== 'linux') return { scoped: false, reason: 'not_linux' };
  const runtime = runtimeDirectory(env);
  if (!runtime || !exists(path.join(runtime, 'bus'))) return { scoped: false, reason: 'no_user_bus' };
  try {
    // Already in a scope this helper made (a supervisor restarted in place): nothing to do.
    if (/\/apc-[a-z0-9-]+-[0-9a-f]{10}-\d+-[0-9a-f]{6}\.scope$/mu.test(read(`/proc/${pid}/cgroup`, 'utf8'))) return { scoped: true, reason: 'already_own' };
  } catch { /* unreadable: try */ }
  const unit = ownScopeUnit({ kind, key, pid });
  try {
    const result = run('busctl', ownScopeCall({ unit, pid }), { stdio: 'ignore', timeout: 5_000,
      env: { ...env, XDG_RUNTIME_DIR: runtime, DBUS_SESSION_BUS_ADDRESS: `unix:path=${path.join(runtime, 'bus')}` } });
    if (result?.status !== 0) return { scoped: false, reason: 'busctl_failed' };
    // StartTransientUnit answers with a job; systemd moves the process a moment later. Until it has, a child started now
    // would stay in the starter's group (measured: a warm session's owner did), so wait for it, bounded (2 s).
    const until = Date.now() + 2_000;
    for (;;) {
      let now = '';
      try { now = read(`/proc/${pid}/cgroup`, 'utf8'); } catch { now = ''; }
      if (now.includes(`/${unit}`)) return { scoped: true, unit };
      if (Date.now() >= until) return { scoped: false, reason: 'not_moved' };
      sleepSync(20);
    }
  } catch { return { scoped: false, reason: 'busctl_failed' }; }
}
