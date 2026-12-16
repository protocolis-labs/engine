// SHOWONCE01015 (0.10.15 item 4, one call to show a window; the routing seat's ruling of 7 Dec 2026 after the fact rows:
// "a headed relaunch picks its platform from the display actually present"). WHICH DISPLAY A WINDOW CAN OPEN ON.
//
// The fact run (item4-01015/show/FACTS.md, F1): Chrome 156 on Linux takes its display platform from XDG_SESSION_TYPE. A
// session that inherited "wayland" with no Wayland socket in reach (a service, a container, a stripped environment)
// made every windowed start exit at once ("The platform failed to initialize"), which an agent saw as three calls to
// show one window. So the engine looks at what is there. Round 2 of the verify (N1): the DECLARED type is kept where
// its own display is there, so a session that works is opened where it always was (a Wayland socket file left behind
// in an X session, or a compositor running beside an X display, moves nothing):
//   the declared type's own display is there (wayland: its socket exists; x11: DISPLAY names one)   that type
//   else an X display is named                                                                       x11
//   else a Wayland socket exists (WAYLAND_DISPLAY, an absolute path or a name under XDG_RUNTIME_DIR) wayland
//   neither                                                                                          none: no window can open
// On macOS and Windows the system's own display is used and nothing is chosen here ("native").
// `exists(path)` is the caller's own file test; this function reads nothing itself. (A socket is tested by its file: a
// file nothing listens on is told apart only by connecting, which this does not do; the declared type decides first.)
export function displayPresent({ platform = process.platform, env = process.env, exists = () => false } = {}) {
  if (platform !== 'linux') return Object.freeze({ kind: 'native' });
  const name = typeof env.WAYLAND_DISPLAY === 'string' ? env.WAYLAND_DISPLAY : '';
  const root = typeof env.XDG_RUNTIME_DIR === 'string' ? env.XDG_RUNTIME_DIR : '';
  const socket = name === '' ? null : name.startsWith('/') ? name : root === '' ? null : `${root.replace(/\/+$/u, '')}/${name}`;
  let wayland = false;
  if (socket !== null) { try { wayland = exists(socket) === true; } catch { wayland = false; } }
  const x11 = typeof env.DISPLAY === 'string' && env.DISPLAY !== '';
  const declared = `${env.XDG_SESSION_TYPE ?? ''}`.trim().toLowerCase();
  if (declared === 'wayland' && wayland) return Object.freeze({ kind: 'wayland', sessionType: 'wayland' });
  if (declared === 'x11' && x11) return Object.freeze({ kind: 'x11', sessionType: 'x11' });
  if (x11) return Object.freeze({ kind: 'x11', sessionType: 'x11' });
  if (wayland) return Object.freeze({ kind: 'wayland', sessionType: 'wayland' });
  return Object.freeze({ kind: 'none' });
}

// Corrects the environment's session type to the display that is there, where they differ (the browser takes its display
// platform from this variable). Answers the type it set, or null where nothing was to change. The one place the variable
// is written: the session program names no display variable of its own.
export function correctSessionType(env, present) {
  const type = sessionTypeFor(present, env);
  if (type !== null) env.XDG_SESSION_TYPE = type;
  return type;
}

// The session type to give a windowed start, where it differs from what the environment says; null where nothing is to
// change (the variable already agrees, or the system's own display is used).
export function sessionTypeFor(present, env = process.env) {
  if (!present || typeof present.sessionType !== 'string') return null;
  const declared = `${env.XDG_SESSION_TYPE ?? ''}`.trim().toLowerCase();
  // (with nothing declared the browser opens on X by itself: nothing is written for an X display)
  if (declared === present.sessionType || (declared === '' && present.sessionType === 'x11')) return null;
  return present.sessionType;
}
