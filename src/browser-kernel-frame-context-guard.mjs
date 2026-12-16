// FRAMEGUARD (17 Oct 2026): a bound on the driver's frame-context lookup.
//
// Measured on an advertisement-heavy page (collider.com, patchright driver): the owner's main thread
// sat 110 s in Error construction. The driver's Frame._context(world) asks the frame's session for a
// world id and, when the answer carries none (a frame mid-navigation, a session that no longer
// serves the frame), clears its cached lookup and calls itself again at once — a microtask loop
// with no backoff and no bound, each turn a protocol send that builds a ProtocolError (a stack
// capture). Timers starve; the op never answers; the agent's call dies at its own timeout (120 s).
// The upstream playwright-core driver has no such loop (6 of 6 runs clean beside 2 of 12 hung).
//
// The guard wraps the server-side Frame prototype's _context (reached through the in-process
// connection's toImpl, as browser-kernel-local-frame-identity does) and counts the chain of
// lookups in flight for one frame: a lookup entered while more than FRAME_CONTEXT_CHAIN_LIMIT
// of its own are still pending is the loop, and it is refused — the pending chain settles with
// that refusal, the API call that started it fails like any unavailable frame (every APC frame
// read already answers null to a failed driver call), and the main thread is free again.
// Nothing else about the driver changes: a lookup that answers keeps answering as before.
const FRAME_CONTEXT_CHAIN_LIMIT = 24;
const guarded = new WeakSet();
const PENDING = Symbol.for('apc.frameContextGuard.pending');

export class FrameContextLoopError extends Error {
  constructor(world, frameId) {
    super(`frame context lookup looped ${FRAME_CONTEXT_CHAIN_LIMIT} times without an answer (world ${String(world)}${frameId ? `, frame ${frameId}` : ''}): the frame is unavailable`);
    this.name = 'FrameContextLoopError';
    this.code = 'frame_context_unavailable';
  }
}

// The server-side Frame prototype behind a client page, or null when the
// connection is not in-process (no toImpl) or the shape is not the driver's.
export function serverFramePrototypeOf(page) {
  try {
    const connection = page?._connection;
    if (typeof connection?.toImpl !== 'function' || typeof page.mainFrame !== 'function') return null;
    const serverMain = connection.toImpl(page.mainFrame());
    const proto = serverMain ? Object.getPrototypeOf(serverMain) : null;
    return proto && typeof proto._context === 'function' ? proto : null;
  } catch { return null; }
}

// Wrap `_context` on a prototype (the driver's Frame, or a test double).
// Returns true when the guard is installed now, false when it was already, or
// the prototype has no `_context`.
export function guardFrameContextPrototype(proto) {
  if (!proto || typeof proto._context !== 'function' || guarded.has(proto)) return false;
  const original = proto._context;
  proto._context = async function guardedContext(world, ...rest) {
    const pending = this[PENDING] ?? 0;
    if (pending > FRAME_CONTEXT_CHAIN_LIMIT) throw new FrameContextLoopError(world, this._id);
    this[PENDING] = pending + 1;
    try {
      return await original.call(this, world, ...rest);
    } finally {
      this[PENDING] = Math.max(0, (this[PENDING] ?? 1) - 1);
    }
  };
  guarded.add(proto);
  return true;
}

// Install the guard for a client page; returns 'installed', 'present' or 'unavailable'.
export function guardFrameContext(page) {
  const proto = serverFramePrototypeOf(page);
  if (proto === null) return 'unavailable';
  return guardFrameContextPrototype(proto) ? 'installed' : 'present';
}

export { FRAME_CONTEXT_CHAIN_LIMIT };
