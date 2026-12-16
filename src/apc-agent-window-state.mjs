// NEWTABAGENT36 (ported onto 0.10.0 by NEWTABSTD36): the page-state guard's op classes and the stage seed, with no import.
// The drive CLI imports this file statically (it runs on every agent stage); the window rule itself
// (src/apc-agent-window-follow.mjs, which re-exports these) is loaded only when a reply names a window. So a run whose
// replies name no window resolves nothing new, in particular no breakdown module (tests/breakdown36-gears-shortgate-process).
//
// The page-state guard (review A, finding 1): ANY act on the session's document other than a look (this list, the agent
// loop's own LOOKS), a navigate, back or forward sets it once it RAN (a choice a click made, a key, a search that stayed, a
// drag, an eval, a fill...; a refused act does not: windowActRan in the rule's file), unless the act's own receipt says it
// loaded a new document; no exemption for a click whose effect read `nothing`. It clears only on a certain new document: an
// ok navigate, back or forward, or a receipt saying new_document.
// The agent loop applies the same rule on every batch (it runs before the rule's file is loaded); a test holds the two lists equal.
export const WINDOW_LOOK_OPS = Object.freeze(['describe', 'read', 'find', 'extract', 'scan', 'help', 'status', 'screenshot',
  'image', 'verify', 'waitFor', 'settle', 'finish']);
const MOVES = new Set(['navigate', 'back', 'forward']);
// (the drive's own protocol sends, which touch no page, are no acts either: a drive record's rows carry its hellos)
const PROTOCOL = new Set(['hello', 'ping', 'taskReport']);
export const windowStateAct = op => typeof op === 'string' && !WINDOW_LOOK_OPS.includes(op) && !MOVES.has(op) && !PROTOCOL.has(op);
/** The stage seed the CLI passes: an earlier agent stage of this run acted (`seen`), or the lower gears' own sends in the
 * drive record (`trace` rows `{what: 'apc', ops}`, as runFastDrive notes every send) hold an act. The record says nothing of
 * which document an act was on, so any act seeds the guard (unknown never follows). */
export const windowStateSeed = ({ seen = false, trace } = {}) => seen === true
  || (Array.isArray(trace) && trace.some(entry => entry?.what === 'apc' && Array.isArray(entry.ops) && entry.ops.some(windowStateAct)));
