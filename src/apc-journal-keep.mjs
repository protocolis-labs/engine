// What a session's journal keeps while detailed rows are off.
//
// Kept, always: every row the screens, `status`, the `journal` command and recovery read: each action and its
// outcome, finishes, closes, sign-ins, settings an agent changed, losses of the browser.
// Not kept while detailed rows are off:
//   - a row for a call that only asks how the session is (a status check, a screen's poll, a keep-alive), unless the
//     page is on a site no row has named yet (recovery after a crash reads which sites a session was on);
//   - the detailed record made for every reply. In its place one small row is written for a caller when what
//     `status` shows of that caller changes, holding exactly what `status` reads and nothing else.
// With detailed rows on, everything is written as before.
import { projectCapabilityRow } from './apc-capability-status.mjs';

// Calls that only ask about the session. None of them is an action, and no screen reads their rows.
export const JOURNAL_STATUS_CALLS = Object.freeze(['ping', 'hello', 'status', 'sessions', 'journal', 'profile', 'help', 'capability']);
// A `session` call that changes nothing has none of these.
const SESSION_CHANGES = ['closeIn', 'closeAt', 'idle'];
const CALLERS_REMEMBERED = 256;
const ASK_EVERY_MS = 15_000;

// The small row for one caller: the members `status` reads, in the shape it reads them in.
export function slimCapabilityRow(row) {
  const status = projectCapabilityRow(row);
  if (status === null) return null;
  return {
    caller: status.caller, kind: typeof row?.kind === 'string' && !row.kind.startsWith('option-') ? row.kind : 'reply',
    current: { class: status.class, boundBy: status.boundBy, ...(status.binding !== undefined ? { binding: status.binding } : {}),
      ...(status.provenance !== undefined ? { provenance: status.provenance } : {}), epoch: status.epoch,
      ...(status.mode !== undefined ? { mode: status.mode } : {}), ambiguous: status.ambiguous },
    ...(status.modeChoice !== undefined ? { modeChoice: status.modeChoice } : {}),
    ...(status.driveRevocation !== undefined ? { driveRevocation: status.driveRevocation } : {}),
  };
}

/**
 * createJournalKeep({ diagnostics, clock })
 *   diagnostics   a function: whether detailed rows are on. Asked again at most every fifteen seconds, so a person's
 *                 change takes hold in a running session. If it cannot be asked, detailed rows count as off.
 * Gives { detailed(), row(op, command, origin), capability(row) }:
 *   row          whether the ordinary row of a call is written (`origin`: the site the row names, if it names one)
 *   capability   what is written for a reply's detailed record: the record itself, the small row, or null (nothing)
 */
export function createJournalKeep({ diagnostics = () => false, clock = Date.now } = {}) {
  let on = false, asked = -Infinity, named = null;
  const shown = new Map();
  // (When a caller's routing was taken back, what status reads of it holds the time it was read at: not a change.)
  const timeless = (key, value) => (key === 'at' ? undefined : value);
  const detailed = () => {
    const now = clock();
    if (now - asked >= ASK_EVERY_MS || now < asked) {
      asked = now;
      try { on = diagnostics() === true; } catch { on = false; }
    }
    return on;
  };
  return {
    detailed,
    row(op, command = null, origin = null) {
      const site = typeof origin === 'string' && origin !== '' ? origin : null;
      const asks = op === 'session' ? command !== null && typeof command === 'object' && !SESSION_CHANGES.some(key => command[key] !== undefined)
        : JOURNAL_STATUS_CALLS.includes(op);
      const kept = detailed() || !asks || (site !== null && site !== named);
      if (kept && site !== null) named = site;
      return kept;
    },
    capability(row) {
      if (detailed()) return row;
      // (A row that says two callers were taken for one is rare, and `status` reads it as it is.)
      if (row?.collision) return row;
      const slim = slimCapabilityRow(row);
      if (slim === null) return null;
      const text = JSON.stringify(slim, timeless);
      if (shown.get(slim.caller) === text) return null;
      shown.delete(slim.caller);
      shown.set(slim.caller, text);
      if (shown.size > CALLERS_REMEMBERED) shown.delete(shown.keys().next().value);
      return slim;
    },
  };
}
