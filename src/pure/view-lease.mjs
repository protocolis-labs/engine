// LIVEVIEW1112 (design: LIVEVIEW1112-DESIGN.md section 3; the Advisor's rulings 181 to 189): who has the page of a
// viewed session, as pure rules. The owner holds one lease per session and asks it three things: may this agent
// operation begin (admit), does a person keep the session alive (holdsSession), and what does the view show (view).
// The view's own connection sends it the person's presses and input. Nothing here touches a browser, a clock or a
// timer: the caller passes the time, so the rows can test every line without one.
//
//   watching  a view is open; the agent works; the person's input is dropped.
//   asked     control was asked for (his press, or the engine's own ask: ruling 189) while one agent operation was
//             running. That one finishes; every operation that has not begun is refused from this moment (ruling 181).
//   control   the person has the page. Agent operations are refused, except the ones that never touch a page.
//   ended     the view is gone. A new view is a new lease.

export const VIEW_LEASE_IDLE_MS = 5 * 60_000;      // no input for this long gives the page back (ruling 187)
export const VIEW_LEASE_WARN_MS = 4 * 60_000;      // the bar warns from here
export const PERSON_IN_CONTROL_RETRY_MS = 15_000;  // ruling 185: when a refused agent should come back

// Ruling 182: the operations that never touch a page answer as with no view (they are how a client keeps its
// connection). The Advisor's list, each one also in the owner's own IDLE_PASSIVE_OPS.
export const VIEW_LEASE_PASSIVE_OPS = Object.freeze(new Set(['ping', 'hello', 'taskReport', 'sessions', 'session', 'settings', 'identityStatus']));

export const personInControlRefusal = () => ({ ok: false, code: 'person_in_control', retrySafe: true, retryAfterMs: PERSON_IN_CONTROL_RETRY_MS,
  message: 'A person is using this page. Nothing was done. Wait and try again.' });

// The five lines the view's bar may show (ruling 156 as extended by decision 3): four states and the one extra line.
export const VIEW_BAR = Object.freeze({
  watching: origin => `Watching ${origin}`,
  asked: () => 'Taking control after the agent\'s current step…',
  control: origin => `You are in control of ${origin}`,
  controlNote: () => 'The agent can read this page after you give it back.',
  ended: () => 'View closed',
});

const END_REASONS = new Set(['closed', 'connection_lost', 'session_ended', 'page_lost', 'browser_lost', 'stopped']);
const GIVE_BACK_REASONS = new Set(['button', 'idle', 'withdrawn']);

export function createViewLease({ now = 0 } = {}) {
  let state = 'watching', since = now, lastInput = null, personActed = false, note = null, endReason = null;
  const live = () => state !== 'ended';
  const enter = (next, at) => { state = next; since = at; };
  const lease = {
    get state() { return state; },
    // Ruling 181: the press closes the door. `running` says whether one agent operation is running right now.
    // Returns the state entered, or null where the press means nothing (not watching).
    ask(at, { running = false } = {}) {
      if (state !== 'watching') return null;
      note = null;
      if (running === true) enter('asked', at);
      else { enter('control', at); lastInput = at; }
      return state;
    },
    // The one running operation has ended: the lease that was asked for is granted.
    operationEnded(at) {
      if (state !== 'asked') return false;
      enter('control', at); lastInput = at;
      return true;
    },
    // May an agent operation that has not begun begin? null: yes. Otherwise the refusal it is answered with.
    admit(op) {
      if (state !== 'asked' && state !== 'control') return null;
      return VIEW_LEASE_PASSIVE_OPS.has(op) ? null : personInControlRefusal();
    },
    // The gate in front of the input sink: his input reaches the page only in control. It also counts as activity.
    input(at) {
      if (state !== 'control') return false;
      lastInput = at; return true;
    },
    // "Stay in control" at the warning (ruling 187).
    stay(at) {
      if (state !== 'control') return false;
      lastInput = at; return true;
    },
    // Give the page back and keep watching: his button, the idle rule, or his press withdrawn before it was granted.
    giveBack(at, reason = 'button') {
      if (!GIVE_BACK_REASONS.has(reason)) throw new TypeError('view lease: unknown give-back reason');
      if (state === 'asked') { enter('watching', at); return true; }
      if (state !== 'control') return false;
      personActed = true;
      note = reason === 'idle' ? 'idle' : null;
      enter('watching', at);
      return true;
    },
    // The caller's clock: null while nothing is due; 'warn' from four minutes without input; 'given_back' when the
    // idle rule has just given the page back (the view stays open, watching, and says so once).
    tick(at) {
      if (state !== 'control') return null;
      const idle = at - lastInput;
      if (idle >= VIEW_LEASE_IDLE_MS) { lease.giveBack(at, 'idle'); return 'given_back'; }
      return idle >= VIEW_LEASE_WARN_MS ? 'warn' : null;
    },
    // When the caller should next call tick (null: no timer is needed).
    nextTickAt(at) {
      if (state !== 'control') return null;
      return at < lastInput + VIEW_LEASE_WARN_MS ? lastInput + VIEW_LEASE_WARN_MS : lastInput + VIEW_LEASE_IDLE_MS;
    },
    // The view ends: its connection closed or was lost (ruling 186), the session ended (ruling 183), the page or the
    // browser was lost (ruling 184: the lease ends BEFORE any recovery runs), or the operator stopped it.
    end(at, reason = 'closed') {
      if (!END_REASONS.has(reason)) throw new TypeError('view lease: unknown end reason');
      if (!live()) return false;
      if (state === 'control') personActed = true;
      endReason = reason;
      enter('ended', at);
      return true;
    },
    // Ruling 183: a person in control keeps the session alive; watching alone does not.
    holdsSession() { return state === 'control'; },
    // Ruling 182: what the session's status says: that a person is in control and since when, and nothing else.
    status() { return state === 'control' ? { personInControl: true, since } : { personInControl: false }; },
    // The agent's first reply after he gave the page back says so, once.
    takePersonActed() { const acted = personActed; personActed = false; return acted; },
    get personHadPage() { return personActed; },
    // What the view draws. `warn` is the caller's last tick answer.
    view(origin, { warn = false } = {}) {
      if (state === 'watching') return { state, bar: VIEW_BAR.watching(origin), border: 'glow', takeControl: true,
        ...(note === 'idle' ? { note: 'Control went back to the agent after 5 minutes without input.' } : {}) };
      if (state === 'asked') return { state, bar: VIEW_BAR.asked(), border: 'pulse', takeControl: false };
      if (state === 'control') return { state, bar: VIEW_BAR.control(origin), note: VIEW_BAR.controlNote(), border: 'solid', takeControl: false, giveBack: true,
        ...(warn ? { warning: 'No input for 4 minutes. Control goes back to the agent in 1 minute.', stay: true } : {}) };
      return { state, bar: VIEW_BAR.ended(), border: 'none', takeControl: false, ...(endReason && endReason !== 'closed' ? { reason: endReason } : {}) };
    },
  };
  return lease;
}
