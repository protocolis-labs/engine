// DRIVEDEADLINE0104: the caller's time limit for one `apc drive` (`--time-limit SECONDS`). Pure: no clock of its own, no I/O.
// The drive ends INSIDE the limit with what it has. `end` is the drive's start plus the limit, less END_RESERVE_MS kept to print
// the reply and exit (the caller's clock started before the drive's). A new step (a fast-drive step: chooser, act, look; or
// an agent turn: model call, batch, any engine look) starts only while the time left to `end` is at least that stage's step
// cost: the longest step the stage has taken so far, never less than STEP_PRIOR_MS (one model turn plus one page command,
// before any is measured). So the step that is running is never cut: the drive does not begin one it cannot finish.
export const TIME_LIMIT_MIN_S = 30;
export const TIME_LIMIT_MAX_S = 86_400;
export const END_RESERVE_MS = 5_000;
export const STEP_PRIOR_MS = 25_000;
export const TIME_LIMIT_SHORT = `--time-limit under ${TIME_LIMIT_MIN_S} s is refused: the drive could not start, take one step `
  + `(${STEP_PRIOR_MS / 1000} s) and still answer inside it (${END_RESERVE_MS / 1000} s kept to print and exit)`;
export const TIME_LIMIT_USAGE = `--time-limit takes whole seconds, ${TIME_LIMIT_MIN_S} to ${TIME_LIMIT_MAX_S}`;
// The closed words of an end the limit made. `blocked`: the latest owner reply that described the page said it is a wall.
export const TIME_LIMIT_WORDS = Object.freeze({
  out_of_time: 'out of time',
  blocked: "blocked: the page is a site's check or block page and it did not clear in the time given",
});
export const TIME_LIMIT_HANDOFF = "the caller's time limit leaves no room for another step";

// '600' -> { seconds: 600 }; a short one -> { short: true }; anything else -> { usage: true }.
export function parseTimeLimit(value) {
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,5}$/u.test(value)) return { usage: true };
  const seconds = Number(value);
  if (seconds > TIME_LIMIT_MAX_S) return { usage: true };
  if (seconds < TIME_LIMIT_MIN_S) return { short: true };
  return { seconds };
}

export const timeLimitEnd = (startedAt, seconds) => startedAt + seconds * 1000 - END_RESERVE_MS;

// One stage's step clock. step(now): a new step is about to start; the time since the previous step's start is that step's
// cost. Returns whether the new step fits. room(now): the same answer without marking a step (for a push that asks for one more
// turn). left(now): ms to `end`.
export function createStepClock(endAt, { priorMs = STEP_PRIOR_MS } = {}) {
  let last = null, longest = 0, steps = 0;
  const estimate = () => Math.max(priorMs, longest);
  const room = now => endAt - now >= estimate();
  return Object.freeze({
    step(now) {
      if (last !== null && now >= last) longest = Math.max(longest, now - last);
      last = now; steps++;
      return room(now);
    },
    room,
    left: now => endAt - now,
    estimate,
    snapshot: () => ({ steps, longestMs: longest, estimateMs: estimate() }),
  });
}

// The page a reply describes, as the owner said it: true (a wall: `walled` or `blocked`), false (a page described with no wall),
// null (this reply says nothing about the page). A view carried on a reply is read the same way.
const PAGE_OPS = new Set(['navigate', 'describe', 'read', 'back', 'forward', 'reload']);
export function replyWall(command, reply) {
  if (!reply || typeof reply !== 'object' || Array.isArray(reply)) return null;
  const walled = value => value && typeof value === 'object' && (value.walled === true || value.blocked === true);
  if (walled(reply) || walled(reply.view)) return true;
  return reply.ok === true && PAGE_OPS.has(command?.op) ? false : null;
}
