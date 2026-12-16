// SHOWONCE01015 round 4 (0.10.15 item 4; the routing seat's ruling of 7 Dec 2026 on the re-check's R3-M1). IS THE BROWSER
// ALIVE, GONE, OR ONLY SLOW?
//
// A browser said to have a window is asked whether it still answers before a show goes on to it (round 2: one killed a
// moment before the show was taken at its word, and the show waited for ever). Round 2 called a browser "gone" when it
// gave no answer in 0.7 s, and the show started it again. Measured by the verifier: a live windowed browser stopped
// for 1.5 s (a swap or CPU stall on a loaded machine) was started again, a blank page in a new window, and what the
// person had typed was lost.
//
// THE RULE: a browser is started again ONLY ON EVIDENCE THAT IT DIED, never on a slow answer alone.
//   'answers'  it answered inside the bound                           the show goes on to it
//   'gone'     there is evidence of death (below)                      the show starts it again
//   'silent'   no answer by the bound, and no evidence of death       nothing is closed; the reply says so
// Evidence of death: `dead()` says so (the caller's own synchronous knowledge: the page closed, the context closed, the
// browser's connection gone), asked before the read, every 50 ms while one is out, and after each; or the read itself
// failed as CLOSED twice running, on a session of its own each time (once is not taken for it).
// A read that only comes late is waited for to the bound. This function reads nothing itself:
//   read(ms)   one question with ms to answer; resolves 'answered' | 'closed' | 'late' | 'error'
//   dead()     true where death is known
export async function browserAlive({ read, dead, deadlineAtMs, now = Date.now, pause = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  const isDead = () => { try { return dead() === true; } catch { return false; } };
  if (isDead()) return 'gone';
  let closedRunning = 0;
  for (;;) {
    const left = deadlineAtMs - now();
    if (!(left > 0)) return isDead() ? 'gone' : 'silent';
    let outcome = null;
    const asked = Promise.resolve().then(() => read(left)).then(value => { outcome = `${value}`; }, () => { outcome = 'error'; });
    while (outcome === null) {
      if (isDead()) return 'gone';
      if (now() >= deadlineAtMs) return 'silent';
      await Promise.race([asked, pause(50)]);
    }
    if (outcome === 'answered') return 'answers';
    if (isDead()) return 'gone';
    if (outcome === 'closed') { closedRunning += 1; if (closedRunning >= 2) return 'gone'; } else closedRunning = 0;
    if (outcome === 'late') return 'silent';
    await pause(Math.max(1, Math.min(150, deadlineAtMs - now())));
  }
}

// Whether an error of the browser's protocol says that what it was sent to is closed.
export function closedError(error) {
  return error?.name === 'TargetClosedError'
    || /has been closed|target closed|session closed|connection closed|browser closed|websocket (?:is not open|closed)/iu.test(`${error?.message ?? ''}`);
}
