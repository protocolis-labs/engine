// LIVEVIEW1112 (rulings 181 to 189): the one place the owner asks who has the page of its session. It holds the
// current view's lease (src/pure/view-lease.mjs: the rules, with no clock), the clock and the one timer the idle rule
// needs, and the list of agent operations that wait in the owner's queue, so that a person's press answers every one of
// them at once (ruling 181: the press, not the grant, closes the door).
//
// The owner tells it four things about its queue: an operation arrives (gate), waits (waiting), begins (began) and
// ends (ended). The view's connection tells it what the person does: press, input, stay, giveBack, and the view's own
// end. Nothing here reads a page, draws a view or knows a token.

import { createViewLease, personInControlRefusal, VIEW_LEASE_PASSIVE_OPS } from './pure/view-lease.mjs';

export function createViewControl({ now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout,
  pageFree = [], onChange = () => {} } = {}) {
  // Ruling 182: the operations that never touch a page. The Advisor's list, and the owner's own (its idle monitor's
  // passive operations and the ones it answers beside its queue), which it passes in.
  const free = new Set([...VIEW_LEASE_PASSIVE_OPS, ...pageFree]);
  const waiting = new Set();
  let lease = null, running = false, timer = null, warn = false, acted = false, serial = 0;
  const live = () => lease !== null && lease.state !== 'ended';
  const changed = () => { try { onChange(control.state); } catch { /* the view's own trouble never reaches the queue */ } };
  const disarm = () => { if (timer !== null) { clearTimer(timer); timer = null; } };
  const arm = () => {
    disarm();
    if (!live()) return;
    const at = now(), due = lease.nextTickAt(at);
    if (due === null) return;
    timer = setTimer(() => {
      timer = null;
      if (!live()) return;
      const answer = lease.tick(now());
      if (answer === 'warn' && !warn) { warn = true; changed(); }
      if (answer === 'given_back') { warn = false; changed(); }
      arm();
    }, Math.max(0, due - at));
    timer?.unref?.();
  };
  // Ruling 185: the refusal says when to come back. `error` repeats the reason for a client that prints only that.
  const refusal = () => { const answer = personInControlRefusal(); return { ...answer, error: answer.message }; };
  const refuseWaiting = () => { const all = [...waiting]; waiting.clear(); for (const refuse of all) { try { refuse(refusal()); } catch { /* one client's reply never stops another's */ } } };
  const control = {
    get state() { return live() ? lease.state : 'none'; },
    get viewSerial() { return serial; },
    // A view opens (watching). False while one is open: a second start names the first and leaves it (row 11).
    open() {
      if (live()) return false;
      if (lease !== null && lease.takePersonActed()) acted = true;
      lease = createViewLease({ now: now() }); warn = false; serial += 1;
      changed();
      return true;
    },
    // The owner's queue. gate: may this operation go on? null, or the refusal it is answered with now.
    gate(op) {
      if (!live() || free.has(op)) return null;
      return lease.admit(op) === null ? null : refusal();
    },
    pageFree(op) { return free.has(op); },
    // An admitted operation waits its turn: `refuse(answer)` answers it early if the person presses meanwhile.
    // Returns the function that takes it off the list (it began, or was answered some other way).
    waiting(refuse) { waiting.add(refuse); return () => { waiting.delete(refuse); }; },
    began() { running = true; },
    // The running operation ended (a refused or early-answered one draining at its turn says so too: only the first
    // end after a press finds a lease that was asked for).
    ended() {
      running = false;
      if (live() && lease.operationEnded(now())) { arm(); changed(); return true; }
      return false;
    },
    // The person's press on "Take control", or the engine's own ask for him (ruling 189: `apc challenge show`).
    press() {
      if (!live()) return null;
      const entered = lease.ask(now(), { running });
      if (entered === null) return null;
      refuseWaiting(); warn = false; arm(); changed();
      return entered;
    },
    // His input: true where it may go on to the page (only in control). It is also what keeps the lease.
    input() {
      if (!live() || !lease.input(now())) return false;
      if (warn) { warn = false; changed(); }
      arm();
      return true;
    },
    stay() {
      if (!live() || !lease.stay(now())) return false;
      warn = false; arm(); changed();
      return true;
    },
    // He gives the page back and keeps watching (his button; his press withdrawn before it was granted).
    giveBack(reason = 'button') {
      if (!live() || !lease.giveBack(now(), reason)) return false;
      warn = false; disarm(); changed();
      return true;
    },
    // The view ends: closed, its connection lost (ruling 186), the session ended (183), the operator's stop, or the page
    // or browser lost (184: the caller ends the lease BEFORE it recovers anything).
    end(reason = 'closed') {
      if (!live() || !lease.end(now(), reason)) return false;
      warn = false; disarm(); changed();
      return true;
    },
    // Ruling 184, for the owner's recovery: a person who has, or has asked for, the page loses the view first.
    lostPage(reason = 'page_lost') { return live() && lease.state !== 'watching' ? control.end(reason) : false; },
    // Ruling 183: a person in control keeps the session alive; a view that only watches does not.
    holdsSession() { return live() && lease.holdsSession(); },
    // Ruling 182: what the session's status adds: whether a person is in control and since when. Nothing with no view.
    status() { return live() ? lease.status() : null; },
    // Whether he has had the page since the agent's last operation, without taking it off the record.
    personHadPage() { return acted || lease?.personHadPage === true; },
    // Once, on the agent's first operation after he had the page.
    takePersonActed() {
      const had = acted || (lease !== null && lease.takePersonActed());
      acted = false;
      return had;
    },
    view(origin) { return lease === null ? null : lease.view(origin, { warn }); },
  };
  return control;
}
