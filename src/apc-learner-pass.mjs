// Janitor-only scheduling. Foreign-only keys cannot meet the own-site gate; retained
// promotions still need evaluation when their local evidence has disappeared.
import { performance } from 'node:perf_hooks';
import { AsyncResource } from 'node:async_hooks';
import { setImmediate as yieldTurn } from 'node:timers/promises';

// Work a reply queues (the rules writes) runs after it is delivered, outside the caller's async context.
export const learnerAfterDelivery = AsyncResource.bind(callback => { setImmediate(callback); });

// A pass whose worker has not answered by then serves no learned eligibility until it answers or is killed.
export const LEARNER_ANSWER_MS = 5_000;

// Preparation only: check the clock after each bounded key, including skipped keys. The generator's final
// publication runs without a yield between the last dirty-key check and the assignment.
export async function prepareLearnerWork(work) {
  let deadline = performance.now() + 1;
  for (;;) {
    const next = work.next();
    if (next.done) return next.value;
    if (performance.now() >= deadline) { await yieldTurn(); deadline = performance.now() + 1; }
  }
}

export async function evaluateLearnerPass({ live, scanned, states, keyOfRule, evaluate }) {
  // Local halves are bounded. Snapshot their keys because live writes can move a key
  // while this pass yields. Bound the state iterator to avoid following new promotions.
  const local = [...live.keys(), ...scanned.keys()];
  const rules = states.entries(), ruleCount = states.size, seen = new Set();
  function* candidates() {
    yield* local;
    for (let i = 0; i < ruleCount; i++) {
      const next = rules.next();
      if (next.done) break;
      const [id, rule] = next.value;
      yield rule.state === 'promoted' ? keyOfRule(id) : null;
    }
  }
  if (!local.length && !ruleCount) return;
  await yieldTurn();
  let steps = 0, deadline = performance.now() + 1;
  for (const id of candidates()) {
    if (id !== null && !seen.has(id)) { seen.add(id); evaluate(id); }
    // Count skipped states too: a large demoted set must also let replies through.
    if (++steps >= 16 || performance.now() >= deadline) {
      await yieldTurn(); steps = 0; deadline = performance.now() + 1;
    }
  }
}
