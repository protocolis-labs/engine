// PROBE33: work that follows a delivered reply runs in short slices and gives way to commands. A slice is at most SLICE_MS of
// work; between slices the event loop is the commands' own (their I/O is polled before the next slice is due), and while a
// command is in flight no slice starts at all. A suspended job keeps only its iterator. One slice runs per event-loop turn,
// whichever job it belongs to, so several delivered listings do not pile into one long check phase.
import { performance } from 'node:perf_hooks';

export const SLICE_MS = 1;
// A busy loop is asked again after this long.
export const BUSY_RETRY_MS = 10;
// A command in flight holds slices back only while it is this young. One that waits on a person is not on the loop.
export const COMMAND_HOLD_MS = 250;

const open = new Map();
/** The coordinator accepted a command's connection. */
export function commandOpened(token, now = Date.now()) { open.set(token, now); }
/** Its reply is out, or the connection ended. */
export function commandAnswered(token) { open.delete(token); }
export function commandsIdle(now = Date.now()) {
  // Past the hold a command no longer counts; its entry stays until its reply or its close.
  for (const since of open.values()) if (now - since < COMMAND_HOLD_MS) return false;
  return true;
}

/** Runs a step iterator to its end without yielding to anything: the synchronous form of the same work. */
export function drainSteps(iterator) {
  let step = iterator.next();
  while (!step.done) step = iterator.next();
  return step.value;
}

const pending = new Set();
let scheduled = false;
function schedule(delay = 0) {
  if (scheduled || pending.size === 0) return;
  scheduled = true;
  const pump = () => {
    scheduled = false;
    const job = pending.values().next().value;
    if (!job) return;
    pending.delete(job);
    const state = job();
    if (state !== 'done') pending.add(job);
    schedule(state === 'busy' ? BUSY_RETRY_MS : 0);
  };
  if (delay) setTimeout(pump, delay); else setImmediate(pump);
}

/**
 * Runs `makeSteps(context)`, an iterator that yields wherever it can be suspended, in slices of at most `sliceMs`. The context's
 * `active()` is the work time the job has used so far, not the time it has waited. Answers {cancel(), done}; the promise
 * settles with the iterator's value, or null when the job was cancelled or threw.
 */
export function runInSlices(makeSteps, { idle = commandsIdle, clock = () => performance.now(), sliceMs = SLICE_MS, onSlice = null } = {}) {
  let iterator = null, activeMs = 0, sliceStart = null, finished = false, settle;
  // The longest recent step: a slice stops when another like it would cross the limit, so a slice stays within it.
  let longest = 0;
  const done = new Promise(resolve => { settle = resolve; });
  const context = { active: () => activeMs + (sliceStart === null ? 0 : clock() - sliceStart) };
  const finish = value => { finished = true; pending.delete(job); try { iterator?.return?.(); } catch { /* already over */ } iterator = null; settle(value); };
  const job = () => {
    if (finished) return 'done';
    if (!idle()) return 'busy';
    const start = clock();
    let result, now = start;
    sliceStart = start;
    try {
      iterator ??= makeSteps(context);
      do {
        result = iterator.next();
        const after = clock();
        longest = Math.max(after - now, longest * 0.95);
        now = after;
        if (result.done) break;
      } while (now - start + longest <= sliceMs && idle());
    } catch { sliceStart = null; finish(null); return 'done'; }
    const elapsed = now - start;
    sliceStart = null;
    activeMs += elapsed;
    try { onSlice?.(elapsed); } catch { /* a meter cannot stop the job */ }
    if (result.done) { finish(result.value ?? null); return 'done'; }
    return 'again';
  };
  pending.add(job);
  schedule();
  return { cancel: () => { if (!finished) finish(null); }, done };
}
