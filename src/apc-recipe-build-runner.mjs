// WARM RECORDING (release A), R3/R4: one worker thread that lives only while build jobs are queued. The main thread
// never waits on it: a job is a promise the recorder keeps, and an unanswered job never holds a request.
import { Worker } from 'node:worker_threads';
import { isHosted } from './apc-hosted.mjs';

const failed = reason => ({ recipe: null, digest: null, warmSteps: null, slotRecorded: null, diagnostics: [{ reason }] });

// `hold`: a test seam only (the freeze's `testHoldBuild`, the owner's APC_WARM_RECORDING_TEST_HOLD_MS): a function
// returning a promise; the job answers only after it settles, and its worker stays alive meanwhile.
export function createRecordingBuildRunner({ hold = null } = {}) {
  let worker = null, nextId = 0, stopped = false;
  const waiting = new Map();
  let live = 0;
  const failAll = reason => { for (const resolve of waiting.values()) resolve(failed(reason)); waiting.clear(); };
  function ensure() {
    if (worker) return worker;
    const current = new Worker(new URL('./apc-recipe-build-worker.mjs', import.meta.url), { workerData: { hosted: isHosted() } });
    // A worker never keeps the owner process alive by itself.
    current.unref();
    current.on('message', message => {
      const resolve = waiting.get(message?.id);
      if (resolve) { waiting.delete(message.id); resolve(message.result ?? failed('other')); }
    });
    // Only the current worker's unexpected end fails its jobs; a worker this runner ended itself had none left.
    const ended = () => { if (worker === current) { worker = null; failAll('worker'); } };
    current.on('error', ended);
    current.on('exit', ended);
    worker = current;
    return current;
  }
  function release() {
    live -= 1;
    if (live === 0 && worker) { const done = worker; worker = null; done.terminate().catch(() => {}); }
  }
  return {
    // `options` may be an async function: it runs on the main thread just before the job is posted (the recorder
    // reads the store's key there), after the test seam's hold. The worker is started at once either way.
    run(rows, options) {
      if (stopped) return Promise.resolve(failed('closed'));
      live += 1;
      const id = ++nextId;
      try { ensure(); } catch { live -= 1; return Promise.resolve(failed('worker')); }
      const held = typeof hold === 'function' ? Promise.resolve().then(hold).catch(() => {}) : Promise.resolve();
      return held.then(async () => {
        if (stopped) return failed('closed');
        const prepared = typeof options === 'function' ? await options() : options;
        if (prepared?.failed) return failed(prepared.failed);
        return new Promise(resolve => {
          waiting.set(id, resolve);
          try { (worker ?? ensure()).postMessage({ id, rows, options: prepared }); }
          catch { waiting.delete(id); resolve(failed('worker')); }
        });
      }).catch(() => failed('other')).finally(release);
    },
    stop() {
      stopped = true;
      failAll('closed');
      if (worker) { const done = worker; worker = null; done.terminate().catch(() => {}); }
    },
    alive: () => worker !== null,
  };
}
