import { Worker } from 'node:worker_threads';

// One worker per log, serialized by its janitor. A crash never publishes partial state.
export function learnerWorker({ url = new URL('./apc-learner-worker.mjs', import.meta.url) } = {}) {
  let worker = null, sequence = 0, closed = false;
  const pending = new Map();
  const fail = instance => {
    if (worker !== instance) return;
    worker = null;
    for (const job of pending.values()) { clearTimeout(job.timer); job.resolve(null); }
    pending.clear();
    void instance.terminate();
  };
  return Object.freeze({
    run(input, transfer = []) {
      if (closed) return Promise.resolve(null);
      if (!worker) {
        try { worker = new Worker(url); } catch { return Promise.resolve(null); }
        const instance = worker;
        instance.on('error', () => fail(instance));
        instance.on('exit', () => fail(instance));
        instance.on('message', result => {
          const job = pending.get(result.id); if (!job) return;
          pending.delete(result.id); clearTimeout(job.timer);
          job.resolve(result.failed ? null : result);
          if (!pending.size) instance.unref();
        });
        instance.unref();
      }
      const instance = worker, id = ++sequence;
      instance.ref();
      return new Promise(resolve => {
        const timer = setTimeout(() => fail(instance), 120_000); timer.unref();
        pending.set(id, { resolve, timer });
        try { instance.postMessage({ id, input }, transfer); } catch { fail(instance); }
      });
    },
    close() { closed = true; if (worker) fail(worker); },
  });
}
