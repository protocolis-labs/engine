// One lazy, cancellable worker per runtime. Only trusted module code is reused;
// native sessions, ports and all page-derived state remain request-scoped.
import { EventEmitter } from 'node:events';
import { Worker } from 'node:worker_threads';
const workerURL = new URL('./browser-root-closure-worker.mjs', import.meta.url);

export function createRootClosureWorkerPool({ createWorker = () => new Worker(workerURL,
  { workerData: { reusable: true }, execArgv: [] }) } = {}) {
  let worker = null, active = null, serial = 0, closed = false;
  const discard = target => {
    if (worker === target) worker = null;
    target.removeAllListeners();
    // A queued error must not become an unhandled EventEmitter error while
    // asynchronous termination is in flight.
    target.on('error', () => {});
    return Promise.resolve(target.terminate()).catch(() => {});
  };
  const spawn = () => {
      const target = worker = createWorker();
      target.on('message', message => {
        const lease = active;
        if (worker !== target || !lease || message?.id !== lease.id) return;
        // A completed response is emitted only after worker-side session
        // cleanup. Malformed replies retire the worker rather than reusing it.
        if (typeof message.result === 'string' && message.result.length <= 1_048_576) lease.finished = true;
        lease.events.emit('message', message);
      });
      target.on('error', error => {
        const lease = active; active = null;
        void discard(target);
        lease?.events.emit('error', error);
      });
      target.on('exit', code => {
        if (worker !== target) return;
        const lease = active; active = null; worker = null;
        lease?.events.emit('exit', code);
      });
      // An idle worker never keeps the owner alive.
      target.unref();
  };
  const open = ({ workerData, transferList }) => {
    if (closed || active || serial >= Number.MAX_SAFE_INTEGER) throw new Error('root_worker_unavailable');
    const reused = worker !== null;
    if (!worker) spawn();
    const target = worker, events = new EventEmitter();
    events.reused = reused;
    const lease = active = { id: ++serial, events, finished: false };
    target.ref();
    events.postMessage = message => {
      if (active !== lease || worker !== target) return;
      target.postMessage({ kind: 'continue', id: lease.id, continue: message?.continue === true });
    };
    events.finish = reusable => {
      if (active !== lease || worker !== target) return Promise.resolve();
      active = null;
      if (reusable === true && lease.finished) { target.unref(); return Promise.resolve(); }
      return discard(target);
    };
    events.terminate = () => events.finish(false);
    try { target.postMessage({ kind: 'request', id: lease.id, data: workerData }, transferList); }
    catch (error) { active = null; void discard(target); throw error; }
    return events;
  };
  // Host-only, ON-mode only: start the trusted module ahead of a gated finish
  // so its thread start-up is not paid inside that finish. No browser, page
  // or request state is involved; a failed or discarded worker is replaced on
  // the next call. Each request still owns a new session, budget and graph.
  const prewarm = () => { if (!closed && !worker) { try { spawn(); } catch { worker = null; } } };
  return Object.freeze({ open, prewarm, close() {
    closed = true;
    const target = worker, lease = active; active = null;
    if (target) void discard(target);
    lease?.events.emit('exit', 0);
  } });
}
