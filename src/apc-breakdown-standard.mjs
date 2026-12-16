// BREAKDOWN36 stepper-gears at a Standard start. This private configuration never replaces the drive's config.
// Construction starts both warm exchanges synchronously, once each; the CLI settles them only after its opening
// batch. There is no request cancellation here: a late result is ignored once settlement freezes the route facts.
import { WARM_PROMPT, compactWriterOf } from './apc-fast-provider.mjs';
import { taskShapeQuestion, readTaskShape, taskConditionsQuestion, readTaskConditions } from './pure/fast-choice.mjs';
import { standardTaskShape } from './pure/breakdown.mjs';

export function startStandardGears({ configure, env, task, url = null, conditions = false, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  let config = null, chooser = null, writer = null;
  try {
    config = typeof configure === 'function' ? configure({ env, selectedMode: 'fast' }) : null;
    if (config && typeof config.then === 'function') { Promise.resolve(config).catch(() => {}); config = null; }
    if (config && typeof config === 'object' && !config.off && !config.error) {
      chooser = config.chooser ?? null;
      writer = config.compactWriter === undefined ? compactWriterOf(config) : config.compactWriter;
    }
  } catch { config = null; chooser = null; writer = null; }

  let frozen = false, settlement = null, shape = 'unknown';
  // PLAINMARK0105: the added field's answer, read beside the shape from the same reply, before the freeze only.
  let conditionsAsked = false, conditionsRead = null;
  const routes = {
    chooser: { route: chooser, status: 'none', pending: false, done: false, promise: null },
    writer: { route: writer, status: 'none', pending: false, done: false, promise: null },
  };
  const begin = (entry, work, answered) => {
    entry.pending = true;
    const fail = () => { entry.done = true; if (!frozen) entry.status = 'failed'; };
    try {
      // Invoke now, not in a Promise.then: both requests must already be in flight before opening is sent.
      const waiting = work();
      entry.promise = Promise.resolve(waiting).then(value => {
        entry.done = true;
        if (!frozen) {
          try { entry.status = answered(value) ? 'answered' : 'failed'; }
          catch { entry.status = 'failed'; }
        }
      }, fail);
    } catch { fail(); entry.promise = Promise.resolve(); }
  };
  // Standard's one warm exchange asks its own task-shape question, without page context. A direct helper caller
  // without a task retains the fixed warm exchange; the CLI always supplies its task at a Standard start.
  try {
    if (typeof task === 'string' && typeof chooser?.systemOne === 'function') {
      // PLAINMARK0105: with `conditions` (the drive's undeclared task) the one question carries task_conditions after task_shape.
      conditionsAsked = conditions === true;
      begin(routes.chooser, () => chooser.systemOne({ state: { task, url }, questions: { task_shape: taskShapeQuestion(),
        ...(conditionsAsked ? { task_conditions: taskConditionsQuestion() } : {}) } }), value => {
        if (value?.error || !value?.answers || typeof value.answers !== 'object' || Array.isArray(value.answers)) return false;
        shape = standardTaskShape(readTaskShape({ answers: value.answers }), value.answers.task_shape);
        if (conditionsAsked) conditionsRead = readTaskConditions({ answers: value.answers });
        return true;
      });
    } else if (typeof chooser?.systemOne === 'function' && typeof chooser?.warm === 'function') {
      begin(routes.chooser, () => chooser.warm(), value => value?.ok === true && !value.error);
    }
  } catch { routes.chooser.status = 'failed'; }
  try {
    if (typeof writer?.ask === 'function') {
      begin(routes.writer, () => writer.ask(WARM_PROMPT, { maxTokens: 8, purpose: 'compact_handback' }),
        value => !value?.error && typeof value?.text === 'string' && value.text.trim().length > 0);
    }
  } catch { routes.writer.status = 'failed'; }
  const warm = () => ({ chooser: routes.chooser.status, writer: routes.writer.status });
  const settle = ({ remainingMs = () => Infinity } = {}) => {
    if (settlement) return settlement;
    settlement = (async () => {
      let timer = null;
      try {
        let left;
        try { left = typeof remainingMs === 'function' ? remainingMs() : remainingMs; } catch { left = 0; }
        // Warm exchanges overlap the opening batch. From stage arrival, wait at most three more seconds,
        // even when a caller omits its wall port; unresolved routes then freeze unavailable for this stage.
        left = left > 0 ? Math.min(3000, left) : 0;
        const pending = Object.values(routes).filter(entry => entry.pending && !entry.done);
        // A start whose shape has settled CLOSED runs no breakdown, so it does not wait for the writer it will not
        // use (review A, F3: that wait measured 1.5 s; on the worker a Standard start reached its first agent call
        // 2 to 2.7 s later than 0.9.0). Already closed on arrival: no wait at all. Otherwise the same single wait
        // and the same single timer as before, with one more way out: the chooser's answer closing the gate.
        const closed = () => routes.chooser.done && routes.chooser.status === 'answered' && (shape === 'single' || shape === 'unsure');
        if (pending.length && left > 0 && !closed()) {
          const complete = Promise.all(pending.map(entry => entry.promise));
          const closing = routes.chooser.pending && !routes.chooser.done
            ? new Promise(resolve => { routes.chooser.promise.then(() => { if (closed()) resolve(); }, () => {}); }) : null;
          const exits = closing ? [complete, closing] : [complete];
          if (Number.isFinite(left)) {
            const deadline = new Promise(resolve => { timer = setTimer(resolve, Math.min(left, 2_147_483_647)); });
            await Promise.race([...exits, deadline]);
          } else await (closing ? Promise.race(exits) : complete);
        }
      } catch { /* A broken timer port cannot make a route available. Pending routes freeze as failed below. */ }
      finally {
        if (timer !== null) { try { clearTimer(timer); } catch {} }
        // A pending exchange has not answered within this stage's bound. Freeze it as failed; late callbacks may
        // settle their promises but cannot promote the record or make a route usable during/after stage output.
        for (const entry of Object.values(routes)) if (entry.pending && !entry.done) { entry.status = 'failed'; entry.late = true; }
        frozen = true;
      }
      return warm();
    })();
    return settlement;
  };
  return { config, settle, warm,
    shape: () => frozen && routes.chooser.status === 'answered' ? shape : 'unknown',
    // PLAINMARK0105: what the added field said, as the stage froze it: not_asked; late (no answer by the freeze, whenever one
    // came); error (the route failed or its answer was not an object); else the reader's plain/conditioned/unsure/missing.
    conditions: () => !conditionsAsked ? { mark: 'not_asked' } : !frozen || routes.chooser.late === true ? { mark: 'late' }
      : routes.chooser.status !== 'answered' ? { mark: 'error' } : conditionsRead ?? { mark: 'missing' },
    chooser: () => frozen && routes.chooser.status === 'answered' ? routes.chooser.route : null,
    writer: () => frozen && routes.writer.status === 'answered' ? routes.writer.route : null };
}
