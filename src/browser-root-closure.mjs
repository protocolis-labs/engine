// D-311 A1/SR3, host-only final-agreement bridge. The host owns policy, binding
// and the trusted worker module descriptor; these are never agent/page input.
import { Worker, MessagePort } from 'node:worker_threads';
import { ROOT_CLOSURE_TOTAL_BUDGET_MS, ROOT_CLOSURE_DEADLINE_MS, rootClosureNow, rootClosurePolicy, FIELDS,
  freeze, bindingValid, same, bindingCopy, contextKey, heuristicFacts, fallback } from './browser-root-closure-data.mjs';
export { ROOT_CLOSURE_TOTAL_BUDGET_MS, ROOT_CLOSURE_DEADLINE_MS, rootClosureNow, rootClosurePolicy };
const workerURL = new URL('./browser-root-closure-worker.mjs', import.meta.url);
const isGeneration = value => Number.isSafeInteger(value) && value >= 0;

// Bound host descriptors before Worker structuredClone. Large page replies
// belong exclusively in the worker, never in its constructor's input.
function boundedHostCopy(value) {
  let nodes = 0, chars = 0;
  const seen = new Set(), transferList = [];
  const visit = (v, depth = 0) => {
    if (++nodes > 4096 || depth > 32) throw new Error('host descriptor cap');
    if (v === null || typeof v === 'boolean' || typeof v === 'number') return v;
    if (typeof v === 'string') {
      if (v.length > 32768 || (chars += v.length) > 65536) throw new Error('host descriptor cap');
      return v;
    }
    if (v instanceof MessagePort) { if (!transferList.includes(v)) transferList.push(v); return v; }
    if (v instanceof SharedArrayBuffer && v.byteLength <= 256) return v;
    if (!v || typeof v !== 'object' || seen.has(v)) throw new Error('host descriptor invalid');
    if (!Array.isArray(v) && ![Object.prototype, null].includes(Object.getPrototypeOf(v))) throw new Error('host descriptor invalid');
    if (Array.isArray(v) && v.length > 4096) throw new Error('host descriptor cap');
    seen.add(v);
    const out = Array.isArray(v) ? [] : Object.create(null);
    for (const key in v) if (Object.hasOwn(v, key)) {
      if (key.length > 256 || (chars += key.length) > 65536) throw new Error('host descriptor cap');
      const d = Object.getOwnPropertyDescriptor(v, key);
      if (!d || !Object.hasOwn(d, 'value')) throw new Error('host descriptor accessor');
      out[key] = visit(d.value, depth + 1);
    }
    seen.delete(v);
    return out;
  };
  return { value: visit(value), transferList };
}
function measurementCopy(m) {
  const locator = input => {
    if (!input || typeof input.nodeName !== 'string' || input.nodeName.length > 64
      || !Array.isArray(input.path) || input.path.length > 400
      || !input.path.every(p => typeof p === 'string' && /^(?:c(?:0|[1-9][0-9]{0,5})|s0)$/u.test(p))) return null;
    return { nodeName: input.nodeName, path: [...input.path] };
  };
  const n = m.neighbourhood;
  const binding = bindingCopy(m.binding);
  for (const key of FIELDS) {
    const value = binding[key];
    if (typeof value === 'string' ? value.length > 8192 : !['number','boolean'].includes(typeof value)) binding[key] = null;
  }
  return { binding, final: m.final === true, agreeing: m.agreeing === true,
    sequence: isGeneration(m.sequence) ? m.sequence : null, addedMs: Number.isFinite(m.addedMs) ? m.addedMs : null,
    // What the caller allows this read (the rest of the finish's total ceiling); never more than the read's own deadline.
    budgetMs: Number.isFinite(m.budgetMs) && m.budgetMs >= 0 ? Math.min(m.budgetMs, ROOT_CLOSURE_DEADLINE_MS) : ROOT_CLOSURE_DEADLINE_MS,
    neighbourhood: n ? { schema: n.schema === 'apc-root-heuristic.v1' ? n.schema : null,
      available: n.available === true, complete: n.complete === true,
      target: locator(n.target), region: locator(n.region),
      // R3's element-tree fence, when its projection supplied one (TDW2).
      ...(n.structure?.schema === 'apc-element-tree.v1' && n.structure.complete === true
        && ['elements','a','b'].every(k => Number.isSafeInteger(n.structure[k]) && n.structure[k] >= 0)
        ? { structure: { schema: n.structure.schema, complete: true, elements: n.structure.elements, a: n.structure.a, b: n.structure.b } } : {}),
      ...Object.fromEntries(['possibleClosedCount','relevantPossibleClosedCount','openRootCount','unavailableFrameCount']
        .map(k => [k, isGeneration(n[k]) ? n[k] : null])) } : null };
}
const policyKey = p => JSON.stringify([p.method, p.itemsOnly, p.measured, p.reasons]);
function policyCopy(p) {
  if (!p || !isGeneration(p.generation) || !['pierce','opaque-host-heuristic'].includes(p.method)
    || !Array.isArray(p.reasons ?? []) || (p.reasons?.length ?? 0) > 16
    || (p.reasons ?? []).some(r => typeof r !== 'string' || r.length > 128)) return null;
  return freeze({ generation: p.generation, method: p.method, itemsOnly: p.itemsOnly === true,
    measured: p.measured === true, reasons: [...(p.reasons ?? [])] });
}
export function createRootClosureProducer({ sessionWorker, current, currentPolicy, timeoutMs = ROOT_CLOSURE_DEADLINE_MS, workerPool } = {}) {
  const transactions = new Map(), branded = new WeakMap();
  let highestSequence = -1;
  // Diagnostic default preserves r1's explicit unmeasured boundary; a live
  // integrating owner supplies currentPolicy, with monotonically increasing
  // generations. request.policy is only the legacy host policy update route.
  let authority = policyCopy({ generation: 0, method: 'pierce', reasons: [] });
  let lastPolicy = currentPolicy ? null : authority, authorityInvalid = false;
  const readCurrent = () => { try { return current?.(); } catch { return null; } };
  const readPolicy = requestPolicy => {
    let p;
    try {
      if (currentPolicy) p = policyCopy(currentPolicy());
      else if (requestPolicy) {
        const supplied = policyCopy({ generation: requestPolicy.generation ?? authority.generation, method: requestPolicy.method,
          itemsOnly: requestPolicy.itemsOnly, measured: requestPolicy.measured, reasons: requestPolicy.reasons });
        if (!supplied) p = null;
        else {
          // Legacy policies previously had no generation. Assign a new local
          // generation on any policy change, including disable then enable.
          const generation = Math.max(authority.generation + (policyKey(supplied) !== policyKey(authority) ? 1 : 0), supplied.generation);
          p = authority = freeze({ ...supplied, generation });
        }
      } else p = authority;
    } catch { p = null; }
    if (!p || lastPolicy && p.generation < lastPolicy.generation
      || (lastPolicy && p.generation === lastPolicy.generation && policyKey(p) !== policyKey(lastPolicy))) {
      authorityInvalid = true;
      return null;
    }
    // Once a bad authoritative generation is observed, require a newer one.
    if (authorityInvalid && lastPolicy && p.generation <= lastPolicy.generation) return null;
    authorityInvalid = false; lastPolicy = p;
    return p;
  };
  const seal = (result, m, policy) => {
    const value = freeze({ ...result, policyGeneration: policy?.generation ?? null,
      rootPresence: { ...result.rootPresence, policyGeneration: policy?.generation ?? null } });
    branded.set(value, { binding: m?.binding, context: contextKey(m), addedMs: m?.addedMs,
      policyGeneration: policy?.generation ?? null, policyKey: policy ? policyKey(policy) : null });
    return value;
  };
  const policyReason = (policy, generation) => !policy ? 'root_policy_unavailable'
    : policy.method !== 'pierce' || policy.itemsOnly ? 'SR3_pierce_disabled'
      : policy.generation !== generation ? 'root_policy_revoked' : null;
  const consume = (result, measurement) => {
    const policy = readPolicy(), bound = branded.get(result);
    const m = measurementCopy(measurement ?? {});
    const reason = policyReason(policy, bound?.policyGeneration);
    if (reason) return seal(fallback(m, reason, result?.metrics), m, policy);
    if (!bound || !same(bound.binding, m.binding) || m.sequence !== bound.binding.measurementSequence
      || bound.context !== contextKey(m) || bound.addedMs !== m.addedMs || !same(bound.binding, readCurrent()))
      return seal(fallback(m, 'root_binding_changed', result?.metrics), m, policy);
    return result;
  };
  const acquire = request => {
    // Off and all non-finish operations touch no clocks, policy or host ports.
    if (request?.mode !== 'on' || request.op !== 'finish' || request.gated !== true) return null;
    const start = rootClosureNow();
    const policy = readPolicy(request.policy);
    const original = request.measurement;
    const m = measurementCopy(original ?? {});
    const metrics = () => { const addedMs = rootClosureNow() - start; return { addedMs,
      totalAddedMs: Number.isFinite(m.addedMs) ? m.addedMs + addedMs : null, payloadBytes: null }; };
    const refuse = reason => Promise.resolve(seal(fallback(m, reason, metrics()), m, readPolicy()));
    if (!original || m.final !== true || m.agreeing !== true || !bindingValid(m.binding) || m.sequence !== m.binding.measurementSequence)
      return refuse('final_agreeing_measurement_unavailable');
    if (!same(m.binding, readCurrent())) return refuse('root_binding_changed');
    const key = JSON.stringify(FIELDS.map(k => m.binding[k]));
    const existing = transactions.get(key);
    const disabled = policyReason(policy, policy?.generation);
    if (existing) {
      if (disabled || existing.policyGeneration !== policy?.generation) {
        existing.revoked = true;
        return refuse(disabled ?? 'root_policy_revoked');
      }
      if (existing.revoked) return refuse('root_policy_revoked');
      return existing.promise.then(result => consume(result, m));
    }
    if (m.sequence <= highestSequence) return refuse('root_transaction_expired');
    highestSequence = m.sequence;
    const transaction = { policyGeneration: policy?.generation, revoked: Boolean(disabled), promise: null };
    transactions.set(key, transaction);
    if (transactions.size > 128) transactions.delete(transactions.keys().next().value);
    transaction.promise = disabled ? refuse(disabled) : run(m, policy, start, transaction);
    return transaction.promise;
  };
  function run(m, policy, start, transaction) {
    // m.addedMs is what this read has already spent of its allowance (session and identity) before the worker.
    const budget = Number.isFinite(m.addedMs) && m.addedMs >= 0 && Number.isFinite(timeoutMs)
      ? Math.min(ROOT_CLOSURE_DEADLINE_MS, timeoutMs, m.budgetMs - m.addedMs) : 0;
    let worker, timer, settled = false, payloadBytes = null, payloadBytesLowerBound = null;
    const metrics = () => { const addedMs = rootClosureNow() - start; return { addedMs,
      totalAddedMs: m.addedMs + addedMs, payloadBytes, payloadBytesLowerBound, executionBoundary: worker ? 'worker' : 'unavailable',
      workerReused: worker?.reused === true, coldStartIncluded: true }; };
    return new Promise(resolve => {
      const complete = (result, workerCompleted = false) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (worker) { worker.removeAllListeners('message');
          void (worker.finish ? worker.finish(workerCompleted) : worker.terminate()).catch(() => {}); }
        const latest = readPolicy();
        const revoked = policyReason(latest, policy.generation);
        if (revoked || transaction.revoked) { transaction.revoked = true; result = fallback(m, revoked ?? 'root_policy_revoked'); }
        else if (!same(m.binding, readCurrent())) result = fallback(m, 'root_binding_changed');
        else if (rootClosureNow() - start >= budget && budget > 0) result = fallback(m, 'root_acquisition_timeout');
        resolve(seal({ ...result, heuristic: result.heuristic ?? heuristicFacts(m.neighbourhood), metrics: metrics() }, m, latest));
      };
      if (!(budget > 0)) { complete(fallback(m, 'root_acquisition_budget')); return; }
      if (!sessionWorker || typeof sessionWorker.moduleURL !== 'string' || sessionWorker.moduleURL.length > 8192) {
        complete(fallback(m, 'root_execution_boundary_unavailable')); return;
      }
      let descriptor;
      try { descriptor = boundedHostCopy(sessionWorker); }
      catch { complete(fallback(m, 'root_host_descriptor_cap')); return; }
      // Reserve time for terminate dispatch, compact receipt/brand and return.
      // Cold startup is included; no hidden worker prewarm or free input copy.
      const deadline = start + Math.max(0, budget - 8);
      const remaining = deadline - rootClosureNow();
      if (remaining <= 0) { complete(fallback(m, 'root_acquisition_timeout')); return; }
      timer = setTimeout(() => complete(fallback(m, 'root_acquisition_timeout')), remaining);
      try {
        const options = { workerData: { sessionWorker: descriptor.value, measurement: m, start, deadline }, transferList: descriptor.transferList, execArgv: [] };
        worker = workerPool ? workerPool.open(options) : new Worker(workerURL, options);
        worker.on('message', message => {
          if (settled) return;
          const latest = readPolicy();
          const revoked = policyReason(latest, policy.generation);
          if (revoked) { complete(fallback(m, revoked)); return; }
          if (!same(m.binding, readCurrent())) { complete(fallback(m, 'root_binding_changed')); return; }
          if (message?.checkpoint === true) { worker.postMessage({ continue: true }); return; }
          // CERT9-d-5: the receipt may hold up to 2,048 author roots (ROOT_PRESENCE_CAPS): 1 MiB, the projection's own
          // payload ceiling (was 64 KiB, which 320 open roots already exceed).
          if (typeof message?.result !== 'string' || message.result.length > 1_048_576) {
            complete(fallback(m, 'root_receipt_cap')); return;
          }
          payloadBytes = Number.isFinite(message.payloadBytes) ? message.payloadBytes : null;
          payloadBytesLowerBound = Number.isFinite(message.payloadBytesLowerBound) ? message.payloadBytesLowerBound : null;
          try { complete(JSON.parse(message.result), true); }
          catch { complete(fallback(m, 'root_acquisition_failed')); }
        });
        worker.once('error', () => complete(fallback(m, 'root_acquisition_failed')));
        worker.once('exit', () => { if (!settled) complete(fallback(m, 'root_acquisition_failed')); });
      } catch { complete(fallback(m, 'root_acquisition_failed')); }
    });
  }
  return Object.freeze({ acquire, consume });
}
