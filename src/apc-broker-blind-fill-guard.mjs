// After a secret fill, the document and the filled fields' own form routes
// stay pinned. Unrelated forms never participate. Until a new document:
// - eval/framework state stay paused; embedded state may be scrubbed only
//   after all actual filled fields disconnect;
// - sending checks each retained field owner, destination origin and method.
// APC's own internal evaluations do not pass through this guard.
export const BLIND_FILL_PAUSED_OPS = Object.freeze(new Set(['eval', 'frameworkState', 'embeddedState']));
export const FORM_SENDING_OPS = Object.freeze(new Set(['dispatch', 'runFlow', 'clickPhrase', 'submit', 'press',
  'advance', 'check', 'fill', 'search', 'drag']));
// The ops that write a vault value by their own name: their reply's `filled`
// or `pasted` says a blind fill happened. Any other op (a plain `fill` of the
// agent's own words, a check, a flow) wrote a vault value only when the owner
// noted one (a dispatch or a flow that resolved refs).
export const BLIND_FILL_OPS = Object.freeze(new Set(['brokerPrivateFill', 'brokerPrivatePaste', 'brokerPersonalFill', 'brokerFill']));
// The ops that can write a vault value at all; only they need the pre-fill
// routing baseline.
const VAULT_WRITING_OPS = Object.freeze(new Set([...BLIND_FILL_OPS, 'dispatch', 'runFlow']));
export const EVAL_PAUSED_MESSAGE = 'eval is paused on this page after a blind fill until it navigates; use read or extract';
// FRICTION01431 (item 8, the owner's report): the step to take, as its own field (the words above keep their pinned text).
// SELECTFILL01431 (ruling 7): the pause names the ops that still answer on the page, by the names they have.
// STACK .31 (stacker, SELECTFILL01431, 5 Dec 2026): both builds added this one field; it keeps SELECTFILL's words (ruling 7
// names them; FRICTION's rows check the field, not its words).
// PROPOSED (SELECTFILL01431 at the .31 stack, the stacker, 5 Dec 2026, awaiting the routing seat's word): one text for both
// rulings: SELECTFILL01431's sentence (the ops that still answer, by name) with each op as FRICTION01431's step writes it.
export const EVAL_PAUSED_NEXT = 'Look at the page with {"op":"read"}, {"op":"describe"}, {"op":"find"} or {"op":"extract"}: each still answers here, with the filled values masked. eval runs again once the page navigates.';
export const FORM_CHANGED_MESSAGE = 'A form on this page changed where it sends (action, method or target) after a blind fill. '
  + 'Nothing was sent. Use read or extract to inspect the page.';
// LINKTRAPS (2 Dec 2026): the same rule, its true cause and the next step. An agent's eval ran on this document BEFORE the
// blind fill, and the filled form sends by script (it names no address of its own), so the guard cannot tell the page's
// sending from the agent's script and never sends a broker-filled value from this document. Nothing about the form changed.
// The rule is unchanged; the words, and when they are said, are what changed (the eval's reply, a fill before typing).
export const AGENT_EVAL_BEFORE_FILL = 'agent_eval_before_fill';
export const AGENT_EVAL_FILL_CODE = 'agent_eval_before_blind_fill';
export const AGENT_EVAL_FILL_MESSAGE = 'Nothing was sent. Your own eval ran on this page before the broker filled it, and this form sends by '
  + 'script, so APC does not send a broker-filled value from this copy of the page. The form did not change.';
export const AGENT_EVAL_FILL_NEXT = 'Load the address again (navigate to it; signIn {reload:true} does it for a sign-in) and fill and press on the '
  + 'fresh page with no eval first; to wait for that page, use describe, read or waitFor {text}, never eval. If the address works '
  + 'only once (a setup, invite or e-mailed link), loading it again may spend it: get a new link first.';
export const AGENT_EVAL_NOTE = 'This page shows a sign-in or card box, and your eval ran on it: a password or card the broker fills here '
  + 'afterwards is refused (never sent) if its form sends by script. Before brokerFill or signIn, load the address again; on such '
  + 'a page wait with describe, read or waitFor {text}, never eval.';
export const AGENT_EVAL_FILL_UNTYPED_MESSAGE = 'Nothing was typed. Your own eval ran on this page before this fill, and this form sends '
  + 'by script, so APC would refuse to send a broker-filled value from this copy of the page; it stopped before typing. The form did not change.';
// The refusal a fill gives BEFORE it types a secret into such a form (brokerFill, brokerPrivateFill, signIn's boxes).
export function agentEvalUntypedRefusal(extra = {}) {
  return { ok: false, code: AGENT_EVAL_FILL_CODE, cause: AGENT_EVAL_BEFORE_FILL, error: AGENT_EVAL_FILL_UNTYPED_MESSAGE,
    next: AGENT_EVAL_FILL_NEXT, outcome: 'not_sent', retrySafe: true, ...extra, secretExposed: false };
}
export function agentEvalFillRefusal(extra = {}) {
  return { ok: false, code: 'form_changed_after_blind_fill', cause: AGENT_EVAL_BEFORE_FILL, error: AGENT_EVAL_FILL_MESSAGE,
    next: AGENT_EVAL_FILL_NEXT, ...extra, secretExposed: false };
}

// JSON commands are small, but never assume an arbitrary caller object is safe
// or cheap to traverse. Exhaustion, cycles and accessors all require a capture.
export function commandMayContainBrokerRef(command) {
  const stack = [[command, 0]], seen = new Set();
  let budget = 4096;
  try {
    while (stack.length) {
      if (--budget < 0) return true;
      const [value, depth] = stack.pop();
      if (typeof value === 'string' && value.startsWith('broker')) return true;
      if (value === null || typeof value !== 'object') continue;
      if (depth >= 32 || seen.has(value)) return true;
      seen.add(value);
      const keys = Reflect.ownKeys(value);
      if (keys.length > budget) return true;
      for (const key of keys) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !Object.hasOwn(descriptor, 'value')) return true;
        stack.push([descriptor.value, depth + 1]);
      }
    }
    return false;
  } catch { return true; }
}

export function createBlindFillGuard({ pinDocument, currentUrl = () => null, captureTimeoutMs = 10_000, noteAgentEval = async () => {} } = {}) {
  let active = null; // { pin, facts, url }
  let prepared = null;
  let evalNote = false; // LINKTRAPS: the last eval ran on a document that shows a box a broker fills
  const changed = { ok: false, code: 'form_changed_after_blind_fill', cause: 'form_changed', error: FORM_CHANGED_MESSAGE, secretExposed: false };
  const preparations = new Set();
  const release = async state => { try { await state?.pin?.dispose?.(); } catch { /* disposal reports nothing */ } };
  async function capture() {
    let expired = false, timer, pin = null;
    const fallback = () => ({ pin: null, facts: null, url: currentUrl() ?? null });
    const work = (async () => {
      try {
        pin = await pinDocument();
        if (expired) { void release({ pin }); return fallback(); }
        const facts = typeof pin.validateFilledRoutes === 'function' ? (await pin.validate(), null) : await pin.formFacts();
        if (expired) return fallback(); // Timeout already released this pin.
        if (facts !== null && typeof facts !== 'string') throw new Error('form facts unavailable');
        return { pin, facts, url: null };
      } catch { void release({ pin }); return fallback(); }
    })();
    try {
      return await Promise.race([work, new Promise(resolve => {
        timer = setTimeout(() => { expired = true; void release({ pin }); resolve(fallback()); }, captureTimeoutMs);
      })]);
    } finally { clearTimeout(timer); }
  }
  async function current(retryUnpinned = true) {
    if (active === null) return null;
    const state = active;
    if (state.pin !== null) {
      try { await state.pin.validate(); return state; } catch { /* navigated: the pause ends */ }
    } else {
      if (!retryUnpinned) return state;
      const retry = await capture();
      if (retry.pin !== null) { active = retry; return retry; }
      return state;
    }
    if (active === state) active = null;
    await state.pin?.clearEmbeddedRoutes?.();
    await release(state);
    return null;
  }
  return Object.freeze({
    async prepare(command) {
      const context = { op: typeof command?.op === 'string' ? command.op : null, pending: null };
      prepared = context;
      preparations.add(context);
      if (!VAULT_WRITING_OPS.has(context.op)) return context;
      if (['dispatch', 'runFlow'].includes(context.op) && !commandMayContainBrokerRef(command)) return context;
      // Capture before input/change listeners can change the destination.
      if (await current() === null) context.pending = await capture();
      return context;
    },
    async before(command) {
      const op = command?.op;
      if (!BLIND_FILL_PAUSED_OPS.has(op) && !FORM_SENDING_OPS.has(op)) return null;
      const state = await current(!['eval', 'frameworkState'].includes(op));
      if (state === null) {
        if (op === 'eval') {
          evalNote = false;
          const marked = await noteAgentEval([...preparations].map(context => context.pending?.pin).find(Boolean));
          evalNote = marked?.fillable === true;
        }
        return null;
      }
      if (op === 'embeddedState') {
        try { if (await state.pin?.hasConnectedFilledFields?.() === false) return null; } catch { /* unknown stays paused */ }
      }
      if (BLIND_FILL_PAUSED_OPS.has(op)) return { ok: false, code: 'eval_paused_after_blind_fill', error: EVAL_PAUSED_MESSAGE, next: EVAL_PAUSED_NEXT };
      let ownRoutes;
      try { ownRoutes = await state.pin?.validateFilledRoutes?.(); } catch { ownRoutes = false; }
      if (ownRoutes === true) return null;
      if (ownRoutes === false) {
        let cause = null;
        try { cause = await state.pin?.filledRoutesCause?.(); } catch { cause = null; }
        return cause === AGENT_EVAL_BEFORE_FILL ? agentEvalFillRefusal() : { ...changed };
      }
      let embeddedValid = true;
      try { embeddedValid = await state.pin?.validateEmbeddedRoutes?.() !== false; } catch { embeddedValid = false; }
      if (!embeddedValid) return { ...changed };
      if (state.facts === null) return { ...changed };
      let facts = null;
      try { facts = await state.pin.formFacts(); } catch { /* unreadable facts refuse below */ }
      if (facts === state.facts) return null;
      // A removed form with disconnected controls can be a same-origin SPA
      // stage. The private browser snapshot proves the node transition and
      // unchanged routing of retained forms; a plain action edit never passes.
      if (facts !== null && await state.pin.validateTransition?.() === true) {
        const next = await capture();
        if (next.pin !== null && next.facts === facts) {
          if (active === state) active = next;
          await release(state);
          return null;
        }
        await release(next);
      }
      return { ...changed };
    },
    // Owner callers pass the actual beforeWrite signal. Reply-based inference
    // remains for standalone lanes which already report completed blind fills.
    async after(response, { noted = false, writeStarted, secret = true, context = prepared } = {}) {
      const pending = context?.pending ?? null;
      const op = context?.op ?? null;
      if (prepared === context) prepared = null;
      const explicit = typeof writeStarted === 'boolean';
      const success = response && typeof response === 'object' && response.ok !== false;
      const replySays = op === null || BLIND_FILL_OPS.has(op);
      const wrote = explicit ? writeStarted : (success && ((replySays && (response.filled === true
        || (typeof response.filled === 'string' && response.filled.length > 0) || response.pasted === true)) || noted === true)
        || (pending !== null && noted === true));
      if ((wrote && secret !== false) || response?.outcome === 'unknown') {
        if (active === null) active = pending?.pin || (pending && response?.outcome === 'unknown') ? pending : await capture();
        else await release(pending);
      } else if (response?.transferId && ['broker_approval_pending', 'broker_approval_required', 'broker_relay_required'].includes(response.code)) {
        return; // Context belongs to this parked transfer, never the next op.
      } else await release(pending);
      if (context) { context.pending = null; preparations.delete(context); }
    },
    paused: () => active !== null,
    // LINKTRAPS: once, after an eval: whether its document shows a box a broker fills (the eval's reply then says the rule).
    takeEvalNote() { const note = evalNote; evalNote = false; return note ? AGENT_EVAL_NOTE : null; },
    async dispose() { const state = active; active = null; await state?.pin?.clearEmbeddedRoutes?.(); await release(state); for (const context of preparations) await release(context.pending); preparations.clear(); prepared = null; },
  });
}
