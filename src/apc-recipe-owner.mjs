import { createHash, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { validateRecipe, warmRecipeValidator, recipeDigest, recipeSettleMayAct } from './apc-recipe.mjs';
import { checkStep, projectWitness, recipeLocationMatches, actedAnywhere, isReadOnlyCommand, isPassiveCommand, isRecipeReadCommand, RECIPE_DIAGNOSTIC_OPS } from './apc-recipe-replay.mjs';
import { commandMayContainBrokerRef } from './apc-broker-blind-fill-guard.mjs';
import { prepareAgentCommand, AGENT_PAGE_FREE_OPS } from './apc-agent-command.mjs';
import { recipeRefusalReason } from './apc-recipe-store.mjs';
import { bindRecipePinShapeKey } from './apc-recipe-runtime.mjs';
import { recipeSlotDigests } from './apc-recipe-slot-shapes.mjs';
import { recipePageBlocked } from './apc-recipe-page-state.mjs';
import { sendContinuation } from './pure/send-continuation.mjs';

const OPS = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'fill', 'check', 'search', 'refine',
  'scroll', 'hover', 'waitFor', 'dismiss', 'dismissConsent', 'submit', 'press', 'read', 'describe', 'find', 'extract']);
const META = new Set(['replay', 'id', 'expect', 'lease', 'presentation', 'consumerId', 'invocationId']);
const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
const ordinary = command => Object.fromEntries(Object.entries(command).filter(([key]) => !META.has(key)));
const digest = command => createHash('sha256').update(JSON.stringify(canonical(ordinary(command)))).digest('hex');
const refuse = reason => ({ ok: false, acted: false, code: 'replay_refused', reason });
const place = url => { try { return new URL(url); } catch { return null; } };
const matches = recipeLocationMatches;
const containsSlot = value => !!value && typeof value === 'object' && (Object.hasOwn(value, '$slot') || Object.values(value).some(containsSlot));
const replaced = (before, after) => ['kernelEpoch', 'documentGeneration'].some(key => before?.[key] !== undefined && before[key] !== after?.[key]);
const revision = state => ({ kernelEpoch: state?.kernelEpoch, documentGeneration: state?.documentGeneration });
const expectedAt = (recipe, k) => recipe.steps[k - 1]?.shapes?.before
  ?? recipe.steps.slice(k - 1).find(step => step.shapes?.before)?.shapes.before
  ?? recipe.steps.slice(0, k - 1).findLast(step => step.shapes?.after)?.shapes.after;
const barrierFix = k => `step ${k} is yours to do (send, secret or your step); the procedure ends there`;
// WARM RECORDING (release A, brief v1.5 V1): an AUTOMATIC recording is used only as its opening, up to its first
// barrier, in replay as in the offer: it ends there with no send words and no way to continue past it.
const openingBarrier = recipe => { const k = recipe.steps.findIndex(step => step.barrier); return k >= 0 ? k + 1 : null; };
const openingFix = k => `step ${k} is yours to do; this recording ends there`;
// Send continuation (17 Oct 2026; src/pure/send-continuation.spec.md).
const continuesAfter = (recipe, k) => {
  const step = recipe?.steps?.[k - 1];
  return !!step?.barrier && sendContinuation({ op: 'offers', kind: step.barrier.kind, bound: !!step.template, act: step.template?.op ?? null,
    k, steps: recipe.steps.length }).continues === true;
};
const sendFix = ({ k, op, steps }) => sendContinuation({ op: 'resume', k, steps, handed: op, agent: null,
  page: { handback: {}, before: null, after: null, now: {} } }).fix ?? barrierFix(k);
const HELD_CRITERIA = new Set(['applied', 'inside', 'already', 'earlier']);
function confirmedReceipt(command, reply) {
  const r = reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply ?? {};
  const receipt = { ok: r.ok === true, sent: r.sent === true, activated: r.activated === true, pressed: r.pressed === true,
    layerGone: r.layerGone === true || (Array.isArray(r.closed) && r.closed.length > 0 && !r.blocking && !r.stillCovering
      && !r.remaining && r.complete !== false && actedAnywhere(r) !== 'unknown'),
    filled: r.filled === true || r.readback === true, searched: typeof r.searched?.by === 'string',
    held: Array.isArray(r.criteria) && r.criteria.length > 0 && r.criteria.every(item => HELD_CRITERIA.has(item?.status)),
    checked: typeof r.checked === 'boolean' ? r.checked : null, wanted: typeof command?.checked === 'boolean' ? command.checked : null };
  return sendContinuation({ op: 'confirmed', act: command?.op, receipt }).confirmed === true;
}
const identity = state => ({ ...revision(state), ...(typeof state?.navigationPending === 'boolean' ? { navigationPending: state.navigationPending } : {}),
  writes: state?.observable === true && Number.isSafeInteger(state.sequence) ? state.sequence : null });
const ACT_GAPS = new Set(['agent_js', 'agent_step', 'unwitnessed', 'page_literal']);
function bind(value, slots) {
  if (Array.isArray(value)) return value.map(child => bind(child, slots));
  if (!value || typeof value !== 'object') return value;
  if (Object.hasOwn(value, '$slot')) return structuredClone(slots[value.$slot]);
  if (Object.hasOwn(value, '$url')) {
    const spec = value.$url, url = new URL(spec.origin);
    url.pathname = spec.path.map(part => encodeURIComponent(String(bind(part, slots)))).join('/');
    for (const pair of spec.query) url.searchParams.append(String(bind(pair.key, slots)), String(bind(pair.value, slots)));
    if (spec.hash) url.hash = String(bind(spec.hash, slots));
    return url.href;
  }
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, bind(child, slots)]));
}
// The op context tracks input across the whole pipeline, including nested
// operations. Receipts may report uncertainty, but their per-op field names
// cannot establish whether input was dispatched.
function receiptActed(command, reply, input) {
  if (input?.acted === 'unknown' || typeof input?.acted === 'boolean') return input.acted;
  const reported = actedAnywhere(reply);
  // Direct module callers have no runtime context. Only an explicit acted
  // stamp or a read-only command can then establish a known non-act.
  return reported ?? (isReadOnlyCommand(command) ? false : 'unknown');
}

// Only the owner can carry proof between run tokens. Continuations hold hashes
// and verdicts, never bound commands or slot values. Old tokens stay stopped
// even after their continuation is released or evicted.
export function createRecipeOwner({ store, now = Date.now, ttlMs = 120_000, maxRuns = 64, maxSafetyLocks = 64, continuationTtlMs = 600_000, mode = 'always' } = {}) {
  const runs = new Map(), continuations = new Map(), safetyLocks = new Map(), safetyWrites = new Set();
  let foreign = 0, gapWork = 0, pageOperations = 0;
  const count = async (run, kind) => {
    try {
      const result = await store.count(run.id, kind);
      if (result?.ok === false) console.error(`recipe counter persistence failed: ${kind} ${result.reason}`);
      return result;
    } catch (error) { console.error(`recipe counter persistence failed: ${kind} ${error.code ?? 'store_io'}`); }
  };
  const acceptedResume = held => held?.safety ? (held.freshAllowed ? { from: 1 } : null)
    : held?.barrier ? null : held ? { from: held.from, ...(held.lookFirst ? { lookFirst: true } : {}) } : { from: 1 };
  function trimSafetyLocks() {
    for (const [key, lock] of safetyLocks) {
      if (safetyLocks.size <= maxSafetyLocks) break;
      if (lock.persisted) safetyLocks.delete(key);
    }
  }
  function persistSafetyLock(id, held) {
    if (held.persisted || held.writing || typeof store.setSafetyLock !== 'function') return;
    const writing = (async () => {
      for (let attempt = 0; attempt < 3; attempt++) {
        if (attempt) await delay(25 * 2 ** (attempt - 1));
        try {
          if ((await store.setSafetyLock(id, held.safety))?.ok === true) {
            held.persisted = true; trimSafetyLocks(); return;
          }
        } catch { /* Retain the lock and retry at the next expire/setup seam. */ }
      }
      console.error('recipe safety lock persistence failed; retaining in-memory lock');
    })();
    held.writing = writing;
    safetyWrites.add(writing);
    void writing.finally(() => { held.writing = null; safetyWrites.delete(writing); });
  }
  function lockSafety(id, reason, persist = true) {
    continuations.delete(id);
    const held = { safety: reason, freshAllowed: false, persisted: !persist };
    safetyLocks.delete(id); safetyLocks.set(id, held);
    trimSafetyLocks();
    for (const run of runs.values()) if (run.id === id) { run.passes.clear(); run.invalidated = true; }
    if (persist) persistSafetyLock(id, held);
  }
  function close(run, kind) {
    if (run.closed) return;
    if (kind === 'abandoned' && !run.pending && !run.stopped && !run.invalidated && run.recipe && run.next > 1 && run.foreign === foreign) remember(run, run.next, false);
    run.closed = kind; clearTimeout(run.timer);
    run.inFlight = run.pending ? { ...run.pending, expectedLanding: !run.pending.look
      && (run.steps?.[run.pending.k - 1]?.command?.op === 'navigate' || run.recipe?.steps[run.pending.k - 1]?.landed === true) } : null;
    run.steps = null; run.pins = null; run.recipe = null; run.pending = null; run.slotDigests = null;
    if (run.source && continuations.get(run.id) === run.source) continuations.delete(run.id);
    run.counting = count(run, kind === 'handback' && run.callerVaried === true && !run.passes?.size ? 'abandoned' : kind);
  }
  function remember(run, k, acted, safety = null) {
    for (const other of runs.values()) if (other !== run && other.id === run.id && !other.closed) other.invalidated = true;
    const held = { from: acted === false ? k : k + 1, lookFirst: acted !== false || Boolean(run.sendLook) && run.look === true,
      passes: [...run.passes], agentSteps: [...run.agentSteps], uncertifiable: run.uncertifiable || acted !== false,
      bindingDigest: run.bindingDigest, recordDigest: run.recordDigest, foreign: run.foreign,
      lastSequence: run.lastSequence, lastState: run.lastState, expiresAt: now() + continuationTtlMs,
      ...(run.sendLook && run.look ? { agentSend: run.sendLook } : {}), ...(safety ? { safety, freshAllowed: false } : {}) };
    continuations.delete(run.id);
    if (safety) {
      // Continuation churn cannot release a safety lineage. Safety records have
      // their own bounded capacity and no bindings or retained page content.
      lockSafety(run.id, safety);
    } else continuations.set(run.id, held);
    while (continuations.size > maxRuns) continuations.delete(continuations.keys().next().value);
    return held;
  }
  function reachedStop(run) {
    const next = run.steps?.[run.next - 1];
    if (!run.look && (next?.gap || next?.barrier)) {
      run.stop = { k: run.next, reason: next.barrier?.kind === 'credential' ? 'credential_barrier' : 'recipe_barrier' };
      if (run.foreign === foreign) {
        const held = remember(run, run.next, true);
        if (next.barrier) {
          held.barrier = run.next;
          if (next.command && continuesAfter(run.recipe, run.next)) {
            held.send = { k: run.next, op: next.command.op, steps: run.recipe.steps.length, digest: digest(next.command),
              agent: null, before: null, after: null };
            held.uncertifiable = run.uncertifiable;
            run.stop.send = { k: run.next, op: next.command.op, steps: run.recipe.steps.length };
            run.send = { k: run.next, resume: { from: run.next + 1, lookFirst: true } };
          }
        } else {
          held.gapRead = next.gap === 'unwitnessed' && next.gapClass === 'read';
          held.gap = run.next; held.gapWork = gapWork; held.gapPageOperations = pageOperations;
          held.uncertifiable = run.uncertifiable;
          run.gap = { k: run.next, kind: next.gap, resume: { from: run.next + 1, lookFirst: true } };
        }
      }
      close(run, next.barrier ? 'barrier' : 'gap');
    }
  }
  async function expire() {
    for (const [id, held] of safetyLocks) persistSafetyLock(id, held);
    for (const [id, held] of continuations) if (!held.safety && now() >= held.expiresAt) continuations.delete(id);
    for (const run of runs.values()) if (!run.closed && now() >= run.expiresAt) close(run, 'abandoned');
    await Promise.all([...runs.values()].map(run => run.counting).concat([...safetyWrites]));
  }
  function lookup(token) {
    const run = runs.get(token);
    if (!run) return { error: refuse('run_unknown') };
    if (!run.closed && now() >= run.expiresAt) close(run, 'abandoned');
    if (run.closed) return { error: refuse(run.closed === 'abandoned' ? 'run_expired' : 'prior_non_pass'), run };
    if (run.stopped || run.invalidated) return { error: refuse('prior_non_pass'), run };
    return { run };
  }
  function rejection(command, reason, run) {
    const { k, attempt } = command.replay;
    // REPLAYDESIGN27: the permission a landing_writes refusal asks for covers every remaining landing-wrote step of
    // the run; the fix names them all (read before the run closes and its recipe is cleared).
    const landingSteps = reason === 'landing_writes' && run?.recipe
      ? run.recipe.steps.flatMap((step, i) => i + 1 >= k && step.safety?.landingWrote === true ? [i + 1] : []) : [];
    const held = safetyLocks.get(run?.id) ?? continuations.get(run?.id);
    if (held?.safety) return { ...refuse(held.safety), code: 'replay_safety_stop',
      replayStep: { k, attempt, acted: false, verdict: 'fail', reason: held.safety, kind: 'guard', final: true } };
    const reply = { ...refuse(reason), replay: { acted: false, reason },
      replayStep: { k, attempt, acted: false, verdict: 'fail', reason, kind: 'guard', final: true } };
    if (reason === 'credential_barrier') reply.message = 'credential step: use the broker';
    if (run && !run.closed) {
      run.ledger.push({ ...reply.replayStep });
      // A rejected envelope cannot move the ledger's expected step.
      if (run.foreign === foreign) remember(run, run.next, false);
      close(run, 'handback');
    }
    const resume = run ? acceptedResume(safetyLocks.get(run.id) ?? continuations.get(run.id)) : null;
    if (reason === 'path_shape') reply.fix = `the page moved away from step ${k}: go back to it, or start fresh after navigate/describe`;
    else if (reason === 'blocking_layer' || reason === 'wall') reply.fix = `a dialog or wall blocks step ${k}: clear it yourself, then start fresh`;
    else if (reason === 'recipe_barrier' || reason === 'credential_barrier') reply.fix = run?.automatic ? openingFix(k) : run?.stop?.send?.k === k ? sendFix(run.stop.send) : barrierFix(k);
    else if (reason === 'write_unobservable') reply.fix = 'this page cannot be replayed safely';
    else if (reason === 'landing_writes') {
      const steps = landingSteps.length ? landingSteps : [k];
      reply.fix = `${steps.length > 1 ? `steps ${steps.join(', ')} land on pages that write` : `step ${k} lands on a page that writes`} on their own at load: allow:"landing-writes" lets this run replay ${steps.length > 1 ? 'each of them' : 'it'}, repeating the writes its landing page makes by itself during that step; any other write still stops the replay${resume ? ' (the resume carries it)' : ''}; or do step ${k} yourself and start fresh`;
      if (resume) reply.resume = resume;
    }
    else if (resume) reply.resume = resume;
    return reply;
  }
  // REPLAYDESIGN27: the one place replay tolerates a write. During a landing-wrote step the agent allowed, and only
  // while that step's reply is weighed, the writes its landing page made by itself are tolerated when: the step landed
  // on its recorded after-shape; no write was attributed to an input (actSequence unchanged); every own write since
  // the step's admission happened in the document the page is on now. Outside that window every write stops, as before.
  const ownBy = state => state?.ownByGeneration && typeof state.ownByGeneration === 'object' ? state.ownByGeneration : null;
  const actCount = state => Number.isSafeInteger(state?.actSequence) ? state.actSequence : null;
  const landingOwnWrites = (run, admitted, state) => run?.allowLandingWrites === true && run?.ownWrites === true
    && admitted?.landingWrote === true && admitted.look !== true
    && Number.isSafeInteger(state?.documentGeneration) && admitted.afterShape != null
    && matches(state.url, admitted.afterShape, run.shapeKey, admitted.slotDigests ?? run.slotDigests)
    && Number.isSafeInteger(state?.actSequence) && state.actSequence === admitted.actSequence
    && Number.isSafeInteger(state?.sequence) && state.sequence > admitted.sequence
    && ownBy(state) !== null && admitted.ownByGeneration !== null && typeof admitted.ownByGeneration === 'object'
    && Object.entries(ownBy(state)).every(([g, n]) => n <= (admitted.ownByGeneration[g] ?? 0) || Number(g) === state.documentGeneration);
  function safetyStop(run, command, reason, acted, reply = {}) {
    const k = command?.replay?.k ?? run.next - 1, attempt = command?.replay?.attempt ?? 0;
    const replayStep = { k, attempt, verdict: 'fail', reason, kind: 'guard', final: true, acted };
    run.ledger.push(replayStep); remember(run, k, acted, reason); close(run, 'handback');
    return { ...reply, ok: false, code: 'replay_safety_stop', reason, acted, replayStep };
  }
  function noteAct(run) {
    foreign++;
    // An act by this token is ordinary input to every other token, including
    // another replay of this recipe. Only its own epoch follows the act.
    run.foreign = foreign;
    for (const [id, held] of continuations) if (!held.safety && held !== run.source) continuations.delete(id);
  }
  return {
    // Read-only discovery state; no bindings, page content or release authority.
    offerState: () => ({ openRun: [...runs.values()].some(run => !run.closed && now() < run.expiresAt),
      safetyLocked: [...safetyLocks.keys()], continuations: [...continuations].filter(([, held]) => now() < held.expiresAt).map(([id]) => id) }),
    hello: command => mode !== 'off' && command.replayCapable === true ? { replay: { version: 1, setup: 'recipe', envelope: true, ownerCompletion: true } } : {},
    rawReplay: () => ({ ...refuse('client_expansion_required'), error: 'Use recipe setup and the apc-recipe-replay runReplay client executor.' }),
    async setup(command, url, snapshot) {
      await expire();
      const state = typeof url === 'object' && url !== null ? url : { ...snapshot, url };
      let held = safetyLocks.get(command.id) ?? continuations.get(command.id);
      const active = [...runs.values()].reverse().find(run => run.id === command.id && !run.closed && !run.stopped && !run.invalidated && run.foreign === foreign);
      // A client cap/transport stop before the next send has no response seam.
      // Its open, idle ledger is the continuation authority; pending input is
      // never eligible. Keep this tentative until every setup check succeeds.
      if (!held && active && !active.pending && active.next > 1) held = {
        from: active.next, lookFirst: active.look, passes: [...active.passes], agentSteps: [...active.agentSteps], uncertifiable: active.uncertifiable,
        bindingDigest: active.bindingDigest, recordDigest: active.recordDigest, foreign: active.foreign,
        lastSequence: active.lastSequence, lastState: active.lastState, expiresAt: now() + continuationTtlMs,
      };
      let recipe, automaticRun = false, opening = null;
      const fail = reason => ({ ...refuse(reason), fix:
        ['not_found', 'id', 'recipe_missing'].includes(reason) ? 'unknown recipe'
          : ['path_shape', 'origin'].includes(reason) && held?.agentSend ? `the page after your step ${held.agentSend} is not the one step ${held.agentSend + 1} was recorded on: the procedure ends there; navigate to its start page to begin again`
          : ['path_shape', 'origin'].includes(reason) ? "go to the recipe's start page"
            : ['slots_missing', 'slots_unknown', 'slot_kind'].includes(reason) ? `bind exactly: ${recipe.slots.filter(slot => !slot.source).map(slot => slot.name).join(', ')}`
              : reason === 'write_unobservable' ? 'this page cannot be replayed safely'
                : reason === 'gap_step_required' ? `do step ${held.gap} yourself first`
                  : reason === 'barrier_step' ? (automaticRun ? openingFix(held.barrier) : barrierFix(held.barrier))
                    : held?.safety || reason === 'page_replaced_since_handback' ? 'navigate or describe the page yourself, then start from step 1'
                      : reason === 'from_out_of_range' ? (automaticRun && opening !== null ? `this recording ends at step ${opening}: use a step up to ${opening}` : 'use a valid step number')
                        : reason === 'resume_context' ? 'use the original recipe and bindings, or navigate and start again'
                          : 'inspect the page and recipe before starting again' });
      const loaded = await store.load(command.id);
      if (!loaded?.ok) return fail(loaded?.reason ?? 'recipe_missing');
      let shapeKey;
      try { shapeKey = await store.shapeKey(); } catch { return fail('shape_key'); }
      if (loaded.safetyLock && !held) {
        held = { safety: loaded.safetyLock, freshAllowed: false, persisted: true };
        safetyLocks.set(command.id, held);
      }
      recipe = loaded.recipe;
      warmRecipeValidator(); // a replay's load pays the generated validator's one load here, not inside a bounded step (WARMR11)
      const valid = validateRecipe(recipe);
      if (!valid.ok) return fail(recipeRefusalReason(recipe, valid));
      if (recipeDigest(recipe) !== recipe.recordDigest) return fail('digest');
      if (recipe.steps.some(step => containsSlot(step.pin))) return fail('pin_slot');
      automaticRun = loaded.automatic === true;
      opening = automaticRun ? openingBarrier(recipe) : null;
      const from = command.from ?? 1, total = opening ?? recipe.steps.length;
      // REPLAYDESIGN27: the one permission a run can carry; anything else is a malformed command.
      if (command.allow !== undefined && command.allow !== 'landing-writes') return fail('invalid_parameters');
      if (active?.pending) return fail('run_in_flight');
      if (!Number.isSafeInteger(from) || from < 1 || from > (opening ?? total + 1)) return fail('from_out_of_range');
      if (held?.safety && (!held.freshAllowed || held.persisted === false)) return { ...fail(held.safety), code: 'replay_safety_stop' };
      if (held && !held.safety && !held.gap && !held.barrier && state.sequence !== held.lastSequence) {
        lockSafety(recipe.id, 'unexpected_write');
        if (active) close(active, 'handback');
        return { ...fail('unexpected_write'), code: 'replay_safety_stop' };
      }
      // A barrier ends the procedure, except a send the agent itself did exactly as handed back (its act may replace
      // the document): then k+1, with a fresh look and a write baseline taken now, after the send.
      let agentSend = null;
      if (held?.barrier) {
        if (!held.send) return fail('barrier_step');
        const agent = held.send.agent;
        const decided = sendContinuation({ op: 'resume', k: held.send.k, steps: recipe.steps.length, handed: held.send.op,
          agent: agent ? { stage: agent.stage, op: agent.op, same: agent.same, later: agent.later,
            ...(agent.stage === 'done' ? { acted: agent.acted, ok: agent.ok, confirmed: agent.confirmed, opened: agent.opened, blocked: agent.blocked,
              recovered: agent.recovered } : {}) } : null,
          page: { handback: { ...revision(held.lastState), writes: Number.isSafeInteger(held.lastSequence) ? held.lastSequence : null },
            before: held.send.before, after: held.send.after, now: identity(state) } });
        if (decided.ok !== true) return { ...fail('barrier_step'), saw: decided.saw ?? 'evidence_unreadable', ...(decided.fix ? { fix: decided.fix } : {}) };
        const { barrier: _barrier, send: _send, ...rest } = held;
        agentSend = held.send.k;
        held = { ...rest, from: decided.from, lookFirst: true, agentSend, lastState: revision(state), lastSequence: state.sequence };
      }
      if (held && !held.safety && replaced(held.lastState, state)) {
        if (held.gap) {
          // The agent's own gap work may replace the document. Drop only the
          // continuation: a fresh procedure can start on the new document.
          continuations.delete(recipe.id); held = null;
          if (from !== 1) return fail('page_replaced_since_handback');
        } else {
          // Agent-time replacement requires fresh inspection in this session,
          // but only replay-time safety violations survive an owner restart.
          lockSafety(recipe.id, 'page_replaced_since_handback', false);
          if (active) close(active, 'handback');
          return fail('page_replaced_since_handback');
        }
      }
      // A resume hint is executable only if changing its index/look flag alone
      // resolves setup. Validate the accepted point's context before offering it.
      const resume = acceptedResume(held);
      const expected = expectedAt(recipe, resume.from), at = place(state.url);
      if (!at || at.origin !== expected?.origin) return fail('origin');
      const slots = command.slots ?? {};
      if (!slots || typeof slots !== 'object' || Array.isArray(slots)) return fail('slots_missing');
      if (commandMayContainBrokerRef(slots) || commandMayContainBrokerRef(Object.keys(slots))
        || recipe.steps.some(step => commandMayContainBrokerRef(step))) return fail('broker_ref');
      if (recipe.slots.some(slot => !slot.source && (!Object.hasOwn(slots, slot.name) || slots[slot.name] === undefined))) return fail('slots_missing');
      if (Object.keys(slots).some(key => !recipe.slots.some(slot => !slot.source && slot.name === key))) return fail('slots_unknown');
      const placeholder = Object.values(slots).find(value => typeof value === 'string' && /^\{s\d+\}$/u.test(value));
      if (placeholder) return { ...fail('slots_placeholder'), fix: `replace ${placeholder} with your value` };
      let slotDigests;
      try { slotDigests = recipeSlotDigests(recipe.slots, slots, shapeKey); } catch { return fail('slot_kind'); }
      if (!matches(state.url, expected, shapeKey, slotDigests)) return fail('path_shape');
      const bindingDigest = digest({ op: 'bindings', slots });
      if (held && !held.safety && (held.foreign !== foreign || held.recordDigest !== recipe.recordDigest || held.bindingDigest !== bindingDigest)) {
        return fail('resume_context');
      }
      if (state.observable === false) return fail('write_unobservable');
      if (held?.gap) {
        const step = recipe.steps[held.gap - 1];
        // A missing read witness is the agent's read to redo. Legacy gaps
        // carry no class, so retain their stricter requirement for an act.
        const missingWork = step?.gap === 'unwitnessed' && step.gapClass === 'read'
          ? held.gapPageOperations === pageOperations
          : ACT_GAPS.has(step?.gap) && held.gapWork === gapWork;
        if (missingWork) return fail('gap_step_required');
      }
      let steps, pins;
      try {
        steps = (opening === null ? recipe.steps : recipe.steps.slice(0, opening)).map((step, i) => {
          // An automatic recording's first barrier is handed over bare: no command, so nothing to send or continue.
          if (opening !== null && i + 1 === opening) return { barrier: step.barrier };
          if (step.gap) return { gap: step.gap, ...(step.gapClass ? { gapClass: step.gapClass } : {}), ...(step.barrier ? { barrier: step.barrier } : {}) };
          if (step.barrier && !step.template) return { barrier: step.barrier };
          const command = bind(step.template, slots);
          if (commandMayContainBrokerRef(command)) throw new Error('broker_ref');
          const parsed = prepareAgentCommand(command);
          if (parsed.error || parsed.warnings?.length || !OPS.has(parsed.command.op)) throw new Error('slot_kind');
          return { command: parsed.command, ...(step.barrier ? { barrier: step.barrier } : {}) };
        });
        pins = recipe.steps.map(step => structuredClone(step.pin ?? null));
      } catch (error) { return fail(error.message === 'broker_ref' ? 'broker_ref' : 'slot_kind'); }
      for (const [key, run] of runs) if (run.closed && runs.size >= maxRuns) runs.delete(key);
      const replaceActive = active && held && !held.safety;
      if (runs.size >= maxRuns && !replaceActive) return fail('run_capacity');
      if (from !== resume.from || resume.lookFirst && command.lookFirst !== true) {
        return { ...refuse('resume_point'), resume };
      }
      if (replaceActive) { close(active, 'handback'); continuations.set(recipe.id, held); }
      if (agentSend) continuations.set(recipe.id, held);
      for (const [key, run] of runs) if (run.closed && runs.size >= maxRuns) runs.delete(key);
      if (held?.safety) { safetyLocks.delete(recipe.id); held = null; }
      const token = randomUUID();
      const run = { id: recipe.id, recipe: structuredClone(recipe), steps, pins, ledger: [], next: from, attempt: 0,
        look: command.lookFirst === true, foreign, expiresAt: now() + ttlMs, pending: null, closed: null,
        ...(automaticRun ? { automatic: true } : {}),
        passes: new Map(held?.passes ?? []), uncertifiable: held?.uncertifiable === true, source: held,
        ...(held?.agentSend ? { sendLook: held.agentSend } : {}),
        agentSteps: new Set([...(held?.agentSteps ?? []), ...(held?.gap ? [held.gap] : []), ...(held?.agentSend ? [held.agentSend] : [])]),
        bindingDigest, recordDigest: recipe.recordDigest, shapeKey, slotDigests,
        // REPLAYFIX26: an identity slot bound to a value other than the recorded one (compared as keyed digests)
        // is the caller's choice. If the run then stops before verifying any step, the recipe did not fail:
        // count it abandoned, not a handback, so a caller's mistakes cannot make a sound recipe stale.
        callerVaried: Object.entries(loaded.recordedSlots ?? {}).some(([name, recorded]) => typeof slotDigests?.[name] === 'string'
          && slotDigests[name] !== recorded),
        lastSequence: state.observable === true ? state.sequence : null, lastState: held?.lastState ?? revision(state),
        // REPLAYDESIGN27: the recipe's own-writes record and THIS command's permission for its landing-wrote steps.
        ownWrites: recipe.ownWrites === true, allowLandingWrites: command.allow === 'landing-writes' };
      run.timer = setTimeout(() => { close(run, 'abandoned'); }, ttlMs); run.timer.unref?.();
      runs.set(token, run); reachedStop(run);
      return { ok: true, run: token, steps: structuredClone(steps), total, from, ...(run.look ? { lookFirst: true } : {}),
        ...(run.gap ? { gap: structuredClone(run.gap) } : {}), ...(run.send ? { send: structuredClone(run.send) } : {}) };
    },
    noteBrokerDelivery() { foreign++; continuations.clear(); },
    // Whether an arriving op may be the agent's step after a send's hand-back; one size check when none is held.
    awaitsAgentStep() {
      if (!continuations.size) return false;
      for (const held of continuations.values()) if (held.send && !held.send.agent) return true;
      return false;
    },
    // The outcome of the agent's step k, at respond (never page content).
    noteAgentStep(command, reply, state, input) {
      if (!continuations.size || command?.replay) return;
      for (const held of continuations.values()) {
        const agent = held.send?.agent;
        if (agent?.stage !== 'acting' || agent.foreign !== foreign) continue;
        const acted = receiptActed(command, reply, input), result = reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply ?? {};
        Object.assign(agent, { stage: 'done', acted: acted === 'unknown' || actedAnywhere(reply) === 'unknown' ? 'unknown' : acted,
          ok: result.ok === true, confirmed: confirmedReceipt(command, reply),
          opened: (Array.isArray(result.opened) && result.opened.length > 0) || (Array.isArray(result.held) && result.held.length > 0),
          blocked: recipePageBlocked(reply),
          // A kernel recovery report (an object), or a restored page; a press's own cover recovery ('scrolled') is not.
          recovered: typeof reply?.recovered === 'object' && reply.recovered !== null || Boolean(reply?.restored) });
        held.send.after = state ? identity(state) : null;
      }
    },
    noteForeign(command, state) {
      if (command?.replay) return;
      if (['navigate', 'describe'].includes(command?.op)) {
        for (const held of safetyLocks.values()) held.freshAllowed = true;
      }
      // Snapshot before the foreign operation can advance or discard lineage.
      // The thunk keeps ordinary unarmed operations free of runtime probes.
      let current = null;
      if (continuations.size) {
        current = typeof state === 'function' ? state() : state;
        if (current) for (const [id, held] of continuations) {
          if (!held.barrier && current.sequence !== held.lastSequence) lockSafety(id, 'unexpected_write');
        }
      }
      if (recipeSettleMayAct(command) || command?.dialog !== undefined && command.dialog !== 'dismiss'
        && isPassiveCommand({ ...command, dialog: 'dismiss' })) {
        // An accepting wait or diagnostic cannot count as gap work. Invalidate
        // existing lineage instead of advancing a held gap's foreign epoch.
        foreign++; continuations.clear();
        return;
      }
      const pageOp = typeof command?.op === 'string' && !AGENT_PAGE_FREE_OPS.has(command.op);
      if (pageOp && command.op !== 'settle') pageOperations++;
      const act = pageOp && !isPassiveCommand(command);
      if (act) foreign++;
      // Page-changing reads stop replay, but only actual input can discharge
      // an input gap. Read-class gaps retain their page-operation counter.
      const input = act && command.op !== 'settle' && !isRecipeReadCommand(command)
        && !RECIPE_DIAGNOSTIC_OPS.has(command.op) && !['verify', 'finish'].includes(command.op);
      if (input) gapWork++;
      if (act) for (const [id, held] of continuations) {
        // Retain a terminal barrier marker after the agent's own action;
        // explicit navigation releases it for a fresh procedure.
        if (held.gap && command.op !== 'navigate' && (input || held.gapRead && command.op !== 'settle')) held.foreign = foreign;
        else if (held.barrier && command.op !== 'navigate') {
          held.foreign = foreign;
          if (held.send && !held.send.agent) {
            // The agent's first act after the hand-back is its step k: a digest equality and the page before it.
            held.send.agent = { stage: 'acting', op: command.op, same: digest(command) === held.send.digest, later: null, foreign };
            held.send.before = current ? identity(current) : null;
          } else {
            if (held.send?.agent && held.send.agent.later === null) held.send.agent.later = command.op;
            held.passes = [];
          }
        }
        else continuations.delete(id);
      }
    },
    readiness(command) {
      const run = runs.get(command?.replay?.run);
      if (!run?.pending || run.closed || !isReadOnlyCommand(command)) return null;
      if (command.replay.attempt > 0) return { op: 'waitFor', delayMs: command.replay.attempt * 1500 };
      const previous = run.steps[command.replay.k - 2]?.command;
      return command.replay.readiness ?? (previous && !isReadOnlyCommand(previous) && command.op !== 'waitFor'
        ? { op: 'waitFor', delayMs: 0 } : null);
    },
    async before(command, state) {
      const stamp = command.replay, found = lookup(stamp.run), run = found.run;
      if (found.error) return rejection(command, run?.stop?.k === stamp.k ? run.stop.reason : found.error.reason, run?.closed ? run : undefined);
      const fail = reason => rejection(command, reason, run);
      if (!OPS.has(command.op)) return fail('forbidden_op');
      if (run.pending || stamp.k !== run.next || stamp.attempt !== run.attempt) return fail('step_out_of_order');
      if (run.foreign !== foreign) return fail('foreign_act');
      if (replaced(run.lastState, state)) return safetyStop(run, command, 'page_replaced', false);
      if (state.wall) return fail('wall');
      if (state.observable !== true) return fail('write_unobservable');
      if (run.lastSequence !== null && state.sequence !== run.lastSequence) return safetyStop(run, command, 'unexpected_write', false);
      const step = run.recipe.steps[stamp.k - 1];
      if (!matches(state.url, expectedAt(run.recipe, stamp.k), run.shapeKey, run.slotDigests)) return fail('path_shape');
      if ((state.layers ?? []).some(layer => (layer.modal || layer.blocking) && (!step?.layer || layer.kind !== step.layer.kind))) return fail('blocking_layer');
      if (run.look) {
        if (stamp.lookFirst !== true || command.op !== 'describe' || Object.keys(ordinary(command)).length !== 1) return fail('look_required');
      } else {
        if (stamp.lookFirst) return fail('unexpected_look');
        if (step?.gap || step?.barrier) return fail(step?.barrier?.kind === 'credential' ? 'credential_barrier' : 'recipe_barrier');
        // REPLAYDESIGN27: the landing wrote by itself when this step was recorded; replaying repeats that only on the agent's word.
        if (step?.safety?.landingWrote === true && run.allowLandingWrites !== true) return fail('landing_writes');
        if (command.op === 'clickPhrase' && !step.pin) return fail('target_unpinned');
        if (!run.steps[stamp.k - 1]?.command || digest(command) !== digest(run.steps[stamp.k - 1].command)) return fail('step_digest');
      }
      if (stamp.readiness && !isReadOnlyCommand(command)) return fail('readiness_act');
      run.pending = { k: stamp.k, attempt: stamp.attempt, sequence: state.sequence, look: run.look,
        // REPLAYDESIGN27: what the step's own reply window needs to weigh its landing's writes (kept with the
        // admission, so a late reply of an expired or closed run can still check them).
        actSequence: actCount(state), ownByGeneration: ownBy(state), landingWrote: !run.look && step?.safety?.landingWrote === true,
        afterShape: !run.look ? step?.shapes?.after ?? null : null, slotDigests: run.slotDigests,
        url: state.url, documentGeneration: state.documentGeneration, kernelEpoch: state.kernelEpoch };
      return { ok: true };
    },
    recheck(command, state) {
      const found = lookup(command.replay.run), run = found.run, pending = run?.pending;
      if (found.error || !pending) return rejection(command, found.error?.reason ?? 'run_expired');
      if (replaced(pending, state)) return safetyStop(run, command, 'page_replaced', false);
      if (state.sequence !== pending.sequence) return safetyStop(run, command, 'page_wrote_before_input', false);
      if (state.observable !== true) return rejection(command, 'write_unobservable', run);
      const step = run.recipe.steps[command.replay.k - 1];
      if (!matches(state.url, expectedAt(run.recipe, command.replay.k), run.shapeKey, run.slotDigests)) return rejection(command, 'path_shape', run);
      if (state.wall) return rejection(command, 'wall', run);
      if ((state.layers ?? []).some(layer => (layer.modal || layer.blocking) && (!step?.layer || layer.kind !== step.layer.kind))) return rejection(command, 'blocking_layer', run);
      return { ok: true };
    },
    pin(command) {
      const found = lookup(command?.replay?.run), run = found.run, pending = run?.pending;
      if (found.error || !pending || pending.look || pending.k !== command.replay.k) return { refused: true, reason: 'run_expired' };
      return bindRecipePinShapeKey({ ...structuredClone(run.pins[pending.k - 1]),
        destShape: run.pins[pending.k - 1]?.destShape ?? null, windowTarget: run.pins[pending.k - 1]?.windowTarget ?? '',
        formMethod: run.recipe.steps[pending.k - 1]?.safety?.formMethod ?? null,
        isCurrent: () => run.pending === pending && !run.closed && !run.invalidated && now() < run.expiresAt && run.foreign === foreign }, run.shapeKey, run.slotDigests);
    },
    needsSettle(command, reply) {
      const run = runs.get(command?.replay?.run);
      if (!run?.pending || run.closed) return false;
      const verdict = checkStep(run.recipe.steps[command.replay.k - 1]?.witness, reply, command, run.shapeKey, { slotDigests: run.slotDigests });
      return ['landing_pending', 'read_unsettled', 'view_unsettled'].includes(verdict.reason);
    },
    after(command, reply, state, input) {
      if (!command?.replay) return reply;
      const run = runs.get(command.replay.run);
      if (!run) return reply.replayStep ? reply : rejection(command, 'run_unknown');
      if (reply.replayStep && !run.pending) return reply;
      const acted = receiptActed(command, reply, input);
      const admitted = run.pending ?? run.inFlight;
      if (admitted && admitted.k === command.replay.k && admitted.attempt === command.replay.attempt) {
        if (acted !== false) noteAct(run);
        const expectedLanding = admitted.expectedLanding ?? (!admitted.look
          && (command.op === 'navigate' || run.recipe?.steps[admitted.k - 1]?.landed === true));
        if (reply.recovered || admitted.kernelEpoch !== undefined && admitted.kernelEpoch !== state.kernelEpoch
          || admitted.documentGeneration !== undefined && admitted.documentGeneration !== state.documentGeneration && !expectedLanding)
          return safetyStop(run, command, 'page_replaced', acted, reply);
        if (state.sequence !== admitted.sequence && !landingOwnWrites(run, admitted, state)) return safetyStop(run, command, 'unexpected_write', acted, reply);
        if (state.observable !== true) return safetyStop(run, command, 'write_unobservable', acted, reply);
        if (reply.opened?.length || reply.held?.length) return safetyStop(run, command, 'unexpected_window', acted, reply);
        // The tolerated writes end here: the step's own baseline, before an expiry or a continuation remembers the run.
        // A run resumed from a held continuation carries that lineage: its held baseline moves with the writes this
        // step was permitted (in place: the held record and the run's `source` stay one object).
        run.lastSequence = state.sequence;
        if (run.source && continuations.get(run.id) === run.source && !run.source.safety) run.source.lastSequence = state.sequence;
      }
      if (run.closed || now() >= run.expiresAt) {
        const admitted = run.pending ?? run.inFlight;
        if (!admitted || admitted.k !== command.replay.k || admitted.attempt !== command.replay.attempt) {
          const reason = run.stop?.k === command.replay.k ? run.stop.reason
            : !run.closed || run.closed === 'abandoned' ? 'run_expired' : 'prior_non_pass';
          // Only a closed run can supply lineage without rejection mutating
          // an expired, still-open ledger into a handback.
          return { ...rejection(command, reason, run.closed ? run : undefined),
            ...(reply.code ? { cause: reply.code } : {}) };
        }
        remember(run, command.replay.k, acted);
        close(run, 'abandoned');
        const replayStep = { k: command.replay.k, attempt: command.replay.attempt, acted, verdict: 'uncertain', reason: 'run_expired', kind: 'guard', final: true };
        run.ledger.push(replayStep); run.inFlight = null;
        return { ...reply, ok: false, acted, reason: 'run_expired', replayStep };
      }
      const pending = run.pending;
      if (!pending || pending.k !== command.replay.k || pending.attempt !== command.replay.attempt) return reply.replayStep ? reply : rejection(command, 'step_not_admitted', run);
      const step = run.recipe.steps[pending.k - 1];
      const documentChanged = pending.documentGeneration !== undefined && pending.documentGeneration !== state.documentGeneration;
      const observedReply = { ...reply, page: reply.page ?? { url: state.url },
        ...(state.navigationPending ? { _landed: 'pending' } : state.url !== pending.url || documentChanged ? { _landed: { url: state.url } } : {}) };
      // After the agent's send a page with nothing to describe (plain text, JSON) is still a page: its look asks for no
      // words, so every other check runs and only the final absent-words answer passes.
      const sendLook = pending.look === true && Boolean(run.sendLook);
      let verdict = pending.look ? checkStep(projectWitness({ op: 'describe' }, { ok: true, ...(sendLook ? {} : { text: 'required' }) }, run.shapeKey), observedReply, { op: 'describe' }, run.shapeKey)
        : checkStep(step.witness, observedReply, run.steps[pending.k - 1].command, run.shapeKey, { slotDigests: run.slotDigests, act: input?.act });
      if (sendLook && verdict.reason === 'read_missing') verdict = { verdict: 'pass', reason: 'look_settled', kind: 'read' };
      if (!pending.look && verdict.verdict === 'pass' && step.shapes?.after
        && !matches(state.url, step.shapes.after, run.shapeKey, run.slotDigests)) {
        verdict = { verdict: 'fail', reason: 'landing_changed', kind: 'guard' };
      }
      if (reply.reason === 'target_replaced' && acted === false) verdict = { verdict: 'fail', reason: 'target_replaced', kind: 'guard' };
      if (acted === 'unknown') verdict = { verdict: 'uncertain', reason: 'acted_unknown', kind: 'guard' };
      const retry = !pending.look && verdict.reason === 'evidence_witness' && reply.ok === true
        && isReadOnlyCommand(command) && acted === false && pending.attempt < 2;
      const replayStep = { k: pending.k, attempt: pending.attempt, ...verdict, final: !retry, acted };
      run.ledger.push(replayStep); run.pending = null; run.lastSequence = state.sequence; run.lastState = revision(state);
      let resume, fix;
      if (retry) run.attempt++;
      else if (verdict.verdict === 'pass') {
        if (pending.look) run.look = false;
        else { run.passes.set(pending.k, replayStep); run.next++; }
        run.attempt = 0; reachedStop(run);
      } else {
        resume = acceptedResume(remember(run, pending.k, acted));
        // A ledger continuation is only an offer when the page currently
        // admits that point (k after no input, k+1 after input). Use setup's
        // exact shape rule, including the final after-shape for n+1.
        if (resume && !matches(state.url, expectedAt(run.recipe, resume.from), run.shapeKey, run.slotDigests)) {
          fix = `the page moved away from step ${resume.from}: go back to it, or start fresh after navigate/describe`;
        } else if (resume && (state.wall || (state.layers ?? []).some(layer => layer.modal || layer.blocking))) {
          fix = `a dialog or wall blocks step ${resume.from}: clear it yourself, then start fresh`;
        }
        if (fix) resume = null;
        if (reply.code === 'client_gone') {
          run.stopped = true; run.steps = null; run.pins = null; run.recipe = null; run.slotDigests = null;
        } else close(run, 'handback');
      }
      return { ...reply, acted, ...(verdict.verdict !== 'pass' && !retry ? { ok: false, reason: verdict.reason,
        ...(resume ? { resume } : {}), ...(fix ? { fix } : {}) } : {}), replayStep,
        ...(run.gap ? { gap: structuredClone(run.gap) } : {}), ...(run.send ? { send: structuredClone(run.send) } : {}) };
    },
    async complete(token, state) {
      const found = lookup(token), run = found.run;
      if (found.error) return found.error;
      if (run.foreign !== foreign) return refuse('foreign_act');
      if (replaced(run.lastState, state)) return safetyStop(run, null, 'page_replaced', false);
      if (state?.observable !== true) return safetyStop(run, null, 'write_unobservable', false);
      if (run.lastSequence !== null && state.sequence !== run.lastSequence) return safetyStop(run, null, 'unexpected_write', false);
      const n = run.recipe.steps.length;
      if (run.look || run.pending || run.next !== n + 1) return refuse('incomplete_ledger');
      if (!matches(state.url, expectedAt(run.recipe, n + 1), run.shapeKey, run.slotDigests)) {
        close(run, 'handback'); return refuse('path_shape');
      }
      if (run.uncertifiable) {
        const stepsVerified = `${run.passes.size}/${n}`; close(run, 'handback'); await run.counting;
        return { ok: false, code: 'replay_uncertifiable', reason: 'uncertain_step', stepsVerified };
      }
      if (run.passes.size + run.agentSteps.size !== n || Array.from({ length: n }, (_, i) => i + 1).some(k =>
        run.agentSteps.has(k) ? !(run.recipe.steps[k - 1]?.gap || continuesAfter(run.recipe, k)) || run.passes.has(k)
          : run.passes.get(k)?.verdict !== 'pass' || run.passes.get(k)?.final !== true)) return refuse('incomplete_ledger');
      const verdicts = [...run.passes.values()], agentSteps = [...run.agentSteps].sort((a, b) => a - b), verified = run.passes.size;
      close(run, agentSteps.length ? 'completedWithAgentSteps' : 'completed'); await run.counting;
      return { ok: true, status: 'procedure_completed', stepsVerified: `${verified}/${n}`, taskVerified: false, verdicts,
        ...(agentSteps.length ? { agentSteps } : {}) };
    },
    expire,
    inspect(token) { const run = runs.get(token); return run ? { closed: run.closed, ledger: structuredClone(run.ledger), hasBindings: run.steps !== null } : null; },
  };
}
