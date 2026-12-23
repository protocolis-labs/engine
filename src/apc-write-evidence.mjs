// Delivery is evidence about input, never about the service accepting a write.
// Keep this decision independent of the words on the result page.
import { actRefusedBeforeInput } from './pure/act-record.mjs';
import { OWNER_COMPLETE_HINT } from './pure/finish-push.mjs';
import { ACT_WRITE_FACTS, actAnswerable, actOutcomeSeen, actPostedSince, actScriptAnswered, actShownByControl, actWantsLook, actWriteAnswered, actWriteFacts, actWriteKey, actWriteMark, actWriteVerdict } from './apc-act-write.mjs';
import { getDomain } from 'tldts';

const input = Symbol.for('apc.inputDelivered');
const preflight = new Set(['invalid_parameters', 'invalid_command', 'session_leased', 'broker_approval_required',
  'broker_approval_pending', 'broker_relay_required']);
// What the session program saw the act do rides on its reply (src/apc-act-write.mjs); a reply without it is judged by
// the operation and the words alone, as every reply was before.
const factsOf = payload => payload?.[ACT_WRITE_FACTS] ?? payload?.result?.[ACT_WRITE_FACTS] ?? null;

const inputOf = (command, payload, verdict) => {
  const op = command.op === 'identityPage' ? command.action : command.op;
  if (typeof op !== 'string') return null;
  const result = payload?.result ?? payload ?? {};
  // A form seen to go to another page by GET and send nothing else (a search): not a write, whatever the reply
  // calls it.
  if (verdict.by === 'get_navigation') return null;
  if (result.sent === true || result.attached === true || result.uploaded === true || result.effectDispatched === true
    || (op.startsWith('broker') && result.writtenFieldCount > 0)) return 'delivered';
  if (!verdict.write) return null;
  const delivered = payload?.[input] ?? result[input];
  if ((op === 'clickPhrase' && result.activated === true) || (op === 'press' && result.pressed === true)
    || result.delivered === true) return 'delivered';
  // A compound op may have typed something before timing out at its send boundary.
  if (delivered === true || result.acted === true || result.acted === 'unknown' || result.acted === 'unconfirmed'
    || result.unconfirmed || result.refused === 'input_unfinished') return 'uncertain';
  if (result.acted === false || preflight.has(result.code) || actRefusedBeforeInput(op, result, delivered)) return 'withheld';
  return 'uncertain';
};
export function writeInput(command, payload) {
  return inputOf(command, payload, actWriteVerdict(command, factsOf(payload)));
}

// What is fenced, and how, is the shared rule's answer (src/apc-act-write.mjs): the submit operation and a control
// named by a commit verb as before; and now any act that was seen to post a document, whatever its control is called,
// while the page has shown nothing for it. A search with Enter, broker steps and composite flows keep their own
// policies. No form values, account names, task text or page words are kept in the task accumulator.
const fenced = new Set(['clickPhrase', 'press', 'submit', 'search', 'check', 'refine', 'dismiss']);

const safeRequestUrl = value => {
  if (typeof value !== 'string' || value.trim() === '') return '';
  try {
    const url = new URL(value);
    return `${url.origin}${url.pathname}`;
  } catch { return value.trim().split(/[?#]/u, 1)[0]; }
};
const pageUrl = reply => reply?.page?.url ?? reply?.url ?? reply?.model?.url ?? '';
const requestOrigin = value => {
  try { return new URL(value).origin; } catch { return ''; }
};
// A page and the call that sends its write seldom share a path, and may use sister hosts of one site.
const sameRequestSite = (left, right) => {
  const [a, b] = [left, right].map(value => {
    const origin = requestOrigin(value);
    if (!/^https?:/u.test(origin)) return '';
    return getDomain(origin, { allowPrivateDomains: true }) ?? origin;
  });
  return a !== '' && a === b;
};
const pendingRequest = (reply, state = null) => {
  const pending = reply?.pending;
  if (typeof pending === 'string') return reply?.unsettled === true && pending.trim() !== ''
    ? { value: pending.trim(), relation: 'related' } : null;
  const rows = Array.isArray(pending) ? pending : pending && typeof pending === 'object' ? [pending] : [];
  if (rows.length === 0) return pending === true ? { value: 'one request', relation: 'possible_unrelated' } : null;
  const elapsed = state?.writeAt ? Math.max(0, Date.now() - state.writeAt) : null;
  const writeUrl = state?.writeUrl ?? '';
  const writeOrigin = state?.writeOrigin ?? '';
  const relatedToWrite = (url, age) => typeof url === 'string'
    && sameRequestSite(url, writeUrl || writeOrigin)
    && (elapsed === null || !Number.isFinite(age) || age <= elapsed + 2_000);
  const row = rows.find(item => {
    const url = item && typeof item === 'object' ? item.url : item;
    const age = item && typeof item === 'object' ? item.ageMs : null;
    return relatedToWrite(url, age);
  }) ?? rows[0];
  const rawUrl = typeof row === 'string' ? row : row && typeof row.url === 'string' ? row.url : '';
  const url = safeRequestUrl(rawUrl);
  const age = row && typeof row === 'object' && Number.isFinite(row.ageMs)
    ? ` (age ${Math.max(0, Math.round(row.ageMs))}ms)` : '';
  const related = relatedToWrite(rawUrl, row?.ageMs);
  return { value: url ? `${url}${age}` : 'one request', relation: related ? 'related' : 'possible_unrelated' };
};

export function createWriteEvidence() {
  // Use the same lifetime as the owner's checked acts, including continuation,
  // replacement and late replies. A subsequent look cannot clear a lost send.
  const tasks = new WeakMap();
  // Two things are told after an act's reply, from where the page stood (src/apc-act-write.mjs), each time a later
  // command is admitted, a reply is projected or the task is finished:
  // - A posted document under a name that was never fenced is held while unanswered, and the page can still answer
  //   after the reply (a slow form). One such write at a time is watched (`open`): once the document it was on its way
  //   to has arrived it was answered and nothing of it stands (what would stand without it stands again); once that
  //   way ended with no document, or the page set out for another one first (the agent went elsewhere, or the page
  //   did), it is held for the task as a commit verb's is. While the page is on its way the same control is not
  //   pressed again.
  //   A write made by a script's own request has no page of its own to arrive: it is watched until the agent next
  //   acts (a click, a key, a form, another address) or finishes. If the page has gone somewhere by itself by then,
  //   or the service is seen to have refused the request, nothing of it stands; otherwise it is held for the task.
  // - An act that was fenced before and was seen only to go to another page by GET is not a write. If that page posts
  //   a document by itself before the agent's next act of that kind begins (`cleared`, ended at that act's mark), the
  //   act is what it was without this rule.
  let pageNow = null;
  const LEAVES = new Set(['navigate', 'back', 'forward']);
  const settle = (state, acting = false) => {
    if (!state?.open && !state?.cleared) return;
    let now = null;
    try { now = typeof pageNow === 'function' ? pageNow() : null; } catch { now = null; }
    if (state.cleared && actPostedSince(state.cleared.from, now)) {
      const { key, evidence, uncertain, write } = state.cleared;
      delete state.cleared;
      Object.assign(state, write);
      state.last = evidence;
      if (state.open) state.open.last = false;
      if (uncertain) state.held.add(key);
    }
    const open = state.open;
    if (!open) return;
    const answer = open.script ? actScriptAnswered(open.from, now) : actWriteAnswered(open.from, now);
    if (answer === 'waiting' || (open.script && answer !== 'answered' && !acting)) return;
    delete state.open;
    if (answer !== 'answered') { if (open.key !== null) state.held.add(open.key); }
    else if (open.last) { if (open.prior) state.last = open.prior; else delete state.last; }
  };
  // What a reply says of a write, as before: the input's delivery, the observation, and whether a repeat is held.
  const judged = (state, reply, delivery) => {
    const observation = delivery === 'withheld' ? 'no_input'
      : reply.confirm?.heldBefore === true ? 'already_held'
      : reply.confirm?.met === false ? 'predicate_missed'
      : reply.confirm?.met === true && reply.confirmed === true ? 'predicate_met'
      : reply.effect?.reading === 'unreadable' ? 'unreadable' : 'no_confirmation';
    const pending = pendingRequest(reply, state);
    const evidence = { delivery, observation, outcome: 'unknown', retry: 'withhold',
      ...(pending ? { pending: pending.value, ...(pending.relation === 'related' ? {} : { pendingRelation: pending.relation }) } : {}) };
    // Even a visibly changed control can have lost its response. Only a
    // fresh predicate distinguishes it from an unconfirmed activation;
    // even that is not a service receipt or authorization to retry.
    const uncertain = delivery === 'uncertain' || reply.ok !== true || reply.unconfirmed || observation !== 'predicate_met';
    return { evidence, uncertain: delivery !== 'withheld' && Boolean(uncertain) };
  };
  const written = reply => { const writeUrl = pageUrl(reply); return { writeAt: Date.now(), writeUrl, writeOrigin: requestOrigin(writeUrl) || reply?.page?.origin || '' }; };
  return {
    // What an act is seen to do, taken by the session program around it and carried on the act's reply. Never throws.
    // (The agent's own act starts counting here: a document posted from now on is this act's, not the doing of the
    // page an earlier, cleared act went to.)
    mark(snapshot, revision, now = null, task = null) {
      if (typeof now === 'function') pageNow = now;
      const state = task ? tasks.get(task) : null;
      if (state?.cleared) { settle(state); delete state.cleared; }
      try { return actWriteMark(snapshot, revision); } catch { return null; }
    },
    facts(mark, snapshot, revision, looked = false) { try { return actWriteFacts(mark, snapshot, revision, looked); } catch { return null; } },
    wantsLook(command, facts) { try { return actWantsLook(command, facts); } catch { return false; } },
    hold(task, command) {
      const state = tasks.get(task);
      settle(state, fenced.has(command?.op) || LEAVES.has(command?.op));
      if (!state || !fenced.has(command?.op)) return null;
      const key = actWriteKey(command);
      if (!state.held.has(key) && state.open?.key !== key) return null;
      return { ok: false, acted: false, sentAgain: false, code: 'write_outcome_unknown',
        error: 'Nothing was pressed this time: an earlier write may have taken effect.',
        next: 'Check the intended account, record and attempt by an authorized read. Do not repeat an unresolved write.',
        writeEvidence: { delivery: 'withheld', observation: 'held', outcome: 'unknown', retry: 'withhold' } };
    },
    observe(task, command, reply) {
      const state = tasks.get(task);
      settle(state);
      if (!state?.last || state.last.delivery === 'withheld' || state.last.observation === 'predicate_met'
        || !['read', 'describe', 'finish'].includes(command?.op)) return reply;
      if (!state.writeUrl) state.writeUrl = pageUrl(reply);
      if (!state.writeOrigin) state.writeOrigin = reply?.page?.origin ?? requestOrigin(pageUrl(reply));
      const pending = pendingRequest(reply, state);
      if (!pending) {
        if (!Object.hasOwn(state.last, 'pending')) return reply;
        const { pending: _pending, pendingRelation: _relation, ...withoutPending } = state.last;
        state.last = withoutPending;
        tasks.set(task, state);
        return { ...reply, writeEvidence: { ...state.last }, taskVerified: false };
      }
      state.last = { ...state.last, pending: pending.value, ...(pending.relation === 'related' ? {} : { pendingRelation: pending.relation }) };
      tasks.set(task, state);
      return { ...reply, writeEvidence: { ...state.last }, taskVerified: false };
    },
    note(task, command, reply) {
      if (!fenced.has(command?.op)) return reply;
      const facts = factsOf(reply), verdict = actWriteVerdict(command, facts), key = verdict.key;
      if (verdict.by === 'get_navigation') {
        // Fenced before, and seen only to go to another page by GET: no write. What it would be with nothing seen
        // is kept until the agent's next act, in case that page posts a document by itself.
        const unseen = actWriteVerdict(command, null);
        const delivery = unseen.hold === 'always' ? inputOf(command, reply, unseen) : null;
        if (delivery !== null && delivery !== 'withheld') {
          const state = tasks.get(task) ?? { held: new Set() };
          settle(state);
          const write = written(reply);
          state.cleared = { key: unseen.key, from: facts?.from ?? null, write, ...judged({ ...state, ...write }, reply, delivery) };
          tasks.set(task, state);
        }
        return reply;
      }
      if (!verdict.write || verdict.hold === 'never' || key === null) return reply;
      const delivery = writeInput(command, reply);
      if (delivery === null) return reply;
      // A posted document under a name that was never fenced: once the page has answered it where the engine could
      // see (a new page arrived, its effect was read), it is as it always was: no mark, no hold. Only one the page
      // showed nothing for is an unresolved write. What was fenced before keeps its stricter rule below.
      const answerable = verdict.hold !== 'always';
      if (answerable && (delivery === 'withheld' || actOutcomeSeen(reply, facts) || (verdict.by === 'script_request' && actShownByControl(reply)))) return reply;
      const state = tasks.get(task) ?? { held: new Set() };
      if (delivery !== 'withheld') Object.assign(state, written(reply));
      const { evidence, uncertain } = judged(state, reply, delivery);
      // An operation that names no control has nothing a repeat could be compared with: marked, never refused.
      const holdKey = verdict.hold === 'noted' ? null : key;
      // A page can still answer only an act that was given and did not fail or miss its own named confirmation.
      // (One watch at a time: another write to watch leaves an earlier one that is still waiting held.)
      const watch = answerable && uncertain && actAnswerable(reply) && !state.held.has(key);
      if (watch && state.open) { settle(state, true); if (state.open) { if (state.open.key !== null) state.held.add(state.open.key); delete state.open; } }
      const prior = state.last;
      if (delivery !== 'withheld' || !state.last) { state.last = evidence; if (state.open) state.open.last = false; }
      // (A refused attempt leaves its mark where nothing stood before; the watched write is not what stood before.)
      else if (state.open?.last === true && !state.open.prior) state.open.prior = evidence;
      if (watch) {
        state.open = { key: holdKey, from: facts?.from ?? null, prior, last: state.last === evidence, script: verdict.by === 'script_request' };
        settle(state);
      } else if (uncertain && holdKey !== null) state.held.add(holdKey);
      tasks.set(task, state);
      return { ...reply, writeEvidence: evidence };
    },
    finish(task, reply) {
      settle(tasks.get(task), true);
      const last = tasks.get(task)?.last;
      if (!last || reply.ok !== true || !reply.shown || reply.end === 'finish_reported' || reply.taskDone) return reply;
      // Presentation can still succeed. Do not give the drive its verified-answer
      // hint for an assertion about the write, or erase a structured continuation.
      const pending = pendingRequest(reply, tasks.get(task));
      const prior = pending ? last : (() => {
        const { pending: _pending, pendingRelation: _relation, ...withoutPending } = last;
        return withoutPending;
      })();
      const state = tasks.get(task);
      if (state) state.last = pending
        ? { ...last, pending: pending.value, ...(pending.relation === 'related' ? {} : { pendingRelation: pending.relation }) }
        : prior;
      const result = { ...reply, writeEvidence: { ...prior,
        ...(pending ? { pending: pending.value, ...(pending.relation === 'related' ? {} : { pendingRelation: pending.relation }) } : {}) }, taskVerified: false };
      if (result.next === OWNER_COMPLETE_HINT) {
        // Preserve why the hint was removed. Rephrasing these already matched
        // words cannot verify a write. Never mark partial or continued looks.
        result.writeEvidence = { ...last, pageComplete: true };
        delete result.next;
      }
      return result;
    },
  };
}
