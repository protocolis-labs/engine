// Delivery is evidence about input, never about the service accepting a write.
// Keep this decision independent of the words on the result page.
import { actRefusedBeforeInput } from './pure/act-record.mjs';
import { OWNER_COMPLETE_HINT } from './pure/finish-push.mjs';
import { ACT_WRITE_FACTS, actAnswerable, actLateSeen, actOutcomeSeen, actPostedSince, actScriptAnswered, actShownByControl, actSpokeByItself, actWantsLook, actWriteAnswered, actWriteFacts, actWriteKey, actWriteMark, actWriteVerdict } from './apc-act-write.mjs';
import { getDomain } from 'tldts';

const input = Symbol.for('apc.inputDelivered');
const preflight = new Set(['invalid_parameters', 'invalid_command', 'session_leased', 'broker_approval_required',
  'broker_approval_pending', 'broker_relay_required']);
// What the session program saw the act do rides on its reply (src/apc-act-write.mjs); a reply without it is judged by
// the operation and the words alone, as every reply was before.
const factsOf = payload => payload?.[ACT_WRITE_FACTS] ?? payload?.result?.[ACT_WRITE_FACTS] ?? null;
const DIGEST = /^[a-f0-9]{64}$/iu;
// A digest is trusted only when noteForm installed it. An enumerable formDigest
// can arrive from the agent's JSON and must not create a fresh repeat key.
const FORM_DIGEST_NOTE = Symbol('apc.formDigestNote');
const writeDigest = command => command?.[FORM_DIGEST_NOTE] === true
  && Object.getOwnPropertyDescriptor(command, 'formDigest')?.enumerable === false
  && typeof command.formDigest === 'string' && DIGEST.test(command.formDigest)
  ? command.formDigest.toLowerCase() : null;
const writeKey = command => {
  const base = actWriteKey(command), digest = writeDigest(command);
  return base === null || digest === null ? base : `${base}#${digest}`;
};
const sameWriteKey = (left, right) => {
  if (left === right) return true;
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const base = value => value.split('#', 1)[0];
  // A caller that cannot provide the current form digest must fail closed: it
  // cannot distinguish another record from a repeat of the held one.
  return !left.includes('#') && base(left) === base(right);
};
// A reply may also carry word of an earlier press whose write was only seen after its own reply (a page that sends
// its purchase late): it is counted once, with the reply that brings the word.
const LATE_WRITE = Symbol.for('apc.lateWrite');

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
  if (payload?.[LATE_WRITE] === true || payload?.result?.[LATE_WRITE] === true) return 'delivered';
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

// The operations that only look. Every other one is an act of the agent's own: a script's request sent while it runs,
// or just after, may be its doing. (Kept in step with the agent's read-only operations by a row.)
export const WRITE_EVIDENCE_LOOKS = Object.freeze(['hello', 'ping', 'sessions', 'status', 'profile', 'challengeTools', 'read', 'describe', 'find', 'scan',
  'extract', 'network', 'responses', 'document', 'localStorage', 'frameworkState', 'embeddedState', 'journal', 'capability', 'artifacts', 'help',
  'verify', 'waitFor', 'settle', 'readDocument', 'finish', 'taskReport']);
// How long a repeat of a purchase-named press waits for the page to send what the first press may have asked for.
export const LATE_WRITE_WAIT_MS = 6_000;

export function createWriteEvidence({ clock = Date.now } = {}) {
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
  // - A press named for a purchase that was seen to send nothing and show nothing may be answered by a request the
  //   page sends late (`late`). If one is seen before the agent's next act of its own, the press is a script's
  //   purchase from then on, watched as above. Only on a page that had not been heard to send such a request by
  //   itself: on one that talks, a later request cannot be laid at the press's door.
  let pageNow = null;
  const LEAVES = new Set(['navigate', 'back', 'forward']), LOOKS = new Set(WRITE_EVIDENCE_LOOKS);
  // The agent's own acts by when each began and ended (the last four), and the page last heard to speak by itself.
  const acted = [];
  let spoke = null;
  const began = command => {
    if (typeof command?.op !== 'string' || LOOKS.has(command.op)) return;
    const at = clock(), last = acted.at(-1);
    if (last && last.to === null) last.to = at;
    acted.push({ from: at, to: null });
    if (acted.length > 4) acted.shift();
  };
  const ended = command => {
    const last = acted.at(-1);
    if (typeof command?.op === 'string' && !LOOKS.has(command.op) && last && last.to === null) last.to = clock();
  };
  // Word of a late write goes with the first reply the task report's recorder reads. A report asked for before that
  // is given the count itself (its recorder has not heard yet), and the word stays for the recorder.
  const told = (state, reply, command) => {
    if (!state?.tell || !reply || typeof reply !== 'object' || command?.op === 'hello') return reply;
    if (command?.op === 'taskReport') {
      if (typeof reply.sent !== 'boolean') return reply;
      const counted = reply.writeInputs ?? {};
      return { ...reply, sent: true, writeInputs: { withheld: counted.withheld ?? 0, delivered: (counted.delivered ?? 0) + 1, uncertain: counted.uncertain ?? 0 } };
    }
    delete state.tell;
    return { ...reply, [LATE_WRITE]: true };
  };
  const settle = (state, acting = false, ends = false) => {
    if (!state?.open && !state?.cleared && !state?.late) return;
    let now = null;
    try { now = typeof pageNow === 'function' ? pageNow() : null; } catch { now = null; }
    if (state.late) {
      const late = state.late, seen = actLateSeen(late.from, now);
      if (seen !== 'none' || ends) delete state.late;
      if (seen === 'sent') {
        // (One watch at a time: an earlier one is decided here and now.)
        decide(state, now, true);
        state.open = { key: late.key, from: late.from, prior: state.last, last: true, script: true };
        Object.assign(state, late.write);
        state.last = late.evidence;
        state.tell = true;
      }
    }
    if (state.cleared && actPostedSince(state.cleared.from, now)) {
      const { key, evidence, uncertain, write } = state.cleared;
      delete state.cleared;
      Object.assign(state, write);
      state.last = evidence;
      if (state.open) state.open.last = false;
      if (uncertain) state.held.add(key);
    }
    decide(state, now, acting);
  };
  function decide(state, now, acting) {
    const open = state.open;
    if (!open) return;
    const answer = open.script ? actScriptAnswered(open.from, now) : actWriteAnswered(open.from, now);
    if (answer === 'waiting' || (open.script && answer !== 'answered' && !acting)) return;
    delete state.open;
    if (answer !== 'answered') { if (open.key !== null) state.held.add(open.key); }
    else if (open.last) { if (open.prior) state.last = open.prior; else delete state.last; }
  }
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
  const evidence = {
    // What an act is seen to do, taken by the session program around it and carried on the act's reply. Never throws.
    // (The agent's own act starts counting here: a document posted from now on is this act's, not the doing of the
    // page an earlier, cleared act went to.)
    mark(snapshot, revision, now = null, task = null) {
      if (typeof now === 'function') pageNow = now;
      const state = task ? tasks.get(task) : null;
      if (state?.cleared) { settle(state); delete state.cleared; }
      try {
        const mark = actWriteMark(snapshot, revision);
        if (mark === null) return null;
        // (The page's latest request of a script, against the acts before this one: sent with none of them behind it,
        // this page talks by itself.)
        const page = `${mark.acts.binding}:${revision?.documentGeneration}`;
        if (actSpokeByItself(mark.acts.scriptWriteAt, acted.slice(0, -1))) spoke = page;
        mark.quiet = spoke !== page;
        return mark;
      } catch { return null; }
    },
    // The form's identity rides on the command unseen: it is this guard's own note, no parameter of the agent's. A member
    // the recorder can see makes it drop the whole recording (`parameters`), and it would enter every log and digest.
    noteForm(command, digest) {
      if (typeof digest !== 'string' || !DIGEST.test(digest)) return;
      Object.defineProperty(command, FORM_DIGEST_NOTE, { value: true, enumerable: false, configurable: true });
      Object.defineProperty(command, 'formDigest', { value: digest.toLowerCase(), enumerable: false, configurable: true, writable: true });
    },
    // How long a repeat of a purchase-named press should still wait, in ms: the first press was seen to send nothing,
    // the page has sent nothing since, and the moment in which it might is not over. 0 where nothing is waited for.
    pause(task, command) {
      try {
        const late = tasks.get(task)?.late;
        if (!late || !fenced.has(command?.op) || !sameWriteKey(writeKey(command), late.key)) return 0;
        if (actLateSeen(late.from, typeof pageNow === 'function' ? pageNow() : null) !== 'none') return 0;
        return Math.max(0, late.at + LATE_WRITE_WAIT_MS - clock());
      } catch { return 0; }
    },
    facts(mark, snapshot, revision, looked = false) { try { return actWriteFacts(mark, snapshot, revision, looked); } catch { return null; } },
    wantsLook(command, facts) { try { return actWantsLook(command, facts); } catch { return false; } },
    hold(task, command) {
      began(command);
      const state = tasks.get(task);
      settle(state, fenced.has(command?.op) || LEAVES.has(command?.op), !LOOKS.has(command?.op));
      if (!state || !fenced.has(command?.op)) return null;
      const key = writeKey(command);
      const heldMatch = [...state.held].some(held => sameWriteKey(key, held));
      const openMatch = state.open?.key !== undefined && sameWriteKey(key, state.open.key);
      if (!heldMatch && !openMatch) return null;
      return told(state, { ok: false, acted: false, sentAgain: false, code: 'write_outcome_unknown',
        error: 'Nothing was pressed this time: an earlier write may have taken effect.',
        next: 'Check the intended account, record and attempt by an authorized read. Do not repeat an unresolved write.',
        writeEvidence: { delivery: 'withheld', observation: 'held', outcome: 'unknown', retry: 'withhold' } }, command);
    },
    observe(task, command, reply) {
      ended(command);
      settle(tasks.get(task));
      return told(tasks.get(task), evidence.observed(task, command, reply), command);
    },
    observed(task, command, reply) {
      const state = tasks.get(task);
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
      // (A reply that only brings word of an earlier press is no act of its own.)
      if (!fenced.has(command?.op) || reply?.[LATE_WRITE] === true) return reply;
      const facts = factsOf(reply), verdict = actWriteVerdict(command, facts), key = writeKey(command);
      if (verdict.late === true && facts?.from && actAnswerable(reply) && !actOutcomeSeen(reply, facts) && !actShownByControl(reply)) {
        // Named for a purchase, seen to send nothing and show nothing, on a page that keeps quiet by itself: kept
        // until the agent's next act, with what it would be if the page sends its request late.
        const state = tasks.get(task) ?? { held: new Set() };
        const lateKey = writeKey(command), delivery = inputOf(command, reply, { write: true });
        if (lateKey !== null && ![...state.held].some(held => sameWriteKey(lateKey, held)) && delivery !== null && delivery !== 'withheld') {
          const write = written(reply), { evidence, uncertain } = judged({ ...state, ...write }, reply, delivery);
          if (uncertain) { state.late = { key: lateKey, from: facts.from, at: clock(), write, evidence }; tasks.set(task, state); }
        }
      }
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
      const getOnlyNavigation = verdict.by === 'name' && facts?.documentWrites === 0 && facts?.otherWrites === 0
        && facts?.getNavigations > 0;
      // A page that arrived is no answer where the caller named the words it had to show and they did not come.
      const missedConfirmation = reply?.unconfirmed === true || reply?.confirm?.met === false;
      const strictOutcome = !missedConfirmation && (facts?.committed === true
        || reply?.download?.received === true
        || reply?.landed !== undefined && reply?.landed !== null);
      const outcomeSeen = !getOnlyNavigation && (verdict.hold === 'always' ? strictOutcome
        : actOutcomeSeen(reply, facts) || (verdict.by === 'script_request' && actShownByControl(reply)));
      if (answerable && (delivery === 'withheld' || outcomeSeen)) return reply;
      const state = tasks.get(task) ?? { held: new Set() };
      if (delivery !== 'withheld') Object.assign(state, written(reply));
      const { evidence, uncertain: judgedUncertain } = judged(state, reply, delivery);
      // A strict commit is still protected after a clear answer, but only for
      // this form's digest. That lets a task continue with another booking or
      // transfer without weakening the unchanged-form repeat guard.
      if (verdict.hold === 'always' && outcomeSeen) {
        state.last = evidence;
        state.held.add(key);
        tasks.set(task, state);
        // The mark stays, as in every release: a page that arrived is no proof of the write (it can say "rejected").
        return { ...reply, writeEvidence: evidence };
      }
      const uncertain = judgedUncertain || (verdict.hold === 'always' && delivery !== 'withheld');
      // An operation that names no control has nothing a repeat could be compared with: marked, never refused.
      const holdKey = verdict.hold === 'noted' ? null : key;
      // A page can still answer only an act that was given and did not fail or miss its own named confirmation.
      // (One watch at a time: another write to watch leaves an earlier one that is still waiting held.)
      const watch = answerable && uncertain && actAnswerable(reply) && ![...state.held].some(held => sameWriteKey(key, held));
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
      settle(tasks.get(task), true, true);
      return told(tasks.get(task), evidence.finished(task, reply), { op: 'finish' });
    },
    reusable(task) {
      const state = tasks.get(task);
      if (!state) return true;
      try { settle(state, false, false); } catch { return false; }
      return !state.open && !state.held?.size && !state.late && !state.cleared;
    },
    finished(task, reply) {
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
  return evidence;
}
