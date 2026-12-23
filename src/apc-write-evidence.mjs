// Delivery is evidence about input, never about the service accepting a write.
// Keep this decision independent of the words on the result page.
import { actRefusedBeforeInput } from './pure/act-record.mjs';
import { commitPhraseRule } from './pure/commit-phrase.mjs';
import { controlName } from './pure/control-name.mjs';
import { sha256Hex } from './pure/sha256.mjs';
import { OWNER_COMPLETE_HINT } from './pure/finish-push.mjs';
import { getDomain } from 'tldts';

const input = Symbol.for('apc.inputDelivered');
const sending = new Set(['submit', 'upload', 'brokerFill', 'signIn', 'brokerPersonalFill', 'brokerPrivateFill',
  'brokerPrivatePaste', 'brokerTransferComplete', 'dispatch', 'runFlow', 'identityLogin', 'identityConnect',
  'identityRespondChallenge', 'brokerHeadlessLogin']);
const preflight = new Set(['invalid_parameters', 'invalid_command', 'session_leased', 'broker_approval_required',
  'broker_approval_pending', 'broker_relay_required']);

function namedCommit(command) {
  const phrase = command.phrase ?? command.label;
  return typeof phrase === 'string' && commitPhraseRule({ op: 'commit', phrase }).commit;
}

export function writeInput(command, payload) {
  const op = command.op === 'identityPage' ? command.action : command.op;
  if (typeof op !== 'string') return null;
  const result = payload?.result ?? payload ?? {};
  if (result.sent === true || result.attached === true || result.uploaded === true || result.effectDispatched === true
    || (op.startsWith('broker') && result.writtenFieldCount > 0)) return 'delivered';
  const keySubmit = op === 'press' && /^(?:enter|return)$/iu.test(command.key ?? '');
  const commit = ['clickPhrase', 'press'].includes(op) && (namedCommit(command)
    || /\b(?:submit|send|upload|cart|basket|checkout|book|booking|reserve|purchase|buy|pay|place order)\b/iu.test(`${command.phrase ?? ''} ${command.label ?? ''}`));
  if (!sending.has(op) && !keySubmit && !commit) return null;
  const delivered = payload?.[input] ?? result[input];
  if ((op === 'clickPhrase' && result.activated === true) || (op === 'press' && result.pressed === true)
    || result.delivered === true) return 'delivered';
  // A compound op may have typed something before timing out at its send boundary.
  if (delivered === true || result.acted === true || result.acted === 'unknown' || result.acted === 'unconfirmed'
    || result.unconfirmed || result.refused === 'input_unfinished') return 'uncertain';
  if (result.acted === false || preflight.has(result.code) || actRefusedBeforeInput(op, result, delivered)) return 'withheld';
  return 'uncertain';
}

// Only direct sends and named commit controls are fenced. A search with Enter,
// broker steps and composite flows have their own policies. No form values,
// account names, task text or page words are kept in the task accumulator.
function commitKey(command) {
  if (command.op === 'submit') return 'submit';
  if (!['clickPhrase', 'press'].includes(command.op) || !namedCommit(command)) return null;
  const { phrase } = commitPhraseRule({ op: 'phrase', phrase: command.phrase ?? command.label });
  // Use the same word boundaries as the commit guard (punctuation is not identity).
  const name = controlName(phrase.normalize('NFKC')).name.toLowerCase();
  return sha256Hex((name.match(/[\p{L}\p{N}]+/gu) ?? []).join(' '));
}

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
  return {
    hold(task, command) {
      const state = tasks.get(task);
      if (!state?.held.size || !state.held.has(commitKey(command))) return null;
      return { ok: false, acted: false, sentAgain: false, code: 'write_outcome_unknown',
        error: 'Nothing was pressed this time: an earlier write may have taken effect.',
        next: 'Check the intended account, record and attempt by an authorized read. Do not repeat an unresolved write.',
        writeEvidence: { delivery: 'withheld', observation: 'held', outcome: 'unknown', retry: 'withhold' } };
    },
    observe(task, command, reply) {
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
      const key = commitKey(command);
      if (key === null) return reply;
      const delivery = writeInput(command, reply);
      const state = tasks.get(task) ?? { held: new Set() };
      if (delivery !== 'withheld') {
        state.writeAt = Date.now();
        state.writeUrl = pageUrl(reply);
        state.writeOrigin = requestOrigin(state.writeUrl) || reply?.page?.origin || '';
      }
      const observation = delivery === 'withheld' ? 'no_input'
        : reply.confirm?.heldBefore === true ? 'already_held'
        : reply.confirm?.met === false ? 'predicate_missed'
        : reply.confirm?.met === true && reply.confirmed === true ? 'predicate_met'
        : reply.effect?.reading === 'unreadable' ? 'unreadable' : 'no_confirmation';
      const pending = pendingRequest(reply, state);
      const evidence = { delivery, observation, outcome: 'unknown', retry: 'withhold',
        ...(pending ? { pending: pending.value, ...(pending.relation === 'related' ? {} : { pendingRelation: pending.relation }) } : {}) };
      if (delivery !== 'withheld' || !state.last) state.last = evidence;
      // Even a visibly changed control can have lost its response. Only a
      // fresh predicate distinguishes it from an unconfirmed activation;
      // even that is not a service receipt or authorization to retry.
      const uncertain = delivery === 'uncertain' || reply.ok !== true || reply.unconfirmed || observation !== 'predicate_met';
      if (delivery !== 'withheld' && uncertain) state.held.add(key);
      tasks.set(task, state);
      return { ...reply, writeEvidence: evidence };
    },
    finish(task, reply) {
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
