// Delivery is evidence about input, never about the service accepting a write.
// Keep this decision independent of the words on the result page.
import { actRefusedBeforeInput } from './pure/act-record.mjs';
import { commitPhraseRule } from './pure/commit-phrase.mjs';
import { controlName } from './pure/control-name.mjs';
import { sha256Hex } from './pure/sha256.mjs';
import { OWNER_COMPLETE_HINT } from './pure/finish-push.mjs';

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

export function createWriteEvidence() {
  // Use the same lifetime as the owner's checked acts, including continuation,
  // replacement and late replies. A subsequent look cannot clear a lost send.
  const tasks = new WeakMap();
  return {
    hold(task, command) {
      const state = tasks.get(task);
      if (!state?.held.size || !state.held.has(commitKey(command))) return null;
      return { ok: false, acted: false, sentAgain: false, code: 'write_outcome_unknown',
        error: 'Not sent again: the earlier write may have taken effect.',
        next: 'Check the intended account, record and attempt by an authorized read. Do not repeat an unresolved write.' };
    },
    note(task, command, reply) {
      const key = commitKey(command);
      if (key === null) return reply;
      const delivery = writeInput(command, reply);
      const state = tasks.get(task) ?? { held: new Set() };
      const observation = delivery === 'withheld' ? 'no_input'
        : reply.confirm?.heldBefore === true ? 'already_held'
        : reply.confirm?.met === false ? 'predicate_missed'
        : reply.confirm?.met === true && reply.confirmed === true ? 'predicate_met'
        : reply.effect?.reading === 'unreadable' ? 'unreadable' : 'no_confirmation';
      const evidence = { delivery, observation, outcome: 'unknown', retry: 'withhold' };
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
      const result = { ...reply, writeEvidence: last, taskVerified: false };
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
