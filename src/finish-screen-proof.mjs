import { finishTextValues, ownerTextNormal, ownerTextRead } from './pure/finish-push.mjs';
export { finishTextValues };

const carries = value => Array.isArray(value) ? value.length > 0 : Boolean(value);

// A screen cannot establish a condition over the original list. Capture this before
// an accepted finish can close the bound task or a continuation can omit its conditions.
export function screenConditionReason({ conditions, requested, stated, qualifier }) {
  if (carries(conditions) || carries(requested)) return 'conditions';
  if (carries(stated)) return 'stated';
  if (carries(qualifier)) return 'qualifier';
  return null;
}
export const screenConditionsClear = scope => screenConditionReason(scope) === null;

export function screenJournalFields(reason) {
  return ['conditions', 'stated', 'qualifier', 'observer', 'reply', 'evidence', 'document', 'values'].includes(reason)
    ? { screenProofMissing: reason } : {};
}

function clearReply(reply) {
  return reply?.ok === true && reply.found === true
    && !['partial', 'bounded', 'unknown', 'unconfirmed', 'changed', 'refLost', 'error', 'gap', 'missing',
      'unreadFrames', 'unlooked', 'qualifier', 'navigated', 'from', 'refused', 'finishPush', 'finalFinishObservation',
      'covered', 'clipped', 'hidden', 'truncated', 'cut', 'unverified', 'accepted'].some(key => carries(reply[key]))
    && (!reply.checked || Number.isSafeInteger(reply.checked.total) && reply.checked.total >= 0
      && reply.checked.unchecked === 0 && reply.checked.shown === reply.checked.total)
    && !Object.keys(reply.parts ?? {}).length;
}

function positionsFor(values, shown) {
  if (!values.length || values.length > 20 || values.some(value => !ownerTextRead(value) || !ownerTextNormal(value))) return null;
  const names = values.map(ownerTextNormal);
  if (new Set(names).size !== names.length || !Array.isArray(shown) || !shown.length) return null;
  const positions = shown.map(value => typeof value === 'string' ? names.indexOf(ownerTextNormal(value)) : -1);
  return positions.includes(-1) || new Set(positions).size !== positions.length ? null : positions.sort((a, b) => a - b);
}

function shownWords(command, screen) {
  const values = finishTextValues(command.text);
  return screen?.shown === true && values.length === 1 ? [screen.words ?? values[0]] : screen?.shown;
}

// Issued from an individual operation's private final read. Probes and other attempts
// cannot certify an item whose full original text was never visible on this screen.
export function inspectFinishScreen(command, reply, look, evidence, document) {
  if (!document) return { reason: 'document' };
  if (command.ref !== undefined || command.refs !== undefined) return { reason: 'values' };
  if (!clearReply(reply)) return { reason: 'reply' };
  if (evidence?.pending !== 0 || !evidence.parts?.size || evidence.lastRead?.look !== look || !look || look.found !== true
    || (look[Symbol.for('apc.evidenceComplete')] ?? look.complete) !== true
    || ['unknown', 'cut', 'truncated', 'unlooked', 'unreadFrames'].some(key => carries(look[key]))) return { reason: 'evidence' };
  const values = finishTextValues(command.text);
  if (typeof command.text === 'string' && values.length === 1 && command.text.trim().length > 200) return { reason: 'values' };
  const positions = positionsFor(values, shownWords(command, reply));
  const seen = positionsFor(values, shownWords(command, look));
  if (!positions) return { reason: 'values' };
  if (!seen || positions.length !== seen.length || positions.some((pos, i) =>
    pos !== seen[i] || !evidence.lastRead.keys.includes('text:' + ownerTextNormal(values[pos]))
      || evidence.parts.get('text:' + ownerTextNormal(values[pos])) !== true)) return { reason: 'evidence' };
  return { proof: { positions, document } };
}
export const readFinishScreen = (...args) => inspectFinishScreen(...args).proof ?? null;

// Recheck the final response after observers, and also when consuming a native owner's
// reply. The binding uses original input positions; a substituted word cannot inherit it.
export function finishScreenMatches(command, reply, proof) {
  if (!clearReply(reply) || !proof || typeof proof.document !== 'string' || !/^[0-9a-f]{64}$/u.test(proof.document)
    || !Array.isArray(proof.positions)) return false;
  const positions = positionsFor(finishTextValues(command.text), shownWords(command, reply));
  return positions !== null && positions.length === proof.positions.length && positions.every((p, i) => p === proof.positions[i]);
}
