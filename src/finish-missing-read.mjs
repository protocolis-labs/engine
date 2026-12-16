import { finishTextValues, ownerTextNormal, ownerTextRead } from './pure/finish-push.mjs';

// The list arm attaches evidence to the reply it actually returns. A sibling
// attempt in the same operation cannot overwrite the selected reply's evidence.
const candidateKey = Symbol('finish missing candidate');
const readKey = Symbol.for('apc.finishMissingRead');
const same = (left, right) => left.length === right.length && left.every((word, index) => word === right[index]);
const list = words => Array.isArray(words) && words.length > 0 && words.length <= 20
  && words.every(word => typeof word === 'string' && word.length > 0);
const privateCut = look => {
  const reason = look?.cut || look?.[readKey]?.cut;
  if (reason === 'frames' || look?.framesUnread > 0 || look?.unreadFrames?.length) return 'frames';
  if (reason === 'time' || look?.why === 'time') return 'time';
  return look?.[readKey]?.status === 'cut' || reason ? true : false;
};

export function finishMissingScope(text, document) {
  const parsed = finishTextValues(text);
  if (!list(parsed) || !Array.isArray(text) && parsed.length < 2) return null;
  // The newline parser and list arm can coalesce equal values. Its smaller
  // search cannot establish how many original occurrences were missing.
  const original = Array.isArray(text) ? parsed : text.split('\n').map(line => line.trim()).filter(Boolean);
  const words = original.map(ownerTextNormal);
  return { words, exact: words.every(word => word && ownerTextRead(word)) && new Set(words).size === words.length, document };
}

export function noteFinishMissingRead(scope, answer, { words, seen, originalLook, backMissing, backLook, substituted }) {
  if (!scope || !list(answer?.missing)) return;
  const missing = [...answer.missing];
  const main = seen.missing ?? [];
  const cut = (main.length && privateCut(seen)) || (backMissing.length && privateCut(backLook))
    || (substituted && originalLook?.missing?.some(word => missing.includes(word)) && privateCut(originalLook));
  const exact = scope.document && scope.exact && same(scope.words, words.map(ownerTextNormal))
    && !substituted && !backMissing.length && same(missing, main) && new Set(missing).size === missing.length
    && missing.every(word => scope.words.includes(word)) && !seen.unknown && !seen.truncated?.length
    && seen[readKey]?.status === 'complete';
  answer[candidateKey] = { scope, missing, status: cut ? 'cut' : exact ? 'complete' : 'unknown',
    ...(typeof cut === 'string' ? { cut } : {}) };
}

export function finishMissingCandidate(scope, reply) {
  return scope && reply?.[candidateKey]?.scope === scope ? reply[candidateKey] : null;
}

// The native caller and task were admitted before the read. Validate the
// delivered words after wrapping/scrubbing, using only in-memory page identity.
export function deliveredFinishMissing(scope, candidate, reply, document) {
  if (!scope || !list(reply?.missing) || reply.from === 'extract') return null;
  const count = reply.missing.length;
  if (!candidate || candidate.scope !== scope || !same(candidate.missing, reply.missing)
    || scope.document !== document || reply.changed || reply.navigated || reply._landed)
    return { status: 'unknown', count, document: null };
  return { status: candidate.status, count, document, ...(candidate.cut ? { cut: candidate.cut } : {}) };
}

export function finishMissingJournal(read) {
  if (!['complete', 'cut', 'unknown'].includes(read?.status) || !Number.isSafeInteger(read.count)
    || read.count < 1 || read.count > 20) return {};
  return { missingRead: read.status, missingCount: read.count,
    ...(read.status === 'cut' && ['frames', 'time'].includes(read.cut) ? { missingReadCut: read.cut } : {}) };
}

const partialNote = 'this page does not say the missing words; the shown ones stand as the evidence';

// REFINISH01427 K1 (CAUSE-REFINISH-THINNER-01425.md): a REFUSED list finish on a read cut short (frames or time) never says the
// page does not show the values: they were not checked. The words error's claim is replaced; its steering tail (nearest words)
// stays. A complete or unknown read, or any other refusal, is delivered as it was. (m2wl-97: 0 shown, 8 cut, re-finished thin.)
const ownerWordsError = 'the page does not show the missing words as given: find the words first, or give them as the page says them';
const cutWords = (count, cut) => `this read stopped early (${cut === 'frames' ? 'part of the page is in frames it could not read'
  : cut === 'time' ? 'its time ran out' : 'it did not reach the whole page'}), so these ${count} values were not checked, not found absent: `
  + 'find each one, or follow any offered continuation, then finish again';

export function finishMissingWords(reply, read) {
  if (read?.status === 'cut' && reply?.ok === false && reply.from !== 'extract' && list(reply.missing)
    && reply.missing.length === read.count && typeof reply.error === 'string' && reply.error.startsWith(ownerWordsError))
    return { ...reply, error: cutWords(read.count, read.cut) + reply.error.slice(ownerWordsError.length) };
  if (read?.status !== 'cut' || reply?.ok !== true || reply.partial !== true || reply.note !== partialNote
    || reply.from === 'extract' || !list(reply.missing) || reply.missing.length !== read.count) return reply;
  return { ...reply, note: 'This read stopped early, so follow any offered continuation, then give your full list as a plain answer without resending it for verification.' };
}
