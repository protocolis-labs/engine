import { findInDocument } from './browser-page-surface-actions.mjs';

import { containsTaskValue } from './task-value-match.mjs';
export { containsTaskValue } from './task-value-match.mjs';

// Read-only ports: no locator, input, scrolling, or main-world fallback. A
// missing frame reader or an incomplete read is unknown, never proof of absence.
export async function searchTaskAnswer(text, { read, frames = [], readFrame, frameBox, frameVisible,
  deadlineAtMs = Infinity, signal = null, clock = Date.now }) {
  const stopped = () => signal?.aborted === true || clock() >= deadlineAtMs;
  // Every port shares the same bound. A late read may settle, but cannot
  // start another frame lookup after the caller has received its answer.
  const within = async work => {
    if (stopped()) return null;
    let timer = null;
    let onAbort = null;
    try {
      const ended = new Promise(resolve => {
        if (Number.isFinite(deadlineAtMs)) timer = setTimeout(() => resolve(null), Math.max(0, deadlineAtMs - clock()));
        if (signal) {
          onAbort = () => resolve(null);
          signal.addEventListener('abort', onAbort, { once: true });
        }
      });
      const result = await Promise.race([Promise.resolve().then(() => stopped() ? null : work()).catch(() => null), ended]);
      return stopped() ? null : result;
    } finally {
      if (timer !== null) clearTimeout(timer);
      if (onAbort !== null) signal.removeEventListener('abort', onAbort);
    }
  };
  const wanted = text.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const args = { wanted, around: 0, cap: 2_000_000, looks: true, taskValues: true };
  const terms = [...new Set(wanted.match(/[\p{L}]+|[\p{N}]+(?:[.,][\p{N}]+)*/gu) ?? [])]
    .filter(term => !['a', 'an', 'the', 'of', 'to', 'and', 'or', 'in', 'on', 'at', 'for', 'with'].includes(term));
  // Reader hits are substring candidates. Words must survive the whole-word
  // boundary; numbers stay conservative (e.g. $10 is near $10.99).
  const containsTerm = (line, term) => /^\p{N}/u.test(term)
    ? String(line ?? '').normalize('NFKC').toLowerCase().includes(term)
    : containsTaskValue(line, term);
  const hits = [];
  const reasons = new Set();
  let matches = 0;
  let nearVariant = false;
  let termsSearched = true;
  let complete = frames.length <= 512;
  const visibleFrames = [];
  const collect = result => {
    termsSearched &&= result?.termSearchComplete === true;
    nearVariant ||= result?.nearVariant === true;
    if (!result || result.complete !== true) { complete = false; reasons.add(result?.reason ?? (stopped() ? 'deadline' : 'read_incomplete')); }
    if (Number.isSafeInteger(result?.matches) && result.matches >= 0) {
      const exact = (result.hits ?? []).filter(hit => containsTaskValue(hit.line, wanted));
      nearVariant ||= (result.hits ?? []).some(hit => !containsTaskValue(hit.line, wanted)
        && terms.some(term => containsTerm(hit.line, term)));
      matches += exact.length;
      hits.push(...exact.slice(0, 3));
      // The bounded search can omit lines; do not turn an omitted full match
      // into proof of absence when its retained hits were only substrings.
      if (result.matches > (result.hits?.length ?? 0) && !exact.length) complete = false;
    } else { complete = false; reasons.add('read_unavailable'); }
  };
  collect(await within(() => read(findInDocument, args)));
  for (const frame of frames.slice(0, 512)) {
    if (stopped()) { complete = false; break; }
    if (!readFrame || !frameBox) { complete = false; continue; }
    // The strict frame reader returns null for an unavailable or unshown
    // frame. Neither case establishes that the value is absent.
    const box = await within(() => frameBox(frame));
    if (!box) {
      // A proven hidden tracking frame is outside displayed page text. A
      // failed owner read is still unknown, never proof of absence.
      if (frameVisible && await within(() => frameVisible(frame)) === false) continue;
      complete = false; reasons.add('frame_unread'); continue;
    }
    if (visibleFrames.length >= 16) { complete = false; reasons.add('frame_limit'); break; }
    visibleFrames.push(frame);
    collect(await within(() => readFrame(frame, findInDocument, args)));
  }
  if (!matches && !nearVariant && complete && !termsSearched) {
    // Whole-phrase absence is not absence of its numbers or core words. Read
    // those terms through the same isolated ports and the same deadline.
    if (terms.length > 12) complete = false;
    for (const term of terms.slice(0, 12)) {
      if (term === wanted) continue; // The complete first read already proves this.
      const probe = async work => {
        const result = await within(work);
        if (!result || result.complete !== true || !Number.isSafeInteger(result.matches) || result.matches < 0) complete = false;
        const retained = result?.hits ?? [];
        const near = retained.some(hit => containsTerm(hit.line, term));
        nearVariant ||= near;
        // Omitted candidates might contain the whole word even when the
        // retained candidates contain only substrings.
        if (result?.matches > retained.length && !near) complete = false;
      };
      await probe(() => read(findInDocument, { ...args, wanted: term }));
      for (const frame of visibleFrames) {
        if (nearVariant || stopped()) break;
        await probe(() => readFrame(frame, findInDocument, { ...args, wanted: term }));
      }
      if (nearVariant || stopped()) break;
    }
    if (stopped()) complete = false;
  }
  if (stopped()) reasons.add(signal?.aborted ? 'cancelled' : 'deadline');
  if (frames.length > 512) reasons.add('frame_inventory_limit');
  return { found: matches > 0, matches, complete, hits: hits.slice(0, 3), ...(reasons.size ? { reasons: [...reasons] } : {}), ...(nearVariant && !matches ? { nearVariant: true } : {}) };
}
