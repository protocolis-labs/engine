// Fallback for controlled native text boxes with an instance value tracker.
// Called only after the driver's fill did not hold. Keep ordinary fields on
// their existing trusted-input path, and never turn a read-only box editable.
export function setControlledTextValue(node, value) {
  if (!['INPUT', 'TEXTAREA'].includes(node.tagName) || node.disabled || node.readOnly) return false;
  // Never let the controlled-value fallback bypass a native length bound.
  const maximum = node.getAttribute?.('maxlength');
  if (/^\d+$/u.test(maximum ?? '') && value.length > Number(maximum)) return false;
  const view = node.ownerDocument.defaultView;
  const prototype = node.tagName === 'TEXTAREA' ? view?.HTMLTextAreaElement?.prototype : view?.HTMLInputElement?.prototype;
  const native = prototype && Object.getOwnPropertyDescriptor(prototype, 'value');
  const tracker = Object.getOwnPropertyDescriptor(node, 'value');
  if (typeof native?.set !== 'function' || typeof tracker?.set !== 'function' || tracker.set === native.set) return false;
  native.set.call(node, value);
  node.dispatchEvent(new view.Event('input', { bubbles: true, composed: true }));
  node.dispatchEvent(new view.Event('change', { bubbles: true, composed: true }));
  return true;
}

// Runs on the held field, in any driver's evaluation world. Read only its
// associated feedback or its own small region, never the whole page's count.
// PAIR29 cut 2: this setter writes the page's own value and fires its input events; the isolated layer counts its true
// result as dispatched input (the act record's witness). A property on the function object, never sent to the page.
setControlledTextValue[Symbol.for('apc.inputSetter')] = true;

export function textFieldLengthState(node) {
  const native = ['INPUT', 'TEXTAREA'].includes(node.tagName);
  if (!native && node.isContentEditable !== true) return null;
  const value = native ? `${node.value ?? ''}` : `${node.innerText ?? node.textContent ?? ''}`;
  const maximum = node.getAttribute?.('maxlength');
  let limit = /^\d+$/u.test(maximum ?? '') ? Number(maximum) : null;
  const root = node.getRootNode?.() ?? node.ownerDocument;
  const related = [], associated = new Set();
  for (const relation of ['aria-describedby', 'aria-controls']) {
    for (const id of (node.getAttribute?.(relation) ?? '').split(/\s+/u).filter(Boolean)) {
      const at = root?.getElementById?.(id) ?? node.ownerDocument?.getElementById?.(id);
      if (at && at !== node && !at.contains?.(node)) { related.push(at); associated.add(at); }
    }
  }
  // The nearest holder with this one editor owns its adjacent counter. A
  // form/main containing several fields does not establish that association.
  for (let at = node.parentElement, depth = 0; at && depth < 4; at = at.parentElement, depth += 1) {
    const fields = [...(at.querySelectorAll?.('input,textarea,[contenteditable="true"],[role="textbox"]') ?? [])];
    if (fields.filter(field => field === node || !node.contains?.(field)).some(field => field !== node)) break;
    const feedback = [...(at.querySelectorAll?.('output,[role="status"],[role="alert"],[aria-live]') ?? [])];
    related.push(...feedback.filter(field => field !== node && !node.contains?.(field)));
    // Plain adjacent words are also common. Keep each sibling separate so
    // unrelated prose cannot accidentally become a numeric limit.
    related.push(...[...(at.children ?? [])].filter(child => child !== node && !child.contains?.(node)
      && !child.matches?.('input,textarea,[contenteditable="true"],[role="textbox"]')));
    if (feedback.length || at.matches?.('form,main,[role="region"],section,fieldset')) break;
  }
  let counter = '', overLimit = false;
  for (const at of new Set(related)) {
    if (at.hidden === true || at.getAttribute?.('aria-hidden') === 'true' || at.getClientRects?.().length === 0) continue;
    const style = node.ownerDocument?.defaultView?.getComputedStyle?.(at);
    if (style?.display === 'none' || ['hidden', 'collapse'].includes(style?.visibility)) continue;
    const words = `${at.innerText ?? at.textContent ?? ''}`.replace(/\s+/gu, ' ').trim();
    if (!words || words.length > 256) continue;
    const ratio = /^(\d+)\s*\/\s*(\d+)(?:\s+characters?)?$/iu.exec(words);
    const remaining = /^(-?\d+)\s*(?:characters?\s*(?:left|remaining)|remaining)$/iu.exec(words)
      ?? /^(-\d+)$/u.exec(words);
    const explicit = /\b(?:maximum|max|limit)(?:\s+(?:of|is))?\s*:?\s*(\d+)\s+characters?\b/iu.exec(words)
      ?? /\b(\d+)[ -]characters?\s+(?:maximum|limit)\b/iu.exec(words)
      ?? /\b(?:at most|up to)\s+(\d+)\s+characters?\b/iu.exec(words);
    const message = /(?:\bover\b.{0,24}\blimit\b|\btoo (?:long|many characters)\b|\bexceed(?:s|ed|ing)?\b.{0,30}\b(?:limit|characters?)\b|\blimit\b.{0,24}\bexceed(?:s|ed|ing)?\b)/iu.test(words);
    if (!ratio && !remaining && !explicit && !message) continue;
    // A bare "N / M" beside the field is its counter only when the field names it (described-by, controls) or it
    // counts the field's own characters now — a results page "1 / 10" beside an empty search box is no limit
    // (review P2, 21 Oct 2026).
    if (ratio && !/characters?/iu.test(words) && !associated.has(at) && Number(ratio[1]) !== value.length
      && !remaining && !explicit && !message) continue;
    if (!counter || message) counter = words;
    const inferred = ratio ? Number(ratio[2]) : remaining ? value.length + Number(remaining[1]) : explicit ? Number(explicit[1]) : null;
    if (limit === null && Number.isSafeInteger(inferred) && inferred >= 0) limit = inferred;
    overLimit ||= message || (ratio ? Number(ratio[1]) > Number(ratio[2]) : remaining ? Number(remaining[1]) < 0 : false);
  }
  return { limit: Number.isSafeInteger(limit) ? limit : null, counter, overLimit };
}

// Receipt-only rule. The caller supplies its existing equality policy and
// masks private values before publishing this evidence.
export function textWriteEvidence(requested, pageValue, holds, state) {
  if (holds && !state?.overLimit) return null;
  if (!state && pageValue.length >= requested.length) return null;
  const tooLong = state?.overLimit || state?.limit !== null && state?.limit !== undefined && requested.length > state.limit;
  if (!tooLong && pageValue.length >= requested.length) return null;
  return { filled: false, reason: tooLong ? 'length_limit' : 'value_not_held',
    ...(tooLong ? { refused: 'too_long' } : {}),
    ...(state?.limit !== null && state?.limit !== undefined ? { limit: state.limit } : {}),
    length: requested.length, pageValue, truncatedTo: pageValue.length,
    ...(state?.counter ? { counter: state.counter } : {}),
    next: tooLong && state?.limit !== null && state?.limit !== undefined
      ? `shorten it to at most ${state.limit} characters` : 'describe, then decide' };
}
