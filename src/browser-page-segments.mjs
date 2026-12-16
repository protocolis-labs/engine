import { dateInWords } from './browser-page-date-picker.mjs';
import { checksOwnKeys, requireKeyTarget } from './browser-page-key-target.mjs';

import { segmentedFieldInPage } from './browser-page-segment-state.mjs';
export { segmentedFieldInPage } from './browser-page-segment-state.mjs';

export function segmentedValues(state, text) {
  if (!state) return null;
  if (state.type === 'date') {
    const order = state.parts[0].kind === 'd' ? 'dmy' : 'mdy';
    const date = dateInWords(text, { strict: true, order });
    if (!date) return null;
    return state.parts.map(part => ({ ...part, wanted: date[part.kind] }));
  }
  const found = /^(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/iu.exec(text.trim());
  if (!found) return null;
  let hour = Number(found[1]);
  let period = found[4]?.toUpperCase();
  if (hour > (period ? 12 : 23) || period && hour < 1 || Number(found[2]) > 59 || Number(found[3] ?? 0) > 59) return null;
  const hasPeriod = state.parts.some(part => part.kind === 'period');
  if (hasPeriod && !period) { period = hour >= 12 ? 'PM' : 'AM'; hour = hour % 12 || 12; }
  if (!hasPeriod && period) hour = hour % 12 + (period === 'PM' ? 12 : 0);
  const values = { h: hour, min: Number(found[2]), s: Number(found[3] ?? 0), period };
  return state.parts.map(part => ({ ...part, wanted: values[part.kind] }));
}

export async function fillSegmentedField(target, text, { deadlineAtMs, signal, onPhase } = {}) {
  const check = () => { if (signal?.aborted || Date.now() >= deadlineAtMs) throw Object.assign(new Error('segmented fill stopped'), { code: 'page_action_stopped' }); };
  const before = await target.evaluate(segmentedFieldInPage);
  if (!before) return { filled: false, unconfirmed: true, reason: 'segments_changed' };
  const whole = segmentedValues(before, text);
  const values = whole ?? (before.index >= 0 ? [{ ...before.parts[before.index], wanted: text, index: before.index }] : null);
  if (!values) return { filled: false, refused: 'date_format', value: before.value };
  const holds = (part, wanted) => part?.kind === 'period' ? `${part.value}`.toUpperCase() === `${wanted}`.toUpperCase()
    // A two-digit year holds the year's last two digits; one the widget reports
    // in full must be the year asked (26 can resolve to 2026, never 1926).
    : part?.kind === 'y' && part.width === 2 && /^\d{1,2}$/u.test(`${part.value}`)
      ? Number(part.value) % 100 === Number(wanted) % 100
    : part?.value !== '' && Number(part.value) === Number(wanted);
  // Validate every requested segment before making any changes.
  for (const part of values) {
    if (part.kind !== 'period' && !/^\d{1,4}$/u.test(`${part.wanted}`)) return { filled: false, refused: 'date_format', value: before.value };
    const digits = part.kind === 'y' && part.width === 2 ? `${Number(part.wanted) % 100}` : `${part.wanted}`;
    if (part.kind !== 'period' && part.stated && digits.length > part.width) return { filled: false, refused: 'date_format', value: before.value };
  }
  onPhase?.('input');
  // A time widget may refuse to clear its final section. Clear the entire
  // requested time first, so that refusal cannot leave a newly half-filled time.
  const steps = before.type === 'time' && whole
    ? ['clear', 'type'].flatMap(phase => values.map((_, at) => ({ phase, at })))
    : values.flatMap((_, at) => [{ phase: 'clear', at }, { phase: 'type', at }]);
  for (const { phase, at } of steps) {
    check();
    const part = values[at], index = whole ? at : part.index;
    const width = part.width;
    const digits = part.kind === 'y' && width === 2 ? `${Number(part.wanted) % 100}` : `${part.wanted}`;
    const handle = await target.evaluateHandle((node, index) => {
      const group = node.matches('[role~="group"]') ? node : node.closest('[role~="group"]');
      return [...group.querySelectorAll('[role~="spinbutton"]')].filter(segment => segment.closest('[role~="group"]') === group)[index];
    }, index);
    const segment = handle.asElement();
    try {
      if (!segment) return { filled: false, unconfirmed: true, reason: 'segments_changed' };
      await segment.focus();
      if (phase === 'clear') {
        // Clear before typing: appending to a full year can clamp it to 9999.
        if (['INPUT', 'TEXTAREA'].includes(await segment.evaluate(node => node.tagName))) {
          await segment.fill('');
        } else {
          for (let clear = 0; clear < 8; clear += 1) {
            const current = await target.evaluate(segmentedFieldInPage);
            if (!current?.parts[index]?.value) break;
            check();
            if (!checksOwnKeys(segment)) await requireKeyTarget(segment);
            await segment.press('Backspace');
          }
        }
        const cleared = await target.evaluate(segmentedFieldInPage);
        if (!cleared?.parts[index]) return { filled: false, unconfirmed: true, reason: 'segments_changed' };
        if (cleared.parts[index].value) return { filled: false, unconfirmed: true, reason: 'segment_not_cleared', value: cleared.value };
        if (before.type === 'time' && whole && at === values.length - 1
            && cleared.parts.some(part => part.value)) return { filled: false, unconfirmed: true, reason: 'segment_not_cleared', value: cleared.value };
        continue;
      }
      check();
      // A handle that checks its own keys (IsolatedHandle) confirms the deep
      // focus inside type/press; any other handle is asked here, per segment.
      if (!checksOwnKeys(segment)) await requireKeyTarget(segment);
      await segment.type(part.kind === 'period' ? `${part.wanted}`.slice(0, 1) : digits.padStart(width, '0'));
      const now = await target.evaluate(segmentedFieldInPage);
      if (!holds(now?.parts[index], part.wanted)) return { filled: false, unconfirmed: true, reason: 'segment_not_held', value: now?.value ?? '' };
    } finally { await handle.dispose().catch(() => {}); }
  }
  const after = await target.evaluate(segmentedFieldInPage);
  const held = values.every((part, index) => holds(after?.parts[whole ? index : part.index], part.wanted));
  return { filled: held, value: whole ? after?.value ?? '' : after?.parts[before.index]?.value ?? '',
    ...(held ? { confirmedBy: 'segmented_fields' } : { unconfirmed: true, reason: 'segment_not_held' }) };
}
