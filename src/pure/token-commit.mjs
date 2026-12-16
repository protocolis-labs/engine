import { foldPunctuation } from './text-fold.mjs';
// ONE NAME FORM (0.10.5 switch 2): a committed chip's words and the value in the one name form after the punctuation
// fold, on both sides: nameKeys(chip) holds nameKey(value).
import { nameKey, nameKeys } from './control-name.mjs';
// Chips, selected options and hidden inputs can render one selection.
// Count within each representation, never sum across representations.
export function tokenCommit(input = {}) {
  if (input.op !== 'decide' || input.holds !== false || typeof input.value !== 'string'
    || typeof input.now !== 'string' || input.now.length >= input.value.length || !input.after) return {};
  const fold = text => foldPunctuation({ op: 'fold', text }).text;
  const wanted = nameKey(fold(input.value));
  if (!wanted) return {};
  const matches = values => (values ?? []).filter(text => nameKeys(fold(text)).includes(wanted));
  const representations = state => [
    ...(Array.isArray(state?.tokens) ? [state.tokens] : [state?.tokens?.chips, state?.tokens?.selected]), state?.hidden,
  ];
  const count = state => Math.max(...representations(state).map(values => matches(values).length));
  const added = count(input.after) - count(input.before);
  if (added <= 0) return {};
  if (count(input.after) > 1) return { committed: false, count: count(input.after) };
  return { committed: true, as: 'token', value: representations(input.after).flatMap(matches)[0] };
}
