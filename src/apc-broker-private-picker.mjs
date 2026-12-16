import { matchSelectOption } from './pure/select-option-match.mjs';

// Serialized into a pinned document. This small adapter supports an explicit
// ARIA combobox/listbox relationship, never a page-wide text search or submit.
// SELECTFILL01431: `match` is the one rule that chooses a dropdown's option (src/pure/select-option-match.mjs), handed in
// by the page function that embeds this one; with it an option is chosen as a native select's is (its words, then its
// meaning, then its data-value), and a value that chooses no single option answers select_option_absent or
// select_option_ambiguous with the list's words. Without it (an older caller) the option is the one whose data-value or
// words equal the value, as before.
export function privatePickerSource(match = null) {
  const isPicker = element => element?.getAttribute('role') === 'combobox'
    // Native editable street inputs remain text fields even while their
    // suggestion popup is absent or empty. No option needs to be selected.
    && !(element.localName === 'input' && ['text', 'search'].includes(element.type)
      && `${element.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u)
        .some(token => ['street-address', 'address-line1', 'address-line2'].includes(token)));
  const visible = element => {
    const style = getComputedStyle(element);
    return element.isConnected && !element.closest('[hidden],[inert],[aria-hidden="true"]')
      && style.display !== 'none' && style.visibility === 'visible' && element.getClientRects().length > 0;
  };
  const binding = element => {
    if (!isPicker(element) || !element.isConnected || element.ownerDocument !== document
      || element.disabled || element.readOnly || element.getAttribute('aria-disabled') === 'true'
      || !['button', 'div', 'span', 'input'].includes(element.localName)
      || (element.localName === 'button' && element.type !== 'button')
      || (element.localName === 'input' && !['text', 'search'].includes(element.type))
      || element.querySelector('a,button,input,select,textarea,[role="combobox"]')) return null;
    const id = element.getAttribute('aria-controls');
    if (!id || /\s/.test(id) || id.length > 256) return null;
    const lists = document.querySelectorAll(`#${CSS.escape(id)}`);
    if (lists.length !== 1 || lists[0].getAttribute('role') !== 'listbox') return null;
    const list = lists[0];
    if (list.getAttribute('aria-multiselectable') === 'true') return null;
    const owners = Array.from(document.querySelectorAll('[role="combobox"][aria-controls]'))
      .filter(node => node.getAttribute('aria-controls') === id);
    if (owners.length !== 1 || owners[0] !== element) return null;
    const options = Array.from(list.querySelectorAll('[role="option"]'));
    if (!options.length || options.length > 256 || options.some(option => option.closest('[role="listbox"]') !== list
      || !['div', 'span', 'li'].includes(option.localName)
      || option.querySelector('a,button,input,select,textarea,form,[role="option"]')
      || (option.textContent ?? '').length > 4096)) return null;
    return { list, options };
  };
  const fingerprint = element => {
    const bound = binding(element);
    if (!bound) return null;
    return JSON.stringify({ control: ['aria-controls', 'aria-label', 'aria-labelledby', 'autocomplete', 'id', 'name', 'aria-required'].map(name => element.getAttribute(name)), options: bound.options.map(option => [
      option.localName, option.getAttribute('data-value'), option.textContent.trim(), option.getAttribute('aria-disabled'), option.hasAttribute('disabled'),
    ]) });
  };
  const live = bound => bound.options.filter(option => option.getAttribute('aria-disabled') !== 'true'
    && !option.hasAttribute('disabled') && !option.closest('[inert]'));
  const wordsOf = option => `${option.textContent ?? ''}`.replace(/\s+/gu, ' ').trim();
  // The options the value chooses: one, or none, or the several it cannot tell apart. A row with no data-value is its own
  // choice (two rows that read the same are two choices, as before).
  // (`same`: every option that is the one choice, where options mean the same thing: any of them selected is the choice held.)
  const resolve = (bound, value, choice = null) => {
    const options = live(bound);
    if (typeof match !== 'function') {
      const matches = options.filter(option => option.getAttribute('data-value') === value || option.textContent.trim() === value);
      return { matches, same: matches.length === 1 ? matches : [] };
    }
    const result = match(options.map((option, index) => ({ value: option.getAttribute('data-value') ?? '', text: wordsOf(option),
      key: option.hasAttribute('data-value') ? `v:${option.getAttribute('data-value')}` : `i:${index}` })), value, choice?.meaning ?? null,
    (choice?.exact === true ? { steps: ['exact'] } : typeof choice?.country === 'string' ? { country: choice.country } : {}));
    return result.state === 'chosen' ? { matches: [options[result.index]], same: (result.same ?? [result.index]).map(index => options[index]) }
      : { matches: result.state === 'ambiguous' ? result.indexes.map(index => options[index]) : [], same: [] };
  };
  const matching = (bound, value, choice = null) => resolve(bound, value, choice).matches;
  const refusal = (bound, matches) => (typeof match !== 'function' ? { state: 'not_writable' }
    : { state: matches.length > 1 ? 'select_option_ambiguous' : 'select_option_absent', options: live(bound).slice(0, 64).map(option => wordsOf(option).slice(0, 80)), optionCount: live(bound).length });
  const selected = (element, value, choice = null) => {
    const bound = binding(element);
    if (!bound) return false;
    const { same } = resolve(bound, value, choice);
    const on = bound.options.filter(option => option.getAttribute('aria-selected') === 'true');
    return same.length > 0 && on.length === 1 && same.includes(on[0])
      && element.getAttribute('aria-expanded') === 'false';
  };
  const operate = (element, { value = null, write = false, beforeSelect = null, choice = null } = {}) => {
    const bound = binding(element);
    if (!bound || !visible(element)) return { state: 'not_writable' };
    if (value === null) return { state: 'writable' };
    // SELECTFILL01431, a SAFETY rule (the routing seat's ruling 1, 5 Dec 2026): a value the agent may not read (a card's
    // number or security code, a password) is NEVER chosen from a page's own list, by any path. A list that offers the
    // value holds it in its own words, and the widget would then show it as text. Nothing is opened, nothing is pressed.
    if (choice?.secret === true) return { state: 'secret_custom_widget' };
    const matches = matching(bound, value, choice);
    if (element.getAttribute('aria-required') === 'true' && !value.trim()) return { state: 'not_writable' };
    if (matches.length !== 1) return refusal(bound, matches);
    if (!write) return { state: 'writable' };
    if (selected(element, value, choice)) return { state: 'written' };
    const before = fingerprint(element), option = matches[0];
    if (element.getAttribute('aria-expanded') !== 'true') element.click();
    const current = binding(element);
    // Opening is one intentional action, never retried. A replaced popup,
    // changed option, or asynchronous widget cannot acquire the secret.
    if (!current || current.list !== bound.list || !current.options.includes(option)
      || fingerprint(element) !== before || (beforeSelect && !beforeSelect()) || !visible(option) || element.getAttribute('aria-expanded') !== 'true') return { state: 'not_writable' };
    option.click();
    return { state: selected(element, value, choice) ? 'written' : 'not_writable' };
  };
  return { isPicker, fingerprint, operate, selected };
}
// `expected`: the value, or { value, choice } where the caller chose by meaning or holds the option's own data-value.
export const privatePickerReadBack = new Function(`return (element, expected) => (${privatePickerSource})(${matchSelectOption}).selected(element, typeof expected === 'string' ? expected : expected?.value, typeof expected === 'string' ? null : expected?.choice ?? null)`)();
