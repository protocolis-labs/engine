// SELECTFILL01431 (5 Dec 2026). Serialized into a page: the one way a native <select> is chosen, written and read back by
// every write that is not a person's own hand (the broker's field writer, the broker's autofill, a form dispatch). The
// choosing is src/pure/select-option-match.mjs's rule, handed in as `match` (its own source text, embedded beside this one).
//
// choose(select, wanted, meaning, settings): { state: 'chosen', option, same } or a refusal that is never a silent blank
// (`same`: the options that are this same choice: options that mean the same, "Jul" beside "July", or that carry its
// value and show its words. Never an option that only shares its value: Washington and Western Australia may both be
// valued "WA"):
//   { state: 'select_option_absent' | 'select_option_ambiguous', options: the list's visible texts, optionCount }.
//   The texts are ALL the list's (the first 64), never the ones that answered the wanted value: for a blind fill, which
//   options matched a hidden value would say something about it.
// settingsOf(by): the matcher's settings for a caller's choice ({ exact, index, country }).
// write(select, option): as a person's choice. The value goes through the prototype's own setter (a page framework that
//   keeps its own setter on the element is not told, so its change handler sees a change), then `input` and `change`, both
//   bubbling, in that order. False where the platform gives no setter.
// holds(select, wanted, meaning, settings): 'held' when the select's chosen option is one the wanted value chooses now
//   (BY MEANING, the routing seat's ruling 4: the browser's own autofill choosing "July" where this rule's first is "Jul"
//   holds the same choice, and is never written over); 'lost' when it holds nothing or its empty first choice (a page
//   that puts its own state back); else 'different'. The option held is judged itself (the attack's F1): another option
//   that only carries the chosen one's value is 'different'.
export function selectWriterSource(match) {
  const rows = select => Array.from(select.options).slice(0, 2000);
  const off = option => option.disabled === true || option.closest('optgroup[disabled]') !== null;
  const said = option => `${option.label || option.textContent || ''}`.replace(/\s+/gu, ' ').trim();
  // The page's own language, for a month's name in it ("März", "juillet"): the nearest lang attribute, then the browser's.
  const localesOf = select => {
    const found = [];
    try { found.push(select.closest?.('[lang]')?.getAttribute('lang') ?? null, select.ownerDocument?.documentElement?.lang ?? null, typeof navigator === 'object' ? navigator.language : null); } catch { /* none */ }
    return [...new Set(found.filter(item => typeof item === 'string' && item.trim() !== '').map(item => item.trim()))].slice(0, 3);
  };
  // The matcher's settings for a caller's choice (chooseBy): `exact` with the place the caller chose it at, a state's country.
  const settingsOf = by => ({ ...(by?.exact === true ? { steps: ['exact'], ...(Number.isSafeInteger(by.index) ? { index: by.index } : {}) } : {}),
    ...(typeof by?.country === 'string' ? { country: by.country } : {}) });
  const choose = (select, wanted, meaning = null, settings = {}) => {
    const options = rows(select);
    const result = match(options.map(option => ({ value: option.value, text: said(option), disabled: off(option) })), wanted, meaning, { locales: localesOf(select), ...settings });
    if (result.state === 'chosen') return { state: 'chosen', option: options[result.index], index: result.index, by: result.by, same: (result.same ?? [result.index]).map(index => options[index]) };
    const live = options.filter(option => !off(option));
    return { state: result.state === 'ambiguous' ? 'select_option_ambiguous' : 'select_option_absent',
      options: live.slice(0, 64).map(option => said(option).slice(0, 80)), optionCount: live.length };
  };
  const write = (select, option) => {
    const setValue = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
    if (typeof setValue !== 'function') return false;
    Reflect.apply(setValue, select, [option.value]);
    // Two options may carry one value; the chosen one is the one selected.
    if (select.options[select.selectedIndex] !== option) {
      const setIndex = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'selectedIndex')?.set;
      if (typeof setIndex === 'function') Reflect.apply(setIndex, select, [rows(select).indexOf(option)]);
    }
    select.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    select.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };
  const holds = (select, wanted, meaning = null, settings = {}) => {
    // (A world that keeps no selectedIndex, a stand-in: the one option that carries the select's value.)
    const carrying = Number.isInteger(select.selectedIndex) ? null : rows(select).filter(option => `${option.value}` === `${select.value}`);
    const now = carrying === null ? select.options[select.selectedIndex] ?? null : carrying.length === 1 ? carrying[0] : null;
    const chosen = choose(select, wanted, meaning, { ...settings, whole: true });
    if (chosen.state === 'chosen' && now !== null && chosen.same.includes(now)) return 'held';
    return now === null || `${now.value}` === '' ? 'lost' : 'different';
  };
  return { choose, write, holds, settingsOf };
}
