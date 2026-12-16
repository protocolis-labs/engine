// Token identity and create verbs are data, independent of any widget library.
export const TOKEN_OPTION_RULES = Object.freeze({ createWords: ['add', 'create', 'use'] });

// ONE NAME FORM (0.10.5 switch): an option's words and name, and the typed value, in the one name form
// (src/pure/control-name.mjs: nameKey, inlined, so the function stays self-contained); a given identity keeps its fold.
import { withControlName } from './control-name.mjs';

// (Its default rules are TOKEN_OPTION_RULES, written into its source as data: the rebuilt function names nothing outside.)
export const tokenOptionIndex = withControlName(`${function tokenOptionIndex(options, wanted, rules = __APC_TOKEN_OPTION_RULES__) {
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const nameKey = __APC_NAME_KEY__;
  const query = nameKey(wanted);
  if (!query) return -1;
  const whole = text => {
    let at = text.indexOf(query);
    const part = char => !!char && /[\p{L}\p{N}_@.+#-]/u.test(char);
    while (at >= 0) {
      if (!part(text[at - 1]) && !part(text[at + query.length])) return true;
      at = text.indexOf(query, at + 1);
    }
    return false;
  };
  const existing = [], creates = [];
  options.forEach((option, index) => {
    if (option.disabled) return;
    const text = nameKey(option.text), name = nameKey(option.name);
    const create = rules.createWords.some(word => text.startsWith(`${word} `));
    if (!(whole(create ? text.replace(/(?:…|\.{3})$/u, '') : text) || whole(name))) return;
    (create ? creates : existing).push(index);
  });
  const pool = existing.length ? existing : creates;
  // One person or tag listed twice collapses. Two with the same words but different identities (contact ids in a
  // data-value) are two people unless the typed value is itself an address (it holds "@"): an address names one
  // recipient whatever row ids the list gives its entries (review P1, 21 Oct 2026).
  const addressed = query.includes('@');
  const identities = new Set(pool.map(index => {
    const given = options[index].identity;
    return !addressed && given !== undefined && given !== null && `${given}`.trim()
      ? `id:${norm(given)}` : nameKey(options[index].name || options[index].text);
  }));
  return identities.size === 1 ? pool[0] : -1;
}}`.replace('__APC_TOKEN_OPTION_RULES__', () => JSON.stringify(TOKEN_OPTION_RULES)));
