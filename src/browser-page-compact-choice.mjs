// Runs in the isolated handle world. A title and its visible abbreviation must together
// identify one offered option. Never infer a selection from a calling code alone.
export function compactChoice(node, action = {}) {
  const memory = globalThis.__apcCompactChoices ??= new WeakMap();
  const prior = memory.get(node);
  if (action.before) memory.delete(node);
  if (!action.before && !action.chosen && !prior) return null;
  if (!node.matches('input[role~="combobox"]') || !node.isConnected) return null;
  const box = node.parentElement;
  if (!box || box.matches('body,form,main') || box.querySelectorAll('input:not([type=hidden]),select,textarea,[role~=combobox],[contenteditable=true]').length !== 1) return null;
  const clean = text => String(text ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const candidates = [...box.querySelectorAll('[title]')].filter(el => el !== node
    && !el.closest('label,button,a,[role~=option],[role~=listbox],[hidden],[aria-hidden=true]')
    && el.getClientRects().length && el.checkVisibility?.({ visibilityProperty:true, opacityProperty:true }) !== false);
  // A separate control counts only when this picker names it explicitly, in
  // the same form. Never search the surrounding form for a plausible title.
  const id = node.getAttribute('aria-describedby')?.trim();
  const peer = id && !/\s/u.test(id) ? node.ownerDocument.getElementById(id) : null;
  const linked = node.form && peer?.form === node.form && peer.matches('input[type=tel]') && peer.getClientRects().length
    && peer.checkVisibility?.({ visibilityProperty: true, opacityProperty: true }) !== false && !peer.closest('[aria-hidden=true]') ? peer : null;
  const titles = [...candidates, linked].filter(Boolean).map(el => clean(el.title)).filter(Boolean);
  if (action.before) return { titles };
  if (node.value !== '' || node.getAttribute('aria-expanded') !== 'false' || titles.length !== 1) return null;
  const display = candidates.length === 1 ? candidates[0] : linked && candidates.length === 0 ? box : null;
  if (!display || (display === box && !/^\+\d{1,4}$/u.test(clean(box.innerText)))) return null;
  const title = titles[0], short = clean(display.innerText);
  if (!title || !short || title.length > 120 || short.length > 32 || !/\p{L}/u.test(title)) return null;
  if (action.chosen) {
    if (!action.baseline || action.baseline.titles.includes(title)) return null;
    const words = clean(`${title} ${short}`);
    if (clean(action.chosen) !== words || action.options.filter(item => clean(item) === words).length !== 1) return null;
    memory.set(node, { display, peer: linked, title, short, selected: action.chosen });
  } else if (prior.peer !== linked || prior.display !== display || prior.title !== title || prior.short !== short) return null;
  return { selected: memory.get(node).selected, query: '', confirmedBy: 'identification' };
}
