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
  // A compound telephone field can mirror its visible dial-code picker in
  // a second, collapsed country selector. A hidden title is never sufficient:
  // bind the same form, fieldset, phone, controller and list before the press,
  // then require changed selection state AND the visible code beside the query.
  const group = node.closest('fieldset');
  const legend = group?.querySelector(':scope > legend');
  if (!linked && !candidates.length && node.form && /^(?:mobile )?(?:phone|telephone|tel)(?: number)?[ *:]*$/iu.test(clean(legend?.textContent))) {
    const phones = group.querySelectorAll('input[type=tel]');
    const phone = phones.length === 1 ? phones[0] : null;
    const host = phone?.parentElement;
    const visible = el => el && !el.closest('[hidden],[aria-hidden=true]') && el.getClientRects().length
      && el.checkVisibility?.({ visibilityProperty: true, opacityProperty: true }) === true;
    if (host && !host.contains(node) && phone.form === node.form && phone.closest('fieldset') === group && visible(phone)
        && [...group.querySelectorAll('[role~=combobox]')].every(el => el === node || host.contains(el))) {
      const buttons = host.querySelectorAll('button[title][aria-controls][aria-expanded=false]');
      const button = buttons.length === 1 ? buttons[0] : null;
      const panel = button && node.getRootNode().getElementById(button.getAttribute('aria-controls'));
      const lists = panel && host.contains(panel) && button.form === node.form ? panel.querySelectorAll('[role~=listbox]') : [];
      if (lists.length === 1) {
        const list = lists[0], title = clean(button.title), state = clean(button.getAttribute('aria-label'));
        const controls = ['aria-controls', 'aria-owns'].flatMap(key => clean(node.getAttribute(key)).split(' ')).filter(Boolean);
        if (action.before) {
          memory.set(node, { pending: true, group, phone, button, panel, list, title, state, controls });
          return { titles: [title], phoneGroup: true };
        }
        const display = box.previousElementSibling;
        const short = clean(display?.innerText), words = `${title} ${short}`;
        const suffix = ` ${title} (${short})`;
        if (prior?.group !== group || prior.phone !== phone || prior.button !== button || prior.panel !== panel || prior.list !== list
            || node.value !== '' || node.getAttribute('aria-expanded') !== 'false' || !visible(display)
            || !/^\+\d{1,4}$/u.test(short) || !title || title.length > 120 || !/\p{L}/u.test(title)
            || !state.endsWith(suffix) || !/^(?:change country, )?selected$/iu.test(state.slice(0, -suffix.length))) return null;
        // A collapsed picker may remove its list or drop aria-controls. Any
        // surviving selection in the picker's own list or its mirror must agree.
        const ids = new Set([...prior.controls, ...controls]);
        const sources = new Set([list]);
        for (const id of ids) {
          const controlled = node.getRootNode().getElementById(id);
          if (controlled) sources.add(controlled);
        }
        for (const source of sources) {
          const marked = source.querySelectorAll('[aria-selected=true],[aria-checked=true],option:checked');
          if (marked.length > 1 || (marked.length && ![words, title + short].includes(clean(marked[0].textContent)))) return null;
        }
        if (action.chosen) {
          if (!action.baseline?.phoneGroup || !prior.pending || prior.title === title || prior.state === state
              || clean(action.chosen) !== words || action.options.filter(item => clean(item) === words).length !== 1) return null;
          memory.set(node, { group, phone, button, panel, list, title, state, short, display, controls: [...ids], selected: action.chosen });
        } else if (prior.pending || prior.display !== display || prior.short !== short || prior.title !== title || prior.state !== state) return null;
        return { selected: memory.get(node).selected, query: '', confirmedBy: 'identification' };
      }
    }
  }
  if (action.baseline?.phoneGroup || (!action.before && prior?.group)) return null;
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
