// Serializable structural reader. A token is a sibling chip with a remove
// control, or a selected listbox option owned by this field.
export function tokenFieldState(node) {
  const norm = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim();
  // A token's entry box is a one-line input — never a textarea or an editor beside an attachment chip (review P2,
  // 21 Oct 2026) — and its committed tokens sit before it: a clear button or chips after the box (recent searches,
  // suggestions) are not tokens.
  if (!node || node.tagName !== 'INPUT'
    || ['hidden', 'checkbox', 'radio', 'file', 'submit', 'button', 'reset', 'image', 'range', 'color'].includes(`${node.type ?? ''}`.toLowerCase())) return null;
  const doc = node.ownerDocument;
  const hiddenInput = input => {
    if (input.type === 'hidden' || input.hidden === true || input.getAttribute?.('aria-hidden') === 'true') return true;
    const box = input.getBoundingClientRect?.();
    if (box && box.width <= 1 && box.height <= 1) return true;
    const style = doc.defaultView?.getComputedStyle?.(input);
    return style?.display === 'none' || style?.visibility === 'hidden'
      || style?.opacity != null && style.opacity !== '' && Number(style.opacity) === 0;
  };
  for (let root = node.parentElement, depth = 0; root && depth < 4; root = root.parentElement, depth += 1) {
    const boxes = [...(root.querySelectorAll?.('input:not([type="hidden"]), textarea, [contenteditable="true"]') ?? [])];
    if (boxes.some(box => box !== node && !hiddenInput(box))) break;
    const chips = [];
    for (const button of root.querySelectorAll?.('button, [role~="button"]') ?? []) {
      const name = norm(button.getAttribute('aria-label') || button.textContent);
      if (!/^remove\s+\S/iu.test(name) && !/^[×✕]$/u.test(name)) continue;
      const chip = button.parentElement;
      if (!chip || chip.contains(node)) continue;
      if (typeof chip.compareDocumentPosition === 'function' && !(chip.compareDocumentPosition(node) & 4)) continue;
      let text = /^remove\s+/iu.test(name) ? name.replace(/^remove\s+/iu, '') : '';
      if (!text) for (const child of chip.childNodes ?? []) {
        if (child === button || child.nodeType === 1 && child.contains?.(button)) continue;
        text += ` ${child.textContent ?? child.data ?? ''}`;
      }
      text = norm(text);
      if (text) chips.push({ chip, text });
    }
    const listIds = `${node.getAttribute('aria-controls') ?? ''} ${node.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    const fieldName = norm(node.getAttribute('aria-label') || [...(node.labels ?? [])].map(label => label.textContent).join(' ')).toLowerCase();
    const selected = listIds.flatMap(id => {
      const list = doc.getElementById?.(id);
      if (!fieldName || !`${list?.getAttribute('role') ?? ''}`.split(/\s+/u).includes('listbox')
        || norm(list.getAttribute('aria-label')).toLowerCase() !== fieldName) return [];
      return [...(list.querySelectorAll?.('[role~="option"][aria-selected="true"]') ?? [])];
    });
    if (!chips.length && !selected.length) continue;
    const tokens = [...new Set([...chips.map(item => item.text), ...selected.map(item => norm(item.getAttribute('aria-label') || item.textContent))])];
    const hidden = [...(root.querySelectorAll?.('input') ?? [])].filter(input => input !== node && hiddenInput(input))
      .flatMap(input => `${input.value ?? ''}`.split(',').map(norm)).filter(Boolean);
    let label = '';
    const walk = parent => { for (const child of parent.childNodes ?? []) {
      if (child === node || chips.some(item => item.chip === child) || child.nodeType === 1 && child.matches?.('input, button, [role~="listbox"]')) continue;
      if (child.nodeType === 3) label += ` ${child.data}`;
      else if (child.nodeType === 1) walk(child);
    } };
    walk(root);
    return { tokenField: true, tokens, hidden, label: norm(label).slice(0, 128) };
  }
  return null;
}
