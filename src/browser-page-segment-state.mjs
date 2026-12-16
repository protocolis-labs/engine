// Called only for a spinbutton already found by the field scan (or its
// labelled group). No page scan, mutation, secret composition or layout guess.
export function segmentedFieldInPage(element, { elements = false } = {}) {
  const norm = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim();
  const kindOf = words => {
    const name = norm(words).toLowerCase().replace(/[^a-z]+/gu, '');
    return ({ month: 'm', day: 'd', year: 'y', hour: 'h', hours: 'h', minute: 'min', minutes: 'min',
      second: 's', seconds: 's', ampm: 'period', dayperiod: 'period' })[name] ?? null;
  };
  const nameOf = node => {
    const root = node.getRootNode?.() ?? node.ownerDocument;
    return norm(node.getAttribute('aria-label')) || norm(`${node.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u)
      .filter(Boolean).map(id => (root.getElementById?.(id) ?? node.ownerDocument.getElementById(id))?.textContent).join(' '));
  };
  const isGroup = element.matches?.('[role~="group"]');
  // Reject unrelated numeric spinbuttons before looking through their group.
  if (!isGroup && !kindOf(nameOf(element))) return null;
  const group = isGroup ? element : element.closest?.('[role~="group"]');
  if (!group) return null;
  const label = nameOf(group);
  if (!label) return null;
  const nodes = [...group.querySelectorAll('[role~="spinbutton"]')].filter(node => node.closest('[role~="group"]') === group);
  if (nodes.length < 2 || nodes.length > 6) return null;
  const parts = nodes.map(node => {
    const name = nameOf(node);
    const placeholder = norm(node.getAttribute('aria-placeholder') ?? node.getAttribute('placeholder') ?? node.getAttribute('data-placeholder'));
    const now = node.getAttribute('aria-valuenow');
    const valueText = norm(node.getAttribute('aria-valuetext'));
    const text = norm(['INPUT', 'TEXTAREA'].includes(node.tagName) ? node.value : node.innerText ?? node.textContent);
    const kind = kindOf(name);
    const value = norm(kind === 'period' && /^(?:AM|PM)$/iu.test(valueText) ? valueText : now ?? node.getAttribute('aria-valuetext') ?? text);
    // A section may expose an empty-state phrase while showing an unstated
    // repeated-letter placeholder. Preserve actual words and Unicode digits.
    const empty = !value || value === placeholder || (now === null
      && !/\p{Nd}/u.test(valueText) && !/\p{Nd}/u.test(text)
      && (!text || /^(\p{L})\1+$/iu.test(text)));
    // A width the segment states bounds the digits typed: what it shows (its
    // placeholder, or a year shown in two digits) before its maximum, which
    // can be a full year behind a two-digit display. Without one, digits are
    // padded as before and never refused.
    const maximum = node.getAttribute('aria-valuemax');
    const digits = maximum !== null && maximum.trim() !== '' && Number.isInteger(Number(maximum)) && Number(maximum) >= 0
      ? `${Number(maximum)}`.length : null;
    // Two shown year digits are a YY display only when the widget reports the
    // full year they end (2026, "2026.0" or a valuetext year shown as 26), not
    // a full-year field showing the year 26.
    // (A valuetext year is its first number, and only a four-digit one: "26
    // (valid through 2026)" reports 26, not its bound.)
    const reported = Number.parseFloat(node.getAttribute('aria-valuenow')
      ?? (`${node.getAttribute('aria-valuetext') ?? ''}`.match(/\d+(?:\.\d+)?/u)?.[0] ?? '').replace(/^(?!\d{4}(?:\.\d+)?$).*$/u, ''));
    const shown = /^(?:yy|yyyy|mm|dd|hh|ss)$/iu.test(placeholder) ? placeholder.length
      : kind === 'y' && /^\d{2}$/u.test(text) && Number.isInteger(reported) && reported >= 1000 && reported <= 9999
        && reported % 100 === Number(text) ? 2 : null;
    const stated = shown ?? (digits !== null ? (kind === 'y' ? (digits <= 2 ? 2 : 4) : Math.min(digits, 2)) : null);
    const width = stated ?? (kind === 'y' ? 4 : /^[A-Za-z]{2}$/u.test(placeholder) || /^\d{2}$/u.test(value) ? 2 : 1);
    return { kind, name, value: empty ? '' : value, placeholder,
      width, stated: stated !== null,
      ...(elements ? { element: node } : {}) };
  });
  if (parts.some(part => !part.kind) || new Set(parts.map(part => part.kind)).size !== parts.length) return null;
  const kinds = parts.map(part => part.kind);
  const type = kinds.every(kind => ['m', 'd', 'y'].includes(kind)) && kinds.includes('m') && kinds.includes('d') ? 'date'
    : kinds.every(kind => ['h', 'min', 's', 'period'].includes(kind)) && kinds.includes('h') && kinds.includes('min') ? 'time' : null;
  if (!type) return null;
  const separator = type === 'date' ? '/' : ':';
  const value = parts.map((part, index) => `${index ? part.kind === 'period' ? ' ' : separator : ''}${part.value || part.placeholder || part.name}`).join('');
  return { label, type, value, parts, index: nodes.indexOf(element), ...(elements ? { element: group } : {}) };
}
