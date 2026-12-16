// A specific input shape may keep typed text while offering optional choices.
// This reader is passed to the isolated DOM; no general picker/name/value rule
// is changed to recognise it.
export function freeTextAutocompleteInput(node) {
  if (!(node.tagName === 'INPUT' && ['text', 'search', 'email', 'url', 'tel'].includes(`${node.type ?? 'text'}`.toLowerCase())
    && ['list', 'both'].includes(node.getAttribute('aria-autocomplete'))
    && node.isConnected === true && node.disabled !== true && node.getAttribute('aria-disabled') !== 'true'
    && node.readOnly !== true && node.getAttribute('readonly') === null && node.getAttribute('aria-readonly') !== 'true')) return false;
  if (`${node.getAttribute('role') ?? ''}`.split(/\s+/u).includes('combobox')) return true;
  if (`${node.getAttribute('role') ?? ''}`.trim()) return false;
  // ARIA 1.1 keeps the combobox role on the wrapper. The nearest such
  // ancestor must name the same popup as the editable input; proximity or
  // an unrelated outer combobox is not enough.
  const popupIds = `${node.getAttribute('aria-controls') ?? ''} ${node.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  if (!popupIds.length) return false;
  for (let at = node.parentElement, depth = 0; at && depth < 3; at = at.parentElement, depth += 1) {
    if (!`${at.getAttribute('role') ?? ''}`.split(/\s+/u).includes('combobox')) continue;
    return `${at.getAttribute('aria-controls') ?? ''} ${at.getAttribute('aria-owns') ?? ''}`.split(/\s+/u)
      .some(id => id && popupIds.includes(id));
  }
  return false;
}

// Advice is built from the final visible list, never the list saved before blur.
export function freeTextSuggestionReply(list) {
  if (list?.count > 0 && !list.busy) return {
    suggestions: list.texts, next: 'pick one to choose a suggestion',
  };
  if (list?.count === 0 && list.listPresent === true) return {
    suggestions: 'none', next: 'No suggestions are currently visible; fill again to request suggestions.',
  };
  return { suggestions: list !== null && list?.count === 0 ? 'closed' : 'stale',
    next: 'Fill again or clickPhrase the field to reopen its suggestions.' };
}

// A trusted blur lets the page commit or reject its query. The caller owns
// keyboard focus validation, the operation check, and the read deadline.
export async function settleFreeTextAutocomplete(target, wanted, { remaining, sendKey, check,
  bounded = pending => pending, pause = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  check();
  if (remaining() <= 250) return { held: false, unconfirmed: true, reason: 'settlement_deadline' };
  await sendKey(() => target.press('Tab', { timeout: Math.min(1_000, remaining()) }));
  check();
  await pause(Math.min(150, Math.max(0, remaining() - 50)));
  check();
  if (remaining() <= 50) return { held: false, unconfirmed: true, reason: 'settlement_deadline' };
  // Kept words are no choice where the page commits through a value of its
  // own for this box (an empty hidden "country_id" beside "Country"): that
  // stays refused. An unrelated empty hidden field changes nothing.
  const state = await bounded(target.evaluate(node => {
    const say = text => `${text ?? ''}`.toLowerCase().match(/\p{L}{3,}/gu) ?? [];
    const own = new Set([...say(node.id), ...say(node.getAttribute('name')), ...say(node.getAttribute('aria-label')),
      ...[...(node.labels ?? [])].flatMap(label => say(label.textContent))]);
    let pendingId = false;
    let wrapper = null;
    if (!`${node.getAttribute('role') ?? ''}`.trim()) {
      const ids = `${node.getAttribute('aria-controls') ?? ''} ${node.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
      for (let at = node.parentElement, depth = 0; at && depth < 3; at = at.parentElement, depth += 1) {
        if (!`${at.getAttribute('role') ?? ''}`.split(/\s+/u).includes('combobox')) continue;
        if (`${at.getAttribute('aria-controls') ?? ''} ${at.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).some(id => id && ids.includes(id))) wrapper = at;
        break;
      }
    }
    // Main's search from the box; for an ARIA 1.1 wrapper, the same search
    // from the wrapper as well (the box can sit a few levels below it), so a
    // wrapper's box answers as a combobox box in the wrapper's place would.
    for (const start of wrapper ? [node, wrapper] : [node]) {
      for (let at = start.parentElement, depth = 0; at && depth < 3 && !pendingId; at = at.parentElement, depth += 1) {
        pendingId = [...at.querySelectorAll('input[type="hidden"]')].slice(0, 16).some(hidden => hidden.value === ''
          && [...say(hidden.getAttribute('name')), ...say(hidden.id)].some(word => own.has(word)));
      }
    }
    return { connected: node.isConnected === true, value: node.value, pendingId };
  }));
  if (state === null || state?.connected !== true) return { held: false, unconfirmed: true, reason: 'value_readback_unconfirmed' };
  return { held: state.value === wanted && state.pendingId !== true, value: `${state.value ?? ''}` };
}
