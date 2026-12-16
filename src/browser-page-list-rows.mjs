// FC-0292 (LISTROWS32). A row of an open popup answers to its own words. A picker can draw its choices as plain rows
// under a role=listbox panel, with no option role, only the pointer a person sees. Such a row matches a phrase its text
// holds side by side on whole-word edges, across its lines. The runtime asks this only when main's whole look found
// nothing (#phraseOrListRow), so nothing here ever competes with what main finds.
//
// Nothing here imports anything. The page functions run in APC's isolated world: listRowsSaying carried by
// composeSecretPageFunction (__APC_LIST_ROWS_SAYING__), with the word rule (src/list-row-words.mjs) handed to it as `says`.

// The rows of the open popups whose words say the phrase, and the elements that hold those words.
//
// A popup is a shown listbox that a combobox with aria-expanded="true" names (aria-controls, aria-owns), or, for a
// focused combobox with aria-expanded="true" that names nothing, the one shown listbox on the page, floating as a popup
// does. A listbox that merely stands on the page (a chat, a results list) is no popup.
//
// A row is where the pointer begins under its panel: its parts inherit the cursor, and the cap and the checks are the
// row's own. A control inside a row keeps its own words. `holders` are what a press lands on, the deepest shown parts
// that hold the whole phrase, so the press falls on the words and not on whatever sits at the middle of the row. A
// phrase said twice under one pointer is two holders: a choice, never a silent first. A bound that cuts the walk after
// a row was found makes `complete` false, so that row is never taken for the only one.
//
// ROWFILL32 (FC-0292): a null phrase lists every row of the popups `of` (one combobox) names, as fill's suggestions:
// each row with one holder, the deepest shown part holding the row's first line, the words a person presses. A row
// holding a control of its own is no suggestion, its middle being no safe press.
export function listRowsSaying(phrase, { shown, over, says, of = null }) {
  const CONTROLS = 'a[href], button, input, select, textarea, [role~="button"], [role~="link"], [role~="tab"], [role~="menuitem"], [contenteditable]';
  const OPEN = '[role~="combobox"][aria-expanded="true"]';
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const pointer = element => getComputedStyle(element).cursor === 'pointer';
  const answer = { rows: [], holders: [], complete: true };
  const seen = new Set();
  let cut = false;
  const rowSays = (element, panel) => {
    const parent = element.parentElement ?? element.getRootNode().host;
    if (!pointer(element) || (parent !== panel && pointer(parent))) return false;
    if (element.closest('[role~="option"]') || element.querySelector('[role~="option"]') || element.closest(CONTROLS)) return false;
    if (element.matches('[disabled], .disabled') || element.closest('[aria-disabled="true"], fieldset[disabled], [inert]')) return false;
    if (getComputedStyle(element).pointerEvents === 'none' || !shown(element)) return false;
    const text = normalize(element.innerText);
    if (phrase === null) return text.length > 0 && text.length <= 512 && element.querySelector(CONTROLS) === null;
    if (text.length > 512 || !says(text, phrase)) return false;
    return ![...element.querySelectorAll(CONTROLS)].some(control => says(normalize(control.innerText), phrase));
  };
  const holdersOf = (element, words = phrase) => {
    const parts = [...(element.shadowRoot?.children ?? []), ...element.children]
      .filter(part => shown(part) && !part.matches(CONTROLS) && getComputedStyle(part).pointerEvents !== 'none'
        && says(normalize(part.innerText), words));
    return parts.length === 0 ? [element] : parts.flatMap(part => holdersOf(part, words));
  };
  const firstLine = element => `${element.innerText ?? ''}`.split('\n').map(normalize).find(line => line.length > 0) ?? '';
  const walk = (scope, panel) => {
    for (const element of scope.querySelectorAll('*')) {
      if (cut) return;
      if (seen.has(element)) continue;
      seen.add(element);
      if (seen.size > 5_000 || (seen.size % 256 === 0 && over())) { cut = true; answer.complete = answer.rows.length === 0; return; }
      if (element.shadowRoot) walk(element.shadowRoot, panel);
      if (rowSays(element, panel)) {
        answer.rows.push(element);
        answer.holders.push(...(phrase === null ? [holdersOf(element, firstLine(element))[0]] : holdersOf(element)));
      }
    }
  };
  // Shown, with a box of its own, somewhere a scroll can reach.
  const drawn = panel => {
    const box = panel.getBoundingClientRect(), view = panel.ownerDocument.defaultView;
    return shown(panel) && panel.checkVisibility?.({ opacityProperty: true }) !== false && box.width > 0 && box.height > 0
      && box.right + (view?.scrollX ?? 0) > 0 && box.bottom + (view?.scrollY ?? 0) > 0;
  };
  const floats = panel => {
    for (let at = panel; at && at !== document.body; at = at.parentElement) if (['absolute', 'fixed'].includes(getComputedStyle(at).position)) return true;
    return false;
  };
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  const focused = active?.matches?.(OPEN) ? active : null;
  const panels = new Set();
  for (const box of of !== null ? [of].filter(box => box.matches?.(OPEN)) : new Set([...document.querySelectorAll(OPEN), ...(focused ? [focused] : [])])) {
    const ids = `${box.getAttribute('aria-controls') ?? ''} ${box.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    for (const id of ids) {
      const panel = box.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id);
      if (panel?.matches('[role~="listbox"]') && drawn(panel)) panels.add(panel);
    }
    if (ids.length === 0 && box === focused) {
      const lists = [...document.querySelectorAll('[role~="listbox"]')].filter(drawn);
      if (lists.length === 1 && floats(lists[0])) panels.add(lists[0]);
    }
  }
  for (const panel of panels) {
    if (panel.shadowRoot) walk(panel.shadowRoot, panel);
    walk(panel, panel);
  }
  return answer;
}

// The combobox a row's list belongs to: the one that names the list (aria-controls, aria-owns), else the focused
// combobox that says it is open. Null when neither tells.
export function listRowCombobox(row) {
  let panel = row;
  while (panel && !panel.matches('[role~="listbox"]')) panel = panel.parentElement ?? panel.getRootNode().host ?? null;
  if (!panel) return null;
  const id = panel.id ? CSS.escape(panel.id) : null;
  const named = id ? document.querySelector(`[role~="combobox"][aria-controls~="${id}"], [role~="combobox"][aria-owns~="${id}"]`) : null;
  if (named) return named;
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  return active?.matches?.('[role~="combobox"][aria-expanded="true"]') ? active : null;
}

// ROWFILL33: snapshot actual elements before the press, including controls in open shadow roots. Replacement
// controls can recover their old value by name/label inside the same form; surviving/renamed elements always use
// their own value. This private isolated-world snapshot is discarded by the final read.
export function listRowFormValues(node) {
  const key = Symbol.for('apc.rowfill33.before');
  delete node[key];
  const doc = node.ownerDocument ?? document, controls = [], roots = [doc];
  // Preserve ROWFILL32's bounded light-DOM baseline if the deeper snapshot cannot finish.
  const legacy = {}, seen = {};
  for (const control of [...doc.querySelectorAll('input, select, textarea')].slice(0, 400)) {
    const name = control.name || control.id || '';
    seen[name] = (seen[name] ?? 0) + 1;
    if (control !== node) legacy[`${name}#${seen[name]}`] = `${control.value ?? ''}`;
  }
  node[key] = { legacy };
  try {
    let complete = true;
    walk: for (const root of roots) for (const element of root.querySelectorAll('*')) {
      if (element.shadowRoot) roots.push(element.shadowRoot);
      if (element.matches('input, select, textarea')) {
        if (controls.length === 400) { complete = false; break walk; }
        controls.push(element);
      }
    }
    const parent = element => element.parentElement ?? element.getRootNode?.()?.host ?? null;
    const form = control => {
      if (control.form) return control.form;
      for (let at = parent(control); at; at = parent(at)) if (at.matches('form')) return at;
      return null;
    };
    const label = control => [control.getAttribute('aria-label') ?? '',
      ...[...(control.labels ?? [])].map(item => item.textContent ?? ''),
      ...`${control.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean)
        .map(id => (control.getRootNode?.()?.getElementById?.(id) ?? doc.getElementById(id))?.textContent ?? '')]
      .join(' ').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    node[key] = { legacy, complete, values: new WeakMap(controls.map(control => [control, `${control.value ?? ''}`])),
      fields: controls.map(control => ({ element: new WeakRef(control), form: form(control), name: control.name || '',
        label: label(control), value: `${control.value ?? ''}` })) };
    return complete;
  } catch { return false; } // Extra snapshot metadata cannot discard main's captured baseline.
}

// Main's bounded light-DOM group/keys remain the sole confirmation input. The deeper identity read only
// supplies positive overrides: changed other-row values (a), and excluded main evidence (b).
export function listRowFieldState(node, { finish = false, chosenText = '' } = {}) {
  const doc = node.ownerDocument ?? document;
  const key = Symbol.for('apc.rowfill33.before'), baseline = node[key];
  if (finish) delete node[key];
  const light = [...doc.querySelectorAll('input, select, textarea')].slice(0, 400);
  let scope = node.form ?? node.closest?.('form') ?? null;
  for (let at = node.parentElement; !scope && at && at !== doc.body && at !== doc.documentElement; at = at.parentElement) {
    if (light.some(control => control !== node && at.contains(control))) scope = at;
  }
  const linked = {}, seen = {}, mainKeys = new Map();
  for (const control of light) {
    const name = control.name || control.id || '';
    seen[name] = (seen[name] ?? 0) + 1;
    if (control !== node && scope?.contains(control)) {
      const fieldKey = `${name}#${seen[name]}`;
      linked[fieldKey] = `${control.value ?? ''}`;
      mainKeys.set(control, fieldKey);
    }
  }
  const state = { connected: node.isConnected !== false, value: 'value' in node ? `${node.value ?? ''}` : null,
    complete: baseline?.complete === true, legacyBefore: baseline?.legacy ?? null, legacyLinked: linked,
    linked: {}, before: {}, conflictBefore: {}, conflictAfter: {}, excludedKeys: [] };
  try {
    const parent = element => element.parentElement ?? element.getRootNode?.()?.host ?? null;
    const contains = (ancestor, element) => {
      for (let at = element; at; at = parent(at)) if (at === ancestor) return true;
      return false;
    };
    const form = control => {
      if (control.form) return control.form;
      for (let at = parent(control); at; at = parent(at)) if (at.matches('form')) return at;
      return null;
    };
    const normal = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    const parts = new Set(`${chosenText}`.split('\n').flatMap(line => [line, ...line.split(',')]).map(normal).filter(Boolean));
    const label = control => [control.getAttribute('aria-label') ?? '',
      ...[...(control.labels ?? [])].map(item => item.textContent ?? ''),
      ...`${control.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean)
        .map(id => (control.getRootNode?.()?.getElementById?.(id) ?? doc.getElementById(id))?.textContent ?? '')]
      .join(' ').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    // Review5 ruling: only structural search semantics exclude evidence; words never do.
    const search = control => {
      if (control.matches('[type="search"], [role~="searchbox"]')) return true;
      for (let at = control; at; at = parent(at)) if (at.matches('[role~="search"]')) return true;
      return false;
    };
    const section = control => `${control.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).find(word => word.startsWith('section-'));
    const namedGroup = element => element.matches('fieldset, section, [role~="group"], [role~="region"]')
      && ((element.matches('fieldset') && [...element.children].some(child => child.matches('legend') && normal(child.textContent)))
        || normal(element.getAttribute('aria-label')) !== ''
        || `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean)
          .some(id => normal((element.getRootNode?.()?.getElementById?.(id) ?? doc.getElementById(id))?.textContent) !== ''));
    const boxForm = form(node), boxSection = section(node);
    const controls = [], roots = [doc];
    walk: for (const root of roots) for (const element of root.querySelectorAll('*')) {
      if (element.shadowRoot) roots.push(element.shadowRoot);
      if (element.matches('input, select, textarea')) {
        if (controls.length === 400) { state.complete = false; break walk; }
        controls.push(element);
      }
    }
    const prior = control => {
      if (!baseline?.values) return undefined;
      if (baseline.values.has(control)) return baseline.values.get(control);
      // New controls are empty before the press only if the pre-read was complete. Replacements can recover
      // a unique old value; ambiguity is absence of proof and cannot add a refusal.
      const candidates = baseline.fields.filter(field => field.form === form(control)
        && (!field.element.deref() || !controls.includes(field.element.deref())));
      const text = label(control), named = control.name ? candidates.filter(field => field.name === control.name) : [];
      const labelled = text ? candidates.filter(field => field.label === text) : [], both = named.filter(field => labelled.includes(field));
      const matches = both.length ? both : labelled.length ? labelled : named;
      if (matches.length === 1) return matches[0].value;
      if (matches.length > 1) return undefined;
      return candidates.length === 0 && baseline.complete ? '' : undefined;
    };
    const separate = control => {
      const token = section(control);
      return control === node || search(control) || form(control) !== boxForm || !!(boxSection && token && token !== boxSection);
    };
    const editableVisible = control => {
      if (control.matches('[type="hidden"], [type="submit"], [type="button"], [type="reset"], [disabled], [readonly]')) return false;
      for (let at = control; at; at = parent(at)) {
        if (at.matches('[hidden], [inert], fieldset[disabled]') || getComputedStyle(at).display === 'none'
          || ['hidden', 'collapse'].includes(getComputedStyle(at).visibility)) return false;
      }
      return control.getClientRects().length > 0 && control.checkVisibility?.({ opacityProperty: true }) !== false;
    };
    let ownGroup = null;
    for (let at = parent(node); at && at !== boxForm; at = parent(at)) if (namedGroup(at)) { ownGroup = at; break; }
    const parallel = ownGroup ? controls.filter(control => {
      const before = prior(control);
      return !separate(control) && contains(ownGroup, control) && editableVisible(control)
        && before !== undefined && normal(before) !== normal(control.value)
        && normal(control.value) !== normal(node.value) && parts.has(normal(control.value));
    }) : [];
    // Review6 ruling: sibling subgroups within the box's group do not exclude
    // each other. A nested split needs a trigger with no intervening named group.
    const directTrigger = parallel.some(trigger => {
      for (let at = parent(trigger); at && at !== ownGroup; at = parent(at)) if (namedGroup(at)) return false;
      return true;
    });
    const excluded = control => {
      if (separate(control)) return true;
      for (let at = parent(control); parallel.length && at; at = parent(at)) {
        if (namedGroup(at) && !contains(at, node)
          && (contains(ownGroup, at) ? directTrigger : parallel.some(trigger => !contains(at, trigger)))) return true;
      }
      return false;
    };
    // (b) filters only the exact controls main counted, using main's original keys and before-values.
    for (const [control, fieldKey] of mainKeys) if (excluded(control)) state.excludedKeys.push(fieldKey);
    const counts = {};
    for (const control of controls) {
      const name = control.name || control.id || '';
      counts[name] = (counts[name] ?? 0) + 1;
      if (control === node || (boxForm ? form(control) !== boxForm : !scope || !contains(scope, control))) continue;
      const fieldKey = `${name}#${counts[name]}`, before = prior(control), value = `${control.value ?? ''}`;
      if (before !== undefined) {
        state.conflictBefore[fieldKey] = before;
        state.conflictAfter[fieldKey] = value;
      }
      // Diagnostic snapshot for existing contracts; it does not replace main's evidence.
      if (!excluded(control)) {
        state.linked[fieldKey] = value;
        if (before !== undefined) state.before[fieldKey] = before;
      }
    }
    return state;
  } catch { return state; } // Only overrides already proved before an auxiliary read failure survive.
}

// ROWFILL32 (FC-0292): whether the element about to be pressed is still inside the row a pick named, by that row's key
// (its words and its id, as comboboxList keys it). A virtual list that drew another row into the same element answers
// false. Self-contained: it runs in the page.
export function listRowHolds(holder, rowKey) {
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  if (!holder?.isConnected) return false;
  for (let at = holder; at && at.nodeType === 1; at = at.parentElement) {
    if (JSON.stringify([norm(at.innerText || at.textContent), at.id || null]) === rowKey) return true;
    if (at.matches('[role~="listbox"]')) return false;
  }
  return false;
}
