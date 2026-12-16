// Text-only count widgets. Keep their recognition at their own decision point:
// no native/editable field, slider or spinbutton is ever a text stepper.
// Self-contained for the surface model and either browser's element reader.
export function textSteppersInPage(root = document, options = {}) {
  const BUTTON = 'button, [role~="button"]';
  const FIELD = 'input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role~="textbox"], '
    + '[role~="searchbox"], [role~="combobox"], [role~="slider"], [role~="spinbutton"]';
  const words = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const ids = (node, attribute) => words(node.getAttribute(attribute)).split(/\s+/u).filter(Boolean).slice(0, 8)
    .map(id => node.getRootNode?.().getElementById?.(id) ?? node.ownerDocument.getElementById(id))
    .filter(Boolean).map(node => words(node.textContent)).join(' ');
  const name = node => ids(node, 'aria-labelledby') || words(node.getAttribute('aria-label'))
    || words(node.getAttribute('title')) || words(node.textContent);
  const disabled = node => node.disabled === true || node.hasAttribute('disabled') || node.getAttribute('aria-disabled') === 'true';
  const shown = node => {
    for (let at = node; at?.nodeType === 1; at = at.parentElement) {
      if (at.hidden || at.hasAttribute('hidden') || at.getAttribute('aria-hidden') === 'true' || at.hasAttribute('inert')) return false;
      const style = at.ownerDocument.defaultView.getComputedStyle(at);
      if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') return false;
    }
    return true;
  };
  const direction = node => {
    const match = /^(decrease|increase)\s+(.+)$/iu.exec(name(node));
    return match ? { up: match[1].toLowerCase() === 'increase', label: words(match[2]) } : null;
  };
  const number = value => /^[+-]?\d+$/u.test(words(value)) && Number.isSafeInteger(Number(value)) ? Number(value) : null;
  const read = element => {
    if (!element || element.nodeType !== 1 || !shown(element) || element.matches(FIELD) || element.querySelector(FIELD)) return null;
    const found = element.querySelectorAll(BUTTON);
    if (found.length !== 2) return null;
    const controls = [found[0], found[1]];
    if (controls.some(node => !shown(node))) return null;
    const first = direction(controls[0]), second = direction(controls[1]);
    if (!first || !second || first.up === second.up || first.label.toLowerCase() !== second.label.toLowerCase()) return null;
    const decrease = first.up ? controls[1] : controls[0], increase = first.up ? controls[0] : controls[1];
    const generic = /^(?:the )?value$/iu.test(first.label);
    const groupName = ids(element, 'aria-labelledby') || words(element.getAttribute('aria-label'))
      || (element.tagName === 'FIELDSET' ? words(element.querySelector('legend')?.textContent) : '');
    if (generic && !groupName) return null;
    const label = generic ? groupName : first.label;
    const counts = [], order = [];
    let visited = 0;
    const visit = node => {
      if (++visited > 160) return;
      if (controls.includes(node)) { order.push(node); return; }
      if (node.nodeType === 3) {
        const value = number(node.textContent);
        if (value !== null) { counts.push(value); order.push('count'); }
        return;
      }
      if (node.nodeType === 1 && !shown(node)) return;
      for (const child of node.childNodes ?? []) { visit(child); if (visited > 160) break; }
    };
    visit(element);
    if (visited > 160) return null;
    if (counts.length !== 1 || order.length !== 3 || order[1] !== 'count') {
      // Main's bare-number tier found no count. A visual count may be
      // aria-hidden, or repeat the label ("0 Adults"). Read only this
      // already recognised directional pair; equal visible copies are
      // one count, but conflicting numbers never identify a stepper.
      counts.length = 0; order.length = 0; visited = 0;
      const sighted = node => {
        for (let at = node; at?.nodeType === 1; at = at.parentElement) {
          if (at.hidden || at.hasAttribute('hidden')) return false;
          const style = at.ownerDocument.defaultView.getComputedStyle(at);
          if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') return false;
        }
        return true;
      };
      const visitVisible = node => {
        if (++visited > 160) return;
        if (controls.includes(node)) { order.push(node); return; }
        if (node.nodeType === 3) {
          let value = number(node.textContent);
          if (value === null) {
            const labelled = /^([+-]?\d+)\s+(.+)$/u.exec(words(node.textContent));
            if (labelled && words(labelled[2]).toLowerCase() === label.toLowerCase()) value = number(labelled[1]);
          }
          if (value !== null) { counts.push(value); order.push('count'); }
          return;
        }
        if (node.nodeType === 1 && !sighted(node)) return;
        for (const child of node.childNodes ?? []) { visitVisible(child); if (visited > 160) break; }
      };
      visitVisible(element);
      if (visited > 160 || !counts.length || !counts.every(value => value === counts[0])
        || order.length !== counts.length + 2 || order[0] !== controls[0] || order.at(-1) !== controls[1]
        || order.slice(1, -1).some(item => item !== 'count')) return null;
    }
    const value = counts[0];
    const bound = attribute => {
      const values = [element, ...controls].map(node => number(node.getAttribute(attribute))).filter(value => value !== null);
      return values.length && values.every(value => value === values[0]) ? values[0] : null;
    };
    const min = bound('aria-valuemin') ?? (disabled(decrease) ? value : null);
    const max = bound('aria-valuemax') ?? (disabled(increase) ? value : null);
    if ((min !== null && value < min) || (max !== null && value > max) || (min !== null && max !== null && min > max)) return null;
    return { label, value: `${value}`, ...(min !== null ? { min } : {}), ...(max !== null ? { max } : {}),
      decreaseDisabled: disabled(decrease), increaseDisabled: disabled(increase),
      ...(options.elements === true ? { element, decrease, increase } : {}) };
  };
  if (root.nodeType === 1) {
    const state = read(root);
    return state ? [state] : [];
  }
  const results = [], seen = new Set();
  // Start at a directional control and take its closest valid group. The
  // count cannot be borrowed from a neighbouring widget or page section.
  const buttons = root.querySelectorAll(BUTTON);
  // A cheap look first (it runs on every describe): a stepper's control is
  // small and says decrease/increase in its label or its few words.
  const mayStep = node => {
    // In the name reader's own order: labelled-by, aria-label, title, words.
    if (node.hasAttribute('aria-labelledby')) return true;
    const label = node.getAttribute('aria-label') || node.getAttribute('title');
    if (label) return /^\s*(?:decrease|increase)\s/iu.test(label);
    if (node.childElementCount > 2) return false;
    const text = node.textContent ?? '';
    return text.length <= 64 && /^\s*(?:decrease|increase)\s/iu.test(text);
  };
  for (let index = 0; index < Math.min(buttons.length, 600); index += 1) {
    const button = buttons[index];
    if (!mayStep(button) || !direction(button)) continue;
    for (let at = button.parentElement, depth = 0; at && depth < 5 && !['BODY', 'HTML'].includes(at.tagName); at = at.parentElement, depth += 1) {
      const state = read(at);
      if (!state) continue;
      if (!seen.has(at)) { seen.add(at); results.push(state); }
      break;
    }
    if (results.length >= 64) break;
  }
  return results;
}

export const textStepperStateInPage = new Function('node', `return (${textSteppersInPage})(node)[0] ?? null;`);
export const textStepperControlInPage = new Function('node', 'up',
  `const state = (${textSteppersInPage})(node, {elements:true})[0]; return state ? (up ? state.increase : state.decrease) : null;`);

// Each pointer press is followed by a fresh count. Stops on a bound, a
// replaced widget, a skipped/unchanged count, a deadline or cancellation.
export async function fillTextStepper(target, value, { deadlineAtMs, signal = null, onPhase = null } = {}) {
  const requested = /^[+-]?\d+$/u.test(`${value}`.trim()) ? Number(value) : NaN;
  if (!Number.isSafeInteger(requested)) return { filled: false, refused: 'not_a_number' };
  const read = () => target.evaluate(textStepperStateInPage).catch(() => null);
  let state = await read();
  if (!state) return { filled: false, unconfirmed: true, reason: 'widget_gone' };
  const bounds = current => ({ ...(current.min !== undefined ? { min: current.min } : {}), ...(current.max !== undefined ? { max: current.max } : {}) });
  let presses = 0, step = null;
  for (;;) {
    const current = Number(state.value);
    if ((state.min !== undefined && requested < state.min) || (state.max !== undefined && requested > state.max)) {
      return { filled: false, refused: 'out_of_range', value: state.value, ...bounds(state), presses };
    }
    if (current === requested) return { filled: true, value: state.value, ...bounds(state), presses, confirmedBy: 'stepper_count' };
    // A press that moved the count by more than one (a step of 2) cannot land on
    // a value its steps skip: no further press past it.
    if (step !== null && step > 1 && Math.abs(requested - current) % step !== 0) {
      return { filled: false, refused: 'step_mismatch', value: state.value, step, ...bounds(state), presses };
    }
    const up = requested > current;
    if (up ? state.increaseDisabled : state.decreaseDisabled) {
      return { filled: false, refused: 'out_of_range', value: state.value, ...bounds(state), [up ? 'max' : 'min']: current, presses };
    }
    if (presses >= 64) return { filled: false, refused: 'too_many_steps', value: state.value, ...bounds(state), presses };
    if (signal?.aborted || Date.now() >= deadlineAtMs) return { filled: false, unconfirmed: true, reason: signal?.aborted ? 'action_stopped' : 'look_bounded', value: state.value, presses };
    const held = await target.evaluateHandle(textStepperControlInPage, up);
    const control = held.asElement();
    if (!control) { await held.dispose(); return { filled: false, unconfirmed: true, reason: 'widget_gone', value: state.value, presses }; }
    try {
      if (signal?.aborted || Date.now() >= deadlineAtMs) return { filled: false, unconfirmed: true, reason: signal?.aborted ? 'action_stopped' : 'look_bounded', value: state.value, presses };
      onPhase?.('input');
      await control.click({ timeout: Math.max(1, Math.min(1_000, deadlineAtMs - Date.now())) });
      presses += 1;
    } catch {
      return { filled: false, unconfirmed: true, reason: 'stepper_press_unconfirmed', value: state.value, presses };
    } finally { await held.dispose().catch(() => {}); }
    let next = await read();
    // Rendering a count may settle after its click handler returns.
    for (let look = 0; next && next.value === state.value && look < 4 && Date.now() + 40 < deadlineAtMs && !signal?.aborted; look += 1) {
      await new Promise(resolve => setTimeout(resolve, 40));
      next = await read();
    }
    if (!next) return { filled: false, unconfirmed: true, reason: 'widget_gone', presses };
    if (next.value === state.value || (up ? Number(next.value) <= current || Number(next.value) > requested : Number(next.value) >= current || Number(next.value) < requested)) {
      return { filled: false, unconfirmed: true, reason: 'stepper_count_unconfirmed', value: next.value, ...bounds(next), presses };
    }
    step = Math.abs(Number(next.value) - current);
    state = next;
  }
}
