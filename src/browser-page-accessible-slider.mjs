import { pageFunctionOfText } from './page-function-text.mjs';
import { checksOwnKeys, requireKeyTarget } from './browser-page-key-target.mjs';
import { parseSliderAmount, sliderShownText } from './browser-page-slider-shown.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// Small, self-contained readers. Only accessible-value sliders use these;
// ordinary native ranges keep their original stepping and settlement path.
export function accessibleSliderNode(node, original = null) {
  if (node.isConnected) return node;
  // A replacement is taken only for a slider that was the page's one slider
  // of its label and bounds when the fill began, and is again: a sibling that
  // shifts into the old place is never steered.
  if (!original?.unique) return null;
  let at = node.ownerDocument;
  for (const step of original.path) {
    at = step === 'shadow' ? at?.shadowRoot : at?.children?.[step];
    if (!at) return null;
  }
  // Ids name elements in the slider's own root (a component's shadow root).
  const label = element => `${(element.getAttribute('aria-labelledby') || '').split(/\s+/u)
    .map(id => (element.getRootNode?.()?.getElementById?.(id) ?? element.ownerDocument.getElementById?.(id))?.textContent || '').join(' ').trim()
    || element.getAttribute('aria-label') || [...(element.labels || [])].map(item => item.textContent).join(' ')
    || element.getAttribute('title') || ''}`.replace(/\s+/gu, ' ').trim();
  const same = element => element?.matches?.('input[type="range"], [role~="slider"]') && label(element) === original.label
    && element.getAttribute('aria-valuemin') === original.ariaMin && element.getAttribute('aria-valuemax') === original.ariaMax;
  if (!at?.isConnected || !same(at)) return null;
  // Every open root is read; a walk the bound cut short proves no "one".
  let count = 0;
  const roots = [at.ownerDocument], seen = new Set();
  while (roots.length && count < 2 && seen.size < 2_000) {
    const root = roots.pop(); seen.add(root);
    for (const element of root.querySelectorAll('*')) {
      if (element.shadowRoot && !seen.has(element.shadowRoot)) roots.push(element.shadowRoot);
      if (same(element) && (count += 1) >= 2) break;
    }
  }
  return count === 1 && roots.length === 0 ? at : null;
}

function accessibleSliderStateSource(node, census = false) {
  if (!node?.isConnected || !node.matches?.('input[type="range"], [role~="slider"]')) return null;
  const amountOf = __APC_SLIDER_AMOUNT__;
  const number = value => amountOf(value)?.value ?? null;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const shownText = __APC_SLIDER_SHOWN_TEXT__;
  const safe = value => shownText(node, value, secret, true);
  const text = safe(node.getAttribute('aria-valuetext'));
  const path = [];
  for (let at = node, depth = 0; at && at !== node.ownerDocument && depth < 80; depth += 1) {
    if (at.host) { path.unshift('shadow'); at = at.host; }
    else { const parent = at.parentNode; if (!parent) return null; path.unshift([...parent.children].indexOf(at)); at = parent; }
  }
  // Ids name elements in the slider's own root (a component's shadow root).
  const label = element => `${(element.getAttribute('aria-labelledby') || '').split(/\s+/u)
    .map(id => (element.getRootNode?.()?.getElementById?.(id) ?? element.ownerDocument.getElementById?.(id))?.textContent || '').join(' ').trim()
    || element.getAttribute('aria-label') || [...(element.labels || [])].map(item => item.textContent).join(' ')
    || element.getAttribute('title') || ''}`.replace(/\s+/gu, ' ').trim();
  const own = label(node), ariaMin = node.getAttribute('aria-valuemin'), ariaMax = node.getAttribute('aria-valuemax');
  // A two-ended value text names the lower and upper amounts. Never steer
  // the upper thumb by the first number, or pick from a three-number phrase.
  let side = null;
  for (let at = node.parentElement, depth = 0; side === null && at && depth < 4; at = at.parentElement, depth += 1) {
    const peers = [...at.querySelectorAll('input[type="range"], [role~="slider"]')];
    if (peers.length > 2) break;
    if (peers.length === 2) side = peers.indexOf(node) === 0 ? 'lower' : 'upper';
  }
  if (side === null) side = /\b(min(?:imum)?|lower)\b/iu.test(own) ? 'lower' : /\b(max(?:imum)?|upper)\b/iu.test(own) ? 'upper' : null;
  const shownAmount = amountOf(text, { side });
  const ariaNow = number(node.getAttribute('aria-valuenow'));
  // Keep main's first-number reading for prose ("Step 2 of 5"), never a
  // fragment of an alphanumeric token or text naming an ambiguous range.
  const firstNumber = said => {
    const input = `${said ?? ''}`.normalize('NFKC').replace(/[−‒﹣]/gu, '-');
    const numbers = [...input.matchAll(/[+-]?(?:\d[\d,]*(?:\.\d+)?|\.\d+)/gu)];
    const first = numbers[0], found = first?.[0];
    if (!found || found.includes(',') && !/^[+-]?\d{1,3}(?:,\d{3})+(?:\.\d+)?$/u.test(found)) return null;
    if (/[\p{L}\p{M}\p{N}_.]$/u.test(input.slice(0, first.index)) || /^[\p{L}\p{M}\p{N}_.]/u.test(input.slice(first.index + found.length))) return null;
    if (numbers.some((next, index) => index > 0 && /[-‐‑–—―]|\bto\b/iu.test(input.slice(
      numbers[index - 1].index + numbers[index - 1][0].length, next.index + (/^[+-]/u.test(next[0]) ? 1 : 0))))) return null;
    const parsed = Number(found.replace(/,/gu, ''));
    return Number.isFinite(parsed) ? parsed : null;
  };
  const value = ariaNow ?? shownAmount?.value ?? (side === null ? firstNumber(text) : null);
  // An ARIA thumb is positioned by aria-valuenow within aria-valuemin/max; it
  // takes the position path only when its own value text names another amount.
  const ariaThumb = node.tagName !== 'INPUT';
  const position = ariaThumb ? ariaNow : number(node.value);
  const nativeMin = ariaThumb ? number(ariaMin) : number(node.min), nativeMax = ariaThumb ? number(ariaMax) : number(node.max);
  const nativeStep = ariaThumb ? null : number(node.step);
  const nativePositioned = position !== null && (ariaThumb ? shownAmount !== null && shownAmount.value !== ariaNow
    : (ariaNow === null || ariaNow === position)
      && (number(ariaMin) === null || number(ariaMin) === nativeMin) && (number(ariaMax) === null || number(ariaMax) === nativeMax));
  // Only the first read counts the page's sliders of this label and bounds.
  let unique = null;
  if (census) {
    let count = 0;
    const same = element => element.matches('input[type="range"], [role~="slider"]') && label(element) === own
      && element.getAttribute('aria-valuemin') === ariaMin && element.getAttribute('aria-valuemax') === ariaMax;
    const roots = [node.ownerDocument], seen = new Set();
    while (roots.length && count < 2 && seen.size < 2_000) {
      const root = roots.pop(); seen.add(root);
      for (const element of root.querySelectorAll('*')) {
        if (element.shadowRoot && !seen.has(element.shadowRoot)) roots.push(element.shadowRoot);
        if (same(element) && (count += 1) >= 2) break;
      }
    }
    // Unique only from a complete walk (roots left unread prove nothing).
    unique = count === 1 && roots.length === 0;
  }
  return { value, text: text || `${value ?? ''}`, shownAmount, side, min: number(ariaMin), max: number(ariaMax), path, ariaMin, ariaMax, label: own,
    position, nativePositioned, nativeMin, nativeMax, nativeStep,
    ...(census ? { unique } : {}) };
}

export const accessibleSliderState = composeSecretPageFunction(pageFunctionOfText(`${accessibleSliderStateSource.toString()
  .replace('__APC_SLIDER_AMOUNT__', () => `(${parseSliderAmount})`)
  .replace('__APC_SLIDER_SHOWN_TEXT__', () => `(${sliderShownText})`)}`));

export async function fillAccessibleSlider(target, text, { deadlineAtMs, signal, onPhase } = {}) {
  const asked = parseSliderAmount(text), numericWanted = Number.parseFloat(text);
  if ((!asked || !asked.mark) && !Number.isFinite(numericWanted) || asked?.open) return { filled: false, refused: 'not_a_number' };
  const before = await target.evaluate(accessibleSliderState, true);
  if (before?.value === null || !before) return { filled: false, unconfirmed: true, reason: 'slider_value_unread' };
  // The thumb's own ARIA value text names its value without a discovery move.
  // Keep parseFloat's established suffix-unit path when there is no own mark.
  const amountMode = Boolean(before.shownAmount && (before.shownAmount.mark
    || before.shownAmount.value !== before.value || before.position !== null && before.shownAmount.value !== before.position));
  if (amountMode && (!asked || asked.mark && before.shownAmount.mark !== asked.mark)) return { filled: false, refused: 'not_a_number' };
  if (!amountMode && !Number.isFinite(numericWanted)) return { filled: false, reason: 'no_shown_amount', position: before.position ?? before.value, min: before.min, max: before.max };
  const wanted = amountMode ? asked.value : numericWanted;
  const nativeAmount = amountMode && before.nativePositioned;
  const amountMark = before.shownAmount?.mark;
  const normalizeState = next => next && amountMode ? { ...next, value: next.shownAmount?.mark === amountMark ? next.shownAmount.value : null } : next;
  const initial = normalizeState(before);
  const check = () => { if (signal?.aborted || Date.now() >= deadlineAtMs) throw Object.assign(new Error('slider fill stopped'), { code: 'page_action_stopped' }); };
  let state = initial, previous = null, presses = 0, replaced = false;
  let currentTarget = target, ownedHandle = null;
  const resolve = async () => {
    const handle = await currentTarget.evaluateHandle(accessibleSliderNode, before);
    const thumb = handle.asElement();
    const previousHandle = ownedHandle;
    ownedHandle = handle;
    if (previousHandle) await previousHandle.dispose().catch(() => {});
    if (!thumb) { replaced = true; return null; }
    currentTarget = thumb;
    return thumb;
  };
  const take = async key => {
    check();
    const thumb = await resolve();
    if (!thumb) return null;
    await thumb.focus();
    if (!checksOwnKeys(thumb)) await requireKeyTarget(thumb);
    check();
    await thumb.press(key);
    presses += 1;
    const next = await resolve();
    return next ? normalizeState(await next.evaluate(accessibleSliderState)) : null;
  };
  // A run of presses with one read after it. Each key is still checked (by a
  // handle that checks its own keys, else asked first); a thumb re-rendered
  // mid-run refuses its next key, and the run stops there.
  const run = async (key, count) => {
    check();
    const thumb = await resolve();
    if (!thumb) return null;
    await thumb.focus();
    try {
      for (let at = 0; at < count; at += 1) {
        check();
        if (!checksOwnKeys(thumb)) await requireKeyTarget(thumb);
        await thumb.press(key);
        presses += 1;
      }
    } catch (error) {
      if (error?.code === 'page_action_stopped' || await thumb.evaluate(node => node.isConnected).catch(() => false)) throw error;
    }
    const next = await resolve();
    return next ? normalizeState(await next.evaluate(accessibleSliderState)) : null;
  };
  const settleAmount = async () => {
    let last = state;
    for (let look = 0; look < 12 && Date.now() + 50 < deadlineAtMs; look += 1) {
      check();
      await new Promise(resolve => setTimeout(resolve, 50));
      const thumb = await resolve();
      const next = thumb ? normalizeState(await thumb.evaluate(accessibleSliderState)) : null;
      if (!next || next.value === null) return next;
      if (last && next.value === last.value && next.text === last.text && next.position === last.position) return { ...next, settled: true };
      last = next;
    }
    return last && { ...last, settled: false };
  };
  const unread = (latest = state) => ({ filled: false, unconfirmed: true, reason: replaced ? 'slider_replaced' : 'slider_changed', value: nativeAmount ? `${latest?.position ?? ''}` : latest?.text ?? (amountMode ? '[unread]' : state?.text ?? '[unread]'), presses,
    ...(amountMode ? { shows: latest?.text?.slice(0, 80) ?? '[unread]', shownFrom: 'valuetext' } : {}) });
  try {
    onPhase?.('input');
    if (nativeAmount) {
      // This is still trusted accessible-slider keyboard stepping. The native
      // coordinate is kept separately: aria-valuetext supplies every direction
      // and the settled amount supplies the only success verdict.
      const samples = [state], deltas = [], visited = new Set([state.position]);
      const direction = Math.sign(wanted - state.value);
      let step = before.nativeStep > 0 ? before.nativeStep : null, budget = false;
      const cost = (from, to) => from === to ? 0 : to === before.nativeMin || to === before.nativeMax ? 1 : Math.round(Math.abs(to - from) / (step || 1));
      const restoreRoute = (from, to) => {
        const routes = [{ via: null, cost: cost(from, to) }];
        for (const endpoint of [before.nativeMin, before.nativeMax]) if (endpoint !== null) routes.push({ via: endpoint, cost: cost(from, endpoint) + cost(endpoint, to) });
        return routes.reduce((a, b) => b.cost < a.cost ? b : a);
      };
      const best = () => {
        const reached = samples.filter(sample => direction * (sample.value - wanted) >= 0 && !sample.shownAmount.open);
        return (reached.length ? reached : samples).reduce((a, b) => Math.abs(b.value - wanted) < Math.abs(a.value - wanted) ? b : a);
      };
      const move = async position => {
        if (position === state.position) return state;
        return position === before.nativeMin ? take('Home') : position === before.nativeMax ? take('End')
          : run(position > state.position ? 'ArrowRight' : 'ArrowLeft', cost(state.position, position));
      };
      for (let round = 0; round < 500 && presses < 499 && Math.abs(state.value - wanted) > 1e-9; round += 1) {
        const ordered = samples.slice().sort((a, b) => a.position - b.position);
        const low = ordered.filter(sample => sample.value <= wanted).at(-1), high = ordered.find(sample => sample.value >= wanted);
        if (step && low && high && high.position - low.position <= step * (1 + 1e-9)) break;
        const up = wanted > state.value, prior = state;
        let position = null;
        const [a, b] = deltas.slice(-2);
        // Two equal measurements prove the local linear stretch. Use its direct
        // coordinate, including Home/End, and read what the page actually says.
        if (step && a > 0 && b > 0 && Math.abs(a - b) <= 1e-9 * Math.max(1, a)) {
          position = state.position + Math.round((wanted - state.value) / b) * step;
          if (before.nativeMin !== null) position = Math.max(before.nativeMin, position);
          if (before.nativeMax !== null) position = Math.min(before.nativeMax, position);
          if (visited.has(position)) position = null;
        }
        const restore = best();
        const destination = position ?? state.position + (up ? 1 : -1) * (step || 1);
        if (presses + cost(state.position, destination) + restoreRoute(destination, restore.position).cost > 500) { budget = true; break; }
        const next = position === null ? await take(up ? 'ArrowRight' : 'ArrowLeft') : await move(position);
        if (!next || next.value === null || !Number.isFinite(next.position)) return unread(next);
        state = next;
        state = await settleAmount();
        if (!state || state.value === null || !Number.isFinite(state.position)) return unread();
        if (state.settled === false) break;
        samples.push(state); visited.add(state.position);
        // B r1: text that stays the same while the thumb moves is no display.
        // Ten unchanged steps outlast a rounding plateau; never sweep the range.
        if (state.position !== samples[0].position && samples.every(sample => sample.text === samples[0].text)
          && (Math.abs(state.position - samples[0].position) >= 10 * (step || 1) || state.position === before.nativeMin || state.position === before.nativeMax)) {
          const back = await move(samples[0].position);
          return { filled: false, unconfirmed: true, staticText: true, reason: 'shown_amount_differs', value: `${back?.position ?? state.position}`,
            position: back?.position ?? state.position, presses, shows: (back ?? state).text.slice(0, 80), shownFrom: 'valuetext', matches: false };
        }
        const moved = state.position - prior.position;
        if (moved === 0 || (state.value - prior.value) * moved < 0) break;
        if (position === null) step = Math.abs(moved);
        if (step) deltas.push(Math.abs((state.value - prior.value) / moved * step));
      }
      if (state?.settled !== false && Math.abs(state.value - wanted) > 1e-9) {
        const nearest = best();
        const route = restoreRoute(state.position, nearest.position);
        if (state.position !== nearest.position && presses + route.cost <= 500) {
          if (route.via !== null) {
            const next = await move(route.via);
            if (!next || next.value === null || !Number.isFinite(next.position)) return unread(next);
            state = next;
          }
          const next = await move(nearest.position);
          if (!next || next.value === null || !Number.isFinite(next.position)) return unread(next);
          state = next;
        }
      }
      if (state?.settled !== false) state = await settleAmount();
      if (!state || state.value === null || !Number.isFinite(state.position)) return unread();
      const same = Math.abs(state.value - wanted) <= 1e-9 * Math.max(1, Math.abs(state.value), Math.abs(wanted));
      const held = same && !state.shownAmount.open && state.settled === true;
      return { filled: held, value: `${state.position}`, position: state.position, presses, shows: state.text.slice(0, 80), shownFrom: 'valuetext', matches: held,
        ...(held ? { confirmedBy: 'shown_amount' } : { reason: same || state.settled === false ? 'shown_amount_differs' : budget || presses >= 499 ? 'step_limit' : 'between_steps',
          ...(!same ? { nearest: state.value } : {}), ...(state.settled === false ? { unconfirmed: true, settled: false } : {}) }) };
    }
    const targetValue = Math.min(before.max ?? wanted, Math.max(before.min ?? wanted, wanted));
    const steps = [];
    let runCap = 4;
    for (let round = 0; round < 500 && presses < 500 && Math.abs(state.value - targetValue) > 1e-9; round += 1) {
      const up = targetValue > state.value;
      // Two equal steps in a row suggest a linear stretch: the presses that
      // stay short of the value go as one run (4, then 8, then at most 16
      // keys), read once after it. A run whose average step differs ends the
      // stretch (a map can change its step anywhere), and single measured
      // presses resume, bracketing as before.
      const [a, b] = steps.slice(-2);
      const count = steps.length >= 2 && a > 0 && Math.abs(a - b) <= 1e-9 * Math.max(1, a)
        ? Math.min(runCap, 500 - presses, Math.floor(Math.abs(targetValue - state.value) / a + 1e-9)) : 0;
      if (count >= 2) {
        const from = state;
        const next = await run(up ? 'ArrowRight' : 'ArrowLeft', count);
        if (!next || next.value === null) return unread(next);
        state = next;
        if (state.value === from.value) break;
        const average = Math.abs(state.value - from.value) / count;
        steps.push(average);
        runCap = Math.abs(average - a) <= 1e-9 * Math.max(1, a) ? Math.min(16, runCap * 2) : 4;
        continue;
      }
      previous = state;
      const next = await take(up ? 'ArrowRight' : 'ArrowLeft');
      if (!next || next.value === null) return unread(next);
      state = next;
      if (state.value === previous.value) break;
      steps.push(Math.abs(state.value - previous.value));
      // A single press that measures a different step ends any linear stretch
      // too: the next run starts short again.
      { const [p, q] = steps.slice(-2); if (steps.length >= 2 && Math.abs(p - q) > 1e-9 * Math.max(1, p)) runCap = 4; }
      if ((targetValue - previous.value) * (targetValue - state.value) <= 0) {
        // A non-linear map has no constant step in value units. Stop at the
        // first bracketing pair, returning to the nearer one when necessary.
        if (Math.abs(previous.value - targetValue) < Math.abs(state.value - targetValue) && presses < 500) {
          const nearest = await take(up ? 'ArrowLeft' : 'ArrowRight');
          if (!nearest || nearest.value !== previous.value) return { filled: false, unconfirmed: true, reason: replaced ? 'slider_replaced' : 'slider_changed', value: state.text, presses };
          state = nearest;
        }
        break;
      }
      // A page that moves against its arrow cannot be driven by this rule.
      if (up ? state.value < previous.value : state.value > previous.value) break;
    }
    if (amountMode) {
      state = await settleAmount();
      if (!state || state.value === null) return unread();
    }
    const shown = state.shownAmount;
    const same = Math.abs(state.value - wanted) < 1e-9;
    const held = same && (!amountMode || !shown?.open && shown?.mark === amountMark && state.settled === true);
    return { filled: held, value: state.text, presses, confirmedBy: 'accessible_slider_value',
      ...(amountMode ? { shows: state.text.slice(0, 80), shownFrom: 'valuetext', matches: held } : {}),
      ...(!held ? same || amountMode && state.settled === false ? { reason: 'shown_amount_differs', unconfirmed: true, ...(state.settled === false ? { settled: false } : {}) }
        : { nearest: state.value, reason: presses >= 500 ? 'step_limit' : wanted !== targetValue ? 'out_of_range' : 'between_steps' } : {}) };
  } finally { if (ownedHandle) await ownedHandle.dispose().catch(() => {}); }
}
