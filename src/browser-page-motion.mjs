// What a press or a scroll needs to know about a control's motion, read in the page as facts only:
// - the animations running on it and its holders;
// - whether it is disabled, as the driver's own enabled check reads it (a native control disabled itself or by its
//   fieldset, or aria-disabled on it or a holder): a press that skips the driver's waits must not skip that one.
// Whether an animation keeps the control's box moving forever, so that a wait for it to rest would never end, is
// decided outside the page (src/pure/press-reach.mjs, `motion`). Used before a press (pressOnce) and before a scroll
// into view that would wait for rest (browser-kernel-isolated-dom.mjs).
//
// Self-contained: its source runs in the page (any world), so it names nothing outside itself. Read only; a
// pseudo-element's animation moves no box of the control's own and is left out. At most 32 holders and 16 animations.
export function motionFactsInPage(node) {
  const animations = [];
  let disabled = false;
  try {
    // As the driver reads it: the native control the node belongs to (a part of a button is the button's), disabled
    // itself or by its fieldset; else the nearest holder that says aria-disabled, which decides either way (an
    // explicit "false" under a disabled holder is enabled).
    const native = node.closest?.('button, input, select, textarea, option, optgroup') ?? null;
    if (native?.matches?.(':disabled')) disabled = true;
    for (let at = node, steps = 0; !disabled && at && at.nodeType === 1 && steps < 64;
      at = at.parentElement ?? at.getRootNode?.()?.host ?? null, steps += 1) {
      const said = at.getAttribute?.('aria-disabled');
      if (typeof said === 'string') { disabled = said.trim().toLowerCase() === 'true'; break; }
    }
  } catch { /* an old engine: the driver's own check stands where it runs */ }
  try {
    for (let at = node, steps = 0; at && at.nodeType === 1 && steps < 32 && animations.length < 16;
      at = at.parentElement ?? at.getRootNode?.()?.host ?? null, steps += 1) {
      if (typeof at.getAnimations !== 'function') break;
      for (const animation of at.getAnimations()) {
        if (animations.length >= 16) break;
        const effect = animation.effect;
        if (!effect || effect.pseudoElement) continue;
        const frames = typeof effect.getKeyframes === 'function' ? effect.getKeyframes() : [];
        const properties = [...new Set(frames.flatMap(frame => Object.keys(frame)))]
          .filter(key => !['offset', 'computedOffset', 'easing', 'composite'].includes(key)).slice(0, 16);
        animations.push({ own: at === node, running: animation.playState === 'running',
          endless: effect.getComputedTiming?.().iterations === Infinity, properties });
      }
    }
  } catch { /* no Web Animations here: the caller's own wait stands */ }
  return { animations, disabled };
}
