import { observeRecipeIdentity } from './apc-recipe-identity.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// Only structural booleans leave this evaluation. No field values or labels.
const readTarget = composeSecretPageFunction(node => {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const parent = element => element?.parentElement ?? element?.getRootNode?.()?.host ?? null;
  const containers = new Set();
  if (node?.form) containers.add(node.form);
  for (let at = node; at; at = parent(at)) {
    if (at.matches?.('form, dialog, [role~="dialog"], [role~="alertdialog"]')) containers.add(at);
  }
  const protectedNode = element => {
    const type = element.getAttribute?.('type')?.toLowerCase();
    const autocomplete = (element.getAttribute?.('autocomplete') ?? '').toLowerCase().split(/\s+/u);
    return type === 'password' || autocomplete.some(token => token === 'one-time-code' || token.startsWith('cc-'))
      || secret.protectedField(element, '') !== null;
  };
  const inspect = root => {
    for (const element of root.querySelectorAll('*')) {
      if (protectedNode(element)) return true;
      if (element.shadowRoot && inspect(element.shadowRoot)) return true;
    }
    return false;
  };
  const protectedContext = !!node && (protectedNode(node) || [...containers].some(container => inspect(container)
    || [...(container.elements ?? [])].some(protectedNode)));
  const value = node?.localName === 'summary' ? String(node.closest('details')?.open)
    : node?.getAttribute?.('aria-expanded');
  return { protectedContext, expanded: value === 'true' ? true : value === 'false' ? false : null };
});
const readDevice = new Function('point', `
  let node = point ? document.elementFromPoint(point.x, point.y) : document.activeElement;
  while (node?.shadowRoot) {
    const inner = point ? node.shadowRoot.elementFromPoint?.(point.x, point.y) : node.shadowRoot.activeElement;
    if (!inner || inner === node) break;
    node = inner;
  }
  return (${readTarget})(node);
`);
const acts = new Set(['click', 'dblclick', 'fill', 'clear', 'check', 'uncheck', 'setChecked', 'selectOption',
  'type', 'press', 'pressSequentially', 'hover', 'tap', 'dragTo', 'dispatchEvent']);
// Created lazily for the runtime. Both replay layers observe canonical input
// objects through the shared hook, never page/frame/handle proxies.
// REPLAYDESIGN27: every dispatch the page can observe is an input to the write witness — element acts and ALL device
// calls, pointer moves and wheel turns included (a wheel handler can write; the witness stays conservative).
const NAVIGATIONS = new Set(['goto', 'goBack', 'goForward']);
export function createRecipeActCapture({ onInput = null } = {}) {
  let active = true, evidence = { protectedContext: false };
  const observe = async (target, work) => {
    if (!active) return work();
    const observed = evidence;
    let before;
    try { before = await target.evaluate(readTarget); }
    catch { observed.protectedContext = true; } // An unreadable input context cannot certify a recording.
    observed.protectedContext ||= before?.protectedContext === true;
    try { return await work(); }
    finally {
      if (typeof before?.expanded === 'boolean') {
        let after;
        try { after = await target.evaluate(readTarget); } catch {}
        observed.protectedContext ||= after?.protectedContext === true;
        observed.expanded = { before: before.expanded, after: after?.expanded ?? null };
      }
    }
  };
  const input = (target, key, work, device, point) => {
    if (!active) return work();
    // The write witness learns of each input before it is dispatched (REPLAYDESIGN27).
    const mark = () => { try { onInput(key); } catch { /* the witness fails closed on its own */ } };
    if (onInput) mark();
    const run = device ? observe({ evaluate: () => device.page.evaluate(readDevice, point) }, work)
      : acts.has(key) && typeof target.evaluate === 'function' ? observe(target, work) : work();
    // A navigation the act itself performs lands in a new document before the act's next input: mark again once it
    // has landed, so that document's writes are the act's too.
    if (!onInput || !NAVIGATIONS.has(key)) return run;
    return Promise.resolve(run).then(result => { mark(); return result; }, error => { mark(); throw error; });
  };
  const wrap = value => observeRecipeIdentity(value, { observe: input });
  return { wrap, observe, setActive(value) { active = value === true; if (active) evidence = { protectedContext: false }; },
    snapshot: () => ({ ...evidence, ...(evidence.expanded ? { expanded: { ...evidence.expanded } } : {}) }) };
}
