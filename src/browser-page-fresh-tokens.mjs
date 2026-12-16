import { pageFunctionOfText } from './page-function-text.mjs';
import { freshToken } from './pure/fresh-token.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { keyTargetOnTarget } from './browser-page-key-target.mjs';

// DEADEND23B L2: the baseline rides fill's existing D3 read. The second
// inventory is permitted only after the input no longer holds the value.
export function freshTokenSource(node, input = {}) {
  if (node?.tagName !== 'INPUT') return null;
  const key = Symbol.for('apc.deadend23b.fresh-token');
  const roots = [];
  for (let at = node.parentElement; at && roots.length < 4; at = at.parentElement) roots.push(at);
  const root = roots.at(-1);
  if (!root) return null;
  const until = performance.now() + Math.max(1, Math.min(50, Number(input.budgetMs) || 50));
  if (input.op === 'mark') {
    delete node[key];
    const elements = root.querySelectorAll?.('*') ?? [];
    if (elements.length > 4096 || performance.now() >= until) return null;
    node[key] = { root, seen: new WeakSet([root, ...elements]) };
    return null;
  }
  const baseline = node[key];
  const value = input.value;
  if (!baseline || input.op !== 'read' || typeof value !== 'string' || Array.from(value).length < 3
    || `${node.value ?? ''}`.includes(value) || baseline.root !== root || node.isConnected === false) return null;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const norm = text => `${text ?? ''}`.replace(/\s+/gu, ' ').trim();
  const styleOf = element => element.ownerDocument.defaultView?.getComputedStyle?.(element)
    ?? globalThis.getComputedStyle?.(element);
  const matches = text => __APC_FRESH_TOKEN__({ op: 'contains', value, text }).matches;
  const found = [];
  const elements = root.querySelectorAll?.('*') ?? [];
  if (elements.length > 4096) return null;
  for (const candidate of elements) {
    if (performance.now() >= until) return null;
    if (baseline.seen.has(candidate) || candidate.contains(node)
      || !candidate.matches('button, [role~="button"], [role~="listitem"]')
      || candidate.matches('input, textarea, [contenteditable]:not([contenteditable="false"]), [role~="option"], [role~="menuitem"]')
      || candidate.isContentEditable === true || !(candidate.getClientRects?.().length > 0)) continue;
    let excluded = false, privateWords = false;
    for (let at = candidate; at?.nodeType === 1; at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
      if (performance.now() >= until) return null;
      const style = styleOf(at);
      if (at.hidden || at.getAttribute('aria-hidden') === 'true' || style?.display === 'none'
        || style?.visibility === 'hidden' || style?.visibility === 'collapse'
        || style?.opacity != null && style.opacity !== '' && Number(style.opacity) === 0
        || at.matches('[role~="listbox"], [role~="menu"], [role~="tooltip"], [role~="status"], [role~="alert"], [aria-live], [popover]')
        || !at.contains(node) && (at.matches('dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"]')
          || ['fixed', 'absolute'].includes(style?.position))) { excluded = true; break; }
      const classified = secret.classify(at);
      if (secret.explicit(at) || classified && (classified.wholeValue || at.hasAttribute('aria-labelledby'))) privateWords = true;
    }
    if (excluded) continue;
    const own = [...(candidate.childNodes ?? [])].filter(child => child.nodeType === 3)
      .map(child => child.data ?? child.textContent ?? '').join('');
    const title = `${candidate.getAttribute('title') ?? ''}`;
    const words = matches(own) ? norm(own) : matches(title) ? norm(title) : null;
    if (words === null) continue;
    found.push(privateWords ? '[masked]' : secret.redactLabelled(words).slice(0, 200));
    if (found.length > 1) return null;
  }
  if (found.length !== 1 || performance.now() >= until) return null;
  const pageValue = `${node.value ?? ''}`;
  let privateValue = false;
  for (let at = node; at?.nodeType === 1; at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
    if (performance.now() >= until) return null;
    const classified = secret.classify(at);
    if (secret.explicit(at) || classified && (classified.wholeValue || at.hasAttribute('aria-labelledby'))) privateValue = true;
  }
  return { token: found[0], pageValue, leftover: privateValue ? '[masked]' : secret.redactLabelled(pageValue).slice(0, 200) };
}

const source = freshTokenSource.toString().replaceAll('__APC_FRESH_TOKEN__', `(${freshToken})`);
export const freshTokenState = composeSecretPageFunction(pageFunctionOfText(`${source}`));
export function markFreshTokensBefore(reader) {
  return new Function(`return function markFreshTokensBefore(node, input = {}) {
    (${source})(node, {op:'mark', budgetMs:input.budgetMs});
    return (${reader})(node);
  };`)();
}

// This is the existing selection read, with the miss guard in the same call.
// A held ordinary value performs no candidate inventory and no extra read.
export const selectEchoUnlessToken = composeSecretPageFunction(new Function(`return function selectEchoUnlessToken(node, input) {
  const token = (${source})(node, {op:'read', value:input.value, budgetMs:input.budgetMs});
  if (token) return {token};
  try { node.setSelectionRange(node.value.length - input.units, node.value.length); return {selected:true}; }
  catch { return {selected:false}; }
};`)());

// The caller or the isolated driver's existing focus read owns this final
// dispatch gate. Holding fills add no read; deletion revalidates its holder.
export const freshTokenKeyState = composeSecretPageFunction(new Function(`return function freshTokenKeyState(node, input) {
  const onTarget = (${keyTargetOnTarget})(node);
  const read = (${source});
  if (input.op === 'remove') {
    const token = read(node, {op:'read', value:input.requestedValue, budgetMs:input.budgetMs});
    return {onTarget, token, allow: typeof input.value === 'string' && input.value.length === 1
      && String(node.value ?? '') === input.value && node.selectionStart === 1 && node.selectionEnd === 1 && token !== null};
  }
  const token = read(node, {op:'read', value:input.value, budgetMs:input.budgetMs});
  return {onTarget, allow:!token, token};
};`)());
