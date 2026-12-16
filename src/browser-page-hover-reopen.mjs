import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { coverControlName } from './browser-page-cover-facts.mjs';

// Positive holder evidence only. This function is also embedded in the recovery reader.
export function unshownFacts(node, trigger = null) {
  try {
    if (!node || `${node.tagName}`.toUpperCase() === 'AREA') return null;
    const parent = n => n?.assignedSlot ?? n?.parentElement ?? n?.parentNode?.host ?? n?.getRootNode?.()?.host ?? n?.host ?? null;
    const style = n => n?.ownerDocument?.defaultView?.getComputedStyle?.(n) ?? null;
    const tag = n => `${n?.tagName ?? ''}`.toUpperCase();
    const attr = (n, k) => `${n?.getAttribute?.(k) ?? ''}`;
    const top = n => [':popover-open', ':modal', ':fullscreen'].some(s => { try { return n?.matches?.(s) === true; } catch { return false; } });
    const chain = n => { const out = [], seen = new Set(); for (let i = 0; n && i < 256 && !seen.has(n); i++, n = parent(n)) { seen.add(n); out.push(n); if (top(n)) break; } return out; };
    const targetChain = chain(node), holders = top(node) ? [] : targetChain.slice(1), targetStyle = style(node), targetBox = node.getBoundingClientRect?.();
    let transparent = false, collapsed = false;
    // A positioned descendant skips static overflow ancestors until its containing block.
    let escaping = ['absolute', 'fixed'].includes(targetStyle?.position) ? targetStyle.position : null;
    const establishes = s => !!s && ((s.transform && s.transform !== 'none') || (s.filter && s.filter !== 'none') || (s.perspective && s.perspective !== 'none') || /(?:paint|layout|strict|content)/u.test(s.contain ?? ''));
    const number = s => /^[-+]?(?:\d+\.?\d*|\.\d+)(?:px)?$/u.test(s ?? '') ? Number.parseFloat(s) : null;
    for (const h of holders) {
      const t = tag(h); if (t === 'HTML' || t === 'BODY') break;
      const s = style(h); if (!s) continue;
      if (s.display === 'contents') { if (top(h)) break; continue; }
      if (typeof s.opacity === 'string' && /^(?:0+(?:\.0*)?|\.0+)$/u.test(s.opacity.trim())) transparent = true;
      const box = h.getBoundingClientRect?.();
      const clipChain = !escaping || (escaping === 'absolute' ? s.position && s.position !== 'static' || establishes(s) : establishes(s));
      if (clipChain) escaping = null;
      const overflowApplies = !['inline', 'table-row', 'table-row-group', 'table-header-group', 'table-footer-group', 'table-column', 'table-column-group'].includes(s.display);
      if (clipChain && overflowApplies && box && targetBox) {
        for (const [axis, size, scroll] of [['X', 'width', 'scrollWidth'], ['Y', 'height', 'scrollHeight']]) {
          const overflow = s[`overflow${axis}`] || s.overflow;
          if (['hidden', 'clip'].includes(overflow) && Number.isFinite(box[size]) && box[size] <= 2 && (targetBox[size] > 2 || targetBox[size] <= 2 && h[scroll] > 2)) collapsed = true;
        }
      }
      if (clipChain && ['absolute', 'fixed'].includes(s.position)) {
        const m = /^rect\(\s*([^,\s]+)[,\s]+([^,\s]+)[,\s]+([^,\s]+)[,\s]+([^,\s]+)\s*\)$/u.exec(s.clip ?? '');
        if (m) { const a = m.slice(1).map(number); if (a.every(v => v !== null) && (a[1] - a[3] <= 2 || a[2] - a[0] <= 2)) collapsed = true; }
      }
      const rawClipPath = s.clipPath ?? s.getPropertyValue?.('clip-path') ?? '';
      // Any nested expression makes this clip-path unparseable for this reader.
      const cp = /(?:calc|min|max|clamp|var|url)\(/iu.test(rawClipPath) ? '' : rawClipPath;
      if (/^circle\(\s*0(?:px|%)?(?:\s|\)|,)/u.test(cp) || /^ellipse\(\s*(?:0(?:px|%)?\s+[^\s)]+|[^\s)]+\s+0(?:px|%)?)(?:\s|\))/u.test(cp)) collapsed = true;
      const inset = /^inset\(\s*([^)]*)\)$/u.exec(cp);
      // inset() lengths apply to the untransformed border box (its reference box).
      const ref = box && { width: Number.isFinite(h.offsetWidth) ? h.offsetWidth : box.width, height: Number.isFinite(h.offsetHeight) ? h.offsetHeight : box.height };
      if (inset && ref) {
        const parts = inset[1].split(/\s+round\s+/u)[0].trim().split(/\s+/u);
        const val = (x, size) => /^[-+]?(?:\d+\.?\d*|\.\d+)(?:px|%)?$/u.test(x) ? parseFloat(x) * (x.endsWith('%') ? size / 100 : 1) : null;
        if (parts.length >= 1 && parts.length <= 4) { const [a,b=a,c=a,d=b] = parts; const v = [val(a,ref.height),val(b,ref.width),val(c,ref.height),val(d,ref.width)]; if (v.every(x => x !== null) && (ref.width-v[1]-v[3] <= 2 || ref.height-v[0]-v[2] <= 2)) collapsed = true; }
      }
      if (s.display !== 'inline') {
        const m = /^matrix(3d)?\(([^)]+)\)$/u.exec(s.transform ?? '');
        if (m) { const v = m[2].split(',').map(x => number(x.trim())); const indices = m[1] ? [0,1,4,5] : [0,1,2,3]; if (v.length === (m[1] ? 16 : 6) && v.every(x => x !== null) && (indices.slice(0,2).every(i => v[i] === 0) || indices.slice(2).every(i => v[i] === 0))) collapsed = true; }
        const scale = `${s.scale ?? ''}`.trim().split(/\s+/u); if (scale.length <= 3 && scale.every(x => number(x) !== null) && scale.some(x => number(x) === 0)) collapsed = true;
      }
      // Only a holder that positions the target can narrow its escape.
      if (clipChain && ['absolute', 'fixed'].includes(s.position)) escaping = s.position;
      if (top(h)) break;
    }
    let shared = false, held = false;
    if (trigger) {
      const tc = chain(trigger); const item = tc.slice(1).find(n => tag(n) === 'LI' || attr(n,'role').split(/\s+/u).includes('menuitem'));
      held = [trigger,item].some(n => n?.matches?.(':hover') === true);
      const roots = [trigger,item].filter(Boolean);
      for (const root of roots) for (const id of `${attr(root,'aria-controls')} ${attr(root,'aria-owns')}`.trim().split(/\s+/u).filter(Boolean)) {
        const region = root.getRootNode?.().getElementById?.(id) ?? root.ownerDocument?.getElementById?.(id);
        if (region && targetChain.includes(region)) shared = 'region';
      }
      if (!shared && item && targetChain.includes(item)) shared = 'holder';
      if (!shared) {
        const nav = tc.filter(n => ['NAV','HEADER'].includes(tag(n)) || attr(n,'role').split(/\s+/u).some(x => ['navigation','menubar'].includes(x)));
        const outer = nav.at(-1), lca = tc.find(n => targetChain.includes(n));
        if (outer && lca && tc.indexOf(lca) <= 6 && tc.indexOf(lca) <= tc.indexOf(outer) && lca !== node.ownerDocument?.scrollingElement && !['HTML','BODY','MAIN'].includes(tag(lca)) && !attr(lca,'role').split(/\s+/u).includes('main') && !lca.querySelector?.('main, [role~="main"]')) shared = 'near';
      }
    }
    const unshown = collapsed ? 'collapsed' : transparent ? 'transparent' : null;
    if (!unshown && !trigger) return null;
    return { unshown, reachable: !collapsed && targetStyle?.pointerEvents !== 'none', ...(trigger ? { shared, held } : {}) };
  } catch { return { unread: true }; }
}
export const unshownInPage = new Function(`return function unshownInPage(node, { trigger = null } = {}) { return (${unshownFacts})(node, trigger); }`)();
function openerSource(node) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const nameOf = __APC_COVER_CONTROL_NAME__;
  try {
    const parent = n => n?.assignedSlot ?? n?.parentElement ?? n?.parentNode?.host ?? n?.getRootNode?.()?.host ?? n?.host ?? null;
    const chain = []; for (let n = node, i = 0; n && i < 256; n = parent(n), i++) chain.push(n);
    const doc = node?.ownerDocument;
    const controls = doc?.querySelectorAll?.('[aria-controls], [aria-owns]') ?? [];
    const matches = [];
    for (const control of controls) {
      const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.trim().split(/\s+/u).filter(Boolean);
      if (ids.some(id => chain.includes(control.getRootNode?.().getElementById?.(id) ?? doc.getElementById?.(id)))) matches.push(control);
      if (matches.length > 1) return null;
    }
    if (matches.length === 1) {
      const control = matches[0];
      const result = nameOf(control, { secret, masked: true });
      if (result.complete && result.name) return { name: result.name.slice(0,80), expanded: control.hasAttribute?.('aria-expanded') === true };
    }
    return null;
  } catch { return null; }
}
export const unshownOpenerInPage = composeSecretPageFunction(pageFunctionOfText(`${openerSource.toString().replace('__APC_COVER_CONTROL_NAME__', () => `(${coverControlName})`)}`));

function triggerNameSource(node) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const nameOf = __APC_COVER_CONTROL_NAME__;
  try {
    const result = nameOf(node, { secret, masked: true });
    return result.complete && result.name ? { name: result.name.slice(0, 80) } : null;
  } catch { return null; }
}
export const unshownTriggerInPage = composeSecretPageFunction(pageFunctionOfText(`${triggerNameSource.toString().replace('__APC_COVER_CONTROL_NAME__', () => `(${coverControlName})`)}`));
