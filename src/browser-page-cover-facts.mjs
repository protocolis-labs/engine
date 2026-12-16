import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// This reader belongs only to the foreign-control gate. It deliberately does
// not borrow gatherSurfaceFacts' different, display-oriented naming rules.
// A raw invocation stays inside the page; only a masked invocation is returned.
export function coverControlName(element, { secret = null, masked = false } = {}) {
  const limits = { characters: 2048, visits: 4096, depth: 64, references: 16 };
  let complete = true, characters = 0, visits = 0, references = 0;
  const excluded = new Set(['STYLE', 'SCRIPT', 'TEMPLATE', 'NOSCRIPT']);
  const tag = at => `${at?.tagName ?? ''}`.toUpperCase();
  const attr = (at, key) => `${at?.getAttribute?.(key) ?? ''}`;
  const parent = at => at?.assignedSlot ?? at?.parentElement ?? at?.parentNode ?? at?.host ?? null;
  const visit = depth => {
    if (++visits > limits.visits || depth > limits.depth) { complete = false; return false; }
    return true;
  };
  // Ancestry is not name content: only the visit budget bounds a climb.
  const climb = () => ++visits <= limits.visits;
  const take = value => {
    value = `${value ?? ''}`;
    const normalized = value.normalize('NFKC');
    // Count both the source and its normalization; split compatibility
    // ligatures cannot evade the complete-name character bound.
    characters += Math.max(value.length, normalized.length);
    if (characters > limits.characters) { complete = false; return ''; }
    return normalized;
  };
  const norm = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const children = at => {
    const assigned = tag(at) === 'SLOT' ? at.assignedNodes?.({ flatten: true }) : null;
    return assigned?.length ? assigned : at.shadowRoot?.childNodes ?? at.childNodes ?? at.children ?? [];
  };
  const look = at => at?.ownerDocument?.defaultView?.getComputedStyle?.(at);
  const hiddenOwn = at => at?.nodeType === 1 && (at.hidden === true || at.hasAttribute?.('hidden')
    || attr(at, 'aria-hidden').trim().toLowerCase() === 'true'
    || look(at)?.display === 'none' || ['hidden', 'collapse'].includes(look(at)?.visibility));
  const hiddenRoot = at => {
    const seen = new Set();
    for (; at; at = parent(at)) {
      if (!climb() || seen.has(at)) { complete = false; return true; }
      seen.add(at);
      if (hiddenOwn(at)) return true;
    }
    return false;
  };
  const field = at => {
    const role = attr(at, 'role').toLowerCase().split(/\s+/u);
    if (tag(at) === 'SELECT' || role.includes('combobox')) return 'a selection box';
    if (role.includes('slider') || tag(at) === 'INPUT' && attr(at, 'type').toLowerCase() === 'range') return 'a slider';
    if (tag(at) === 'TEXTAREA' || role.some(value => ['textbox', 'searchbox', 'spinbutton'].includes(value))
      || at?.isContentEditable === true || at?.hasAttribute?.('contenteditable') && attr(at, 'contenteditable') !== 'false'
      || tag(at) === 'INPUT' && !['button', 'submit', 'reset', 'image', 'checkbox', 'radio'].includes(`${at.type || attr(at, 'type') || 'text'}`.toLowerCase())) return 'a text box';
    return null;
  };
  const privateCache = new Map();
  const privateSource = node => {
    if (!masked || !secret) return false;
    if (privateCache.has(node)) return privateCache.get(node);
    let at = node, result = false;
    const seen = new Set();
    for (; at; at = parent(at)) {
      if (at !== node && privateCache.has(at)) { result = privateCache.get(at); break; }
      if (!climb() || seen.has(at)) { complete = false; result = true; break; }
      seen.add(at);
      if (at.nodeType !== 1) continue;
      const kind = secret.classify(at);
      if (secret.explicit(at) || kind?.wholeValue || kind && at.hasAttribute?.('aria-labelledby')) { result = true; break; }
    }
    privateCache.set(node, result);
    return result;
  };
  const display = (node, value) => !masked || !secret ? value
    : privateSource(node) ? value.trim() ? '[masked]' : value : secret.redactLabelled(value);
  const readText = (root, useMask = masked, depth = 0, privateValue = false) => {
    const seen = new Set();
    const walk = (at, level) => {
      if (!at || !visit(level)) return '';
      if (seen.has(at)) { complete = false; return ''; }
      seen.add(at);
      if (at.nodeType === 3) {
        const value = take(at.data ?? at.textContent ?? '');
        return useMask ? display(parent(at), value) : value;
      }
      if (at.nodeType !== 1 && at.nodeType !== 11) return '';
      if (excluded.has(tag(at)) || !privateValue && hiddenOwn(at)) return '';
      // A field's contents never name; only private redaction values read them.
      if (field(at) && !privateValue) return '';
      if (tag(at) === 'BR') return ' ';
      if (tag(at) === 'INPUT' && ['button', 'submit', 'reset'].includes(`${at.type || attr(at, 'type')}`.toLowerCase())) {
        const value = take(at.value || attr(at, 'value') || (at.type === 'submit' ? 'Submit' : at.type === 'reset' ? 'Reset' : ''));
        return useMask ? display(at, value) : value;
      }
      const kids = children(at);
      if (kids.length + visits > limits.visits) { complete = false; return ''; }
      let value = '';
      if (kids.length) for (const child of kids) { value += walk(child, level + 1); if (!complete) break; }
      // Tiny DOM adapters have no text nodes. Real empty elements never use
      // textContent as a way around a hidden root/descendant or a shadow root.
      else if (!at.shadowRoot && !('childNodes' in at)) {
        const raw = take(at.innerText ?? at.textContent ?? '');
        value = useMask ? display(at, raw) : raw;
      }
      if (useMask && value.trim() && privateSource(at)) value = '[masked]';
      const style = at.nodeType === 1 ? look(at) : null;
      const block = style?.display ? style.display !== 'contents' && !style.display.startsWith('inline')
        : ['DIV', 'P', 'LI', 'SECTION', 'ARTICLE', 'HEADER', 'FOOTER', 'H1', 'H2', 'H3', 'PRE', 'TABLE', 'TR'].includes(tag(at));
      return block ? ` ${value} ` : value;
    };
    return !privateValue && hiddenRoot(root) ? '' : walk(root, depth);
  };
  const byIds = (at, useMask = masked, depth = 0, privateValue = false) => {
    const ids = take(attr(at, 'aria-labelledby')).split(/\s+/u).filter(Boolean);
    if (references + ids.length > limits.references) { complete = false; return ''; }
    references += ids.length;
    const root = at.getRootNode?.() ?? at.ownerDocument;
    return ids.map(id => {
      const ref = root?.getElementById?.(id);
      if (!ref || excluded.has(tag(ref))) return '';
      const value = readText(ref, useMask, depth + 1, privateValue);
      return useMask ? display(at, readAttribute(ref, value)) : value;
    }).join(' ');
  };
  const readAttribute = (at, value) => {
    const raw = take(value);
    if (!masked || !secret || !raw) return raw;
    if (privateSource(at)) return '[masked]';
    let safe = norm(raw);
    // Attribute text can copy a private descendant's accessible name rather
    // than its textContent. Build the private values with the SAME rendered
    // reader, including its own aria-label/labelledby sources, before masking.
    const stack = [{ node: at, depth: 0 }], seen = new Set();
    while (stack.length && complete) {
      const { node, depth } = stack.pop();
      if (!visit(depth) || seen.has(node)) { complete = false; break; }
      seen.add(node);
      if (excluded.has(tag(node))) continue;
      if (node !== at && node.nodeType === 1 && privateSource(node)) {
        // An attribute can copy hidden private text. Only redaction values
        // ignore visibility; the name itself always uses rendered sources.
        // This is the same bounded walk, still excluding code and fields.
        // A private field's own value (password, textarea, editor) is copied
        // by names as often as its text; it stays a candidate inside the page.
        const values = [readText(node, false), readText(node, false, 0, true),
          byIds(node, false), byIds(node, false, 0, true), field(node) ? take(`${node.value ?? ''}`) : '',
          ...['aria-label', 'title', 'alt', 'aria-valuetext', 'value'].map(key => take(attr(node, key)))];
        for (const value of values.map(norm).filter(Boolean).sort((a, b) => b.length - a.length)) safe = safe.split(value).join('[masked]');
      }
      const kids = children(node);
      if (stack.length + kids.length + visits > limits.visits) { complete = false; break; }
      for (const child of kids) if (child.nodeType === 1 || child.nodeType === 11) stack.push({ node: child, depth: depth + 1 });
    }
    return secret.redactLabelled(safe);
  };
  const icons = root => {
    const stack = [{ node: root, depth: 0 }], seen = new Set(), names = [];
    while (stack.length && complete) {
      const { node, depth } = stack.pop();
      if (!visit(depth) || seen.has(node)) { complete = false; break; }
      seen.add(node);
      if (excluded.has(tag(node)) || hiddenOwn(node)) continue;
      const graphic = ['IMG', 'SVG', 'PICTURE'].includes(tag(node)) || tag(node) === 'INPUT' && attr(node, 'type') === 'image'
        || attr(node, 'role').split(/\s+/u).includes('img');
      if (graphic) {
        const named = norm(byIds(node, masked, depth)) || norm(readAttribute(node, attr(node, 'aria-label')))
          || norm(readAttribute(node, attr(node, 'alt')));
        if (named) { names.push(named); continue; }
        if (tag(node) === 'SVG') {
          for (const child of children(node)) if (tag(child) === 'TITLE') {
            const value = readText(child);
            if (value.trim()) names.push(value);
          }
        }
      }
      const kids = children(node);
      if (stack.length + kids.length + visits > limits.visits) { complete = false; break; }
      for (let index = kids.length - 1; index >= 0; index--) {
        const child = kids[index];
        if (child.nodeType === 1 || child.nodeType === 11) stack.push({ node: child, depth: depth + 1 });
      }
    }
    return names.join(' ');
  };
  try {
    if (!element || excluded.has(tag(element))) return { name: '', complete: true, roleOnly: false };
    const referenced = byIds(element);
    let name = norm(referenced) || norm(readAttribute(element, attr(element, 'aria-label')));
    const roleName = field(element);
    if (!name && roleName) return { name: roleName, complete, roleOnly: true };
    if (!name) {
      const text = norm(readText(element));
      name = (text ? norm(readAttribute(element, text)) : '') || norm(icons(element)) || norm(readAttribute(element, attr(element, 'title')));
    }
    // Whichever source supplied the name (an icon's alt or aria-label, an
    // aria-labelledby label), the cover's own private candidates mask it. The
    // masked re-read does not spend the complete-name character bound again.
    if (masked && secret && name) { const spent = characters; characters = 0; name = readAttribute(element, name.normalize('NFKC')); characters = spent; }
    return { name: complete ? name : masked ? '[masked]' : '', complete, roleOnly: false };
  } catch { return { name: masked ? '[masked]' : '', complete: false, roleOnly: false }; }
}

function coverFactsInPageSource(target, { control } = {}) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const nameOf = __APC_COVER_CONTROL_NAME__;
  const unknown = { role: 'control', name: '', complete: false, roleOnly: false, same: false, graphic: true };
  if (!target || !control || target.isConnected === false || control.isConnected === false) return unknown;
  try {
    const roles = `${control.getAttribute?.('role') ?? ''}`.toLowerCase().split(/\s+/u);
    const role = roles.find(value => ['button', 'link', 'checkbox', 'radio', 'switch', 'menuitem', 'tab', 'option', 'textbox', 'searchbox', 'spinbutton', 'slider', 'combobox'].includes(value))
      ?? (control.tagName === 'BUTTON' ? 'button' : control.tagName === 'A' ? 'link' : 'control');
    const own = nameOf(target), cover = nameOf(control), shown = nameOf(control, { secret, masked: true });
    let graphic = false, drawnText = false, graphicComplete = true, graphicElements = 0;
    const stack = [{ node: control, depth: 0 }], seen = new Set();
    while (stack.length) {
      const { node, depth } = stack.pop();
      if (seen.has(node)) { graphicComplete = false; break; }
      seen.add(node);
      if (seen.size > 4096 || depth > 64) { graphicComplete = false; break; }
      // Drawn words are never blank, whatever names them (or does not).
      if (node.nodeType === 3) { drawnText ||= /\S/u.test(node.data ?? ''); continue; }
      if (node.nodeType !== 1 && node.nodeType !== 11) continue;
      // Preserve the existing small graphic-inspection budget independently
      // of text-node visits; an uninspected empty tail cannot prove blank.
      if (node.nodeType === 1 && ++graphicElements > 64) { graphicComplete = false; break; }
      const tag = `${node.tagName ?? ''}`.toUpperCase();
      if (['STYLE', 'SCRIPT', 'TEMPLATE', 'NOSCRIPT'].includes(tag)) continue;
      const view = node.ownerDocument?.defaultView;
      const look = node.nodeType === 1 ? view?.getComputedStyle?.(node) : null;
      // aria-hidden hides from assistive technology, not from sight: an
      // aria-hidden icon, image or word is still drawn.
      if (node.hidden || node.hasAttribute?.('hidden')
        || look?.display === 'none' || ['hidden', 'collapse'].includes(look?.visibility)) continue;
      graphic ||= ['IMG', 'SVG', 'CANVAS', 'VIDEO', 'PICTURE', 'IFRAME', 'EMBED', 'OBJECT', 'INPUT', 'SELECT', 'TEXTAREA', 'AUDIO'].includes(tag)
        || `${node.getAttribute?.('role') ?? ''}`.split(/\s+/u).includes('img') || node.isContentEditable === true
        || node.hasAttribute?.('contenteditable') && node.getAttribute('contenteditable') !== 'false';
      const drawn = style => !!style && ([style.backgroundImage, style.maskImage, style.webkitMaskImage, style.getPropertyValue?.('-webkit-mask-image')]
        .some(value => value && value !== 'none') || !!style.content && !['none', 'normal', '""', "''"].includes(style.content));
      graphic ||= drawn(look);
      if (node.nodeType === 1 && view?.getComputedStyle) for (const pseudo of ['::before', '::after']) graphic ||= drawn(view.getComputedStyle(node, pseudo));
      const assigned = tag === 'SLOT' ? node.assignedNodes?.({ flatten: true }) : null;
      const kids = assigned?.length ? assigned : node.shadowRoot?.childNodes ?? node.childNodes ?? node.children ?? [];
      if (stack.length + kids.length + seen.size > 4096) { graphicComplete = false; break; }
      for (let index = kids.length - 1; index >= 0; index--) stack.push({ node: kids[index], depth: depth + 1 });
      if (!('childNodes' in node)) graphic ||= !!node.querySelector?.('img, svg, canvas, video, picture, iframe, embed, object, input, select, textarea, [role~="img"]');
    }
    const complete = own.complete && cover.complete && shown.complete && graphicComplete;
    graphic ||= !complete;
    const controlish = at => ['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY'].includes(at?.tagName)
      || at?.tagName === 'A' && at.getAttribute?.('href') != null
      || `${at?.getAttribute?.('role') ?? ''}`.split(/\s+/u).some(value => ['button', 'link', 'checkbox', 'radio', 'switch', 'menuitem', 'tab', 'option', 'textbox', 'searchbox', 'spinbutton', 'slider', 'combobox'].includes(value))
      || at?.hasAttribute?.('contenteditable') && at.getAttribute('contenteditable') !== 'false'
      || at?.getAttribute?.('tabindex') != null && (at.getAttribute?.('onclick') != null || typeof at.onclick === 'function');
    let part = false, at = target, steps = 0;
    for (; at && steps < 256; at = at.assignedSlot ?? at.parentNode ?? at.parentElement ?? at.host, steps++) {
      if (at === control) { part = true; break; }
      if (at.nodeType === 1 && controlish(at)) break;
    }
    const labelled = [...(target.labels ?? [])].includes(control);
    const link = node => node.tagName === 'A' && node.getAttribute?.('href') != null;
    const destination = node => { try { return new URL(node.href || node.getAttribute('href'), node.ownerDocument.baseURI).href; } catch { return null; } };
    const veto = link(control) && (!link(target) || !destination(control) || destination(control) !== destination(target));
    const words = value => { const result = value.toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu) ?? []; return result.length <= 24 ? result : null; };
    const a = words(cover.name), b = words(own.name);
    const targetBox = target.getBoundingClientRect(), coverBox = control.getBoundingClientRect();
    const blank = !cover.name && !graphic && !drawnText && coverBox.width <= 2 * targetBox.width && coverBox.height <= 2 * targetBox.height;
    const agrees = !!(a?.length && b?.length && a.length <= b.length && a.every((word, index) => word === b[index]));
    const same = complete && !(at && steps >= 256) && !cover.roleOnly && !own.roleOnly && (part || labelled || !veto && (blank || agrees));
    return { role, name: shown.name.slice(0, 80), complete, roleOnly: cover.roleOnly, same, graphic };
  } catch { return unknown; }
}
export const coverFactsInPage = composeSecretPageFunction(pageFunctionOfText(`${coverFactsInPageSource.toString()
  .replace('__APC_COVER_CONTROL_NAME__', () => `(${coverControlName})`)}`));

// Compatibility export for the previous lane's reader tests. The naming
// helper is composed ONLY into coverFactsInPage; this wrapper delegates to it.
export const coverNameInPage = new Function(`return function coverNameInPage(control) {
  return (${coverFactsInPage})(control, { control }).name;
}`)();
