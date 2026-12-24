// Display evidence only. All source text is read through describe's scrubber.
export function fieldCaptionReader() {
  const inline = 'span, b, strong, i, em, small, abbr, sup, sub, bdi, bdo, u, mark';
  const controls = 'input, select, textarea, button, a[href], area[href], [contenteditable], [tabindex], '
    + '[onclick], [role], iframe, object, embed, meter, output, progress, summary, audio, video';
  const boundaries = controls + ', label, h1, h2, h3, h4, h5, h6, script, style, template, [hidden], [inert], [aria-hidden="true"]';
  const has = (node, selector) => node?.nodeType === 1 && (node.matches(selector) || !!node.querySelector(selector));
  const squeeze = value => String(value ?? '').replace(/\s+/gu, ' ').trim();
  const textNodeCount = nodes => {
    let count = 0;
    for (const node of nodes) {
      if (node.nodeType === 3 && /\S/u.test(node.data)) count++;
      if (node.nodeType === 1) count += textNodeCount(node.childNodes);
      if (count > 1) break;
    }
    return count;
  };
  const phrase = (value, nodes) => {
    const complete = squeeze(value);
    if (complete.includes('[masked]') || complete.length > 512) return '';
    let text = complete;
    // A long instruction must immediately follow the heading within the same text node.
    // A short caption, including its parenthetical qualifier, always stays whole.
    if (text.length > 80) {
      const parts = /^([^():：]+[:：])\s*\(([^()]+)\)$/u.exec(text);
      const instruction = /^(?:(?:this|these) (?:fields?|boxes?) (?:accepts?|allows?|requires?)\b|please (?:enter|select|choose|type|use|see)\b|(?:enter|select|choose|type|use|see) (?:your|the|an?|one|this|only|up to)\b)/iu;
      if (!parts || !instruction.test(parts[2]) || textNodeCount(nodes) !== 1) return '';
      text = parts[1];
    }
    if (!/\p{L}/u.test(text) || text.length > 80 || text.split(' ').length > 8) return '';
    // Abbreviation dots and a colon introducing a parenthetical qualifier are part of the caption.
    const stem = text.replace(/(?:\b\p{L}\.){2,}/gu, '').replace(/[:：](?=\s*\([^()]+\)$)/u, '').replace(/[?？]?[：:]$/u, '');
    return /[.!?;:。！？؛؟]/u.test(stem) || /^(?:[*†]\s*)?(?:please\b|do not\b)/iu.test(stem) ? '' : text;
  };
  const previous = node => {
    if (node.previousSibling !== undefined) return node.previousSibling;
    const siblings = node.parentNode?.childNodes;
    return siblings?.[Array.prototype.indexOf.call(siblings, node) - 1] ?? null;
  };
  const before = node => {
    let at = previous(node);
    while (at && (at.nodeType === 8 || (at.nodeType === 3 && !at.data.trim()))) at = previous(at);
    return at;
  };

  // Text explicitly claimed by another control (including a description) is not a nearby caption.
  const references = new WeakMap();
  const referenced = node => {
    if (!node.id) return false;
    const root = node.getRootNode?.() ?? node.ownerDocument;
    if (!references.has(root)) {
      const ids = new Set();
      for (const owner of root.querySelectorAll('[aria-labelledby], [aria-describedby]')) {
        for (const attr of ['aria-labelledby', 'aria-describedby']) {
          for (const id of (owner.getAttribute(attr) ?? '').split(/\s+/u)) if (id) ids.add(id);
        }
      }
      references.set(root, ids);
    }
    return references.get(root).has(node.id);
  };
  const explicitName = element => {
    if (squeeze(element.getAttribute('aria-label')) || squeeze(element.getAttribute('title'))) return true;
    if (element.labels?.length || element.closest('label')) return true;
    const root = element.getRootNode?.() ?? element.ownerDocument;
    return (element.getAttribute('aria-labelledby') ?? '').split(/\s+/u)
      .some(id => id && root.getElementById?.(id));
  };
  const transparent = color => /^(?:transparent|#[\da-f]{6}00|#[\da-f]{3}0|(?:rgba|hsla)\([^,]+,[^,]+,[^,]+,\s*0(?:\.0*)?%?\s*\)|[\w-]+\([^)]*\/\s*0(?:\.0*)?%?\s*\))$/iu.test(color?.trim() ?? '');
  const maskingFont = family => /(?:text[-_ ]?security|password|redact|mask|bullet|asterisk|(?:^|[^\p{L}])(?:icons?|glyphs?|symbols)(?:$|[^\p{L}]))/iu.test((family ?? '').replace(/([a-z])([A-Z])/gu, '$1 $2'));
  const inlineProperty = (style, name) => new RegExp('(?:^|;)\\s*' + name + '\\s*:\\s*([^;!]+)', 'iu').exec(style)?.[1].trim() ?? '';
  const textMasked = (css, inlineStyle) => {
    const security = css.webkitTextSecurity || css.getPropertyValue?.('-webkit-text-security') || inlineProperty(inlineStyle, '-webkit-text-security');
    return security && security.trim().toLowerCase() !== 'none' || maskingFont(css.fontFamily || inlineProperty(inlineStyle, 'font-family'));
  };
  const anyAncestor = (node, cache, excludes) => {
    const trail = [];
    let result = false;
    for (let at = node; at; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host) {
      if (cache.has(at)) { result = cache.get(at); break; }
      trail.push(at);
      if (trail.length > 256 || excludes(at)) { result = true; break; }
    }
    for (const at of trail) cache.set(at, result);
    return result;
  };
  const maskedCache = new WeakMap();
  const masked = node => anyAncestor(node, maskedCache, at => textMasked(at.ownerDocument.defaultView.getComputedStyle(at), at.getAttribute('style') ?? ''));
  const painted = node => {
    const css = node.ownerDocument.defaultView.getComputedStyle(node);
    const inlineStyle = node.getAttribute('style') ?? '';
    return !textMasked(css, inlineStyle)
      && !transparent(css.color) && !transparent(css.webkitTextFillColor) && !transparent(inlineProperty(inlineStyle, 'color')) && !transparent(inlineProperty(inlineStyle, '-webkit-text-fill-color'))
      && css.display !== 'none' && !['hidden', 'collapse'].includes(css.visibility) && css.contentVisibility !== 'hidden'
      && Number.parseFloat(css.opacity) !== 0 && Number.parseFloat(css.fontSize) !== 0
      && (!css.clipPath || css.clipPath === 'none') && (!css.clip || css.clip === 'auto') && !/opacity\(0(?:\.0*)?%?\)/iu.test(css.filter ?? '')
      && !/(?:display\s*:\s*none|(?:content-)?visibility\s*:\s*(?:hidden|collapse)|(?:opacity|font-size)\s*:\s*0(?:\.0*)?(?:px|%)?(?:[;!\s]|$))/iu.test(inlineStyle);
  };
  const hiddenCache = new WeakMap();
  const shown = node => node?.nodeType === 1 && !anyAncestor(node, hiddenCache, at => at.matches('[hidden], [inert], [aria-hidden="true" i]')
    || at.checkVisibility?.({ visibilityProperty: true, opacityProperty: true, contentVisibilityAuto: true }) === false || !painted(at));
  const isolated = node => {
    if (node?.nodeType === 3) return shown(node.parentElement) && !referenced(node.parentElement);
    if (!node?.matches?.('p, div, td, th, dt, ' + inline) || has(node, boundaries)) return false;
    // Mixed blocks may be a whole column of captions, even if their combined text is short.
    const stack = [node];
    for (let count = 0; stack.length; count++) {
      const part = stack.pop();
      if (count >= 64 || part.shadowRoot || part.assignedSlot || !shown(part) || referenced(part)) return false;
      if (part.children.length > 64 - count) return false;
      for (const child of part.children) {
        if (!child.matches(inline)) return false;
        stack.push(child);
      }
    }
    return true;
  };
  const adjacentText = (last, read, sources, qualify) => {
    if (!isolated(last)) return '';
    if (last.nodeType !== 3 && !last.matches(inline)) {
      const text = qualify(read(last), [last]);
      if (text) sources?.push(last);
      return text;
    }
    // Preserve spacing between inline parts, including the absence of a space before a colon.
    const parts = [];
    for (let at = last; at; at = previous(at)) {
      if (at.nodeType === 8) continue;
      if (!(at.nodeType === 3 || at.matches?.(inline))) break;
      if (!isolated(at)) return '';
      if (parts.length >= 32) return '';
      parts.push(at);
    }
    parts.reverse();
    const text = qualify(parts.map(read).join(''), parts);
    if (text) sources?.push(...parts);
    return text;
  };
  const span = cell => Math.min(1000, Math.max(1, Number.parseInt(cell.getAttribute('colspan') ?? '1', 10) || 1));
  const cellsOf = row => [...(row?.children ?? [])].filter(child => ['TD', 'TH'].includes(child.tagName));
  const cellAt = (cells, column, width) => {
    let from = 0;
    for (const cell of cells) {
      const end = from + span(cell);
      if (column < end) return column + width <= end ? cell : null;
      from = end;
    }
    return null;
  };
  const adjacentRow = (row, step) => {
    const adjacent = step < 0 ? row.previousElementSibling : row.nextElementSibling;
    if (adjacent) return adjacent.tagName === 'TR' ? adjacent : null;
    const section = row.parentElement;
    if (!section.matches('thead, tbody, tfoot')) return null;
    const next = step < 0 ? section.previousElementSibling : section.nextElementSibling;
    if (!next?.matches('thead, tbody, tfoot')) return null;
    return step < 0 ? next.children[next.children.length - 1] : next.children[0];
  };
  const tableCaption = (cell, read, qualify) => {
    const row = cell.parentElement;
    const table = cell.closest('table');
    if (row.tagName !== 'TR' || !table || table.querySelector('[rowspan]')) return '';
    const left = cell.previousElementSibling;
    if (left && !has(left, boundaries)) {
      if (!isolated(left)) return '';
      const text = read(left);
      if (squeeze(text)) return qualify(text, [left]);
    }
    const above = adjacentRow(row, -1);
    if (!above || has(above, boundaries)) return '';
    const headers = cellsOf(above);
    const body = cellsOf(row);
    if (!headers.length || !headers.every(isolated)) return '';
    // A layout-table header row needs its own evidence. A plain data row (Boston | Downtown)
    // is never promoted merely because a row of inputs follows it.
    if (above.parentElement.tagName !== 'THEAD' && !headers.every(at => at.tagName === 'TH')) {
      const captions = headers.map(header => phrase(read(header), [header]));
      if (captions.some(text => !text) || !captions.some(text => /^[*†＊]/u.test(text) || /[:：*†＊]$/u.test(text))) return '';
      if (table.querySelector('th, thead')) return '';
    }
    let column = 0, previousControlEnd = 0;
    for (const at of body) {
      if (at === cell) break;
      column += span(at);
      if (has(at, controls)) previousControlEnd = column;
    }
    const header = cellAt(headers, column, span(cell));
    if (!header || (previousControlEnd && header === cellAt(headers, previousControlEnd - 1, 1))) return '';
    if (has(cellAt(cellsOf(adjacentRow(row, 1)), column, 1), controls)) return '';
    return qualify(read(header), [header]);
  };
  const gridContainer = element => element.matches('[role~="grid"], [role~="treegrid"], [role~="rowgroup"]')
    || /display\s*:\s*(?:inline-)?grid\b/iu.test(element.getAttribute('style') ?? '')
    || ['grid', 'inline-grid'].includes(element.ownerDocument.defaultView?.getComputedStyle?.(element)?.display);
  const lookup = (element, read, sources, qualify = phrase) => {
    if (!element.matches('input, select, textarea') || (element.tagName === 'INPUT' && ['hidden', 'button', 'submit', 'image', 'reset', 'file', 'checkbox', 'radio'].includes(element.type))
      || element.matches('[role~="checkbox"], [role~="radio"], [role~="switch"]') || explicitName(element)) return '';
    // A broken label association is still useful nearby evidence. Only accept the
    // immediately preceding label when it does not own this control; a correctly
    // associated label has already been handled by accessibleName/explicitName.
    const labels = [...(element.ownerDocument?.querySelectorAll?.('label[for]') ?? [])];
    let precedingLabel = null;
    for (let at = element.parentElement; at && !precedingLabel; at = at.parentElement) {
      const sibling = at.previousElementSibling;
      if (sibling?.matches?.('label[for]')) precedingLabel = sibling;
    }
    precedingLabel ??= labels.filter(label => {
      const target = label.htmlFor?.trim() ?? '';
      return target && !element.ownerDocument?.getElementById?.(target)
        && (label.compareDocumentPosition?.(element) ?? 0) & 4;
    }).at(-1) ?? null;
    if (precedingLabel && precedingLabel.control !== element && !element.id) {
      const text = qualify(read(precedingLabel), [precedingLabel]);
      if (text) return text;
    }
    if (element.hasAttribute('form') && element.form !== element.closest('form')) return '';
    const boundary = element.parentElement?.closest(controls + ', label, h1, h2, h3, h4, h5, h6');
    if (boundary && !boundary.matches('[role~="row"], [role~="gridcell"], [role~="group"], [role~="form"]')) return '';
    const cell = element.closest('td, th');
    let node = element;
    for (let depth = 0; node?.parentElement; node = node.parentElement, depth++) {
      if (node === cell) return sources ? '' : tableCaption(cell, read, qualify);
      if (node.assignedSlot || node.parentElement.shadowRoot || gridContainer(node.parentElement)) return '';
      if (node !== element && (!node.matches('div, p, span, dd') || node.matches(controls))) return '';
      if (!cell && depth > 1) return '';
      const previous = before(node);
      if (node.tagName === 'DD' && previous?.tagName !== 'DT') return '';
      if (previous) return adjacentText(previous, read, sources, qualify);
      // Do not leave this container to borrow a shared caption for multiple controls.
      if (node.parentElement !== cell && node.parentElement.querySelector(controls) !== element) return '';
    }
    return '';
  };
  const find = (element, read, displayedValue, secret, protectedValues) => {
    try {
      let source;
      const text = secret.redactLabelled(lookup(element, read, null, (value, nodes) => {
        const text = phrase(value, nodes);
        if (text) source = squeeze(value);
        return text;
      }));
      if (!text || text.includes('[masked]')) return '';
      // A neighbouring mirror of a value still carries that value. This check only vetoes display.
      const held = [element.value, displayedValue, element.getAttribute('placeholder'), element.textContent];
      for (const own of held) {
        const value = squeeze(own);
        if (!value || !text.includes(value)) continue;
        if (value.length > 2 || text.split(/[^\p{L}\p{N}]+/u).includes(value) || text === value) return '';
      }
      // Test the complete source, even when only an over-limit heading would be rendered.
      const values = protectedValues();
      if (!values) return '';
      for (const value of values) if (source.includes(value)) return '';
      return text;
    } catch { /* Incomplete or ambiguous DOM evidence. */ }
    return '';
  };
  // The required reader already omits table cells. Elsewhere reserve exactly the nodes
  // of a qualifying caption, so another field cannot borrow their star as a legend.
  const sourcesOf = (element, read) => {
    const nodes = [];
    lookup(element, read, nodes);
    return nodes;
  };
  const readText = (node, secret, heldPrivate = at => secret.redact(at, { text: '', context: true, elements: [] }).includes('[masked]'),
    pageText = at => secret.redact(at, { rendered: false })) => {
    const owner = node.nodeType === 3 ? node.parentElement : node;
    // isolated() already bounded this source. Check every contributor's ancestry before
    // reading aggregate text, even when only a nested span is private.
    if (heldPrivate(owner) || (node.nodeType === 1 && [...node.querySelectorAll('*')].some(heldPrivate))) return '[masked]';
    return node.nodeType === 3
      ? secret.redact(owner, { text: node.data, attribute: false, context: true, elements: [] })
      : pageText(node);
  };
  return { find, sourcesOf, readText, masked };
}
