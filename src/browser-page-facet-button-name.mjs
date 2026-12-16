// Projection-only naming policy. This is deliberately not the facets nameOf or
// the surface model's accessibleName. Rendered references, ARIA names, rendered
// content (including image alt / SVG title), then title; no editable or static
// field values. A role fallback is display-only and never a matchable name.
// Every source must be complete before any of its text can leave the page.
export function facetButtonName(element, secret) {
  let complete = true;
  let visits = 0;
  const until = Date.now() + 30;
  const sources = new Set();
  const active = new Set();
  // Reserve a noncharacter for generated masks. Page text (including private
  // candidates) cannot supply it; ordinary interchange text is unchanged.
  const maskText = '\uFDD0';
  const pageText = value => `${value ?? ''}`.replace(/\p{Noncharacter_Code_Point}/gu, '\uFFFD');
  // The shared labelled/root redactors still emit the public marker. Protect
  // newly generated markers too. If a changed result also retains a literal
  // page marker, its provenance is ambiguous: withhold the whole name.
  const internalMasks = (before, after) => after === '[masked]' ? maskText : after === before ? after
    : before.includes('[masked]') && after.includes('[masked]') ? maskText
      : after.replaceAll('[masked]', maskText);
  const redact = (source, options) => internalMasks(options.text, secret.redact(source, { ...options, maskText }));
  const redactLabelled = value => internalMasks(value, secret.redactLabelled(value));
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/[\s​ ]+/gu, ' ').trim();
  const bounded = (value, sanitize = true) => {
    const raw = `${value ?? ''}`;
    if (raw.length > 2048) { complete = false; return ''; }
    return sanitize ? pageText(raw) : raw;
  };
  const enter = depth => {
    if (++visits > 4096 || depth > 64 || Date.now() > until) complete = false;
    return complete;
  };
  const excluded = node => {
    if (/^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/iu.test(node.tagName ?? '')) return true;
    for (let at = node; at?.nodeType === 1; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host) {
      if (!enter(0)) return true;
      if (at.hidden || at.getAttribute('aria-hidden') === 'true') return true;
      const style = getComputedStyle(at);
      if (style.display === 'none' || /^(?:hidden|collapse)$/u.test(style.visibility)) return true;
    }
    return false;
  };
  const editable = node => /^(?:INPUT|TEXTAREA|SELECT)$/u.test(node.tagName ?? '')
    || /^(?:textbox|combobox|slider|spinbutton)$/u.test(node.getAttribute?.('role') ?? '')
    || node.isContentEditable === true || (node.hasAttribute?.('contenteditable') && node.getAttribute('contenteditable') !== 'false');
  const childrenOf = node => {
    if (node.tagName === 'SLOT') {
      const assigned = node.assignedNodes?.() ?? [];
      if (assigned.length) return assigned;
    }
    return (node.shadowRoot ?? node).childNodes ?? [];
  };
  // Mirror the raw text and borrowed attributes of a private subtree, with
  // page noncharacters removed before matching. The shared reader's automatic
  // attribute candidates remain raw, so lend their sanitized copies as well.
  const rawValues = (node, sanitizeAttributes) => {
    const values = [pageText(node.textContent ?? node.value)];
    // Unchanged attribute candidates already match ordinary names. Only a
    // replacement character in the name can need a sanitized attribute copy.
    if (!sanitizeAttributes) return values;
    const seen = new Set();
    const visit = (at, depth) => {
      if (!enter(depth) || !at || seen.has(at)) return;
      seen.add(at);
      if (at.nodeType === 1) for (const key of ['aria-label', 'title', 'alt']) values.push(pageText(at.getAttribute?.(key)));
      for (const child of childrenOf(at)) {
        visit(child, depth + 1);
        if (!complete) return;
      }
    };
    visit(node, 0);
    return values;
  };
  const textOf = (root, depth = 0, seen = new Set()) => {
    if (!enter(depth) || !root || seen.has(root)) return '';
    seen.add(root);
    if (root.nodeType === 3) return bounded(root.data);
    if (root.nodeType !== 1 && root.nodeType !== 11) return '';
    const svgTitle = root.tagName?.toLowerCase() === 'title' && root.parentElement?.tagName?.toLowerCase() === 'svg'
      && !excluded(root.parentElement);
    if (root.nodeType === 1 && ((!svgTitle && excluded(root)) || editable(root))) return '';
    if (root.tagName === 'BR') return '\n';
    if (root.tagName === 'IMG') { sources.add(root); return bounded(root.getAttribute('alt')); }
    let value = '';
    for (const child of childrenOf(root)) {
      const words = textOf(child, depth + 1, seen);
      const block = child.nodeType === 1 && /^(?:block|flex|grid|list-item|table|table-row)$/u.test(getComputedStyle(child).display);
      value = bounded(value + (block ? `\n${words}\n` : words));
      if (!complete) return '';
    }
    return value;
  };
  const nameOf = (node, depth = 0) => {
    if (!enter(depth) || active.has(node)) { complete = false; return ''; }
    if (excluded(node)) return '';
    active.add(node);
    sources.add(node);
    try {
      const ids = bounded(node.getAttribute('aria-labelledby'), false).trim().split(/\s+/u).filter(Boolean);
      if (ids.length > 6) { complete = false; return ''; }
      const labels = [];
      for (const id of ids) {
        const ref = node.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id);
        if (ref && !excluded(ref)) { sources.add(ref); labels.push(textOf(ref, depth + 1)); }
      }
      // Keep raw adjacency until private sources have been masked: NFKC can
      // combine a private final letter with a following public combining mark.
      for (const read of [() => bounded(labels.join(' ')), () => bounded(node.getAttribute('aria-label')),
        () => textOf(node, depth + 1), () => bounded(node.getAttribute('title'))]) {
        const value = read();
        if (normalize(value)) return value;
      }
      return '';
    } finally { active.delete(node); }
  };
  try {
    const rawName = nameOf(element);
    let name = rawName;
    if (!complete) return { name: '', complete: false };
    // nameOf below discovers private descendants while reading candidates.
    // They are not new naming roots: redact on a private root masks the whole
    // supplied name. Reuse only the original composition's sources and bounds.
    const roots = [...sources].map(source => ({ source, bound: { visits: 8192, chars: 32768, until } }));
    // The private descendant's accessible name is not necessarily the text
    // incorporated by its parent. Mask both, with exactly the same text reader.
    // This also retains borrowed-label, slot and shadow-host provenance.
    // Keep these passes raw so a public combining mark cannot join a private
    // letter before it is masked. Field values wait until labels are masked.
    for (const { source, bound } of roots) {
      name = redact(source, { text: name, rendered: false, bound,
        readName: node => rawValues(node, rawName.includes('\uFFFD')) });
      name = redact(source, { text: name, rendered: false, bound,
        readName: node => [nameOf(node), textOf(node)] });
      if (bound.exhausted || !complete) return { name: '', complete: false };
    }
    const privateName = name;
    name = normalize(privateName);
    const original = normalize(rawName);
    const labelled = redactLabelled(original);
    // Raw private text/attributes can themselves equal a credential's label.
    // If that pass changed a labelled name without producing its known-safe
    // labelled form, the remaining label provenance is unproved: mask it all.
    if (labelled !== original && name !== original && name !== labelled) return { name: '[masked]', complete };
    const normalizedPrivate = name;
    name = redactLabelled(name);
    const fieldValues = node => [
      editable(node) && !/^(?:checkbox|radio|button|submit|reset|image)$/iu.test(`${node.type ?? ''}`) ? `${node.value ?? ''}` : '',
      ...['aria-valuetext', 'value'].map(key => `${node.getAttribute?.(key) ?? ''}`),
    ].map(pageText);
    // The displayed name is now labelled-safe. Also mask a raw copy so NFKC
    // cannot join a copied field's last letter to a public combining mark.
    // Never adopt that copy if its replacements destroyed a credential label.
    let rawFields = privateName;
    for (const { source, bound } of roots) {
      rawFields = redact(source, { text: rawFields, rendered: false, bound, readName: fieldValues });
      if (bound.exhausted || !complete) return { name: '', complete: false };
    }
    rawFields = normalize(rawFields);
    if (rawFields !== normalizedPrivate) {
      if (name !== normalizedPrivate && rawFields !== name) return { name: '[masked]', complete };
      name = redactLabelled(rawFields);
    }
    // Compare normalized copies only after their credential labels have masked
    // the values they introduce. A field called "API key" cannot hide that
    // label first and expose its value, even when the colon was fullwidth.
    for (const { source, bound } of roots) {
      name = redact(source, { text: name, rendered: false, bound,
        readName: node => [nameOf(node), textOf(node), ...fieldValues(node)].map(normalize) });
      if (bound.exhausted || !complete) return { name: '', complete: false };
    }
    return { name: redactLabelled(name).replaceAll(maskText, '[masked]'), complete };
  } catch { return { name: '', complete: false }; }
}
