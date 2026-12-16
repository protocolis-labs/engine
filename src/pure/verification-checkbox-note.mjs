// Describe-only classification. No action, page text, value, or selector output.
export function verificationCheckboxNote(control, ancestors, context = {}) {
  if (control?.type !== 'checkbox' && !`${control?.role ?? ''}`.split(/\s+/u).includes('checkbox')) return null;
  if (!Array.isArray(ancestors) || !ancestors.slice(0, 12).some(row => row && (
    /captcha/iu.test(row.id ?? '') || /captcha/iu.test(row.class ?? '')
    || (row.tag === 'iframe' && /captcha/iu.test(row.src ?? ''))))) return null;
  if (context.passive === true) return 'verification checkbox; the passive gate only waits and the person challenge view is disabled; a form fill or submit by APC itself may still confirm it';
  if (['chat', 'request-open', 'auto-open'].includes(context.person)) {
    return 'verification checkbox; the gate attempts it when a wall is detected; a remaining puzzle can go to the person through the challenge view';
  }
  return 'verification checkbox; the gate attempts it when a wall is detected; the person challenge view is off';
}

// Serialized with describe's existing facts pass. Cross open shadow roots and
// same-origin frame boundaries, with a small total ancestor bound.
export function verificationCheckboxAncestors(element) {
  const rows = [];
  let at = element;
  for (let depth = 0; at && depth < 12; depth += 1) {
    let parent = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.().host;
    if (!parent) {
      try { parent = at.ownerDocument?.defaultView?.frameElement; } catch { /* external frame facts supplied by describe */ }
    }
    at = parent;
    if (at) rows.push({ tag: at.localName, id: at.getAttribute('id') ?? '',
      class: at.getAttribute('class') ?? '', src: at.localName === 'iframe' ? at.getAttribute('src') ?? '' : '' });
  }
  return rows;
}
