// Only acquisition may attach these value-free diagnostics. Arbitrary driver
// error properties/messages must never become broker replies.
const diagnostics = new WeakMap();
const shown = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 128);
const normalize = value => shown(value).toLowerCase();

// LINKTRAPS trap 4 (2 Dec 2026): an unmatched field's refusal names the op that works. `frameHint` (value-free: iframe
// selectors and origins, the box's own selector) is the frame chain where a box of that label was seen on another site,
// which brokerFill does not fill by label: the exact brokerPrivateFill target that reaches it.
const unmatchedNext = (field, frameHint) => {
  if (frameHint && Array.isArray(frameHint.frames) && frameHint.frames.length > 0 && typeof frameHint.selector === 'string'
    && frameHint.frames.every(row => typeof row?.selector === 'string' && typeof row?.origin === 'string')) {
    let frame;
    for (const row of [...frameHint.frames].reverse()) frame = { selector: row.selector, origin: row.origin, ...(frame ? { frame } : {}) };
    // (V4, the non-author verify: no next ever PROPOSES typing a saved value into another site's document, in either mode.
    // EDGEFRAMES F3: the frame may now be a document another site wrote into the page's frames: its origin is said in
    // boxFrame, never beside an op's name in this next.)
    void frame;
    return { next: `It is in a frame${frameHint.frames.length > 1 ? ' inside a frame' : ''} of another site than this page (boxFrame), which brokerFill does not fill. APC does not suggest typing a saved value into another site's frame: if it belongs there, the person types it, or open that site's own page.` };
  }
  return { next: 'brokerFill looks in this page and in the frames of its own site (nested too); use the label describe shows.' };
};
export function recordBrokerFieldDiagnostic(error, { field, labels, matches, incomplete = false, frameHint = null, withinFrame = null }) {
  if (incomplete) return error;
  // EDGEFRAMES F6: `within` named a frame; none of that name, or no such box in it. Said as it is, nothing filled.
  if (withinFrame && typeof withinFrame.within === 'string') {
    const said = JSON.stringify(shown(withinFrame.within));
    diagnostics.set(error, { code: 'broker_field_unmatched', field, fields: [],
      error: withinFrame.framesNamed > 0
        ? `no field in the frame ${said} is called ${JSON.stringify(field)}; use the field's label as describe shows it`
        : `no frame of this page's own site is called ${said}; within takes a frame's name as describe and fill candidates print it (frameName)`,
      next: 'Nothing was filled. Without within, brokerFill looks in this page and in the frames of its own site (nested too).' });
    return error;
  }
  // projectField uses this same boundedText shape for describe's labels.
  labels = labels.map(shown);
  matches = matches.map(shown);
  const ambiguous = matches.length > 1;
  const fields = (ambiguous ? matches : labels).filter(Boolean).slice(0, 12);
  const wanted = normalize(field);
  const prefixes = ambiguous ? [] : labels.filter(label => {
    const text = normalize(label);
    return text.startsWith(wanted) && text.length > wanted.length
      && /[^\p{L}\p{N}_]/u.test(text[wanted.length]);
  });
  const suggest = prefixes.length === 1 ? prefixes[0] : null;
  diagnostics.set(error, {
    code: ambiguous ? 'broker_field_ambiguous' : 'broker_field_unmatched', field, fields,
    ...(suggest ? { suggest } : {}),
    error: ambiguous
      ? `several fields on this page are called ${JSON.stringify(field)}; use a unique field name or id, or brokerPrivateFill with an explicit target`
      : `no field on this page is called ${JSON.stringify(field)}; ${suggest ? `${JSON.stringify(suggest)} starts with it — ` : ''}use the field's label as describe shows it`,
    ...(ambiguous ? {} : unmatchedNext(field, frameHint)),
    // (LINKTRAPS: the origin of the document holding a box of that label, when one was seen in another site's frame.)
    ...(!ambiguous && typeof frameHint?.frames?.at?.(-1)?.origin === 'string' ? { boxFrame: frameHint.frames.at(-1).origin } : {}),
  });
  return error;
}

export function brokerFieldDiagnostic(error) { return diagnostics.get(error) ?? null; }
