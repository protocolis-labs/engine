// An explore-only read, through the engine's bounded page read (pageReadBounded, in APC's world; H9). Nothing is
// installed on the page or added to describe's model. This intentionally counts
// a SUPERSET of phrase matches: disabled/hidden candidates, partial names, and
// every naming surface contribute. An uncertain or bounded read admits nothing.
// Character containment tolerates omitted hidden/icon/clipped descendants and
// reordered slots. Extra possible twins cost coverage, never a speculative press.
// Fix round 10: aria/data placeholders and a label's labelled-by are read too. Fix round 11: this count no longer
// proves which element a press reaches; it is the `count` half of the proof below (unchanged), `holders` the other.
function inventory(names) {
  const fold = s => `${s ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
  const counts = names.map(() => 0), roots = [document], nodes = [], seen = new Set();
  const until = performance.now() + 200;
  let work = 20000, ok = true;
  for (let i = 0; i < roots.length; i++) {
    for (const node of roots[i].querySelectorAll('*')) {
      if (seen.has(node)) continue;
      seen.add(node); nodes.push(node);
      if (nodes.length >= 1500 || performance.now() > until) return { complete: false, counts };
      if (node.shadowRoot) roots.push(node.shadowRoot);
      if (node.matches('iframe,frame')) ok = false;
    }
  }
  const count = selector => nodes.filter(n => n.matches(selector)).length;
  if (count('input,select,textarea,[contenteditable]') >= 64 || count('img,[role~=img]') >= 12
    || count('a[href],area[href]') >= 24 || count('[role~=tab]') >= 16
    || count('button,input,select,textarea,[role],a') >= 400
    || count('[aria-current],nav button,[data-tab],[data-toggle],[data-bs-toggle]') >= 200
    || count('nav li,header li,[role~=navigation] li,[role~=menubar] > *,[role~=menuitem]') >= 400) ok = false;
  const text = node => {
    let out = '', todo = [node], walked = new Set();
    while (todo.length) {
      const n = todo.pop();
      if (!n || walked.has(n)) continue;
      walked.add(n);
      if (--work < 0 || out.length > 16000 || performance.now() > until) { ok = false; break; }
      if (n.nodeType === 3) out += n.data;
      else {
        if (n.getAttribute) for (const a of ['aria-label', 'title', 'alt']) out += ` ${n.getAttribute(a) ?? ''} `;
        todo.push(...[...(n.childNodes ?? []), ...(n.shadowRoot?.childNodes ?? []), ...(n.assignedNodes?.({ flatten: true }) ?? [])].reverse());
      }
    }
    return out;
  };
  const roles = new Set('button tab option link menuitem menuitemcheckbox menuitemradio treeitem columnheader rowheader gridcell cell checkbox radio switch combobox textbox searchbox slider spinbutton listbox'.split(' '));
  let controls = 0, ptrs = 0;
  for (const n of nodes) {
    const control = n.matches('button,input,select,textarea,a,area,th,td,[contenteditable],[onclick],[onmousedown],[onpointerdown],[data-handler],[data-tab],[data-toggle],[data-target],[data-bs-tab],[data-bs-toggle],[data-bs-target],[tabindex],img')
      || (n.getAttribute('role') ?? '').toLowerCase().split(/\s+/u).some(role => roles.has(role));
    const pointer = getComputedStyle(n).cursor === 'pointer';
    if (!control && !pointer) continue;
    if (pointer) ptrs++;
    if (n.matches('button,[role~=button],input[type=submit],input[type=button],input[type=reset],input[type=image]')) controls++;
    const parts = [text(n), ...['aria-label', 'title', 'value', 'alt', 'placeholder', 'aria-placeholder', 'data-placeholder'].map(a => n.getAttribute(a))];
    const root = n.getRootNode(), lent = e => (e.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).map(id => text(root.getElementById?.(id) ?? document.getElementById(id)));
    parts.push(...lent(n));
    for (const label of n.labels ?? []) parts.push(text(label), ...lent(label));
    if (n.tagName === 'INPUT' && !n.hasAttribute('value')) parts.push({ submit: 'Submit', image: 'Submit', reset: 'Reset' }[n.type]);
    if (n.tagName === 'BUTTON') for (let p = n.parentElement, d = 0; p && d < 4; p = p.parentElement, d++) {
      if (p.matches('body,html,main,button,a[href],input,form,[role~=grid],[role~=dialog]')) break;
      const buttons = p.querySelectorAll('button');
      if (buttons.length !== 1 || buttons[0] !== n) break;
      parts.push(p.getAttribute('aria-label'));
    }
    const hay = fold(parts.join(' '));
    names.forEach((name, i) => {
      const has = needle => { let left = hay; for (const c of needle) { const at = left.indexOf(c); if (at < 0) return false; left = left.slice(0, at) + left.slice(at + c.length); } return needle.length > 0; };
      const tokens = `${name}`.normalize('NFKC').toLowerCase().split(/[^a-z0-9]+/u).filter(t => t.length > 1);
      if (has(fold(name)) || (tokens.length && tokens.every(has))) counts[i]++;
    });
  }
  return { complete: ok && controls < 48 && ptrs < 16 && performance.now() <= until, counts, since: performance.timeOrigin };
}


// EXPLORE29 fix round 11 (30 Oct 2026, pair decision): the positive proof of the pressed element. Per name, one code for
// each SHOWN control the runtime's phrase pool can take (its PHRASE_ACTIVATION_SELECTOR, and pictures for a park) that
// holds the name EXACTLY — the runtime's own normalization — on a surface its exact pool reads: aria-label, title,
// value, an input's alt, the words a value-less submit/reset/image input draws, its picture's name, the words of its
// one labelled-by target, its own words. Words count only when nothing in them is a thing the runtime's reader could
// leave out (hidden, aria-hidden, display none, a role, a nested control, an icon, a script; any element inside a
// shadow root; a shadow root of its own) or split (the same words read with and without a space at every element
// boundary). Anything else (a shadow host's label, a placeholder, a label's labelled-by, an inferred name) is no
// surface here, so such a control holds nothing. The code is its structure: 'e' an aria-expanded button that sends
// nothing (no submit in a form, reset, anchor or field; no selection state), a number a tab (its tablist's node index,
// -1 none), else 'x' — and 'x' too for anything inside an activation (a link, a button, a label, a command or choice
// role, a selection state) or a dialog layer, following slots before parents and shadow hosts. A bounded read is no proof.
function holders(names) {
  const sq = s => `${s ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase(), wanted = names.map(sq);
  const codes = names.map(() => []), roots = [document], nodes = [], until = performance.now() + 200;
  for (const root of roots) for (const node of root.querySelectorAll('*')) {
    if (nodes.push(node) >= 1500 || performance.now() > until) return { complete: false, codes };
    if (node.shadowRoot) roots.push(node.shadowRoot);
  }
  let odd;
  const said = (e, s, h) => e.shadowRoot || e.textContent.length > 4096 ? (odd = 1, '') : [...e.childNodes].map(c => c.nodeType === 3 ? c.data : c.nodeType !== 1 ? ''
    : h || c.matches('[hidden],[aria-hidden=true],[style*=none i],[role],[contenteditable],input,select,textarea,button,script,style,template,noscript,slot')
      || /icon|glyph|symbol/i.test(`${c.localName} ${c.getAttribute('class')}`) ? (odd = 1, '') : s + said(c, s, h) + s).join('');
  const words = e => { odd = 0; const h = e.getRootNode().host, w = said(e, '', h); return !odd && sq(said(e, ' ', h)) === sq(w) ? w : ''; };
  for (const n of nodes) {
    if (performance.now() > until) return { complete: false, codes };
    if (!n.matches('button,a,area,input,img,th,[onclick],[role~=button],[role~=tab],[role~=option],[role~=link],[role*=menuitem],[role~=treeitem],[role~=columnheader],[role~=rowheader],[role~=img]')
      || !n.checkVisibility?.({ visibilityProperty: true }) || !n.getClientRects().length) continue;
    const at = a => n.getAttribute(a), ids = (at('aria-labelledby') ?? '').trim().split(/\s+/u), image = n.tagName === 'IMG' || n.tagName === 'INPUT' && n.type === 'image';
    const lent = ids.length === 1 && (n.getRootNode().getElementById?.(ids[0]) ?? document.getElementById(ids[0]));
    const picture = image ? n : !/^(IMG|INPUT)$/.test(n.tagName) && !sq(n.textContent) && !sq(at('aria-label')) && !sq(at('aria-labelledby'))
      && ![...n.labels ?? []].some(label => sq(label.textContent)) && n.querySelector('img[aria-label],img[alt]');
    const exact = [at('aria-label'), at('title'), at('value'), n.tagName === 'INPUT' ? at('alt') : '', lent ? words(lent) : '', words(n),
      picture ? sq(picture.getAttribute('aria-label')) || picture.getAttribute('alt') : '',
      n.tagName === 'INPUT' && !n.hasAttribute('value') ? { submit: 'Submit', image: 'Submit', reset: 'Reset' }[n.type] : ''].map(sq);
    let quiet = !n.matches('a,area,input:not([type=button]),select,textarea') && !(n.form && n.type !== 'button');
    for (let p = n; quiet && (p = p.assignedSlot ?? p.parentElement ?? p.getRootNode().host);) {
      if (p.matches('a[href],area,button,label,select,summary,dialog,[aria-modal=true],[aria-checked],[aria-selected],[aria-pressed],[aria-sort]')
        || /menu|tree|grid|radio|option|link|button|check|switch|row|box|header|dialog|tab\b/i.test(p.getAttribute('role'))) quiet = false;
    }
    const code = !quiet ? 'x' : n.matches('[role~=tab]') ? nodes.indexOf(n.closest('[role~=tablist]'))
      : n.matches('[aria-expanded]:not([aria-checked],[aria-selected],[aria-pressed],[aria-sort])') && /^\s*(button|input)\b/i.test(at('role') ?? n.localName) ? 'e' : 'x';
    wanted.forEach((name, i) => { if (name && exact.includes(name)) codes[i].push(code); });
  }
  return { complete: true, codes, since: performance.timeOrigin };
}

// The page-side proof's two sources for the bounded evaluator (4,096 characters, names included): `count` (default) the
// superset count above, `owned` the exact holders. The two reads of one batch are taken back to back on one document.
export function exploreInventorySource(names, proof = 'count') {
  const read = proof === 'owned' ? holders : inventory;
  const source = `return (${read.toString().replace(/\n[ \t]*/gu, '')})(${JSON.stringify(names)});`;
  if (source.length > 4096) return null;
  return source;
}
