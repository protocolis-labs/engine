// Shared by describe and runFlow's form scan, composed into the page as a self-contained function.
// A native or ARIA requirement stands on its own. A textual mark must belong to the field's
// associated label or radio group. A visible star also needs an exact legend in the field's scope.
export function fieldRequiredReader(captions, readCaption) {
  const native = element => element?.required === true || element?.hasAttribute?.('required')
    || element?.getAttribute?.('aria-required') === 'true';
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const tagOf = node => `${node?.tagName ?? ''}`.toUpperCase();
  const SKIP = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'SELECT', 'OPTION', 'OPTGROUP', 'DATALIST',
    'TEXTAREA', 'INPUT', 'BUTTON', 'OUTPUT', 'FIELDSET', 'METER', 'PROGRESS']);
  const FIELDISH = 'input, select, textarea, button, [contenteditable]';
  const FIELDS = 'input, select, textarea, [contenteditable], [role~="textbox"], [role~="combobox"], [role~="searchbox"], '
    + '[role~="spinbutton"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="listbox"]';
  const NOT_FIELD_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image']);
  const isField = node => node?.nodeType === 1 && !(tagOf(node) === 'INPUT' && NOT_FIELD_TYPES.has(`${node.getAttribute('type') ?? ''}`.toLowerCase()))
    && tagOf(node) !== 'BUTTON' && node.getAttribute?.('contenteditable') !== 'false' && typeof node.matches === 'function' && node.matches(FIELDS);
  const fieldish = node => node?.nodeType === 1 && (node.matches?.(FIELDISH) || node.querySelector?.(FIELDISH) != null);
  const typeOf = element => `${element.getAttribute?.('type') ?? ''}`.toLowerCase();
  const roleOf = element => `${element.getAttribute?.('role') ?? ''}`.toLowerCase().split(/\s+/u)[0];
  const isRadio = element => (tagOf(element) === 'INPUT' && typeOf(element) === 'radio') || roleOf(element) === 'radio';
  const shown = element => {
    if (element?.nodeType !== 1) return true;
    if (element.hidden === true || element.hasAttribute?.('hidden')) return false;
    if (typeof element.checkVisibility === 'function') {
      try { return element.checkVisibility({ visibilityProperty: true, opacityProperty: true }) !== false; } catch { return true; }
    }
    return true;
  };
  const interactiveRoles = new Set(('button checkbox columnheader combobox grid gridcell link listbox menu menubar menuitem '
    + 'menuitemcheckbox menuitemradio option progressbar radio radiogroup row rowheader scrollbar searchbox slider spinbutton switch tab '
    + 'tablist textbox toolbar tree treegrid treeitem').split(' '));
  const excluded = node => SKIP.has(tagOf(node)) || node.hasAttribute?.('tabindex') || node.tabIndex >= 0
    || node.matches?.('a, area[href], details, summary, iframe, embed, object, audio[controls], video[controls], [contenteditable]:not([contenteditable="false"])')
    || Array.from(node.attributes ?? []).some(attribute => /^on[a-z]/iu.test(attribute.name))
    || (node.getAttribute?.('role') ?? '').toLowerCase().split(/\s+/u).some(role => interactiveRoles.has(role));
  // Match a whole label, or a mark at one edge. Only peel parentheses that wrap the mark alone.
  const requiredAtEdge = (before, after) => {
    let left = normalize(before), right = normalize(after);
    let wrapped = false;
    while ((left.endsWith('(') && right.startsWith(')')) || (left.endsWith('[') && right.startsWith(']'))) {
      left = left.slice(0, -1).trimEnd();
      right = right.slice(1).trimStart();
      wrapped = true;
    }
    if (!left && !right) return true;
    if (!left) return wrapped || right.startsWith(':') || /^[-–—|•]\s*\p{L}/u.test(right);
    if (!/^[\s:.*†]*$/u.test(right) || /(?:\b(?:not|never|no)|n['’]t)[\s:,-]*$/iu.test(left)) return false;
    return wrapped || /[-–—:,|•*†/]$/u.test(left);
  };
  const seenText = (node, marks, reserved, owner) => {
    const carrier = marks && node.closest?.('label, legend');
    let insideCarrier = true;
    for (let at = node; at; at = at.parentElement) {
      // An IDREF into a button inside a label must obey the same pruning as a read of the
      // label itself. A focusable ancestor surrounding the label and field owns neither mark.
      if (at === owner || at === carrier || (marks && !carrier && at.contains?.(owner))) insideCarrier = false;
      if (!shown(at) || reserved?.has(at) || (insideCarrier && excluded(at))) return '';
    }
    let out = '';
    const stars = [];
    let truncated = false;
    let remaining = 400;
    const walk = (at, depth) => {
      for (const child of at.childNodes ?? []) {
        if (truncated || --remaining < 0 || depth > 12 || out.length > 300) { truncated = true; return; }
        if (reserved?.has(child) || (reserved && (tagOf(child) === 'FORM' || tagOf(child) === 'FIELDSET'))) continue;
        if (child.nodeType === 3) out += marks ? child.data : ` ${child.data}`;
        else if (child.nodeType === 1 && !excluded(child) && shown(child)) {
          const start = out.length;
          walk(child, depth + 1);
          if (marks && normalize(out.slice(start)) === '*') stars.push({ start, end: out.length });
        }
      }
    };
    walk(node, 0);
    if (truncated || out.length > 300) return '';
    // An element can carry a single star, but two touching stars remain a double mark.
    for (const { start, end } of stars) {
      const before = out.slice(0, start), after = out.slice(end);
      const raw = out.slice(start, end).normalize('NFKC');
      if (!(before.slice(-1).normalize('NFKC') + raw + after.slice(0, 1).normalize('NFKC')).includes('**')) marks.star = true;
    }
    return normalize(out);
  };
  // (REQUIRED-WORD) The word set apart as a mark, at the label's start or end.
  const requiredWord = text => Array.from(text.matchAll(/\brequired\b/giu)).some(({ index }) =>
    requiredAtEdge(text.slice(0, index), text.slice(index + 'required'.length)));
  // "optional" anywhere in a label: never required by a mark (OPTIONAL-WORD).
  const optionalWord = text => /\boptional\b/u.test(text.toLowerCase());
  const idRefs = (element, attribute) => {
    const root = element.getRootNode?.() ?? element.ownerDocument;
    return `${element.getAttribute?.(attribute) ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)
      .map(id => root?.getElementById?.(id)).filter(Boolean);
  };
  const formOwner = element => {
    if ('form' in element) return tagOf(element.form) === 'FORM' ? element.form : null;
    if (element.hasAttribute?.('form')) {
      const target = (element.getRootNode?.() ?? element.ownerDocument)?.getElementById?.(element.getAttribute('form'));
      return tagOf(target) === 'FORM' ? target : null;
    }
    return element.closest?.('form') ?? null;
  };
  // The radios of a radio's name in its form (formless: in its document, formless too).
  const peersCache = new Map();
  const peersOf = element => {
    const name = element.getAttribute?.('name');
    if (!name || !(tagOf(element) === 'INPUT' && typeOf(element) === 'radio')) return [];
    const form = element.form ?? null;
    const holder = form ?? element.getRootNode?.() ?? element.ownerDocument;
    if (!peersCache.has(holder)) peersCache.set(holder, new Map());
    const byName = peersCache.get(holder);
    if (!byName.has(name)) {
      const all = form && form.elements && typeof form.elements.length === 'number' ? [...form.elements] : [...(holder?.querySelectorAll?.('input[type="radio"]') ?? [])];
      byName.set(name, all.slice(0, 400).filter(peer => tagOf(peer) === 'INPUT' && typeOf(peer) === 'radio'
        && peer.getAttribute('name') === name && (peer.form ?? null) === form));
    }
    return byName.get(name);
  };
  // A radio's group: its fieldset or radiogroup, else the smallest holder of every radio of its name.
  const groupOf = element => {
    const declared = element.closest?.('fieldset, [role~="radiogroup"]');
    if (declared) return formOwner(declared) === formOwner(element) ? declared : null;
    const peers = peersOf(element);
    if (peers.length === 0) return null;
    for (let at = element.parentElement, depth = 0; at && depth < 5 && tagOf(at) !== 'FORM' && tagOf(at) !== 'BODY'; at = at.parentElement, depth += 1) {
      if (peers.every(peer => at.contains(peer))) return at;
    }
    return null;
  };
  const forLabels = new Map();
  const labelsFor = node => {
    const id = node.getAttribute?.('id');
    if (!id) return [];
    const root = node.getRootNode?.() ?? node.ownerDocument;
    if (!forLabels.has(root)) {
      const index = new Map();
      for (const label of [...(root?.querySelectorAll?.('label[for]') ?? [])].slice(0, 400)) {
        const target = label.getAttribute('for');
        if (!index.has(target)) index.set(target, []);
        index.get(target).push(label);
      }
      forLabels.set(root, index);
    }
    return forLabels.get(root).get(id) ?? [];
  };
  // ARIA label text can supply a word, while a star must have a visible DOM source.
  const carriersOf = element => {
    const nodes = new Set();
    const labels = [];
    const said = [];
    // All ID references in one aria-labelledby form a single label.
    const add = (...parts) => {
      const label = [];
      for (const node of parts) {
        const fieldset = node?.closest?.('legend')?.closest('fieldset');
        if (!node || (fieldset && formOwner(fieldset) !== formOwner(element)) || (!nodes.has(node) && nodes.size >= 10)) continue;
        nodes.add(node);
        label.push(node);
      }
      if (label.length) labels.push(label);
    };
    add(...idRefs(element, 'aria-labelledby'));
    add(...[...(element.labels ?? [])].slice(0, 4));
    const own = normalize(element.getAttribute?.('aria-label'));
    if (own) said.push(own);
    if (isRadio(element)) {
      const group = groupOf(element);
      if (group) {
        if (tagOf(group) === 'FIELDSET') add([...group.children].find(child => tagOf(child) === 'LEGEND'));
        add(...idRefs(group, 'aria-labelledby'));
        add(...labelsFor(group).slice(0, 2));
        const groupName = normalize(group.getAttribute?.('aria-label'));
        if (groupName) said.push(groupName);
      }
    }
    return { nodes: [...nodes], labels, said };
  };
  const marksOf = element => {
    const marks = { star: false, word: false, optional: false };
    const { labels, said } = carriersOf(element);
    const words = text => {
      if (optionalWord(text)) marks.optional = true;
      if (requiredWord(text)) marks.word = true;
    };
    for (const text of said) words(text);
    for (const label of labels) {
      const texts = label.map(node => seenText(node, marks, null, element));
      words(texts.join(' '));
      if (texts.some(text => /^\*(?!\*)|(?:^|[^*])\*[\s:]*$/u.test(text))) marks.star = true;
    }
    return marks;
  };
  // (LEGEND-SCOPE) Where a mark may be explained: the field's own form (its form owner) and its own fieldset.
  const scopesOf = element => {
    const form = formOwner(element);
    const fieldset = element.closest?.('fieldset') ?? null;
    return [form, fieldset && formOwner(fieldset) === form ? fieldset : null].filter(Boolean);
  };
  const fieldsOf = scope => {
    const listed = (tagOf(scope) === 'FORM' && scope.elements) || scope.querySelectorAll(FIELDS);
    return listed.length <= 200 ? Array.from(listed).filter(isField) : null;
  };
  // Match the entire sentence so incidental mentions of a requirement cannot establish a legend.
  const sign = '\\*';
  const the = `(?:${sign}|\\(${sign}\\)|an? asterisk(?: \\(${sign}\\))?)`;
  const exact = [
    new RegExp(`^(?:${sign}|\\(${sign}\\))\\s*(?:=\\s*)?required(?: fields?)?$`, 'u'),
    new RegExp(`^(?:${sign}|\\(${sign}\\)|an? asterisk(?: \\(${sign}\\))?) (?:indicates|denotes|marks|means) (?:a )?required(?: fields?)?$`, 'u'),
    new RegExp(`^(?:all )?(?:fields|questions|items) (?:marked )?(?:with )?${the} are required$`, 'u'),
    new RegExp(`^required (?:fields|questions|items) are (?:marked|indicated|shown) (?:with|by) ${the}$`, 'u'),
  ];
  const meaningOf = sentence => {
    const said = sentence.toLowerCase().replace(/[\s.!;:]+$/u, '').trim();
    if (exact.some(pattern => pattern.test(said))) return 'required';
    // Any other sentence naming the mark (alone, not as a run) gives it another meaning.
    return /(?:^|[^*†])\*(?![*†])|\basterisks?\b/u.test(said) ? 'other' : null;
  };
  // A short phrase with one mark at its start or its end and no sentence in it: a caption, never a legend or a footnote.
  const labelLike = sentence => {
    const text = sentence.trim();
    if (/\b(?:required|optional|mandatory|obligatory)\b/iu.test(text)) return false;
    return /^[*†](?![*†])\s*[^.!?;*†=]{1,60}:?$/u.test(text) || /^[^.!?;*†=]{1,60}(?<![*†\s])\s*[*†]\s*:?$/u.test(text);
  };
  // Only visible text blocks outside the associated labels can explain a mark.
  const blocksOf = scope => {
    const fields = fieldsOf(scope);
    if (!fields) return null;
    const reserved = new WeakSet(fields.flatMap(field => carriersOf(field).nodes));
    const blocks = new Set();
    const doc = scope.ownerDocument ?? scope;
    if (typeof doc.createTreeWalker === 'function') {
      const walker = doc.createTreeWalker(scope, 5); // SHOW_ELEMENT | SHOW_TEXT
      const visited = [];
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (visited.length === 4000) return null;
        visited.push(node);
        if (node.nodeType === 1) {
          // Labels can belong to a button, or to a control owned by another form.
          if (tagOf(node) === 'LABEL' && node.control) reserved.add(node);
          continue;
        }
        if (!/[*＊]|asterisk/iu.test(node.data)) continue;
        let block = node.parentElement;
        if (!block || block.closest?.('form, fieldset') !== scope
          || block.closest?.('select, option, script, style, template, textarea, button, noscript')) continue;
        // Text in a data or header cell belongs to that row/column. Only a
        // form-level legend can establish the convention for unrelated fields.
        const cell = block.closest?.('td, th, [role~="gridcell"], [role~="cell"], [role~="columnheader"], [role~="rowheader"]');
        if (cell && scope.contains(cell)) continue;
        for (let up = 0; up < 4 && block !== scope && block.parentElement && block.parentElement !== scope; up += 1) {
          const parent = block.parentElement;
          if (fieldish(parent) || seenText(parent, null, reserved, scope).length > 200) break;
          block = parent;
        }
        blocks.add(block);
      }
      // Any word in a possible legend can belong to a caption, including a bare "required"
      // whose star is in a different text node. Outside tables only the next native control
      // can claim that text. Track the blocks' descendants in the same bounded DOM order.
      if (blocks.size && captions?.sourcesOf) {
        const inBlock = new WeakSet(blocks);
        let checkNextControl = false;
        for (const node of visited) {
          if (inBlock.has(node.parentElement)) inBlock.add(node);
          if (node.nodeType === 3) {
            if (inBlock.has(node) && node.data.trim()) checkNextControl = true;
          } else if (checkNextControl && node.matches('input, textarea, select, button')) {
            checkNextControl = false;
            if (shown(node)) {
              for (const source of captions.sourcesOf(node, readCaption)) reserved.add(source);
            }
          }
        }
      }
    }
    return Array.from(blocks, block => seenText(block, null, reserved, scope));
  };
  const explainedCache = new Map();
  const explained = scopes => {
    let required = false;
    for (const scope of scopes) {
      if (!explainedCache.has(scope)) {
        let says = false;
        const texts = blocksOf(scope);
        // An incomplete scope cannot establish a legend or rule out a conflicting meaning.
        let other = texts === null;
        for (const text of texts ?? []) {
          for (const sentence of text.split(/(?<=[.!?;])\s+/u)) {
            if (labelLike(sentence)) continue;
            const meaning = meaningOf(sentence);
            if (meaning === 'required') says = true;
            else if (meaning === 'other') other = true;
          }
        }
        explainedCache.set(scope, other ? 'other' : says ? 'required' : null);
      }
      const meaning = explainedCache.get(scope);
      if (meaning === 'other') return false;
      if (meaning === 'required') required = true;
    }
    return required;
  };
  return element => {
    try {
      if (native(element)) return true;
      const group = element.closest?.('fieldset, [role~="radiogroup"], [role~="group"]');
      if (group && group.getAttribute?.('aria-required') === 'true' && formOwner(group) === formOwner(element)) return true;
      if (isRadio(element) && peersOf(element).some(peer => peer !== element && native(peer))) return true;
    } catch {
      return false;
    }
    try {
      const marks = marksOf(element);
      if (marks.optional) return false;
      if (marks.word) return true;
      if (!marks.star) return false;
      return explained(scopesOf(element));
    } catch {
      return false;
    }
  };
}
