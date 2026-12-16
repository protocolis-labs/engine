/**
 * R3 source facts, collected synchronously inside an EXISTING isolated measurement.
 * No evaluation, DOM writes, event listeners, clocks from the page, or proof verdicts.
 * Receipt/keys modes never run the complete-document projection. Missing witnesses
 * remain null/unknown; the proof core alone derives the predicates.
 */
// CERT r4 (director's ruling, set from real-page measurement): the projection read's own time, in
// milliseconds. An operational bound: a projection that does not end inside it is discarded whole
// (projection_budget), never a partial population. The page function below carries the same number as a
// literal (it is serialized into the page's isolated world); tests/task-done-cert-r4-budgets pins the two.
export const TASK_PROOF_PROJECTION_BUDGET_MS = 600;
// The reader's caps of count and size, as the page function below states them (the same figures as literals;
// the reader reports them in metrics.limits and the same test pins the two). A read that passes one states
// which (capsHit) and is incomplete or discarded; a caller may lower a cap, never raise it.
//
// CERT r4 item 2 (director's ruling): each cap is the value 34 real documents of the 12 development sites
// would have needed, 90th percentile x 1.5 rounded up, under a stated hard ceiling; a cap that already stood
// above that figure is left where it was (lowering one could only add refusals). Measured need p50 / p90 / max:
//   text (characters of one text; a container's text is its whole subtree's)  183,493 / 942,052 / 1,615,429
//       -> 1,413,120 by the rule, 1,048,576 by the hard ceiling (was 8,192)
//   payloadBytes (the projection as it leaves the page)                       249,640 / 784,718 / 1,089,082
//       -> 1,179,648 by the rule, 1,048,576 by the hard ceiling (was 16,384)
//   lists 23 / 67 / 211 -> 112 (was 64);  members of one list 21 / 47 / 48 -> 80 (was 64)
//   unchanged (already above the rule's figure): nodes 60,000 (need 1,457 / 8,084 / 15,078), depth 400 (20 / 30 / 30),
//   open roots 200 (0 / 1 / 1), frames 200 (3 / 7 / 9), regions 256 (17 / 53 / 71), cells 256 (6 / 69 / 77),
//   controls 512 (38 / 244 / 347).
// The hard ceilings: no text of more than 2^20 characters is read whole and no projection of more than 2^20
// bytes leaves the page, whatever a later measurement says: one pathological page cannot make a
// multi-megabyte reply-side object.
export const TASK_PROOF_PROJECTION_HARD_CEILINGS = Object.freeze({ text: 1_048_576, payloadBytes: 1_048_576 });
// CERT9-d-5: open roots 2,048 (was 200): a measured results page needs 159 to over 200 between loads (one per small
// component); the read stays bounded by its 60,000 nodes, its payload ceiling and its time.
export const TASK_PROOF_PROJECTION_LIMITS = Object.freeze({ nodes: 60000, depth: 400, roots: 2048, frames: 200, regions: 256,
  lists: 112, members: 80, cells: 256, controls: 512, text: 1048576, payloadBytes: 1048576 });

export function taskProofProjectionInPage(options = {}) {
  const doc = options.document || (typeof document === 'object' ? document : null);
  const win = doc?.defaultView || (typeof window === 'object' ? window : null);
  const limits = { nodes: 60000, depth: 400, roots: 2048, frames: 200, regions: 256,
    lists: 112, members: 80, cells: 256, controls: 512, text: 1048576, payloadBytes: 1048576 };
  for (const name of Object.keys(limits)) {
    const supplied = options.caps?.[name];
    if (Number.isSafeInteger(supplied) && supplied >= 0) limits[name] = Math.min(limits[name], supplied);
  }
  const capsHit = [], losses = [], opaque = [];
  // What each cap would have needed on this document (counts and sizes only; private metrics, CERT r4).
  const need = { depth: 0, roots: 0, frames: 0, regions: 0, lists: 0, members: 0, cells: 0, controls: 0, formControls: 0, text: 0, sources: 0 };
  const hit = name => { if (!capsHit.includes(name)) capsHit.push(name); };
  const loss = name => { if (!losses.includes(name)) losses.push(name); };
  const now = typeof options.now === 'function' ? options.now : () => typeof performance === 'object' ? performance.now() : 0;
  const started = now();
  const budget = Number.isFinite(options.budgetMs) ? Math.max(0, Math.min(600, options.budgetMs)) : 600;
  const check = () => { if (now() - started >= budget) hit('budget'); return !capsHit.includes('budget'); };
  const norm = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const bounded = value => { const text = norm(value); if (text.length > need.text) need.text = text.length; if (text.length > limits.text) { hit('text'); return { value: text.slice(0, limits.text), complete: false }; } return { value: text, complete: true }; };
  const tag = node => String(node?.localName || node?.tagName || '').toLowerCase();
  const attr = (node, name) => node?.getAttribute?.(name) ?? null;
  const parent = node => node?.parentElement || node?.getRootNode?.()?.host || null;
  const children = node => Array.from(node?.children || []);
  const matches = (node, selector) => Boolean(node?.matches?.(selector));
  const sensitiveControl = node => String(attr(node, 'type') || '').toLowerCase() === 'password'
    || String(attr(node, 'autocomplete') || '').toLowerCase().split(/\s+/u).includes('one-time-code');
  const all = (node, selector) => Array.from(node?.querySelectorAll?.(selector) || []);
  const ownText = node => bounded(node?.textContent || '');
  const role = node => attr(node, 'role');
  const ancestor = (node, predicate) => {
    for (let n = node, depth = 0; n; n = parent(n), depth++) {
      if (depth > limits.depth) { hit('depth'); return null; }
      if (predicate(n)) return n;
    }
    return null;
  };
  // CERT r5: one synchronous read never sees the document change, so what a question about one element
  // answers is kept for that element (its path, whether it is shown, its nearest ancestor of a kind) and
  // each element is climbed from once, not once per question. Every kept answer is the value the question
  // gave before, and a question that met the depth cap states it again each time it is asked.
  const nearest = predicate => {
    const kept = new Map();
    return node => {
      const path = [];
      let found = null, steps = -1;
      for (let n = node; n; n = parent(n)) {
        const known = kept.get(n);
        if (known) { found = known[0]; steps = known[1]; break; }
        if (predicate(n)) { found = n; steps = 0; kept.set(n, [n, 0]); break; }
        path.push(n);
      }
      for (let i = path.length - 1; i >= 0; i--) kept.set(path[i], [found, ++steps]);
      if (steps > limits.depth) { hit('depth'); return null; }
      return found;
    };
  };
  const idKept = new Map(), placeKept = new Map();
  const placeIn = (container, node) => {
    let places = placeKept.get(container);
    if (!places) { places = new Map(); children(container).forEach((child, index) => { if (!places.has(child)) places.set(child, index); }); placeKept.set(container, places); }
    return places.has(node) ? places.get(node) : -1;
  };
  const id = node => {
    if (!node) return null;
    if (node === doc) return '';
    let kept = idKept.get(node);
    if (!kept) {
      const path = [];
      for (let n = node; n && n !== doc; n = parent(n)) { kept = idKept.get(n); if (kept) break; path.push(n); }
      let text = kept ? kept[0] : null, above = kept ? kept[1] : -1;
      for (let i = path.length - 1; i >= 0; i--) {
        const n = path[i], p = parent(n);
        const root = n.getRootNode?.();
        const inShadow = !n.parentElement && root?.host;
        const step = `${inShadow ? 'shadow:' : ''}${tag(n)}:${inShadow ? placeIn(root, n) : p ? placeIn(p, n) : 0}`;
        text = text === null ? step : `${text}/${step}`;
        kept = [text, ++above]; idKept.set(n, kept);
      }
    }
    if (kept[1] > limits.depth) { hit('depth'); return null; }
    return kept[0];
  };
  const style = node => { try { return win?.getComputedStyle?.(node) || {}; } catch { loss('computed_style'); return {}; } };
  const shownKept = new Map();
  const visible = node => {
    const path = [];
    let shown = true;
    for (let n = node; n; n = parent(n)) {
      const known = shownKept.get(n);
      if (known !== undefined) { shown = known; break; }
      if (attr(n, 'hidden') !== null || attr(n, 'aria-hidden') === 'true') { shownKept.set(n, false); shown = false; break; }
      const s = style(n); if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse') { shownKept.set(n, false); shown = false; break; }
      path.push(n);
    }
    for (const n of path) shownKept.set(n, shown);
    return shown;
  };
  const box = node => { try { const b = node?.getBoundingClientRect?.(); return b && ['x','y','width','height'].every(k => Number.isFinite(b[k])) ? { x: b.x, y: b.y, width: b.width, height: b.height } : null; } catch { return null; } };
  const integerAttr = (node, name) => {
    const raw = attr(node, name); if (raw === null) return null;
    return /^-?\d+$/u.test(raw) && Number.isSafeInteger(Number(raw)) ? Number(raw) : { invalid: raw };
  };
  const labels = node => {
    const out = [];
    const add = (source, n, value) => { const t = bounded(value); if (t.value) out.push({ source, nodeId: id(n), text: t.value, complete: t.complete }); };
    if (attr(node, 'aria-label')) add('aria-label', node, attr(node, 'aria-label'));
    // CERT9-f-2: a reference that names no element in the node's own tree scope (read whole: the document or an
    // open shadow root), nor in the document, labels nothing; the accessible-name computation skips it. The read
    // is then the read of the same page without that token, so it is no loss. A scope this reader cannot search
    // whole (none stated, a closed root, another document) still is.
    // The scope is looked up only for a node that names references (the reader visits every node; most name none).
    const labelIds = (attr(node, 'aria-labelledby') || '').split(/\s+/u).filter(Boolean);
    const scope = labelIds.length ? node?.getRootNode?.() : undefined;
    const searched = Boolean(scope) && typeof scope.getElementById === 'function' && (scope === doc || scope.mode === 'open');
    for (const labelId of labelIds) {
      const n = scope?.getElementById?.(labelId) || doc?.getElementById?.(labelId);
      if (n) add('aria-labelledby', n, n.textContent); else if (!searched) loss('unresolved_label');
    }
    for (const label of Array.from(node?.labels || [])) add('native-label', label, label.textContent);
    if (!out.length && matches(node, 'h1,h2,h3,h4,h5,h6,legend,caption,label,button,option')) add('own-text', node, node.textContent);
    return out;
  };
  const isList = node => ['ol','ul','table'].includes(tag(node)) || ['list','grid','tree','listbox','feed'].includes(role(node));
  const isMember = node => ['li','article','tr'].includes(tag(node)) || ['listitem','row','option','article'].includes(role(node));
  const nearestMember = nearest(isMember), nearestList = nearest(isList);
  const listOf = node => nearestList(parent(node)) || (tag(node) === 'article' ? parent(node) : null);
  // CERT8 (the director's ruling DR-127). A list member that holds exactly ONE element its list's inventory also takes
  // as a member (a member of the same list) and no text of its own beside that element (whitespace only) is ONE member:
  // the outer item, whose title, cells, identity and type source are the inner block's (`bodyOf`). The inner block is
  // no second member, and what stands inside it is the outer item's (`memberOf`). An item that holds two or more such
  // blocks, or text of its own beside the block, is read as before; nothing else of what a member is changes. Text
  // beside the block is any text node outside it in the item, an open shadow root's included; the text of a script,
  // style, template or noscript element is no text the item shows. An item too large to look through is read as before.
  const NOT_SHOWN = ['script', 'style', 'template', 'noscript'];
  const textBeside = (outer, inner) => {
    const stack = [outer];
    for (let seen = 0; stack.length;) {
      const n = stack.pop();
      if (n?.shadowRoot) stack.push(n.shadowRoot);
      for (const child of Array.from(n?.childNodes || [])) {
        if (child === inner) continue;
        if (++seen > 20000) return true;
        if (child.nodeType === 3 && /\S/u.test(child.textContent || '')) return true;
        if (child.nodeType === 1 && !NOT_SHOWN.includes(tag(child))) stack.push(child);
      }
    }
    return false;
  };
  const innerKept = new Map();
  const innerOf = outer => {
    if (innerKept.has(outer)) return innerKept.get(outer);
    const list = isMember(outer) ? listOf(outer) : null;
    let inner = null;
    if (list && !all(outer, 'th,[role="columnheader"]').length) {
      const held = all(outer, 'li,article,tr,[role="listitem"],[role="row"],[role="option"],[role="article"]').filter(n => listOf(n) === list);
      if (held.length === 1 && !textBeside(outer, held[0])) inner = held[0];
    }
    innerKept.set(outer, inner);
    return inner;
  };
  // The item a member is the one inner block of (null: it is a member of its own).
  const outerOf = member => { const outer = member ? nearestMember(parent(member)) : null; return outer && innerOf(outer) === member ? outer : null; };
  const memberOf = node => { const member = nearestMember(node); return outerOf(member) || member; };
  const bodyOf = member => innerOf(member) || member;
  const nearestRegion = nearest(n => matches(n, 'main,header,footer,nav,aside,section,dialog,[role="main"],[role="region"],[role="dialog"],[role="banner"],[role="contentinfo"]'));
  const regionOf = node => nearestRegion(node) || doc?.body || doc?.documentElement;
  // CORE-3 (ruling DR-77). The node that states a list member's title, and the tier that named it. Among the
  // elements the member owns, in this order: `heading` the one h1 to h6; `itemprop` the one name or headline;
  // `aria-heading` the one [role=heading] or [aria-level] element; `token` the one element whose class token or
  // id, as a WHOLE token, is title, heading or headline, and failing any whole token the one whose token has
  // such a PART (split on - _ and case change). Nested token matches with equal text are one node, the
  // outermost. Several candidates in the tier that applies name nothing: there is no fall-through to a later
  // tier and no choice by order, length or position. `name` is no title token; no tier reads an anchor's place.
  // A region that is not a member (an entity's section) keeps the rule it had: its one heading, else its one
  // itemprop name; it states no tier.
  const TITLE_TOKENS = ['title', 'heading', 'headline'];
  const titleTokenNodes = (member, owns) => {
    const whole = [], part = [];
    for (const n of all(member, '[class],[id]')) {
      const tokens = String(attr(n, 'class') || '').split(/\s+/u).filter(Boolean);
      if (attr(n, 'id')) tokens.push(attr(n, 'id'));
      const exact = tokens.some(token => TITLE_TOKENS.includes(token.toLowerCase()));
      if (!exact && !tokens.some(token => token.replace(/([a-z0-9])([A-Z])/gu, '$1-$2').toLowerCase().split(/[-_]+/u).some(piece => TITLE_TOKENS.includes(piece)))) continue;
      if (owns(n)) (exact ? whole : part).push(n);
    }
    const found = whole.length ? whole : part;
    return found.filter(n => !found.some(outer => outer !== n && outer.contains?.(n) && norm(outer.textContent) === norm(n.textContent)));
  };
  const titleKept = new Map();
  const titleFact = member => {
    if (titleKept.has(member)) return titleKept.get(member);
    const owns = n => isMember(member) ? memberOf(n) === member : !memberOf(n) && regionOf(n) === member;
    let fact = { node: null, tier: null };
    if (isMember(member)) {
      // CERT8 (DR-127): an item that wraps one inner block states that block's title.
      const body = bodyOf(member);
      for (const [tier, find] of [
        ['heading', () => all(body, 'h1,h2,h3,h4,h5,h6').filter(owns)],
        ['itemprop', () => all(body, '[itemprop~="name"],[itemprop~="headline"]').filter(owns)],
        ['aria-heading', () => all(body, '[role="heading"],[aria-level]').filter(owns)],
        ['token', () => titleTokenNodes(body, owns)]]) {
        const found = find();
        if (!found.length) continue;
        if (found.length === 1) fact = { node: found[0], tier };
        break;
      }
    } else {
      const headings = all(member, 'h1,h2,h3,h4,h5,h6').filter(owns);
      const names = headings.length === 1 ? [] : all(member, '[itemprop~="name"],[itemprop~="headline"]').filter(owns);
      fact = { node: headings.length === 1 ? headings[0] : names.length === 1 ? names[0] : null, tier: null };
    }
    titleKept.set(member, fact);
    return fact;
  };
  const titleNode = member => titleFact(member).node;
  const keyKept = new Map();
  // CAPS item 4. A list member whose title node holds no link and which states no stable identifier is placed by
  // the links it alone states: its own links (not a nested member's) whose whole target no other member of its list
  // links to, in document order, without repeats. The targets of two members never meet, so their keys never do; a
  // page that changes those links between two reads changes the key, and the reads disagree. None: kind text, as before.
  const ownLinks = new Map(), soleCounts = new Map();
  const linksOf = member => {
    if (!ownLinks.has(member)) ownLinks.set(member, [...new Set(all(bodyOf(member), 'a[href]').filter(n => memberOf(n) === member)
      .map(n => { try { return new URL(attr(n, 'href'), doc?.location?.href || options.url).href; } catch { loss('member_href'); return null; } }).filter(Boolean))]);
    return ownLinks.get(member);
  };
  const soleLinks = member => {
    const list = listOf(member);
    if (!list) return [];
    if (!soleCounts.has(list)) {
      const counts = new Map();
      for (const peer of all(list, 'li,article,tr,[role="listitem"],[role="row"],[role="option"],[role="article"]'))
        if (listOf(peer) === list && !all(peer, 'th,[role="columnheader"]').length && !outerOf(peer)) for (const href of linksOf(peer)) counts.set(href, (counts.get(href) || 0) + 1);
      soleCounts.set(list, counts);
    }
    return linksOf(member).filter(href => soleCounts.get(list).get(href) === 1);
  };
  const identity = member => {
    const titleEl = titleNode(member), title = ownText(titleEl);
    const links = titleEl ? (matches(titleEl, 'a[href]') ? [titleEl] : all(titleEl, 'a[href]')) : [];
    const hrefs = links.map(n => { try { return new URL(attr(n, 'href'), doc?.location?.href || options.url).href; } catch { loss('member_href'); return null; } }).filter(Boolean);
    // CERT8 (DR-127): an item that wraps one inner block has that block's identity.
    const body = bodyOf(member);
    const proposedIdentifier = attr(body, 'itemid') || attr(body, 'data-id') || attr(body, 'data-key') || attr(body, 'id');
    // Positional DOM ids (row-1, item-2) are not stable identity witnesses.
    const identifier = proposedIdentifier && (/^\d{5,}$/u.test(proposedIdentifier) || /^[a-f\d]{8,}$/iu.test(proposedIdentifier) || attr(body, 'itemid')) ? proposedIdentifier : null;
    const identifierText = bounded(identifier);
    const sole = !hrefs.length && !links.length && !identifier && titleEl && isMember(member) ? soleLinks(member) : [];
    // CERT8 (the director's ruling DR-123 P3): a list member that states no stable identifier and whose title node
    // holds several links is placed by those links, their distinct whole targets in document order (before, it keyed
    // by its whole text, which no rule admits). One link, an identifier or the sole links keep the rule they had.
    const titlePlaces = isMember(member) && !identifier && hrefs.length > 1 ? [...new Set(hrefs)] : null;
    const keyKind = hrefs.length === 1 || sole.length || titlePlaces ? 'place' : identifier ? 'identifier' : 'text';
    if (sole.length) hrefs.push(...sole);
    if (titlePlaces) hrefs.splice(0, hrefs.length, ...titlePlaces);
    const text = keyKind === 'text' ? ownText(body) : null;
    const identityTuple = { kind: keyKind, title: title.value,
      ...(keyKind === 'place' ? { hrefs } : keyKind === 'identifier' ? { identifier: identifierText.value } : { text: text.value }) };
    const complete = Boolean(titleEl && title.value && title.complete && identifierText.complete && (!text || text.complete));
    const key = JSON.stringify(identityTuple);
    keyKept.set(member, key);
    // CORE-3: a list member states the tier that named its title, beside the title's node (null: none did).
    return { key, keyKind, identityTuple, identityComplete: complete, truncated: !complete,
      title: title.value, titleNodeId: id(titleEl), ...(isMember(member) ? { titleTier: titleFact(member).tier } : {}), rootNodeId: id(member) };
  };
  // A cell names its member by the member's key alone: the key of the identity already read, not a second reading.
  const keyOf = member => keyKept.has(member) ? keyKept.get(member) : identity(member).key;
  const roleTable = { title: 'title', name: 'name', headline: 'title', datepublished: 'publication', releasedate: 'publication',
    datemodified: 'modified', startdate: 'event', enddate: 'event', author: 'author', telephone: 'phone', address: 'address',
    price: 'price', ratingvalue: 'rating', openinghours: 'hours', genre: 'genre' };
  const labelRoles = { published: 'publication', posted: 'publication', released: 'publication', updated: 'modified', modified: 'modified',
    starts: 'event', 'event date': 'event', when: 'event', date: 'event', author: 'author', authors: 'author', phone: 'phone',
    telephone: 'phone', address: 'address', hours: 'hours', genre: 'genre', price: 'price', rating: 'rating', title: 'title', name: 'name' };
  // CORE-4 (the director's ruling: a naming defect between reader and core). Every role name the reader's own tables
  // state is one of the proof core's reviewed cell roles (TASK_PROOF_CELL_ROLES); the literal displayed date is
  // `displayed_date` (it was stated as "displayed date", which the core's literal rule never matched), and an end date
  // is the core's `event` (its itemprop table reads startDate and endDate as event sources). Named in this one place.
  const displayedDateRole = 'displayed_date';
  const localeOf = nearest(n => Boolean(attr(n, 'lang') || attr(n, 'data-locale')));
  const calendarOf = nearest(n => Boolean(attr(n, 'data-calendar'))), numberingOf = nearest(n => Boolean(attr(n, 'data-numbering-system')));
  const cellInfo = (node, member) => {
    const titleEl = member ? titleNode(member) : null;
    let source = ancestor(node, n => Boolean(attr(n, 'itemprop')) || matches(n, 'time,address,dd,td,[aria-labelledby],a[href^="tel:"],a[rel~="author"]') || n === titleEl);
    if (!source || (member && !member.contains?.(source))) source = node;
    let fieldRole = source === titleEl ? 'title' : null, structuralSource = fieldRole ? 'literal_displayed' : null;
    const evidence = [];
    for (const prop of (attr(source, 'itemprop') || '').split(/\s+/u)) {
      // CORE-4 (the director's list: itemprop=name titles): on a member's own title node, `name` is the title the
      // title tier read (tier 2), not a second role: it states no conflicting cell role.
      if (titleEl && source === titleEl && prop.toLowerCase() === 'name') continue;
      if (roleTable[prop.toLowerCase()]) { if (fieldRole && fieldRole !== roleTable[prop.toLowerCase()]) loss('conflicting_cell_role'); fieldRole = roleTable[prop.toLowerCase()]; structuralSource = 'semantic_itemprop'; evidence.push({ source: 'itemprop', value: prop, nodeId: id(source) }); }
    }
    let label = null;
    if (tag(source) === 'dd' && tag(source.previousElementSibling) === 'dt') label = source.previousElementSibling;
    if (!label && tag(source) === 'td') {
      const row = source.parentElement, header = children(row)[0];
      if (tag(header) === 'th') label = header;
    }
    if (!label && attr(source, 'aria-labelledby')) {
      const labelIds = attr(source, 'aria-labelledby').split(/\s+/u);
      if (labelIds.length === 1) label = doc?.getElementById?.(labelIds[0]);
    }
    if (!label && tag(source) === 'time') {
      const before = source.previousElementSibling;
      if (before && /:\s*$/u.test(before.textContent || '')) label = before;
    }
    if (label) {
      const value = norm(label.textContent).replace(/:\s*$/u, '');
      const candidate = labelRoles[value.toLowerCase()] || value;
      if (fieldRole && fieldRole !== candidate) evidence.push({ source: 'conflicting_label', value, nodeId: id(label) });
      else { fieldRole = candidate; structuralSource = 'labelled_pair'; }
      evidence.push({ source: 'label', value, nodeId: id(label) });
    }
    if (!fieldRole && tag(source) === 'time') { fieldRole = displayedDateRole; structuralSource = 'literal_displayed'; }
    if (!fieldRole && tag(source) === 'address') { fieldRole = 'address'; structuralSource = 'literal_displayed'; }
    if (!fieldRole && matches(source, 'a[href^="tel:"]')) { fieldRole = 'phone'; structuralSource = 'tel'; }
    if (!fieldRole && matches(source, 'a[rel~="author"]')) { fieldRole = 'author'; structuralSource = 'rel-author'; }
    const raw = ownText(source), datetime = attr(source, 'datetime');
    // CORE-4 (the director's title-value ruling): a title cell's second candidate value, the whole text of the ONE link
    // with text inside its title node (none when the node is itself that link, holds several, or the texts are equal).
    // CERT9-a-5 (the round-2 soundness review, also CORE-4's own rule): the ONE link of the node names the title only
    // when it holds the node's title text, that is when EVERY text of the node stands inside its link. Text outside the
    // link ("Title <a>Source</a>", "<a>name</a> v0.1") may be the title, and which of the two is the title is not
    // observable: no link value, the whole-text value only. Two or more links: no link value, as before. (DR-161/DR-162
    // drop: DR-156's address-link set-aside is reverted; a node holding several links states no link value, as on main.)
    const titleLinks = fieldRole === 'title' && source === titleEl && !matches(source, 'a[href]') ? all(source, 'a[href]') : [];
    const nodeLinks = titleLinks;
    const unspaced = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, '');
    const linksHoldText = titleLinks.length > 0 && unspaced(titleLinks.map(n => n.textContent).join('')) === unspaced(source?.textContent);
    const linkText = nodeLinks.length === 1 && linksHoldText && norm(nodeLinks[0].textContent) && raw.complete && norm(nodeLinks[0].textContent) !== raw.value ? norm(nodeLinks[0].textContent) : null;
    // These are occurrence-owned markup witnesses, never Intl defaults/inherited locale.
    const localeSource = localeOf(source);
    const calendarSource = calendarOf(source);
    const numberingSource = numberingOf(source);
    const ownLocale = attr(localeSource, 'data-locale') || attr(localeSource, 'lang'), calendar = attr(calendarSource, 'data-calendar'), numberingSystem = attr(numberingSource, 'data-numbering-system');
    const regionLang = attr(doc?.documentElement, 'lang');
    const localeWitness = { nodeId: id(source), ownLocale, calendar, numberingSystem,
      documentLocaleCorroboration: regionLang && /^[a-z]{2,3}-[A-Z]{2}(?:-|$)/u.test(regionLang) ? regionLang : null,
      sourceNodeIds: { locale: id(localeSource), calendar: id(calendarSource), numberingSystem: id(numberingSource) },
      available: Boolean(ownLocale && calendar && numberingSystem && localeSource === calendarSource && localeSource === numberingSource), inheritedDefaultUsed: false };
    const memberKey = member ? keyOf(member) : null;
    return { memberKey: memberKey || null, role: fieldRole, rawText: raw.value, ...(linkText ? { linkText } : {}), typedValue: null, unit: null, currency: null, basis: null,
      nodeId: id(source), ownedByMember: Boolean(member && member.contains?.(source)), ownerId: id(member || regionOf(source)),
      entitySectionId: id(regionOf(source)), structuralSource, roleEvidence: evidence, datetime, localeWitness, ownLocale,
      calendar, numberingSystem, dateReadings: [], yearBearing: /(?:^|\D)\d{4}(?:\D|$)/u.test(datetime || raw.value),
      offsetBearing: Boolean(datetime && /(?:Z|[+-]\d\d:\d\d)$/u.test(datetime)), zone: null, complete: raw.complete && Boolean(fieldRole),
      visible: visible(source), box: box(source) };
  };
  const formKept = new Map();
  const formFacts = node => {
    const form = node?.form;
    if (!form) return null;
    // CAPS item 2: one form's facts are read once and shared by its controls, so the wire form states them once.
    if (formKept.has(form)) return formKept.get(form);
    let action = null;
    try { action = new URL(attr(form, 'action') || doc?.location?.href || options.url, doc?.location?.href || options.url).href; }
    catch { loss('form_action'); }
    const elements = Array.from(form.elements || []);
    if (elements.length > need.formControls) need.formControls = elements.length;
    if (elements.length > limits.controls) hit('controls');
    const sensitive = sensitiveControl;
    // CERT8 lane C (DR-122, C1): the search form's own leaves. For each form that holds a text or search input, its
    // hidden inputs and its non-text controls' CURRENT values (a select's, a radio's, a checkbox's), each by the
    // control's name. The core and the address-claims join read them to tell the form's own address leaves.
    const holdsText = elements.some(control => matches(control, 'input[type="search"],input[type="text"],input:not([type]),[role="searchbox"]'));
    const formLeaves = holdsText ? elements.filter(control => !sensitive(control) && attr(control, 'name')).flatMap(control => {
      const kind = tag(control) === 'select' ? 'select' : tag(control) === 'input'
        && ['radio', 'checkbox', 'hidden'].includes(String(attr(control, 'type') || '').toLowerCase()) ? String(attr(control, 'type')).toLowerCase() : null;
      return kind ? [{ name: attr(control, 'name'), value: String(control.value ?? attr(control, 'value') ?? ''), kind, nodeId: id(control) }] : [];
    }) : [];
    const facts = { nodeId: id(form), method: String(attr(form, 'method') || 'get').toLowerCase(), action,
      ownerId: id(regionOf(form)), controls: elements.slice(0, limits.controls).map(control => ({
        nodeId: id(control), name: attr(control, 'name'), type: attr(control, 'type') || tag(control),
        value: sensitive(control) ? null : String(control.value ?? ''),
        defaultValue: sensitive(control) ? null : typeof control.defaultValue === 'string' ? control.defaultValue : null,
        disabled: control.disabled === true, checked: typeof control.checked === 'boolean' ? control.checked : null,
      })), complete: Boolean(action) && elements.length <= limits.controls && !elements.some(sensitive),
      ...(formLeaves.length ? { formLeaves } : {}) };
    formKept.set(form, facts);
    return facts;
  };
  const sourceFacts = node => {
    const text = ownText(node), form = formFacts(node);
    const sensitive = sensitiveControl(node);
    return { nodeId: id(node), tag: tag(node), ownerId: id(regionOf(node)), text: text.value, complete: text.complete && !sensitive,
      type: attr(node, 'type'), name: attr(node, 'name'), defaultValue: !sensitive && typeof node.defaultValue === 'string' ? node.defaultValue : null,
      value: !sensitive && matches(node, 'input,select,textarea') ? String(node.value ?? '') : null, form };
  };
  const entityRegionOf = node => {
    const region = regionOf(node);
    if (!['section','article'].includes(tag(region))) return null;
    const ident = identity(region);
    return ident.identityComplete && ['identifier','place'].includes(ident.keyKind) ? region : null;
  };
  const makeReceipt = (node, evidence = {}) => {
    const el = node?.nodeType === 3 ? node.parentElement : node?.commonAncestorContainer ? (node.commonAncestorContainer.nodeType === 3 ? node.commonAncestorContainer.parentElement : node.commonAncestorContainer) : node;
    if (!el) return { available: false, complete: false, reason: 'missing_measured_node' };
    const member = memberOf(el) || entityRegionOf(el), tuple = member ? identity(member) : null;
    // CERT8 (the director's ruling DR-123 P1): a displayed occurrence whose node is the member's title node, or a
    // descendant of it whose whole text is the measured value, is the title cell's displayed occurrence: the receipt
    // states the title cell (its node, role and text) and `withinTitle: true`, and keeps the measured node it stands on
    // (`occurrenceNodeId`). Any other occurrence (outside every member, or in a member but not within its title node)
    // is stated as before, with `withinTitle: false`. A control is never a title occurrence.
    const titleEl = isMember(member) ? titleNode(member) : null, control = matches(el, 'input,select,textarea');
    const withinTitle = Boolean(titleEl && !control && (titleEl === el || titleEl.contains?.(el))
      && norm(evidence.rawValue ?? el.textContent) === norm(el.textContent));
    const cell = cellInfo(withinTitle ? titleEl : el, member);
    if (matches(el, 'input,select,textarea')) {
      const controlValue = bounded(el.value ?? '');
      const names = labels(el);
      cell.role = attr(el, 'type') === 'search' || role(el) === 'searchbox' ? 'query' : names.map(x => x.text).join(' ') || null;
      cell.rawText = controlValue.value; cell.complete = controlValue.complete && Boolean(cell.role);
      cell.roleEvidence = names;
      if (sensitiveControl(el)) {
        return { available: false, complete: false, reason: 'sensitive_control_not_read' };
      }
    }
    const measured = bounded(evidence.rawValue ?? (node?.commonAncestorContainer ? node.toString() : matches(el, 'input,select,textarea') ? el.value : el.textContent));
    const source = sourceFacts(el);
    return { rawValue: measured.value, role: cell.role, memberIdentityTuple: tuple?.identityTuple || null,
      memberKey: tuple?.key || null, ownerId: cell.ownerId, entitySectionId: cell.entitySectionId,
      recordPredicate: evidence.recordPredicate ?? null, nodeId: cell.nodeId, withinTitle, occurrenceNodeId: id(el),
      strictRevision: evidence.strictRevision ?? options.revisionAtProof ?? options.revisionBefore ?? null,
      inputGeneration: options.inputGeneration ?? null, bindingGeneration: options.bindingGeneration ?? null,
      box: evidence.box ?? cell.box,
      inView: evidence.inView === true, hitTest: evidence.hitTest === true, uncovered: evidence.uncovered === true,
      complete: measured.complete && cell.complete && (!member || tuple.identityComplete) && (measured.value === cell.rawText || (typeof cell.linkText === 'string' && measured.value === cell.linkText)),
      available: true, valueComplete: measured.complete, cellRawValue: cell.rawText, roleEvidence: cell.roleEvidence,
      source, sourceComplete: source.complete && measured.complete && measured.value === (source.value ?? source.text) };
  };
  if (options.mode === 'receipt') return makeReceipt(options.node, options.evidence);
  const summaryPattern = /\b(?:\d+\s+(?:of\s+\d+\s+)?(?:results?|articles?|events?|items?|products?|matches)|showing\s+\d+)\b/iu;
  const forbiddenPattern = /\b(?:no results|showing results for|did you mean|similar|you may also like|including results for)\b/iu;
  // CERT9 lane e: a statement holding a select's options states their texts, displayed or not; see the summary reader.
  const holdsOptions = node => all(node, 'select,option,datalist').length > 0;
  // The statement's own words: its text outside every select, option and datalist (a control's choices are not the
  // statement's words). Read only for a statement that holds options.
  const outsideOptions = node => { const walk = n => n?.nodeType === 3 ? String(n.textContent ?? '') : n?.nodeType === 1
    ? (matches(n, 'select,option,datalist') ? ' ' : Array.from(n.childNodes || []).map(walk).join('')) : ''; return norm(walk(node)); };
  // CERT9 lane e, review fix: a statement holding options is a summary when its own words are one (the count is read
  // from them), or when it quotes a query outside the options (the quoted query is QUERY's refusal channel, kept);
  // one whose summary words live only in a control's options and that quotes nothing is that control's label. Any
  // other statement is judged on its whole text, as before.
  const quotesOutsideOptions = node => { const walk = n => n?.nodeType === 1 && !matches(n, 'select,option,datalist')
    && ((n !== node && matches(n, 'q,mark')) || Array.from(n.childNodes || []).some(walk)); return walk(node); };
  // DR-164 (CERT9 final review): the starts of the ranges of positions a text states ("Showing 4–6 of 6,000 articles",
  // "Results 4 to 6 of 6"), as src/pure/task-summary-count.mjs rangeStart reads them: positions and total may be grouped
  // here (a start is read only to tell whether it is the first; one beyond the safe integers is no first position).
  // DR-166 (item small 1): a range with no "of M" counts too where the text names it as shown results ("Showing 4–6
  // results", "Showing results 4 to 6", "Results 4–6", "4–6 results"), as the pure op reads it; a bare "A–B" does not.
  const position = digits => { const value = Number(digits.replace(/[,.]/gu, '')); return Number.isSafeInteger(value) ? value : Number.MAX_SAFE_INTEGER; };
  const rangeStarts = text => Array.from(norm(text).matchAll(/(?<![\p{L}\p{N},.:/])(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*\s+of\s+\d|\b(?:showing\s+(?:(?:results?|items?)\s+)?|(?:results?|items?)\s+)(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*(?!\p{N})|(?<![\p{L}\p{N},.:/])(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*\s+(?:results?|items?)\b/giu),
    match => position(match[1] ?? match[2] ?? match[3]));
  // DR-166 (item small 2): the N of each single "Showing N of M" (or "Showing N out of M") a text states, as
  // src/pure/task-summary-count.mjs shownCount reads it: the number of results the page says it shows.
  const shownCounts = text => Array.from(norm(text).matchAll(/\bshowing\s+(\d+(?:[,.]\d+)*)\s+(?:out\s+)?of\s+\d/giu), match => position(match[1]));
  // DR-164: a short statement (240 characters at most, as a summary source) whose own words state a range of positions
  // starting after the first ("Results 4–6 of 6,000") is a summary as well: it says its list starts later, and the core
  // refuses by its rangeStart. A range starting at position 1 makes no statement a summary (as on main).
  const laterRange = (node, text) => text.length <= 240 && rangeStarts(text).some(start => start !== 1)
    && (!holdsOptions(node) || rangeStarts(outsideOptions(node)).some(start => start !== 1));
  const summaryLike = (node, text) => (summaryPattern.test(text) && (!holdsOptions(node) || summaryPattern.test(outsideOptions(node)) || quotesOutsideOptions(node)))
    || laterRange(node, text);
  // A form's own submit trigger holds no state: it starts the submission and,
  // unnamed, contributes no successful value. Any name, role or ARIA state, any
  // other button type, or a button outside a form stays an ordinary state source.
  const actionOnly = node => Boolean(node?.form)
    && ((tag(node) === 'button' && ['', 'submit'].includes(String(attr(node, 'type') || '').toLowerCase()))
      || (tag(node) === 'input' && ['submit', 'image'].includes(String(attr(node, 'type') || '').toLowerCase())))
    && attr(node, 'name') === null && role(node) === null
    && !['aria-pressed', 'aria-checked', 'aria-selected', 'aria-expanded', 'aria-current', 'formaction', 'formmethod'].some(name => attr(node, name) !== null);
  if (options.mode === 'sources') {
    // Candidate constraint sources for value-bearing display receipts, selected by
    // structure only inside the measurement that is already running. The host
    // decides which of them, if any, a bound task requires; none is a verdict.
    const found = [], seen = new Set(), cap = Math.min(64, limits.cells);
    const add = (node, kind) => {
      if (!node || seen.has(node)) return;
      need.sources += 1;
      if (found.length >= cap) { hit('sources'); return; }
      seen.add(node); found.push({ node, kind });
    };
    const scope = doc?.body || doc?.documentElement;
    for (const node of all(scope, 'input[type="search"],[role="searchbox"]')) add(node, 'search');
    for (const node of all(scope, 'input[type="date"],input[type="datetime-local"],input[type="number"],input[type="range"]')) add(node, 'field');
    for (const node of all(scope, 'h1')) add(node, 'heading');
    for (const node of all(scope, '[aria-current]')) add(node, 'nav');
    let scanned = 0;
    for (const node of all(scope, 'p,output,legend,caption,h2,h3,h4,h5,h6,[role="status"]')) {
      if (++scanned > 4000 || !check()) { hit('sources'); break; }
      if (memberOf(node)) continue;
      const text = norm(node.textContent || '');
      if (text.length > 0 && text.length <= 240 && (summaryLike(node, text) || forbiddenPattern.test(text))) add(node, 'summary');
    }
    let sections = 0;
    for (const region of all(scope, 'section,article')) {
      // CERT r4: 80 (measured need 10 / 49 / 72; was 64). The candidates kept (64) and the statements scanned (4,000) stand: need 2 / 8 / 10 and 52 / 385 / 468.
      if (++sections > 80 || !check()) { hit('sources'); break; }
      const headings = children(region).filter(n => matches(n, 'h1,h2,h3,h4,h5,h6'));
      if (!headings.length) continue;
      for (const node of headings) add(node, 'entity');
      for (const node of all(region, 'address,dd,[itemprop],a[href^="tel:"]')) if (!memberOf(node) && regionOf(node) === region) add(node, 'entity');
    }
    return { nodes: found, complete: !capsHit.length, capsHit, counts: { found: need.sources, scanned, sections } };
  }
  const memberSelector = 'li,article,tr,[role="listitem"],[role="row"],[role="option"],[role="article"]', headerSelector = 'th,[role="columnheader"]';
  // The whole-document read assigns every member to its list in one pass (memberIndex, below); a question
  // about one list outside that read (the keys of a measured list) reads that list's own subtree.
  let memberIndex = null;
  const memberNodes = list => memberIndex?.has(list) ? memberIndex.get(list)
    : all(list, memberSelector).filter(n => listOf(n) === list && !all(n, headerSelector).length && !outerOf(n));
  // CORE-4 (the director's stability ruling, 11 Oct 2026): a digest of the list's whole subtree (each element's tag,
  // attributes and own text, in document order), so two reads can tell whether anything in it changed between them.
  // Null when the subtree is larger than the read allows (no digest: no stability witness).
  const subtreeDigest = list => {
    let h1 = 0x811c9dc5, h2 = 0x9747b28c, count = 0;
    const mix = token => { for (let i = 0; i < token.length; i++) { const c = token.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 16777619) >>> 0; h2 = Math.imul(h2 ^ c, 0x5bd1e995) >>> 0; h2 = (h2 ^ (h2 >>> 15)) >>> 0; } };
    for (const el of [list, ...all(list, '*')]) {
      if (++count > 20000 || !check()) return null;
      mix(`<${tag(el)}`);
      for (const a of Array.from(el.attributes || []).map(a => `${a.name}=${a.value}`).sort()) mix(` ${a}`);
      for (let c = el.firstChild; c; c = c.nextSibling) if (c.nodeType === 3) mix(`|${c.nodeValue}`);
      mix('>');
    }
    return `${h1.toString(16)}.${h2.toString(16)}.${count}`;
  };
  const listKeys = list => {
    const nodes = list === options.listNode && Array.isArray(options.memberNodes) ? options.memberNodes : memberNodes(list), capped = nodes.length > limits.members;
    if (nodes.length > need.members) need.members = nodes.length;
    if (capped) hit('members');
    const sequence = [];
    for (const n of nodes.slice(0, limits.members)) { if (!check()) break; sequence.push(identity(n)); }
    const kinds = new Set(sequence.map(x => x.keyKind));
    // CORE-3: members of one list named by different tiers refuse the list.
    const complete = !capped && sequence.length === nodes.length && sequence.every(x => x.identityComplete) && new Set(sequence.map(x => x.key)).size === sequence.length
      && new Set(sequence.map(x => x.titleTier ?? null)).size <= 1;
    const boxes = nodes.slice(0, sequence.length).map(box);
    return { listId: id(list), listSig: id(list), keyKind: kinds.size === 1 ? [...kinds][0] : 'mixed', extent: sequence.length,
      sequence, complete, positionFactsComplete: complete && boxes.every(Boolean), geometryKey: JSON.stringify(boxes), subtreeDigest: subtreeDigest(list) };
  };
  // CERT8 (the director's ruling DR-123 P1): the list members' title nodes whose whole text is one of the given values.
  // The answer walk takes only elements that hold text of their own; a title node whose text stands in its children
  // (a link and a version beside it, two links) is the value's displayed occurrence when its whole text is the value.
  if (options.mode === 'titles') {
    const values = new Set((Array.isArray(options.values) ? options.values : []).filter(value => typeof value === 'string' && value.length > 0));
    const nodes = [];
    let scanned = 0, complete = true;
    if (values.size) for (const member of all(doc?.body || doc?.documentElement, memberSelector)) {
      if (++scanned > limits.lists * limits.members || !check()) { complete = false; break; }
      if (outerOf(member)) continue;
      const node = titleNode(member);
      if (!node || nodes.some(row => row.node === node)) continue;
      const value = norm(node.textContent || '');
      if (values.has(value)) nodes.push({ node, value });
    }
    return { nodes, complete, capsHit: capsHit.slice() };
  }
  if (options.mode === 'keys') {
    let lists = Array.isArray(options.listNodes) ? options.listNodes : options.listNode ? [options.listNode] : [];
    if (!lists.length) lists = (options.measuredNodes || []).map(x => listOf(memberOf(x.node || x))).filter(Boolean);
    const unique = [...new Set(lists)];
    const reads = unique.slice(0, limits.lists).map(listKeys);
    if (!reads.length) {
      const entities = [...new Set((options.measuredNodes || []).map(item => entityRegionOf(item.node || item)).filter(Boolean))];
      for (const entity of entities.slice(0, limits.lists)) {
        const tuple = identity(entity), geometry = box(entity);
        reads.push({ listId:id(entity), listSig:id(entity), keyKind:tuple.keyKind,
          extent:{kind:'entity',count:1}, sequence:[tuple], complete:tuple.identityComplete && Boolean(geometry),
          positionFactsComplete:Boolean(geometry), geometryKey:JSON.stringify([geometry]) });
      }
      if (entities.length > limits.lists) hit('lists');
    }
    const complete = unique.length <= limits.lists && !capsHit.length && !losses.length && reads.every(r => r.complete);
    return { reads, complete, availability: { available: reads.length > 0, complete, truncated: capsHit.length > 0, capsHit, parserLosses: losses } };
  }
  const P = { schema: 'apc-task-proof-projection.v1', pageId: options.pageId ?? null, documentId: options.documentId ?? null,
    documentGeneration: options.documentGeneration ?? null, inputGeneration: options.inputGeneration ?? null,
    revisionBefore: options.revisionBefore ?? null, revisionAfter: options.revisionAfter ?? null, revisionAtProof: options.revisionAtProof ?? null,
    read: options.read ?? null, coverage: {}, lists: [], regions: [], summary: [], heading: [], title: doc?.title || '', currentNav: [],
    controls: [], fields: [], records: [], chips: [], scopes: [], shadowHosts: [], frames: [], entity: null, cells: [], answerOccurrences: [],
    presentation: { frameReceipts: [], complete: false }, current: options.current ?? null, availability: {}, location: { href: doc?.location?.href || options.url || '' } };
  const nodes = [], openRoots = [], regionNodes = [], sensitiveNodes = [];
  // Element-tree fence for the gated finish's later native root read: the same
  // canonical element order (document and open shadow trees; no closed, UA,
  // template or frame contents) is recomputed from the pierced graph. Closed
  // roots cannot be detached, so equal trees mean none was removed between.
  let structureA = 0x811c9dc5, structureB = 0x9747b28c, structureElements = 0;
  const structureToken = token => {
    for (let i = 0; i < token.length; i++) {
      const c = token.charCodeAt(i);
      structureA = Math.imul(structureA ^ c, 16777619) >>> 0;
      structureB = Math.imul(structureB ^ c, 0x5bd1e995) >>> 0; structureB = (structureB ^ (structureB >>> 15)) >>> 0;
    }
  };
  const walk = (root, depth = 0) => {
    if (!check()) return;
    if (depth > need.depth) need.depth = depth;
    if (depth > limits.depth) { hit('depth'); return; }
    for (const node of children(root)) {
      if (!check()) return;
      if (nodes.length >= limits.nodes) { hit('nodes'); return; }
      nodes.push(node);
      structureElements++; structureToken(`<${String(node.localName || '')}|`);
      if (node.shadowRoot) {
        need.roots += 1;
        if (openRoots.length >= limits.roots) hit('roots');
        else { openRoots.push(node.shadowRoot); P.shadowHosts.push({ nodeId: id(node), rootType: 'open', read: true });
          structureToken('#s|'); walk(node.shadowRoot, depth + 1); structureToken('/s|'); }
      }
      if (['iframe','frame'].includes(tag(node))) {
        need.frames += 1;
        if (P.frames.length >= limits.frames) hit('frames');
        else {
          // Child frames require their own current document binding. No implicit
          // same-origin scan can establish it inside a parent measurement.
          // Facts only, for the judge: whether the element is rendered at all
          // (it is not when it has no layout box, or its computed visibility is
          // hidden or collapse; nothing about size, position or covering), and
          // below, which projection entities contain it.
          let boxless = null; try { boxless = typeof node.getClientRects === 'function' ? node.getClientRects().length === 0 : null; } catch { boxless = null; }
          const visibility = style(node).visibility;
          const notRendered = boxless === true ? 'no-box' : visibility === 'hidden' || visibility === 'collapse' ? 'hidden' : null;
          P.frames.push({ nodeId: id(node), src: attr(node, 'src'), title: attr(node, 'title'), read: false, relevant: 'unknown',
            rendered: notRendered === null, ...(notRendered ? { notRendered } : {}), within: [] });
          opaque.push(notRendered ? { kind: 'frame-not-rendered', nodeId: id(node), reason: notRendered }
            : { kind: 'frame', nodeId: id(node), reason: 'no_same_measurement_frame_binding' });
        }
      }
      walk(node, depth + 1);
      structureToken('>|');
    }
  };
  if (doc) walk(doc); else loss('document_unavailable');
  // Where the read's time goes (private metrics): the element walk, the per-element facts, the lists, the rest.
  const phase = { walkMs: now() - started, elementsMs: null, listsMs: null };
  const nodeSet = new Set(nodes);
  for (const node of nodes) {
    if (matches(node, 'body,main,header,footer,nav,aside,section,dialog,[role="region"],[role="main"],[role="dialog"],[role="banner"],[role="contentinfo"]')) regionNodes.push(node);
  }
  if (doc?.body && !regionNodes.includes(doc.body)) regionNodes.unshift(doc.body);
  need.regions = regionNodes.length;
  if (regionNodes.length > limits.regions) hit('regions');
  P.regions = regionNodes.slice(0, limits.regions).map(n => ({ id: id(n), kind: tag(n), role: role(n), labels: labels(n), visible: visible(n),
    inMain: Boolean(ancestor(n, x => matches(x, 'main,[role="main"]'))) }));
  // CERT r5: the list phase is one pass over the document. Members are assigned to their lists here, by
  // reading the subtree of each OUTERMOST list once (a nested list's subtree lies inside it): every member
  // candidate asks for its nearest list once, and a candidate that holds a header cell is no member.
  const listNodes = nodes.filter(isList);
  memberIndex = new Map(listNodes.map(list => [list, []]));
  const headed = new Set(), outermost = new Map();
  for (const list of listNodes) {
    const root = list.getRootNode?.() ?? null, outer = outermost.get(root);
    if (outer && outer.contains?.(list)) continue;
    outermost.set(root, list);
    for (const cell of all(list, headerSelector)) for (let n = cell.parentElement; n && n !== list && !headed.has(n); n = n.parentElement) headed.add(n);
    for (const n of all(list, memberSelector)) { const owner = listOf(n); if (!headed.has(n) && !outerOf(n)) memberIndex.get(owner)?.push(n); }
  }
  let lists = listNodes.filter(n => memberNodes(n).length > 0);
  const listed = new Set(lists);
  // Semantic articles in a plain container are result candidates as well.
  for (const node of nodes) if (tag(node) === 'article' && !nearestList(parent(node))) {
    const owner = parent(node); if (owner && !listed.has(owner)) { listed.add(owner); lists.push(owner); }
  }
  need.lists = lists.length;
  if (lists.length > limits.lists) hit('lists');
  lists = lists.slice(0, limits.lists);
  // Page-number ul/li markup inside navigation is chrome, not a competing
  // result collection. Preserve it in raw lists, but never use it to bind or
  // veto a collection pager. A titled member still counts as a candidate.
  const collectionLists = lists.filter(list => !ancestor(parent(list), n => matches(n, 'nav,[role="navigation"]'))
    || memberNodes(list).some(member => titleNode(member)));
  const markerPattern = /(?:^|[^\p{L}\p{N}])(?:ad|ads|sponsored|promoted|partner|featured|pinned|advertisement|anzeige|publicité|patrocinado)(?:$|[^\p{L}\p{N}])/iu;
  const scopePattern = /\b(?:today|this week|this month|near|in category|page\s+\d+\s+of\s+\d+|january|february|march|april|may|june|july|august|september|october|november|december)\b|\b\d{4}-\d{2}-\d{2}\b/iu;
  const categoricalScope = value => norm(value).match(/^(category|categories|edition|region|store)\s*:\s*(.*)$/iu);
  const markerFacts = (node, withText = true) => {
    const values = withText ? [{ source: 'text', value: ownText(node).value }] : [];
    for (const a of Array.from(node?.attributes || [])) if (['aria-label','alt','title','class','id'].includes(a.name) || a.name.startsWith('data-')) values.push({ source: a.name, value: a.value });
    return values.filter(x => markerPattern.test(x.value)).map(x => ({ ...x, nodeId: id(node) }));
  };
  // CORE-4 (the director's ruling on FIRST/ROW). What an element INSIDE a member states by structure: an attribute
  // (role, aria-label, title, class, id, data-*) that names an advertisement or a sponsorship, or an empty ins element
  // (an ad slot). The words are the core's own promoted tokens that mean paid placement only (not featured, pinned or
  // partner, which inner class names use for ordinary layout). Stated as markers of the member; nothing else reads them.
  const adPattern = /(?:^|[^\p{L}\p{N}])(?:ad|ads|advertisement|sponsored|promoted)(?:$|[^\p{L}\p{N}])/iu;
  const adMarks = member => {
    const rows = [];
    const body = bodyOf(member);
    for (const n of all(member, '*')) {
      if (rows.length >= 8 || !check()) break;
      if (memberOf(n) !== member || n === body) continue;
      if (tag(n) === 'ins' && !norm(n.textContent || '')) { rows.push({ source: 'ins', value: 'ad', nodeId: id(n) }); continue; }
      for (const a of Array.from(n.attributes || [])) if ((['role','aria-label','title','class','id'].includes(a.name) || a.name.startsWith('data-')) && adPattern.test(a.value)) {
        rows.push({ source: `inner:${a.name}`, value: a.value, nodeId: id(n) }); break; }
    }
    return rows;
  };
  // What one ancestor adds to its members' owner path, and which of its attributes carry a marker, are read
  // once per ancestor; every member gets rows of its own (no row object is shared between members).
  const pathKept = new Map(), markKept = new Map();
  const pathLabels = n => {
    let rows = pathKept.get(n);
    if (!rows) {
      rows = [...labels(n)];
      const before = n.previousElementSibling;
      if (before && matches(before, 'h1,h2,h3,h4,h5,h6,legend,caption')) rows.push({ source: 'preceding-group-heading', nodeId: id(before), text: ownText(before).value });
      for (const child of children(n)) if (matches(child, 'legend,caption')) rows.push({ source: tag(child), nodeId: id(child), text: ownText(child).value });
      pathKept.set(n, rows);
    }
    return rows.map(row => ({ ...row }));
  };
  // A group's text is no marker of its member. For an element of this read the text was already read with
  // every other element's (its length and its cap are stated); only an element outside the read is read here.
  const groupMarkers = group => {
    let rows = markKept.get(group);
    if (!rows) { rows = markerFacts(group, !nodeSet.has(group)).filter(x => x.source !== 'text'); markKept.set(group, rows); }
    return rows.map(row => ({ ...row }));
  };
  const ownerLabels = (member, list) => {
    const result = [];
    for (let n = parent(member), depth = 0; n; n = parent(n), depth++) {
      if (depth > limits.depth) { hit('depth'); break; }
      result.push(...pathLabels(n));
      if (n === regionOf(list)) break;
    }
    return result;
  };
  const template = member => {
    const structural = n => !['img','picture','source','span','p','time'].includes(tag(n));
    return JSON.stringify([tag(member), children(member).filter(structural).map(n => [tag(n), children(n).filter(structural).map(tag)]), Boolean(titleNode(member))]);
  };
  // CORE-4 (ruling DR-81). The facts by which the proof core selects the results population among a page's lists
  // (rule R), stated per list: the one tier that names EVERY member's title (`none` when a member has no title node
  // or members are named by different tiers), whether a main element is an ancestor, whether page chrome is (nav,
  // header, footer, aside, dialog, menu, menubar, toolbar or tablist, by element or role), whether the list stands
  // inside another list's member, and how many members it owns. Facts only: the core derives the selection.
  const POPULATION_CHROME = 'nav,header,footer,aside,dialog,[role="navigation"],[role="banner"],[role="contentinfo"],[role="complementary"],[role="dialog"],[role="menu"],[role="menubar"],[role="toolbar"],[role="tablist"]';
  const mainOf = nearest(n => matches(n, 'main,[role="main"]')), chromeOf = nearest(n => matches(n, POPULATION_CHROME));
  // CERT8 (DR-131): beside rule R's facts, each list read member by member states whether ANY member is titled (by
  // any tier): with its member count, the statement by which the core consumes a list rule R excludes.
  const membersTitled = new Map();
  const populationFacts = (list, owned) => {
    const tiers = new Set(owned.map(member => { const fact = titleFact(member); return fact.node && norm(fact.node.textContent) ? fact.tier : null; }));
    membersTitled.set(list, [...tiers].some(tier => tier !== null));
    return { titleTier: owned.length > 0 && tiers.size === 1 && !tiers.has(null) ? [...tiers][0] : 'none',
      main: Boolean(mainOf(parent(list))), chrome: Boolean(chromeOf(parent(list))), nested: Boolean(memberOf(parent(list))), members: owned.length };
  };
  // CORE-4 (the director's ruling B): whether a control is in its document-load state, from its own structural
  // defaults: a checkbox or radio's checked against defaultChecked; a select's options' selected against
  // defaultSelected (with no option marked, the load state is the first enabled option for a single select and none
  // for a multiple one); an input or textarea's value against defaultValue; a button holds no state. `unknown` for a
  // control without native defaults (an ARIA widget) or one whose value is not read (a sensitive control).
  const loadStateOf = (node, sensitive) => {
    if (sensitive) return 'unknown';
    const kind = tag(node), type = String(attr(node, 'type') || '').toLowerCase();
    if (kind === 'button') return 'default';
    if (kind === 'input' && ['checkbox', 'radio'].includes(type)) return typeof node.checked === 'boolean' && typeof node.defaultChecked === 'boolean' ? (node.checked === node.defaultChecked ? 'default' : 'changed') : 'unknown';
    if (kind === 'select') {
      const options = Array.from(node.options || []);
      if (!options.every(o => typeof o.selected === 'boolean' && typeof o.defaultSelected === 'boolean')) return 'unknown';
      const marked = options.filter(o => o.defaultSelected);
      if (marked.length || node.multiple) return options.every(o => o.selected === o.defaultSelected) ? 'default' : 'changed';
      const first = options.findIndex(o => !o.disabled);
      return options.every((o, i) => o.selected === (i === first)) ? 'default' : 'changed';
    }
    if (['input', 'textarea'].includes(kind)) return typeof node.value === 'string' && typeof node.defaultValue === 'string' ? (node.value === node.defaultValue ? 'default' : 'changed') : 'unknown';
    return 'unknown';
  };
  // CERT8 lane C (DR-122, C3): the select's DOM-stated default selection (the one marked option, else the first
  // enabled option), an empty record where the DOM states no such default.
  const selectDefault = node => {
    const options = Array.from(node.options || []);
    if (!options.length || !options.every(o => typeof o.defaultSelected === 'boolean')) return {};
    const marked = options.filter(o => o.defaultSelected);
    if (marked.length > 1) return {};
    const first = marked.length === 1 ? marked[0] : options.find(o => !o.disabled) ?? null;
    return first && typeof first.value === 'string' ? { defaultSelected: String(first.value) } : {};
  };
  for (const node of nodes) {
    if (!check()) break;
    const text = ownText(node), shown = visible(node);
    if (matches(node, 'h1,h2,h3,h4,h5,h6')) P.heading.push({ nodeId: id(node), text: text.value, ownerId: id(regionOf(node)), visible: shown, complete: text.complete, source: sourceFacts(node) });
    if (attr(node, 'aria-current')) {
      let target = null;
      try { target = attr(node, 'href') === null ? null : new URL(attr(node, 'href'), doc?.location?.href || options.url).href; } catch { target = null; }
      P.currentNav.push({ nodeId: id(node), text: text.value, state: attr(node, 'aria-current'), href: attr(node, 'href'), ownerId: id(regionOf(node)),
        target, complete: text.complete, visible: shown, source: sourceFacts(node),
        inPager: Boolean(ancestor(node, n => matches(n, 'nav,[role="navigation"]')
          && /(?:pag(?:e|es|ination)|results?)/iu.test(labels(n).map(x => x.text).join(' ')))) });
    }
    const directText = norm(Array.from(node.childNodes || []).filter(n => n.nodeType === 3).map(n => n.textContent).join(' ') || node.own || '');
    const statement = shown && (matches(node, 'h1,h2,h3,h4,h5,h6,p,legend,caption,[role="status"],[role="heading"]') || (matches(node,'div,section,body') && directText)) && !memberOf(node);
    const categorical = statement ? categoricalScope(text.value) : null;
    const scopeLabel = shown ? attr(node, 'aria-label') || '' : '';
    const categoricalLabel = categoricalScope(scopeLabel);
    if ((statement && (scopePattern.test(text.value) || categorical || attr(node, 'data-scope') !== null)) || (shown && (scopePattern.test(scopeLabel) || categoricalLabel))) {
      const category = categorical || categoricalLabel;
      const scopeText = statement && (scopePattern.test(text.value) || categorical || attr(node, 'data-scope') !== null) ? text : bounded(scopeLabel);
      if (category && !category[2]) loss('unresolved_categorical_scope');
      P.scopes.push({ id: id(node), nodeId: id(node), text: scopeText.value, ownerId: id(regionOf(node)),
        complete: scopeText.complete && (!category || Boolean(category[2])), source: 'visible-scope-statement',
        ...(category ? { restrictionKind: category[1].toLowerCase(), rawValue: category[2], ownership: 'enclosing-region' } : {}) });
    }
    // CERT9 lane e: a statement's text content holds every option's text of a select inside it, displayed or not (a
    // "25 50 100 200 results per page" chooser reads as a count). Its count is read from its own words outside the
    // options; where those words state no summary and it quotes no query, it is the control's label and states no
    // summary. A summary quoting a query, or a fallback or substitution notice, is stated whatever it holds.
    if (statement && (summaryLike(node, text.value) || forbiddenPattern.test(text.value))) {
      // CERT9 lane e: a count phrase may state the shown range before the total ("Showing 1–50 of 245 results").
      // A range without its total states no count (the range is what is shown, not how many there are).
      // DR-164 (CERT9 final review): its numbers are plain digits; a number grouped in thousands ("6,000", "35,464",
      // "6.280") states no count, as on main.
      const countText = holdsOptions(node) ? outsideOptions(node) : text.value;
      const countPhrase = countText.match(/^(?:showing\s+)?(\d+)(?:\s*[\u2013\u2014-]\s*(\d+))?(?:\s+of\s+(\d+))?\s+(results?|articles?|events?|items?|products?|matches)(?:\s|$)/iu);
      const numbers = countPhrase && !(countPhrase[2] && !countPhrase[3]) ? [countPhrase[1], countPhrase[2], countPhrase[3]].filter(Boolean).map(Number) : [];
      // DR-164: a range of positions the summary states ("Showing 4–6 of 6,000 articles", "Results 4 to 6 of 6") names
      // where its list starts: rangeStart is 1 where every such range starts at the first position, else the first
      // other start (rangeStarts above). A single "N of M" states no start. Stated only where a range is read.
      const starts = rangeStarts(countText);
      // DR-166 (item small 2): the number of results a single "Showing N of M" says the page shows (the smallest where
      // it says so more than once). Stated only where it is read; the core compares it with the answers given.
      const shown = shownCounts(countText);
      const noun = countPhrase ? ({ results:'result',articles:'article',events:'event',items:'item',products:'product',matches:'match' }[countPhrase[4].toLowerCase()] || countPhrase[4].toLowerCase()) : null;
      const quoted = all(node, 'q,mark').map(n => ownText(n).value);
      // CERT9 lane b (DR-157): a count is a whole number in plain digits (lane e's phrase above; DR-164), and where no
      // single q or mark quotes the query, the words the summary names after "for" ("results for X") are
      // its quoted query, as src/pure/task-summary-count.mjs readStatement names them (the core reads the text with it).
      const forWords = (() => {
        const match = /\bfor:?\s+(.+)$/iu.exec(text.value);
        if (!match) return null;
        let words = match[1].replace(/\.+$/u, '').trim();
        const pair = /^(["'\u201c\u2018\u00ab\u201e])(.+)(["'\u201d\u2019\u00bb\u201c])$/u.exec(words);
        if (pair) words = pair[2].trim();
        return words.length ? words : null;
      })();
      P.summary.push({ id: id(node), nodeId: id(node), ownerId: id(regionOf(node)), text: text.value, count: numbers.length && numbers.every(Number.isSafeInteger) ? numbers.at(-1) : null,
        counts: numbers, noun, quotedQuery: quoted.length === 1 ? quoted[0] : forWords, quotedQueries: quoted,
        fallbackSignals: forbiddenPattern.test(text.value) ? [text.value] : [], complete: text.complete, visible: true, source: sourceFacts(node),
        ...(starts.length ? { rangeStart: starts.find(start => start !== 1) ?? 1 } : {}), ...(shown.length ? { shownCount: Math.min(...shown) } : {}) });
    }
    if (matches(node, 'input,select,textarea,button,[role="checkbox"],[role="radio"],[role="switch"],[role="combobox"],[role="slider"],[role="tab"]')) {
      need.controls += 1;
      if (P.controls.length >= limits.controls) { hit('controls'); continue; }
      const named = labels(node), label = named.map(x => x.text).join(' '), group = ancestor(parent(node), n => matches(n, 'fieldset,[role="group"],[role="radiogroup"]'));
      const opts = all(node, 'option').map(o => ({ nodeId: id(o), label: ownText(o).value, value: String(o.value ?? attr(o,'value') ?? o.textContent ?? ''), selected: o.selected === true, disabled: o.disabled === true }));
      const polarity = /^(?:include)\b/iu.test(label) ? 'include' : /^(?:exclude)\b/iu.test(label) ? 'exclude' : /^(?:only)\b/iu.test(label) ? 'only' : 'unknown';
      const sensitive = sensitiveControl(node);
      const value = sensitive ? { value: null, complete: false } : bounded(node.value ?? attr(node, 'value') ?? '');
      if (sensitive) sensitiveNodes.push(node);
      const control = { id: id(node), ownerId: id(node.form || regionOf(node)), populationScope: 'unknown', label, labels: named,
        groupLabel: group ? [...labels(group), ...children(group).filter(n => tag(n) === 'legend').map(n => ({ text: ownText(n).value }))].map(x => x.text).join(' ') : null,
        name: attr(node, 'name'), type: attr(node, 'type') || tag(node), nodeId: id(node), entitySectionId: id(regionOf(node)),
        defaultValue: !sensitive && typeof node.defaultValue === 'string' ? node.defaultValue : null, form: formFacts(node), source: sourceFacts(node), stateFrom: ['input','select','textarea','button'].includes(tag(node)) ? 'native' : 'aria',
        native: { value: value.value, checked: typeof node.checked === 'boolean' ? node.checked : null, selected: typeof node.selected === 'boolean' ? node.selected : null },
        aria: { checked: attr(node, 'aria-checked'), selected: attr(node, 'aria-selected'), pressed: attr(node, 'aria-pressed'), value: attr(node, 'aria-valuenow'), valueText: attr(node, 'aria-valuetext') },
        disabled: node.disabled === true || attr(node, 'aria-disabled') === 'true', indeterminate: node.indeterminate === true,
        selectedOptions: opts.filter(o => o.selected), optionUniverse: opts, optionUniverseComplete: tag(node) === 'select', polarity,
        staged: null, awaitingGo: null, committed: null, predicate: null, records: [], duplicatesAgree: null, visible: shown,
        hidden: attr(node, 'type') === 'hidden' || !shown, complete: value.complete && named.every(x => x.complete !== false),
        ...(actionOnly(node) ? { actionOnly: true } : {}), loadState: loadStateOf(node, sensitive),
        // CERT8 lane C (DR-122, C3): the DOM's own default for a choice control, as the DOM states it. A select's
        // default selection is the one option marked defaultSelected (with none marked, the first enabled option);
        // a checkbox or radio's is defaultChecked. Stated only where the DOM exposes the native defaults.
        ...(tag(node) === 'select' ? selectDefault(node) : {}),
        ...(tag(node) === 'input' && ['checkbox', 'radio'].includes(String(attr(node, 'type') || '').toLowerCase()) && typeof node.defaultChecked === 'boolean' ? { defaultChecked: node.defaultChecked } : {}) };
      P.controls.push(control);
      if (['date','datetime-local','number','range','search'].includes(control.type)) P.fields.push({ ...control, role: label || null, roleEvidence: named });
    }
    // CORE-4 (the director's ruling D): a chip is an applied-filter control the page offers to remove: a pressed toggle
    // or a selected option. A status or output region (a live announcement, a progress indicator) is no control. Stated
    // with its node identity as every closure source.
    if (shown && matches(node, '[aria-pressed="true"],[aria-selected="true"]')) P.chips.push({ id: id(node), nodeId: id(node), text: text.value, ownerId: id(regionOf(node)), complete: text.complete, kind: 'unclassified-record' });
  }
  phase.elementsMs = now() - started - phase.walkMs;
  // CAPS item 1. A sensitive control's value is never read. The read is incomplete only for the region that holds it
  // (its form, else its nearest region element) when that region holds no list, list member, search control or
  // measured answer, and no list around it holds a measured answer: every fact read inside the region is then stated
  // incomplete (below, before the records), every list around it is not read whole, and P.unread names the region.
  // Otherwise (no form and no region element, or any of those) the whole document read is incomplete, as before.
  const within = (node, container) => { for (let n = node, depth = 0; n; n = parent(n), depth++) { if (n === container) return true; if (depth > limits.depth) return true; } return false; };
  const unreadRegions = new Set(), unreadLists = new Set(), formOf = nearest(n => tag(n) === 'form');
  const answerIn = container => (options.measuredNodes || []).some(item => { const n = item?.node || item; const el = n?.nodeType === 3 ? n.parentElement : n; return el && within(el, container); });
  for (const node of sensitiveNodes) {
    const region = formOf(node) || nearestRegion(node), around = region ? [...new Set([...listNodes, ...lists])].filter(list => within(region, list)) : [];
    const apart = Boolean(region) && ![...listNodes, ...lists].some(list => list !== region && within(list, region))
      && !nodes.some(n => matches(n, 'input[type="search"],[role="searchbox"]') && within(n, region))
      && !answerIn(region) && !around.some(answerIn);
    if (apart) { unreadRegions.add(region); for (const list of around) unreadLists.add(list); } else { loss('unread_sensitive_control'); unreadRegions.clear(); unreadLists.clear(); break; }
  }
  // CERT r5: what the lists of a document share is read once, each in one pass over the elements already
  // walked, when the first list asks; each list then takes its own part. No list reads the document again.
  // (Every element of this read has been asked for its text and whether it is shown by the loop above, so
  // asking again here states nothing new: the passes only sort what is known.)
  const once = make => { let made = false, value; return () => { if (!made) { value = make(); made = true; } return value; }; };
  const put = (map, key, value) => { const kept = map.get(key); if (kept) kept.push(value); else map.set(key, [value]); };
  const regionSet = new Set(regionNodes);
  // How many candidate lists each region holds.
  const listsIn = once(() => { const counts = new Map(); for (const n of lists) { const r = regionOf(n); counts.set(r, (counts.get(r) || 0) + 1); } return counts; });
  // The navigation elements: which carry a pager's label, which name a list in aria-controls, and how many
  // collection lists each element holds (itself included), for a pager's enclosing region.
  const pagerIndex = once(() => {
    const navs = nodes.filter(n => matches(n, 'nav,[role="navigation"]')), at = new Map(navs.map((n, i) => [n, i]));
    const labelled = navs.filter(n => /(?:pag(?:e|es|ination)|results?)/iu.test(labels(n).map(x => x.text).join(' ')));
    const naming = new Map(), holds = new Map();
    for (const n of navs) for (const token of new Set((attr(n,'aria-controls') || '').split(/\s+/u))) if (token) put(naming, token, n);
    for (const candidate of collectionLists) for (let n = candidate; n; n = n.parentElement) {
      const held = holds.get(n);
      if (held) held.count += 1; else holds.set(n, { count: 1, first: candidate });
    }
    return { at, labelled, naming, holds, facts: new Map() };
  });
  // What a pager states whatever list asks: its aria-controls, its enclosing collection region and that
  // region's one collection list (null when it holds several), its current page marks.
  const pagerFacts = n => {
    const index = pagerIndex();
    let facts = index.facts.get(n);
    if (!facts) {
      const enclosing = ancestor(parent(n), owner => regionSet.has(owner) && index.holds.has(owner));
      const held = enclosing ? index.holds.get(enclosing) : null;
      facts = { controls: (attr(n,'aria-controls') || '').split(/\s+/u), enclosing, only: held && held.count === 1 ? held.first : null, current: null };
      index.facts.set(n, facts);
    }
    return facts;
  };
  const pagerCurrent = (n, facts) => {
    if (!facts.current) facts.current = all(n, '[aria-current="page"],[aria-selected="true"],option:checked').map(x => ({ nodeId: id(x), text: ownText(x).value, number: /^\d+$/u.test(ownText(x).value) ? Number(ownText(x).value) : null, state: attr(x,'aria-current') || attr(x,'aria-selected') || (x.selected === true ? 'selected' : null) }));
    return facts.current.map(row => ({ ...row }));
  };
  // The summaries and scope statements, by the region that owns them.
  const stated = once(() => { const summaries = new Map(), scopes = new Map(); for (const x of P.summary) put(summaries, x.ownerId, x); for (const x of P.scopes) put(scopes, x.ownerId, x); return { summaries, scopes }; });
  const earlierKept = new Map();
  const loadsEarlier = region => { if (!earlierKept.has(region)) earlierKept.set(region, /\bload (?:previous|newer)\b/iu.test(ownText(region).value)); return earlierKept.get(region); };
  // End markers, continuation controls and lead blocks, by region (continuation controls also by each
  // navigation element they stand in), in document order; `at` is an element's place in the walk and `end`
  // the last place of its subtree, so that "before the list and not around it" is two comparisons.
  const continuation = once(() => {
    const navs = pagerIndex().at, at = new Map(nodes.map((n, i) => [n, i])), end = nodes.map((_n, i) => i);
    for (let i = nodes.length - 1; i > 0; i--) { const above = at.get(parent(nodes[i])); if (above !== undefined && end[above] < end[i]) end[above] = end[i]; }
    const holding = selector => { const holders = new Set();
      for (const root of [doc, ...openRoots]) for (const found of all(root, selector)) for (let n = found.parentElement; n && !holders.has(n); n = n.parentElement) holders.add(n);
      return holders; };
    const linked = holding('a[href]'), titled = holding('h1,h2,h3,h4,h5,h6');
    const ends = new Map(), next = { region: new Map(), nav: new Map() }, more = { region: new Map(), nav: new Map() }, leads = new Map();
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (matches(n,'p,[role="status"]') && visible(n)) { const text = ownText(n).value; if (/^(?:end of results|no more results|all results shown)$/iu.test(text)) put(ends, regionOf(n), { node: n, text }); }
      if (matches(n,'a,button') && visible(n)) {
        const text = ownText(n).value;
        const isNext = /^(?:next|load next)$/iu.test(text) || /^(?:next|load next)$/iu.test(attr(n,'aria-label') || '') || (attr(n,'rel') || '').split(/\s+/u).includes('next');
        const isMore = /^(?:more|load more|show more)$/iu.test(text);
        if (isNext || isMore) {
          const entry = { node: n, at: i }, region = regionOf(n), inside = [];
          for (let a = n; a; a = a.parentElement) if (navs.has(a)) inside.push(a);
          for (const kind of [isNext ? next : null, isMore ? more : null]) if (kind) { put(kind.region, region, entry); for (const nav of inside) put(kind.nav, nav, entry); }
        }
      }
      if (matches(n,'article,section,div') && linked.has(n) && titled.has(n)) {
        const region = regionOf(n);
        if (!leads.has(region)) leads.set(region, new Map());
        put(leads.get(region), n.getRootNode?.() ?? null, { node: n, at: i, end: end[i] });
      }
    }
    return { at, ends, next, more, leads };
  });
  // CAPS item 2. A list of more members than the member cap that holds no measured answer and whose members are not
  // all titled by one tier (so it can be neither the answer's list nor a titled population) is stated by its
  // inventory only: its member count, its landmark, untitled; no member is read and it is not read whole. Any
  // other list over the cap makes the read incomplete, as before.
  const inventoryOnly = (list, owned) => {
    const answered = (options.measuredNodes || []).some(item => { let n = item?.node || item; if (n?.nodeType === 3) n = n.parentElement;
      for (let depth = 0; n && depth <= limits.depth; n = parent(n), depth++) if (n === list) return true; return false; });
    if (answered) return false;
    const tiers = new Set(owned.map(member => { const fact = titleFact(member); return fact.node && norm(fact.node.textContent) ? fact.tier : null; }));
    return tiers.size !== 1 || tiers.has(null);
  };
  const inventoryOf = (list, owned, region, candidateCount) => {
    const landmark = ancestor(parent(list), n => matches(n, 'main,header,footer,nav,aside,dialog,[role="main"],[role="banner"],[role="contentinfo"],[role="navigation"],[role="complementary"],[role="dialog"]'));
    return { id: id(list), ownerId: id(region), regionId: id(region), sectionId: id(region), candidateCountInRegion: candidateCount, members: [],
      // CORE-4 (DR-81): an inventory-only list states rule R's facts too (never titled by one tier, so never selected).
      population: populationFacts(list, owned),
      inventory: { count: owned.length, titled: false, landmark: landmark ? role(landmark) || tag(landmark) : null, inMain: Boolean(ancestor(parent(list), n => matches(n, 'main,[role="main"]'))) },
      readComplete: false, universeComplete: false, prefixCompleteThrough: 0, pagers: [], leadBlocks: [], summaryCandidates: [],
      virtualisation: { spacers: [], renderedRows: owned.length, positionMetadataComplete: false } };
  };
  for (const list of lists) {
    if (!check()) break;
    const region = regionOf(list), ownedNodes = isList(list) ? memberNodes(list) : children(list).filter(n => tag(n) === 'article');
    if (ownedNodes.length > need.members) need.members = ownedNodes.length;
    const members = [], candidateCount = listsIn().get(region) || 0;
    if (ownedNodes.length > limits.members && inventoryOnly(list, ownedNodes)) { P.lists.push(inventoryOf(list, ownedNodes, region, candidateCount)); continue; }
    if (ownedNodes.length > limits.members) hit('members');
    for (const [index, member] of ownedNodes.slice(0, limits.members).entries()) {
      if (!check()) break;
      // CERT8 (DR-127): an item that wraps one inner block states that block's markers and owner path (the item itself
      // and anything between them are owners on that path), beside the item's own ad marks.
      const body = bodyOf(member);
      const ident = identity(member), ownerPathLabels = ownerLabels(body, list), markers = markerFacts(body);
      markers.push(...adMarks(member));
      for (const label of ownerPathLabels) if (markerPattern.test(label.text)) markers.push({ source: label.source, value: label.text, nodeId: label.nodeId });
      for (let group = parent(body); group; group = parent(group)) {
        markers.push(...groupMarkers(group));
        if (group === regionOf(list)) break;
      }
      const s = style(member), memberBox = box(member), cells = [];
      // CERT8 (DR-140): an element that renders no text (meta, link, script, style, template) states no cell; its
      // itemprop stays an attribute fact the title and itemtype rules read.
      const fieldNodes = [titleNode(member), ...all(body, 'time,address,dd,td,[itemprop],[aria-labelledby],a[href^="tel:"],a[rel~="author"]')].filter(n => n && !matches(n, 'meta,link,script,style,template'));
      const seen = new Set();
      for (const node of fieldNodes) {
        if (memberOf(node) !== member) continue;
        const cell = cellInfo(node, member);
        if (!cell.role || seen.has(cell.nodeId)) continue;
        seen.add(cell.nodeId); cells.push(cell); need.cells += 1;
        if (P.cells.length >= limits.cells) hit('cells'); else P.cells.push(cell);
      }
      // CERT8 lane C (DR-122, C5): each member's itemtype source states its completeness (the attribute read whole)
      // and its owner: the element that carries the itemtype (the member's own, or the nearest ancestor that carries
      // one, which members may share). The core demands both and takes only the member's own as its type.
      const typeSources = [];
      // DR-122 C5 + DR-127: the itemtype the member or its wrapped body carries is the member's own type source (complete,
      // owned by the member); one on a shared ancestor names that ancestor, not the member.
      const typeHolder = attr(body, 'itemtype') ? body : attr(member, 'itemtype') ? member : null;
      if (typeHolder) typeSources.push({ source: 'itemtype', value: attr(typeHolder, 'itemtype'), nodeId: id(typeHolder), complete: true, ownerId: id(member) });
      else {
        const holder = ancestor(parent(member), n => attr(n, 'itemtype') !== null);
        if (holder && id(holder)) typeSources.push({ source: 'itemtype', value: attr(holder, 'itemtype'), nodeId: id(holder), complete: true, ownerId: id(holder) });
      }
      const skeleton = [...new Set([member, body])].some(n => /(?:^|[\s_-])(?:skeleton|placeholder|loading)(?:$|[\s_-])/iu.test(`${attr(n,'class') || ''} ${attr(n,'aria-busy') === 'true' ? 'loading' : ''}`));
      // Short inline marks are raw adverse candidates, not a claim that their
      // text means sponsorship. Exclude title/typed-cell descendants and nested
      // members; peer comparison below preserves a unique unclassified badge.
      // An arbitrary accessible label (for example "Status") only names a
      // cell. It does not establish ordinary field semantics or erase L4.
      const ordinaryRoles = new Set([...Object.values(roleTable), ...Object.values(labelRoles), displayedDateRole]);
      const fieldOwners = fieldNodes.filter(n => memberOf(n) === member && cells.some(cell =>
        cell.nodeId === id(n) && ordinaryRoles.has(cell.role)
        && !cell.roleEvidence.some(e => e.source === 'conflicting_label')));
      const badgeNodes = all(member, 'span,small,mark,b,strong,em,[role="status"]').filter(n =>
        memberOf(n) === member && visible(n)
        && (role(n) === 'status' || tag(n) === 'mark' || !fieldOwners.some(f => f === n || f.contains?.(n))));
      const badgeCandidates = badgeNodes.filter(n => !badgeNodes.some(other => other !== n && n.contains?.(other))).flatMap(n => {
        const text = ownText(n);
        if (!text.value || text.value.length > 48 || text.value.split(/\s+/u).length > 6) return [];
        return [{ nodeId: id(n), ownerId: id(member), text: text.value, complete: text.complete, source: 'owned-short-inline-text' }];
      });
      members.push({ ...ident, templateShape: template(member), ownerPathLabels, markers, badgeCandidates, badgeVariance: null, typeSources, cells,
        ownerId: id(list), regionId: id(region), populationOwnerId: id(regionOf(member)), box: memberBox, logicalRow: ['tr'].includes(tag(member)) || role(member) === 'row' ? id(member) : null,
        ariaPosinset: integerAttr(member, 'aria-posinset'), ariaRowindex: integerAttr(member, 'aria-rowindex'), ariaSetsize: integerAttr(member,'aria-setsize'),
        ariaRowcount: integerAttr(list,'aria-rowcount'), renderedIndex: index, materialised: Boolean(ident.title && visible(member) && visible(body) && memberBox && memberBox.width > 0 && memberBox.height > 0), skeleton,
        undrawn: [...new Set([member, body])].some(n => attr(n,'data-undrawn') === 'true' || !visible(n)), position: { dataIndex: integerAttr(member,'data-index'), translate: s.translate ?? null, transform: s.transform ?? null, top: s.top ?? null },
        attributes: { class: attr(member,'class'), id: attr(member,'id') } });
    }
    const badgePeersComplete = members.length === ownedNodes.length && !capsHit.length && !losses.length;
    for (const member of members) {
      member.badgeSemantics = badgePeersComplete ? 'available' : 'unavailable';
      for (const badge of member.badgeCandidates) badge.peerCount = members.filter(peer => peer.badgeCandidates.some(b => b.text === badge.text)).length;
      member.badgeVariance = member.badgeCandidates.some(b => b.peerCount === 1) ? true : badgePeersComplete ? false : null;
    }
    // This list's pagers: the labelled navigation elements and those that name it, in document order.
    const navIndex = pagerIndex(), listName = attr(list,'id'), namers = listName ? navIndex.naming.get(listName) : null;
    const pagerNodes = namers ? [...new Set([...navIndex.labelled, ...namers])].sort((a, b) => navIndex.at.get(a) - navIndex.at.get(b)) : navIndex.labelled;
    const boundPagerNodes = [];
    const pagers = pagerNodes.map(n => {
      const facts = pagerFacts(n), controls = facts.controls, explicit = Boolean(listName && controls.includes(listName));
      // A nav is its own chrome region. Its binding must instead resolve the
      // enclosing collection; a competing list there vetoes proximity binding.
      const enclosing = facts.enclosing;
      const sameRegion = controls.every(c => !c) && facts.only === list;
      if (explicit || sameRegion) boundPagerNodes.push(n);
      return { id: id(n), binding: explicit ? 'aria-controls' : sameRegion ? 'single-list-region' : null, listId: explicit || sameRegion ? id(list) : null,
        ownerId: id(enclosing),
        current: pagerCurrent(n, facts) };
    });
    const regionId = id(region), population = populationFacts(list, ownedNodes);
    // CERT8 (the director's ruling DR-141): a results summary belongs to a list that can be the population. A list rule
    // R cannot select (no title tier, nested, chrome, fewer than three members) claims none; one that can, whose own
    // region states none, claims the nearest enclosing region's. Two such lists claiming one leave it unbound, as before.
    const canBePopulation = population.titleTier !== 'none' && !population.nested && !population.chrome && population.members >= 3;
    let summaries = canBePopulation ? stated().summaries.get(regionId) || [] : [];
    if (canBePopulation && !summaries.length) for (let above = parent(region); above; above = parent(above)) { const claimed = stated().summaries.get(id(above)); if (claimed?.length) { summaries = claimed; break; } }
    const ownedSet = new Set(ownedNodes), trackExtras = children(list).filter(n => !ownedSet.has(n));
    const maxMemberHeight = Math.max(0, ...members.map(m => m.box?.height || 0));
    const firstPosition = members[0]?.position;
    const zeroTranslate = value => typeof value === 'string' && (value === 'none' || /^(?:0(?:px|%)?)(?:\s+0(?:px|%)?){0,2}$/u.test(value));
    const zeroTransform = value => value === 'none' || /^matrix\(\s*1\s*,\s*0\s*,\s*0\s*,\s*1\s*,\s*0\s*,\s*0\s*\)$/u.test(value || '');
    const positionClear = Boolean(firstPosition && zeroTranslate(firstPosition.translate) && zeroTransform(firstPosition.transform) && ['auto','0px','0'].includes(firstPosition.top) && (firstPosition.dataIndex === null || firstPosition.dataIndex === 0));
    const spacers = trackExtras.map(n => ({ nodeId: id(n), box: box(n), text: ownText(n).value }));
    const minMemberHeight = Math.min(...members.map(m => m.box?.height || 0));
    const spacerVeto = spacers.some(x => !x.box || x.box.height >= minMemberHeight);
    const loadPreviousOrNewer = loadsEarlier(region);
    const readComplete = !capsHit.length && !losses.length && ownedNodes.every(n => nodeSet.has(n)) && members.length === ownedNodes.length && !unreadLists.has(list);
    const totalFacts = [...new Set(members.map(m => m.ariaSetsize).filter(x => Number.isInteger(x) && x >= 0))];
    const total = totalFacts.length === 1 ? totalFacts[0] : summaries.length === 1 ? summaries[0].count : null;
    const shared = continuation();
    const endMarker = (shared.ends.get(region) || []).map(e => ({ nodeId: id(e.node), text: e.text }));
    // A continuation control is this list's when it stands in the list's region or inside one of its bound pagers.
    const ownedControls = kind => {
      const own = kind.region.get(region) || [], bound = boundPagerNodes.flatMap(pager => kind.nav.get(pager) || []);
      return (bound.length ? [...new Set([...own, ...bound])].sort((a, b) => a.at - b.at) : own)
        .map(e => ({ nodeId: id(e.node), disabled: e.node.disabled === true || attr(e.node,'aria-disabled') === 'true' }));
    };
    const next = ownedControls(shared.next), more = ownedControls(shared.more);
    // Lead blocks: the region's blocks that hold a link and a heading and stand before the list, neither in
    // it nor around it. In the list's own tree that is the walk order; a block of another tree (a shadow tree
    // of the same region) is compared by the browser, whose order between trees is its own.
    const listAt = shared.at.get(list), listRoot = list.getRootNode?.() ?? null, regionLeads = shared.leads.get(region), leading = [];
    for (const [root, blocks] of regionLeads || []) {
      if (root === listRoot && listAt !== undefined) for (const block of blocks) { if (block.at >= listAt) break; if (block.end < listAt) leading.push(block); }
      else for (const block of blocks) if (!list.contains?.(block.node) && !block.node.contains?.(list) && Boolean(block.node.compareDocumentPosition?.(list) & 4)) leading.push(block);
    }
    // CERT9 lane e: each lead block is stated with its operands observed, not defaulted: the headings it holds (their
    // ids, so the core can tell a block whose only heading is the list's own results summary) and how many member-like
    // elements it holds (the core's memberCount; the adapter's default for a bare id stays 0).
    const leadBlocks = (regionLeads?.size > 1 ? leading.sort((a, b) => a.at - b.at) : leading).map(block => ({ nodeId: id(block.node), kind: 'block', link: true, heading: true,
      memberCount: all(block.node, memberSelector).length, headings: all(block.node, 'h1,h2,h3,h4,h5,h6').map(n => id(n)) }));
    P.lists.push({ id: id(list), ownerId: id(region), regionId: id(region), candidateCountInRegion: candidateCount, members, population, membersTitled: membersTitled.get(list),
      summaryId: summaries.length === 1 ? summaries[0].id : null, summaryCandidates: summaries.map(x => x.id), sectionId: id(region),
      scopeStatements: (stated().scopes.get(regionId) || []).slice(), total, statedTotal: total, summary: summaries.length === 1 ? { ...summaries[0], listId: id(list) } : null, endMarker, next: next.some(x => !x.disabled), more: more.some(x => !x.disabled), nextControls: next, moreControls: more, undrawn: members.some(m => m.undrawn || m.skeleton),
      readComplete, prefixCompleteThrough: members.findIndex(m => !m.identityComplete || !m.materialised || m.skeleton || m.undrawn) < 0 ? members.length : members.findIndex(m => !m.identityComplete || !m.materialised || m.skeleton || m.undrawn),
      universeComplete: positionClear && !loadPreviousOrNewer && (integerAttr(list,'aria-rowcount') === null || integerAttr(list,'aria-rowcount') <= ownedNodes.length) && readComplete && !next.some(x => !x.disabled) && !more.some(x => !x.disabled) && !spacerVeto && members.every(m => m.materialised && !m.skeleton && !m.undrawn) && (total === null || total === members.length) && (total === members.length || endMarker.length > 0) && members[0]?.ariaPosinset === 1 && members.every((m, i) => m.ariaPosinset === null || m.ariaPosinset === i + 1),
      pagers, addressSlice: null, leadBlocks, virtualisation: { spacers, spacerVeto, minMemberHeight, maxMemberHeight, loadPreviousOrNewer,
        rowcount: integerAttr(list,'aria-rowcount'), renderedRows: ownedNodes.length, positionMetadataComplete: members.every(m => m.box && ['translate','transform','top'].every(k => typeof m.position[k] === 'string') && (m.position.dataIndex === null || typeof m.position.dataIndex === 'number') && [m.ariaPosinset,m.ariaRowindex,m.ariaSetsize,m.ariaRowcount].every(x => x === null || typeof x === 'number')) } });
  }
  phase.listsMs = now() - started - phase.walkMs - phase.elementsMs;
  // CORE-4: the page-level facts below are read after the list phase (they are no list's own read).
  // CORE-4 (DR-81): rival result groups. Three or more sibling elements of one tag and first class token that are no
  // list members, under an element that is no list, in main outside page chrome and not inside a list member, each
  // stating a LINKED title node by the four tiers (the node is a link, holds one, or lies in one inside or around the
  // block): results the reader does not see as a list. Stated by the id of the element that holds them; the core
  // refuses the population when such a group neither holds the selected list nor lies inside it.
  P.populationRivals = [];
  const blockTitle = block => {
    const owns = n => { const m = memberOf(n); return !m || m === block || !block.contains?.(m); };
    for (const find of [() => all(block, 'h1,h2,h3,h4,h5,h6').filter(owns), () => all(block, '[itemprop~="name"],[itemprop~="headline"]').filter(owns),
      () => all(block, '[role="heading"],[aria-level]').filter(owns), () => titleTokenNodes(block, owns)]) {
      const found = find();
      if (!found.length) continue;
      return found.length === 1 && norm(found[0].textContent) ? found[0] : null;
    }
    return null;
  };
  const linkedTitle = (block, node) => Boolean(node && (matches(node, 'a[href]') || all(node, 'a[href]').length
    || (node.closest?.('a[href]') && (block.contains?.(node.closest('a[href]')) || node.closest('a[href]').contains?.(block)))));
  const UNBLOCK = ['script','style','template','noscript','option','br','hr','svg','img','source','input','meta','link','col'];
  for (const holder of nodes) {
    if (!check()) break;
    const kids = children(holder);
    if (kids.length < 3 || listed.has(holder) || isList(holder) || !mainOf(holder) || chromeOf(holder) || memberOf(holder)) continue;
    const groups = new Map();
    for (const kid of kids) {
      if (UNBLOCK.includes(tag(kid)) || isMember(kid)) continue;
      const key = `${tag(kid)}.${String(attr(kid, 'class') || '').trim().split(/\s+/u)[0] || ''}`;
      put(groups, key, kid);
    }
    for (const group of groups.values()) if (group.length >= 3 && group.slice(0, limits.members).every(block => linkedTitle(block, blockTitle(block))))
      P.populationRivals.push({ nodeId: id(holder), blocks: group.length });
  }
  // CORE-4 (the director's TYPE ruling): the page's type choices. Each select and radio group of a form that holds a
  // text or search input (with that form's text values, so the core can tell this search's form), and each tablist in
  // main, with what is selected. Facts only: the core decides whether the page offers a type distinction.
  P.typeChoices = [];
  const textInput = n => matches(n, 'input[type="search"],input[type="text"],input:not([type]),[role="searchbox"]');
  for (const form of nodes.filter(n => tag(n) === 'form')) {
    if (!check()) break;
    const texts = all(form, 'input,[role="searchbox"]').filter(textInput);
    if (!texts.length) continue;
    // The values exactly as the controls hold them (a typed value's private-record scrub masks exact copies).
    const formQueryValues = texts.map(n => sensitiveControl(n) ? '' : String(n.value ?? attr(n, 'value') ?? ''));
    for (const select of all(form, 'select')) P.typeChoices.push({ nodeId: id(select), kind: 'select', scope: 'search-form',
      selected: Array.from(select.options || []).filter(o => o.selected === true).map(o => norm(o.textContent)),
      // CERT8 (DR-137): every option's text, so the core can tell whether the choice offers the task's type at all.
      options: Array.from(select.options || []).map(o => norm(o.textContent)),
      // CERT8 lane C (DR-122, C2): the selected options' values beside their texts (a scope segment is the selected
      // option's value or text).
      selectedValues: Array.from(select.options || []).filter(o => o.selected === true).map(o => String(o.value ?? attr(o, 'value') ?? o.textContent ?? '')),
      formQueryValues });
    const groups = new Map();
    for (const radio of all(form, 'input[type="radio"]')) put(groups, attr(radio, 'name') || id(radio), radio);
    for (const radios of groups.values()) P.typeChoices.push({ nodeId: id(radios[0]), kind: 'radio', scope: 'search-form',
      selected: radios.filter(r => r.checked === true).map(r => norm(Array.from(r.labels || []).map(l => l.textContent).join(' ') || attr(r, 'value') || '')),
      options: radios.map(r => norm(Array.from(r.labels || []).map(l => l.textContent).join(' ') || attr(r, 'value') || '')),
      selectedValues: radios.filter(r => r.checked === true).map(r => String(attr(r, 'value') ?? r.value ?? '')), formQueryValues });
  }
  for (const tablist of nodes.filter(n => role(n) === 'tablist' && mainOf(n))) P.typeChoices.push({ nodeId: id(tablist), kind: 'tablist', scope: 'main',
    selected: all(tablist, '[role="tab"]').filter(tab => attr(tab, 'aria-selected') === 'true').map(tab => norm(tab.textContent)), formQueryValues: [] });
  // CORE-4 (the director's ruling B, 11 Oct 2026): a path segment of the address is the search's endpoint, not a
  // restriction control; where the page offers alternatives to that endpoint, TYPE decides. The alternatives are the
  // links of one link group (nav, navigation, tablist, menu, menubar, ul, ol: each link's nearest) that holds a link to
  // the document's own path and a link to a sibling path (the same parent path, another last segment); what is
  // selected is the text of the links to the document's own path.
  {
    const base = doc?.location?.href || options.url, here = (() => { try { return new URL(base); } catch { return null; } })();
    const groupOf = n => { for (let g = parent(n), depth = 0; g && depth <= limits.depth; g = parent(g), depth++) if (matches(g, 'nav,[role="navigation"],[role="tablist"],[role="menubar"],[role="menu"],ul,ol')) return g; return null; };
    const linkGroups = new Map();
    let anchors = 0;
    if (here) for (const a of nodes.filter(n => tag(n) === 'a' && attr(n, 'href') !== null)) {
      if (++anchors > 4000 || !check()) { hit('sources'); break; }
      let url = null; try { url = new URL(attr(a, 'href'), base); } catch { url = null; }
      if (!url || url.origin !== here.origin) continue;
      const group = groupOf(a); if (group) put(linkGroups, group, { a, segments: url.pathname.split('/').filter(Boolean) });
    }
    const own = here ? here.pathname.split('/').filter(Boolean) : [];
    for (const [group, links] of linkGroups) {
      const current = links.filter(l => l.segments.join('/') === own.join('/'));
      const sibling = links.some(l => own.length > 0 && l.segments.length === own.length && l.segments.slice(0, -1).join('/') === own.slice(0, -1).join('/') && l.segments.at(-1) !== own.at(-1));
      if (current.length && sibling) P.typeChoices.push({ nodeId: id(group), kind: 'links', scope: 'endpoint',
        selected: [...new Set(current.map(l => norm(l.a.textContent) || norm(attr(l.a, 'aria-label') || attr(l.a, 'title') || '')))], formQueryValues: [] });
    }
  }
  for (const region of regionNodes) {
    const identityHeadings = children(region).filter(n => matches(n,'h1,h2,h3,h4,h5,h6'));
    if (!identityHeadings.length) continue;
    const entityCells = all(region, 'address,dd,[itemprop],a[href^="tel:"]').filter(n => !memberOf(n) && regionOf(n) === region && !matches(n, 'meta,link,script,style,template')).map(n => cellInfo(n, region)).filter(x => x.role);
    if (!entityCells.length) continue;
    for (const cell of entityCells) { need.cells += 1; if (P.cells.length >= limits.cells) hit('cells'); else P.cells.push(cell); }
    const ident = identity(region);
    const entity = { ...ident, sectionId: id(region), sectionKind: tag(region),
      ownershipComplete: entityCells.every(cell => cell.ownerId === id(region)),
      headings: identityHeadings.map(n => ({ nodeId:id(n), text:ownText(n).value, rawText:ownText(n).value,
        ownerId:id(region), entitySectionId:id(region), kind:tag(n), complete:ownText(n).complete,
        identifying: identityHeadings.length === 1 && ownText(n).value === ident.title, source:sourceFacts(n) })),
      cells: entityCells, titleFallbackOwned: false };
    if (!P.entity) P.entity = { sections: [] }; P.entity.sections.push(entity);
  }
  // The document title is no displayed node. Its ownership is the displayed
  // heading whose whole text it repeats; with none, or several, it stays unowned.
  const titleText = bounded(doc?.title || '');
  P.titleOwnership = { text: titleText.value, complete: titleText.complete,
    owners: titleText.value ? P.heading.filter(h => h.complete && h.visible && h.text === titleText.value)
      .map(h => ({ nodeId: h.nodeId, ownerId: h.ownerId, kind: h.nodeId.match(/(h[1-6]):\d+$/u)?.[1] ?? null })) : [] };
  if (unreadRegions.size) {
    const unreadIds = [...unreadRegions].map(id), unread = nodeId => typeof nodeId === 'string' && unreadIds.some(r => nodeId === r || nodeId.startsWith(`${r}/`));
    // CORE-4 (the director's ruling 2, 11 Oct 2026): for a form, whether it submits to this document's own endpoint and
    // whether any of its controls holds a value of the address's query (compared here, never stated).
    const base = doc?.location?.href || options.url;
    const addressValues = (() => { try { return [...new URL(base).searchParams.values()].filter(Boolean); } catch { return null; } })();
    const formFacts = form => {
      let here = null;
      try { const action = new URL(attr(form, 'action') || base, base), self = new URL(base); here = action.origin === self.origin && action.pathname === self.pathname; } catch { here = null; }
      const values = all(form, 'input,textarea,select').filter(n => !sensitiveControl(n)).map(n => String(n.value ?? attr(n, 'value') ?? ''));
      return { credential: true, here, holdsAddressValue: addressValues === null ? null : values.some(value => addressValues.includes(value)) };
    };
    P.unread = [...unreadRegions].map(region => ({ nodeId: id(region), kind: tag(region), reason: 'sensitive_control', ...(tag(region) === 'form' ? formFacts(region) : {}) }));
    for (const fact of [...P.heading, ...P.currentNav, ...P.scopes, ...P.summary, ...P.controls, ...P.fields, ...P.chips, ...P.cells]) if (unread(fact.nodeId ?? fact.id)) {
      fact.complete = false; if (fact.source) fact.source.complete = false; if (fact.form) fact.form.complete = false; }
    for (const section of P.entity?.sections ?? []) if (unread(section.sectionId)) {
      Object.assign(section, { identityComplete: false, truncated: true, ownershipComplete: false }); for (const h of section.headings) h.complete = false; }
  }
  P.records = [...P.summary.map(x => ({ ...x, kind: 'summary', predicate: null })), ...P.chips];
  for (const measured of options.measuredNodes || []) {
    const receipt = makeReceipt(measured.node || measured, measured.evidence || measured);
    P.presentation.frameReceipts.push(receipt);
    P.answerOccurrences.push({ rawValue: receipt.rawValue, nodeId: receipt.nodeId, memberKey: receipt.memberKey, role: receipt.role,
      ownerId: receipt.ownerId, complete: receipt.complete });
  }
  P.frameReceipts = P.presentation.frameReceipts;
  P.presentation.complete = P.presentation.frameReceipts.length > 0 && P.presentation.frameReceipts.every(x => x.complete && x.inView && x.hitTest && x.uncovered);
  // Structural locators are collected inside the existing final projection.
  // They join its independently selected population to TCL's native graph;
  // no selector, page-global marker, or subsequent element lookup is needed.
  const closureLocator = node => {
    if (!node) return null;
    const path = [];
    for (let at = node, depth = 0; at && at !== doc; depth++) {
      if (depth > limits.depth) return null;
      const container = at.parentNode;
      if (!container) return null;
      const index = children(container).indexOf(at);
      if (index < 0) return null;
      path.unshift(`c${index}`);
      if (container.nodeType === 11 && container.host) { path.unshift('s0'); at = container.host; }
      else at = container;
    }
    return { path, nodeName: String(node.nodeName || node.tagName || '').toUpperCase() };
  };
  const measuredSections = [...new Set(P.answerOccurrences.map(row => row.ownerId).filter(Boolean))];
  const closureEntitySections = (P.entity?.sections ?? []).filter(section => measuredSections.includes(section.sectionId));
  const closureEntity = closureEntitySections.length === 1 ? closureEntitySections[0]
    : P.entity?.sections.length === 1 ? P.entity.sections[0] : null;
  // CORE-4: on a page with several collection lists the answer's neighbourhood is the list rule R selects from the
  // facts stated above (the same rule the core applies; the core derives it again and alone decides).
  const populationIndex = P.lists.map((list, index) => ({ list, index })).filter(({ list }) => list.population.titleTier !== 'none' && list.population.main
    && !list.population.chrome && !list.population.nested && list.population.members >= 3);
  const populationList = populationIndex.length === 1 && !P.populationRivals.some(rival => !P.lists[populationIndex[0].index].id.startsWith(`${rival.nodeId}/`)
    && !rival.nodeId.startsWith(`${P.lists[populationIndex[0].index].id}/`) && rival.nodeId !== P.lists[populationIndex[0].index].id) ? lists[populationIndex[0].index] : null;
  const closureTarget = collectionLists.length === 1 ? collectionLists[0]
    : collectionLists.length === 0 && closureEntity
      ? regionNodes.find(node => id(node) === closureEntity.sectionId) : collectionLists.length > 1 ? populationList : null;
  const closureRegion = closureTarget ? regionOf(closureTarget) : null;
  const targetLocator = closureLocator(closureTarget), regionLocator = closureLocator(closureRegion);
  P.rootNeighbourhood = { schema: 'apc-root-heuristic.v1', available: Boolean(targetLocator && regionLocator),
    complete: Boolean(targetLocator && regionLocator && !capsHit.length && !losses.length),
    target: targetLocator, region: regionLocator,
    // This read provides binding locators, not heuristic absence evidence.
    possibleClosedCount: null, relevantPossibleClosedCount: null, openRootCount: openRoots.length,
    unavailableFrameCount: P.frames.length, certificationEligible: false,
    structure: { schema: 'apc-element-tree.v1', complete: !capsHit.length && !losses.length,
      elements: structureElements, a: structureA, b: structureB } };
  const href = P.location.href;
  try {
    const address = new URL(href);
    P.address = { href, hostname: address.hostname, pathname: address.pathname, search: address.search, hash: address.hash,
      fragment: { raw: address.hash, sameDocumentTarget: address.hash && !/[?=&/]/u.test(address.hash.slice(1)) ? Boolean(doc.getElementById?.(decodeURIComponent(address.hash.slice(1)))) : false },
      rawComplete: true, parsed: false, complete: false, leaves: [], losses: ['requires_host_lossless_address_parser'] };
  } catch { P.address = { href, rawComplete: false, complete: false, losses: ['invalid_url'] }; loss('invalid_url'); }
  const rp = options.rootPresence;
  const rootBound = Boolean(rp?.available === true && rp.complete === true && rp.certificationEligible === true && rp.cached !== true && rp.throttled !== true
    && rp.scanFailure === false && Array.isArray(rp.capsHit) && !rp.capsHit.length && rp.pageId === options.pageId && rp.documentGeneration === options.documentGeneration
    && Number.isSafeInteger(options.measurementSequence) && rp.measurementSequence === options.measurementSequence && rp.url === href);
  if (!rootBound) opaque.push({ kind: 'root-presence', reason: 'current_same_measurement_certification_facts_unavailable' });
  if (rootBound) for (const host of rp.hosts || []) if (host.rootType === 'closed' || host.rootType === null) {
    P.shadowHosts.push({ ...host, read: false, relevant: 'unknown' }); opaque.push({ kind: 'closed-root', nodeId: host.nodeId, reason: 'unread_closed_root' });
  }
  // Containment of each frame element: the scopes, lists, records, control
  // containers and entity sections on its ancestor chain (node ids are paths,
  // so an ancestor's id is a proper prefix).
  const containers = [...new Set([...P.scopes.map(x => x.id), ...P.lists.flatMap(l => [l.id, ...(l.members ?? []).map(m => m.rootNodeId)]),
    ...P.controls.map(c => c.form?.nodeId), ...(P.entity?.sections ?? []).map(x => x.sectionId)].filter(x => typeof x === 'string' && x.length > 0))];
  for (const frame of P.frames) frame.within = typeof frame.nodeId === 'string' ? containers.filter(x => frame.nodeId.startsWith(`${x}/`)) : [];
  const complete = !capsHit.length && !losses.length;
  P.coverage = { documentComplete: complete, allRegionsRead: complete, addressComplete: P.address.complete,
    queryOccurrencesComplete: false, hiddenControlsRead: complete, openShadowRootsRead: complete,
    relevantFramesRead: P.frames.length === 0, relevantClosedRootsResolved: rootBound && !opaque.some(x => x.kind === 'closed-root'), capsHit, parserLosses: losses, remainingOpaque: opaque };
  P.availability = { available: complete, complete: complete && !opaque.length && P.address.complete === true, truncated: capsHit.length > 0, capped: capsHit.length > 0,
    capsHit, parserLosses: losses, remainingOpaque: opaque, rootPresence: rootBound ? 'available' : 'unavailable',
    address: P.address.rawComplete ? 'raw-complete-parsing-required' : 'unavailable', lists: P.lists.length === 0 ? 'unknown' : complete ? 'available' : 'incomplete',
    controls: complete ? 'available' : 'incomplete', cells: complete ? 'available' : 'incomplete', frames: P.frames.length ? 'unavailable' : 'available',
    position: P.lists.every(l => l.virtualisation.positionMetadataComplete) ? 'available' : 'unknown',
    budgetExceeded: capsHit.includes('budget'), discarded: false };
  P.summaries = P.summary;
  P.summary = P.summaries.length === 1 ? P.summaries[0] : null;
  P.metrics = { elapsedMs: now() - started, nodes: nodes.length, roots: openRoots.length, limits: { ...limits },
    needDepth: need.depth, needRoots: need.roots, needFrames: need.frames, needRegions: need.regions, needLists: need.lists, needMembers: need.members,
    needCells: need.cells, needControls: need.controls, needFormControls: need.formControls, needText: need.text, wireStrings: null, wireRecords: null,
    walkMs: phase.walkMs, elementsMs: phase.elementsMs, listsMs: phase.listsMs };
  // The optional internal wire format interns repeated objects AND strings.
  // It is decoded by the host before proof; every source value survives exactly.
  // This does not alter any agent-facing off-mode reply; the payload cap is limits.payloadBytes.
  const encodeWire = projection => {
    const strings = [], stringMap = new Map(), records = [], objectMap = new WeakMap();
    const intern = value => { if (!stringMap.has(value)) { stringMap.set(value, strings.length); strings.push(value); } return stringMap.get(value); };
    const encode = value => {
      if (typeof value === 'string') return [0, intern(value)];
      if (value === null || typeof value === 'boolean' || typeof value === 'number') return value;
      if (typeof value !== 'object') return null;
      if (objectMap.has(value)) return [1, objectMap.get(value)];
      const index = records.length; objectMap.set(value, index); records.push(null);
      records[index] = Array.isArray(value) ? [0, ...value.map(encode)]
        : [1, ...Object.entries(value).filter(([key,v]) => v !== undefined && !(value === projection && key === 'metrics')).flatMap(([key,v]) => [intern(key), encode(v)])];
      return [1, index];
    };
    const root = encode(projection);
    if (projection.metrics) { projection.metrics.wireStrings = strings.length; projection.metrics.wireRecords = records.length; }
    return { schema: 'apc-task-proof-wire.v1', strings, records, root, metrics: projection.metrics };
  };
  const byteLength = value => { const json = JSON.stringify(value); return typeof TextEncoder === 'function' ? new TextEncoder().encode(json).length : json.length * 3; };
  let payload, bytes;
  P.metrics.needText = need.text; P.metrics.needCells = need.cells; P.metrics.needMembers = need.members; P.metrics.needFormControls = need.formControls;
  try { payload = options.wire === true ? encodeWire(P) : P; bytes = byteLength(payload); } catch { bytes = Infinity; loss('serialization'); }
  P.metrics.payloadBytesBeforeCap = Number.isFinite(bytes) ? bytes : null;
  // Metadata is outside the interned records so final timing includes encoding.
  P.metrics.elapsedMs = now() - started;
  check();
  try { bytes = byteLength(payload); } catch { bytes = Infinity; }
  P.metrics.elapsedMs = now() - started;
  check();
  // Reserve metadata digit growth without permitting an over-cap emission.
  if (bytes + 64 > limits.payloadBytes) hit('payloadBytes');
  const discarded = capsHit.includes('budget') || capsHit.includes('payloadBytes');
  if (discarded) {
    const reason = capsHit.includes('budget') ? 'projection_budget' : 'projection_payload_cap';
    // Discard the ENTIRE source projection, including long URL/title/receipt
    // strings. A bounded refusal is never a partial empty population witness.
    const refusal = { schema: P.schema, pageId: P.pageId, documentId: P.documentId,
      lists: [], cells: [], controls: [], fields: [], regions: [], summaries: [], summary: null, heading: [], records: [], scopes: [], chips: [], entity: null,
      coverage: { documentComplete: false, allRegionsRead: false, addressComplete: false, queryOccurrencesComplete: false,
        hiddenControlsRead: false, openShadowRootsRead: false, relevantFramesRead: false, relevantClosedRootsResolved: false,
        capsHit, parserLosses: losses, remainingOpaque: [{ kind: 'discarded-projection', reason }] },
      availability: { available: false, complete: false, truncated: true, capped: true, discarded: true,
        capsHit, parserLosses: losses, remainingOpaque: [{ kind: 'discarded-projection', reason }], budgetExceeded: capsHit.includes('budget'), reason },
      metrics: P.metrics };
    return options.wire === true ? encodeWire(refusal) : refusal;
  }
  if (options.wire === true) return payload;
  return P;
}

export const TASK_PROOF_PROJECTION_SOURCE = `(${taskProofProjectionInPage.toString()})`;


/** Expand only the internal R3 wire shape; never accept a caller projection as proof. */
export function decodeTaskProofProjectionWire(wire) {
  if (wire?.schema !== 'apc-task-proof-wire.v1' || !Array.isArray(wire.strings) || !Array.isArray(wire.records)
    || wire.strings.length > 100000 || wire.records.length > 100000 || !wire.strings.every(s => typeof s === 'string')) {
    throw new TypeError('invalid_task_proof_wire');
  }
  const memo = new Map(), active = new Set();
  const decode = (value, depth = 0) => {
    if (depth > 400) throw new TypeError('task_proof_wire_depth');
    if (!Array.isArray(value)) {
      if (value === null || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return value;
      throw new TypeError('invalid_task_proof_wire_value');
    }
    if (value.length !== 2 || !Number.isSafeInteger(value[1]) || value[1] < 0) throw new TypeError('invalid_task_proof_wire_ref');
    if (value[0] === 0) {
      if (value[1] >= wire.strings.length) throw new TypeError('invalid_task_proof_wire_string');
      return wire.strings[value[1]];
    }
    if (value[0] !== 1 || value[1] >= wire.records.length || active.has(value[1])) throw new TypeError('invalid_task_proof_wire_record');
    if (memo.has(value[1])) return memo.get(value[1]);
    const record = wire.records[value[1]];
    if (!Array.isArray(record) || ![0,1].includes(record[0]) || (record[0] === 1 && record.length % 2 !== 1)) throw new TypeError('invalid_task_proof_wire_record');
    active.add(value[1]);
    let result;
    if (record[0] === 0) result = record.slice(1).map(v => decode(v, depth + 1));
    else {
      result = {};
      for (let i = 1; i < record.length; i += 2) {
        const key = record[i];
        if (!Number.isSafeInteger(key) || key < 0 || key >= wire.strings.length || Object.hasOwn(result, wire.strings[key])) throw new TypeError('invalid_task_proof_wire_key');
        Object.defineProperty(result, wire.strings[key], { value: decode(record[i + 1], depth + 1), enumerable: true, writable: true, configurable: true });
      }
    }
    active.delete(value[1]); memo.set(value[1], result); return result;
  };
  const result = decode(wire.root);
  if (result?.schema !== 'apc-task-proof-projection.v1') throw new TypeError('invalid_task_proof_projection_schema');
  if (!wire.metrics || typeof wire.metrics !== 'object' || Array.isArray(wire.metrics) || !wire.metrics.limits || typeof wire.metrics.limits !== 'object' || Array.isArray(wire.metrics.limits)
    || Object.entries(wire.metrics).some(([key,value]) => key !== 'limits' && value !== null && (typeof value !== 'number' || !Number.isFinite(value)))
    || Object.values(wire.metrics.limits).some(value => !Number.isSafeInteger(value) || value < 0)) throw new TypeError('invalid_task_proof_wire_metrics');
  result.metrics = { ...wire.metrics, limits: { ...wire.metrics.limits } };
  return result;
}
