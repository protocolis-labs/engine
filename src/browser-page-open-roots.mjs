import { pageFunctionOfText } from './page-function-text.mjs';
// Shared, serializable open-shadow query for surface actions. Root order and
// bounds retain the surface reader's existing breadth-first enumeration.
function openShadowQuerySource(root = document) {
  const roots = [root], seenRoots = new Set(roots);
  let budget = 100_000;
  const doc = root.ownerDocument ?? root;
  const assigned = slot => {
    if (slot?.tagName !== 'SLOT' || typeof slot.assignedElements !== 'function') return null;
    const projected = slot.assignedElements({ flatten: true });
    return projected.length > 0 ? projected : [...(slot.children ?? [])];
  };
  const children = node => {
    const own = assigned(node);
    if (own !== null) return own;
    return [...(node?.children ?? [])].flatMap(child => assigned(child) ?? [child]);
  };
  const scopes = node => {
    const walker = doc.createTreeWalker?.(node, 1);
    if (walker) return { next: () => walker.nextNode() };
    // A minimal DOM seam may have no TreeWalker; the bounded child walk is
    // the same element inventory, and never reaches into a closed root.
    const pending = [...(node?.children ?? [])].reverse();
    return { next: () => { const at = pending.pop() ?? null;
      if (at) pending.push(...[...(at.children ?? [])].reverse()); return at; } };
  };
  const discover = node => {
    if (node?.shadowRoot && !seenRoots.has(node.shadowRoot) && roots.length < 2_000) {
      seenRoots.add(node.shadowRoot); roots.push(node.shadowRoot);
    }
  };
  const projectedSeen = new Set();
  const projected = slot => {
    const pending = [...(assigned(slot) ?? [])].reverse();
    while (pending.length > 0 && budget > 0) {
      const at = pending.pop();
      if (projectedSeen.has(at)) continue;
      projectedSeen.add(at); budget -= 1; discover(at);
      pending.push(...children(at).slice().reverse());
    }
  };
  // Each root's slots are found once, as the roots are (a query asks no second sweep for them). A slot exists only
  // inside a shadow root; one in the document itself projects nothing. A discovery its budget cut short leaves the
  // rest to a per-call look.
  const slotsOf = new Map();
  // Projected content is walked only for a query that starts inside a container (an element): page-wide, every
  // slotted element is a light node its own tree's walk already visits (walking it again cost shadow-heavy pages
  // ~25% of describe; FIELDFIX21 R10b).
  const containerRoot = root?.nodeType === 1;
  for (let index = 0; index < roots.length && budget > 0; index += 1) {
    const own = [];
    slotsOf.set(roots[index], own);
    const walker = doc.createTreeWalker?.(roots[index], 1) ?? null;
    const next = walker ? () => walker.nextNode() : scopes(roots[index]).next;
    for (let node = next(); node !== null && budget > 0; node = next()) {
      budget -= 1;
      if (node.shadowRoot && roots.length < 2_000 && !seenRoots.has(node.shadowRoot)) { seenRoots.add(node.shadowRoot); roots.push(node.shadowRoot); }
      if (node.tagName === 'SLOT') { if (containerRoot) projected(node); if (typeof node.assignedElements === 'function') own.push(node); }
    }
  }
  const complete = budget > 0;
  // A query that starts inside a container (a listbox holding a <slot>) reads what its slots project: those elements
  // live in the host's tree, outside the container, so no root's own query sees them (FIELDFIX21 K17). Containers are
  // small: their composed children are walked in order.
  const slottedWalk = (selector, limit) => {
    const out = [], seen = new Set();
    const add = element => { if (!seen.has(element)) { seen.add(element); out.push(element); } };
    const pending = children(root).slice().reverse(), visited = new Set();
    for (let visits = 0; pending.length > 0 && visits < 100_000 && out.length < limit; visits += 1) {
      const element = pending.pop();
      if (visited.has(element)) continue;
      visited.add(element);
      if (element.matches?.(selector)) add(element);
      pending.push(...(element.shadowRoot ? [...element.shadowRoot.children] : []).reverse(), ...children(element).slice().reverse());
    }
    return out;
  };
  const containerSlots = containerRoot && [...slotsOf.values()].some(own => own.length > 0);
  // Every other query: one native query per root, as before; the page's reading order by merging each shadow root's
  // matches in at its host — native order inside every tree, the host's place found by the tree's own comparison
  // (FIELDFIX21 K18) — never a sort with a composed comparator (that cost Reddit-like pages 4x).
  // Every other query: one native query per root, in the order the roots were found, each stopping at the limit — as
  // main does. (A reading-order merge at the hosts cost shadow-heavy pages 4–8% of describe and changed which items fall
  // inside describe's caps; FIELDFIX21 R10h keeps main's order page-wide. `under` reads its heading through shadow hosts
  // in headingAbove, and a container query keeps its slots' order.)
  const all = (selector, limit = 100_000) => {
    if (!(limit > 0)) return [];
    if (containerSlots) return slottedWalk(selector, limit);
    const out = [], seen = new Set();
    for (const scope of roots) for (const element of scope.querySelectorAll(selector)) {
      if (out.length >= limit) return out;
      if (!seen.has(element)) { seen.add(element); out.push(element); }
    }
    return out;
  };
  return { roots, all, children, budget };
}

// Embed the shared comparator once; callers can serialize this function
// without carrying its module closure into a browser world.
export const openShadowQuery = pageFunctionOfText(`${openShadowQuerySource.toString()
  .replace('function openShadowQuerySource(', 'function openShadowQuery(')
  .replace('__APC_SHADOW_DOCUMENT_POSITION__', () => `(${shadowDocumentPosition})`)}`);

// Read and compare whole editor text. Presentation limits belong only on the
// returned value, after this comparison; case is meaningful in a draft.
export function editorTextMatches(actual, requested) {
  const clean = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  return clean(actual) === clean(requested);
}

// compareDocumentPosition has implementation-defined order across shadow
// trees. Compare the nearest representatives that share a tree: a light-DOM
// heading sees a component at its outer host; siblings inside one root keep
// their native order. The function is serialized into every page reader.
export function shadowDocumentPosition(first, other) {
  if (!first || !other || first === other) return 0;
  const native = (left, right) => left.compareDocumentPosition?.(right) ?? 0;
  const rootOf = node => node.getRootNode?.() ?? node.ownerDocument ?? null;
  const pathOf = node => {
    const path = [], seen = new Set();
    let projected = false;
    for (let at = node, depth = 0; at && depth < 128 && !seen.has(at); depth += 1) {
      seen.add(at); path.unshift(at);
      if (at.assignedSlot) { projected = true; at = at.assignedSlot; continue; }
      const root = rootOf(at);
      at = at.parentNode ?? at.host ?? (root !== at ? root : null);
    }
    return { path, projected };
  };
  const left = pathOf(first), right = pathOf(other);
  if (rootOf(first) === rootOf(other) && !left.projected && !right.projected) return native(first, other);
  let index = 0;
  while (left.path[index] && left.path[index] === right.path[index]) index += 1;
  if (index === 0) return 1;
  if (index === left.path.length) return 4 | 16;
  if (index === right.path.length) return 2 | 8;
  const a = left.path[index], b = right.path[index], parent = left.path[index - 1];
  if (parent?.tagName === 'SLOT' && typeof parent.assignedElements === 'function') {
    const assigned = parent.assignedElements({ flatten: true });
    const before = assigned.indexOf(a), after = assigned.indexOf(b);
    if (before >= 0 && after >= 0) return before < after ? 4 : 2;
  }
  // A root's composed contents come at the host, before unprojected light
  // children. For ordinary sibling branches, compare in their common tree.
  if (a.host) return 4;
  if (b.host) return 2;
  return native(a, b);
}
