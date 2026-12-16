import { frontDialogsSource } from './pure/dialogs-in-front.mjs';
import { menuOpenersSource } from './pure/menu-opener.mjs';

// Region names are scopes in their own right, separate from nearby text.
// Only exact vocabulary opts in; ordinary headings keep their existing tiers.
export function withinRegionWord(value) {
  const word = `${value ?? ''}`.normalize('NFKC').trim().toLowerCase();
  return ['dialog', 'menu', 'main', 'nav', 'page', 'frame', 'aside'].includes(word) ? word : null;
}

// REL0105-WINDOWS: the region words' selectors (the same strings the page functions below hold), for describe's within.
export const WITHIN_REGION_SELECTORS = Object.freeze({
  dialog: 'dialog[open], [role~="dialog"], [role~="alertdialog"], [aria-modal="true"]',
  menu: '[role~="menu"], [role~="menubar"]',
  main: 'main, article, [role~="main"]',
  nav: 'nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]',
  aside: 'aside, [role~="complementary"]',
});

// Serializable: shared by the kernel and the direct page-action path. The
// nearest region supplies placement; nav also retains the model's existing
// page-chrome meaning (including an aside), so advertised regions round-trip.
// ONTOP01015 (D6): the region word "dialog" is the dialogs IN FRONT. Where the page holds two or more modal dialogs (the
// census of src/pure/dialogs-in-front.mjs, the one function every reader asks), a node inside a dialog that was found
// behind is in no "dialog"; a dialog named by its own name stays reachable by that name. With one modal or none,
// nothing is asked and nothing changes. (The function is built from its own text with that one function composed in,
// below, so that every caller that sends it to a page sends one self-contained text.)
// ONTOP01015 (D8): a MENU is where its opener is, as a picker's list is where its picker is: a node inside a menu tied to
// an opener (src/pure/menu-opener.mjs: by naming; or by the opener's own press, `menuShown`, which the kernel keeps and
// hands to every caller) has its opener's surroundings too. `within:"dialog"` reaches an item whose opener is in a dialog
// in front; `within:"menu"` reaches it as before. With no tied menu nothing changes.
// `shared` is for a reader that asks node by node in one run (the page reader): an object of its own that this function
// fills once with what it found on the page, so the page is asked once a run and not once a node.
const withinRegionInPageText = function withinRegionInPage(first, { rest = [], word = '', menuShown = null, shared = null } = {}) {
  const selectors = {
    dialog: 'dialog[open], [role~="dialog"], [role~="alertdialog"], [aria-modal="true"]',
    menu: '[role~="menu"], [role~="menubar"]',
    main: 'main, article, [role~="main"]',
    nav: 'nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]',
    aside: 'aside, [role~="complementary"]',
  };
  // REL0105 PICKER: scope follows ownership. A listbox a PICKER names (a combobox, or a control with
  // aria-haspopup="listbox", by aria-controls / aria-owns) is also where that picker is, wherever the page renders it (a
  // list in a portal at the end of the body is in its picker's dialog); it keeps its own surroundings too. Any other
  // element that names a list re-homes nothing.
  const owners = new Map();
  const picker = at => `${at.getAttribute?.('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('combobox')
    || `${at.getAttribute?.('aria-haspopup') ?? ''}`.trim().toLowerCase() === 'listbox';
  const ownerOf = node => {
    if (!node?.id || !node.matches?.('[role~="listbox"]')) return null;
    if (owners.has(node)) return owners.get(node);
    let owner = null;
    const root = node.getRootNode?.() ?? node.ownerDocument;
    for (const named of root?.querySelectorAll?.('[aria-controls], [aria-owns]') ?? []) {
      if (node.contains(named) || !picker(named)) continue;
      if (`${named.getAttribute('aria-controls') ?? ''} ${named.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).includes(node.id)) { owner = named; break; }
    }
    owners.set(node, owner);
    return owner;
  };
  const up = node => node?.assignedSlot ?? node?.parentElement ?? node?.getRootNode?.()?.host ?? null;
  const doc = first?.ownerDocument ?? (typeof document === 'object' ? document : null);
  // (The page is asked for its menus only when a node's own ancestors hold one, or two modals have to be weighed.)
  const found = shared ?? {};
  const menuTiesNow = () => (found.menuTies ??= (__APC_MENU_OPENERS__)(doc, query => doc.querySelectorAll(query), each => each.getClientRects().length > 0, menuShown));
  if (found.weighed === undefined) found.weighed = word === 'dialog' && doc ? (__APC_FRONT_DIALOGS__)(doc, query => doc.querySelectorAll(query), each => each.getClientRects().length > 0, true, menuTiesNow) : null;
  const weighed = found.weighed;
  const behind = weighed !== null && weighed.census.length >= 2 ? weighed.census.filter(modal => !weighed.front.includes(modal)) : [];
  const holds = (outer, inner) => { for (let at = inner, depth = 0; at && depth < 400; at = up(at), depth += 1) if (at === outer) return true; return false; };
  const touches = (modals, dialog) => modals.some(modal => holds(modal, dialog) || holds(dialog, modal));
  return [first, ...rest].map(node => {
    if (!node) return false;
    if (word === 'frame') return node.ownerDocument?.defaultView?.parent !== node.ownerDocument?.defaultView;
    const regions = new Set(), dialogs = [];
    // Its own ancestors, and its picker's where its list has one: both sets of surroundings count.
    const seen = new Set(), stack = [[node, 0]];
    while (stack.length > 0) {
      const [at, depth] = stack.pop();
      if (!at || depth >= 200 || seen.has(at)) continue;
      seen.add(at);
      for (const [name, selector] of Object.entries(selectors)) if (at.matches?.(selector)) { regions.add(name); if (name === 'dialog') dialogs.push(at); }
      const owner = ownerOf(at) ?? (doc && at.matches?.(selectors.menu) && menuTiesNow().menuOf(at) === at ? menuTiesNow().openerOf(at) : null);
      if (owner) stack.push([owner, depth + 1]);
      stack.push([up(at), depth + 1]);
    }
    if (word === 'page') return !['dialog', 'menu', 'main', 'nav', 'aside'].some(name => regions.has(name));
    if (word === 'main') return regions.has('main') && !regions.has('dialog') && !regions.has('nav') && !regions.has('menu');
    if (word === 'dialog' && behind.length > 0) return dialogs.some(dialog => !touches(behind, dialog) || touches(weighed.front, dialog));
    return regions.has(word);
  });
};
/** The same text for a reader that already holds the one function under a name of its own (one copy a reader). */
export const withinRegionInPageSharing = (name, menus) => `${withinRegionInPageText}`.replace('(__APC_FRONT_DIALOGS__)', () => name).replace('(__APC_MENU_OPENERS__)', () => menus);
export const withinRegionInPage = new Function(`return (${`${withinRegionInPageText}`.replace('(__APC_FRONT_DIALOGS__)', () => frontDialogsSource())
  .replace('(__APC_MENU_OPENERS__)', () => menuOpenersSource())});`)();

// A visible-region inventory, independent of whether the requested phrase is
// present. null is deliberately different from a proven absent region.
export function withinRegionPresentInDocument(word) {
  if (word === 'page') return true;
  if (word === 'frame') return window.parent !== window;
  const selector = {
    dialog: 'dialog[open], [role~="dialog"], [role~="alertdialog"], [aria-modal="true"]',
    menu: '[role~="menu"], [role~="menubar"]',
    main: 'main, article, [role~="main"]',
    nav: 'nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]',
    aside: 'aside, [role~="complementary"]',
  }[word];
  if (!selector) return null;
  const roots = [document];
  let budget = 100_000;
  for (let at = 0; at < roots.length; at += 1) {
    for (const node of roots[at].querySelectorAll('*')) {
      if (--budget < 0) return null;
      if (node.shadowRoot) {
        if (roots.length >= 2_000) return null;
        roots.push(node.shadowRoot);
      }
      if (node.matches(selector) && node.getClientRects().length > 0
        && (typeof node.checkVisibility !== 'function' || node.checkVisibility({ visibilityProperty: true, opacityProperty: true }))) return true;
    }
  }
  return false;
}
