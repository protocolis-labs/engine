// ONTOP01015 (0.10.15 item 1, "what is on top"; the build brief ON-TOP-BUILD-BRIEF.md, D8). WHERE A MENU IS: where its
// opener is, as a picker's list already is where its picker is (src/browser-page-within-scope.mjs, REL0105 PICKER).
//
// A page draws a menu wherever it likes: very often at the end of the body, outside the dialog its opener is in. Read by
// its own ancestors alone, such a menu is in no dialog: `within:"dialog"` refused its items, and a look that works in the
// dialog in front left them out. One function says which menus are tied to which opener, for every reader that asks.
//
// A MENU OPENER is an element that says it opens a menu: aria-haspopup="menu" or "true". A menu is tied to an opener
//   by naming    the opener names the menu (aria-controls or aria-owns holds the menu's id), in the same root, and is
//                not inside it;
//   by its press only where the engine's own press showed it (`shown`, kept by the kernel for the document: the opener a
//                press expanded while that menu appeared, by the opener's own words, and THAT menu, by its first items'
//                words): exactly one menu opener outside every menu is expanded, it is that one, and a visible menu
//                that stands untied outside every opener shows those same first items. With no such press, only naming
//                ties: an opener left expanded, or a menu the page shows on its own, ties nothing. (Round 2 of the
//                verify, N4: an opener the page leaves expanded after its menu closed does not take a later menu that
//                is another one.)
// An opener INSIDE a menu belongs to that menu, so a submenu does not untie the first: where the untied menus are a chain
// (each one but the last holds one expanded opener), they are all where the first opener is.
// A menu with no opener is tied to nothing. Two expanded openers outside every menu, with no naming: nothing is tied.
//
// Returns { any, openerOf(node), menuOf(node) }: whether any menu is tied at all; for a node inside a tied menu, that menu's opener and the menu itself (the
// innermost tied menu that holds the node); null for every other node. With `learn` it answers what a press would have
// to have shown instead: { opener, items } for the one expanded opener and the one untied menu (its first items' words),
// or null. Bounds: 12 shown menus and 12 shown expanded openers counted (2,000 looked at each: hidden ones are passed
// over); 4,000 naming elements per menu's root.
// (Self-contained: a page function inlines its source; `all(selector)` and `visible(node)` are its reader's own.)
export function menuOpenersInPage(doc, all, visible, shown = null, learn = false) {
  const none = { any: false, openerOf: () => null, menuOf: () => null };
  const menus = [];
  let seen = 0;
  for (const menu of all('[role~="menu"]')) {
    if ((seen += 1) > 2_000 || menus.length >= 12) break;
    if (visible(menu)) menus.push(menu);
  }
  if (menus.length === 0) return learn ? null : none;
  const up = node => node?.assignedSlot ?? node?.parentElement ?? node?.getRootNode?.()?.host ?? null;
  const holds = (outer, node) => { for (let at = node, depth = 0; at && depth < 400; at = up(at), depth += 1) if (at === outer) return true; return false; };
  const opens = node => ['menu', 'true'].includes(`${node.getAttribute?.('aria-haspopup') ?? ''}`.trim().toLowerCase());
  const words = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/[\s\u00a0]+/gu, ' ').trim().slice(0, 120);
  const said = node => words(node.getAttribute('aria-label')) || words(node.textContent);
  const ties = new Map();
  for (const menu of menus) {
    if (!menu.id) continue;
    let looked = 0;
    for (const named of (menu.getRootNode?.() ?? doc).querySelectorAll?.('[aria-controls], [aria-owns]') ?? []) {
      if ((looked += 1) > 4_000) break;
      if (!opens(named) || holds(menu, named)) continue;
      if (`${named.getAttribute('aria-controls') ?? ''} ${named.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).includes(menu.id)) { ties.set(menu, named); break; }
    }
  }
  if (shown !== null || learn) {
    const expanded = [];
    let counted = 0;
    for (const opener of all('[aria-haspopup][aria-expanded="true"]')) {
      if ((counted += 1) > 2_000 || expanded.length >= 12) break;
      if (opens(opener) && visible(opener)) expanded.push(opener);
    }
    const named = new Set(ties.values());
    const inMenu = node => menus.find(menu => holds(menu, node)) ?? null;
    const first = expanded.filter(opener => !named.has(opener) && inMenu(opener) === null);
    const loose = menus.filter(menu => !ties.has(menu) && !expanded.some(opener => holds(opener, menu)) && !menus.some(other => other !== menu && holds(other, menu)));
    const inner = expanded.filter(opener => !named.has(opener) && loose.includes(inMenu(opener)));
    const chained = loose.length === 1 ? inner.length === 0 : inner.length === loose.length - 1 && new Set(inner.map(inMenu)).size === inner.length;
    const pair = first.length === 1 && loose.length >= 1 && chained ? first[0] : null;
    const firstItems = menu => {
      const items = [];
      for (const item of menu.querySelectorAll('[role~="menuitem"], [role~="menuitemcheckbox"], [role~="menuitemradio"]')) {
        if (items.length >= 6) break;
        const text = said(item);
        if (text) items.push(text);
      }
      return items;
    };
    if (learn) {
      if (pair === null || loose.length !== 1) return null;
      return { opener: said(pair), items: firstItems(loose[0]) };
    }
    if (pair !== null && typeof shown?.opener === 'string' && shown.opener !== '' && said(pair) === shown.opener
      && Array.isArray(shown.items) && shown.items.length > 0 && loose.some(menu => firstItems(menu).join('\n') === shown.items.join('\n'))) for (const menu of loose) ties.set(menu, pair);
  }
  if (ties.size === 0) return none;
  const menuOf = node => {
    let found = null;
    for (const menu of ties.keys()) if (holds(menu, node) && (found === null || holds(found, menu))) found = menu;
    return found;
  };
  return { any: true, openerOf: node => { const menu = menuOf(node); return menu === null ? null : ties.get(menu); }, menuOf };
}

// Whether what a press showed is that menu: one of the menu's first items is among the lines that appeared with the press.
// (`learned` is menuOpenersInPage's answer with `learn`; `appeared` is the press reply's own text of what appeared.)
export function menuShownByPress(learned, appeared) {
  const words = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/[\s\u00a0]+/gu, ' ').trim().toLowerCase();
  if (learned === null || typeof learned !== 'object' || typeof learned.opener !== 'string' || learned.opener === '' || !Array.isArray(learned.items)) return null;
  const lines = words(Array.isArray(appeared) ? appeared.join(' \u00b7 ') : appeared);
  if (lines === '') return null;
  return learned.items.some(item => typeof item === 'string' && words(item).length >= 2 && lines.includes(words(item)))
    ? { opener: learned.opener, items: learned.items.filter(item => typeof item === 'string').slice(0, 6) } : null;
}

/** The text a reader's builder puts in place of __APC_MENU_OPENERS__: (doc, all, visible, shown?, learn?) => the answer. */
export const menuOpenersSource = () => `(${menuOpenersInPage})`;
