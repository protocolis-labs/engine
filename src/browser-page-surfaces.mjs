// POSITION (0.10.5 row 5): the surfaces of a page, one shape: A SURFACE WITH NO NAMED CONTROLS INSIDE IT, where a
// person points rather than names (a drawing canvas, a diagram or chart drawn as an svg, a map's application region).
//
// A surface is a visible <canvas>, an outermost <svg> or an element whose role is `application`, at least 48×48 CSS px,
// not itself inside a control (an icon in a button is the button's) and not marked decorative on itself (aria-hidden,
// or the role presentation or none). An svg holding a control that has a name is that control's drawing, not a surface
// (an svg with its own `img` role keeps its children as its picture, as ARIA reads them). An application region is a
// surface whatever it holds (routing seat, ROW 5 BUILT (2)): a drawing app's or a map's region carries its own toolbar
// and zoom buttons, and a point ON one of those named controls is refused by its name, never pressed.
// Each is named by its accessible name (aria-labelledby, aria-label, an svg's own <title>, title); a surface with none
// is "<kind> <n>" ("canvas 1", "svg 2", "region 1"), where n counts ONLY the visible surfaces of that kind that have no
// accessible name, in the page's order (the document, then each open shadow root, as describe orders everything).
//
// ONE function, copied into every page read that names a surface (describe's facts, image's scene, the positional
// act), each giving it the same open-shadow query (src/browser-page-open-roots.mjs: `all`), so the three agree on
// every name. Page-copied: it reads nothing outside its arguments but the browser's own globals.
export function pageSurfaces(all) {
  const MIN = 48;
  const SCAN = 2_000;
  const AROUND = 'a[href], area[href], button, label, summary, select, [role~="button"], [role~="link"], [role~="menuitem"], [role~="menuitemcheckbox"], [role~="menuitemradio"], [role~="tab"], [role~="option"], [role~="checkbox"], [role~="radio"], [role~="switch"]';
  const INSIDE = 'a[href], area[href], button, input, select, textarea, summary, [contenteditable]:not([contenteditable="false"]), [role~="button"], [role~="link"], [role~="menuitem"], [role~="menuitemcheckbox"], [role~="menuitemradio"], [role~="tab"], [role~="option"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="slider"], [role~="spinbutton"], [role~="textbox"], [role~="combobox"], [role~="searchbox"]';
  const tidy = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const rolesOf = node => `${node.getAttribute('role') ?? ''}`.trim().toLowerCase().split(/\s+/u);
  const tagOf = node => `${node.localName ?? node.tagName ?? ''}`.toLowerCase();
  const kindOf = node => {
    const tag = tagOf(node);
    if (tag === 'canvas') return 'canvas';
    if (tag === 'svg') return 'svg';
    return rolesOf(node).includes('application') ? 'region' : null;
  };
  const byIds = node => {
    const root = typeof node.getRootNode === 'function' ? node.getRootNode() : null;
    const parts = [];
    for (const id of `${node.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)) {
      const named = (root && typeof root.getElementById === 'function' ? root.getElementById(id) : null) ?? document.getElementById(id);
      const text = named ? tidy(named.textContent) : '';
      if (text) parts.push(text);
    }
    return tidy(parts.join(' '));
  };
  const ownTitle = node => {
    for (const child of node.children ?? []) if (tagOf(child) === 'title') return tidy(child.textContent);
    return '';
  };
  // The surface's accessible name, as a person's reader gives it.
  const nameOf = node => (byIds(node) || tidy(node.getAttribute('aria-label')) || (tagOf(node) === 'svg' ? ownTitle(node) : '')
    || tidy(node.getAttribute('title'))).slice(0, 80);
  // A control's name, as far as a surface's test needs it: any words it is given or shows.
  const controlNamed = node => Boolean(tidy(node.getAttribute('aria-label')) || byIds(node) || tidy(node.getAttribute('title'))
    || tidy(node.getAttribute('alt')) || tidy(node.textContent) || (typeof node.querySelector === 'function' && node.querySelector('img[alt]:not([alt=""]), title') !== null));
  const shown = node => (typeof node.checkVisibility === 'function' ? node.checkVisibility({ visibilityProperty: true, checkVisibilityCSS: true }) : true);
  const found = [];
  const counted = { canvas: 0, svg: 0, region: 0 };
  for (const node of all('canvas, svg, [role~="application"]', SCAN)) {
    const kind = kindOf(node);
    // The tests that read no layout first (an icon in a button never costs a box read), then the box, then the rest.
    if (kind === null || node.getAttribute('aria-hidden') === 'true') continue;
    const roles = rolesOf(node);
    if (roles.includes('presentation') || roles.includes('none')) continue;
    if (kind === 'svg' && node.parentElement && typeof node.parentElement.closest === 'function' && node.parentElement.closest('svg') !== null) continue;
    if (typeof node.closest === 'function' && node.closest(AROUND) !== null) continue;
    const rect = node.getBoundingClientRect();
    if (!(rect.width >= MIN && rect.height >= MIN)) continue;
    if (!shown(node)) continue;
    if (kind === 'svg' && !rolesOf(node).includes('img')) {
      let holds = false;
      for (const inner of node.querySelectorAll(INSIDE)) { if (controlNamed(inner)) { holds = true; break; } }
      if (holds) continue;
    }
    const name = nameOf(node);
    if (name) { found.push({ node, kind, name, numbered: false, box: { x: rect.left, y: rect.top, width: rect.width, height: rect.height } }); continue; }
    counted[kind] += 1;
    found.push({ node, kind, name: `${kind} ${counted[kind]}`, numbered: true, box: { x: rect.left, y: rect.top, width: rect.width, height: rect.height } });
  }
  return found;
}
