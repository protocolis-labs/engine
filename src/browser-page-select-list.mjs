// CARDSELECT0812 F2 (a reviewer's design, 8 Dec 2026): THE PAGE'S OWN LIST for a select a person cannot press.
//
// Some pages keep a native <select> as a DISPLAY only: React-controlled with a no-op change handler, `pointer-events: none`,
// under the widget's own empty overlay, and the choice is made in a sibling list of rows the widget draws (Handwrytten's
// Add a Card: the select is put back after every write; only a click on the widget opens its list, and only a row's click
// chooses). For such a select, after an ordinary write was read back as PUT BACK, the driver presses the way a person
// does: once at the select's own point (it lands on whatever the page put there), then on the row whose words are the
// wanted option's. Conditions, all required (DESIGN.md F2):
//   1. A person cannot press the select itself (the element at its centre is not it, or it has no box).
//   2. One trusted press at its centre, only on the widget's OWN cover (a reviewer's review: an element inside the select's
//      own widget, no control and inside none; main frame only; the driver's own click on its handle at that point);
//      with no box, on its widget's one trigger (a combobox / has-popup / button in the
//      nearest ancestor, three up at most, holding no other box; else the one visible element there showing the
//      select's current option's words). None or several: nothing is pressed.
//   3. A list that MIRRORS the select: rows whose words are the select's own options' words in its order (its first
//      option may be absent; rows a pointer cannot press are headings), the wanted row unique, no row a link, a button
//      or a box. Near the select first, then the document (a portal). Polled up to 1.5 s. Already open: no first press.
//   4. One trusted press on the wanted row (scrolled into its list's view; the driver's own hit test).
//   5. Confirmed only by the select, by the caller's own read-back.
// Anything missing: nothing more is pressed. The callers use it only for a value the agent may read. No value, option
// text or choice leaves this module: it answers { pressed, chosen } and nothing else.

import { controlActivationInfo } from './browser-page-surface-actions.mjs';

export const SELECT_LIST_WAIT_MS = 1_500;

// One self-contained page function (the caller's reads run it where they run): `state` reads the select, `trigger` finds
// a no-box select's one trigger, `row` finds the wanted row of a mirroring list (open only, when asked).
export function selectListRead(select, { op, wanted = -1, open = false, held, point } = {}) {
  // (Page words and the select's own words, compared: the one rule's step, src/pure/compared-text.mjs, then spaces folded.)
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim();
  if (!select || select.localName !== 'select' || select.isConnected !== true || select.multiple) return null;
  const doc = select.ownerDocument;
  const view = doc.defaultView;
  const texts = [...select.options].map(option => norm(option.label || option.text));
  const shown = element => {
    const style = view.getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
  };
  const BOX = 'input, select, textarea, button, a[href], [role="button"], [role="link"], [contenteditable="true"]';
  // A list's rows: its element children, headings (no pointer) aside; the list mirrors the select's option words in order.
  const rowsOf = list => [...list.children].filter(row => view.getComputedStyle(row).pointerEvents !== 'none');
  const mirrors = list => {
    // (A child count that cannot match is passed over before any style is read.)
    const count = list.children.length;
    if (count < 2 || count < texts.length - 1 || count > texts.length + 50) return null;
    if (list === select || select.contains(list) || list.contains(select)) return null;
    const rows = rowsOf(list);
    if (rows.length < 2 || rows.length > 1_000 || rows.some(row => row.localName === 'option' || row.localName === 'optgroup')) return null;
    const words = rows.map(row => norm(row.textContent));
    const offset = words.length === texts.length ? 0 : words.length === texts.length - 1 ? 1 : -1;
    if (offset < 0 || words.some((word, index) => word !== texts[index + offset])) return null;
    if (rows.some(row => row.matches(BOX) || row.querySelector(BOX) !== null)) return null;
    return { rows, offset };
  };
  // A list is open when none of its rows' holders clips it to nothing (a closed list may keep its rows, clipped to a 0 px
  // box) and the list itself has a box.
  const isOpen = list => {
    if (!shown(list)) return false;
    for (let node = list; node && node !== doc.documentElement; node = node.parentElement) {
      const style = view.getComputedStyle(node);
      if (style.display === 'none' || style.visibility === 'hidden') return false;
      const rect = node.getBoundingClientRect();
      if ((style.overflowY !== 'visible' || style.overflowX !== 'visible') && (rect.height < 1 || rect.width < 1)) return false;
    }
    return true;
  };
  const listsIn = scope => {
    const found = [];
    const all = scope.querySelectorAll('*');
    if (all.length > 20_000) return null;
    for (const element of all) { const mirror = mirrors(element); if (mirror) found.push({ list: element, ...mirror }); }
    return found;
  };
  // The nearest mirroring list: in the select's ancestors (closest first, five up), then the whole document (a portal).
  const nearestLists = () => {
    let scope = select.parentElement;
    for (let depth = 0; scope && depth < 5; depth += 1, scope = scope.parentElement) {
      const found = listsIn(scope);
      if (found === null) return null;
      if (found.length) return found;
    }
    return listsIn(doc.body ?? doc.documentElement);
  };
  // The select's own widget: its nearest ancestor (three up at most) that holds this select and no other box.
  const ownScope = () => {
    let scope = null;
    for (let node = select.parentElement, depth = 0; node && depth < 3; node = node.parentElement, depth += 1) {
      if (node.querySelectorAll('input, select, textarea').length !== 1) break;
      scope = node;
    }
    return scope;
  };
  const atCentre = () => {
    const rect = select.getBoundingClientRect();
    const root = select.getRootNode();
    return (typeof root.elementFromPoint === 'function' ? root : doc).elementFromPoint(rect.left + rect.width / 2, rect['top'] + rect.height / 2);
  };
  // A hit in the same ancestor is not proof of ownership. Prefer an actual
  // label or IDREF; otherwise accept just the widget's sole plain overlay.
  const ownCover = () => {
    const hit = atCentre();
    if (!hit || hit === select || select.contains(hit) || hit.contains(select) || select.disabled
      || hit.closest('dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [role~="banner"], [inert]')) return null;
    const label = hit.closest('label');
    const control = hit.closest(BOX);
    const trigger = control ?? label ?? hit;
    // Submitters, links and controls belonging to another field are never triggers.
    if (label && label.control !== select || control && !control.matches('button[type="button"], [role="button"]')
      || control?.matches('a[href], input, select, textarea, button:not([type="button"])')) return null;
    const root = select.getRootNode();
    const refers = (from, to) => !!to.id && root.getElementById(to.id) === to && ['aria-controls', 'aria-owns']
      .some(attr => (from.getAttribute(attr) ?? '').split(/\s+/u).includes(to.id));
    const scope = select.parentElement;
    const localName = trigger.getAttribute('name');
    const namedHere = localName && (localName === select.name || localName === select.id)
      && scope?.contains(trigger) && scope.querySelectorAll('input, select, textarea').length === 1;
    if ((!control && label?.control === select) || refers(trigger, select) || refers(select, trigger) || namedHere) return hit;
    if (!scope || scope.matches('body, html, form') || scope.querySelectorAll('input, select, textarea').length !== 1
      || control || label || !hit.matches('div, span') || hit.hasAttribute('role') || hit.hasAttribute('tabindex')
      || hit.hasAttribute('aria-label') || hit.hasAttribute('aria-labelledby') || norm(hit.textContent) !== '') return null;
    // Descendants of the select are its options, not trigger candidates.
    return scope.children.length === 2 && hit.parentElement === scope && !hit.childElementCount ? hit : null;
  };
  if (op === 'position') {
    if (!held || !shown(select) || ownCover() !== held) return null;
    const r = select.getBoundingClientRect(), box = held.getBoundingClientRect();
    // The driver's position starts at the padding edge, not the border box.
    const style = view.getComputedStyle(held);
    const x = r.left + r.width / 2 - box.left - (parseInt(style.borderLeftWidth, 10) || 0);
    const y = r.top + r.height / 2 - box.top - (parseInt(style.borderTopWidth, 10) || 0);
    return x >= 0 && y >= 0 && x < box.width && y < box.height ? { x, y } : null;
  }
  if (op === 'admit') {
    if (!held || !point || !shown(select) || ownCover() !== held) return false;
    const { left, top, width, height } = select.getBoundingClientRect();
    return Math.abs(point.x - left - width / 2) <= 1 && Math.abs(point.y - top - height / 2) <= 1
      && select.getRootNode().elementFromPoint(point.x, point.y) === held;
  }
  if (op === 'state') {
    const hasBox = shown(select);
    let pressable = false, cover = false;
    if (hasBox) {
      const at = atCentre();
      pressable = at === select || select.contains(at);
      cover = !pressable && ownCover() !== null;
    }
    return { hasBox, pressable, cover, optionCount: texts.length, selectedIndex: select.selectedIndex,
      wantedValid: Number.isSafeInteger(wanted) && wanted > 0 && wanted < texts.length && texts[wanted] !== '' };
  }
  if (op === 'cover') return shown(select) ? ownCover() : null;
  // (R4 piece 2: the lists that mirror this select, nearest first; selectMirrorInPage below asks which holds a pressed row.)
  if (op === 'lists') return (nearestLists() ?? []).map(({ list }) => list);
  if (op === 'row') {
    if (!(Number.isSafeInteger(wanted) && wanted > 0 && wanted < texts.length) || texts[wanted] === '') return null;
    const lists = nearestLists();
    if (!lists || lists.length !== 1) return null;
    const [{ list, rows, offset }] = lists;
    const index = wanted - offset;
    if (index < 0 || index >= rows.length) return null;
    // The wanted row unique by its words.
    if (rows.filter(row => norm(row.textContent) === texts[wanted]).length !== 1) return null;
    if (open && !isOpen(list)) return null;
    return rows[index];
  }
  if (op === 'trigger') {
    if (shown(select)) return null;
    const scope = ownScope();
    if (!scope) return null;
    const lists = nearestLists() ?? [];
    const inList = element => lists.some(({ list }) => list.contains(element));
    const marked = [...scope.querySelectorAll('[role="combobox"], [aria-haspopup]:not([aria-haspopup="false"]), button')]
      .filter(element => !inList(element) && shown(element) && !(element.localName === 'button' && `${element.type}`.toLowerCase() === 'submit')
        && !(element.localName === 'input' && `${element.type}`.toLowerCase() === 'submit') && element.closest('a[href]') === null);
    if (marked.length === 1) return marked[0];
    if (marked.length > 1) return null;
    const current = texts[select.selectedIndex] ?? '';
    if (current === '') return null;
    const showing = [...scope.querySelectorAll('*')].filter(element => !inList(element) && element !== select && !select.contains(element)
      && element.closest('a[href]') === null && shown(element) && norm(element.textContent) === current
      && ![...element.children].some(child => norm(child.textContent) === current));
    return showing.length === 1 ? showing[0] : null;
  }
  return null;
}

// The driver's two presses. `select` is the driver's handle of the select, `wanted` the option's place in it, `until` an
// epoch-ms deadline. Answers { pressed, chosen }: chosen when the wanted row was pressed (the caller confirms by reading
// the select back); pressed when anything was pressed at all.
// R4 piece 1 (CARDLADDER item 4): the widget's own cover pressed once, as the routine below presses it (only that cover,
// the main frame only, through its handle at the select's centre, so the driver's hit test at press time refuses when
// anything else is there by then). For a press the agent asked of the select itself (clickPhrase) that the ordinary path
// refused as covered: the list opens as a person's press opens it. { pressed } only; nothing is chosen.
// R4 piece 2 (CARDLADDER item 4): the select a pressed row's page-drawn list mirrors, read before an act and again after it,
// so that a row press that changed it is said ("no change seen near the control" was the reply). Self-contained in the page
// with `read` (selectListRead) given by the caller. Without `at`: the select whose nearest mirroring list holds `node`, of the
// selects a person cannot press themselves (hidden, or covered); with `at`: that select again, by its place. Its name (its
// aria-label, its label, else its prompt option's words), its chosen index and its option count: never a value.
export function selectMirrorInPage(node, { at } = {}, read) {
  const doc = node?.ownerDocument ?? globalThis.document;
  if (!doc || typeof read !== 'function') return null;
  const selects = [...doc.querySelectorAll('select')].slice(0, 64);
  const words = value => `${value ?? ''}`.split(/\s+/u).filter(Boolean).join(' ').slice(0, 60);
  const nameOf = select => {
    const prompt = [...select.options].find(option => option.value === '');
    return words(select.getAttribute('aria-label')) || words([...(select.labels ?? [])].map(label => label.textContent).join(' '))
      || words(prompt?.label || prompt?.text) || '';
  };
  const facts = (select, place) => ({ at: place, name: nameOf(select), index: select.selectedIndex, count: select.options.length });
  if (Number.isSafeInteger(at)) return selects[at] ? facts(selects[at], at) : null;
  if (!node || node.nodeType !== 1 || node.localName === 'select' || node.closest('select')) return null;
  for (const [place, select] of selects.entries()) {
    const state = read(select, { op: 'state', wanted: 1 });
    if (!state || state.pressable) continue;
    const lists = read(select, { op: 'lists' });
    if (Array.isArray(lists) && lists.some(list => list.contains(node))) return facts(select, place);
  }
  return null;
}

export async function pressSelectOwnCover({ select, until, signal }) {
  const left = () => until - Date.now();
  if (typeof select?.evaluate !== 'function' || left() <= 0) return { pressed: false };
  const state = await select.evaluate(selectListRead, { op: 'state', wanted: 1 }).catch(() => null);
  if (!state?.hasBox || state.pressable || !state.cover) return { pressed: false };
  const frame = await select.ownerFrame?.().catch(() => null);
  if (!frame || typeof frame.parentFrame !== 'function' || frame.parentFrame() !== null) return { pressed: false };
  const handle = await select.evaluateHandle(selectListRead, { op: 'cover', wanted: 1 }).catch(() => null);
  const cover = handle?.asElement?.() ?? null;
  if (!cover) { await handle?.dispose?.().catch(() => {}); return { pressed: false }; }
  try {
    if (typeof cover.clickWithAdmission !== 'function') return { pressed: false };
    const position = await select.evaluate(selectListRead, { op: 'position', held: cover });
    if (!position) return { pressed: false };
    const admit = async point => {
      if (signal?.aborted || left() <= 0) return false;
      const facts = await select.evaluate(controlActivationInfo).catch(() => null);
      const layer = facts?.coveredBy;
      if (!facts?.covered || facts.closedCover || !layer || layer.modal !== false || layer.consent !== false || layer.dialog !== undefined) return false;
      const owns = await select.evaluate(selectListRead, { op: 'admit', held: cover, point: point ?? facts.point }).catch(() => false);
      return owns === true && !signal?.aborted && left() > 0;
    };
    await cover.clickWithAdmission(admit, { position, timeout: Math.max(1, Math.min(1_500, left())) });
    return { pressed: true };
  } catch { return { pressed: false }; } finally { await cover.dispose().catch(() => {}); }
}

export async function pressSelectFromPageList({ page, select, wanted, until }) {
  const left = () => until - Date.now();
  const none = { pressed: false, chosen: false };
  if (typeof page?.mouse?.click !== 'function' || typeof select?.evaluate !== 'function' || !Number.isSafeInteger(wanted) || wanted < 1) return none;
  try { await select.scrollIntoViewIfNeeded({ timeout: Math.max(1, Math.min(1_000, left())) }); } catch { /* no box: a trigger below */ }
  const state = await select.evaluate(selectListRead, { op: 'state', wanted }).catch(() => null);
  if (!state || state.pressable || !state.wantedValid) return none;
  const openRow = async () => {
    const handle = await select.evaluateHandle(selectListRead, { op: 'row', wanted, open: true }).catch(() => null);
    const row = handle?.asElement?.() ?? null;
    if (!row) await handle?.dispose?.().catch(() => {});
    return row;
  };
  let row = await openRow();
  let pressed = false;
  if (!row) {
    if (left() <= 200) return none;
    if (state.hasBox) {
      if (!state.cover || !(await pressSelectOwnCover({ select, until })).pressed) return none;
    } else {
      const handle = await select.evaluateHandle(selectListRead, { op: 'trigger', wanted }).catch(() => null);
      const trigger = handle?.asElement?.() ?? null;
      if (!trigger) { await handle?.dispose?.().catch(() => {}); return none; }
      try { await trigger.click({ timeout: Math.max(1, Math.min(1_500, left())) }); } catch { return none; } finally { await trigger.dispose().catch(() => {}); }
    }
    pressed = true;
    const by = Math.min(until, Date.now() + SELECT_LIST_WAIT_MS);
    while (!row && Date.now() < by) {
      await new Promise(resolve => setTimeout(resolve, 100));
      row = await openRow();
    }
    if (!row) return { pressed, chosen: false };
  }
  try {
    if (left() <= 100) return { pressed, chosen: false };
    await row.scrollIntoViewIfNeeded({ timeout: Math.max(1, Math.min(1_000, left())) }).catch(() => {});
    await row.click({ timeout: Math.max(1, Math.min(1_500, left())) });
    return { pressed: true, chosen: true };
  } catch { return { pressed, chosen: false }; } finally { await row.dispose().catch(() => {}); }
}
