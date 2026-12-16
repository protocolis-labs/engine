// Bounded controls and what a key leaves focused (2026-09-27). A slider, a
// spin button, a number box or a range input holds values between its limits
// (aria-valuemin/aria-valuemax, the input's min/max) — and a slider's thumb
// no further than its neighbour's (a price range's lower thumb stops at the
// upper one). A fill, a key or a drag that asks past a limit leaves the
// control at it, and the page says nothing: the answer says it (`atLimit`,
// with the limits and the neighbour that blocks it), never a value the
// control does not hold. A key moves the focus or the selection somewhere
// (a grid's cell, a menu's item, a list's option): the answer says where, a
// cell by its row's and its column's header words.
//
// The page side is read in the kernel's isolated world only (the runtime's
// #isolatedOnlyRead): never the page's own world, and nothing is ever set by
// script. What the page shows of a secret is masked by the secret display
// contract, as every read of APC's is.
import { composeSecretPageFunction, gatherSurfaceFacts } from './browser-kernel-surface-model.mjs';

export const BOUNDED_SCHEMA = 'apc-bounded.v1';
const frozen = value => Object.freeze(value);

// ---------------------------------------------------------------------------
// The page side. One source, composed with the secret display contract and
// the surface model's look (a field named by fill is found again by its place
// among the look's fields, its label and its kind).

// ONTOP01015 (what is on top, D10: what a key leaves focused, `where` below; written here because a page function's comments
// travel with its text). The focus says the DIALOG it is in, by the dialog's own name (what names it, its label, its heading,
// else its first line; masked as any label is). And it says `behind: true` when a dialog is in front (the one function of
// src/pure/dialogs-in-front.mjs), the focused control is outside every dialog in front, and something else is drawn over
// its middle: Tab has walked out of the top dialog onto a control a person cannot see. A control that is itself what is hit
// there (a menu the dialog draws elsewhere) is not behind.
function boundedInDocumentSource(input = {}) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const gather = __APC_GATHER__;
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const roleOf = element => `${element?.getAttribute?.('role') ?? ''}`.split(/\s+/u).filter(Boolean)[0] ?? '';
  const byId = (element, id) => element.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id);
  const said = element => {
    try { return norm(secret.redact(element, { rendered: true })); } catch { return ''; }
  };
  // A control's name as a person hears it: what labels it, its label, its
  // own words (a cell's, an item's), its title.
  const nameOf = element => {
    if (!element) return '';
    const lent = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 6)
      .map(id => byId(element, id)).filter(Boolean).map(said).join(' ');
    // (A box's or an editor's own words are what was typed, never its name.)
    // (Nor is a container's whole text: only a short one of its own.)
    const own = ['INPUT', 'SELECT', 'TEXTAREA'].includes(element.tagName) || element.isContentEditable
      || ['textbox', 'searchbox', 'combobox'].includes(roleOf(element)) || norm(element.textContent).length > 200 ? '' : said(element);
    return norm(lent) || norm(element.getAttribute('aria-label')) || norm([...(element.labels ?? [])].map(said).join(' '))
      || own || norm(element.getAttribute('title')) || norm(element.getAttribute('placeholder'));
  };
  const numberOf = value => {
    const number = Number.parseFloat(`${value ?? ''}`.replace(/,/gu, ''));
    return Number.isFinite(number) ? number : null;
  };
  const BOUNDED = '[role~="slider"], [role~="spinbutton"], input[type="range"], input[type="number"]';
  // A bounded control as it stands: its value and limits, and — a slider's
  // thumb beside others in one widget — each neighbour's name and value.
  // (A box that holds a secret or a card's, an account's number says none of
  // it: its kind and name only.)
  const secretOf = element => {
    try { return Boolean(secret.protectedField(element) || secret.classify(element)); } catch { return true; }
  };
  const boundedOf = element => {
    if (!element?.matches?.(BOUNDED)) return null;
    const native = element.tagName === 'INPUT';
    const kind = native ? (element.type === 'range' ? 'slider' : 'number') : roleOf(element) === 'spinbutton' ? 'spinbutton' : 'slider';
    if (secretOf(element)) return { kind, name: nameOf(element).slice(0, 80), masked: true };
    const value = numberOf(native ? element.value : element.getAttribute('aria-valuenow'));
    const out = { kind, name: nameOf(element).slice(0, 80), value,
      min: numberOf(native ? element.getAttribute('min') : element.getAttribute('aria-valuemin')),
      max: numberOf(native ? element.getAttribute('max') : element.getAttribute('aria-valuemax')),
      ...(numberOf(element.getAttribute('step')) !== null ? { step: numberOf(element.getAttribute('step')) } : {}),
      ...(element.getAttribute('aria-valuetext') ? { text: norm(element.getAttribute('aria-valuetext')).slice(0, 40) } : {}) };
    if (kind === 'slider') {
      // Its widget: the nearest part (four levels up at most) that holds two
      // or three thumbs.
      for (let node = element.parentElement, depth = 0; node && depth < 4; node = node.parentElement, depth += 1) {
        const thumbs = [...node.querySelectorAll('[role~="slider"], input[type="range"]')];
        if (thumbs.length > 3) break;
        if (thumbs.length >= 2) {
          out.neighbours = thumbs.filter(thumb => thumb !== element && !secretOf(thumb)).map(thumb => ({ name: nameOf(thumb).slice(0, 80),
            value: numberOf(thumb.tagName === 'INPUT' ? thumb.value : thumb.getAttribute('aria-valuenow')) }));
          break;
        }
      }
    }
    return out;
  };
  const activeElement = () => {
    let active = document.activeElement;
    for (let depth = 0; active?.shadowRoot?.activeElement && depth < 20; depth += 1) active = active.shadowRoot.activeElement;
    return active && active !== document.body && active !== document.documentElement ? active : null;
  };
  const CELL = '[role~="gridcell"], [role~="cell"], [role~="columnheader"], [role~="rowheader"], td, th';
  const ROW = '[role~="row"], tr';
  const GRID = '[role~="grid"], [role~="treegrid"], [role~="table"], table';
  const header = element => norm(nameOf(element).replace(/[▲▼↑↓⇅↕⬍]/gu, '')).slice(0, 60);
  // A row's cells in its order, each with its column (aria-colindex, else
  // its place counted by colspans).
  const cellsOf = row => {
    const cells = [...row.querySelectorAll(CELL)].filter(cell => cell.closest(ROW) === row);
    let at = 1;
    return cells.map(cell => {
      const column = numberOf(cell.getAttribute('aria-colindex')) ?? at;
      at = column + Math.max(1, numberOf(cell.getAttribute('colspan')) ?? 1);
      return { cell, column };
    });
  };
  // A cell by its words, its row's header words and its column's.
  const cellOf = cell => {
    const row = cell.closest(ROW);
    const grid = cell.closest(GRID);
    if (!row || !grid) return null;
    const cells = cellsOf(row);
    const column = cells.find(entry => entry.cell === cell)?.column ?? null;
    const rows = [...grid.querySelectorAll(ROW)].filter(one => one.closest(GRID) === grid).slice(0, 2_000);
    const headRow = rows.find(one => cellsOf(one).length > 0 && cellsOf(one).every(entry => entry.cell.matches('[role~="columnheader"], th')));
    const heading = headRow && column !== null ? cellsOf(headRow).find(entry => entry.column === column)?.cell : null;
    const rowHead = cells.find(entry => entry.cell.matches('[role~="rowheader"], th') && entry.cell !== cell)?.cell
      ?? (cells[0] && cells[0].cell !== cell && row !== headRow ? cells[0].cell : null);
    const rowIndex = numberOf(row.getAttribute('aria-rowindex')) ?? rows.indexOf(row) + 1;
    return { cell: said(cell).slice(0, 120), ...(heading ? { column: header(heading) } : {}),
      ...(rowHead ? { row: said(rowHead).slice(0, 80) } : {}), ...(row === headRow ? { header: true } : {}),
      at: { row: rowIndex, column } };
  };
  const STATES = ['checked', 'selected', 'expanded', 'pressed', 'current'];
  // What holds the focus (or the item it points at: aria-activedescendant),
  // as a person hears it; the selected item of the list, grid or tab list
  // it is in.
  const focusOf = active => {
    if (!active) return { none: true };
    if (active.tagName === 'IFRAME') return { frame: norm(active.getAttribute('title') ?? active.getAttribute('name') ?? '').slice(0, 60) || true };
    const pointed = `${active.getAttribute('aria-activedescendant') ?? ''}`.trim();
    const item = pointed ? byId(active, pointed) : null;
    const element = item ?? active;
    const role = roleOf(element) || ({ A: 'link', BUTTON: 'button', SELECT: 'combobox', TEXTAREA: 'textbox', TD: 'cell', TH: 'columnheader', LI: 'listitem' }[element.tagName]
      ?? (element.tagName === 'INPUT' ? ({ checkbox: 'checkbox', radio: 'radio', range: 'slider', number: 'spinbutton' }[element.type] ?? 'textbox')
        : element.tagName.toLowerCase()));
    const out = { role, name: nameOf(element).slice(0, 120) };
    for (const state of STATES) {
      const value = element.getAttribute(`aria-${state}`);
      if (value === 'true' || (state === 'current' && value && value !== 'false')) out[state] = true;
    }
    if (element.tagName === 'INPUT' && ['checkbox', 'radio'].includes(element.type)) out.checked = element.checked === true;
    if (item) out.via = 'activedescendant';
    if (element.matches(CELL) || element.closest('[role~="gridcell"], [role~="cell"], td, th')) {
      const cell = cellOf(element.matches(CELL) ? element : element.closest(CELL));
      if (cell) out.cell = cell;
    }
    const bounded = boundedOf(element);
    if (bounded) out.bounded = bounded;
    // The selected item of what it moves through (a grid, a list, tabs).
    const holder = element.closest('[role~="listbox"], [role~="grid"], [role~="treegrid"], [role~="tablist"], [role~="tree"], [role~="menu"], [role~="menubar"]');
    if (holder && !out.selected) {
      const chosen = holder.querySelector('[aria-selected="true"]');
      if (chosen && chosen !== element) out.selection = nameOf(chosen).slice(0, 120);
    }
    // TYPEAHEAD GAP 3 (0.10.4): a combobox that points at no option (no activedescendant) while its list is open: the
    // option its own listbox (aria-controls / aria-owns, its own or its combobox wrapper's) marks aria-selected.
    if (!item && out.selection === undefined && (roleOf(element) === 'combobox' || element.closest?.('[role~="combobox"]'))) {
      const wrapper = element.closest?.('[role~="combobox"]') ?? element;
      const open = element.getAttribute('aria-expanded') === 'true' || wrapper.getAttribute('aria-expanded') === 'true';
      const ids = [element, wrapper].flatMap(at => `${at.getAttribute('aria-controls') ?? ''} ${at.getAttribute('aria-owns') ?? ''}`
        .split(/\s+/u)).filter(Boolean).slice(0, 6);
      const list = open ? ids.map(id => byId(element, id)).find(at => roleOf(at) === 'listbox') : null;
      const chosen = list?.querySelector('[aria-selected="true"]');
      if (chosen) out.selection = nameOf(chosen).slice(0, 120);
    }
    return out;
  };
  if (input.focused === true) {
    const active = activeElement();
    const fieldKind = () => {
      if (!active) return null;
      if (active.tagName === 'IFRAME') return 'unknown';
      const role = roleOf(active);
      const type = `${active.type ?? active.getAttribute('type') ?? 'text'}`.toLowerCase();
      const field = active.tagName === 'INPUT' ? !['button', 'submit', 'reset', 'image', 'hidden'].includes(type)
        : ['TEXTAREA', 'SELECT'].includes(active.tagName) || active.isContentEditable
          || ['textbox', 'searchbox', 'combobox', 'spinbutton', 'slider', 'checkbox', 'radio', 'switch'].includes(role);
      if (!field) return null;
      if (active.tagName === 'INPUT' && type === 'password') return 'password';
      try {
        const label = nameOf(active);
        const kind = secret.protectedField(active, label) ?? secret.classify(active)?.sensitiveKind ?? secret.personal(active, label);
        if (kind == null) return 'none';
        return ['password', 'api-key', 'access-token', 'refresh-token', 'client-secret', 'private-key', 'secret', 'credential',
          'payment-card', 'personal-address', 'bank-account', 'one-time-code'].includes(kind) ? kind : 'unknown';
      } catch { return 'unknown'; }
    };
    // TYPEAHEAD GAP 3 (0.10.4): a focused combobox's box, beside the focus (never in it, never in a reply): whether it takes
    // typing, and a short digest of its value, so a key that changed the value is never said to have changed nothing.
    const box = (() => {
      if (!active || active.tagName === 'IFRAME' || !(roleOf(active) === 'combobox' || active.closest?.('[role~="combobox"]'))) return null;
      const editable = (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.isContentEditable === true)
        && active.readOnly !== true && active.getAttribute('readonly') === null && active.getAttribute('aria-readonly') !== 'true';
      const value = 'value' in active ? `${active.value ?? ''}` : `${active.textContent ?? ''}`;
      let digest = 2166136261;
      for (const unit of value) { digest ^= unit.codePointAt(0); digest = Math.imul(digest, 16777619) >>> 0; }
      return { editable, value: `${value.length}.${digest.toString(36)}` };
    })();
    const where = (() => {
      if (!active || active.tagName === 'IFRAME') return {};
      const up = node => node.assignedSlot ?? node.parentNode ?? node.host ?? null;
      const within = (outer, node) => { for (let at = node, depth = 0; at && depth < 400; at = up(at), depth += 1) if (at === outer) return true; return false; };
      let dialog = null;
      for (let at = active, depth = 0; at && depth < 400 && dialog === null; at = up(at), depth += 1) {
        if (at.matches?.('dialog[open], [role~="dialog"], [role~="alertdialog"], [aria-modal="true"]')) dialog = at;
      }
      const heading = dialog?.querySelector?.('h1, h2, h3, h4, h5, h6, [role~="heading"]') ?? null;
      let named = '';
      if (dialog !== null) {
        named = norm(`${dialog.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 6).map(id => byId(dialog, id)).filter(Boolean).map(said).join(' '))
          || norm(dialog.getAttribute('aria-label')) || norm(heading ? said(heading) : '')
          || norm(`${dialog.innerText ?? dialog.textContent ?? ''}`.split('\n').find(line => line.trim()) ?? '');
        try { named = `${secret.redactLabelled(named) ?? ''}`.slice(0, 60); } catch { named = ''; }
      }
      const fronts = (__APC_FRONT_DIALOGS__)(document, query => document.querySelectorAll(query), each => each.getClientRects().length > 0, false,
        () => (__APC_MENU_OPENERS__)(document, query => document.querySelectorAll(query), each => each.getClientRects().length > 0, typeof input.menuShown?.opener === 'string' ? { opener: input.menuShown.opener, items: input.menuShown.items } : null));
      let behind = false;
      if (fronts.length > 0 && !fronts.some(front => within(front, active))) {
        const { left, top, width, height } = active.getBoundingClientRect(), x = left + width / 2, y = top + height / 2;
        let hit = width > 0 && height > 0 ? document.elementFromPoint(x, y) : null;
        for (let depth = 0; hit && depth < 8 && hit.shadowRoot; depth += 1) {
          const inner = hit.shadowRoot.elementFromPoint?.(x, y);
          if (!inner || inner === hit) break;
          hit = inner;
        }
        behind = hit !== null && !within(active, hit) && !within(hit, active);
      }
      return { ...(named ? { dialog: named } : {}), ...(behind ? { behind: true } : {}) };
    })();
    const focus = focusOf(active);
    return { focus: focus.none || focus.frame ? focus : { ...focus, ...where }, fieldKind: fieldKind(), ...(box ? { box } : {}) };
  }
  if (Number.isSafeInteger(input.index)) {
    const look = gather({ withElements: true, linkLimit: 200 });
    const facts = look.facts.fields[input.index];
    const element = look.fieldElements[input.index];
    if (!facts || !element || facts.label !== input.label || facts.type !== input.type) return null;
    return { bounded: boundedOf(element) };
  }
  if (typeof input.phrase === 'string') {
    const wanted = norm(input.phrase).toLowerCase();
    const named = [...document.querySelectorAll(BOUNDED)].filter(element => {
      const name = nameOf(element).toLowerCase();
      return name && (name === wanted || name.includes(wanted));
    }).slice(0, 3);
    return named.length === 1 ? { bounded: boundedOf(named[0]) } : { matched: named.length };
  }
  return null;
}

let composed = null;
const compose = () => {
  if (composed !== null) return composed;
  // (The secret display contract first — composeSecretPageFunction takes the
  // source; the surface model's look goes into the text it made.)
  const withSecret = composeSecretPageFunction(boundedInDocumentSource);
  composed = new Function(`return (${`${withSecret}`.replace('__APC_GATHER__', () => `(${gatherSurfaceFacts})`)});`)();
  return composed;
};
/** The page function: `{focused: true}`, `{index, label, type}` (a field of the surface model's look) or `{phrase}`. */
export const boundedInDocument = () => compose();

// ---------------------------------------------------------------------------
// Pure: what a fill, a key or a drag left a bounded control at.

const EPSILON = 1e-9;
const at = (value, limit) => Number.isFinite(value) && Number.isFinite(limit) && Math.abs(value - limit) < 1e-6;
// The neighbour a thumb rests against (within a step of it, the way it was
// pushed) and short of where it was asked to go.
function blockerOf(state, toward, asked = null) {
  const value = state?.value;
  if (!Number.isFinite(value)) return null;
  const step = Number.isFinite(state.step) && state.step > 0 ? state.step : 0;
  for (const neighbour of state?.neighbours ?? []) {
    if (!Number.isFinite(neighbour.value)) continue;
    const gap = toward === 'max' ? neighbour.value - value : value - neighbour.value;
    if (gap < -1e-6 || gap > step + 1e-6) continue;
    if (asked !== null && (toward === 'max' ? neighbour.value >= asked - EPSILON : neighbour.value <= asked + EPSILON)) continue;
    return { name: neighbour.name, value: neighbour.value };
  }
  return null;
}
const limitsOf = state => ({ ...(Number.isFinite(state?.min) ? { min: state.min } : {}), ...(Number.isFinite(state?.max) ? { max: state.max } : {}) });

/**
 * A fill of `asked` into a bounded control that now stands at `state`: where
 * the value asked lies past a limit, or the control stopped short against a
 * neighbour, `atLimit {limit: 'max'|'min', min, max, value, blockedBy?}`;
 * else null.
 */
export function fillLimit(asked, state) {
  if (!Number.isFinite(asked) || !state) return null;
  const value = Number.isFinite(state.value) ? state.value : null;
  if (value !== null && Math.abs(value - asked) < 1e-6) {
    // A box that holds a number past its own limits (a number box takes it
    // as typed; the form will not): said so.
    const beyond = Number.isFinite(state.max) && value > state.max + EPSILON ? 'max' : Number.isFinite(state.min) && value < state.min - EPSILON ? 'min' : null;
    return beyond ? frozen({ limit: beyond, ...limitsOf(state), value, outside: true }) : null;
  }
  const toward = value !== null ? (asked > value ? 'max' : 'min') : Number.isFinite(state.max) && asked > state.max ? 'max' : 'min';
  const limit = toward === 'max' ? state.max : state.min;
  const past = Number.isFinite(limit) && (toward === 'max' ? asked > limit + EPSILON : asked < limit - EPSILON);
  const blockedBy = value !== null ? blockerOf(state, toward, asked) : null;
  if (!past && !blockedBy && !at(value, limit)) return null;
  return frozen({ limit: toward, ...limitsOf(state), ...(value !== null ? { value } : {}), ...(blockedBy ? { blockedBy } : {}) });
}

const UP_KEYS = new Set(['ArrowRight', 'ArrowUp', 'PageUp', 'End']);
const DOWN_KEYS = new Set(['ArrowLeft', 'ArrowDown', 'PageDown', 'Home']);
/**
 * What a key did, from the focus before it and after it: `focus` (what holds
 * it now, as a person hears it; a cell with its row's and column's words),
 * and on a bounded control a key that moved nothing at its limit or against
 * its neighbour: `atLimit`. A key that moved a bounded control: its `value`.
 */
export function pressFeedback(key, before, after) {
  const focus = after?.focus ?? null;
  if (!focus || focus.none) return frozen({});
  const { bounded, ...shown } = focus;
  const out = { focus: frozen(shown) };
  const was = before?.focus?.bounded ?? null;
  if (bounded && Number.isFinite(bounded.value)) {
    out.value = bounded.value;
    const toward = UP_KEYS.has(key) ? 'max' : DOWN_KEYS.has(key) ? 'min' : null;
    const same = was && was.name === bounded.name && Number.isFinite(was.value) && Math.abs(was.value - bounded.value) < 1e-6;
    if (toward && same) {
      const blockedBy = blockerOf(bounded, toward);
      if (at(bounded.value, toward === 'max' ? bounded.max : bounded.min) || blockedBy) {
        out.atLimit = frozen({ limit: toward, ...limitsOf(bounded), value: bounded.value, ...(blockedBy ? { blockedBy } : {}) });
      }
    }
    if (was && !same && was.name === bounded.name) out.moved = { from: was.value, to: bounded.value };
  }
  return frozen(out);
}

/**
 * TYPEAHEAD GAP 3 (0.10.4): Enter (or Space, on a select-only combobox: a box that takes no typing) in a combobox whose list
 * was open — the focus on the combobox, aria-expanded, or on an option it points at by activedescendant — that left the
 * focus exactly as it was and the box's value unchanged, with the act settled as the no-change rule (DEADEND23 D7) asks
 * (settled, no request held, nothing loading), nothing new shown, nothing gone, no navigation and the same document: the key
 * chose nothing. Answers `{ next }` naming the option pointed at (or selected), else null. The caller says it as
 * `changed: false` (the press contract's own word), never a bare ok.
 */
export function pressLeftPopupOpen({ key, reply, focusBefore, focusAfter, appeared, shownRead, disappeared, before, after, navigationPending, settled }) {
  if (!['Enter', 'Space'].includes(key) || reply?.ok !== true || reply.pressed !== true || reply.navigating === true
    || Object.hasOwn(reply, 'next') || Object.hasOwn(reply, 'changed')) return null;
  const was = focusBefore?.focus, now = focusAfter?.focus;
  if (!was || !now || was.unknown || now.unknown || typeof was.role !== 'string') return null;
  const pointed = was.role === 'option' && was.via === 'activedescendant';
  if (!(pointed || (was.role === 'combobox' && was.expanded === true))) return null;
  const box = focusBefore?.box, boxAfter = focusAfter?.box;
  if (!box || !boxAfter || typeof box.value !== 'string' || box.value !== boxAfter.value || box.editable !== boxAfter.editable) return null;
  if (key === 'Space' && box.editable !== false) return null;
  if (JSON.stringify(was) !== JSON.stringify(now)) return null;
  if (!settled || settled.settled !== true || settled.reason !== 'settled' || !Array.isArray(settled.heldBy) || settled.heldBy.length !== 0
    || settled.loading === true) return null;
  if (appeared != null || shownRead !== true || disappeared !== false || navigationPending !== false) return null;
  if (!before || !after || before.url !== after.url || before.documentGeneration !== after.documentGeneration) return null;
  const option = pointed ? was.name : was.selection;
  return frozen({ next: `${key} left the list open and chose nothing (${option ? `it points at "${option}"` : 'no option is active'}): `
    + 'clickPhrase the option to choose it, or describe' });
}

/** A drag that moved a bounded control: where it stands, and at a limit or against its neighbour, `atLimit`. */
export function dragLimit(before, after) {
  if (!after || !Number.isFinite(after.value)) return null;
  const moved = before && Number.isFinite(before.value) ? after.value - before.value : 0;
  const toward = moved > 0 ? 'max' : moved < 0 ? 'min' : null;
  const out = { value: after.value, ...limitsOf(after), ...(before && Number.isFinite(before.value) ? { from: before.value } : {}) };
  const edge = toward ?? (at(after.value, after.max) ? 'max' : at(after.value, after.min) ? 'min' : null);
  if (edge) {
    const blockedBy = blockerOf(after, edge);
    if (at(after.value, edge === 'max' ? after.max : after.min) || blockedBy) out.atLimit = frozen({ limit: edge, ...limitsOf(after), ...(blockedBy ? { blockedBy } : {}) });
  }
  return frozen(out);
}
