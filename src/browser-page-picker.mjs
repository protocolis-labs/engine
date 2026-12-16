// REL0105 PICKER (19 Nov 2026; correction round the same day): one rule for one page shape — a control that takes no
// typing and opens a list of named options, of which one is chosen (a role=combobox that is no editable text box, or a
// control with aria-haspopup="listbox"). Its list is the role=listbox it names by aria-controls / aria-owns; never a list
// found by its place in the page. Roles, states and relations only.
//
// fill on it (both of fill's picker routes: browser-page-widgets chooseFromPicker, a trigger that is no input;
// browser-page-surface-actions chooseOption, a select-only input), where the control names its list:
//   1. the option, found by the route's own exact-name comparison, is brought into view INSIDE ITS OWN LIST (the
//      list's own scroll: no wheel, no page scroll), then pressed with trusted input;
//   2. when that press was not delivered or the control does not read the option: trusted keys only — Home, then
//      ArrowDown until the option the control stands on is NAMED the value, bounded by the number of options the list
//      reports (its set size where given), then Enter. Every key is sent only on a read made just before it that says
//      the control's own list is SHOWN and the focus is in the picker (the control or its list); Enter only on a read
//      that also says the control stands on an option whose exact name is the value. The option is never found again by
//      its node or its place. Never for a menu or a list that takes several. Nothing synthetic is sent.
//   3. success only when the CONTROL reads the value, read fresh (its value, its words, or the words drawn beside it);
//   4. else the refusal names the step, and the reply says, read fresh, what the control shows now, whether the list is
//      open now (leftOpen) and, when the control now reads another option than before, both names (changed).
// ONE NAME FORM (0.10.5 switch, main 19 Nov 04:43Z): the picker path's exact-name comparison is the engine's one name
// form (src/pure/control-name.mjs): an option's name (its words or its aria-label) and the value, NFKC, format
// characters out, every space a space, case folded, a trailing key chord the name's hint; the value names an option
// when nameKeys(option) holds nameKey(value) (a hint the value wrote must be the option's own). The page-side
// functions hold those functions' own source (withControlName), so they stay serializable.
import { nameKey, nameKeys, withControlName } from './pure/control-name.mjs';
// H10 (0.10.5, additive only): where no option's own name is the value, the one option whose NAME before its count in
// words is, unique among the list's options (countedChoice, src/pure/control-name.mjs), at the list check, the view and
// the keys route; the readback takes that name too where the route found it unique (pickerReadsValue's `name`). The
// routes pass the chosen option's own words, which its own name holds; the second tier serves a caller passing the
// agent's words.

// Page side: the listbox a control names (aria-controls / aria-owns), or null.
export function pickerNamedList(control) {
  const doc = control.ownerDocument, root = control.getRootNode?.() ?? doc;
  const byId = id => root.getElementById?.(id) ?? doc.getElementById(id);
  const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  for (const id of ids) {
    const list = byId(id);
    if (list && `${list.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('listbox')) return list;
  }
  return null;
}

// Page side: whether the control and its named list make the shape the keys route may serve: the list is the listbox
// the control names, it holds the option (the given node, or an option whose exact name is `value`), and it takes one
// choice. Answers { list, named, multi, shape, count }.
export const pickerListOfControl = withControlName(function pickerListOfControl(control, { option = null, value = null } = {}) {
  const nameKey = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__, countedChoice = __APC_COUNTED_CHOICE__;
  const names = (at, wanted) => nameKeys(at.innerText || at.textContent).includes(wanted) || nameKeys(at.getAttribute('aria-label')).includes(wanted);
  const doc = control.ownerDocument, root = control.getRootNode?.() ?? doc;
  const byId = id => root.getElementById?.(id) ?? doc.getElementById(id);
  const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  const list = ids.map(byId).find(at => at && `${at.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('listbox')) ?? null;
  const shape = `${control.getAttribute('role') ?? ''}`.trim().toLowerCase().split(/\s+/u).includes('combobox')
    || `${control.getAttribute('aria-haspopup') ?? ''}`.trim().toLowerCase() === 'listbox';
  if (!list) return { list: false, named: false, shape };
  const options = [...list.querySelectorAll('[role~="option"]')];
  const holds = option ? list.contains(option)
    : options.some(at => names(at, nameKey(value)))
      || countedChoice(options.map(at => [at.innerText || at.textContent, at.getAttribute('aria-label') ?? '']), nameKey(value)) >= 0;
  const multi = list.getAttribute('aria-multiselectable') === 'true';
  return { list: holds, named: true, multi, shape, count: options.length };
});

// Page side: the option of the control's named list whose exact name is `value` is brought into view inside that
// list. The scroller is the nearest element from the option up to the list whose content overflows it; only its
// scrollTop moves. Answers { moved, inView } or null.
export const optionIntoListView = withControlName(function optionIntoListView(option, { control = null, value = null } = {}) {
  const nameKey = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__, countedChoice = __APC_COUNTED_CHOICE__;
  const names = (at, wanted) => nameKeys(at.innerText || at.textContent).includes(wanted) || nameKeys(at.getAttribute('aria-label')).includes(wanted);
  if (!option && control) {
    const doc = control.ownerDocument, root = control.getRootNode?.() ?? doc;
    const byId = id => root.getElementById?.(id) ?? doc.getElementById(id);
    const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    const named = ids.map(byId).find(at => at && `${at.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('listbox'));
    const all = named ? [...named.querySelectorAll('[role~="option"]')] : [];
    let found = all.filter(at => names(at, nameKey(value)));
    if (found.length === 0) {
      const counted = countedChoice(all.map(at => [at.innerText || at.textContent, at.getAttribute('aria-label') ?? '']), nameKey(value));
      found = counted >= 0 ? [all[counted]] : [];
    }
    if (found.length !== 1) return null;
    option = found[0];
  }
  const list = option?.closest?.('[role~="listbox"]');
  if (!list) return null;
  let scroller = null;
  for (let at = option.parentElement; at; at = at.parentElement) {
    if (at.scrollHeight > at.clientHeight + 1) { scroller = at; break; }
    if (at === list) break;
  }
  const inside = () => {
    if (!scroller) return true;
    const own = option.getBoundingClientRect(), frame = scroller.getBoundingClientRect();
    return own.top >= frame.top - 0.5 && own.bottom <= frame.bottom + 0.5;
  };
  if (inside()) return { moved: false, inView: true };
  const own = option.getBoundingClientRect(), frame = scroller.getBoundingClientRect();
  const delta = own.top < frame.top ? own.top - frame.top : own.bottom - frame.bottom;
  scroller.scrollTop = scroller.scrollTop + delta;
  return { moved: true, inView: inside() };
});

// Page side: what the control reads now — its own value (an input's), its own words, and the words drawn beside it
// (the nearest holder up to three levels that holds no other field; else its siblings that are no field and no label
// of it), never its list's words. `texts` are the candidates (normalized), `shows` the first that says something.
export const pickerControlReads = withControlName(function pickerControlReads(control) {
  // (Each reading as the one form keys a name: "name (hint)" when it ends in a key chord; pickerReadsValue reads its keys.)
  const norm = __APC_NAME_KEY__;
  const doc = control.ownerDocument, root = control.getRootNode?.() ?? doc;
  const byId = id => root.getElementById?.(id) ?? doc.getElementById(id);
  const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  const list = ids.map(byId).find(at => at && `${at.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('listbox')) ?? null;
  // Its OTHER labels are no reading of it; its own words are (a control may name itself among its labels: "Class IN").
  const labels = new Set(`${control.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).map(byId).filter(at => at && at !== control));
  const FIELD = 'input, select, textarea, button, [role~="combobox"], [role~="textbox"], [contenteditable="true"]';
  const words = node => {
    let out = '';
    const walk = at => {
      if (at.nodeType === 3) { out += ` ${at.data ?? at.textContent ?? ''}`; return; }
      if (at.nodeType !== 1 || at === list || labels.has(at) || at.tagName === 'LABEL' || at.hidden === true
        || ['SCRIPT', 'STYLE', 'INPUT', 'TEXTAREA', 'SELECT'].includes(at.tagName)) return;
      for (const child of at.childNodes ?? []) walk(child);
    };
    walk(node);
    return out.replace(/\s+/gu, ' ').trim().slice(0, 200);
  };
  const raw = [];
  if (control.tagName === 'INPUT' || control.tagName === 'TEXTAREA') raw.push(`${control.value ?? ''}`.trim().slice(0, 200));
  raw.push(words(control));
  const otherField = holder => [...holder.querySelectorAll(FIELD)].some(at => at !== control && !(list && list.contains(at)) && !at.contains(control));
  let holder = control.parentElement;
  for (let depth = 0; holder && depth < 3; depth += 1, holder = holder.parentElement) {
    if (otherField(holder) || (list && holder.contains(list) && holder !== list.parentElement && false)) break;
    raw.push(words(holder));
  }
  for (const sibling of [...(control.parentElement?.children ?? [])]) {
    if (sibling === control || labels.has(sibling) || sibling.tagName === 'LABEL' || sibling.matches?.(FIELD) || sibling.querySelector?.(FIELD)) continue;
    raw.push(words(sibling));
  }
  const shows = raw.find(text => text !== '') ?? '';
  // CARDSELECT0812 follow-up (ARIA rows 5-6): a textless combobox over a HIDDEN native select of its own widget (the
  // nearest holder, three up at most, with that one select and no other box) shows nothing; the page keeps the choice in
  // that select. Its chosen option's words are one more reading (never the prompt at index 0), so a choice the page
  // committed is confirmed. `shows` stays the control's own words.
  let own = null;
  for (let holder = control.parentElement, depth = 0; holder && depth < 3; depth += 1, holder = holder.parentElement) {
    const selects = [...holder.querySelectorAll('select')];
    if (selects.length > 1) break;
    if (selects.length === 1) {
      if ([...holder.querySelectorAll('input, textarea, [role~="combobox"], [role~="textbox"]')].every(at => at === control)) own = selects[0];
      break;
    }
  }
  if (own && (own.hidden === true || own.getClientRects().length === 0) && own.selectedIndex > 0) {
    raw.push(`${own.options[own.selectedIndex]?.label ?? ''}`.trim().slice(0, 200));
  }
  return { texts: raw.map(norm), shows };
});

// Page side: what the keys route reads at the control before each key: whether the list the control names is SHOWN
// (connected and drawn, whatever aria-expanded says), whether the focus is in the picker (the control or that list),
// the exact name of the option the control stands on (its aria-activedescendant in that list, else the focused option
// of that list), whether that name is the value (`on`), and how many options the list reports (its set size, else its
// options).
export const pickerKeyState = withControlName(function pickerKeyState(control, { words = '' } = {}) {
  const norm = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__;
  const countedChoice = __APC_COUNTED_CHOICE__, optionNameKeys = __APC_OPTION_NAME_KEYS__;
  const doc = control.ownerDocument, root = control.getRootNode?.() ?? doc;
  const byId = id => root.getElementById?.(id) ?? doc.getElementById(id);
  const ids = `${control.getAttribute('aria-controls') ?? ''} ${control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  const list = ids.map(byId).find(at => at && `${at.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('listbox')) ?? null;
  const shown = !!list && list.isConnected !== false && list.getClientRects().length > 0
    && (typeof list.checkVisibility !== 'function' || list.checkVisibility({ visibilityProperty: true }));
  const focused = doc.activeElement;
  const focusIn = !!focused && (focused === control || (!!list && list.contains(focused)));
  const id = control.getAttribute('aria-activedescendant');
  let at = id && focused === control ? byId(id) : null;
  if (!at || !list?.contains(at)) at = focused && list?.contains(focused) ? focused.closest('[role~="option"]') : null;
  const name = at ? norm(at.innerText || at.textContent) : '';
  const label = at ? norm(at.getAttribute('aria-label')) : '';
  const wanted = norm(words);
  const options = list ? [...list.querySelectorAll('[role~="option"]')] : [];
  const texts = node => [node.innerText || node.textContent, node.getAttribute('aria-label') ?? ''];
  // (The second tier only where the option stood on has a name the words name: one read of it, then the list's, once.)
  const on = !!at && wanted !== '' && at.getAttribute('aria-disabled') !== 'true'
    && (nameKeys(at.innerText || at.textContent).includes(wanted) || nameKeys(at.getAttribute('aria-label')).includes(wanted)
      || (texts(at).some(text => optionNameKeys(text).includes(wanted)) && options[countedChoice(options.map(texts), wanted)] === at));
  const sizes = options.map(option => Number(option.getAttribute('aria-setsize'))).filter(size => Number.isSafeInteger(size) && size > 0);
  const count = sizes.length > 0 ? Math.max(...sizes) : options.length;
  return { expanded: shown, focusIn, on, name: name || label, count };
});

/**
 * Node side: the keys route. `read()` answers pickerKeyState for the value; `send(key)` delivers one trusted key where
 * the focus is (never moving it). Answers { entered: true } when Enter was sent on a read standing on the value, else
 * { entered: false, reason } — 'keys_unread', 'list_not_open', 'focus_elsewhere' (before any key, or mid-route),
 * 'list_closed' (mid-route), 'option_not_reached', 'keys_not_delivered'.
 */
export async function chooseByKeys({ read, send, remaining, stopped = () => false }) {
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
  const look = () => Promise.resolve().then(read).catch(() => null);
  // After a key: read until the name it stands on moved (a key that moves nothing is read at the bound).
  const settle = async (was, until = 300) => {
    for (const end = Date.now() + Math.min(until, Math.max(0, remaining() - 100)); ;) {
      const now = await look();
      if (now === null || now.name !== was?.name || now.expanded !== true || Date.now() >= end || stopped()) return;
      await pause(30);
    }
  };
  // The read made just before a key: its list shown, the focus in the picker.
  const gate = (state, started) => state === null ? 'keys_unread' : state.expanded !== true ? (started ? 'list_closed' : 'list_not_open')
    : state.focusIn !== true ? 'focus_elsewhere' : null;
  let state = await look();
  const first = gate(state, false);
  if (first !== null) return { entered: false, reason: first };
  if (stopped() || remaining() < 300) return { entered: false, reason: 'keys_unread' };
  let bound = Math.max(1, Math.min(500, Number.isSafeInteger(state.count) ? state.count : 1));
  if (!await send('Home')) return { entered: false, reason: 'keys_not_delivered' };
  await settle(state, state.on ? 0 : 400);
  for (let step = 0; step < bound && !stopped() && remaining() > 250; step += 1) {
    state = await look();
    const held = gate(state, true);
    if (held !== null) return { entered: false, reason: held };
    if (Number.isSafeInteger(state.count) && state.count > bound) bound = Math.min(500, state.count);
    if (state.on) {
      if (!await send('Enter')) return { entered: false, reason: 'keys_not_delivered' };
      return { entered: true };
    }
    if (step === bound - 1) break;
    if (!await send('ArrowDown')) return { entered: false, reason: 'keys_not_delivered' };
    await settle(state);
  }
  return { entered: false, reason: 'option_not_reached' };
}

/** Node side: whether what the control reads now says the value (exactly, as the route's name comparison does). */
export function pickerReadsValue(reads, value, name = null) {
  const wanted = nameKey(value);
  if (wanted !== '' && Array.isArray(reads?.texts) && reads.texts.some(text => nameKeys(text).includes(wanted))) return true;
  // H10 (additive only): or the chosen option's name before its count in words, where the route found no other option of
  // its list reading the same (`name`): a control may show "Lisbon" once "Lisbon: 2,036 properties" is chosen.
  const named = typeof name === 'string' ? nameKey(name) : '';
  return named !== '' && Array.isArray(reads?.texts) && reads.texts.some(text => nameKeys(text).includes(named));
}

/** Node side: the fresh facts a failed choice answers with: what the control shows now, whether its list is open now,
 * and, when it now reads another option than before the op, both names. */
export function pickerLeftFacts(before, now, keys) {
  const facts = {};
  if (typeof now?.shows === 'string') facts.shows = now.shows;
  if (keys?.expanded === true) facts.leftOpen = true;
  if (typeof before?.shows === 'string' && typeof now?.shows === 'string' && before.shows !== now.shows) facts.changed = { from: before.shows, to: now.shows };
  return facts;
}
