// KEYS (0.10.5 reliability row 2, SUBMIT'S ROUTE AND KEYS): one spelling of a key combination, for the agent's press,
// for the keys a control on the page declares, and for the browser's own keys. Pure: no page, no device.
// - A COMBINATION is one or more modifiers (Control, Alt, Shift, Meta, or Mod) and one key, joined by "+". "Mod" is
//   the primary modifier of the platform the browser PRESENTS to the page: Meta on a macOS profile, Control on every
//   other (main, 19 Nov 18:26Z, 1). One key with no modifier is no combination: press's single keys stay as they were.
//   Spellings with one meaning are read alike: Ctrl is Control, Cmd/Command/⌘ is Meta, Option/Opt/⌥ is Alt, ⇧ Shift,
//   ⌃ Control, ↵/⏎/↩ Enter, and key names as press reads them (Esc, Return, Up, PgDn...). No other key is invented.
// - A control DECLARES a combination by three sources only (main, 18:54Z): its aria-keyshortcuts (alternatives
//   separated by spaces), the open hotkey library's data-hotkey (alternatives separated by commas; an alternative that
//   holds a space is a SEQUENCE of keys and is no route), and the trailing key hint of its name (the one name form's
//   hint, src/pure/control-name.mjs: "Send (⌘Enter)"). accesskey is no source: its activation keys differ by browser
//   and platform.
// - The browser's RESERVED combinations are never sent to a page. They are Chromium's kReservedCommandIds (close the
//   tab or window, a new tab or window, reopen a tab, the next or previous tab, quit) with every combination its
//   accelerator tables give them, as data: chrome/browser/ui/accelerator_table.cc, accelerators_cocoa.mm and
//   global_keyboard_shortcuts_mac.mm, BSD-3-Clause, main of 2026-11-19, extracted in
//   engine-0105-2026-11-17/keys-research/BROWSER-KEYS.md section 3. Rows of every platform are refused whatever the
//   profile presents: the real browser's accelerators are its host's, the page's platform is the profile's.
//   A refusal names the engine's own act where it has one, spelled as its help spells it (main, 18:26Z, 6).
import { controlName } from './control-name.mjs';

const MODIFIER = Object.freeze({ __proto__: null, control: 'Control', ctrl: 'Control', '⌃': 'Control', alt: 'Alt', option: 'Alt',
  opt: 'Alt', '⌥': 'Alt', shift: 'Shift', '⇧': 'Shift', meta: 'Meta', cmd: 'Meta', command: 'Meta', '⌘': 'Meta', mod: 'Mod' });
const ORDER = Object.freeze(['Control', 'Alt', 'Shift', 'Meta', 'Mod']);
const NAMED = Object.freeze({ __proto__: null, enter: 'Enter', return: 'Enter', '↵': 'Enter', '⏎': 'Enter', '↩': 'Enter',
  esc: 'Escape', escape: 'Escape', '⎋': 'Escape', tab: 'Tab', space: 'Space', spacebar: 'Space', backspace: 'Backspace',
  '⌫': 'Backspace', del: 'Delete', delete: 'Delete', ins: 'Insert', insert: 'Insert', home: 'Home', end: 'End',
  pgup: 'PageUp', pageup: 'PageUp', pgdn: 'PageDown', pagedown: 'PageDown', up: 'ArrowUp', arrowup: 'ArrowUp',
  down: 'ArrowDown', arrowdown: 'ArrowDown', left: 'ArrowLeft', arrowleft: 'ArrowLeft', right: 'ArrowRight',
  arrowright: 'ArrowRight', plus: '+', minus: '-' });
const SYMBOLS = '⌘⌥⇧⌃↵⏎↩⌫⎋';

const keyOf = token => NAMED[token]
  ?? (/^f(?:[1-9]|1[0-9]|2[0-4])$/u.test(token) ? token.toUpperCase()
    : /^[a-z]$/u.test(token) ? token.toUpperCase()
      : [...token].length === 1 && /[\p{N}\p{P}\p{S}]/u.test(token) ? token : null);

function combine(parts) {
  const modifiers = new Set();
  let key = null;
  for (const part of parts) {
    const token = `${part}`.normalize('NFKC').trim().toLowerCase();
    if (token === '' || key !== null) return null;
    const modifier = MODIFIER[token];
    if (modifier !== undefined) {
      if (modifiers.has(modifier)) return null;
      modifiers.add(modifier);
      continue;
    }
    key = keyOf(token);
    if (key === null) return null;
  }
  // (Mod beside Meta or Control would name one modifier twice on one platform.)
  if (key === null || modifiers.size === 0 || (modifiers.has('Mod') && (modifiers.has('Meta') || modifiers.has('Control')))) return null;
  const held = ORDER.filter(name => modifiers.has(name));
  return Object.freeze({ modifiers: Object.freeze(held), key, text: [...held, key].join('+') });
}

/** A combination as press, aria-keyshortcuts and data-hotkey write one ("Control+Shift+K", "cmd + enter",
 * "Control++"), or null when it is none (one key, an unknown name, two keys). */
export function keyCombination(text) {
  if (typeof text !== 'string') return null;
  const value = text.trim();
  if (value === '' || value.length > 64) return null;
  if (/[⌘⌥⇧⌃]/u.test(value) && !value.includes('+')) return hintCombination(value);
  let parts = value.endsWith('++') ? [...value.slice(0, -2).split('+'), '+'] : value.split('+');
  if (parts.length === 1) parts = value.split(/[\s-]+/u);
  return parts.length < 2 ? null : combine(parts);
}

/** A combination as a key hint in a name writes one ("⌘Enter", "Ctrl-Enter", "⇧⌘K", "⌘↩"), or null. */
export function hintCombination(hint) {
  const value = `${hint ?? ''}`.normalize('NFKC').toLowerCase();
  const tokens = value.match(new RegExp(`[${SYMBOLS}]|[a-z0-9]+|[^\\s+\\-a-z0-9${SYMBOLS}]`, 'gu')) ?? [];
  return tokens.length >= 2 ? combine(tokens) : null;
}

/** Every combination a control declares, each with its source: aria-keyshortcuts, data-hotkey (single combinations
 * only; a sequence is no route) and the key hint of its name. */
export function declaredCombinations({ ariaKeyshortcuts = null, dataHotkey = null, name = null } = {}) {
  const found = [];
  const add = (combination, source) => { if (combination !== null) found.push(Object.freeze({ ...combination, source })); };
  for (const alternative of `${ariaKeyshortcuts ?? ''}`.trim().split(/\s+/u).filter(Boolean)) add(keyCombination(alternative), 'aria-keyshortcuts');
  for (const alternative of `${dataHotkey ?? ''}`.split(',').map(part => part.trim()).filter(Boolean)) {
    if (!/\s/u.test(alternative)) add(keyCombination(alternative), 'data-hotkey');
  }
  const { hint } = controlName(name ?? '');
  if (hint !== null) add(hintCombination(hint), 'hint');
  return found;
}

/** The primary modifier of the platform a page is presented: Meta for the macOS family, Control for every other. */
export function primaryModifier(platform) {
  return /^(?:mac|iphone|ipad|ipod)/iu.test(`${platform ?? ''}`.trim()) ? 'Meta' : 'Control';
}

/** The combination with Mod as the presented platform's primary modifier (null when that names one twice). */
export function resolvedCombination(combination, primary) {
  if (!combination || !combination.modifiers.includes('Mod')) return combination ?? null;
  return combine([...combination.modifiers.map(name => (name === 'Mod' ? primary : name)), combination.key === '+' ? 'plus' : combination.key]);
}

/** Whether the agent's combination is one a control declared: the same keys, Mod on either side standing for the
 * presented platform's primary modifier. The other platform's key name is never remapped. */
export function sameCombination(asked, declared, primary) {
  const a = resolvedCombination(asked, primary);
  const b = resolvedCombination(declared, primary);
  return a !== null && b !== null && a.text === b.text;
}

/** "primary": the presented platform's primary modifier and Enter (main's Mod+Enter, rule B 2b); "other": the other
 * platform's (refused by name, never remapped); null for any other combination. */
export function commitEnter(combination, primary) {
  const resolved = resolvedCombination(combination, primary);
  if (resolved === null || resolved.key !== 'Enter' || resolved.modifiers.length !== 1) return null;
  if (resolved.modifiers[0] === primary) return 'primary';
  return resolved.modifiers[0] === (primary === 'Meta' ? 'Control' : 'Meta') ? 'other' : null;
}

// Chromium's reserved commands and their accelerators (BROWSER-KEYS.md section 3, the rows marked reserved), as the
// table writes them: combination, command, platforms.
const RESERVED_ROWS = Object.freeze([
  ['Cmd+W', 'IDC_CLOSE_TAB', 'mac'], ['Ctrl+W', 'IDC_CLOSE_TAB', 'win,linux,cros'], ['Ctrl+F4', 'IDC_CLOSE_TAB', 'win,linux,cros'],
  ['Cmd+Shift+W', 'IDC_CLOSE_WINDOW', 'mac'], ['Ctrl+Shift+W', 'IDC_CLOSE_WINDOW', 'win,linux,cros'], ['Alt+F4', 'IDC_CLOSE_WINDOW', 'win,linux,cros'],
  ['Ctrl+TAB', 'IDC_CYCLE_TO_NEXT_TAB', 'mac,win,linux,cros'], ['Ctrl+Shift+TAB', 'IDC_CYCLE_TO_PREV_TAB', 'mac,win,linux,cros'],
  ['Cmd+Q', 'IDC_EXIT', 'mac'],
  ['Cmd+Shift+N', 'IDC_NEW_INCOGNITO_WINDOW', 'mac'], ['Ctrl+Shift+N', 'IDC_NEW_INCOGNITO_WINDOW', 'win,linux,cros'],
  ['Cmd+T', 'IDC_NEW_TAB', 'mac'], ['Ctrl+T', 'IDC_NEW_TAB', 'win,linux,cros'],
  ['Cmd+N', 'IDC_NEW_WINDOW', 'mac'], ['Ctrl+N', 'IDC_NEW_WINDOW', 'win,linux,cros'],
  ['Cmd+Shift+T', 'IDC_RESTORE_TAB', 'mac'], ['Ctrl+Shift+T', 'IDC_RESTORE_TAB', 'win,linux,cros'],
  ['Shift+Cmd+]', 'IDC_SELECT_NEXT_TAB', 'mac'], ['Ctrl+PageDown', 'IDC_SELECT_NEXT_TAB', 'mac,win,linux,cros'], ['Alt+Cmd+Right', 'IDC_SELECT_NEXT_TAB', 'mac'],
  ['Shift+Cmd+[', 'IDC_SELECT_PREVIOUS_TAB', 'mac'], ['Ctrl+PageUp', 'IDC_SELECT_PREVIOUS_TAB', 'mac,win,linux,cros'], ['Alt+Cmd+Left', 'IDC_SELECT_PREVIOUS_TAB', 'mac'],
]);
// Browser accelerators that are not reserved (the page sees them first) but for which the engine has its own act.
const NAVIGATION_ROWS = Object.freeze([
  ['Cmd+[', 'IDC_BACK', 'mac'], ['Cmd+Left', 'IDC_BACK', 'mac'], ['Alt+LEFT', 'IDC_BACK', 'win,linux,cros'],
  ['Cmd+]', 'IDC_FORWARD', 'mac'], ['Cmd+Right', 'IDC_FORWARD', 'mac'], ['Alt+RIGHT', 'IDC_FORWARD', 'win,linux,cros'],
]);
const tableOf = rows => new Map(rows.map(([combination, command]) => [keyCombination(combination).text, command]));
const RESERVED = tableOf(RESERVED_ROWS);
const NAVIGATION = tableOf(NAVIGATION_ROWS);
const WHAT = Object.freeze({ IDC_CLOSE_TAB: 'it closes the tab', IDC_CLOSE_WINDOW: 'it closes the window',
  IDC_CYCLE_TO_NEXT_TAB: 'it switches to the next tab', IDC_CYCLE_TO_PREV_TAB: 'it switches to the previous tab',
  IDC_EXIT: 'it quits the browser', IDC_NEW_INCOGNITO_WINDOW: 'it opens a private window', IDC_NEW_TAB: 'it opens a new tab',
  IDC_NEW_WINDOW: 'it opens a new window', IDC_RESTORE_TAB: 'it reopens a closed tab',
  IDC_SELECT_NEXT_TAB: 'it switches to the next tab', IDC_SELECT_PREVIOUS_TAB: 'it switches to the previous tab',
  IDC_BACK: 'it goes back', IDC_FORWARD: 'it goes forward' });
// The engine's own acts, spelled as its help and its reference spell them (agentCommandHelp; AGENT-REFERENCE.md).
export const ENGINE_ACTS = Object.freeze({
  close: 'closePopup takes popup ({"op":"closePopup","popup":"w1"} closes a kept pop-up window)',
  window: 'a page op acts in a kept pop-up window when it names it: "popup":"w1" (or "main")',
  back: 'back takes then?', forward: 'forward takes then?' });
const actOf = command => (['IDC_CLOSE_TAB', 'IDC_CLOSE_WINDOW'].includes(command) ? ENGINE_ACTS.close
  : /^IDC_(?:CYCLE_TO|SELECT)_/u.test(command) ? ENGINE_ACTS.window
    : command === 'IDC_BACK' ? ENGINE_ACTS.back : command === 'IDC_FORWARD' ? ENGINE_ACTS.forward : null);

// PASTE KEYS (0.10.14.31.9, routing seat 7 Dec 2026: the engine never sends a paste key, by any route). A paste key has
// the browser itself put what its clipboard holds into the page: whatever was copied last, by the engine's own capture,
// by a plain click on a site's copy button or, in a shown window, by the person. A page of another site that declares
// one on a control would have the engine paste that onto it (F5, item4-01015). Every combination the browser or the
// driver answers with a paste, as data, refused whatever platform the profile presents (as the reserved rows are):
// - Chrome's editing table, third_party/blink/renderer/core/editing/editing_behavior.cc at the engine's own Chrome,
//   156.0.8078.73 (BSD-3-Clause, read at that tag), kKeyboardCodeKeyDownEntries: {VKEY_INSERT, kShiftKey, "Paste"} on
//   every platform; {'V', kCtrlKey, "Paste"} and {'V', kCtrlKey | kShiftKey, "PasteAndMatchStyle"} where not IS_MAC.
//   Its lookup masks Shift, Alt, Control and Meta and matches them exactly: Control+Alt+V and Control+Insert paste
//   nothing. Its kDomKeyKeyDownEntries {"Paste", 0, "Paste"} is one key, no combination: PASTE_DOM_KEY;
// - the installed drivers' macEditingCommands (playwright-core 1.60.0, patchright-core 1.64.3), applied on a Mac host
//   whatever the profile presents: "Meta+KeyV": "paste:" and "Control+KeyY": "yank:" (it pastes what Control+K cut);
// - macOS's Edit menu, Paste and Match Style: Shift+Cmd+V and Alt+Shift+Cmd+V, menu accelerators no protocol key
//   reaches today, refused all the same.
const PASTE_ROWS = Object.freeze([
  ['Shift+Insert', 'Paste', 'mac,win,linux,cros'], ['Ctrl+V', 'Paste', 'win,linux,cros'],
  ['Ctrl+Shift+V', 'PasteAndMatchStyle', 'win,linux,cros'], ['Cmd+V', 'paste:', 'mac'], ['Ctrl+Y', 'yank:', 'mac'],
  ['Shift+Cmd+V', 'Paste and Match Style', 'mac'], ['Alt+Shift+Cmd+V', 'Paste and Match Style', 'mac'],
]);
export const PASTE_DOM_KEY = 'Paste';
const PASTE = tableOf(PASTE_ROWS);
const pasteRefusal = (text, command) => `${text} is a paste key (${command === 'yank:'
  ? 'on a Mac the browser pastes what was cut earlier into the page' : "the browser pastes what its clipboard holds into the page"}): `
  + 'the engine never sends a paste key; type the value instead (fill)';

/** The paste command a combination asks the browser or the driver for (Mod read as either platform's), or null. */
export function pasteCommand(combination) {
  if (!combination) return null;
  for (const primary of ['Meta', 'Control']) {
    const resolved = resolvedCombination(combination, primary);
    if (resolved !== null && PASTE.has(resolved.text)) return PASTE.get(resolved.text);
  }
  return null;
}

/** The browser's reserved command for a combination (Mod read as either platform's), or null. */
export function reservedCommand(combination) {
  if (!combination) return null;
  for (const primary of ['Meta', 'Control']) {
    const resolved = resolvedCombination(combination, primary);
    if (resolved !== null && RESERVED.has(resolved.text)) return RESERVED.get(resolved.text);
  }
  return null;
}

/** The refusal of a reserved combination or a paste key, by name, or null: it is never sent to a page, even when a
 * control declares it. */
export function browserKeyRefusal(combination) {
  const paste = pasteCommand(combination);
  if (paste !== null) return pasteRefusal(combination.text, paste);
  const command = reservedCommand(combination);
  if (command === null) return null;
  const act = actOf(command);
  return `${combination.text} is the browser's own key (${WHAT[command]}): press never sends it to a page; `
    + (act === null ? 'the engine has no such act' : `the engine's own act: ${act}`);
}

/** For a combination no control declares: the browser's own act it would ask for and the engine's verb for it, as a
 * clause to add to the refusal, or null. */
export function browserKeyVerb(combination) {
  for (const primary of ['Meta', 'Control']) {
    const resolved = resolvedCombination(combination, primary);
    const command = resolved === null ? undefined : NAVIGATION.get(resolved.text);
    if (command !== undefined) return `${combination.text} is the browser's key (${WHAT[command]}); the engine's own act: ${actOf(command)}`;
  }
  return null;
}

// PASTE KEYS at the keyboard (0.10.14.31.9): the isolated layer's keyboard, which every key the engine sends goes
// through, asks these before the driver is asked. The key is the DRIVER's spelling ("Control+Shift+V",
// "ControlOrMeta+KeyV", "Control++", "v"), split as the driver splits it; its modifier names and their sides; letters
// by key or by code. Wider than the rows on purpose: a V while Control or Meta is down and an Insert while Shift is
// down, whatever else is down, besides every row exactly and the Paste key itself.
const DRIVER_MODIFIERS = Object.freeze({ __proto__: null, alt: ['Alt'], altleft: ['Alt'], altright: ['Alt'],
  control: ['Control'], controlleft: ['Control'], controlright: ['Control'], meta: ['Meta'], metaleft: ['Meta'],
  metaright: ['Meta'], shift: ['Shift'], shiftleft: ['Shift'], shiftright: ['Shift'], controlormeta: ['Control', 'Meta'] });
// (Numpad0 is Insert to the renderer: the drivers send its windowsVirtualKeyCode from keyCodeWithoutLocation, 45, and
// playwright-core keeps 45 when Shift is down, so Shift+Numpad0 pastes on Chromium; the verifier's VX row, 7 Dec.)
const DRIVER_PASTE_KEYS = Object.freeze({ __proto__: null, v: 'V', keyv: 'V', insert: 'Insert', numpad0: 'Insert', y: 'Y',
  keyy: 'Y', paste: PASTE_DOM_KEY });
const driverKeys = text => {
  const keys = [];
  let building = '';
  for (const character of `${text ?? ''}`) {
    if (character === '+' && building) { keys.push(building); building = ''; } else building += character;
  }
  keys.push(building);
  return keys;
};

/** The modifiers (Control, Meta, Shift, Alt) a key in the driver's spelling holds down while it is down: ["Control"]
 * for "ControlLeft", both for "ControlOrMeta", none for any other key. */
export function heldModifiers(key) {
  return DRIVER_MODIFIERS[`${key ?? ''}`.toLowerCase()] ?? [];
}

/** Why the driver's keyboard must not press (or put down) `key`, in its own spelling, with the modifiers `held` already
 * down: it would paste. Null when it would not. */
export function pasteKeyRefusal(key, held = []) {
  const down = new Set(held);
  for (const part of driverKeys(key)) {
    const modifiers = DRIVER_MODIFIERS[part.toLowerCase()];
    if (modifiers !== undefined) { for (const name of modifiers) down.add(name); continue; }
    const main = DRIVER_PASTE_KEYS[part.toLowerCase()];
    if (main === undefined) continue;
    const text = [...ORDER.filter(name => down.has(name)), main].join('+');
    if (main === PASTE_DOM_KEY || (main === 'V' && (down.has('Control') || down.has('Meta'))) || (main === 'Insert' && down.has('Shift'))
      || PASTE.has(text)) return pasteRefusal(text, PASTE.get(text) ?? 'Paste');
  }
  return null;
}
