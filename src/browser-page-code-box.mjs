// OTPTYPE01431 (5 Dec 2026): a one-time code typed by the agent goes into the page once, key by key, as a person types
// it, and the reply says what the box holds without saying the code.
//
// Why: the owner paid for a mailbox through Stripe, whose Link code box asked for a 6-digit code sent by text. Every code
// the agent typed through fill reached the page wrongly. fill's text path writes the value (one input event carrying the
// whole string), then types the value's last character again over itself (the "echo" key for pages that listen for
// keys), then, when the box does not read back the whole value, writes it again (setControlledTextValue) and at last
// retypes it key by key. A code box is the one box where each of those steps is a send: a single box that checks the
// code on every input holding six digits checked it twice (the write, then the echo); a row of one-digit boxes spread
// the written string over its boxes and checked it, then the target box read back one digit, "lost", so the whole code
// was written again and checked again, and the reply said `filled: false, reason: value_not_held, truncatedTo: 1` about
// a code the page had already taken; with every box masked, the agent had no way to see that it had.
//
// Here: the box is classified in its own document (also a frame of another site): one box, or one of a row of 4 to 8
// one-character boxes. Every refusal comes before the first key (too long for the box or the boxes from the named one,
// characters other than digits for a numeric box, a box after where a part of a code ends that already holds something,
// a code already sent whole into this box on this page). A box that already holds exactly the code hears nothing.
// Leftovers (a 5-digit test, a misread code, a stop of this path's own) are cleared key by key, Backspace from the end
// (Delete from the start where the caret stays there), and read back empty before the first digit, or the fill is
// refused: a box that keeps its caret at its end undoes a selection, so typing over leftovers appended the code to them
// and the page checked a code nobody gave (VERIFY-OTP blocker 1, 5 Dec). Otherwise
// each character is one real key into the box that holds the focus, always an empty box: the first box focused; in a row, the page's own move to the next box is waited for (300 ms), else the next box is focused as a person clicks
// it, and a focus the page moved anywhere else stops the typing. No echo, no second write, no retype, no Enter: after
// the last key the box is only read. The page's own check on its last digit is the page's.
// The reply never holds the code: `codeBox {boxes, typed, of, holds}` says what the box holds against what was typed
// ("6 of 6 digits, exactly as typed", "empty", "4 of 6 digits as typed"), and `next` says never to type it again
// when it went in whole.

import { createHash, randomBytes } from 'node:crypto';

// Serialized into the box's own document (any frame); keep it free of module closures and imports. Synchronous.
export function codeBoxInPage(node, { op, start = 0, at = 0, box = null, caret = 'end', boxes: expected = null, wanted = '' } = {}) {
  const TEXTUAL = new Set(['text', 'tel', 'number', 'search', 'password']);
  const isInput = element => element?.localName === 'input';
  const typeOf = element => `${element?.type ?? 'text'}`.toLowerCase();
  const shown = element => {
    if (!element?.isConnected || element.getClientRects().length === 0) return false;
    const style = getComputedStyle(element);
    return style.display !== 'none' && style.visibility !== 'hidden' && style.visibility !== 'collapse';
  };
  const editable = element => isInput(element) && TEXTUAL.has(typeOf(element)) && !element.disabled && !element.readOnly && shown(element);
  // One character: maxlength 1, or no maxlength and a box no wider than a digit's cell (a box that takes 2 or more, an
  // address's octet or a card's group of four, is never one).
  const narrow = element => element.maxLength === 1
    || (element.maxLength < 0 && (() => { const box = element.getBoundingClientRect(); return box.width > 0 && box.width <= 72; })());
  // A row of one-character boxes: the nearest ancestor whose boxes are all such boxes, 4 to 8 of them on one line, left
  // to right in document order. A box among other kinds of field (a form) is a single box.
  // A completed row may have been locked by the page. Include locked cells for
  // display masking only; they remain ineligible for every writing operation.
  const eligible = op === 'maskRow' ? element => isInput(element) && TEXTUAL.has(typeOf(element)) && shown(element) : editable;
  const rowOf = () => {
    if (!eligible(node) || !narrow(node)) return null;
    for (let up = node.parentElement, depth = 0; up && depth < 6; up = up.parentElement, depth += 1) {
      const fields = [...up.querySelectorAll('input, textarea, select, [contenteditable]:not([contenteditable="false"])')]
        .filter(element => !(isInput(element) && !TEXTUAL.has(typeOf(element))) && shown(element));
      if (fields.length < 2) continue;
      if (fields.length > 8 || !fields.every(element => eligible(element) && narrow(element))) return null;
      if (fields.length < 4) continue;
      const rects = fields.map(element => element.getBoundingClientRect());
      const height = Math.max(...rects.map(rect => rect.height));
      if (!rects.every(rect => Math.abs(rect.top - rects[0].top) <= height / 2)) return null;
      if (!rects.every((rect, index) => index === 0 || rect.left > rects[index - 1].left)) return null;
      return fields;
    }
    return null;
  };
  const row = rowOf();
  if (op === 'maskRow') return row; // page-local only, not a driver result
  const cells = row ?? [node];
  const activeIn = doc => {
    let active = doc.activeElement;
    for (let depth = 0; active?.shadowRoot?.activeElement && depth < 32; depth += 1) active = active.shadowRoot.activeElement;
    return active;
  };
  const numericOf = element => ['numeric', 'decimal', 'tel'].includes(`${element.inputMode ?? ''}`.toLowerCase())
    || ['tel', 'number'].includes(typeOf(element))
    || /^\^?(?:\[0-9\]|\\d)(?:[*+]|\{\d+(?:,\d*)?\})?\$?$/u.test(`${element.getAttribute('pattern') ?? ''}`);
  const plain = value => `${value ?? ''}`.replace(/[\s-]/gu, '');
  if (op === 'shape') {
    if (!isInput(node) || !TEXTUAL.has(typeOf(node))) return null;
    const index = cells.indexOf(node);
    const chars = Array.from(wanted);
    // A whole code starts at the first box of a row; a part of one at the box named.
    const from = row && chars.length !== cells.length ? index : 0;
    const span = cells.slice(from, from + chars.length);
    const after = row ? cells.slice(from + chars.length).filter(cell => cell.value !== '').length : 0;
    // What names the box for the record of codes sent (its own words, never an id a framework regenerates), and the
    // document it is in (a reload is a new prompt).
    const words = element => ['name', 'aria-label', 'autocomplete', 'placeholder', 'inputmode', 'type']
      .map(key => `${element.getAttribute(key) ?? ''}`.slice(0, 80)).join('|');
    const doc = node.ownerDocument;
    return { boxes: cells.length, index, start: from, numeric: cells.every(numericOf),
      origin: `${doc.location?.origin ?? ''}`, document: Number(doc.defaultView?.performance?.timeOrigin ?? 0),
      signature: `${row ? `row:${cells.length}` : 'box'}:${words(cells[0])}`,
      // Which boxes hold anything now (never what): the leftovers cleared before the first key.
      held: cells.map(cell => cell.value !== ''),
      // Every box of the row says it takes one character (maxlength 1): a row typed digit by digit whatever its names say.
      strict: row !== null && cells.every(cell => cell.maxLength === 1),
      maxLength: row ? 1 : node.maxLength > 0 ? node.maxLength : null,
      // The boxes the code goes into (or the box) hold exactly it already.
      already: chars.length > 0 && (row ? after === 0 && span.length === chars.length && span.every((cell, at) => cell.value === chars[at])
        : plain(wanted) !== '' && plain(node.value) === plain(wanted)),
      // Boxes after where the code ends that hold something: the page would take it as the code's end.
      after };
  }
  if (expected !== null && cells.length !== expected) return { ok: false, reason: 'code_box_changed' };
  const cell = row ? cells[box ?? start + at] : node;
  if (!cell || !editable(cell)) return { ok: false, reason: 'code_box_changed' };
  const doc = cell.ownerDocument;
  if (op === 'where') {
    // Where the focus is now: the index of the box that holds it in the row, -1 outside it.
    const active = activeIn(doc);
    return { at: cells.indexOf(active) };
  }
  if (op === 'clearAt') {
    // A box with leftovers, focused as a person clicks it, the caret at its end (or its start, for Delete): the next key
    // takes one character away. Never a selection: a box that keeps its caret where it likes undoes one.
    if (activeIn(doc) !== cell) cell.focus({ preventScroll: false });
    if (activeIn(doc) !== cell) return { ok: false, reason: 'unfocusable' };
    const end = caret === 'start' ? 0 : cell.value.length;
    try { cell.setSelectionRange(end, end); } catch { /* a box with no caret (a number box): its key works from its end */ }
    return { ok: true, len: cell.value.length };
  }
  if (op === 'lenAt') return { ok: true, len: cell.value.length, focused: activeIn(doc) === cell };
  if (op === 'prepare') {
    // The keys so far went into the box(es) as typed: a key the page did not take (or that went elsewhere) ends the typing
    // before the next one.
    if (at > 0) {
      const chars = Array.from(wanted);
      // (One box: spaces and dashes are the page's to keep or drop, on both sides.)
      const took = row ? cells[start + at - 1].value === chars[at - 1] : plain(node.value) === plain(chars.slice(0, at).join(''));
      if (!took) return { ok: false, reason: 'key_not_taken' };
    }
    const active = activeIn(doc);
    if (active !== cell) {
      // The first box is focused as a person clicks into it; in a row, a box the page did not move on from is left for
      // the next one, as a person clicks it. A focus the page moved anywhere else ends the typing.
      const stayed = row && at > 0 && active === cells[start + at - 1];
      if (at !== 0 && !stayed) return { ok: false, reason: 'focus_moved' };
      cell.focus({ preventScroll: false });
      if (activeIn(doc) !== cell) return { ok: false, reason: 'unfocusable' };
    }
    // Never typed over: the box a key goes into is empty (a row's box each time, the single box at its first key); the
    // leftovers were cleared before the first key.
    if ((row || at === 0) && cell.value !== '') return { ok: false, reason: 'not_empty' };
    return { ok: true };
  }
  if (op === 'read') {
    const chars = Array.from(wanted);
    if (row) {
      const values = cells.map(box => box.value);
      let asTyped = 0;
      chars.forEach((char, index) => { if (values[start + index] === char) asTyped += 1; });
      const filledBoxes = values.filter(value => value !== '').length;
      return { ok: true, asTyped, filledBoxes, empty: filledBoxes === 0, other: asTyped < chars.length && filledBoxes > asTyped, exact: asTyped === chars.length };
    }
    const now = plain(node.value), want = plain(wanted);
    let asTyped = 0;
    while (asTyped < want.length && now[asTyped] === want[asTyped]) asTyped += 1;
    return { ok: true, asTyped, empty: now === '', other: now.length > asTyped, exact: now === want };
  }
  return null;
}

const ROW_ADVANCE_MS = 300;
const READ_SETTLE_MS = 100;
const CLEAR_KEYS_LIMIT = 64;

// Codes sent, as salted hashes (never the digits), per box: its origin, its document and its words. This owner process
// is one session. A code sent whole into a box is never sent there again (the page took it, or emptied the box after
// checking it): a second fill of it is refused before any key. Bounded; the oldest goes first.
const SENT_LIMIT = 512;
const sentSalt = randomBytes(32);
const sentCodes = new Map();
const sentKey = (shape, value) => createHash('sha256').update(sentSalt)
  .update(JSON.stringify([shape.origin ?? '', shape.document ?? 0, shape.signature ?? '', value])).digest('hex');

// One code into the box `target`: a box fill classifies as a one-time code (`code`), or any text box that is one of a
// row of maxlength-1 boxes (a code or PIN row whose names never say so). Null: neither, or no input box this path knows
// (fill's own path then; nothing was typed). `masked`: the box's kind is never said back (a code's, a password's).
export async function fillCodeBox(page, target, value, { code = true, masked: hidden = true, deadlineAtMs, signal = null, onWrite = null, onPhase = null } = {}) {
  const ended = () => signal?.aborted === true || Date.now() >= deadlineAtMs - 150;
  const shape = await target.evaluate(codeBoxInPage, { op: 'shape', wanted: value }).catch(() => null);
  if (!shape || !Number.isSafeInteger(shape.boxes) || shape.index < 0) return null;
  if (!code && !(shape.boxes > 1 && shape.strict === true)) return null;
  const chars = Array.from(value);
  const row = shape.boxes > 1;
  const unit = shape.numeric ? 'digits' : 'characters';
  const one = shape.numeric ? 'digit' : 'character';
  const count = n => `${n} ${n === 1 ? one : unit}`;
  const masked = hidden ? { value: '[masked]' } : {};
  const start = Number.isSafeInteger(shape.start) ? shape.start : 0;
  if (shape.numeric && !/^\d+$/u.test(value)) {
    return { filled: false, ...masked, refused: 'not_a_number', next: `This ${row ? 'row of code boxes' : 'code box'} takes digits only: give the code's digits alone (no dashes or letters). Nothing was typed.` };
  }
  if (row && start + chars.length > shape.boxes) {
    return { filled: false, ...masked, refused: 'too_long', limit: shape.boxes - start, length: chars.length,
      codeBox: { boxes: shape.boxes, typed: 0, of: chars.length },
      next: `The code has ${count(chars.length)} but the page shows ${shape.boxes} boxes${start > 0 ? ` (${shape.boxes - start} from the box named)` : ''}: check the code (or name the first box). Nothing was typed.` };
  }
  // A whole code from the first box takes the row as it is (what it holds is cleared first); a part of one keeps the boxes
  // before it, and is refused when boxes after it hold something.
  const wholeRow = row && start === 0 && chars.length > 1;
  if (row && shape.after > 0 && !wholeRow) {
    // Typing would complete the row with what those boxes hold: a code the agent never gave, sent by the page's own check.
    return { filled: false, ...masked, refused: 'code_boxes_not_empty', codeBox: { boxes: shape.boxes, typed: 0, of: chars.length },
      next: `${shape.after} of the boxes after where ${chars.length === 1 ? `this ${one} goes` : `these ${count(chars.length)} end`} already ${shape.after === 1 ? 'holds' : 'hold'} something, which the page would take as the end of the code. Give the whole code from the first box, or empty ${shape.after === 1 ? 'that box' : 'those boxes'} first (press Backspace in ${shape.after === 1 ? 'it' : 'each'}). Nothing was typed.` };
  }
  if (!row && shape.maxLength !== null && chars.length > shape.maxLength) {
    return { filled: false, ...masked, refused: 'too_long', limit: shape.maxLength, length: chars.length,
      codeBox: { boxes: 1, typed: 0, of: chars.length },
      next: `The code box takes at most ${shape.maxLength} characters and the code has ${chars.length}: check the code. Nothing was typed.` };
  }
  if (shape.already === true) {
    return { filled: true, ...masked, confirmedBy: 'code_readback', alreadyHeld: true,
      codeBox: { boxes: shape.boxes, typed: 0, of: chars.length, holds: `${chars.length} of ${count(chars.length)}, exactly as given` },
      next: `The ${row ? 'boxes already hold' : 'box already holds'} exactly ${chars.length === 1 ? `this ${one}` : `these ${unit}`}, so nothing was typed: typing ${chars.length === 1 ? 'it' : 'them'} again would send ${chars.length === 1 ? 'it' : 'them'} again. Read the page (describe) for its answer.` };
  }
  // A whole entry only (the box, or a row from its first box): a digit for one box of a row is no code of its own.
  const recorded = code && (!row || start === 0) ? sentKey(shape, value) : null;
  if (recorded !== null && sentCodes.has(recorded)) {
    return { filled: false, ...masked, refused: 'code_already_sent', codeBox: { boxes: shape.boxes, typed: 0, of: chars.length },
      next: 'This code was already sent into this box on this page, every digit once; sending it again would only spend another attempt. Ask the person for a new code. Nothing was typed.' };
  }
  onPhase?.('input');
  await target.noteAct?.();
  // Leftovers (a test entry, a misread code, a stop of this path's own) are cleared key by key and read back empty
  // before the first digit: a box that keeps its caret at its end would add the code to them, and the page would check
  // a code nobody gave. Boxes cleared: the single box; a whole code's row, all of it; a part's own boxes.
  const toClear = (row ? shape.held.map((held, box) => (held && box >= start && (wholeRow || box < start + chars.length) ? box : -1)) : [shape.held[0] ? 0 : -1])
    .filter(box => box >= 0).reverse();
  let clearKeys = 0;
  const clearBox = async box => {
    const at = { op: 'clearAt', box, boxes: shape.boxes };
    const len = { op: 'lenAt', box, boxes: shape.boxes };
    for (;;) {
      if (ended()) return 'deadline';
      if (clearKeys >= CLEAR_KEYS_LIMIT) return 'not_cleared';
      const state = await target.evaluate(codeBoxInPage, at).catch(() => null);
      if (state?.ok !== true) return state?.reason ?? 'code_box_changed';
      if (state.len === 0) return null;
      clearKeys += 1;
      try { await page.keyboard.press('Backspace'); } catch { return 'key_delivery_unconfirmed'; }
      const after = await target.evaluate(codeBoxInPage, len).catch(() => null);
      if (after?.ok !== true) return after?.reason ?? 'code_box_changed';
      if (after.len < state.len) continue;
      // Backspace took nothing (a caret the page keeps at the start): Delete from the start, once.
      const front = await target.evaluate(codeBoxInPage, { ...at, caret: 'start' }).catch(() => null);
      if (front?.ok !== true) return front?.reason ?? 'code_box_changed';
      clearKeys += 1;
      try { await page.keyboard.press('Delete'); } catch { return 'key_delivery_unconfirmed'; }
      const again = await target.evaluate(codeBoxInPage, len).catch(() => null);
      if (again?.ok !== true) return again?.reason ?? 'code_box_changed';
      if (again.len >= state.len) return 'not_cleared';
    }
  };
  let notCleared = null;
  for (const box of toClear) {
    notCleared = await clearBox(box);
    if (notCleared !== null) break;
  }
  if (notCleared === null && toClear.length > 0) {
    const now = await target.evaluate(codeBoxInPage, { op: 'shape', wanted: value }).catch(() => null);
    if (now?.boxes !== shape.boxes || toClear.some(box => now.held?.[box] !== false)) notCleared = 'not_cleared';
  }
  if (notCleared !== null) {
    return { filled: false, ...masked, refused: 'code_box_not_cleared', codeBox: { boxes: shape.boxes, typed: 0, of: chars.length },
      next: `The ${row ? 'boxes hold' : 'box holds'} leftover characters APC could not clear; clear ${row ? 'them' : 'it'} or reload the page, then send the code once. None of the code was typed.` };
  }
  let typed = 0;
  let stopped = null;
  const where = () => target.evaluate(codeBoxInPage, { op: 'where', start, at: 0, boxes: shape.boxes }).catch(() => null);
  for (let at = 0; at < chars.length; at += 1) {
    if (ended()) { stopped = 'deadline'; break; }
    if (row && at > 0) {
      // The page's own move to the next box, waited for; a box it never moves on from is left for the next one below.
      const from = start + at - 1;
      const until = Math.min(Date.now() + ROW_ADVANCE_MS, deadlineAtMs - 150);
      for (let now = await where(); now?.at === from && Date.now() < until; now = await where()) {
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    }
    const ready = await target.evaluate(codeBoxInPage, { op: 'prepare', start, at, boxes: shape.boxes, wanted: value })
      .catch(() => ({ ok: false, reason: 'code_box_changed' }));
    if (ready?.ok !== true) { stopped = ready?.reason ?? 'code_box_changed'; break; }
    if (at === 0) onWrite?.();
    try { await page.keyboard.type(chars[at]); } catch { stopped = 'key_delivery_unconfirmed'; break; }
    typed += 1;
  }
  if (recorded !== null && typed === chars.length) {
    sentCodes.delete(recorded);
    sentCodes.set(recorded, Date.now());
    while (sentCodes.size > SENT_LIMIT) sentCodes.delete(sentCodes.keys().next().value);
  }
  await new Promise(resolve => setTimeout(resolve, Math.max(0, Math.min(READ_SETTLE_MS, deadlineAtMs - Date.now() - 50))));
  const read = await target.evaluate(codeBoxInPage, { op: 'read', start, wanted: value, boxes: shape.boxes }).catch(() => null);
  const of = chars.length;
  const boxesFilled = row && read?.ok === true ? `; ${read.filledBoxes} of ${shape.boxes} boxes filled` : '';
  const holds = read?.ok !== true ? 'nothing readable: the box is gone or was replaced (the page moved on)'
    : read.empty ? 'empty'
      : read.exact ? `${of} of ${count(of)}, exactly as typed${boxesFilled}`
        : `${read.asTyped} of ${count(of)} as typed${read.other ? ', and other characters' : ''}${boxesFilled}`;
  const codeBox = { boxes: shape.boxes, typed, of, holds, ...(toClear.length > 0 ? { cleared: toClear.length } : {}) };
  if (typed === of) {
    if (read?.ok === true && read.exact) {
      const open = row ? shape.boxes - read.filledBoxes : 0;
      return { filled: true, ...(hidden ? masked : { value }), confirmedBy: 'code_readback', codeBox,
        next: open > 0
          ? `The boxes hold ${of === 1 ? `this ${one}` : `these ${count(of)}`} exactly as typed, each once; ${open} of ${shape.boxes} boxes ${open === 1 ? 'is' : 'are'} still empty, so the page has no whole code yet. Never type ${of === 1 ? 'it' : 'them'} again: give only the missing ones (fill the first empty box).`
          : `The ${row ? 'boxes hold' : 'box holds'} the code exactly as typed, each ${one} once. Never type this code again. Read the page (describe): it may check the code by itself; press its own button (Verify, Continue) only if it still waits for one.` };
    }
    if (read?.ok !== true || read.empty) {
      // Every key went in once, in order; then the page emptied the box or moved on: what a page that checks its code
      // on the last digit does. Said so, never typed again.
      return { filled: true, ...masked, confirmedBy: 'keys', taken: true, codeBox,
        next: `Every ${one} of the code went in once, in order; then the page ${read?.ok !== true ? 'replaced the box or moved on' : 'emptied the box'}: it has most likely checked the code already. Read what the page says now (describe). Never type this code again: if the page says it is wrong or expired, ask the person for a new code.` };
    }
    return { filled: false, ...masked, unconfirmed: true, reason: 'code_not_held', codeBox,
      next: `Every ${one} was typed once, but the box now holds ${holds}. Nothing more was typed. Read the page (describe) before acting: do not type the code again into a box the page may already have checked.` };
  }
  const reason = typed === 0 && stopped === 'unfocusable' ? 'code_box_unfocusable'
    : stopped === 'deadline' ? 'settlement_deadline' : typed === 0 ? 'code_box_changed' : 'code_box_changed_while_typing';
  return { filled: false, ...masked, unconfirmed: true, reason, codeBox,
    next: typed === 0 ? `Nothing was typed: ${stopped === 'unfocusable' ? 'the code box would not take the focus' : 'the code box changed before the first key'}. Read the page (describe) before trying again.`
      : `${typed} of ${count(of)} ${typed === 1 ? 'was' : 'were'} typed, then the typing stopped: ${stopped === 'focus_moved' ? 'the page moved the focus out of the code box'
        : stopped === 'key_not_taken' ? `the box did not hold ${typed === 1 ? 'the first' : 'the last one'} as typed`
          : stopped === 'not_empty' ? 'the next box already held something'
            : stopped === 'deadline' ? 'the time ran out' : 'the code box changed'}. Nothing more was typed. The box now holds ${holds}. Read the page (describe) before acting again; a fill of the code clears what is left first.` };
}
