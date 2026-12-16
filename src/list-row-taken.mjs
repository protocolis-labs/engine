// Whether a field took the list row pressed for it (FC-0292, ROWFILL32). Pure: strings and plain records in, a boolean
// out; no DOM, no clock. The page side only reads the field's value and the values around it, before and after the press.
//
// A row's parts are its lines, and each line's comma-separated pieces, every one compared whole after normalising
// (NFKC, spaces collapsed, trimmed, lower case). Another row's parts are any part of any other row the listing held.
//
// Both of these, always:
// - The field itself changed, to a whole line of the chosen row (one other rows share will do for this half). Else not
//   taken, whatever else changed.
// - Something says it is this row and no other: that line itself, no other row holding it as a part; or a field that
//   belongs with the box (the page side reads only those: its form, or its nearest ancestor holding other controls)
//   changed from what it held (a field drawn only after the press held nothing) to a part the chosen row holds and no
//   other row does. Fields filled with words several rows share prove nothing.
const normal = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const linesOf = text => `${text ?? ''}`.split('\n').map(normal).filter(Boolean);
const partsOf = text => linesOf(text).flatMap(line => [line, ...line.split(',').map(normal)]).filter(Boolean);

export function mainRowPickTaken({ value, beforeValue, chosenText, otherTexts = [], linkedBefore = null, linkedAfter = null }) {
  const mine = new Set(partsOf(chosenText)), lines = new Set(linesOf(chosenText));
  const theirs = new Set(otherTexts.flatMap(partsOf));
  const own = part => part !== '' && mine.has(part) && !theirs.has(part);
  if (value === null || value === undefined || beforeValue === null || beforeValue === undefined) return false;
  if (normal(value) === normal(beforeValue) || !lines.has(normal(value))) return false;
  if (!theirs.has(normal(value))) return true;
  if (!linkedBefore || !linkedAfter) return false;
  return Object.entries(linkedAfter).some(([key, now]) => normal(Object.hasOwn(linkedBefore, key) ? linkedBefore[key] : '') !== normal(now)
    && own(normal(now)));
}

// ROWFILL33, main's 2 Nov ruling: compute main first; only positive (a)-(c) evidence can override it.
export function rowPickOverride(input) {
  const { chosenText, otherTexts = [], linkedBefore = null, linkedAfter = null,
    conflictBefore = linkedBefore, conflictAfter = linkedAfter, excludedKeys = [],
    confirmedValue, finalValue, finalConnected } = input;
  const mine = new Set(partsOf(chosenText)), theirs = new Set(otherTexts.flatMap(partsOf));
  if (conflictBefore && conflictAfter && Object.entries(conflictAfter).some(([key, value]) =>
    Object.hasOwn(conflictBefore, key) && normal(conflictBefore[key]) !== normal(value)
      && theirs.has(normal(value)) && !mine.has(normal(value)))) return 'other-row'; // (a)
  if (excludedKeys.length && !mainRowPickTaken({ ...input,
    linkedAfter: Object.fromEntries(Object.entries(linkedAfter ?? {}).filter(([key]) => !excludedKeys.includes(key))) }))
    return 'other-block'; // (b): remove only provably unrelated evidence main counted.
  if (confirmedValue !== undefined && (finalConnected === false
    || finalValue !== undefined && normal(finalValue) !== normal(confirmedValue))) return 'final-value'; // (c)
  return null;
}

export function rowPickTaken(input) {
  const main = mainRowPickTaken(input);
  return main && rowPickOverride(input) === null;
}

// Shared by chooseOption's polling/final reads and the side-by-side parity contract.
// Keep the actual override with its answer, and bind (b) to the confirming read.
export function rowPickConfirmation({ state, baseline, beforeValue, chosenText, otherTexts, confirmed = null }) {
  if (confirmed) {
    if (!confirmed.shown || !state) return confirmed;
    const override = rowPickOverride({ ...confirmed.input,
      conflictBefore: state.conflictBefore, conflictAfter: state.conflictAfter,
      confirmedValue: confirmed.value, finalValue: state.value, finalConnected: state.connected });
    return { ...confirmed, shown: override === null, override };
  }
  const input = { value: state?.value, beforeValue, chosenText, otherTexts,
    linkedBefore: baseline !== null ? state?.legacyBefore : null, linkedAfter: state?.legacyLinked,
    conflictBefore: state?.conflictBefore ?? {}, conflictAfter: state?.conflictAfter ?? {}, excludedKeys: state?.excludedKeys ?? [] };
  const main = state?.connected === true && mainRowPickTaken(input);
  const override = main ? rowPickOverride(input) : null;
  return { shown: main && override === null, override, input, value: state?.value };
}
