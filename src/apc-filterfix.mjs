// FILTERFIX36 (10 Nov 2026; the rule since 11 Nov 2026, its switch APC_FILTERFIX removed, owner's rule): both groups of
// rules are always on.
//   the replies rules: a refused or not-ok filter, sort or search command names what the page offers (a sort the reader
//             recognised no control for, a missing facet, a refused search, what a not-ok refine left applied, a click
//             on words inside a closed menu). Nothing is pressed, typed or navigated by them.
//   the acting rules: a verdict kept through refine's own closing of a panel, a combobox's options judged once its
//             list has settled, a choice input's label pressed where its own box cannot be, a sort menu admitted by
//             what its list holds.
// The two names stay so each inserted block keeps its one guard, asked with `typeof` first (a function's text run apart
// from its module, as landed tests run slices in a vm, still takes main's path there). The environment is not read.
// No import, so every module of the lane (and the page-action modules it inserts into) can read it without a cycle.
/** The replies rules are on. */
export const filterFixOn = () => true;
/** The rules that change what the engine does on a page are on. */
export const filterFixActs = () => true;

// ---- B2's guards, as pure predicates (each has a row-by-row test) ---------------------------------------------------

/**
 * What main's cover facts name over a control: a modal dialog or a consent tool. Nothing is pressed around either.
 * `cover` is a refused press, the cover check's answer, or a control's own activation facts.
 */
export function coverForbidsLabel(cover) {
  return cover?.coveredBy?.modal === true || cover?.coveredBy?.consent === true || cover?.blocking?.modal === true || cover?.blocking?.kind === 'consent';
}

/** B2 in refine: the cover check refused, for a modal dialog, a consent tool, or a layer it does not describe. */
export function coverLayered(cover) {
  return cover?.reason === 'control_covered' && (!cover.coveredBy || coverForbidsLabel(cover));
}

/**
 * B2 in check: may a label press follow main's own press? Only after a refusal that came before ANY input by main in
 * that call (REVIEW-2 N3, REVIEW-3 R3-3). Main's refusal of a covered control (`control_covered`) can follow input
 * it does not report: the wheel that positions the control, the edge bar's wheel, a covering layer's close control
 * (its `closeTried` is kept only beside advice), a re-hover of a menu's trigger. So a refusal is enough only when it
 * says in so many words that no input began (`inputBegan: false`), names no modal dialog, consent tool or dialog
 * over the control, and carries no trace of a route, a delivery, a close, a wait or a re-hover. Main's refusals say
 * no such thing today: `check` then answers as main does, and refine and the click by words keep the label press.
 */
export function labelPressAllowedAfter(pressed) {
  if (!pressed || typeof pressed !== 'object' || pressed.inputBegan !== false) return false;
  if (pressed.activated === true || pressed.via !== undefined || pressed.pressBegan === true || pressed.closeTried !== undefined) return false;
  if (pressed.unconfirmed === true || pressed.reason === 'activation_unconfirmed' || pressed.busy === true || pressed.waited !== undefined) return false;
  if (pressed.recovered !== undefined || pressed.reopened !== undefined || pressed.unshown !== undefined) return false;
  if (typeof pressed.coveredBy?.dialog === 'string') return false;
  return !coverForbidsLabel(pressed);
}
