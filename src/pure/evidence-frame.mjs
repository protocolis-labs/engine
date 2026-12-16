// Pure rules for the frame a finish leaves on screen (see evidence-frame.spec.md beside this file): how far to turn
// the page so that what makes the shown values evidence stays in the same screenshot as the values.
// - end: the values are in view and their list ends just below the view's edge (a pager, a footer): the least turn
//   that brings that end into view, every value still in view and the list's heading kept when it is in view; a
//   query box kept too when the end still shows with it (the list's end beats a query box).
// - up: the same values in view with no end to bring in, and the list's query box (else its heading) above the view's
//   top: the least turn up that brings it in, every value still 8 px above the bottom (dev-ca946b99: five titles and
//   dates framed by an earlier read, the search box just above the frame: "the search bar ... not visible").
//   A bar the up turn itself brings in at the view's top (a header that hides while the page turns down and shows
//   when it turns up: revealedTopInset, measured after the turn) is turned past too: the same target 8 px under it,
//   every value still 8 px above the bottom, else none (dev-ca946b99 step: the 80 px turn brought the box in and a
//   57 px header slid over it).
// - heading: the page is turned to bring the values in; when that turn would push the list's heading (a result
//   count, a query box, a sort control's state) out above the view, the turn that keeps it, if every value still fits
//   (and the query box above it too, when that also fits).
// No DOM, no globals, no clock: the page is measured elsewhere, and this decides. Every input comes in as plain JSON
// and every answer goes out as plain JSON (evidenceFrame). The golden vectors in tests/vectors/evidence-frame.vectors.json
// are the contract any implementation must pass (JS today; Rust → WebAssembly later). Rounding is JS Math.round:
// halves toward +∞ (a port rounds as floor(x + 0.5), not Rust's f64::round).

// The lowest value's bottom at or below this share of the view: the values sit in the view's lower part.
export const LOWER_PART = 0.6;
// The most an end turn moves, as a share of the view: a small turn, never a new screen.
export const END_CAP = 0.25;
// How much of a tall end (a footer) is enough to see, and the room kept below what is brought in.
export const END_SHOWN = 48;
export const END_ROOM = 32;
// The room kept above values and a heading (under the top bar), and below values (above the bottom bar).
export const TOP_ROOM = 8;

const finite = value => typeof value === 'number' && Number.isFinite(value);
const box = value => value !== null && typeof value === 'object' && finite(value.top) && finite(value.bottom)
  && value.bottom >= value.top;
const none = why => ({ delta: 0, rule: 'none', why });

export function evidenceFrame(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'bad_input' };
  const { wordsBoxes, viewHeight } = input;
  if (!Array.isArray(wordsBoxes) || !wordsBoxes.every(box) || !finite(viewHeight) || viewHeight <= 0) return { error: 'bad_input' };
  for (const key of ['scrollTop', 'scrollMax', 'topInset', 'bottomInset', 'plannedDelta', 'revealedTopInset']) {
    if (input[key] !== undefined && input[key] !== null && !finite(input[key])) return { error: 'bad_input' };
  }
  for (const key of ['trailingMarkerBox', 'headingBox', 'queryBox']) {
    if (input[key] !== undefined && input[key] !== null && !box(input[key])) return { error: 'bad_input' };
  }
  const H = viewHeight;
  const inset = finite(input.topInset) ? Math.max(0, input.topInset) : 0;
  // The bottom of a bar an up turn brought in at the view's top (never above the top bar that stood before it).
  const revealed = finite(input.revealedTopInset) ? Math.max(inset, input.revealedTopInset) : inset;
  // The view's lowest line a person sees: above a bar standing at the view's bottom (a cookie bar, a bottom nav).
  const B = H - (finite(input.bottomInset) ? Math.max(0, input.bottomInset) : 0);
  const planned = finite(input.plannedDelta) ? input.plannedDelta : 0;
  // The page's own room to turn, where it is known (else the turn the plan asks for stands).
  const known = finite(input.scrollTop) && finite(input.scrollMax);
  const down = known ? Math.max(0, input.scrollMax - input.scrollTop) : Infinity;
  const up = known ? Math.max(0, input.scrollTop) : Infinity;
  const clamp = delta => Math.round(Math.max(-up, Math.min(down, delta)));
  if (wordsBoxes.length === 0) return none('no values');
  if (B - inset < 1) return none('no view between the bars');
  const firstTop = Math.min(...wordsBoxes.map(entry => entry.top));
  const lowest = Math.max(...wordsBoxes.map(entry => entry.bottom));
  const heading = input.headingBox ?? null;
  const query = input.queryBox ?? null;
  const inView = entry => entry.top >= inset - 1 && entry.bottom <= B + 1;
  // A query box is a second keep only when it stands above the heading (else it is the heading, or below it).
  const second = query !== null && query.top < firstTop && (heading === null || query.top < heading.top) ? query : null;

  if (Math.abs(planned) < 2) {
    const ended = endRule();
    if (ended.rule === 'end' || firstTop < inset - 1 || lowest > B + 1 || lowest < H * LOWER_PART) return ended;
    // up: what says what the list is stands above the view: brought in, the query box first, when every value stays.
    for (const above of [second, heading]) {
      if (above === null || above.top >= inset - 1 || above.top >= firstTop) continue;
      const delta = Math.round(above.top - inset - TOP_ROOM);
      if (lowest - delta > B - TOP_ROOM || -delta > up) continue;
      if (revealed <= inset) return { delta, rule: 'up' };
      // The same target 8 px under the bar the turn brought in, when every value and the page's room still allow.
      const past = Math.round(above.top - revealed - TOP_ROOM);
      if (lowest - past > B - TOP_ROOM || -past > up) return none('no room under the revealed bar');
      return { delta: past, rule: 'up' };
    }
    return ended;
  }

  // heading: the planned turn brings the values in; the list's query box, else its heading, kept when the plan
  // pushes it out above the view and every value still fits (its bottom 8 px above the view's lowest line).
  const low = lowest - B + TOP_ROOM;
  if (second !== null && second.top - planned < inset && second.top - inset - TOP_ROOM >= low) {
    return { delta: clamp(second.top - inset - TOP_ROOM), rule: 'heading' };
  }
  if (heading === null || heading.top >= firstTop) return { delta: clamp(planned), rule: 'planned' };
  if (heading.top - planned >= inset) return { delta: clamp(planned), rule: 'planned' };
  const keep = heading.top - inset - TOP_ROOM;
  if (keep < low) return { delta: clamp(planned), rule: 'planned' };
  return { delta: clamp(keep), rule: 'heading' };

  function endRule() {
    // end: the values are where they stay; only the end of their list may be brought in below them.
    const end = input.trailingMarkerBox ?? null;
    if (end === null) return none('no list end');
    if (firstTop < inset - 1 || lowest > B + 1) return none('values not in view');
    if (lowest < H * LOWER_PART) return none('values above the lower part');
    if (end.bottom <= B + 2) return none('list end in view');
    if (end.top < lowest) return none('list end not below the values');
    if (down < 2) return none('the page turns no further');
    // What must show of the end: all of it, or its first 48 px when it is taller (a footer).
    const need = Math.min(END_SHOWN, end.bottom - end.top);
    const wanted = end.top + need + END_ROOM - B;
    // Every value stays in view below the bar; a heading in view stays in view, with the same room.
    let keep = firstTop - inset - TOP_ROOM, why = 'no room above the values';
    if (heading !== null && inView(heading) && heading.top - inset - TOP_ROOM < keep) {
      keep = heading.top - inset - TOP_ROOM;
      why = 'no room above the heading';
    }
    const delta = Math.round(Math.min(wanted, down, keep, H * END_CAP));
    if (delta < 2) return none(why);
    if (end.top - delta + need > B) return none('list end out of reach');
    // The query box in view stays when the end still shows with it; else the end is brought in and it leaves.
    if (second !== null && inView(second)) {
      const kept = Math.round(Math.min(delta, second.top - inset - TOP_ROOM));
      if (kept < delta && kept >= 2 && end.top - kept + need <= B) return { delta: kept, rule: 'end' };
    }
    return { delta, rule: 'end' };
  }
}
