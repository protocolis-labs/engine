// Pure rules for where a finish leaves the page (see resting-view.spec.md beside this file). Frames are taken only
// between ops: what a person reviewing the run sees is where each op leaves the view, never a view an op passes
// through. No DOM, no I/O, no globals, no clock: plain JSON in, plain JSON out.

// firstLook (FINISHVIEW d): a finish of more values than one look takes (ten) looks first at the LAST ten given, the
// far end of a list answer; the earlier ones wait for the next finish, so the continuation ends on the list's head.
export function firstLook(values, bound = 10) {
  if (!Array.isArray(values) || values.some(value => typeof value !== 'string') || !Number.isSafeInteger(bound) || bound < 1) {
    return { error: 'bad_input' };
  }
  return values.length <= bound ? { look: [...values], back: [] }
    : { look: values.slice(values.length - bound), back: values.slice(0, values.length - bound) };
}

// restingView (FINISHVIEW a): one turn at the end of a finish whose answer is shown, so that the controls showing the
// task's held conditions (the sort label, the applied chips or checked options) and the list's first record stand in
// view with it. Precedence inside the one view: every answer box stays in view (never traded); then the held entries,
// the sort's first; then the first record. Nothing is chased by a second turn. Coordinates are the view's (top 0).
// COUNTEDRANGE: `edge` is the last record of the counted set the task rests on (ties included); it ranks after the held
// entries and before the head, and it is never traded for the answer (an edge that cannot stand in view with the answer
// is simply not held). With nothing held and no head, an edge alone is enough to turn for.
// Input: { viewHeight, topInset?, bottomInset?, answer: [{top, bottom}], held: [{entry, kind: 'sort'|'filter', top,
// bottom}], head?: {top, bottom}|null, edge?: {top, bottom}|null, scrollTop?, scrollMax? }. An entry may have several boxes (a chip and its rail
// option): it is in view when one of them is. Answer: { delta, rule: 'held'|'none', held, sort, head, why? } or
// { error: 'bad_input' }. delta > 0 turns the page down (as the wheel does).
const MARGIN = 8;
const finite = value => typeof value === 'number' && Number.isFinite(value);
const boxOk = value => value !== null && typeof value === 'object' && finite(value.top) && finite(value.bottom) && value.bottom >= value.top;
// CONDLINE (0.10.4; main's ruling after the reader, 17 Nov 2026): a held entry of kind `line` is no control. It is the
// page's own line that states the value of a range condition the task asks for ("Duration: 3 weeks" for "less than 5
// weeks"), on a page with no control for it. It is LAST of everything the view holds, and it is only ever ADDED: the
// view is decided exactly as if no line had been given (the answer, the sort, the held controls, the qualifier, the
// counted set's edge and its tied rows, the first record, the record whole: the rule below, untouched), and a line is
// then held only by a turn that keeps in view every box that view holds (each answer box, each place of a held entry,
// the edge, the first record, the record whole) and counts no fewer sorts, held controls or qualifiers. Of such
// turns: the one with the most lines, then the least away from where the view rested. With no such turn the answer is
// exactly the rule's own, and `line: 0`: a line never displaces anything. `line` (the lines in view) is in the answer
// only when a line was given, so every other answer is as it was.
export function restingView(input) {
  const lines = input !== null && typeof input === 'object' && !Array.isArray(input) && Array.isArray(input.held)
    ? input.held.filter(one => one !== null && typeof one === 'object' && one.kind === 'line') : [];
  if (lines.length === 0) return restTied(input);
  // (The rule is asked without the lines, and they are added to its answer. The bound on `held` counts them too.)
  if (input.held.length > 40 || !lines.every(one => boxOk(one) && Number.isSafeInteger(one.entry) && one.entry >= 0)) return { error: 'bad_input' };
  const note = {};
  const plan = restTied({ ...input, held: input.held.filter(one => !lines.includes(one)) }, note);
  return plan.error ? plan : withLines(input, lines, plan, note);
}
// COUNTEDWHOLE (0.10.4, main's ruling 16 Nov 2026): `tied` (optional box) is the counted set's tied records WHOLE, from the
// Nth record's row top to the last tied record's row foot. The view rests where every tied row is whole beside the answer
// when that fits: the rule below with `tied` as the edge, taken only when it holds the rows and no fewer held entries
// than the rule with the words. Otherwise exactly as before, on `edge` (the last tied record's words). The answer adds
// `tied`: true when the rows are whole, false when the view rests as before. No `tied` given: the rule as it was.
// (CONDLINE: `note`, when given, is told where the answer's view rests: `ref`, the turn its counts were taken at, and
// `edge`, the tied rows when they were taken as the edge. Only withLines asks; the answers are untouched by it.)
function restTied(input, note = null) {
  const tied = input !== null && typeof input === 'object' && !Array.isArray(input) ? input.tied ?? null : null;
  if (tied === null) return restOnce(input, note);
  if (!boxOk(tied)) return { error: 'bad_input' };
  const { tied: _rows, ...words } = input;
  const ofWords = note === null ? null : {}, ofRows = note === null ? null : {};
  const was = restOnce(words, ofWords);
  if (was.error) return was;
  const whole = restOnce({ ...words, edge: tied }, ofRows);
  const fewer = [[was.sort, whole.sort], [was.held, whole.held], [was.qualifier, whole.qualifier]].find(([a, b]) => a !== b);
  const rows = !whole.error && whole.edge === true && !(fewer && fewer[0] > fewer[1]);
  if (note !== null) Object.assign(note, rows ? { ...ofRows, edge: tied } : ofWords);
  if (rows) return { ...whole, tied: true };
  return { ...was, tied: false };
}
// CONDLINE: the lines, added to the answer the rule has given (`plan`, resting at `note.ref`). The band and the room
// are the rule's own. A turn is taken only when it keeps in view every box the view holds at `note.ref` (each answer
// box, each place of a held entry, the edge, the first record, the record whole) and counts no fewer sorts, held
// controls or qualifiers than there. What the answer then says is what the view holds at that turn.
function withLines(input, lines, plan, note) {
  const unheld = { ...plan, line: 0 };
  const ref = note.ref;
  if (!finite(ref)) return unheld;
  const { viewHeight, answer, head = null, whole = null } = input;
  const edge = note.edge ?? input.edge ?? null;
  const controls = input.held.filter(one => !lines.includes(one));
  const bandTop = (input.topInset ?? 0) + MARGIN, bandBottom = viewHeight - (input.bottomInset ?? 0) - MARGIN;
  const fits = (one, delta) => one.top - delta >= bandTop && one.bottom - delta <= bandBottom;
  let lo = Math.max(...answer.map(one => one.bottom)) - bandBottom;
  let hi = Math.min(...answer.map(one => one.top)) - bandTop;
  if (finite(input.scrollTop)) lo = Math.max(lo, -input.scrollTop);
  if (finite(input.scrollTop) && finite(input.scrollMax)) hi = Math.min(hi, input.scrollMax - input.scrollTop);
  if (lo > hi) return unheld;
  const clamp = value => Math.round(Math.min(hi, Math.max(lo, value)));
  // (The rule's own count: an entry is a sort when one of its places in view is a sort's, then a filter, then a qualifier.)
  const countAt = delta => {
    const kinds = new Map();
    for (const one of controls) {
      if (!fits(one, delta)) continue;
      const kind = kinds.get(one.entry);
      kinds.set(one.entry, kind === 'sort' || one.kind === 'sort' ? 'sort' : kind === 'filter' || one.kind === 'filter' ? 'filter' : 'qualifier');
    }
    const list = [...kinds.values()];
    return { sort: list.filter(kind => kind === 'sort').length, held: list.filter(kind => kind !== 'qualifier').length,
      qualifier: list.filter(kind => kind === 'qualifier').length };
  };
  const boxes = [...controls, ...(edge ? [edge] : []), ...(head ? [head] : []), ...(whole ? [whole] : [])];
  const inView = boxes.filter(one => fits(one, ref)), counted = countAt(ref);
  const keeps = delta => {
    if (!answer.every(one => fits(one, delta)) || !inView.every(one => fits(one, delta))) return false;
    const now = countAt(delta);
    return now.sort >= counted.sort && now.held >= counted.held && now.qualifier >= counted.qualifier;
  };
  // The turns worth asking: where the view rests, and each box's top at the band's top or its foot at the band's foot.
  const turns = new Set([ref, clamp(lo), clamp(hi)]);
  for (const one of [...lines, ...boxes]) {
    turns.add(clamp(one.top - bandTop));
    turns.add(clamp(one.bottom - bandBottom));
  }
  let best = null;
  for (const delta of turns) {
    if (!keeps(delta)) continue;
    const count = new Set(lines.filter(one => fits(one, delta)).map(one => one.entry)).size;
    const away = Math.abs(delta - ref);
    if (count === 0) continue;
    if (best === null || count > best.count || (count === best.count && (away < best.away || (away === best.away && delta < best.delta)))) best = { delta, count, away };
  }
  if (best === null) return unheld;
  const { why: _why, ...rest } = plan;
  const holds = { ...rest, ...countAt(best.delta), head: head !== null && fits(head, best.delta), whole: whole !== null && fits(whole, best.delta),
    ...(Object.hasOwn(plan, 'edge') ? { edge: edge !== null && fits(edge, best.delta) } : {}), line: best.count };
  // (As the rule: a turn of one pixel is no turn.)
  return Math.abs(best.delta) < 2 ? { ...holds, delta: 0, rule: 'none', why: 'already in view' } : { ...holds, delta: best.delta, rule: 'held' };
}
function restOnce(input, note = null) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'bad_input' };
  const { viewHeight, answer, held, head = null, whole = null, edge = null } = input;
  const topInset = input.topInset ?? 0, bottomInset = input.bottomInset ?? 0;
  if (!finite(viewHeight) || viewHeight <= 0 || !finite(topInset) || !finite(bottomInset) || topInset < 0 || bottomInset < 0
    || !Array.isArray(answer) || answer.length < 1 || answer.length > 20 || !answer.every(boxOk)
    || !Array.isArray(held) || held.length > 40
    || !held.every(one => boxOk(one) && Number.isSafeInteger(one.entry) && one.entry >= 0 && ['sort', 'filter', 'qualifier'].includes(one.kind))
    || (head !== null && !boxOk(head)) || (whole !== null && !boxOk(whole)) || (edge !== null && !boxOk(edge))
    || (input.scrollTop !== undefined && input.scrollTop !== null && (!finite(input.scrollTop) || input.scrollTop < 0))
    || (input.scrollMax !== undefined && input.scrollMax !== null && !finite(input.scrollMax))) return { error: 'bad_input' };
  const none = (why, at = null) => ({ delta: 0, rule: 'none', held: at?.held ?? 0, sort: at?.sort ?? 0, qualifier: at?.qualifier ?? 0,
    head: at?.head ?? false, whole: at?.whole ?? false, ...(edge !== null ? { edge: at?.edge ?? false } : {}), why });
  // (CONDLINE: where this answer's view rests is noted for the lines that may be added to it.)
  const rests = (delta, plan) => { if (note !== null) note.ref = delta; return plan; };
  const bandTop = topInset + MARGIN, bandBottom = viewHeight - bottomInset - MARGIN;
  if (bandBottom - bandTop < 1) return none('no view between the bars');
  const fits = (one, delta) => one.top - delta >= bandTop && one.bottom - delta <= bandBottom;
  const answerIn = delta => answer.every(one => fits(one, delta));
  if (held.length === 0 && head === null && whole === null && edge === null && answerIn(0)) return rests(0, none('no held controls'));
  // Every answer box stays in view: the turns that keep them all.
  let lo = Math.max(...answer.map(one => one.bottom)) - bandBottom;
  let hi = Math.min(...answer.map(one => one.top)) - bandTop;
  if (lo > hi) return none('answer fills the view');
  // The page's room, where it is known: no turn up past its top, none down past its end.
  if (finite(input.scrollTop)) lo = Math.max(lo, -input.scrollTop);
  if (finite(input.scrollTop) && finite(input.scrollMax)) hi = Math.min(hi, input.scrollMax - input.scrollTop);
  if (lo > hi) return none('no room');
  const score = delta => {
    const entries = new Map();
    for (const one of held) {
      if (!fits(one, delta)) continue;
      const was = entries.get(one.entry);
      entries.set(one.entry, was === 'sort' || one.kind === 'sort' ? 'sort' : was === 'filter' || one.kind === 'filter' ? 'filter' : 'qualifier');
    }
    const kinds = [...entries.values()];
    return { answer: answerIn(delta), sort: kinds.filter(kind => kind === 'sort').length,
      held: kinds.filter(kind => kind !== 'qualifier').length, qualifier: kinds.filter(kind => kind === 'qualifier').length,
      edge: edge !== null && fits(edge, delta), head: head !== null && fits(head, delta), whole: whole !== null && fits(whole, delta) };
  };
  // Precedence: the answer in view, the sort, the held controls, the qualifier, the first record, the record whole.
  const order = ['answer', 'sort', 'held', 'qualifier', 'edge', 'head', 'whole'];
  const compare = (a, b) => {
    for (const key of order) if (Number(a[key]) !== Number(b[key])) return Number(a[key]) - Number(b[key]);
    return 0;
  };
  const clamp = value => Math.round(Math.min(hi, Math.max(lo, value)));
  // Where the turn would rest with nothing else to bring in: still, or (an answer out of view) its first box a fifth of
  // the way down, as the finish's own look places a value.
  const anchor = answerIn(0) ? 0 : clamp(Math.min(...answer.map(one => one.top)) - (topInset + (viewHeight - topInset - bottomInset) * 0.2));
  const candidates = new Set([0, anchor, clamp(lo), clamp(hi)]);
  for (const one of [...held, ...(head ? [head] : []), ...(whole ? [whole] : []), ...(edge ? [edge] : [])]) {
    candidates.add(clamp(one.top - bandTop));
    candidates.add(clamp(one.bottom - bandBottom));
  }
  const still = score(0);
  let best = 0, bestScore = still;
  for (const delta of [...candidates].sort((a, b) => Math.abs(a - anchor) - Math.abs(b - anchor) || a - b)) {
    const now = score(delta);
    if (compare(now, bestScore) > 0) { best = delta; bestScore = now; }
  }
  // COUNTEDRANGE: with nothing held (and no whole record to show), the edge is the only reason to turn: an edge that cannot
  // stand in view with the answer (at any turn) turns nothing, and the head alone never does. A held item still wins over the edge.
  if (held.length === 0 && whole === null && edge !== null && !bestScore.edge && !still.edge) return rests(0, none('edge does not fit with the answer', still));
  const out = { held: bestScore.held, sort: bestScore.sort, qualifier: bestScore.qualifier, head: bestScore.head, whole: bestScore.whole,
    ...(edge !== null ? { edge: bestScore.edge } : {}) };
  // (EVIDENCEFIT review, EF1: a best turn of one pixel is no turn, and what the view then holds is what that best turn
  // holds, to within the pixel: reported so, never the counts of standing exactly still. Else a taller view could report
  // less than a shorter one, and restingNeed's rank would not be monotone.)
  if (best === 0 || Math.abs(best) < 2) {
    return rests(best, none(bestScore.held > 0 || bestScore.qualifier > 0 || bestScore.head || bestScore.whole || bestScore.edge ? 'already in view' : 'nothing more fits', bestScore));
  }
  return rests(best, { delta: best, rule: 'held', ...out });
}

// restingNeed (EVIDENCEFIT, 0.10.4): the view height at which the resting view would hold MORE of what the look found
// than the present view can, every answer box still in view. What counts: the held entries (the sort's first, then the
// rest, then the qualifier) and, when an edge is given, the counted set's edge and then its first record (the set runs
// from the one to the other). The record whole, and a first record with no edge, never ask for a taller view.
// CONDLINE: a line counts LAST (after the edge and the first record). It is held only beside everything else the view
// holds, so with a line the first record's and the record whole's boxes are among those a height is asked for.
// Same input as restingView, and `limit`: the tallest view worth asking about (default four of this view). The page's
// room (scrollTop, scrollMax) is not considered: a taller view is looked at again, and what it then holds decides.
// Answer: { need: null } when no taller view within the limit holds more; else { need, all }: the smallest height that
// holds more, and the smallest that holds all a view of the limit's height can (never below `need`). Whole CSS px.
// The rank is restingView's own precedence, so a taller view never ranks lower than a shorter one.
export function restingNeed(input) {
  const now = restingView(input);
  if (now.error) return { error: now.error };
  const { viewHeight, answer, held, head = null, edge = null, tied = null } = input;
  const limit = input.limit ?? viewHeight * 4;
  if (!finite(limit) || limit <= 0) return { error: 'bad_input' };
  const pad = (input.topInset ?? 0) + (input.bottomInset ?? 0) + 2 * MARGIN;
  // (COUNTEDWHOLE: the edge ranks 2 with its tied rows whole, 1 with the last tied record's words only, 0 without.)
  const lined = held.some(one => one.kind === 'line');
  const rank = plan => [plan.sort, plan.held, plan.qualifier, ...(edge !== null ? [Number(plan.edge === true) + Number(plan.tied === true), Number(plan.head === true)] : []),
    ...(lined ? [plan.line ?? 0] : [])];
  const more = (a, b) => {
    for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return a[index] > b[index];
    return false;
  };
  const { scrollTop: _top, scrollMax: _max, ...rest } = input;
  const at = height => { const plan = restingView({ ...rest, viewHeight: height }); return plan.error ? null : rank(plan); };
  // A view that holds a set of boxes with the answer starts at one of their tops and ends at one of their bottoms.
  const things = [...held, ...(edge !== null ? [edge, ...(tied !== null ? [tied] : []), ...(head !== null ? [head] : [])] : []),
    ...(lined ? [...(edge === null && head !== null ? [head] : []), ...(input.whole ? [input.whole] : [])] : [])];
  const first = Math.min(...answer.map(one => one.top)), last = Math.max(...answer.map(one => one.bottom));
  const tops = [first, ...things.map(one => one.top).filter(top => top < first)];
  const bottoms = [last, ...things.map(one => one.bottom).filter(bottom => bottom > last)];
  // (The exact height, and the two above it: a turn is a whole number of pixels, and boxes are not always.)
  const heights = [...new Set(tops.flatMap(top => bottoms.flatMap(bottom => { const exact = Math.ceil(bottom - top + pad); return [exact, exact + 1, exact + 2]; })))]
    .filter(height => height > viewHeight && height <= limit).sort((a, b) => a - b);
  if (heights.length === 0) return { need: null };
  // CONDLINE: with a line the heights are asked in turn, never by halving: whether a view holds a line is not monotone
  // in its height (a taller view may rest on another control of the same count, and the line fit only beside the first).
  // `need` is then the smallest of these heights whose view holds more, `all` the smallest that holds the most of them.
  if (lined) {
    const base = rank(now), ranks = heights.map(at);
    const first = ranks.findIndex(ranked => ranked !== null && more(ranked, base));
    if (first < 0) return { need: null };
    const most = ranks.reduce((top, ranked) => (ranked !== null && more(ranked, top) ? ranked : top), ranks[first]);
    return { need: heights[first], all: heights[ranks.findIndex(ranked => ranked !== null && !more(most, ranked))] };
  }
  const base = rank(now), best = at(heights.at(-1));
  if (best === null || !more(best, base)) return { need: null };
  const firstWhere = test => {
    let lo = 0, hi = heights.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1, ranked = at(heights[mid]);
      if (ranked !== null && test(ranked)) hi = mid; else lo = mid + 1;
    }
    return heights[lo];
  };
  const need = firstWhere(ranked => more(ranked, base));
  return { need, all: Math.max(need, firstWhere(ranked => !more(best, ranked))) };
}

// recordNeighbour (FINISHVIEW b): the answer's own element. Of two or more places the page says a finish's one value,
// the place inside the record this run READ it from is the one to rest on. Given the run's last read of this page
// (`records`: each a list of its cells as read), the first record holding the value (a cell equal to it, or saying it
// as whole words) gives its longest other cell, at least three characters with a letter or digit, that neither holds
// the value nor is held by it: the look's neighbour (FINISHPLACE's record rule). None: { near: null }.
export function recordNeighbour(input) {
  if (input === null || typeof input !== 'object' || typeof input.value !== 'string' || !Array.isArray(input.records)
    || input.records.length > 200 || !input.records.every(record => Array.isArray(record) && record.length <= 64)) return { error: 'bad_input' };
  const read = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  const value = read(input.value);
  if (!value) return { error: 'bad_input' };
  const says = text => {
    for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
      const end = at + value.length;
      if ((at === 0 || !/[\p{L}\p{N}]/u.test(text[at - 1])) && (end === text.length || !/[\p{L}\p{N}]/u.test(text[end]))) return true;
    }
    return false;
  };
  // (Review round 1, S16: a value two or more records hold has no record of its own: no neighbour, the look as before.)
  const holding = input.records.map(record => record.filter(cell => typeof cell === 'string')
    .map(cell => ({ cell: cell.replace(/\s+/gu, ' ').trim(), said: read(cell) })))
    .filter(cells => cells.some(one => says(one.said)));
  if (holding.length !== 1) return { near: null };
  const others = holding[0].filter(one => one.said.length >= 3 && /[\p{L}\p{N}]/u.test(one.said) && !says(one.said) && !value.includes(one.said))
    .sort((a, b) => b.cell.length - a.cell.length);
  return { near: others.length ? others[0].cell.slice(0, 200) : null };
}
