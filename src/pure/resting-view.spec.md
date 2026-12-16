# resting-view: where a finish leaves the page

Pure module (`src/pure/resting-view.mjs`): no DOM, no I/O, no globals, no clock. Plain JSON in, plain JSON out.

## Why (final finish Part 4, 15 Nov 2026)
The benchmark's frames are taken only between ops. A view an op passes through is in no frame; the view an op ends on
fills the frames until the next op. So the last finish's resting view is the run's last frames, and each finish of a
continuation rests on one window. (The stopped evidence-in-view walk held bands inside one op: no frame showed them.)

## firstLook(values, bound = 10) (FINISHVIEW d)
- `values`: the answer's words in the order given (strings). `bound`: how many one look takes (a whole number >= 1).
- Answers `{ look, back }`: ten or fewer: `look` all, `back` none. More: `look` the LAST `bound` given (the far end of a
  list answer), `back` the earlier ones, in their order, for the next finish. Anything else: `{ error: 'bad_input' }`.
- With `chooseEvidenceWindow` (src/browser-page-overlays.mjs: the window holding the value lowest on the page first,
  the rest named for `next`), a list answer is shown far first, head last: the continuation's last finish rests on the
  list's head. Limit: across looks, "far" is the order the answer gives, not the page's.

## restingView(input) (FINISHVIEW a)
One turn at the end of a finish whose answer is shown, so that the controls showing the task's held conditions stand
in view beside it. The owner (finishRestView) supplies the words of what this run's refine applied on the page (the
final-finish intent), else the task's firm filter wants, else (one facts read, at most 1 s, only for a firm sort or
filter with neither) the page's current sort or checked options. The page's look (overlays `heldOnly`) finds each by
its STATE: a select's chosen option, a checked box's label, an element marked checked/pressed/selected/current, a chip
beside its remove mark, a sort opener whose words hold the sort's. Never by words alone.
- Input: `viewHeight`; `topInset`, `bottomInset` (bars; 0 when absent); `answer`: the shown values' boxes (1-20);
  `held`: boxes `{entry, kind: 'sort'|'filter', top, bottom}` (an entry may have several places); `head`: the list's
  first record or null; `scrollTop`, `scrollMax` when known. View coordinates; a turn of `delta` moves every box up by it.
- The band: from `topInset + 8` to `viewHeight - bottomInset - 8`. Every answer box stays in the band (the turns
  `[maxBottom - bandBottom, minTop - bandTop]`, cut by the page's room). None fits: `none`, `answer fills the view`.
- Candidates: 0, the band's ends, and each held or head box's top at the band's top or bottom at the band's bottom.
  Score: sort entries in view, then entries in view, then the head. The best score; ties to the least turn. No gain
  over standing still: `none` (`already in view` when something is in view, else `nothing more fits`).
- Answers `{ delta, rule: 'held'|'none', held, sort, head, why? }`; bad input `{ error: 'bad_input' }`.
- The overlays' rest look turns once, reads until two looks agree, and turns back as far as it went if a value left
  the view (`rested: 'back'`).

## recordNeighbour({ value, records }) (FINISHVIEW b)
The answer's own element. Of two or more places the page says a finish's one value, the place inside the record this
run READ it from (its last extract on this document revision) is the one the finish rests on.
- `records`: the last extract's records, each a list of its cells as read (at most 200 of 64). `value`: the answer.
- Exactly one record holding the value (a cell equal to it, or saying it as whole words: no letter or digit on either
  side) gives its longest other cell; two or more records holding it give no neighbour (review round 1, S16) of at least three characters with a letter or digit that neither says the value
  nor is said inside it: `{ near }`. None: `{ near: null }`. Bad input: `{ error: 'bad_input' }`.
- The owner gives it to the finish's look as the value's neighbour (`place`, `near`): FINISHPLACE's record rule
  (src/pure/value-place.mjs) then ranks the place inside the record that holds it first. Only for a plain one-value
  finish (no ref, no `what`, no part); a list answer already gives each value its neighbours in the finish.

## C4.1 and C4.3 additions to restingView (finish evidence, 15 Nov 2026)
- `held` entries may also be of kind `qualifier`: the places of the task's qualifier in the page's structure (a heading,
  a tab, a table header or caption, the navigation's current item).
- `whole` (optional box): the record the answer stands in, framed whole (its nearest holder no taller than the view that
  holds a picture of its own, else a heading beside the value).
- **Precedence.** The answer in view comes first, then the sort, the held controls, the qualifier, the first record
  (`head`) and the record whole. Equals go to the least turn from the anchor.
- **The anchor.** Standing still, or, when the answer starts out of view, its first box a fifth of the way down. This is
  the parts path: nothing of the answer was shown and the block holding the most of its parts is the answer.
- **Answers** add `qualifier` (a count of entries) and `whole` (a boolean).

## restingNeed(input) (EVIDENCEFIT, 0.10.4)
A study of every wrong run of two benchmark readings found answers that were right and still failed because what they
rested on was never on screen (a count "in the top 20" judged from a frame that showed two of its rows). With the
elastic window on (src/pure/window-grow.spec.md, mode `all`) the finish may grow the window once for its resting view.
This says by how much, from the look the resting view already made: no further page read.
- Input: restingView's own, and `limit` (the tallest view worth asking about; default four of this view). `scrollTop`
  and `scrollMax` are not considered: the taller view is looked at again and what it then holds decides.
- **What counts.** The held entries (the sort's first, then the rest, then the qualifier) and, when `edge` is given,
  the counted set's edge and then its first record (`head`): the set runs from the one to the other. The record whole
  never asks for a taller view; nor does a first record with no edge (the list's head is a nicety of the one turn).
- **The rank** is restingView's precedence, so a taller view never ranks below a shorter one, and the heights that
  can matter are few: a view that holds a set of boxes with the answer starts at one of their tops and ends at one of
  their bottoms (the margins and bars added).
- Answer: `{ need: null }` when no taller view within the limit ranks higher than this one; else `{ need, all }`: the
  smallest height that ranks higher, and the smallest that ranks as high as the limit's own view does (at least
  `need`). Whole CSS pixels, exact: it is the brute scan of every height (pinned on seeded shapes, whole and fractional
  boxes). Bad input: `{ error: 'bad_input' }`.
- **restingView reports what the view holds to within a pixel** (review round 1): when its best turn is one pixel it
  turns nothing and answers that turn's counts, not the counts of standing exactly still. Before this a taller view
  could report less than a shorter one.
- The caller (src/browser-page-overlays.mjs, the resting look) asks with a limit of three views (no window grows
  past three base screens) and adds `left: { need, all }` to its answer when `need` is a number. The runtime asks the
  window rule first when the window's state is known, makes ONE growth, and looks again with `above` (what the first
  view held, `[sort, held, qualifier, edge, head, line]`; `line`, last, since CONDLINE, below): a look that holds no
  more than `above` turns nothing and answers `why: 'no more than before'`. A grown view that holds no more is undone:
  the window to the size the finish found it at (never below it), the page to where the first look left it (by the
  wheel when it moved), and the first look's answer stands. No third look is made.
- **Only a FINAL accepted finish is grown for.** The resting view itself never grows the window: it rests on a reply
  the op's tail can still turn back (the conditions' or the pre-set's correction, the reads, the answer's own account)
  or follow with the own agent's one reminder. When its look says a taller view would hold more, the owner leaves what
  the growth needs on the command, and the op's tail makes the growth (`rest.fit` with `rest.first`, the look's own
  answer, so that look is not made again) only when the reply that goes out is `ok`, not bounded, carries no push of
  the task, and does not send the own agent on. A window grown under a finish that is then turned back would cost time
  and leave the next finish's screen read taller than the agent's own (the qualifier's check reads that screen: the
  landed real row finish-evidence-real EV-03 pins it, and answerparts0104-real A05 pins the tail's case).
- The way back's wheel aims where the first look's own turn worked (`left.aim`), so the scroller under it is the one
  that turned.


## The counted set's tied rows (COUNTEDWHOLE, 0.10.4)
Main's ruling (16 Nov 2026, 23:18Z): the counted set's edge is the tied records WHOLE, their row boxes. The finish rests
where every tied row is whole beside the answer when that fits; otherwise, as before.
- **restingView** takes `tied` (optional box): from the Nth record's row top to the last tied record's row foot. With it,
  the rule is made twice: once with `tied` as the edge, once as before (with `edge`, the last tied record's words). The
  first is taken when it holds the rows (`edge` true) and no fewer held entries (sort, held, qualifier, in that order)
  than the second; the answer then says `tied: true`. Otherwise the answer is EXACTLY the second's, with `tied: false`.
  No `tied` given: the rule as it was, and no `tied` key.
- **restingNeed** counts the edge 2 with its tied rows whole, 1 with the words only, 0 without, and the tied box's top
  and foot among the heights that can matter. Still the brute scan of every height (pinned on seeded shapes with tied
  boxes, whole and fractional); a taller view never reports less.
- The resting look (src/browser-page-overlays.mjs) measures the tied rows beside the edge's words (`tied`: the record
  before the set and how many are tied) and says `tied` in its answer; `above` and the runtime's rank count the edge the
  same way (2, 1, 0). The owner's `finish.view` says `E` when the tied rows are whole, `e` when the view holds the last
  tied record's words only (the rows not measured, or not whole beside the answer): never a cut row said as the edge.
- With the elastic window on, an accepted finish may still grow the window for the set's first record (EVIDENCEFIT); a
  taller view is kept only when it holds more by this same rank.

## A range condition's own line (CONDLINE, 0.10.4)
A task with a firm range condition compiled from its sentence ("a duration of less than 5 weeks") often ends on a
record's own page, where no filter control exists. The page states the value in a line of its own ("Duration: 3
weeks"); the resting view knew conditions only as controls, and the last view rested without that line.
- **restingView** takes held entries of kind `line`: the box of such a line. It is no control (`held` counts controls
  only) and is counted apart: `line`, the lines in view. The answer carries `line` only when a line was given: every
  other answer is exactly as it was.
- **Last of everything, and only ever added** (main's ruling on the non-author reader's finding, 17 Nov 2026; before
  it the line ranked after the qualifier and pushed the counted edge, the first record or the record whole out of the
  view in 82 / 70 / 129 of the reader's 20,000 generated layouts). The view is decided exactly as if no line had been
  given: the answer, the sort, the held controls, the qualifier, the counted set's edge and its tied rows, the first
  record, the record whole, by the rule above, untouched (the tied rows are taken or not as without the line). A line
  is then held only by a turn that keeps in view EVERY box that view holds (each answer box, each place of a held
  entry, the edge, the first record, the record whole) and counts no fewer sorts, held controls or qualifiers than it.
  Of such turns: the one with the most lines, then the least away from where the view rested (a turn of one pixel is
  no turn, as in the rule). The answer then says what the view holds at that turn, and `line`. With no such turn the
  answer is exactly the rule's own without the line, and `line: 0`: a line never displaces anything, not a control for
  another control, nor one place of a control for its other place.
- **restingNeed** counts the line LAST: `[sort, held, qualifier, edge, head, line]` (edge and head only when an edge
  is given, as before). A line too far for this view asks for the height that holds it BESIDE what the view holds:
  with a line, the first record's and the record whole's boxes are among those a height is asked for (alone they
  still ask for none). A height that held more before this item still does: the line, last, never blocks a growth the
  rule made without it. With a line the heights are asked in turn, never by halving: whether a view holds a line is
  not monotone in its height (a taller view may rest on another control of the same count). `need` is then the
  smallest of the heights the boxes give whose view holds more (not always the smallest of all heights), `all` the
  smallest that holds the most. Without a line: as before, to the byte.
- **The resting look** (src/browser-page-overlays.mjs) is given the task's firm range conditions (`rest.lines`, at most
  8: each `{ condition, entries }`, the compiled condition and the places in `held` of the control words that show it).
  In the SAME evaluation as the held controls, with the first read only, it collects the page's short lines that hold a
  figure, the forty nearest the answer: a figure's own block (its inline run up to the first holder that is not inline)
  and up to two holders above it while their words stay short (a row of a label and its value); at most 120 characters
  as shown, 4 px to half a view tall, not hidden, not cut by a holder that hides or scrolls its overflow. Bounded:
  40,000 text nodes, 2,000 lines, 250 ms for the walk and 150 ms more for the forty. Nothing is judged in the page.
  When every condition asked has a control found on the page, no line is needed and no walk is made.
- `taskRangeLines` (src/pure/task-range-options.spec.md) then picks, for each condition that no control FOUND on the
  page holds, the nearest line that states its value inside the range: one line a condition, at most two. Each is held
  as an entry of kind `line`. The look's answer says `line` (a count) when a line was found. With no line found and
  nothing else to place (no held words, no record to frame, no edge): `none`, `no line states the condition`.
- **The same order in three places**: the rule's growth rank (src/pure/resting-view.mjs, restingNeed), the look's
  `above` (src/browser-page-overlays.mjs, showEvidenceRest) and the runtime's rank
  (src/browser-kernel-playwright-runtime.mjs, windowGrowRestRank): `[sort, held, qualifier, edge, head, line]`. The line
  takes part in the one growth step, last: a grown view that holds a line but lost the edge or the first record is not
  more.
- **Where it runs**: on any page where no control found holds the condition, a list page too (a results card that
  states the value is fair evidence: main's ruling). It can no longer cost such a page its counted edge.
- **The owner** (finishRestView) asks only for the bound task's firm range conditions; with none, nothing is asked and
  the finish is what it was. Journal `finish.view`: `L` last (`A+L`, `A+W+L`). Placement only: no reply field, nothing
  is claimed, the finish's verdict is untouched.
