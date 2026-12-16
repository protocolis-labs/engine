# counted-edge: the edge of a counted set (COUNTEDRANGE, 0.10.4 c4)

Pure module (`src/pure/counted-edge.mjs`): no DOM, no I/O, no globals, no clock. Plain JSON in, plain JSON out.

`countedEdge({ records, want })`: `records` are the cells of the list a read returned, each a list in the page's order
with a blank cell kept (null or ''); `want` is the scope N (2 to 100, from `src/pure/task-read-scope.mjs`).
- Fewer records than `want`: `{ edge: null, why }`. Bad input: `{ error: 'bad_input' }`.
- Ties come only from a PLACE column: a column in which the first record says 1 and each next record says the place
  before it (a tie: `T20`, `=20`, `20th`) or its own position, over the first N records. Years, prices, bus numbers fail
  that and give no ties. A blank place cell ends the ties.
- `edge` is N-1; `last` the last record tied with it; `ties` = last - edge.
- `text`: the longest cell of the `last` record with at least six characters and a letter, that is not a place or a
  number and that no other record also says. An icon has no such cell. None: null (no placement is made).
Limit: a place column that is a rank of something else but happens to run 1, 2, 3 reads as places (no ties arise from
it unless a place repeats at the edge). A set of three or more screens is placed at its edge only; the middle screens
are seen when the agent's own ops leave them in view.

## tiedLimit({ records, want, limit, most }) (COUNTEDTIES, 0.10.4)
**Why (17 Nov 2026).** `extract {from:"data"}` answers 20 records when no limit is asked. Under a task on "the top 20",
on a leaderboard with three players tied at 20th, it stopped at the first of them ("20 shown, cut to its bound"): a
count from that reply gives one of the tied players' countries one too few. (The read of the page itself answers up to
200 records and has no such default.)

**The rule.** Given the read's records in the page's own order from the first, the task's counted set `want`, the
read's default `limit` and the `most` records it may answer: when the default would cut the records tied with the
set's Nth (countedEdge's own tie rule: a place column, the same place said again), the bound runs on through the last
of them. Never past `most` (the data read's own maximum, 200: what a limit the agent asks may reach, so nothing new is
read or sent). A set larger than the default (the bound cuts the set itself, which the agent's next read continues),
no tie, no place column, or fewer records than the set: the default as it is. Bad input: `{ error: 'bad_input' }`.
A place column whose Nth record still says place 1 or 2 (a field every record says alike, or all but the first: a
page, a flag, a status read as "everyone tied") has set no records apart before the edge: the default as it is.

**The owner** applies it in `extract {from:"data"}` only when no limit, offset, sort, `where`, `has` or count is asked
(the records are the page's, in its order) and the task names one firm counted set (countedScopeOf).

## pageWords(cell, added) (PICTUREAIM, 0.10.4)
**Why (17 Nov 2026).** A table read writes a picture's own words (its alt) and an icon's name into the cell in brackets:
a record reads `Name [Country]`, a flag alone in its cell `[Country]`. The page never says those as text. The words
above (`text`, recordWords, listEnds' ends) and the owner's own anchor were taken from the cells as read, so on a
leaderboard with a flag beside each name every look was asked for words with the brackets in them and found nothing:
the extract's journal said `none:head_not_in_view` with the head in view, no edge was placed, the finish's resting view
had neither the set's edge nor its first record, the window never grew (two recorded runs, judged wrong for "the
evidence does not show the full top 20").

**The rule.** The read lists the bracketed words it wrote itself (`addedWords`, src/browser-page-surface-actions.mjs:
each as written, brackets and all, at most 400; handed to the owner beside the reply, never in it). `pageWords` leaves
out a listed group standing whole at one of the cell's two ends, a space apart from the rest, as often as one stands
there. A cell of listed groups only says nothing (`''`): a picture-only cell is never aimed at.
- **The page's own brackets stay.** A bracket the read did not list is the page's text (`Name [a]`), wherever it
  stands. The read never lists a word that some cell's own words also say in brackets (that one is left as read
  everywhere in that read: its looks find nothing, as before this rule, and nothing of the page's is ever taken out),
  nor a word with a bracket inside it. A listed group in the middle of a cell, or joined to its words, is not at an end.
- Nothing listed, or a cell that is no string: the cell as given (the same value).
- **The owner** reads a read's rows through it once (`pageSaid`) and gives those records to every chooser of a look's
  words: the list's anchor, countedEdge and recordWords, the finish view's records (listEnds, the record's neighbour)
  and titles, and `finish {what}`. The rules in this module are given cells already read through it.

## recordWords({ records, at, column? }) (EVIDENCEFIT, 0.10.4)
The words a look can aim at in record `at`, by the rule for `text` above (the same records; `column` the place column
countedEdge found, default -1). The counted set runs from the list's first record to its edge: the owner asks for the
first (`at: 0`) with the edge, so that the finish's resting view can hold the set whole when the window allows
(src/pure/resting-view.spec.md, restingNeed). Answer `{ text }` (null when the record has no such cell);
`{ error: 'bad_input' }` for records that are not lists, more than 400 of them, or `at` outside them.

## listEnds({ records, values }) (LISTWHOLE, EVIDENCEFIT, 0.10.4)
**Why (16 Nov 2026).** One task of the benchmark's paired re-run was lost by the newer build on both tries and won by
the released one on both, with answers that were as complete or more complete on the newer build. The judge's own
words: "the visible page was cropped/incomplete, omitting at least part of the game list", "the page view cuts off ...
and does not establish the complete list", against "although the results were viewed across multiple scrolls ... the
required date, games and final scores were identified". The released engine's repeated finish turn-backs had made its
agent scroll through the list; the newer engine reads the whole list in one read and finishes on a few of its values,
so its last view shows a part of the list. Nothing had replaced the screen evidence those scrolls produced.

**The rule.** When the finish's values are said by two or more DIFFERENT records of the list the run read whole on this
page, the answer is a list answer, and what it rests on is that list, whole. `listEnds` names the words a look can aim
at in its first and its last record:
- a record HOLDS a value when every word of the value is a word of the record, in any of its cells (a value may run
  across a row's boxes); a value counts only when exactly ONE record holds it: a value several records say (a shared
  score, a shared date, a tie's place, a column's name) tells nothing about which record is cited (review LF2);
- fewer than two different holding records: `{ first: null, why: 'one record' }` (a lookup, not a list answer) or
  `'no record'` (the answer does not rest on this list);
- `first`, `last`: the longest text cell of the first and of the last record that is not a place or a bare number, that
  no other record says, and that is not one of the values (the answer's own boxes are in view already); an end with no
  such cell: `'no words'`.

**The owner** (finishRestView) applies it only when no counted set is on, the finish cites two or more values, and the
read returned the list whole (from its first record, no filter, no sort, one page, every record kept, the same page
revision: review LF3). The head is
the heading the read says the list stands under (when it said one and the answer does not cite it), else the first
record; the edge is the last record. **It acts in the growth step only** (mode all, a final accepted finish): that step
makes its own look for the list's head and last record, a look that only MEASURES and turns nothing (`rest.measure`,
review LF1), and grows the window once when a taller view would hold more (src/pure/resting-view.spec.md). When no
growth is made (no room, no time, nothing more would fit) the page is exactly where the resting view left it. The resting view itself is given exactly what it was
given before: with the window off, or with no room, a list answer rests as it always did (an edge passed there would
stop the turn a first record alone used to get). A list taller than three screens with its answer is not grown for.

**What it does not do.** It reads no task sentence and holds no word list. It does not make the agent's answer more
complete: it shows what the answer was read from.

## tiedPlace({ viewHeight, topInset?, bottomInset?, rows }) (COUNTEDWHOLE, 0.10.4)
Main's ruling (16 Nov 2026, 23:18Z): the counted set's edge is the tied records WHOLE, from the Nth record to the last one
tied with it: their ROW boxes, never one record's words. The extract that returns the set leaves them whole at the
view's foot. (COUNTEDRANGE placed the last tied record's WORDS 16 px above the foot: on a list whose rows reach below
their words, that row was cut. The real rows C01-C03 were never green.)
- Input: `viewHeight`; `topInset` (a top or sticky bar's foot), `bottomInset` (a bottom bar's height), 0 when absent;
  `rows`: the tied records' row boxes, the Nth record's first, 1 to 100 of them, in the view's coordinates.
- A row is whole when it lies between the bars. `standing`: the indexes of the rows whole as the view now stands.
- Every tied row already whole: `delta` 0 (a set that fits one view turns nothing).
- The rows fit between the bars: the last one's foot 8 px above the view's foot (less when the rows need it), so the
  records above them fill the view.
- Taller than that (a tie taller than the view): the Nth record's top 8 px under the top bar. The first tied rows stand
  whole; the rest do not, and are named, never counted as the edge.
- Answer `{ delta, whole, of, standing }`: `delta` > 0 turns the page down; `whole`: the tied rows whole after the turn,
  counted from the Nth (a cut row ends them); `of`: how many there are. Bad input: `{ error: 'bad_input' }`.

How the rows are found (src/browser-page-overlays.mjs, the page's isolated reader, `tied`): the owner gives the words
of the record just before the set's Nth (recordWords at N-2, by the same rule as `text`) and how many records are tied.
From the last tied record's words the reader walks up (at most twelve levels) to the first holder whose earlier sibling
says those words: that holder is the last tied record's row, the sibling the record before the set, and the siblings
between them are the tied rows. None found, a row taller than the view, more rows between than twice the ties and
four, or FEWER rows than are tied (a tied record that itself says the words of the record before the set: review F1):
no rows, and the words are placed as before. Nor are rows said for words inside an inner scroller (review F2): they
are measured against the window, not the scroller's clip; the extract's look and the finish's rest look leave them out.
The extract's journal row is ok only for E: (every tied row whole), never for P: (review nit).
Limits: a list whose records are not elements of their own (the cells of every record siblings in one grid) gives the
cells between, a box from the previous record's line; the placement is then a little lower than it needs to be. The
order is the page's own (the read had no sort, filter or offset: countedEdgeOf).
