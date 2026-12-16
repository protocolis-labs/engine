# axis-grid (GRID23, FC-0104 / FC-0105)

Pure, JSON in / JSON out, deterministic (no DOM, clock or randomness). `axisGridKernel()` returns the steps below; the
isolated reader (`src/browser-page-grid-reader.mjs`) copies the same function text into the page. Vectors:
`tests/vectors/axis-grid.vectors.json` (run by `tests/axis-grid.test.mjs`).

## What decides a grid (and what never does)

Geometry and the page's own axis texts. Never a class name, id, tag name, attribute value or site word. Class tokens and
picture-file words are only ever an item's WORDS (ruling 8), after the grid and the cells are decided.

## Thresholds (stated, each with a row)

| Rule | Value |
|---|---|
| An axis label | 1-12 characters, one ordered reading: integer (1-3 digits), one letter (its case kept), a time (`9 AM`, `10:30`, `14:00`), a weekday or month word from the vocabulary |
| Labels per axis | 3 to 64 (so at least 3×3 cells) |
| Cells | at most 1,024 |
| Alignment | centre, start or end edge within max(2 px, 25% of the line's median run size) |
| Pitch | each gap within 12% of the axis's median gap |
| Sequence | consecutive values (+1 / −1; cyclic for weekdays and months), exactly one way; times at one constant step of 5+ minutes |
| Container | its band size within 12% of the labels' pitch both ways; each label's OWN BOX at least 3/4 inside its own band (half-open) (H5); column labels on the top or bottom edge band (inside the first/last band or one band outside), row labels on the left or right |
| Seated item (H5) | in each dimension where it fits in one band (at most 1.25 bands), at least 3/4 of its box inside one band; a spanning dimension follows G11 (edges on band lines within 5%) |
| Anchored lattice (H5) | at the look, at least as many items seated as not; else the container is refused |
| Containers compared (H5) | up to 4 that fit and are anchored, smallest first; the least misfit wins (mean label share outside own band + mean one-band item share outside its band), ties to the smaller; any two that put a shared item in different cells: NO GRID (`gaveUp: "doubtful"`) |
| Items | at least 1 |
| Grids | more than 2 qualifying: none said |
| Cheap test | at least 2 sequences of 3+ consecutive values in document order (each next label within the next 4 runs of its kind) before any layout read; then the first 3 runs of each (16 sequences at most) measured, and unless one lies on a row and one on a column, nothing more |
| Describe payload | 2,048 bytes of JSON for all grids together; cut said `more: true` |
| Act diff | 1,024 bytes of JSON, 8 entries a list; cut said `more: true` |

## Steps

- `token(text, vocab)` → readings `[{kind, values}]`; kinds `int`, `lower`, `upper`, `time` (minutes), `weekday` (0 = Sunday),
  `month` (0 = January). `vocab = {weekdays: [[long, short, narrow] × 7], months: [[long, short, narrow] × 12]}` is built by
  the reader with `Intl.DateTimeFormat` in the document's language (ruling 12): no word list here.
- `gate(readingsList)` → the sequences in document order (`[{kind, runs}]`, longest first, 16 at most), or null when fewer than 2.
- `axes(runs)` → `{h: [...], v: [...]}`: one row of column labels / one column of row labels each; a run serves one axis of
  each orientation; longest first.
- `pairs(axes)`, `fits(pair, box)`, `bands(pair, box)` → the lattice `{x, y, width, height, columns, rows, bw, bh,
  columnLabels, rowLabels}`.
- `cellOf(lattice, box)` → `[column, row]` by the box's centre; a box longer than 1.25 bands in a dimension takes the band of
  its start edge (+ a quarter band): a two-hour event stands in its first hour. Outside: null.
- `cellShaped(lattice, box)`: size and corner within 15% of one cell. The reader calls the children of one parent that are
  cell-shaped and cover EVERY cell background cells: geometry, never items.
- `words(items)`: the item's name; else the tokens some but not all of the grid's items carry (no digits, ≤ 12 characters,
  at most 3); else picture-file words (file name only: no query, fragment, directory or extension; letters only); else `item`.
- `address(lattice, c, r)`: `e2` when both labels are ≤ 2 characters and one is letters, the other digits (the join reads back
  one way); else `Tue, 10 AM` / `2, 3`.
- `parse(grids, words)`: column and row labels in either order, joined by nothing, space, comma, `at` or `x`, case-folded.
  Exactly one cell of one grid → `{grid, column, row}`; one address in several grids → `{several}`; more than one split in one
  grid → `{grid, ambiguous}`; none → null.
- `diff(before, after)`: multisets of `{item, at}`. `moved` only for a word that lost exactly one place and gained exactly one;
  every other change stays `removed` / `appeared`. Empty = no observed change (never "not dropped").
- `compact(grids)` / `compactDiff(diff)`: the reply forms. `compactDiff` of an empty diff is `{unchanged: true}`.

## Round H-1 (H1, H2, H5; the act's rules are in src/browser-page-grid.mjs)

- **H5, how a cell's bands are anchored.** A container is a candidate only if its box, cut into as many bands as there are
  labels, gives bands within 12% of the labels' pitch AND each label's own box (its extent along its axis, as the reader
  measured it) lies at least three quarters inside the band it names. A label centred ON a band line has half of itself on
  each side: no band holds it, so that container is refused. A container whose bands are shifted so that the labels sit
  inside them but the items sit across its band lines is refused by the items: at the look, at least as many items must sit
  in one band (3/4 of their box) as not. So an outer wrapper offset from the board can be chosen only if the labels AND the
  items both sit inside its bands; and if two containers both pass but put any item they share in different cells, the
  lattice is doubtful and no grid is said. For a full-band label or a full-band item, "3/4 inside" is exactly "shifted by at
  most a quarter band"; a narrow label tolerates more, and the items then decide. Consequence: an axis whose labels sit on
  the band lines (a calendar's hour labels centred on the hour lines) is not read in this version (P1: no grid; H6's lane).
  The act's later reads keep the container the look chose and re-check the labels (its items may be in motion).
- **H2, words stable across looks.** The reader remembers, in its own world for the document, the words each item node was
  said by together with its own-words `signature`, and the words each signature was first said by. A node whose own words
  are unchanged keeps its words; a node the page made anew with own words already seen takes that kind's words; a moving
  item keeps its node's earlier words (G5); otherwise as read this look, remembered when at rest. A withheld read neither
  reads nor writes this memory. Addresses never depend on words.
- **H1, the address shape.** `shaped(words)`: some split of the words (as `parse` splits them) gives two parts that each
  read as an ordered label (`token`). A literal drag end whose words have no such shape is never looked for on a grid.

## Round 2, the reading (H3, H4, H6, H7, H8; R-A to R-D; the reader's half is in src/browser-page-grid-reader.mjs)

- **Occupants (R-D, G11).** Inside a container that carries the lattice, an axis label is skipped; what holds a label, a layer
  (half the lattice both ways), a TRACK and a wrapper of cells are walked into; a dialog laid over the board is skipped (the act
  refuses it as a cover, G6); anything else that paints inside the lattice is an OCCUPANT of the cell of its centre, WHATEVER
  ITS SIZE. It is `big` when it occupies its cell (G11: a one-band box covers at least half its band each way, a longer one has
  both edges on band lines). Only big occupants decide that there is a grid (a chart's point is a mark at a position, smaller
  than half a band); once there is one, smaller occupants are listed too, so no size rule ever turns a cell "empty". A box
  longer than 1.25 bands with a free end (a bar, an arrow, a line) is no occupant (`spans`, H6).
- **Background cells (H4).** Cell-shaped boxes, one per cell, covering EVERY cell, children of one parent once the tracks and
  wrappers between are looked through: geometry, never items.
- **Printed names.** A text leaf (no element child, no name, no graphic) whose words are the name of the cell it stands in, or
  its own column's or row's label, is the lattice's own text: never an item nor an item's words.
- **H3, decoration.** An occupant PAINTS CONTENT when it or what it holds carries a name (aria-label, title, alt), text, a graphic
  element (an image, a picture, a canvas, a video, an embedded object; an svg image, use, path, circle, ellipse, polygon,
  polyline, line, text or foreignObject: anything but a plain rectangle), a background picture (`url(`), or a pseudo-element
  with content or a background picture; past 16 descendants it is taken to paint content (doubt never drops a thing). On a grid
  where at least one occupant paints content, a FULL-CELL (`cellShaped`) occupant that paints none is the cell's decoration:
  not listed, no words, not a source (an otherwise empty highlighted cell answers `cell_empty`), not in any diff. On a grid
  where no occupant paints content, EVERY occupant is an item (Round 2b, RC1: see below). Consequence: a seat
  map of wordless flat seats with one marker that has words reads the seats as paint ("Held 3B · 59 empty").
- **H4, tracks.** `track(lattice, box)`: a box whose two ends lie within a quarter band of the lattice's edges in one dimension
  and that is at most 1.25 bands in the other: 'row' or 'column'. Walked into, transparent, never an item; a track that holds
  nothing found but paints content itself is one long item (`spans`). At contact a track is the grid's own background. Items are
  said in the lattice's OWN order (`rank`: rows, then columns, each ascending by its label sequence; within a cell, the walk's
  order), so a board reads identically flat, row-wrapped or column-wrapped, and flipped or not.
- **H6 (i), not shown in this version.** An axis of times of day is not read (its gate windows are dropped: its items start and
  end anywhere, a later lane). At the look, a container that carries the lattice and holds an occupant longer than one band
  (more than 1.25) or a box across bands with a free end gives NO grid (`gaveUp: "spanning"`). The act's later reads keep
  the look's container and read as before.
- **H7, the printer.** `address`: joined ("e2") when one label is letters and the other digits, each at most 2 characters; else
  "c, r" when no column label is also a row label; else ("column 2, row 3") the axes are named (`marked`), and `parse` takes
  "column X, row Y" or "row Y, column X" (a comma or a space between) as that cell only. A bare pair on such a grid reads both
  ways and is refused as ambiguous, never taken reversed. The describe line's example is the model's `example`, printed by
  `address` (projectGrids), never a second printer.
- **H8, false grids.** (1) Lattice evidence: big occupants and cell elements (background cells, cell-shaped label holders,
  decoration) stand in at least 2 columns AND 2 rows. (2) Size: as G11 above (half a band to 1.25 bands one way). (3) A label is
  page text, never a control (`a[href]`, button, field, role button or link): page numbers are contents. (4) Persistence: a
  grid said at an earlier look of the same document (this world's memory) waives the evidence rule while its container node and
  every one of its label nodes persist; it ends when the container or any label node is replaced or removed, or the document
  (its world) changes; a withheld read neither reads nor writes it.
- **R-A, words at the look.** A node keeps the words it was said by while it still carries what those words were made of (its
  name; or every token or picture word in them): a class the page adds to the item itself renames nothing; a token replaced
  (wp to wq) is said anew.
- **R-B, where containers are searched.** Below the labels' common ancestor, then up its chain; a common ancestor that holds
  only labels (an unpositioned div of placed texts beside the board) holds no container: the search starts at the nearest
  ancestor holding more (8 levels at most).
- **R-C, admission** (replaced by RC3 below). Up to 4 distinct lattices are admitted and compared; a further one, or one left
  unread because the 400-element bound is spent, is unresolved: NO grid (`gaveUp: "doubtful"`).

## Round 2b, the reading on grids where nothing paints content (RC1, RC2, RC3)

- **RC1, alpha never decides occupancy.** The see-through test of round 2 is withdrawn. One rule: on a grid where some occupant
  paints content, a full-cell occupant that paints none is decoration (H3 above); on a grid where NO occupant paints content,
  EVERY occupant is an item, whatever its colour's alpha or its opacity. So flat discs read the same at alpha 1, 0.85 or 0.5,
  or mixed. Consequence: on such a grid a light standing ALONE in an empty cell is an occupant (the engine cannot tell it from
  a flat piece); only a stacked light is caught (RC2).
- **RC2, stacked flat boxes: doubtful.** `stacked(items)`: two occupants of one cell whose boxes overlap by at least half the
  smaller box in each dimension (one painted over the other; tokens side by side in a cell overlap less, R-D). At the LOOK (as
  H5, H6 (i) and H8 are), on a grid where no occupant paints content, two stacked occupants make the reading doubtful: NO grid
  for that pair of label axes (`gaveUp: "doubtful"`). The act's later reads keep the look's container and its node identity
  (P2) and do not apply it: a held flat piece over a flat piece it captures is stacked at contact, and the contact check must
  not abandon it for that. On a grid where an occupant paints content, H3 stands: the full-cell flat box is decoration.
- **RC3, one lattice within the cell tolerance.** `alike(a, b)`: two lattices of one pair of label axes whose left, right, top
  and bottom edges each lie less than a QUARTER BAND from the other's (the tolerance H5 anchors a container's bands with:
  `1 - labelShare`; `seated` and `track` use it too); bands are linear, so every band edge then does. (`cellTolerance`, 15%,
  was tried first: an 8 px wrapper around 40 px seats is 20% of a band, so it was read as a lattice of its own and showed a
  grid where the unwrapped map shows none: the defect RC3 names. A quarter band keeps 8 px wrappers one lattice down to 33 px
  cells, and keeps H5's disagreeing pair, 27 px apart on 60 px cells, two lattices.) Fitting candidates are grouped by `alike`, chained (a candidate alike
  ANY member of a group joins it). One reading a group: candidates are visited innermost first, so the group's first member
  is read; a later member that encloses the read one and holds nothing else than it, axis labels, elements holding only labels
  and non-rendering elements (a padding wrapper) is passed over UNREAD; a later member that holds more (a board around its own
  pieces layer and a lights layer) is read INSTEAD (the innermost member holding the whole grid; its own box gives the
  lattice, as the act's later reads take it); a member unrelated to the read one (neither contains the other) is read too, and
  if two unrelated members of one group both hold occupants, no member holds the whole grid: doubtful, NO grid. An element
  holding only labels (an svg of axis texts) is no candidate (R-B's rule). The stop of R-C counts groups with an admitted
  reading (4). Lattices that differ by more than the tolerance stay distinct and are compared as in H5 (least misfit; a
  shared item in two cells: doubtful). Consequence: the verdict is the same with any number of padding wrappers whose edges
  stay within the tolerance of the next.

## Round H-1c, the grid's own population and the act's model (C11; C2's membership)

- **C11, the population.** An occupant belongs to the grid when another occupant has its KIND (a control or not; painted
  words, text, or not) at its PLACE (its parent once tracks and wrappers are looked through; every background cell is one
  place), or when it is the only occupant. The odd one out is FOREIGN when it is a CONTROL (`a[href]`, a button, a field,
  `summary`, an editable, `[tabindex]`, a widget role) where no other occupant at its place is one (decided before H3, so a
  toolbar never makes flat pieces paint; a control is never decoration either: seats drawn as buttons are occupants), or when
  it paints WORDS (text) where no other remaining occupant at its place does (decided after H3, so a seat map's worded marker
  among flat seats stays its item; a name alone, aria-label or title, is not painted words: a named piece stays). A foreign
  element is never an item and never the grid's own: a COVER. The cell under it (its centre's) is COVERED: describe prints
  `(covered) <cells>` after the items, and `empty` counts neither covered nor occupied cells; a requested cell (either end)
  that is covered is refused before any input (`covered`). A piece drawn as a button stays an occupant when every piece is one.
  Limits, stated: the same structure cannot tell a worded panel over a board of FULL-CELL flat discs (H3 then makes the discs
  paint and the panel the item, as before this round) from a seat map's marker among flat seats; nor a worded toolbar from
  pieces that are worded controls at the same place; nor a seat holding a worded badge among pictured, wordless seats (it
  reads covered: a miss).
- **The act's model (C2).** Besides its items and covers, the reader returns `parts`: every node it classed as the grid's own
  with its cell ('' lattice-wide): labels and what holds them, tracks, cell wrappers, layers with no words of their own,
  background cells, printed names, decoration. The act decides "own" by membership of this model, never by a box's shape
  (src/browser-page-grid.mjs).

## Round 2c, the reading where nothing paints content, second correction (RD1 rules A and C, RD1-t, RD2, RD3 rule D, C12 b)

- **What an occupant paints.** `content` as before (a name, text, a graphic, a background picture, pseudo content); else, over
  the same bounded walk (the element and up to 15 descendants; more: content), `flat` when something FILLS an area (a background
  colour of alpha above 0, any background image such as a gradient, a box shadow, a backdrop filter, a pseudo-element box, a
  border wider than max(2 px, 15% of the smaller side)), else `mark`. The shape of the first filling box: `round` when every
  corner radius is at least a quarter of its smaller side, else `square` (`pseudo` when a pseudo box fills).
- **Rule D (RD3).** A box with NO fill at all (an outline only: a thin border, nothing else) is a MARK: never an item, a part of
  the grid at its cell (the act's own, C2). A translucent fill is a fill (RC1 stands: alpha never decides occupancy). A control
  is never a mark. At every read.
- **Rules A and C (RD1), at the LOOK (as RC2, H5, H6 i, H8), on a grid where no remaining occupant paints content:** A, two
  kinds of occupant by SIZE (`sized`: widths or heights spread over max(1 px, 4% of the largest)) or by SHAPE (round against
  square) = doubtful: NO grid; C, occupants whose places (C11's place: the parent once tracks and wrappers are looked through,
  every background cell one place) are not ONE = NO grid. They can only turn a reading into no grid. Known misses, accepted:
  seat maps drawing free and taken seats at different sizes; boards putting two sides' pieces in two layers. RD2 (a sliding
  puzzle's glow over the hole in its own layer) is rule C.
- **RD1-t, the established population (main, after real run 7's H2).** On a grid where nothing paints content that was
  ESTABLISHED at an earlier look in the same document (H8: its container node and label nodes survive), the occupants read at
  the look that established it define the KIND (their shape, their width and height range, their place). A flat box of ANOTHER
  kind appearing later (outside that range by more than max(1 px, 4%), another shape, another place) is a MARK: not listed, a
  cell holding only marks is empty (refused as a source), no item is renamed; a box of the SAME kind appearing later is a new
  occupant. Applied at every read of that container that keeps memory (the look, drag's end lookup and the act's reads; a
  withheld read keeps none and reads as before). The kind is taken once, when the grid is established, and kept while it
  persists (never re-derived from a later look, so it cannot drift). Rule A's no grid stands when the FIRST look already
  shows two kinds: nothing tells them apart then. It can only drop a mark or keep an established reading, never invent an item.
- **C12 (b), the act.** The reader returns `layers` (the wordless boxes over half the lattice both ways it walked into). A
  release whose deciding element is a layer the PRESS read's model did not know and that is still connected when the first
  after read takes the receivers is FOREIGN (the page's drag machinery is the grid's own only while it goes away with the
  gesture); contact, before the release, judges it as before.

## The cost round (H9 as measured; no verdict changed by steps 1, 2 and 4; step 3 only ever answers "no grid")

- **Step 1, the gate cheap.** `tidy` skips NFKC on plain ASCII (the identity there). `lexicon(vocab)`: ONE map from a weekday or
  month form (lowercased, a final dot removed) to the indexes it names per kind; the reader builds it with the vocabulary, once
  per world and language; `token` looks a word up there instead of lowercasing 57 forms per word, and exits on its first
  character (an integer and a time start with a digit, a letter and a word with a letter). `able(text)`: whether a run could
  read as anything, by character class alone (an ASCII run must be an integer, a time, one letter or a word of letters and
  dots; any other run is passed to `token`). The reader's walk keeps its stopping points (20,000 text nodes; 1,000 runs of 1 to
  12 characters: the first point where the gate's verdict is certain) and its `runs` exit on the same count, tokenizes only the
  runs `able` passes and hands the gate only the runs that read as something (the gate's windows are per kind over runs of
  that kind: the same windows of the same runs). Proven identical: tests/grid23-cost-identity.test.mjs.
- **Step 2, the reader only where its answer is used.** `gatherSurfaceFacts` runs it only when asked (`grids: true`) and, as
  before, only in the engine's isolated read (`looks`) or an attested lane (`gridReader`). Describe asks (its gather options
  carry `grids: true`: its isolated main read and its readiness regathers run the reader; its page-world fallback and its
  frames never do, having no `looks`); its list regather asks not and takes the first read's grids; its query regather asks not
  (its grids were never used). The foreground (`more`) reader: the reader's block stands above the final activation selection
  that reader copies, so the copy holds no second run, its control facts copy the main facts' grids, and its priority self-call
  asks not and takes them (`carriedGrids`). Named-click's prune asks not. Extract's candidates read, the act paths and every
  other gather never ask. Drag's end lookup and the act's reads call the reader directly, as before.
- **Step 3, a "no grid" kept per document.** A look (no `container`, `memory` not false, not `shapes`) in a world whose
  page-change counter exists (PAGECOUNTER0105's record, `__apcSurfaceSettleV4.counter`, in the same isolated world; read, never
  written: no drain, no bump) and is within its bounds (`capped.walk` and `capped.shadow` false) notes the counter's `watch` and
  `rev` as they stand when it BEGINS; if it ends with no grid it keeps them with the document. A later look whose counter shows
  the same watch and rev, in the same document, answers no grid (`gaveUp: "unchanged"`) before the walk. A grid is never kept
  (a look that finds one keeps nothing; a board changes). WHAT INVALIDATES IT is the counter's own rule: `rev` grows with every
  mutation record under the document and every open shadow root the counter watches (child lists, attributes, text), with
  every event the counter listens for (input, change, focus in and out, mouse over, out, down and up, scroll and its end, load,
  error, media metadata, resize, toggles, transitions, animations, fonts, visibility, fullscreen, hash change, history pop),
  with layout shifts, with open roots its sweep finds and with a stamp's digests that differ from the last stamp's (controls'
  states, the view, the flow's size, the stylesheets, the address); `watch` changes when the record is made anew; a new
  document is a new world with no memory. The rev is taken at the START: a change delivered during or after the look always
  invalidates. A change the counter cannot see (a stylesheet rule inserted with no stamp between two looks, a scripted
  animation with no event) leaves the kept negative standing until the next counted change: a missed grid, never a wrong one
  (P1). Drag's end lookup is a look: it uses and keeps it too; the act's reads and a withheld read never do.
- **Step 4, the comment lines out.** The text the page is sent (`PAGE_GRIDS_TEXT`, and so every composed function that carries
  it) leaves out every whole-line comment of the reader and its kernel; the source files keep them.
- **Not built: step 5** (the reader's body kept in the page by handle, the pre-filter alone in the common text): it changes how
  the engine's page functions are sent and kept, the protected isolated-world code; it comes to main first.

## Round H-1d, ONE occupants' layer (D4; replaces C11's population test; the act's rules of the round are in src/browser-page-grid.mjs)

- **The place of an occupant.** Its parent once tracks, cell wrappers and background cells are looked through (as before), and
  once an element the walk ENTERED because it has no box of its own (zero-size, or spanning several cells without being a track
  or a wrapper) and that holds no other occupant is looked through too: a wrapper of one item belongs to that item (per-piece
  wrappers stay one layer). Every background cell is one place.
- **The occupants' layer.** After printed names and marks (rule D, RD1-t) are set aside, the place whose members stand in the
  MOST cells. Two places standing in equally many cells: doubtful, NO grid at the look. While a grid persists (H8), the place
  chosen at the look that established it is kept (if it still has members), so the layer never changes under an established
  reading; at a later read of an unestablished container with two tying places, that read has no items.
- **Within the layer** the element's kind (a control or not) and its painted words do not matter: a lone piece drawn as a
  button among pictured pieces, a piece that paints a letter among picture pieces, are pieces. H3 (a) applies within the layer
  (full-cell boxes that paint only a flat colour, on a layer whose members paint content, are decoration).
- **Members of every other place are never items:** a control, or a box that paints content (text, a name, a picture, a
  graphic), is a COVER (its cell `(covered)`, refused as either end before input); a box that paints only colour is DECORATION
  (a part at its cell, the act's own). A cover's cell counts neither as occupied nor as empty.
- **THE ONE STATEMENT with rule C (round 2c) and RD1-t:** occupants are the members of the one layer standing in the most cells;
  a member of another place is a cover when it is a control or paints content, decoration when it paints only colour, EXCEPT
  that when the occupants' layer paints NO content (nothing tells a flat piece from a flat light there), any flat box, or any
  box that paints content and is not a control, in another place makes the FIRST look doubtful: NO grid. That is rule C for
  every grid; its verdicts on no-content grids are unchanged (a flat glow in its own layer beside flat tiles; two sides' flat
  pieces in two layers), and it keeps a layer of flat lights that outnumbers a layer of pictured pieces from ever being read
  as the pieces. RD1-t is unchanged and comes first: on an ESTABLISHED no-content grid a later flat box of another kind or
  PLACE is a mark before any place is counted, so the established layer is the only one there is. Proven: every row of rounds
  2, 2b and 2c, and the corpus of 404 pages, unchanged but for the seven pages of C11's rows that D4 changes on purpose, of
  which D4b (below) returns one to C11's reading (page 386: a button directly among non-control pieces)
  (tests/grid23-cost-identity.test.mjs).
- **D4b, a control inside the layer (added to D4).** A member of the occupants' layer whose OWN element is a control kind (a
  button, a link, a form control: `button`, `a[href]`, `input`, `select`, `textarea`, or the role `button`, `link`, `checkbox`,
  `radio`, `switch`, `slider`, `spinbutton`, `textbox`, `combobox`; never `tabindex`, an editable, `summary`, or a menu, tab or
  option entry, and never a control inside a member) is a COVER when such members are FEWER THAN HALF of the layer's members
  (the members counted less the flat full-cell boxes H3 (a) makes decoration beside a member that paints content and is not a
  control). They are set aside before H3 (a), the stack test, rule A / C and the words, so a toolbar never turns flat pieces
  into paint and the pieces beside it are named as without it. Half or more: they are the pieces (every piece a button).
  Accepted consequence (an unreachable item, never a wrong one): a genuine piece that is the only control among non-control
  pieces reads `(covered)`. At every read (the look and the act's), with ONE verdict per established grid: the one taken at the
  look that established it is kept while it persists (H8), as D4's layer is, so a capture that leaves the controls a minority
  (or at half) never turns a piece into a cover (a false "removed") nor a cover into a piece (a false "appeared"); a read with
  no memory (withheld) decides for itself.
- **The named limits.** A foreign element that is NOT a control kind (a worded panel) and is a DIRECT member of the occupants'
  own place, or alone in a box-less wrapper there, or inside a square beside the piece it holds, cannot be told from a piece:
  it is read as one, and class-named pieces beside it then take their shared class token into their words (a named item does
  not carry it; "unit wp" where "wp" was said). After D4b the same holds for a foreign control among a layer whose members are
  controls for half or more (a board whose every piece is a button, seats drawn as buttons), and for a control wrapped in a
  box of its own (the member is the wrapper). A board drawing its two sides in two places of different sizes reads the smaller
  side covered (two places of equal size: no grid). A layer that paints no content beside a worded box in another place (a CSS
  grid of flat pieces with a worded panel beside its squares) is no grid: a miss.

## Round H-1e, K8: memory never adds a claim (the act's identity rules are in src/browser-page-grid.mjs; where this differs from the sections above, this wins)

- **K8-c, a look reads no memory but "no grid".** A look (no `container`) neither reads the occupants' layer it chose earlier
  (D4's kept place is gone: the place standing in the most cells is decided at every read; a tie is doubtful at a look and
  gives no items at a later read) nor a D4b verdict (no verdict is kept: the minority test is made at every read), nor the
  established population (RD1-t applies at the act's reads only, where it can only take an item away), nor H8 (4)'s waiver
  of the evidence rule (a board reduced to pieces in one file or rank is NO grid at the next look, as on a first look). Its
  words are those the current read gives (H2, G5 and R-A's remembered words are read at the act's reads only; a look still
  writes them). So on any DOM a warm look says exactly what a cold look says; the cost round's remembered "no grid" (it can
  only take a grid away) is the one memory a look keeps.
- **Consequences, accepted:** a light of another kind appearing on an established no-content grid makes the next look NO grid
  (rule A or C, as at a first look); a board whose items' words depend on the other items (class tokens "some but not all"
  carry) is said by this population's words; a capture that leaves controls a minority makes them covers at that read.
- **For the act:** the reader's items at a `container` read carry `flat` (a full-cell box that paints no content: H3 (a)'s
  kind) and the reader answers `ACTS` (D4b's control kinds) for the act's class test.

## Round H-1e, part two: the reading (R1 to R3; R4 is the act's, src/browser-page-grid.mjs)

- **R1, "empty" means nothing stands there.** One state per cell, in this order: an item; else `(covered)` (a cover: a
  control by D4b, a member of another place that is a control or paints content, a dialog standing within one cell); else
  `(marked)`: a CELL-SIZED box the reading does not take for an item (H3 (a)'s flat full-cell box beside painted members, a
  flat cell-sized box of another place, a cell-sized member unlike the established population at the act's reads (RD1-t)),
  or a faint member (R2); else empty. `empty` counts only the last. The line: `items · (marked) … · (covered) … · N empty`.
  A drag FROM a cell where only a mark stands is refused before input (`cell_marked`, never called empty); a drag ONTO a
  marked cell is sent after the usual contact check (a mark is a part of the grid, own at contact). Rule D's outlines and
  the small boxes that are not cell-sized are unchanged (never printed). The reader's grid carries `marks: [{node, address}]`
  (only cells that hold no item and no cover).
- **R2, transparency takes an item claim away, never adds one.** A member of the occupants' layer whose effective opacity
  (its own `opacity` times every ancestor's) is STRICTLY under 0.5 is no item: `(marked)` (0.5 is an item). Decided after
  D4b (a control that is a cover stays a cover whatever its opacity), H3 (a), the stack test, rules A and C and the admission,
  which count it as it stands: transparency takes its own item claim away and never makes another member an item. It is read
  for the chosen grids only (a page with no grid, or with too many, reads no opacity: the chosen grids are counted before any is
  described). The marked cells are said in the lattice's own order, as the items are. RC1 stands for colour alpha.
- **R3, a square that holds a label is a background cell.** In D4's place, a cell-shaped label holder at the background
  cells' level counts as a background cell: the piece in a notation square and the pieces in plain squares are one place
  (the chessboard.js shape: 32 items, no cover).

## Round H-1f: F1 (with F1-b) and F2 (where this differs from the sections above, this wins)

- **F1, D4b counts every member standing in the layer now.** The minority test's members are every member of the occupants'
  layer standing there now, the members the reading prints `(marked)` included: H3 (a)'s flat full-cell boxes and R2's faint
  members (both were left out or taken away before), and at the act's reads RD1-t's cell-sized strangers of that place. Rule D's
  outline boxes are no members (as in D4). Exactly half: the controls are the pieces; fewer: covers. So a toolbar button among
  flat seats is a cover whatever paints beside it, and two button pieces among three lights read `(covered)` (the price: an
  unreachable piece, never a wrong one).
- **F1-b, the content evidence is the layer's own.** H3 (a)'s witness (a member that paints content) is read among the layer's
  members BEFORE D4b withholds the minority controls: a painted control that D4b withholds still witnesses that the flat full-cell
  members are decoration. Those flat members (`kept`) are counted as they stand by the stack test, rules A and C, RD1-t's
  population, the evidence rule and the admission, then their item claims are taken away, as R2's faint members' are: `(marked)`,
  parts at their cell. So a light never becomes an item because D4b withheld a painted piece: four painted button rooks with five
  lights read four `(covered)` and five `(marked)`, no item. Order: D4b's count no longer reads H3 (a) and H3 (a)'s witness no
  longer reads D4b. The stack test, rules A and C, RD1-t's population and the admission still read the layer after D4b: a member
  missing there can only make a reading doubtful, a grid missed or a box a mark. Price, accepted: D4b's earlier sentence "a
  toolbar never turns flat pieces into paint" no longer holds: a worded control directly among flat full-cell pieces with no other
  member that paints content makes those pieces `(marked)` (a seat map of flat seats with one worded button among them).
- **F2, memory keeps the lattice, never a member's class.** At a look, a candidate that is the container of a grid said at an
  earlier look of this document whose label nodes all persist (H8's record: the same container node and label nodes, connected;
  a withheld read keeps none) is KEPT when its reading fails ONLY because it cannot tell marks from pieces: (i) the no-content
  doubt (RC2's stacked boxes, rule A's two kinds, rule C's box in another place; never a tie of layers), or (ii) an admission
  that fails on its items and passes once the layer's members the reading demoted (H3 (a)'s paint) stand with them (one big
  member, the evidence rule, anchoring). It is then said with its addresses and NO item (the cold read of that DOM gives no grid,
  so the cold rules class no member as an item on it): every member standing in a cell `(marked)` whatever its size (the layer's
  members, H3 (a)'s paint, rule D's outlines, decoration of another place); covers `(covered)`; empty only where nothing stands.
  Anything else that gives no grid gives none (the evidence rule or anchoring failing even so, spanning, a tie, unresolved or
  disagreeing containers, a label node replaced or removed, too many grids). A drag FROM a cell of such a grid is refused
  `cell_marked` before input (drag's end lookup is a look); a drag ONTO a marked cell from a source outside the grid is sent after
  the contact check. The act's own reads (`container`) are unchanged. Limit L-R1-1: on a board whose pieces paint no content, once
  the page draws a light of another kind its pieces print `(marked)` and cannot be dragged from by address; a board whose pieces
  paint content keeps them as items (its cold reading still classes them).
