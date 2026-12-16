# view-placement: who places the view on a task's page

A screenshot judge sees the screen, never the reply. Two gaps met on crates.io's serde page (17 Oct 2026, flash):
- `describe {query:"Repository"}` answered `facts: Repository: github.com/serde-rs/serde` from below the fold. The
  view never moved, the run ended without finish, and no screenshot showed the repository.
- The owner marked a document "placed by the agent" before a scroll, find, extract or finish ran. A find of words the
  page does not have, or a scroll that could not move, still stopped `read` from placing its proof line there.

Review round 1 (17 Oct 2026) found two costs in the first: a placement that failed was tried again by every later
describe of that page (a walk of the page's text for anchors, and a scroll), and only the first of two facts below the
view could ever be placed. The look is now asked once a document and query (`ask`, `tried`).

This module holds these decisions. The owner reads the page and scrolls; this rule decides.
- **Asked:** `{ op: 'ask', document, query, tried, matched, walled }`, `{ op: 'tried', document, query, tried, view }`,
  `{ op: 'fact', query, facts, matched }` or `{ op: 'placed', name, reply, look }`.
- **Answered:** `{ ask: true }` or `{ ask: false, why }` for `ask`; `{ tried }` for `tried`; `{ to, fact }` or
  `{ to: null, why }` for `fact`; `{ placed }` for `placed`. Bad input answers `{ error: 'bad_input' }`, and an unknown
  op answers `{ error: 'unknown_op' }`.

## ask: whether a describe looks for the fact's place at all
Asked before the page's facts are read. `document` is the owner's key of the page's document (its load and path), or
null. `query` is the describe's words. `tried` is the record `tried` last answered (null at first). `matched` is the
same counts `fact` takes, from the describe's own answer. `walled` is true when the describe found the page walled.

The rule, in order:
1. **Input.** `document` a string or null, `query` a string, `tried` null or `{ document, queries }` (a string and a
   list of strings), `matched` an object of whole-number counts. Anything else is `bad_input`.
2. **A document.** None (null or empty): `no_document`.
3. **Words.** No letter or digit: `no_query`.
4. **Not walled.** A walled page is never turned: `walled`.
5. **Not an act.** The words name a field, control, link, tab or something to drag too, or the answer was cut:
   `names_control` (as `fact` step 3).
6. **Once a document and query.** The record is of this document and holds these words (NFKC, lower case, one space,
   their first 128 characters): `tried`.
7. Else `{ ask: true }`: the owner asks the facts' look for the one fact's place.

## tried: the record of words looked for on a document
`view` is the one fact's `place.view` from that look, or null when the look gave none (no fact, or several).
- Only `view: 'out'` is recorded: only a fact wholly out of view cost a walk for anchors, and maybe a scroll. A fact in
  view, or cut by its edge, cost neither, and a later describe may still place it once the agent has scrolled away.
- On the record's own document the words are added once, the newest 32 kept. On another document the record starts
  again with these words alone. With no document, the record stands as it was.
- The record is kept whether the placement then moved the view or not: a placement found where it stood, not found,
  or failed, is not walked and scrolled again for the same words on the same document. Other words (a second fact
  below the view) are asked as new.

## fact: a describe's query that names one stated fact
`facts` are the page's stated facts the query matched (keyFacts: a name and its value), each `{ key, value, place }`.
`place` is the page's own look at that fact: `view` (`in`, `part` or `out`: wholly inside the view, cut by its edge,
wholly outside it), `side` (true when it lies off the view's left or right), and `anchors`. Anchors are words of
single texts inside the fact that no other shown text on the page holds. A scroll toward them can only land on this
fact. `matched` counts what else the query matched in the describe: `fields`, `activations`, `links`, `steps`,
`draggables` (whole numbers, 0 when left out), and `truncated` (more matched than the answer holds).

The rule, in order:
1. **Input.** `query` must be a string, `facts` a list of objects with a string `key`, and `matched` an object whose
   counts are whole numbers of 0 or more. Anything else is `bad_input`.
2. **Words.** A query without a letter or digit asks for nothing: `no_query`.
3. **Not an act.** When the words also name a field, a control, a link, a tab or something to drag, or the answer
   was cut (`truncated`: what was cut may be one), the agent may be looking for that act. A results list keeps its
   view: `names_control`. Headings and images are not acts and do not count.
4. **One fact.** No fact, or several (which one the agent wants is not known): `not_one_fact`.
5. **Out of view.** The fact needs a `place` with a known `view`, else `unplaced`. A fact in view, or begun in it
   (`part`), is seen: `in_view`. A fact off the view's side cannot be brought in by a vertical turn: `off_side`.
6. **Never blind.** The anchors are trimmed and their spaces squashed. Those of 3 to 128 characters with a letter or
   digit are kept, each once and in the order the look gave them, at most 2. (keyFacts gives the value's texts before
   the name's, the longer first.) None left: `no_anchor`.
7. **Answer.** `{ to: [anchors], fact: key }`. The owner turns the page toward the first anchor with
   `scroll {to, onlyWhereFound}`, within the op's time, and tries the second only when the first was not found. Once
   a document and query (`ask`, `tried`). The reply says `inView: key`, and a later read leaves that view alone.

## placed: whether an op placed the view itself
`name` is the op (`scroll`, `find`, `extract`, `finish`). `reply` is its answer, and `look` is the last evidence look
the op made (`{ scrolled }`), or null when it made none.
- **scroll** placed the view when it moved more than 1 pixel either way (`scrolled`), or when the words it was
  asked for were found in view (`found: true`: the view the agent asked for).
- **find** and **extract** placed it when the reply says the words or the list are on screen (`onScreen: true`, or
  `shown: true` for `show:true`), or when its look turned the page more than 1 pixel.
- **finish** placed it when it showed an answer (`shown: true`, or a non-empty list of shown answers), or when its
  look turned the page more than 1 pixel.
- Any other op, or no reply: not placed.

A number that is not finite, or not a number at all, never counts as a move.

## Not this rule's job
- Reading the page: the owner's keyFacts look says each fact's `place` (its box against the view, and its anchors).
  The view is the window narrowed by every holder above the fact that clips its overflow (an inner scroller). A look
  that its own bounds stopped before it read the whole page (its time, its element count) says no `place`: it cannot
  know its one match is the page's one fact. The anchor walk keeps to 150 ms and never past 450 ms of the look's
  own time.
- Scrolling: `scroll {to, onlyWhereFound}` does nothing when the words are already in view, and never browses for
  words no single shown text holds.
- Pages without a compiled task, a describe of frames, a reader without the lease, a walled page: the owner asks no
  placement there.
