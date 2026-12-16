# field-list — the list a field filters

Pure module (`src/pure/field-list.mjs`): no I/O, no globals, no clock. One interface, `fieldList(input)`, takes plain
JSON and answers plain JSON. The golden vectors in `tests/vectors/field-list.vectors.json` are the contract: any
implementation (JS today, Rust compiled to WebAssembly later) must give each case's `output` for its `input`.

## Why (17 Oct 2026, d3-primevue-country-filter, forensics fix 5)

A documentation page of live demo tables; the task: type UK into the Filter demo's "Search country..." box and report
the customers still listed. The agent's fill answered `effect: near the control: count row 12→4; count cell 50→10`
— the rows had changed — and the agent then spent five turns asking the page for them: an
`extract {what:"table with Search country... filter"}` whose words named no list (the page's own largest list came
back: another demo's), a find, two evals. A fill's then-view already reads the list its field filters (`near` the
field, in its own document); neither the fill's reply nor an extract naming the box led there.

## Ops

- **changed** — `{ op: 'changed', effect, dated? }` → `{ changed }`. `effect` is the fill's shadow effect (as the
  runtime reads it); `dated` is true when the fill set a date through its calendar (the calendar's grid of days, its
  month turned, is no list the field filters: `false`). `changed` is true when a list that was there near the control changed: a count of its rows, cells or list items
  moved from more than none (`near.count`: an entry whose `role` is `row`, `listitem`, `cell` or `gridcell` and whose
  `from` and `to` are whole numbers, `from` ≥ 1, that differ — a filter that empties the list counts), or a row (cell,
  item) of it was removed (`near.removed`). A list appearing from nothing (a box's suggestions dropping down: `0→8`;
  rows `added` with no count moved), a suggestion list's options, the field's own value, a live region's news, entries
  of the wrong shape and an effect that is not an object (none read) are no change: `false`.
- **listed** — `{ op: 'listed', read }` → `{ listed }`. `read` is the read near the field (an extract's answer).
  `listed` is null when `read` is not an object, says `nearMissed` (no list near the field), or has no whole `count`
  ≥ 0. Else `{ count, under?, columns?, rows? | items?, more?, frame? }`:
  - `under`: the list's heading, whitespace folded, cut at 80 characters (`…`), when it has one;
  - `rows`: a table's first 10 rows, each its first 12 cells, each folded and cut at 60 characters (a missing cell
    stays null; a number is said as words), with `columns` (its first 12 column names, cut at 40) when it has them;
  - else `items`: a list's first 10 items that have words, each by its title, else its text, cut at 100;
  - `more`: how many records the read counts beyond those said (`count` less the rows or items said), when any;
  - `frame`: the frame the list was read in, when the read says one (cut at 80).
  An empty list (`count` 0, the filter left none) is `{ count: 0, under? }`.
- **named** — `{ op: 'named', what, fields }` → `{ field, words }` or `{ field: null }`. `what` is an extract's words;
  `fields` the page's shown fields whose own words `what` may say (at most 50), each `{ words, near?, held?, last? }`:
  `words` its own words (at most 4: a label's, the aria label, the placeholder — each at most 200 characters), `near`
  whether a list stands near it (its own table, grid or list, or one a few levels around it with a row of words),
  `held` whether it holds a value, `last` whether it is the field the last fill typed into.
  1. **Words that name a field**: folded (NFKC, one space, one case), 6–120 characters, two words or more (runs of
     letters and digits), one of them of three letters or more. One word ("Search", "Name", "Email") names none.
  2. **Said whole**: `what`, folded the same way, says the words with no letter or digit beside them where they begin
     or end with one ("search country" is not said by "search countryside", nor by "research country"). The
     ellipsis character and three dots are the same words (NFKC).
  3. **Beside a list**: only a field with `near: true` is named (a site's search box in its top bar is no name for a
     list; `near` left out is no list near).
  4. **The pick**: the longest words said; of fields saying words as long, the one the last fill typed into, else one
     holding a value, else the first. `words` are the field's words as given, folded (case kept).
  Empty `what`, no fields, nothing said: `{ field: null }`.
- Errors: `{ error: 'unknown_op' }` for an unknown op or an input that is not an object; `{ error: 'bad_input' }` for
  named with `what` not text (or over 400 characters), `fields` not a list of at most 50 objects with `words` a list of
  at most 4 texts of at most 200 characters, or `near`/`held`/`last` that are not true or false.

## Where it is used

- The owner's FILLROWS wrapper (`research/experiments/exp239-warm-session-owner/owner.mjs`, in `handle()`): a fill the
  agent asked no view of, ok, whose effect `changed`, while no data call the fill began is unanswered — one read near
  the field (`near`: its label, `nearFilled`, ten rows, within the op's spare time) — and the reply carries `listed`;
  the client prints it under the fill's receipt, a line for its heading and count, one for its columns, one per row.
- The surface actions' extract (`src/browser-page-surface-actions.mjs`, WHATNEAR, asked with `whatNear` for the
  agent's own extract and an extract view): one bounded look at the page's fields (`fieldsNamedInDocument`), `named`
  picks one, and the list near that field is read in its place (`nearField` says the field); no list near it, `what`
  reads as before.
