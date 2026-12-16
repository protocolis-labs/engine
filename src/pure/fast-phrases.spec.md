# Fast phrases (UF24 picking)

The words a fast step types or finds, and the page words that answer a task, as candidates a chooser picks from instead
of a model writing them (24 Oct 2026: 53 of 64 texts agents typed, searched or found were the task's words verbatim).
Pure; golden vectors in `tests/vectors/fast-phrases.vectors.json`.

`taskPhrases({task, conditions})` → at most 30 phrases (each ≤ 80 characters, ends trimmed of spaces, sentence
punctuation and quote marks, and of a bracket only when unbalanced; unique ignoring case), in this order:
1. quoted spans (`"…"`, `“…”`, `‘…’`, and `'…'` not inside a word);
2. APC's compiled task conditions (`words` of navigate's `task` entries, at least 2 characters), except a lone generic page
   word (box, control, page, link, button, field, section, list, results, menu, table, value, option, name, title, …);
3. proper names: a run of capitalized words separated by plain spaces only, joined through `of the de da la le du del van
   von and &` when a capitalized word follows; month and weekday names are not name words; a single word counts only
   when it does not start a sentence and is not an instruction word (on, find, search, open, report, what, browse, visit,
   locate, extract, …); at least
   2 characters;
4. dates (`YYYY-MM-DD`, `m/d/y`, `Mon[th] d[th][, YYYY]`, `d[th] Mon[th][, YYYY]`);
5. amounts and numbers (a currency sign, thousands commas, decimals, an optional unit).

`pageLines({state})` → at most 60 lines (≤ 160 characters, same trimming and uniqueness): each describe fact's value,
then the fact as `key: value`; the found lines (split on ` / `); the read text's lines.

`dateOf({text, today})` → `{y, m, d}` or null; slashes read month first; no year: the first such day on or after
`today` (`YYYY-MM-DD`; without `today`, null); an impossible day is null.

`valueFor({phrase, field, today})` → what to type: a `date` field takes `YYYY-MM-DD`, a `month` field `YYYY-MM` (null when
the phrase is not a date); a `number` field the number without a currency sign, thousands commas or a trailing
%/usd/eur/gbp (null when it is not a number); any other field the phrase with spaces collapsed.

`listCountOf({conditions})` → the count APC's finish will demand, 2 to 20, or null (ULTRALIST28, FC-0180; fix 1): from
navigate's compiled `task` conditions, the first firm `listCount` or `answer-count` whose count is 2 to 20 — the selection
the owner makes at finish. Navigate's conditions carry `{id, kind, words, strength}`: the count is the first number (digits
or one … twenty) in the compiler's own span (`first three`, `five articles`, `3`); a `want` beside them is used as it is.
The task's words are never read for a count.

`taskRanking({task})` (non-null: the task ranks, and the drive does not fill it) → `asc` (cheapest, lowest, least, fewest, smallest, shortest, earliest), `desc` (most expensive,
priciest, highest, most, largest, biggest, longest, latest, newest, top-rated, best-rated), `none` (a superlative with no
numeric meaning — `best`, `worst`, `most popular`, `oldest`, any other -est superlative — or both orders), or null. `most`
/ `least` rank by a number only before `expensive`, a plural noun or nothing; `at least`, `at most`, `at the latest` and
`at the earliest` bound, they do not rank.

`listValues({extract, values, want})` → `{values, part, of}` or null: from an `extract` reply (its `items`, else its
`rows` under `columns`), the part of the items (title, price, date, text, then any other worded part; a table's column)
whose first `want` items hold every one of the answer's `values` — the same words ignoring case, width and spaces, a value
the page cut short (`…`, `...`, at least 4 characters before it) that begins the other, or a pick that begins exactly one
item's value of the whole part (at least 12 characters, ending where a word of it ends: a line the read cut with no mark)
— `values` are those first `want` items' values (each ≤ 400 characters) in the page's order, fewer when the list holds
fewer; `of` is how many items it holds. Null when `want` < 2, the reply refused, no part holds the answer's values among
its first `want` items, or one of those items has no value for the part: nothing is sorted or guessed. A ranked task never
comes here (the drive does not fill it). A part every item says alike ("In stock") tells no item
from another and is passed over.

Use (`apc drive`): with a TypeSafe chooser the step's call also asks `text_choice` (a Choice over `taskPhrases`, also for a CLICK by the words a link shows) and
`answer_choice` (a Choice over `pageLines`); a pick at or above the confidence bar is used for FILL / SEARCH / FIND text, a CLICK's words
and for the answer words APC's finish shows; below it, the host's writer route if one is configured, else the step goes
back to the agent (handoff `no_value`; for DONE, a handoff without a finish). A chat chooser is shown the phrases and
writes its own text. A date, month or number field's text goes through `valueFor`.
On DONE, when navigate's compiled task has a firm count N (`listCountOf`; not when the task was ignored, and never with
no navigate), the answer (the chooser's words, the pick or the writer's) holds fewer than N values and the task ranks
nothing (`taskRanking` is null — a ranked task, "the 2 cheapest", is never filled from the page's order, which may be
another order or another measure), the drive runs one `extract` and finishes with `listValues`' values (no chooser call); a list that holds
fewer than N is finished with those it holds and the drive hands over (`listed_short`, `finish: "short"`), never
`done_shown`. Every other task runs as before.
